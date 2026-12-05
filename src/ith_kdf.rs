//! CM-KDFv2: a parallel, memory-hard key-derivation function.
//!
//! The construction follows the CM-KDFv2 specification: a 512-bit seed, p memory
//! lanes of q 1024-byte blocks, four vertical slices per pass, the 16-vector
//! block compression function, and a feedback-hash output stage. `H` is this
//! project's Keccak-f[1600] sponge (standard profile) with KDF-specific domain
//! separation.

use core::sync::atomic::{compiler_fence, Ordering};
use std::ffi::OsString;
use std::sync::Barrier;
use std::thread;

use super::{IthHasher, Profile, ZeroizingString, ZeroizingVec};

const BLOCK_WORDS: usize = 128;
const BLOCK_BYTES: usize = BLOCK_WORDS * 8;
const VECTORS: usize = 16;
const VECTOR_WORDS: usize = 8;
const SLICES: usize = 4;
const HASH_BYTES: usize = 64;

const DOMAIN_SEED: u8 = 0x10;
const DOMAIN_EXPAND: u8 = 0x11;
const DOMAIN_OUTPUT: u8 = 0x12;

pub const DEFAULT_PASSES: usize = 3;
pub const DEFAULT_MEMORY_BLOCKS: usize = 65_536;
pub const DEFAULT_LANES: usize = 4;
pub const DEFAULT_OUT_BYTES: usize = 32;

pub const MAX_PASSES: usize = 1_000_000;
pub const MAX_MEMORY_BLOCKS: usize = 1_048_576;
pub const MAX_LANES: usize = 64;
pub const MAX_OUT_BYTES: usize = 1_048_576;

type Block = [u64; BLOCK_WORDS];

/// User-selected CM-KDFv2 cost and shape parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    /// Number of mixing passes (t).
    pub passes: usize,
    /// Total memory in 1024-byte blocks (m).
    pub memory_blocks: usize,
    /// Number of memory lanes / threads (p).
    pub lanes: usize,
    /// Output keying material length in bytes (l).
    pub out_bytes: usize,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            passes: DEFAULT_PASSES,
            memory_blocks: DEFAULT_MEMORY_BLOCKS,
            lanes: DEFAULT_LANES,
            out_bytes: DEFAULT_OUT_BYTES,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Layout {
    q: usize,
    slice: usize,
    lanes: usize,
}

impl KdfParams {
    fn validate(self) -> Result<Layout, String> {
        if self.passes == 0 || self.passes > MAX_PASSES {
            return Err(format!("passes t must be 1..={MAX_PASSES}"));
        }
        if self.lanes == 0 || self.lanes > MAX_LANES {
            return Err(format!("lanes p must be 1..={MAX_LANES}"));
        }
        let group = self
            .lanes
            .checked_mul(SLICES)
            .ok_or_else(|| "lane count overflow".to_string())?;
        if self.memory_blocks < group {
            return Err(format!("memory m must be at least 4p = {group} blocks"));
        }
        if self.memory_blocks > MAX_MEMORY_BLOCKS {
            return Err(format!(
                "memory m must be at most {MAX_MEMORY_BLOCKS} blocks (1 GiB)"
            ));
        }
        if self.memory_blocks % group != 0 {
            return Err(format!(
                "memory m must be a multiple of 4p = {group} blocks (got {})",
                self.memory_blocks
            ));
        }
        if self.out_bytes == 0 || self.out_bytes > MAX_OUT_BYTES {
            return Err(format!("output length l must be 1..={MAX_OUT_BYTES} bytes"));
        }
        let q = self.memory_blocks / self.lanes;
        if q == 0 || q % SLICES != 0 {
            return Err("internal layout: q must be a positive multiple of 4".to_string());
        }
        Ok(Layout {
            q,
            slice: q / SLICES,
            lanes: self.lanes,
        })
    }
}

fn absorb_u64(hasher: &mut IthHasher, value: u64) {
    hasher.absorb(&value.to_le_bytes());
}

fn absorb_length_prefixed(hasher: &mut IthHasher, bytes: &[u8]) {
    absorb_u64(hasher, bytes.len() as u64);
    hasher.absorb(bytes);
}

fn master_seed(
    password: &[u8],
    salt: &[u8],
    context: &[u8],
    params: KdfParams,
) -> [u8; HASH_BYTES] {
    let mut hasher = IthHasher::new_with_domain(Profile::Standard, DOMAIN_SEED);
    absorb_u64(&mut hasher, params.passes as u64);
    absorb_u64(&mut hasher, params.memory_blocks as u64);
    absorb_u64(&mut hasher, params.lanes as u64);
    absorb_u64(&mut hasher, params.out_bytes as u64);
    absorb_length_prefixed(&mut hasher, salt);
    absorb_length_prefixed(&mut hasher, password);
    absorb_length_prefixed(&mut hasher, context);
    let mut seed = [0u8; HASH_BYTES];
    hasher.squeeze(&mut seed);
    seed
}

fn expand_block(seed: &[u8; HASH_BYTES], lane: usize, column: usize) -> Block {
    let mut hasher = IthHasher::new_with_domain(Profile::Standard, DOMAIN_EXPAND);
    hasher.absorb(seed);
    absorb_u64(&mut hasher, lane as u64);
    absorb_u64(&mut hasher, column as u64);
    let mut bytes = [0u8; BLOCK_BYTES];
    hasher.squeeze(&mut bytes);
    let mut block = [0u64; BLOCK_WORDS];
    for (word, chunk) in block.iter_mut().zip(bytes.chunks_exact(8)) {
        let mut raw = [0u8; 8];
        raw.copy_from_slice(chunk);
        *word = u64::from_le_bytes(raw);
    }
    wipe_bytes(&mut bytes);
    block
}

#[inline]
fn mix_word(x: u64, y: u64) -> u64 {
    let sum = x.wrapping_add(y);
    let product = x.wrapping_mul(y).rotate_left(19);
    (sum ^ product).wrapping_add((x ^ y).rotate_left(37))
}

/// One application of the 16-vector compression function Phi.
fn compress(a: &Block, b: &Block) -> Block {
    let mut out = [0u64; BLOCK_WORDS];
    for k in 0..VECTORS {
        let next = (k + 1) & (VECTORS - 1);
        let diagonal = (k + 7) & (VECTORS - 1);
        for lane in 0..VECTOR_WORDS {
            let index = k * VECTOR_WORDS + lane;
            let x = a[index] ^ b[next * VECTOR_WORDS + lane];
            let y = b[index].wrapping_add(a[diagonal * VECTOR_WORDS + lane]);
            out[index] = mix_word(x, y);
        }
    }
    out
}

fn reference_index(previous: &Block, pass: usize, column: usize, slice: usize, count: usize) -> usize {
    let factor = (pass as u64)
        .wrapping_add(column as u64)
        .wrapping_add(slice as u64);
    (previous[1].wrapping_mul(factor) % count as u64) as usize
}

fn choose_beta(
    previous: &Block,
    lane: usize,
    alpha: usize,
    pass: usize,
    slice_index: usize,
    column: usize,
    layout: Layout,
) -> usize {
    let previous_column = if column == 0 {
        layout.q - 1
    } else {
        column - 1
    };
    if alpha == lane {
        if pass == 1 {
            // Pass 1 may only read own-lane blocks already mixed in this pass,
            // excluding the block just used as `previous`.
            let count = column.saturating_sub(1);
            if count == 0 {
                // The first one or two columns have no earlier non-prev block.
                // Reading the current block keeps the schedule total and is
                // still exclusively owned by this lane.
                return column;
            }
            reference_index(previous, pass, column, slice_index, count)
        } else {
            // Every column has a value from the preceding pass. Exclude the
            // immediate predecessor, which is already the other input.
            let count = layout.q - 1;
            let index = reference_index(previous, pass, column, slice_index, count);
            if index < previous_column {
                index
            } else {
                index + 1
            }
        }
    } else {
        // Other lanes must never read the slice currently being written.
        let start = slice_index * layout.slice;
        let count = layout.q - layout.slice;
        let index = reference_index(previous, pass, column, slice_index, count);
        if index < start { index } else { index + layout.slice }
    }
}

struct KdfMemory(Vec<Block>);

impl KdfMemory {
    fn new(blocks: usize) -> Result<Self, String> {
        let mut memory = Vec::new();
        memory
            .try_reserve_exact(blocks)
            .map_err(|_| format!("cannot allocate {blocks} memory blocks"))?;
        memory.resize(blocks, [0u64; BLOCK_WORDS]);
        Ok(Self(memory))
    }
}

impl Drop for KdfMemory {
    fn drop(&mut self) {
        for block in &mut self.0 {
            for word in block.iter_mut() {
                #[allow(unsafe_code)]
                unsafe {
                    core::ptr::write_volatile(word, 0);
                }
            }
        }
        compiler_fence(Ordering::SeqCst);
    }
}

#[derive(Clone, Copy)]
struct SendPtr(*mut Block);

// SAFETY: every worker receives a disjoint lane range to write. Cross-lane
// reads are restricted to columns outside the active slice, so no worker can
// read a block another worker is writing.
unsafe impl Send for SendPtr {}
unsafe impl Sync for SendPtr {}

#[inline]
fn read_block(pointer: *const Block) -> Block {
    #[allow(unsafe_code)]
    unsafe {
        core::ptr::read(pointer)
    }
}

#[inline]
fn write_block(pointer: *mut Block, block: Block) {
    #[allow(unsafe_code)]
    unsafe {
        core::ptr::write(pointer, block);
    }
}

fn initialize_memory(memory: &mut KdfMemory, layout: Layout, seed: &[u8; HASH_BYTES]) {
    let q = layout.q;
    thread::scope(|scope| {
        for (lane, lane_blocks) in memory.0.chunks_mut(q).enumerate() {
            let seed = *seed;
            scope.spawn(move || {
                for (column, block) in lane_blocks.iter_mut().enumerate() {
                    *block = expand_block(&seed, lane, column);
                }
            });
        }
    });
}

fn mix_lane(base: SendPtr, lane: usize, layout: Layout, passes: usize, barrier: &Barrier) {
    let lane_base = lane * layout.q;
    for pass in 1..=passes {
        for slice_index in 0..SLICES {
            let start = slice_index * layout.slice;
            let end = start + layout.slice;
            for column in start..end {
                let previous_column = if column == 0 {
                    layout.q - 1
                } else {
                    column - 1
                };
                let previous = read_block(base.0.wrapping_add(lane_base + previous_column));
                let alpha = if pass == 1 && slice_index == 0 {
                    lane
                } else {
                    (previous[0] % layout.lanes as u64) as usize
                };
                let beta = choose_beta(
                    &previous,
                    lane,
                    alpha,
                    pass,
                    slice_index,
                    column,
                    layout,
                );
                let reference = read_block(base.0.wrapping_add(alpha * layout.q + beta));
                let old = read_block(base.0.wrapping_add(lane_base + column));
                let mut updated = compress(&previous, &reference);
                for word in 0..BLOCK_WORDS {
                    updated[word] ^= old[word];
                }
                write_block(base.0.wrapping_add(lane_base + column), updated);
            }
            barrier.wait();
        }
    }
}

fn mix_memory(memory: &mut KdfMemory, layout: Layout, passes: usize) {
    let base = SendPtr(memory.0.as_mut_ptr());
    let barrier = Barrier::new(layout.lanes);
    thread::scope(|scope| {
        for lane in 0..layout.lanes {
            let barrier = &barrier;
            scope.spawn(move || mix_lane(base, lane, layout, passes, barrier));
        }
    });
}

fn fold_lanes(memory: &KdfMemory, layout: Layout) -> [u8; BLOCK_BYTES] {
    let mut folded = [0u64; BLOCK_WORDS];
    for lane in 0..layout.lanes {
        let last = (lane + 1) * layout.q - 1;
        for word in 0..BLOCK_WORDS {
            folded[word] ^= memory.0[last][word];
        }
    }
    let mut bytes = [0u8; BLOCK_BYTES];
    for (word, chunk) in folded.iter().zip(bytes.chunks_exact_mut(8)) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    wipe_words(&mut folded);
    bytes
}

fn expand_output(
    seed: &[u8; HASH_BYTES],
    folded: &[u8; BLOCK_BYTES],
    out_bytes: usize,
) -> ZeroizingVec {
    let blocks = out_bytes.div_ceil(HASH_BYTES);
    let mut okm = ZeroizingVec::with_capacity(out_bytes);
    let mut previous = [0u8; HASH_BYTES];
    for counter in 1..=blocks {
        let mut hasher = IthHasher::new_with_domain(Profile::Standard, DOMAIN_OUTPUT);
        if counter == 1 {
            hasher.absorb(seed);
        } else {
            hasher.absorb(&previous);
        }
        hasher.absorb(folded);
        absorb_u64(&mut hasher, counter as u64);
        hasher.squeeze(&mut previous);
        let take = (out_bytes - okm.0.len()).min(HASH_BYTES);
        okm.0.extend_from_slice(&previous[..take]);
    }
    wipe_bytes(&mut previous);
    okm
}

/// Derive `out_bytes` of keying material from the password, salt, and context.
pub fn derive(
    password: &[u8],
    salt: &[u8],
    context: &[u8],
    params: KdfParams,
) -> Result<ZeroizingVec, String> {
    let layout = params.validate()?;
    let mut memory = KdfMemory::new(params.memory_blocks)?;
    let mut seed = master_seed(password, salt, context, params);
    initialize_memory(&mut memory, layout, &seed);
    mix_memory(&mut memory, layout, params.passes);
    let mut folded = fold_lanes(&memory, layout);
    let okm = expand_output(&seed, &folded, params.out_bytes);
    wipe_bytes(&mut seed);
    wipe_bytes(&mut folded);
    Ok(okm)
}

/// Human-readable memory size for the 1024-byte block count.
pub fn memory_label(blocks: usize) -> String {
    if blocks % 1024 == 0 {
        format!("{} MiB", blocks / 1024)
    } else {
        format!("{blocks} KiB")
    }
}

pub fn to_hex(bytes: &[u8]) -> ZeroizingString {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    ZeroizingString::new(out)
}

#[inline]
fn wipe_words(words: &mut [u64]) {
    for word in words.iter_mut() {
        #[allow(unsafe_code)]
        unsafe {
            core::ptr::write_volatile(word, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

fn wipe_bytes(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        #[allow(unsafe_code)]
        unsafe {
            core::ptr::write_volatile(byte, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

pub fn run_mode(args: &[OsString]) {
    if args.len() <= 1 {
        print_usage();
        return;
    }

    let mut params = KdfParams::default();
    let mut positional: Vec<ZeroizingVec> = Vec::new();
    let mut end_of_flags = false;
    let mut raw_output = false;

    for arg in args.iter().skip(1) {
        let text = arg.to_string_lossy().into_owned();
        if !end_of_flags {
            if text == "--" {
                end_of_flags = true;
                continue;
            }
            if text.eq_ignore_ascii_case("/kdf") {
                continue;
            }
            if text.eq_ignore_ascii_case("/help") || text.eq_ignore_ascii_case("/?") {
                print_usage();
                return;
            }
            if text.eq_ignore_ascii_case("/raw") {
                raw_output = true;
                continue;
            }
            if let Some(value) = option_value(&text, "/t:") {
                params.passes = parse_number(&value, "t");
                continue;
            }
            if let Some(value) = option_value(&text, "/m:") {
                params.memory_blocks = parse_number(&value, "m");
                continue;
            }
            if let Some(value) = option_value(&text, "/p:") {
                params.lanes = parse_number(&value, "p");
                continue;
            }
            if let Some(value) = option_value(&text, "/len:")
                .or_else(|| option_value(&text, "/l:"))
            {
                params.out_bytes = parse_number(&value, "len");
                continue;
            }
            if text.starts_with('/') {
                eprintln!("error: unknown CM-KDFv2 option '{}'", text);
                eprintln!("run 'ith_hash /kdf' for usage");
                std::process::exit(1);
            }
        }
        positional.push(ZeroizingVec(text.into_bytes()));
    }

    if positional.len() < 2 || positional.len() > 3 {
        eprintln!(
            "error: CM-KDFv2 needs <password> <salt> [context]; got {} positional argument(s)",
            positional.len()
        );
        print_usage();
        std::process::exit(1);
    }

    let password = &positional[0].0;
    let salt = &positional[1].0;
    let context: &[u8] = if positional.len() == 3 {
        &positional[2].0
    } else {
        &[]
    };

    let started = std::time::Instant::now();
    match derive(password, salt, context, params) {
        Ok(okm) => {
            let hex = to_hex(&okm.0);
            if raw_output {
                println!("{hex}");
            } else {
                println!("--- CM-KDFv2 (H = Keccak-f[1600] sponge, standard profile) ---");
                println!(
                    "parameters: t={} m={} blocks ({}) p={} q={} l={} bytes",
                    params.passes,
                    params.memory_blocks,
                    memory_label(params.memory_blocks),
                    params.lanes,
                    params.memory_blocks / params.lanes,
                    params.out_bytes
                );
                println!("elapsed: {:.2?}", started.elapsed());
                println!("OKM ({} bytes):", params.out_bytes);
                println!("{hex}");
            }
        }
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(1);
        }
    }
}

fn option_value(text: &str, prefix: &str) -> Option<String> {
    if text.len() >= prefix.len()
        && text.get(..prefix.len()).is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    {
        Some(text[prefix.len()..].to_string())
    } else {
        None
    }
}

fn parse_number(value: &str, name: &str) -> usize {
    match value.parse::<usize>() {
        Ok(number) => number,
        Err(_) => {
            eprintln!("error: /{name}: expects a whole number, got '{}'", value);
            std::process::exit(1);
        }
    }
}

fn print_usage() {
    println!("--- CM-KDFv2: parallel memory-hard key derivation ---");
    println!(
        "Usage: ith_hash /kdf [options] [--] <password> <salt> [context]"
    );
    println!("Options: /t:<passes> /m:<blocks> /p:<lanes> /len:<bytes> /raw");
    println!();
    println!("  /t:<N>    mixing passes (default {DEFAULT_PASSES})");
    println!("  /m:<N>    total 1024-byte memory blocks, multiple of 4p (default {DEFAULT_MEMORY_BLOCKS})");
    println!("  /p:<N>    lanes / threads (default {DEFAULT_LANES})");
    println!("  /len:<N>  OKM length in bytes (default {DEFAULT_OUT_BYTES})");
    println!("  /raw      print only the OKM hex");
    println!("  --        stop option parsing; useful for passwords that start with '/'");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(passes: usize, memory_blocks: usize, lanes: usize, out_bytes: usize) -> KdfParams {
        KdfParams {
            passes,
            memory_blocks,
            lanes,
            out_bytes,
        }
    }

    fn reference_window(
        pass: usize,
        column: usize,
        layout: Layout,
    ) -> Vec<usize> {
        let previous_column = if column == 0 {
            layout.q - 1
        } else {
            column - 1
        };
        if pass == 1 {
            let count = column.saturating_sub(1);
            if count == 0 {
                vec![column]
            } else {
                (0..count).collect()
            }
        } else {
            (0..layout.q).filter(|index| *index != previous_column).collect()
        }
    }

    fn reference_beta(
        previous: &Block,
        pass: usize,
        slice_index: usize,
        column: usize,
        window: &[usize],
    ) -> usize {
        let factor = (pass as u64)
            .wrapping_add(column as u64)
            .wrapping_add(slice_index as u64);
        let index = (previous[1].wrapping_mul(factor) % window.len() as u64) as usize;
        window[index]
    }

    fn reference_derive(
        password: &[u8],
        salt: &[u8],
        context: &[u8],
        params: KdfParams,
    ) -> ZeroizingVec {
        let layout = params.validate().unwrap();
        let mut seed = master_seed(password, salt, context, params);
        let mut memory = vec![[0u64; BLOCK_WORDS]; params.memory_blocks];
        for lane in 0..params.lanes {
            for column in 0..layout.q {
                memory[lane * layout.q + column] = expand_block(&seed, lane, column);
            }
        }
        for pass in 1..=params.passes {
            for slice_index in 0..SLICES {
                let start = slice_index * layout.slice;
                let end = start + layout.slice;
                for lane in 0..params.lanes {
                    for column in start..end {
                        let previous_column = if column == 0 {
                            layout.q - 1
                        } else {
                            column - 1
                        };
                        let previous = memory[lane * layout.q + previous_column];
                        let alpha = if pass == 1 && slice_index == 0 {
                            lane
                        } else {
                            (previous[0] % params.lanes as u64) as usize
                        };
                        let window = if alpha == lane {
                            reference_window(pass, column, layout)
                        } else {
                            (0..layout.q)
                                .filter(|index| !(*index >= start && *index < end))
                                .collect()
                        };
                        let beta = reference_beta(
                            &previous,
                            pass,
                            slice_index,
                            column,
                            &window,
                        );
                        let reference = memory[alpha * layout.q + beta];
                        let old = memory[lane * layout.q + column];
                        let mut updated = compress(&previous, &reference);
                        for word in 0..BLOCK_WORDS {
                            updated[word] ^= old[word];
                        }
                        memory[lane * layout.q + column] = updated;
                    }
                }
            }
        }
        let mut folded = [0u64; BLOCK_WORDS];
        for lane in 0..params.lanes {
            let last = (lane + 1) * layout.q - 1;
            for word in 0..BLOCK_WORDS {
                folded[word] ^= memory[last][word];
            }
        }
        let mut folded_bytes = [0u8; BLOCK_BYTES];
        for (word, chunk) in folded.iter().zip(folded_bytes.chunks_exact_mut(8)) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        let okm = expand_output(&seed, &folded_bytes, params.out_bytes);
        wipe_bytes(&mut seed);
        okm
    }

    #[test]
    fn parallel_and_reference_paths_agree() {
        let cases = [
            params(1, 4, 1, 1),
            params(1, 16, 4, 32),
            params(2, 16, 4, 65),
            params(2, 32, 2, 64),
            params(3, 48, 3, 96),
        ];
        for case in cases {
            let parallel = derive(
                b"correct horse battery staple",
                b"salt bytes",
                b"context",
                case,
            )
            .unwrap();
            let reference = reference_derive(
                b"correct horse battery staple",
                b"salt bytes",
                b"context",
                case,
            );
            assert_eq!(parallel.0, reference.0, "schedule mismatch for {case:?}");
        }
    }

    #[test]
    fn deterministic_and_input_sensitive() {
        let case = params(2, 16, 4, 32);
        let a = derive(b"password", b"salt", b"context", case).unwrap();
        let b = derive(b"password", b"salt", b"context", case).unwrap();
        assert_eq!(a.0, b.0);
        assert_ne!(a.0, derive(b"password", b"salt", b"other", case).unwrap().0);
        assert_ne!(a.0, derive(b"password", b"other", b"context", case).unwrap().0);
        assert_ne!(a.0, derive(b"other", b"salt", b"context", case).unwrap().0);
    }

    #[test]
    fn known_answer_vector() {
        let okm = derive(
            b"password",
            b"salt",
            b"context",
            params(1, 16, 4, 32),
        )
        .unwrap();
        assert_eq!(
            to_hex(&okm.0).as_str(),
            "8507faf014881050def83742bd2a96daa597c1f22db3da67f47babd3032dc006"
        );
    }

    #[test]
    fn every_cost_parameter_changes_the_output() {
        let base = derive(b"p", b"s", b"c", params(2, 16, 4, 32)).unwrap();
        let outputs = [
            derive(b"p", b"s", b"c", params(3, 16, 4, 32)).unwrap(),
            derive(b"p", b"s", b"c", params(2, 32, 4, 32)).unwrap(),
            derive(b"p", b"s", b"c", params(2, 32, 2, 32)).unwrap(),
            derive(b"p", b"s", b"c", params(2, 16, 4, 33)).unwrap(),
        ];
        assert_ne!(base.0, outputs[0].0);
        assert_ne!(base.0, outputs[1].0);
        assert_ne!(base.0, outputs[2].0);
        assert_ne!(&base.0[..], &outputs[3].0[..base.0.len()]);
    }

    #[test]
    fn output_lengths_are_exact() {
        for length in [1, 31, 32, 63, 64, 65, 96] {
            let okm = derive(b"p", b"s", b"", params(1, 16, 4, length)).unwrap();
            assert_eq!(okm.0.len(), length);
        }
    }

    #[test]
    fn invalid_shapes_are_rejected() {
        assert!(derive(b"p", b"s", b"", params(0, 16, 4, 32)).is_err());
        assert!(derive(b"p", b"s", b"", params(1, 15, 4, 32)).is_err());
        assert!(derive(b"p", b"s", b"", params(1, 8, 4, 32)).is_err());
        assert!(derive(b"p", b"s", b"", params(1, 16, 0, 32)).is_err());
        assert!(derive(b"p", b"s", b"", params(1, 16, 4, 0)).is_err());
        assert!(derive(b"p", b"s", b"", params(MAX_PASSES + 1, 16, 4, 32)).is_err());
        assert!(
            derive(b"p", b"s", b"", params(1, MAX_MEMORY_BLOCKS + 1, 4, 32)).is_err()
        );
        assert!(derive(b"p", b"s", b"", params(1, 16, MAX_LANES + 1, 32)).is_err());
        assert!(
            derive(b"p", b"s", b"", params(1, 16, 4, MAX_OUT_BYTES + 1)).is_err()
        );
    }
}