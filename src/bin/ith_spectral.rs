use std::env;
use std::ffi::OsString;
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::PathBuf;


const Q: u64 = 0xFFFF_FFFF_0000_0001;
const N: usize = 64;
// 2^39, a primitive 64th root of unity in the Goldilocks field.
const OMEGA_64: u64 = 549_755_813_888;
const HALF_WINDOW: usize = 32;
const WINDOW_SIZE: usize = HALF_WINDOW * 2;
const MIN_CHUNK: usize = 64;
const MAX_CHUNK: usize = 2048;
const ENTROPY_SHIFT_THRESHOLD: u64 = 24_000;

#[cfg(unix)]
#[cfg(any(target_os = "linux", target_os = "android"))]
const O_NONBLOCK: i32 = 0o4000;
#[cfg(unix)]
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const O_NONBLOCK: i32 = 0x0004;

#[cfg(all(any(target_os = "linux", target_os = "android"), any(target_arch = "arm", target_arch = "aarch64")))]
const O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(any(target_os = "linux", target_os = "android"), not(any(target_arch = "arm", target_arch = "aarch64"))))]
const O_NOFOLLOW: i32 = 0o400000;
#[cfg(any(target_os = "linux", target_os = "android"))]
const O_CLOEXEC: i32 = 0o2000000;
#[cfg(target_os = "macos")]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(target_os = "macos")]
const O_CLOEXEC: i32 = 0x01000000;
#[cfg(all(unix, not(any(target_os = "linux", target_os = "android", target_os = "macos"))))]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(unix, not(any(target_os = "linux", target_os = "android", target_os = "macos"))))]
const O_CLOEXEC: i32 = 0x00100000;

#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

fn sanitize_display(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        let code = ch as u32;
        if (0x00..=0x1F).contains(&code) || (0x7F..=0x9F).contains(&code) {
            use std::fmt::Write;
            let _ = write!(&mut out, "\\x{:02x}", code);
        } else if matches!(
            code,
            0x061C | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x206F | 0xFEFF
        ) {
            use std::fmt::Write;
            let _ = write!(&mut out, "\\u{{{:04x}}}", code);
        } else {
            out.push(ch);
        }
    }
    out
}

fn sanitize_path(path: &std::path::Path) -> String {
    sanitize_display(&path.to_string_lossy())
}

fn open_regular_file_no_follow(file_path: &std::path::Path) -> io::Result<File> {
    let sym_meta = std::fs::symlink_metadata(file_path)?;
    if sym_meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Refusing to follow symlink",
        ));
    }
    if !sym_meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Target is not a regular file",
        ));
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(file_path)?;
    let meta = file.metadata()?;

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Refusing to follow reparse point / symlink",
            ));
        }
    }
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Target descriptor is not a regular file",
        ));
    }
    Ok(file)
}

const DOMAIN_CHUNK_DATA: u64 = 0x4348_554E_4B5F_4454;
const DOMAIN_LATTICE: u64    = 0x4C41_5454_4943_455F;
const DOMAIN_FINALIZE: u64   = 0x4649_4E41_4C49_5A45;

const ROUND_CONSTANTS: [u64; 12] = [
    0x428A2F98D728AE22, 0x7137449123EF65CD, 0xB5C0FBCFEC4D3B2F, 0xE9B5DBA58189DBBC,
    0x3956C25BF348B538, 0x59F111F1B605D019, 0x923F82A4AF194F9B, 0xAB1C5ED5DA6D8118,
    0xD807AA98A3030242, 0x12835B0145706FBE, 0x243185BE4EE4B28C, 0x550C7DC3D5FFB4E2,
];

const C_LOG2_C_TABLE: [u64; 65] = [
         0,      0,   2048,   4871,   8192,  11888,  15882,  20127,
     24576,  29203,  34016,  38939,  44063,  49299,  54672,  60164,
     65536,  71195,  76900,  82745,  88681,  94711, 100832, 107039,
    113328, 119696, 126139, 132654, 139239, 145890, 152606, 159384,
    163840, 173117, 180067, 187072, 194131, 201242, 208405, 215617,
    222879, 230188, 237544, 244946, 252393, 259884, 267418, 274995,
    282614, 290274, 297974, 305715, 313494, 321313, 329170, 337065,
    344997, 352965, 360970, 369011, 377087, 385199, 393345, 401526,
    393216,
];

const THERMOMETER_LUT: [u8; 9] = [
    0b0000_0000, 0b0000_0001, 0b0000_0011, 0b0000_0111,
    0b0000_1111, 0b0001_1111, 0b0011_1111, 0b0111_1111,
    0b1111_1111,
];

#[derive(Clone, PartialEq, Eq)]
pub struct SelhHash {
    pub rigid_root: [u8; 64],
    pub fuzzy_mask: [u8; 128],
}

impl fmt::Display for SelhHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Rigid Root (64B) : ")?;
        for b in &self.rigid_root {
            write!(f, "{:02x}", b)?;
        }
        write!(f, "\nFuzzy Mask (128B): ")?;
        for b in &self.fuzzy_mask {
            write!(f, "{:02x}", b)?;
        }
        Ok(())
    }
}



#[inline(always)]
fn reduce_u64(v: u64) -> u64 {
    if v >= Q { v - Q } else { v }
}

#[inline(always)]
fn mod_add(a: u64, b: u64) -> u64 {
    let (a, b) = (reduce_u64(a), reduce_u64(b));
    let s = a as u128 + b as u128;
    if s >= Q as u128 { (s - Q as u128) as u64 } else { s as u64 }
}

#[inline(always)]
fn mod_sub(a: u64, b: u64) -> u64 {
    let (a, b) = (reduce_u64(a), reduce_u64(b));
    if a >= b { a - b } else { Q - (b - a) }
}

#[inline(always)]
fn mod_mul(a: u64, b: u64) -> u64 {
    const MASK: u128 = u64::MAX as u128;
    const R: u128 = (1u128 << 32) - 1;
    let x = (a as u128) * (b as u128);
    let mut t = (x & MASK) + ((x >> 64) * R);
    t = (t & MASK) + ((t >> 64) * R);
    t = (t & MASK) + ((t >> 64) * R);
    while t >= Q as u128 {
        t -= Q as u128;
    }
    t as u64
}


const GEAR_BYTES: usize = 8;

#[inline]
fn entropy_apply(sum: &mut u64, bucket: &mut usize, entering: bool) {
    let old = (*bucket).min(64);
    let new = if entering { (old + 1).min(64) } else { old.saturating_sub(1) };
    *sum = sum
        .saturating_sub(C_LOG2_C_TABLE[old])
        .saturating_add(C_LOG2_C_TABLE[new]);
    *bucket = new;
}

#[inline]
fn gear_value(byte: u8) -> u64 {
    public_matrix_a(byte as usize, (byte ^ 0x5A) as usize)
}

pub fn dynamic_entropy_chunking(data: &[u8]) -> Vec<&[u8]> {
    if data.len() <= MIN_CHUNK {
        return vec![data];
    }
    let mut chunks = Vec::new();
    let mut start = 0;

    let mut left_counts = [0usize; 256];
    let mut right_counts = [0usize; 256];
    let mut left_sum = 0u64;
    let mut right_sum = 0u64;

    for i in 0..HALF_WINDOW {
        entropy_apply(&mut left_sum, &mut left_counts[data[i] as usize], true);
        entropy_apply(
            &mut right_sum,
            &mut right_counts[data[i + HALF_WINDOW] as usize],
            true,
        );
    }

    let mut gear_ring = [0u64; GEAR_BYTES];
    for k in 0..GEAR_BYTES {
        let idx = WINDOW_SIZE - GEAR_BYTES + k;
        gear_ring[idx & (GEAR_BYTES - 1)] = gear_value(data[idx]);
    }

    let mut i = WINDOW_SIZE;
    while i < data.len() {
        let leaving_left = data[i - WINDOW_SIZE] as usize;
        let moving_mid = data[i - HALF_WINDOW] as usize;
        let entering_right = data[i] as usize;

        entropy_apply(&mut left_sum, &mut left_counts[leaving_left], false);
        entropy_apply(&mut left_sum, &mut left_counts[moving_mid], true);
        entropy_apply(&mut right_sum, &mut right_counts[moving_mid], false);
        entropy_apply(&mut right_sum, &mut right_counts[entering_right], true);

        let left_entropy = 163_840u64.saturating_sub(left_sum);
        let right_entropy = 163_840u64.saturating_sub(right_sum);
        let local_delta = left_entropy.abs_diff(right_entropy);

        let chunk_len = i - start;
        gear_ring[(i - 1) & (GEAR_BYTES - 1)] = gear_value(data[i - 1]);
        let base = i & (GEAR_BYTES - 1);
        let mut gear_hash = 0x9E37_79B9_7F4A_7C15u64;
        for k in 0..GEAR_BYTES {
            gear_hash = gear_hash
                .rotate_left(1)
                .wrapping_add(gear_ring[(base + k) & (GEAR_BYTES - 1)]);
        }
        let gear_trigger = (gear_hash & 0x3F) == 0;

        if (chunk_len >= MIN_CHUNK && local_delta >= ENTROPY_SHIFT_THRESHOLD && gear_trigger)
            || chunk_len >= MAX_CHUNK
        {
            chunks.push(&data[start..i]);
            start = i;
        }
        i += 1;
    }
    if start < data.len() {
        chunks.push(&data[start..]);
    }
    chunks
}


fn quantize_chunk_fuzzy(chunk: &[u8]) -> [u64; N] {
    let mut vec = [0u64; N];
    for (idx, &byte) in chunk.iter().enumerate() {
        vec[idx % N] = vec[idx % N].wrapping_add(byte as u64);
    }
    vec
}

fn quantize_chunk_crypto(chunk: &[u8], chunk_idx: u64) -> [u64; N] {
    let mut vec = [0u64; N];
    let mut state = 0x6A09_E667_F3BC_C908u64 ^ chunk_idx.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    for (idx, &byte) in chunk.iter().enumerate() {
        let pos_mix = (idx as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        state = (state ^ (byte as u64 + 1).wrapping_add(pos_mix))
            .rotate_left(17)
            .wrapping_mul(0x94D0_49BB_1331_11EB);
        vec[idx % N] = mod_add(vec[idx % N], state % (1 << 16));
    }
    vec[0] = mod_add(vec[0], chunk.len() as u64);
    vec
}

pub fn ntt_64(input: &[u64; N]) -> [u64; N] {
    let mut a = *input;
    let mut j = 0usize;
    for i in 1..N {
        let mut bit = N >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            a.swap(i, j);
        }
    }
    let mut len = 2;
    while len <= N {
        let half = len / 2;
        let step = N / len;
        let mut w_len = 1u64;
        for _ in 0..step {
            w_len = mod_mul(w_len, OMEGA_64);
        }
        for i in (0..N).step_by(len) {
            let mut w = 1u64;
            for k in 0..half {
                let u = a[i + k];
                let v = mod_mul(a[i + k + half], w);
                a[i + k] = mod_add(u, v);
                a[i + k + half] = mod_sub(u, v);
                w = mod_mul(w, w_len);
            }
        }
        len <<= 1;
    }
    a
}


#[inline]
fn public_matrix_a(i: usize, j: usize) -> u64 {
    let seed = ((i as u64) << 32) | (j as u64);
    let mut z = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    ((z ^ (z >> 31)) % (Q - 1)) + 1
}

#[inline]
fn local_matrix_a(a: u64) -> u64 {
    (a & 0x03) + 1
}

fn matrix_a_table() -> &'static [[u64; N]; N] {
    static TABLE: std::sync::OnceLock<Box<[[u64; N]; N]>> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = Box::new([[0u64; N]; N]);
        for (i, row) in table.iter_mut().enumerate() {
            for (j, cell) in row.iter_mut().enumerate() {
                *cell = public_matrix_a(i, j);
            }
        }
        table
    })
}

fn lattice_project_dual(
    fuzzy_quantized: &[u64; N],
    crypto_spectrum: &[u64; N],
    fuzzy_spectrum: &[u64; N],
) -> ([u64; N], [u64; 128]) {
    let mut sis_digest = [0u64; N];
    let mut clean_topo = [0u64; 128];
    let dc_component = fuzzy_spectrum[0];
    let matrix = matrix_a_table();

    for i in 0..N {
        let mut full_acc = 0u64;
        let mut local_acc = 0u64;
        for j in 0..N {
            let a = matrix[i][j];
            full_acc = mod_add(full_acc, mod_mul(a, crypto_spectrum[j]));
            local_acc = local_acc.wrapping_add(local_matrix_a(a).wrapping_mul(fuzzy_quantized[j]));
        }
        sis_digest[i] = full_acc;
        let neighbor_diff = fuzzy_quantized[i].abs_diff(fuzzy_quantized[(i + 1) % N]);
        clean_topo[i * 2] = local_acc;
        clean_topo[i * 2 + 1] = dc_component.wrapping_add(neighbor_diff.wrapping_mul(32));
    }
    (sis_digest, clean_topo)
}

struct HardenedLatticeSponge {
    state: [u64; 16],
}

impl HardenedLatticeSponge {
    fn new() -> Self {
        let mut state = [0u64; 16];
        for i in 0..16 {
            state[i] = public_matrix_a(i + 1, (i ^ 0xA5) + 1);
        }
        Self { state }
    }

        fn permute(&mut self) {
        for &rc in &ROUND_CONSTANTS {
            self.state[0] ^= rc;
            self.state[8] = self.state[8].wrapping_add(rc);

            for i in 0..4 {
                let (a, b, c, d) = (i, i + 4, i + 8, i + 12);
                self.state[a] = self.state[a].wrapping_add(self.state[b]);
                self.state[d] = (self.state[d] ^ self.state[a]).rotate_left(32);

                self.state[c] = self.state[c].wrapping_add(self.state[d]);
                self.state[b] = (self.state[b] ^ self.state[c]).rotate_left(24);

                self.state[a] = self.state[a].wrapping_add(self.state[b]);
                self.state[d] = (self.state[d] ^ self.state[a]).rotate_left(16);

                self.state[c] = self.state[c].wrapping_add(self.state[d]);
                self.state[b] = (self.state[b] ^ self.state[c]).rotate_left(63);
            }

            self.state.swap(1, 5);
            self.state.swap(2, 10);
            self.state.swap(3, 15);
            self.state.swap(6, 11);
            self.state.swap(7, 13);
            self.state.swap(12, 14);
        }
    }

            fn absorb_bytes_padded(&mut self, data: &[u8], chunk_idx: u64) {
        self.state[8] ^= DOMAIN_CHUNK_DATA;
        self.state[9] ^= chunk_idx;
        self.state[10] ^= data.len() as u64;

        let mut chunks_iter = data.chunks_exact(64);
        for block in &mut chunks_iter {
            let (words, _) = block.as_chunks::<8>();
            for (i, &word_bytes) in words.iter().enumerate() {
                self.state[i] ^= u64::from_le_bytes(word_bytes);
            }
            self.permute();
        }

        let rem = chunks_iter.remainder();
        let mut pad_block = [0u8; 64];
        pad_block[..rem.len()].copy_from_slice(rem);
        pad_block[rem.len()] ^= 0x80;
        pad_block[63] ^= 0x01;

        let (pad_words, _) = pad_block.as_chunks::<8>();
        for (i, &word_bytes) in pad_words.iter().enumerate() {
            self.state[i] ^= u64::from_le_bytes(word_bytes);
        }
        self.permute();
    }

        fn absorb_lattice(&mut self, lattice_vec: &[u64; N]) {
        self.state[8] ^= DOMAIN_LATTICE;
        for block in lattice_vec.chunks_exact(8) {
            for i in 0..8 {
                self.state[i] = self.state[i].wrapping_add(block[i]);
            }
            self.permute();
        }
    }

        fn squeeze_64_bytes(&mut self, total_len: u64, total_chunks: u64) -> [u8; 64] {
        self.state[8] ^= DOMAIN_FINALIZE;
        self.state[9] ^= total_len;
        self.state[10] ^= total_chunks;
        self.permute();

        let mut out = [0u8; 64];
        for i in 0..8 {
            out[i * 8..(i + 1) * 8].copy_from_slice(&self.state[i].to_le_bytes());
        }
        out
    }
}


pub fn selh_hash(data: &[u8]) -> SelhHash {
    let chunks = dynamic_entropy_chunking(data);
    let mut sponge = HardenedLatticeSponge::new();
    let mut topo_accum = [0u128; 128];

    for (chunk_idx, chunk) in chunks.iter().enumerate() {
        sponge.absorb_bytes_padded(chunk, chunk_idx as u64);

        let fuzzy_quantized = quantize_chunk_fuzzy(chunk);
        let crypto_quantized = quantize_chunk_crypto(chunk, chunk_idx as u64);

        let fuzzy_spectrum = ntt_64(&fuzzy_quantized);
        let crypto_spectrum = ntt_64(&crypto_quantized);

        let (sis_lattice, clean_topo) =
            lattice_project_dual(&fuzzy_quantized, &crypto_spectrum, &fuzzy_spectrum);

        sponge.absorb_lattice(&sis_lattice);

        for i in 0..128 {
            topo_accum[i] = topo_accum[i].wrapping_add(clean_topo[i] as u128);
        }
    }

    let rigid_root = sponge.squeeze_64_bytes(data.len() as u64, chunks.len() as u64);
    let total_bytes = (data.len().max(1)) as u128;
    let mut fuzzy_mask = [0u8; 128];

    for i in 0..128 {
        // saturating_mul: u128 accumulation must never panic on overflow in debug builds
        let scaled = topo_accum[i].saturating_mul(9);
        let normalized = if i % 2 == 0 {
            scaled / (total_bytes * 640)
        } else {
            scaled / (total_bytes * 512)
        };
        let level = (normalized as usize).min(8);
        fuzzy_mask[i] = THERMOMETER_LUT[level];
    }

    SelhHash {
        rigid_root,
        fuzzy_mask,
    }
}

/// Entry point shared by the standalone `ith_spectral` binary and `ith_hash /spectral`.
pub fn run_mode(args: &[OsString]) {
    // `env::args()` panics on non-UTF-8 arguments; hash paths must tolerate them.
    let raw_args: Vec<OsString> = args.iter().skip(1).cloned().collect();
    if raw_args.is_empty() {
        println!("--- ITH-Spectral: Spectral-Entropy Lattice Hash Engine (v2.1 Hardened) ---");
        println!("Usage:  ith_spectral <file_path>");
        return;
    }

    let file_path = match single_target_path(&raw_args) {
        Ok(path) => path,
        Err(msg) => {
            eprintln!("\x1b[31mError: {}\x1b[0m", sanitize_display(&msg));
            std::process::exit(1);
        }
    };

    let file = match open_regular_file_no_follow(&file_path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!(
                "\x1b[31mError opening file '{}': {}\x1b[0m",
                sanitize_path(&file_path),
                sanitize_display(&e.to_string())
            );
            std::process::exit(1);
        }
    };

    let snapshot_len = match file.metadata() {
        Ok(m) => m.len(),
        Err(e) => {
            eprintln!(
                "\x1b[31mError inspecting file: {}\x1b[0m",
                sanitize_display(&e.to_string())
            );
            std::process::exit(1);
        }
    };

    let mut data: Vec<u8> = Vec::new();
    let Ok(capacity) = usize::try_from(snapshot_len) else {
        eprintln!("\x1b[31mError: file is too large to address on this platform\x1b[0m");
        std::process::exit(1);
    };
    if data.try_reserve_exact(capacity).is_err() {
        eprintln!(
            "\x1b[31mError: insufficient memory to load {} bytes\x1b[0m",
            snapshot_len
        );
        std::process::exit(1);
    }

    let mut limited = file.take(snapshot_len);
    if let Err(e) = limited.read_to_end(&mut data) {
        eprintln!(
            "\x1b[31mError reading file: {}\x1b[0m",
            sanitize_display(&e.to_string())
        );
        std::process::exit(1);
    }

    let hash = selh_hash(&data);
    println!("=== Binary State Analysis: {} ===", sanitize_path(&file_path));
    println!("{}", hash);
}

// Only the standalone binary uses this entry point; dead code once merged into `ith_hash`.
#[allow(dead_code)]
fn main() {
    let argv: Vec<OsString> = env::args_os().collect();
    run_mode(&argv);
}

/// Resolve exactly one positional path argument.
///
/// A path is one argv element; the caller quotes spaces. Joining several
/// positionals with spaces would silently hash a different file than the ones
/// named, so any extra positional is an error.
fn single_target_path(args: &[OsString]) -> Result<PathBuf, String> {
    let args = match args.first().and_then(|a| a.to_str()) {
        Some("--") => &args[1..],
        _ => args,
    };
    let Some(first) = args.first() else {
        return Err("no file path provided. Usage: ith_spectral [--] <file_path>".to_string());
    };
    if args.len() > 1 {
        let mut joined = OsString::new();
        for (i, part) in args.iter().enumerate() {
            if i > 0 {
                joined.push(" ");
            }
            joined.push(part);
        }
        return Err(format!(
            "expected exactly one path but got {} arguments; quote paths containing spaces, e.g. \"{}\"",
            args.len(),
            sanitize_path(std::path::Path::new(&joined))
        ));
    }
    Ok(PathBuf::from(first))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mod_pow(mut base: u64, mut exp: u64) -> u64 {
        let mut acc = 1u64;
        base %= Q;
        while exp > 0 {
            if exp & 1 == 1 {
                acc = mod_mul(acc, base);
            }
            base = mod_mul(base, base);
            exp >>= 1;
        }
        acc
    }

    fn lcg(seed: &mut u64) -> u64 {
        *seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        *seed
    }

    fn is_prime(n: u64) -> bool {
        if n < 2 {
            return false;
        }
        for p in [2u64, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
            if n.is_multiple_of(p) {
                return n == p;
            }
        }
        let mut d = n - 1;
        let mut s = 0u32;
        while d.is_multiple_of(2) {
            d /= 2;
            s += 1;
        }
        'witness: for a in [2u64, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
            let mut x = mod_pow(a, d);
            if x == 1 || x == n - 1 {
                continue;
            }
            for _ in 1..s {
                x = mod_mul(x, x);
                if x == n - 1 {
                    continue 'witness;
                }
            }
            return false;
        }
        true
    }

    #[test]
    fn field_modulus_is_prime() {
        assert_eq!(Q, 0xFFFF_FFFF_0000_0001);
        assert!(is_prime(Q), "Goldilocks modulus must be prime");
        assert_eq!(Q % 4, 1, "Q must be 1 mod 4 for the 64th root of unity");
    }

    #[test]
    fn field_ops_match_u128_reference() {
        let q = Q as u128;
        let mut seed = 0xDEAD_BEEF_CAFE_F00Du64;
        let mut samples = vec![
            0u64,
            1,
            Q - 1,
            Q,
            Q + 1,
            u64::MAX,
            u64::MAX - 1,
            0xFFFF_FFFE_FFFF_FFFF,
        ];
        for _ in 0..20_000 {
            samples.push(lcg(&mut seed));
        }
        for &a in &samples {
            let ar = (a as u128) % q;
            assert_eq!(reduce_u64(a), ar as u64, "reduce_u64({a:#x})");
            for &b in samples.iter().take(24) {
                let br = (b as u128) % q;
                assert_eq!(mod_add(a, b), ((ar + br) % q) as u64, "mod_add({a:#x},{b:#x})");
                assert_eq!(
                    mod_sub(a, b),
                    ((ar + q - br) % q) as u64,
                    "mod_sub({a:#x},{b:#x})"
                );
                assert_eq!(
                    mod_mul(a, b),
                    ((ar * br) % q) as u64,
                    "mod_mul({a:#x},{b:#x})"
                );
            }
        }
    }

    #[test]
    fn omega_is_a_primitive_64th_root_of_unity() {
        assert_eq!(OMEGA_64, 1u64 << 39);
        assert_eq!(mod_pow(OMEGA_64, 64), 1);
        assert_eq!(mod_pow(OMEGA_64, 32), Q - 1, "omega^32 must be -1");
        let mut w = 1u64;
        for k in 1..64 {
            w = mod_mul(w, OMEGA_64);
            assert_ne!(w, 1, "order must be exactly 64, not {k}");
        }
        assert_eq!(mod_mul(w, OMEGA_64), 1);
    }

    #[test]
    fn ntt_input_and_output_are_in_natural_order() {
        // ntt_64 bit-reverses internally and returns bins in natural order, so bin k
        // of the basis vector e_1 must be omega^k with no caller-side reordering.
        let mut input = [0u64; N];
        input[1] = 1;
        let transformed = ntt_64(&input);
        for (k, got) in transformed.iter().enumerate() {
            assert_eq!(*got, mod_pow(OMEGA_64, k as u64), "bin {k}");
        }
    }

    #[test]
    fn ntt_matches_the_direct_discrete_fourier_transform() {
        let mut seed = 0x1234_5678_9ABC_DEF0u64;
        let mut input = [0u64; N];
        for slot in input.iter_mut() {
            *slot = lcg(&mut seed) % Q;
        }
        let transformed = ntt_64(&input);
        for (k, got) in transformed.iter().enumerate() {
            let mut expected = 0u64;
            let wk = mod_pow(OMEGA_64, k as u64);
            let mut w = 1u64;
            for &value in &input {
                expected = mod_add(expected, mod_mul(value, w));
                w = mod_mul(w, wk);
            }
            assert_eq!(*got, expected, "NTT bin {k} diverges from the direct DFT");
        }
    }

    #[test]
    fn ntt_is_linear() {
        let mut seed = 0x0F0F_0F0F_1234_5678u64;
        let mut a = [0u64; N];
        let mut b = [0u64; N];
        for i in 0..N {
            a[i] = lcg(&mut seed) % Q;
            b[i] = lcg(&mut seed) % Q;
        }
        let na = ntt_64(&a);
        let nb = ntt_64(&b);
        let mut sum = [0u64; N];
        let mut scaled = [0u64; N];
        let c = 0x1234_5678u64;
        for i in 0..N {
            sum[i] = mod_add(a[i], b[i]);
            scaled[i] = mod_mul(a[i], c);
        }
        let nsum = ntt_64(&sum);
        for i in 0..N {
            assert_eq!(nsum[i], mod_add(na[i], nb[i]), "NTT must be additive at bin {i}");
        }
        let nscaled = ntt_64(&scaled);
        for i in 0..N {
            assert_eq!(nscaled[i], mod_mul(na[i], c), "NTT must be homogeneous at bin {i}");
        }
    }


    fn bit_reverse_permute(a: &mut [u64; N]) {
        let mut j = 0usize;
        for i in 1..N {
            let mut bit = N >> 1;
            while j & bit != 0 {
                j ^= bit;
                bit >>= 1;
            }
            j ^= bit;
            if i < j {
                a.swap(i, j);
            }
        }
    }

    // 64^-1 mod Q.
    const INV_64: u64 = 18_158_513_693_329_981_441;

    fn inverse_ntt_64(input: &[u64; N]) -> [u64; N] {
        // Unnormalized inverse butterflies followed by one multiply by 64^-1.
        let mut stages = Vec::new();
        let mut len = 2usize;
        while len <= N {
            let mut w_len = 1u64;
            for _ in 0..(N / len) {
                w_len = mod_mul(w_len, OMEGA_64);
            }
            stages.push((len, w_len));
            len <<= 1;
        }
        let mut a = *input;
        for &(len, w_len) in stages.iter().rev() {
            let half = len / 2;
            for i in (0..N).step_by(len) {
                let mut w = 1u64;
                for k in 0..half {
                    let sum = mod_add(a[i + k], a[i + k + half]);
                    let diff = mod_sub(a[i + k], a[i + k + half]);
                    let inv_w = mod_pow(w, Q - 2);
                    a[i + k] = sum;
                    a[i + k + half] = mod_mul(diff, inv_w);
                    w = mod_mul(w, w_len);
                }
            }
        }
        bit_reverse_permute(&mut a);
        for slot in a.iter_mut() {
            *slot = mod_mul(*slot, INV_64);
        }
        a
    }

    #[test]
    fn inverse_normalization_uses_the_64th_inverse() {
        assert_eq!(INV_64, 0xfbff_ffff_0400_0001);
        assert_eq!(mod_mul(INV_64, 64), 1);
        let mut input = [0u64; N];
        input[7] = 123_456_789;
        assert_eq!(inverse_ntt_64(&ntt_64(&input)), input);
    }

        #[test]
    fn ntt_is_bijective_on_the_field() {
        let mut seed = 0x5151_5151_ABCD_EF01u64;
        let mut input = [0u64; N];
        for slot in input.iter_mut() {
            *slot = lcg(&mut seed) % Q;
        }
        let round_tripped = inverse_ntt_64(&ntt_64(&input));
        assert_eq!(round_tripped, input, "ntt_64 must be invertible for every twiddle choice");

        let zeros = [0u64; N];
        assert_eq!(ntt_64(&zeros), zeros);
    }
    #[test]
    fn matrix_table_matches_public_formula_and_range() {
        let table = matrix_a_table();
        for (i, row) in table.iter().enumerate() {
            for (j, cell) in row.iter().enumerate() {
                assert_eq!(*cell, public_matrix_a(i, j));
                assert!((1..Q).contains(cell), "matrix entry out of range");
            }
        }
        assert_eq!(local_matrix_a(0), 1);
        assert_eq!(local_matrix_a(3), 4);
        assert_eq!(local_matrix_a(Q - 1), 1);
    }

    #[test]
    fn fuzzy_quantizer_preserves_bytes_and_positions() {
        let chunk: Vec<u8> = (0..100u8).collect();
        let quantized = quantize_chunk_fuzzy(&chunk);
        let sum: u64 = quantized.iter().sum();
        let expected: u64 = chunk.iter().map(|&b| b as u64).sum();
        assert_eq!(sum, expected, "fuzzy quantization must preserve total byte mass");

        let single = quantize_chunk_fuzzy(b"\x05");
        assert_eq!(single[0], 5);
        assert!(single[1..].iter().all(|&v| v == 0));

        let shifted = quantize_chunk_fuzzy(b"\x00\x05");
        assert_eq!(shifted[0], 0);
        assert_eq!(shifted[1], 5);

        let wrapped = quantize_chunk_fuzzy(&[7u8; N + 1]);
        assert_eq!(wrapped[0], 14, "byte index 64 must fold onto lane 0");
    }

    #[test]
    fn crypto_quantizer_binds_the_chunk_index() {
        let chunk = b"the same chunk bytes";
        let a = quantize_chunk_crypto(chunk, 0);
        let b = quantize_chunk_crypto(chunk, 1);
        assert_ne!(a, b, "chunk index must change the crypto quantization");
        assert_eq!(a, quantize_chunk_crypto(chunk, 0));
        for &v in &a {
            assert!(v < Q, "crypto quantizer value out of field range");
        }
        let empty = quantize_chunk_crypto(b"", 0);
        assert_eq!(empty[0], 0);
    }

    #[test]
    fn entropy_chunking_covers_the_input_within_bounds() {
        let empty = dynamic_entropy_chunking(&[]);
        assert_eq!(empty.len(), 1);
        assert!(empty[0].is_empty());

        let tiny: Vec<u8> = (0..MIN_CHUNK as u8).collect();
        let tiny_chunks = dynamic_entropy_chunking(&tiny);
        assert_eq!(tiny_chunks.len(), 1);
        assert_eq!(tiny_chunks[0], &tiny[..]);

        let mut seed = 0xABCD_1234u64;
        let mut data = vec![0u8; 20_000];
        for b in data.iter_mut() {
            *b = lcg(&mut seed) as u8;
        }
        let chunks = dynamic_entropy_chunking(&data);
        assert!(chunks.len() > 1, "random 20 KiB input should split");
        assert_eq!(chunks.concat(), data, "chunks must reproduce the input exactly");
        assert!(chunks.iter().all(|c| !c.is_empty()));
        assert!(chunks.iter().all(|c| c.len() <= MAX_CHUNK));
        for chunk in &chunks[..chunks.len() - 1] {
            assert!(chunk.len() >= MIN_CHUNK, "non-final chunks must respect the minimum");
        }
        assert_eq!(chunks, dynamic_entropy_chunking(&data), "chunking must be deterministic");

        let uniform = vec![0xA5u8; 5_000];
        let uniform_chunks = dynamic_entropy_chunking(&uniform);
        assert_eq!(uniform_chunks.concat(), uniform);
        assert!(uniform_chunks.iter().all(|c| c.len() <= MAX_CHUNK));
    }

    #[test]
    fn selh_hash_is_deterministic_and_input_sensitive() {
        let mut data = vec![0u8; 1_000];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i * 37 + 11) as u8;
        }
        let a = selh_hash(&data);
        let b = selh_hash(&data);
        assert_eq!(a.rigid_root, b.rigid_root, "selh_hash must be deterministic");
        assert_eq!(a.fuzzy_mask, b.fuzzy_mask, "selh_hash mask must be deterministic");

        data[123] ^= 0x01;
        let c = selh_hash(&data);
        assert_ne!(a.rigid_root, c.rigid_root, "one-bit input change must alter the rigid root");
        let differing: u32 = a
            .rigid_root
            .iter()
            .zip(c.rigid_root.iter())
            .map(|(x, y)| (x ^ y).count_ones())
            .sum();
        assert!(differing > 100, "rigid root avalanche too weak: {differing}/512 bits differ");
    }

    #[test]
    fn selh_mask_only_uses_thermometer_levels() {
        for len in [0usize, 1, 64, 65, 1_000, 4_097] {
            let data: Vec<u8> = (0..len).map(|i| (i * 13 + 7) as u8).collect();
            let masked = selh_hash(&data);
            assert_eq!(masked.rigid_root.len(), 64);
            assert_eq!(masked.fuzzy_mask.len(), 128);
            for &byte in &masked.fuzzy_mask {
                assert!(
                    THERMOMETER_LUT.contains(&byte),
                    "mask byte {byte:#04x} is not a thermometer level"
                );
            }
            assert_eq!(selh_hash(&data).fuzzy_mask, masked.fuzzy_mask);
        }
    }

    #[test]
    fn permutation_has_full_diffusion() {
        // Single-bit input differences must reach the 400..=620 band of the
        // 1024-bit state after 12 rounds (observed mean ~511 over 1500 samples).
        // Full bit avalanche arrives at round 4, so the shipped round count keeps
        // a 3x margin on this mixing layer.
        let mut seed: u64 = 0xC0FF_EE00_1234_5678;
        let mut total = 0u64;
        for bit in 0..1024usize {
            let mut base = [0u64; 16];
            for word in base.iter_mut() {
                *word = lcg(&mut seed);
            }
            let mut flipped = base;
            flipped[bit / 64] ^= 1u64 << (bit % 64);
            let mut a = HardenedLatticeSponge::new();
            a.state = base;
            let mut b = HardenedLatticeSponge::new();
            b.state = flipped;
            a.permute();
            b.permute();
            let differing_bits: u32 = a
                .state
                .iter()
                .zip(b.state.iter())
                .map(|(x, y)| (x ^ y).count_ones())
                .sum();
            total += u64::from(differing_bits);
            assert!(
                (400..=620).contains(&differing_bits),
                "bit {bit}: single-bit flip reached only {differing_bits}/1024 state bits"
            );
        }
        let mean = total / 1024;
        assert!((495..=525).contains(&mean), "mean diffusion {mean}/1024 is off target");
    }

    #[test]
    fn one_path_argument_is_required() {
        assert_eq!(
            single_target_path(&[OsString::from("a b.bin")]).unwrap(),
            PathBuf::from("a b.bin")
        );
        let err = single_target_path(&[OsString::from("a.bin"), OsString::from("b.bin")])
            .unwrap_err();
        assert!(err.contains("exactly one"), "{err}");
        assert_eq!(
            single_target_path(&[OsString::from("--"), OsString::from("-x")]).unwrap(),
            PathBuf::from("-x")
        );
        assert!(single_target_path(&[]).is_err());
    }
}