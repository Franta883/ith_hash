use std::env;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

const STATE_WORDS: usize = 25;
const CHUNK_SIZE_1MB: usize = 1_048_576;
const MAX_WORKER_THREADS: usize = 32;

const DOMAIN_LEAF: u8 = 0x00;
const DOMAIN_INTERNAL_PAIR: u8 = 0x01;
const DOMAIN_INTERNAL_ODD: u8 = 0x02;
const DOMAIN_ROOT_FINAL: u8 = 0x03;

const COLOR_RESET: &str = "\x1b[0m";
const COLOR_GREEN: &str = "\x1b[32m";
const COLOR_RED: &str = "\x1b[31m";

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

fn sanitize_path(path: &Path) -> String {
    sanitize_display(&path.to_string_lossy())
}

fn open_regular_file_no_follow(file_path: &Path) -> io::Result<File> {
    let sym_meta = fs::symlink_metadata(file_path)?;
    if sym_meta.file_type().is_symlink() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "Refusing to follow symlink",
        ));
    }
    if !sym_meta.file_type().is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "Target is not a regular file",
        ));
    }

    let mut opts = fs::OpenOptions::new();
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
                ErrorKind::InvalidInput,
                "Refusing to follow reparse point / symlink",
            ));
        }
    }
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "Target descriptor is not a regular file",
        ));
    }
    Ok(file)
}

#[derive(Clone, Copy, Debug)]
pub struct SpongeConfig {
    pub capacity_bits: usize,
    pub rate_words: usize,
    pub block_size_bytes: usize,
}

impl SpongeConfig {
        pub fn standard() -> Self {
        Self {
            capacity_bits: 1024,
            rate_words: 9,
            block_size_bytes: 72,
        }
    }

        pub fn boosted() -> Self {
        Self {
            capacity_bits: 1536,
            rate_words: 1,
            block_size_bytes: 8,
        }
    }
}

const RHO_CONSTANTS: [u32; 25] = [
    0,  1,  62, 28, 27,
    36, 44, 6,  55, 20,
    3,  10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2,  61, 56, 14,
];

fn permute_state(state: &mut [u64; STATE_WORDS]) {
    for round in 1..=24u32 {
        let mut c_parity = [0u64; 5];
        for i in 0..5 {
            c_parity[i] = state[i] ^ state[i + 5] ^ state[i + 10] ^ state[i + 15] ^ state[i + 20];
        }
        for i in 0..5 {
            let m_mix = c_parity[(i + 4) % 5] ^ c_parity[(i + 1) % 5].rotate_left(1);
            for j in 0..5 {
                state[i + j * 5] ^= m_mix;
            }
        }

        let mut advanced_state = [0u64; STATE_WORDS];
        for i in 0..STATE_WORDS {
            let x = i % 5;
            let y = i / 5;
            let new_x = y;
            let new_y = (2 * x + 3 * y) % 5;
            let target_index = new_x + 5 * new_y;
            advanced_state[target_index] = state[i].rotate_left(RHO_CONSTANTS[i]);
        }
        *state = advanced_state;

        let mut chi_state = [0u64; STATE_WORDS];
        for i in 0..STATE_WORDS {
            let s1 = state[(i + 1) % STATE_WORDS];
            let s2 = state[(i + 2) % STATE_WORDS];
            chi_state[i] = state[i] ^ ((!s1) & s2);
        }
        *state = chi_state;

        let r = round as u64;
        let base_constant = 0x9e3779b97f4a7c15u64.rotate_left(round) ^ (r << 48) ^ (!r);
        for i in 0..STATE_WORDS {
            let unique_word_salt = (i as u64)
                .wrapping_mul(0xbf58476d1ce4e5b9u64)
                .rotate_left(i as u32);
            state[i] ^= base_constant ^ unique_word_salt;
        }
    }
}

fn absorb_block(state: &mut [u64; STATE_WORDS], block: &[u8], rate_words: usize) {
    for i in 0..rate_words {
        let start = i * 8;
        let mut word_bytes = [0u8; 8];
        word_bytes.copy_from_slice(&block[start..start + 8]);
        state[i] ^= u64::from_le_bytes(word_bytes);
    }
    permute_state(state);
}

const MAX_BLOCK_BYTES: usize = 72;

const MIN_CAPACITY_BITS: usize = 1024;
const MAX_RATE_WORDS: usize = STATE_WORDS - MIN_CAPACITY_BITS / 64;

fn hash_with_domain(prefix: u8, payload: &[u8], config: SpongeConfig) -> [u8; 32] {
    let mut state: [u64; STATE_WORDS] = [0; STATE_WORDS];
    debug_assert!(
        config.capacity_bits >= MIN_CAPACITY_BITS,
        "SpongeConfig capacity is below the {MIN_CAPACITY_BITS}-bit floor"
    );
    let block_size = config.block_size_bytes.clamp(8, MAX_BLOCK_BYTES);
    let rate_words = config
        .rate_words
        .min(block_size / 8)
        .min(MAX_RATE_WORDS);

    let mut data_idx = 0;
    let mut is_first_block = true;

    loop {
        let mut block_data = [0u8; MAX_BLOCK_BYTES];
        let mut b_len = 0;

        if is_first_block {
            block_data[0] = prefix;
            b_len += 1;
            is_first_block = false;
        }

        while b_len < block_size && data_idx < payload.len() {
            block_data[b_len] = payload[data_idx];
            b_len += 1;
            data_idx += 1;
        }

        if b_len == block_size {
            absorb_block(&mut state, &block_data[..block_size], rate_words);
        } else {
            block_data[b_len] |= 0x01;

            if b_len < block_size - 1 {
                block_data[block_size - 1] |= 0x80;
                absorb_block(&mut state, &block_data[..block_size], rate_words);
            } else {
                absorb_block(&mut state, &block_data[..block_size], rate_words);
                let mut final_block = [0u8; MAX_BLOCK_BYTES];
                final_block[block_size - 1] |= 0x80;
                absorb_block(&mut state, &final_block[..block_size], rate_words);
            }
            break;
        }
    }

    let mut out = [0u8; 32];
    let mut bytes_squeezed = 0;

    while bytes_squeezed < 32 {
        for i in 0..rate_words {
            if bytes_squeezed >= 32 {
                break;
            }
            let word_bytes = state[i].to_le_bytes();
            let copy_len = std::cmp::min(8, 32 - bytes_squeezed);
            out[bytes_squeezed..bytes_squeezed + copy_len].copy_from_slice(&word_bytes[..copy_len]);
            bytes_squeezed += copy_len;
        }
        if bytes_squeezed < 32 {
            permute_state(&mut state);
        }
    }

    out
}

fn hash_internal_node(
    data1: &[u8; 32],
    data2: &[u8; 32],
    config: SpongeConfig,
) -> [u8; 32] {
    let mut combined = [0u8; 64];
    combined[..32].copy_from_slice(data1);
    combined[32..64].copy_from_slice(data2);
    hash_with_domain(DOMAIN_INTERNAL_PAIR, &combined, config)
}

fn hash_odd_node(data: &[u8; 32], config: SpongeConfig) -> [u8; 32] {
    hash_with_domain(DOMAIN_INTERNAL_ODD, data, config)
}

fn hash_leaf_chunk(data: &[u8], config: SpongeConfig) -> [u8; 32] {
    hash_with_domain(DOMAIN_LEAF, data, config)
}

fn finalize_root_hash(
    tree_root: &[u8; 32],
    file_size: u64,
    total_chunks: u64,
    config: SpongeConfig,
) -> [u8; 32] {
    let mut payload = [0u8; 48];
    payload[..32].copy_from_slice(tree_root);
    payload[32..40].copy_from_slice(&file_size.to_le_bytes());
    payload[40..48].copy_from_slice(&total_chunks.to_le_bytes());
    hash_with_domain(DOMAIN_ROOT_FINAL, &payload, config)
}

fn read_chunk_exact(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    let mut total_read = 0;
    while total_read < buf.len() {
        let pos = offset.checked_add(total_read as u64).ok_or_else(|| {
            io::Error::new(ErrorKind::InvalidInput, "chunk offset overflowed u64")
        })?;

        #[cfg(unix)]
        let read = {
            use std::os::unix::fs::FileExt;
            file.read_at(&mut buf[total_read..], pos)
        };
        #[cfg(windows)]
        let read = {
            use std::os::windows::fs::FileExt;
            file.seek_read(&mut buf[total_read..], pos)
        };
        #[cfg(not(any(unix, windows)))]
        let read = {
            use std::io::{Read, Seek, SeekFrom};
            let mut f = file;
            f.seek(SeekFrom::Start(pos))
                .and_then(|_| Read::read(&mut f, &mut buf[total_read..]))
        };

        match read {
            Ok(0) => {
                return Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "unexpected EOF while reading file chunk",
                ));
            }
            Ok(n) => total_read += n,
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub fn compute_merkle_tree_root<P: AsRef<Path>>(
    file_path: P,
    config: SpongeConfig,
) -> io::Result<String> {
    let file = open_regular_file_no_follow(file_path.as_ref())?;
    let file_size: u64 = file.metadata()?.len();

    if file_size == 0 {
        let empty_leaf = hash_leaf_chunk(&[], config);
        let root_bytes = finalize_root_hash(&empty_leaf, 0, 0, config);
        return Ok(root_bytes.iter().map(|b| format!("{:02x}", b)).collect());
    }

    let total_chunks: u64 = file_size.div_ceil(CHUNK_SIZE_1MB as u64);
    let num_chunks_usize = usize::try_from(total_chunks).map_err(|_| {
        io::Error::new(
            ErrorKind::InvalidInput,
            "file chunk count exceeds platform addressable memory",
        )
    })?;

    let mut leaves_vec: Vec<[u8; 32]> = Vec::new();
    leaves_vec.try_reserve_exact(num_chunks_usize).map_err(|_| {
        io::Error::new(
            ErrorKind::Other,
            "insufficient memory for Merkle leaf table",
        )
    })?;
    leaves_vec.resize(num_chunks_usize, [0u8; 32]);
    let leaves = Arc::new(Mutex::new(leaves_vec));
    let file_arc = Arc::new(file);
    let next_chunk = Arc::new(AtomicU64::new(0));
    let abort_flag = Arc::new(AtomicBool::new(false));

    let available_cores = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, MAX_WORKER_THREADS);
    let worker_count = std::cmp::min(available_cores, num_chunks_usize);

    let mut workers = Vec::with_capacity(worker_count);

    for _ in 0..worker_count {
        let file_clone = Arc::clone(&file_arc);
        let leaves_clone = Arc::clone(&leaves);
        let next_chunk_clone = Arc::clone(&next_chunk);
        let abort_clone = Arc::clone(&abort_flag);

        let handle = thread::spawn(move || -> io::Result<()> {
            let mut local_buf = vec![0u8; CHUNK_SIZE_1MB];

            loop {
                if abort_clone.load(Ordering::Relaxed) {
                    return Ok(());
                }

                let chunk_idx = next_chunk_clone.fetch_add(1, Ordering::Relaxed);
                if chunk_idx >= total_chunks {
                    break;
                }

                let offset = chunk_idx * (CHUNK_SIZE_1MB as u64);
                let expected_bytes =
                    std::cmp::min(CHUNK_SIZE_1MB as u64, file_size - offset) as usize;

                if let Err(e) =
                    read_chunk_exact(&file_clone, offset, &mut local_buf[..expected_bytes])
                {
                    abort_clone.store(true, Ordering::Relaxed);
                    return Err(e);
                }

                let chunk_hash = hash_leaf_chunk(&local_buf[..expected_bytes], config);
                let mut l = leaves_clone
                    .lock()
                    .map_err(|_| io::Error::new(ErrorKind::Other, "leaves mutex poisoned"))?;
                l[chunk_idx as usize] = chunk_hash;
            }

            Ok(())
        });
        workers.push(handle);
    }

    let mut first_io_error: Option<io::Error> = None;
    for worker in workers {
        match worker.join() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                if first_io_error.is_none() {
                    first_io_error = Some(e);
                }
            }
            Err(_) => {
                if first_io_error.is_none() {
                    first_io_error = Some(io::Error::new(
                        ErrorKind::Other,
                        "worker thread panicked during Merkle leaf calculation",
                    ));
                }
            }
        }
    }

    if let Some(err) = first_io_error {
        return Err(err);
    }

    let mut current_level = Arc::try_unwrap(leaves)
        .map_err(|_| io::Error::new(ErrorKind::Other, "worker threads still hold Arc reference"))?
        .into_inner()
        .map_err(|_| io::Error::new(ErrorKind::Other, "leaves mutex poisoned"))?;

    while current_level.len() > 1 {
        let mut next_level = Vec::with_capacity(current_level.len().div_ceil(2));
        let mut i = 0;

        while i < current_level.len() {
            if i + 1 < current_level.len() {
                let node_hash =
                    hash_internal_node(&current_level[i], &current_level[i + 1], config);
                next_level.push(node_hash);
            } else {
                let node_hash = hash_odd_node(&current_level[i], config);
                next_level.push(node_hash);
            }
            i += 2;
        }
        current_level = next_level;
    }

    let root_bytes = finalize_root_hash(&current_level[0], file_size, total_chunks, config);
    Ok(root_bytes.iter().map(|b| format!("{:02x}", b)).collect())
}

/// Entry point shared by the standalone `ith_tree` binary and `ith_hash /tree`.
pub fn run_mode(args: &[OsString]) {
    // `env::args()` panics on non-UTF-8 arguments; hash paths must tolerate them.
    let raw_args: Vec<OsString> = args.iter().skip(1).cloned().collect();
    if raw_args.is_empty() {
        println!("--- ITH-Tree: Parallel Merkle Tree Engine ---");
        println!("Usage:  ith_tree [/boostc] <file_path>");
        println!("Flags:");
        println!("  /boostc   Boost sponge capacity (c) from 1024 bits to 1536 bits (rate = 64 bits)");
        return;
    }

    let mut boost_c = false;
    let mut end_of_flags = false;
    let mut path_parts: Vec<OsString> = Vec::new();

    for arg in raw_args {
        if !end_of_flags
            && let Some(s) = arg.to_str()
        {
            if s == "--" {
                end_of_flags = true;
                continue;
            }
            if s.eq_ignore_ascii_case("/boostc") {
                boost_c = true;
                continue;
            }
        }
        path_parts.push(arg);
    }

    let file_path = match single_target_path(&path_parts) {
        Ok(path) => path,
        Err(msg) => {
            eprintln!("{}Error: {}{}", COLOR_RED, msg, COLOR_RESET);
            std::process::exit(1);
        }
    };

    if !file_path.exists() {
        eprintln!(
            "{}Error: file not found: {}{}",
            COLOR_RED,
            sanitize_path(&file_path),
            COLOR_RESET
        );
        std::process::exit(1);
    }

    let config = if boost_c {
        eprintln!(
            "{}[Mode: Boosted Capacity | c = 1536 bits, r = 64 bits]{}",
            COLOR_GREEN, COLOR_RESET
        );
        SpongeConfig::boosted()
    } else {
        SpongeConfig::standard()
    };

    match compute_merkle_tree_root(&file_path, config) {
        Ok(root_hash) => println!("{}", root_hash),
        Err(e) => {
            eprintln!(
                "{}Error processing Merkle tree: {}{}",
                COLOR_RED,
                sanitize_display(&e.to_string()),
                COLOR_RESET
            );
            std::process::exit(1);
        }
    }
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
/// named (`ith_tree a b` must never become `a b`), so any extra positional is an
/// error and the message shows the quoted form the caller probably intended.
fn single_target_path(args: &[OsString]) -> Result<PathBuf, String> {
    let args = match args.first().and_then(|a| a.to_str()) {
        Some("--") => &args[1..],
        _ => args,
    };
    let Some(first) = args.first() else {
        return Err("no file path provided. Usage: ith_tree [/boostc] [--] <file_path>".to_string());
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
            sanitize_path(Path::new(&joined))
        ));
    }
    Ok(PathBuf::from(first))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PERMUTED_ZERO_STATE: &str = "5c546ebb749f6c27a324e8aca21b9ed1078e00d122526817392d26968a4aa0f55f6d59ccfe529ad1cd4fbf0d3437179d9495b4d78dec47a8c29823311fb59ceba3eab449ad05c5ba15d310ec69ac80b5c2196a1f381eca870f9a4e3a9594d171c743b013ebb531c1313cb8ac946ee5ff84b29238ee00ea4bca7f0bbc332275a9682e70f24e49d7a4f083f4430e933c6b055252fddaced9a968012368eff368b80d05d3138899432406bfb28f369549bb90950946963e4f7ec212578801e5dc4f77eabd4eafde5f0f";

    // Cross-checked against an independent Python model of this permutation and sponge.
    const LEAF_ABC: &str = "8a305adce097e671f6a949c4cbb0578c076eeee70cb6f1fa2b1969c9f7233f33";
    const PAIR_0_64: &str = "ac6dd48b64ab3824f98b2aa6dc65413cb987576aaf4f46639f15e8ca5e09f4fe";
    const ODD_0_32: &str = "5236d3e7836fef6b9a3bc9bac9537a7ba4925fba6c0de6205349177454a78b7b";
    const BOOSTED_ABC: &str = "ff2db65317ea3ff9728ee802b869919ebf4a295d68620c37b94e335aad173ca8";

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }
    #[test]
    fn permutation_matches_reference_model() {
        let mut zero = [0u64; STATE_WORDS];
        permute_state(&mut zero);
        let got: String = zero.iter().flat_map(|w| w.to_le_bytes()).map(|b| format!("{:02x}", b)).collect();
        assert_eq!(got, PERMUTED_ZERO_STATE, "tree permutation diverges from the reference model");
    }

    #[test]
    fn permutation_has_full_diffusion() {
        // Single-bit input differences must reach the 650..=950 band of the
        // 1600-bit state after 24 rounds (observed mean ~797 over 1500 samples).
        // The flat 25-cycle chi couples every lane, so this guard pins that it
        // remains a permutation-grade mixing layer rather than a linear shuffle.
        let mut lcg: u64 = 0x0F1E_2D3C_4B5A_6978;
        let mut next = || {
            lcg = lcg
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            lcg
        };
        let mut total = 0u64;
        for bit in 0..1600usize {
            let mut base = [0u64; STATE_WORDS];
            for lane in base.iter_mut() {
                *lane = next();
            }
            let mut flipped = base;
            flipped[bit / 64] ^= 1u64 << (bit % 64);
            permute_state(&mut base);
            permute_state(&mut flipped);
            let differing_bits: u32 = base
                .iter()
                .zip(flipped.iter())
                .map(|(a, b)| (a ^ b).count_ones())
                .sum();
            total += u64::from(differing_bits);
            assert!(
                (650..=950).contains(&differing_bits),
                "bit {bit}: single-bit flip reached only {differing_bits}/1600 state bits"
            );
        }
        let mean = total / 1600;
        assert!((780..=820).contains(&mean), "mean diffusion {mean}/1600 is off target");
    }

    #[test]
    fn domain_tagged_hashes_match_reference_model() {
        let cfg = SpongeConfig::standard();
        let pair_payload: Vec<u8> = (0u8..64).collect();
        let odd_payload: Vec<u8> = (0u8..32).collect();
        assert_eq!(hex(&hash_leaf_chunk(b"abc", cfg)), LEAF_ABC);
        assert_eq!(hex(&hash_with_domain(DOMAIN_INTERNAL_PAIR, &pair_payload, cfg)), PAIR_0_64);
        assert_eq!(hex(&hash_with_domain(DOMAIN_INTERNAL_ODD, &odd_payload, cfg)), ODD_0_32);
        assert_eq!(
            hex(&hash_with_domain(DOMAIN_LEAF, b"abc", SpongeConfig::boosted())),
            BOOSTED_ABC
        );
    }

    #[test]
    fn tree_domains_are_separated() {
        let cfg = SpongeConfig::standard();
        let payload = b"same payload for every domain";
        let mut seen = Vec::new();
        for domain in [DOMAIN_LEAF, DOMAIN_INTERNAL_PAIR, DOMAIN_INTERNAL_ODD, DOMAIN_ROOT_FINAL] {
            let digest = hash_with_domain(domain, payload, cfg);
            assert!(!seen.contains(&digest), "domain {domain:#04x} collides with an earlier domain");
            seen.push(digest);
        }
    }

    #[test]
    fn config_fields_are_clamped_to_safe_bounds() {
        let standard = SpongeConfig::standard();
        let oversized_rate = SpongeConfig {
            capacity_bits: 1024,
            rate_words: 50,
            block_size_bytes: 72,
        };
        assert_eq!(
            hash_with_domain(DOMAIN_LEAF, b"clamp", oversized_rate),
            hash_with_domain(DOMAIN_LEAF, b"clamp", standard)
        );

        let tiny_block = SpongeConfig {
            capacity_bits: 1024,
            rate_words: 9,
            block_size_bytes: 4,
        };
        assert_eq!(
            hash_with_domain(DOMAIN_LEAF, b"clamp", tiny_block),
            hash_with_domain(DOMAIN_LEAF, b"clamp", SpongeConfig::boosted())
        );
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "capacity is below the 1024-bit floor")]
    fn capacity_floor_is_enforced_in_debug_builds() {
        let weak = SpongeConfig {
            capacity_bits: 512,
            rate_words: 9,
            block_size_bytes: 72,
        };
        let _ = hash_with_domain(DOMAIN_LEAF, b"weak", weak);
    }

    #[test]
    fn one_path_argument_is_required() {
        let one = vec![OsString::from("a b.bin")];
        assert_eq!(single_target_path(&one).unwrap(), PathBuf::from("a b.bin"));

        let two = vec![OsString::from("a.bin"), OsString::from("b.bin")];
        let err = single_target_path(&two).unwrap_err();
        assert!(err.contains("exactly one"), "{err}");
        assert!(err.contains("\"a.bin b.bin\""), "{err}");

        let dashed = vec![OsString::from("--"), OsString::from("-looks-like-a-flag")];
        assert_eq!(
            single_target_path(&dashed).unwrap(),
            PathBuf::from("-looks-like-a-flag")
        );

        assert!(single_target_path(&[]).is_err());
    }

}

