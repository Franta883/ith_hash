use std::env;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

const BASE64_CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const MAX_SIGNATURE_LEN: usize = 64;
const STREAM_BUF_SIZE: usize = 64 * 1024;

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
    use std::fmt::Write;
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        let code = ch as u32;
        if (0x00..=0x1F).contains(&code) || (0x7F..=0x9F).contains(&code) {
            let _ = write!(&mut out, "\\x{:02x}", code);
        } else if matches!(
            code,
            0x061C | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x206F | 0xFEFF
        ) {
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

const fn generate_gear_matrix() -> [u64; 256] {
    let mut matrix = [0u64; 256];
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut i = 0;
    while i < 256 {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        matrix[i] = z;
        i += 1;
    }
    matrix
}

const GEAR_MATRIX: [u64; 256] = generate_gear_matrix();

struct ChunkState {
    fnv_hash: u32,
    counts: [u64; 256],
    len: u64,
}

impl ChunkState {
    fn new() -> Self {
        Self {
            fnv_hash: 2_166_136_261u32,
            counts: [0u64; 256],
            len: 0,
        }
    }

    #[inline]
    fn update(&mut self, byte: u8) {
        self.fnv_hash ^= byte as u32;
        self.fnv_hash = self.fnv_hash.wrapping_mul(16_777_619);
        self.counts[byte as usize] += 1;
        self.len += 1;
    }

    fn reset(&mut self) {
        self.fnv_hash = 2_166_136_261u32;
        self.counts = [0u64; 256];
        self.len = 0;
    }

            fn finalize_base64_char(&self) -> char {
        let mut h = self.fnv_hash;
        h ^= h >> 16;
        h = h.wrapping_mul(0x85eb_ca6b);
        h ^= h >> 13;
        h = h.wrapping_mul(0xc2b2_ae35);
        h ^= h >> 16;

        let folded = (h ^ (h >> 6) ^ (h >> 12) ^ (h >> 18) ^ (h >> 24)) & 0x3F;
        BASE64_CHARS[folded as usize] as char
    }

        fn finalize_entropy_char(&self) -> char {
        if self.len == 0 {
            return '0';
        }
        let total = self.len as f64;
        let mut entropy = 0.0;
        for &count in &self.counts {
            if count > 0 {
                let p = count as f64 / total;
                entropy -= p * p.log2();
            }
        }
        let scaled = (entropy * 1.875).round() as u32;
        let clamped = scaled.min(15);
        std::char::from_digit(clamped, 16).unwrap_or('0')
    }
}

pub fn get_ctps_fuzzy_hash<P: AsRef<Path>>(file_path: P) -> io::Result<String> {
    let mut file = open_regular_file_no_follow(file_path.as_ref())?;
    let file_size = file.metadata()?.len();

    if file_size == 0 {
        return Ok("4:A:A:0:0".to_string());
    }

    let mut b: u64 = 4;
    while b * (MAX_SIGNATURE_LEN as u64) < file_size && b < 4_194_304 {
        b *= 2;
    }
    let b2 = b * 2;

    let shift_b = 64 - b.trailing_zeros();
    let mask_b = b - 1;
    let shift_2b = 64 - b2.trailing_zeros();
    let mask_2b = b2 - 1;

    let mut sig_b = String::with_capacity(MAX_SIGNATURE_LEN);
    let mut sig_2b = String::with_capacity(MAX_SIGNATURE_LEN);
    let mut ent_b = String::with_capacity(MAX_SIGNATURE_LEN);
    let mut ent_2b = String::with_capacity(MAX_SIGNATURE_LEN);

    let mut state_b = ChunkState::new();
    let mut state_2b = ChunkState::new();
    let mut rolling_hash = 0u64;

    let mut buf = [0u8; STREAM_BUF_SIZE];

    loop {
        let bytes_read = file.read(&mut buf)?;
        if bytes_read == 0 {
            break;
        }

        for &byte in &buf[..bytes_read] {
            rolling_hash = (rolling_hash << 1).wrapping_add(GEAR_MATRIX[byte as usize]);
            state_b.update(byte);
            state_2b.update(byte);

            if (rolling_hash >> shift_b) == mask_b
                && state_b.len >= b / 2
                && sig_b.len() < MAX_SIGNATURE_LEN - 1
            {
                sig_b.push(state_b.finalize_base64_char());
                ent_b.push(state_b.finalize_entropy_char());
                state_b.reset();
            }

            if (rolling_hash >> shift_2b) == mask_2b
                && state_2b.len >= b2 / 2
                && sig_2b.len() < MAX_SIGNATURE_LEN - 1
            {
                sig_2b.push(state_2b.finalize_base64_char());
                ent_2b.push(state_2b.finalize_entropy_char());
                state_2b.reset();
            }
        }
    }

    if state_b.len > 0 && sig_b.len() < MAX_SIGNATURE_LEN {
        sig_b.push(state_b.finalize_base64_char());
        ent_b.push(state_b.finalize_entropy_char());
    }
    if state_2b.len > 0 && sig_2b.len() < MAX_SIGNATURE_LEN {
        sig_2b.push(state_2b.finalize_base64_char());
        ent_2b.push(state_2b.finalize_entropy_char());
    }

    if sig_b.is_empty() {
        sig_b.push('A');
        ent_b.push('0');
    }
    if sig_2b.is_empty() {
        sig_2b.push('A');
        ent_2b.push('0');
    }

    Ok(format!("{}:{}:{}:{}:{}", b, sig_b, sig_2b, ent_b, ent_2b))
}

/// Space-optimized O(min(N, M)) Levenshtein distance capped at MAX_SIGNATURE_LEN.
fn levenshtein_distance(s1: &str, s2: &str) -> usize {
    let v1: Vec<char> = s1.chars().take(MAX_SIGNATURE_LEN).collect();
    let v2: Vec<char> = s2.chars().take(MAX_SIGNATURE_LEN).collect();
    let len1 = v1.len();
    let len2 = v2.len();

    let mut prev: Vec<usize> = (0..=len2).collect();
    let mut curr = vec![0usize; len2 + 1];

    for i in 1..=len1 {
        curr[0] = i;
        for j in 1..=len2 {
            let cost = if v1[i - 1] == v2[j - 1] { 0 } else { 1 };
            curr[j] = (prev[j] + 1)
                .min(curr[j - 1] + 1)
                .min(prev[j - 1] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[len2]
}

fn normalized_similarity(s1: &str, s2: &str) -> f64 {
    let len1 = s1.chars().take(MAX_SIGNATURE_LEN).count();
    let len2 = s2.chars().take(MAX_SIGNATURE_LEN).count();
    let max_len = len1.max(len2);
    if max_len == 0 {
        return 100.0;
    }
    let dist = levenshtein_distance(s1, s2);
    (1.0 - (dist as f64 / max_len as f64)) * 100.0
}

pub fn compare_ctps_hashes(h1: &str, h2: &str) -> f64 {
    const MAX_HASH_INPUT_LEN: usize = 4096;
    if h1.len() > MAX_HASH_INPUT_LEN || h2.len() > MAX_HASH_INPUT_LEN {
        return 0.0;
    }

    let p1: Vec<&str> = h1.split(':').collect();
    let p2: Vec<&str> = h2.split(':').collect();
    if p1.len() < 4 || p2.len() < 4 {
        return 0.0;
    }

    let b1: u64 = match p1[0].parse::<u64>() {
        Ok(val) if val >= 4 && val.is_power_of_two() => val,
        _ => return 0.0,
    };
    let b2: u64 = match p2[0].parse::<u64>() {
        Ok(val) if val >= 4 && val.is_power_of_two() => val,
        _ => return 0.0,
    };

    let (s1, s2, e1_opt, e2_opt) = if b1 == b2 {
        (p1[1], p2[1], Some(p1[3]), Some(p2[3]))
    } else if b2.checked_mul(2) == Some(b1) {
        let e2 = p2.get(4).copied();
        (p1[1], p2[2], Some(p1[3]), e2)
    } else if b1.checked_mul(2) == Some(b2) {
        let e1 = p1.get(4).copied();
        (p1[2], p2[1], e1, Some(p2[3]))
    } else {
        return 0.0;
    };

    let sig_score = normalized_similarity(s1, s2);

    if let (Some(e1), Some(e2)) = (e1_opt, e2_opt) {
        if !e1.is_empty() && !e2.is_empty() {
            let ent_score = normalized_similarity(e1, e2);
            return (sig_score * 0.8) + (ent_score * 0.2);
        }
    }

    sig_score
}

/// Entry point shared by the standalone `ith_fuzzy` binary and `ith_hash /fuzzy`.
pub fn run_mode(args: &[OsString]) {
    // `env::args()` panics on non-UTF-8 arguments; hash paths must tolerate them.
    let raw_args: Vec<OsString> = args.iter().skip(1).cloned().collect();
    if raw_args.is_empty() {
        println!("--- ITH-Fuzzy: CTPS Fuzzy Hashing Tool ---");
        println!("Generation:  ith_fuzzy <file_path>");
        println!("Comparison:  ith_fuzzy /compare <hash_1> <hash_2>");
        return;
    }

    let is_compare = raw_args[0]
        .to_str()
        .is_some_and(|s| s == "/compare" || s == "--compare");
    if is_compare {
        if raw_args.len() < 3 {
            eprintln!(
                "{}Error: Two target hashes are required for comparison.{}",
                COLOR_RED, COLOR_RESET
            );
            std::process::exit(1);
        }
        let (Some(h1), Some(h2)) = (raw_args[1].to_str(), raw_args[2].to_str()) else {
            eprintln!(
                "{}Error: Hash arguments must be valid UTF-8.{}",
                COLOR_RED, COLOR_RESET
            );
            std::process::exit(1);
        };
        let score = compare_ctps_hashes(h1, h2);
        if score > 50.0 {
            println!(
                "{}Similarity Score: {:.2}% [MATCH]{}",
                COLOR_GREEN, score, COLOR_RESET
            );
        } else {
            println!(
                "{}Similarity Score: {:.2}% [MISMATCH]{}",
                COLOR_RED, score, COLOR_RESET
            );
        }
        return;
    }

    let mut raw_path = OsString::new();
    for (i, part) in raw_args.iter().enumerate() {
        if i > 0 {
            raw_path.push(" ");
        }
        raw_path.push(part);
    }
    let file_path: PathBuf = match raw_path.to_str() {
        Some(s) => PathBuf::from(s.trim_matches('"')),
        None => PathBuf::from(&raw_path),
    };

    match get_ctps_fuzzy_hash(&file_path) {
        Ok(hash) => println!("{}", hash),
        Err(e) => {
            eprintln!(
                "{}Error reading target file '{}': {}{}",
                COLOR_RED,
                sanitize_path(&file_path),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gear_matrix_is_complete_and_collision_free() {
        assert_eq!(GEAR_MATRIX.len(), 256);
        let generated = generate_gear_matrix();
        assert_eq!(generated, GEAR_MATRIX, "const table must match the generator");
        assert!(generated.iter().any(|&v| v != 0), "all-zero gear table would weaken the rolling hash");
        let mut seen = std::collections::HashSet::new();
        for value in generated {
            assert!(seen.insert(value), "duplicate gear-table entry {value:#018x}");
        }
    }

    #[test]
    fn base64_alphabet_is_a_bijection() {
        assert_eq!(BASE64_CHARS.len(), 64);
        let mut seen = std::collections::HashSet::new();
        for ch in BASE64_CHARS {
            assert!(seen.insert(ch), "duplicate base64 character {ch:?}");
        }
    }

    #[test]
    fn chunk_state_reset_restores_the_initial_state() {
        let mut state = ChunkState::new();
        for &byte in b"abc" {
            state.update(byte);
        }
        state.reset();
        assert_eq!(state.len, 0);
        assert_eq!(state.finalize_entropy_char(), '0');
        assert_eq!(state.finalize_base64_char(), ChunkState::new().finalize_base64_char());
    }

    #[test]
    fn chunk_state_is_order_sensitive_but_deterministic() {
        let mut a = ChunkState::new();
        for &byte in b"abcdef" {
            a.update(byte);
        }
        let mut b = ChunkState::new();
        for &byte in b"abc" {
            b.update(byte);
        }
        for &byte in b"def" {
            b.update(byte);
        }
        let mut c = ChunkState::new();
        for &byte in b"abdcef" {
            c.update(byte);
        }
        assert_eq!(a.finalize_base64_char(), b.finalize_base64_char(), "streaming updates must match");
        assert_ne!(a.finalize_base64_char(), c.finalize_base64_char());
        assert!(BASE64_CHARS.contains(&(a.finalize_base64_char() as u8)));
    }

    #[test]
    fn entropy_char_is_bounded_and_monotone_in_alphabet_size() {
        let mut unary = ChunkState::new();
        for _ in 0..1024 {
            unary.update(0xA5);
        }
        assert_eq!(unary.finalize_entropy_char(), '0');

        let mut binary = ChunkState::new();
        for i in 0..1024 {
            binary.update(if i % 2 == 0 { 0x00 } else { 0xFF });
        }
        assert_eq!(binary.finalize_entropy_char(), '2');

        let mut full = ChunkState::new();
        for b in 0..=255u8 {
            for _ in 0..4 {
                full.update(b);
            }
        }
        assert_eq!(full.finalize_entropy_char(), 'f');
    }

    #[test]
    fn levenshtein_matches_known_distances() {
        assert_eq!(levenshtein_distance("", ""), 0);
        assert_eq!(levenshtein_distance("", "abc"), 3);
        assert_eq!(levenshtein_distance("abc", ""), 3);
        assert_eq!(levenshtein_distance("abc", "abc"), 0);
        assert_eq!(levenshtein_distance("kitten", "sitting"), 3);
        assert_eq!(levenshtein_distance("flaw", "lawn"), 2);
        assert_eq!(levenshtein_distance("gumbo", "gambol"), 2);
        assert_eq!(levenshtein_distance("a", "b"), 1);
        assert_eq!(levenshtein_distance("\u{4e2d}\u{6587}", "\u{4e2d}\u{6587}"), 0);
        assert_eq!(levenshtein_distance("\u{4e2d}", "\u{6587}"), 1, "distance counts characters, not bytes");
    }

    #[test]
    fn levenshtein_is_symmetric_and_bounded() {
        let samples = [
            ("", ""),
            ("abc", "abcd"),
            ("kitten", "sitting"),
            ("AAAA", "BBBB"),
            ("aA0f", "aA0F"),
        ];
        for (x, y) in samples {
            let d = levenshtein_distance(x, y);
            assert_eq!(d, levenshtein_distance(y, x), "distance must be symmetric for {x:?}/{y:?}");
            assert!(d <= x.chars().count().max(y.chars().count()));
        }
    }

    #[test]
    fn levenshtein_ignores_input_beyond_the_signature_cap() {
        let a = "A".repeat(MAX_SIGNATURE_LEN);
        let b = format!("{}{}", "A".repeat(MAX_SIGNATURE_LEN), "B".repeat(100));
        assert_eq!(levenshtein_distance(&a, &b), 0);
        assert_eq!(normalized_similarity(&a, &b), 100.0);
    }

    #[test]
    fn normalized_similarity_identities() {
        assert_eq!(normalized_similarity("", ""), 100.0);
        assert_eq!(normalized_similarity("abc", "abc"), 100.0);
        assert_eq!(normalized_similarity("", "abc"), 0.0);
        let s = normalized_similarity("kitten", "sitting");
        assert!((s - (1.0 - 3.0 / 7.0) * 100.0).abs() < 1e-9, "unexpected score {s}");
        assert_eq!(normalized_similarity("abc", "xyz"), 0.0);
        assert!((normalized_similarity("abcd", "abce") - 75.0).abs() < 1e-9);
        assert!((normalized_similarity("abce", "abcd") - 75.0).abs() < 1e-9);
    }

    #[test]
    fn compare_identical_hashes_scores_full_marks() {
        let h = "4096:QUJDREVGR0g:QUJDREVGR0g:0123456789:0123456789";
        assert_eq!(compare_ctps_hashes(h, h), 100.0);
    }

    #[test]
    fn compare_weights_signature_and_entropy() {
        let pairs = [
            ("000000", "000fff"),
            ("0f0f0f", "fffff"),
            ("0123456789", "0123456789"),
            ("AAAA", "BBBB"),
        ];
        for (e1, e2) in pairs {
            let a = format!("4096:ABCDEF:ABCDEF:{e1}:{e2}");
            let b = format!("4096:ABCDEF:ABCDEF:{e2}:{e1}");
            let expected = (normalized_similarity("ABCDEF", "ABCDEF") * 0.8)
                + (normalized_similarity(e1, e2) * 0.2);
            let score = compare_ctps_hashes(&a, &b);
            assert!((score - expected).abs() < 1e-9, "composite score must be 0.8*sig + 0.2*ent ({e1}/{e2})");
            assert!((80.0..=100.0).contains(&score), "identical signatures bound the score to [80, 100]");
        }
    }

    #[test]
    fn compare_scales_across_adjacent_resolutions() {
        let fine = "8192:CCCCDDDD:EEEE:0123:0123";
        let coarse = "4096:AAAABBBB:CCCCDDDD:FFFF:0123";
        assert_eq!(
            compare_ctps_hashes(fine, coarse),
            100.0,
            "b=8192 sig_b must line up with b=4096 sig_2b and matching entropy tails"
        );
        assert_eq!(compare_ctps_hashes(coarse, fine), 100.0, "comparison must be symmetric across resolutions");
    }

    #[test]
    fn compare_rejects_malformed_and_out_of_range_inputs() {
        assert_eq!(compare_ctps_hashes("", ""), 0.0);
        assert_eq!(compare_ctps_hashes("4096:a:b", "4096:a:b:c"), 0.0);
        assert_eq!(compare_ctps_hashes("4096:a:b:c", "4096:a:b"), 0.0);
        assert_eq!(compare_ctps_hashes("3:a:b:c", "3:a:b:c"), 0.0, "b must be at least 4");
        assert_eq!(compare_ctps_hashes("6:a:b:c", "6:a:b:c"), 0.0, "b must be a power of two");
        assert_eq!(compare_ctps_hashes("x:a:b:c", "4:a:b:c"), 0.0);
        assert_eq!(compare_ctps_hashes("4:a:b:c", "16:a:b:c"), 0.0, "only adjacent resolutions combine");
        let huge = format!("4:{}:b:c", "a".repeat(5000));
        assert_eq!(compare_ctps_hashes(&huge, &huge), 0.0, "oversized input must be rejected");
    }

    #[test]
    fn compare_falls_back_to_signature_score_without_entropy() {
        let a = "4096:ABCD:ABCD:";
        let b = "4096:ABCE:ABCE:";
        assert!((compare_ctps_hashes(a, b) - 75.0).abs() < 1e-9);
    }
}