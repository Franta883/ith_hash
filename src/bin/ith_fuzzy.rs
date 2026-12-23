use std::env;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

const BASE64_CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const MAX_SIGNATURE_LEN: usize = 64;
const STREAM_BUF_SIZE: usize = 64 * 1024;
const SEARCH_THRESHOLD: f64 = 50.0;
const SEARCH_MAX_DEPTH: usize = 64;
const MAX_MANIFEST_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MANIFEST_LINE: usize = 1024 * 1024;

const COLOR_RESET: &str = "\x1b[0m";
const COLOR_GREEN: &str = "\x1b[32m";
const COLOR_RED: &str = "\x1b[31m";

/// Chunker bounds. A cut needs at least `b` bytes (so 64 signature characters
/// always cover the whole file when `b` is chosen for it), and a chunk is
/// force-cut at `8 * b` bytes so runs that never trigger cannot collapse a
/// large file into a single signature character.
const MAX_CHUNK_FACTOR: u64 = 8;
/// Smallest block size accepted by the CTPS hash format.
const MIN_BLOCK_SIZE: u64 = 4;
/// Largest block size the generator will choose. Beyond 2^32 the 64-char
/// signature is exhausted even for multi-terabyte files.
const MAX_BLOCK_SIZE: u64 = 1 << 32;
/// After this many identical bytes the Gear rolling hash has converged to its
/// fixed point `-GEAR[x]`; triggers are suppressed there so constant runs are
/// bounded by the max-chunk cut instead of never cutting or cutting every step.
const CONSTANT_RUN_BYTES: u32 = 64;
/// Minimum common substring (in characters) required before two signatures are
/// considered related. Mirrors the classic fuzzy-hash short-match guard.
const MIN_COMMON_SUBSTRING: usize = 7;

// ── Verified platform open flags ────────────────────────────────────────────
// Raw O_* values differ between ABIs; they are only passed where verified.
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "riscv64",
        target_arch = "arm",
        target_arch = "aarch64"
    )
))]
const UNIX_OPEN_FLAGS: Option<i32> = {
    const O_NONBLOCK: i32 = 0o4000;
    const O_CLOEXEC: i32 = 0o2000000;
    #[cfg(any(target_arch = "arm", target_arch = "aarch64"))]
    const O_NOFOLLOW: i32 = 0o100000;
    #[cfg(not(any(target_arch = "arm", target_arch = "aarch64")))]
    const O_NOFOLLOW: i32 = 0o400000;
    Some(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
};
#[cfg(all(target_os = "macos", any(target_arch = "x86_64", target_arch = "aarch64")))]
const UNIX_OPEN_FLAGS: Option<i32> = Some(0x0100 | 0x0004 | 0x0100_0000);
#[cfg(all(target_os = "freebsd", any(target_arch = "x86_64", target_arch = "aarch64")))]
const UNIX_OPEN_FLAGS: Option<i32> = Some(0x0100 | 0x0004 | 0x0010_0000);
#[cfg(all(
    unix,
    not(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "riscv64",
            target_arch = "arm",
            target_arch = "aarch64"
        )
    )),
    not(all(target_os = "macos", any(target_arch = "x86_64", target_arch = "aarch64"))),
    not(all(target_os = "freebsd", any(target_arch = "x86_64", target_arch = "aarch64")))
))]
const UNIX_OPEN_FLAGS: Option<i32> = None;

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "riscv64",
        target_arch = "arm",
        target_arch = "aarch64"
    )
))]
const UNIX_DIR_OPEN_FLAGS: Option<i32> = {
    const O_CLOEXEC: i32 = 0o2000000;
    #[cfg(any(target_arch = "arm", target_arch = "aarch64"))]
    const O_DIRECTORY: i32 = 0o40000;
    #[cfg(not(any(target_arch = "arm", target_arch = "aarch64")))]
    const O_DIRECTORY: i32 = 0o200000;
    #[cfg(any(target_arch = "arm", target_arch = "aarch64"))]
    const O_NOFOLLOW: i32 = 0o100000;
    #[cfg(not(any(target_arch = "arm", target_arch = "aarch64")))]
    const O_NOFOLLOW: i32 = 0o400000;
    Some(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
};
#[cfg(all(target_os = "macos", any(target_arch = "x86_64", target_arch = "aarch64")))]
const UNIX_DIR_OPEN_FLAGS: Option<i32> = Some(0x0010_0000 | 0x0100 | 0x0100_0000);
#[cfg(all(target_os = "freebsd", any(target_arch = "x86_64", target_arch = "aarch64")))]
const UNIX_DIR_OPEN_FLAGS: Option<i32> = Some(0x0002_0000 | 0x0100 | 0x0010_0000);
#[cfg(all(
    unix,
    not(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "riscv64",
            target_arch = "arm",
            target_arch = "aarch64"
        )
    )),
    not(all(target_os = "macos", any(target_arch = "x86_64", target_arch = "aarch64"))),
    not(all(target_os = "freebsd", any(target_arch = "x86_64", target_arch = "aarch64")))
))]
const UNIX_DIR_OPEN_FLAGS: Option<i32> = None;

#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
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

/// Windows junctions and mount points are not always reported as symlinks by
/// `FileType::is_symlink`, but they are reparse points and must not be walked.
#[cfg(windows)]
fn is_reparse_point(file_path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    fs::symlink_metadata(file_path)
        .map(|meta| meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
        .unwrap_or(true)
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
    if let Some(flags) = UNIX_OPEN_FLAGS {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(flags);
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

/// Open a directory without following a final-component symlink / reparse
/// point, so a directory-to-symlink swap during the walk cannot redirect it.
fn open_dir_no_follow(dir_path: &Path) -> io::Result<File> {
    let sym_meta = std::fs::symlink_metadata(dir_path)?;
    if sym_meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Refusing to follow symlink",
        ));
    }
    if !sym_meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Target is not a directory",
        ));
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    if let Some(flags) = UNIX_DIR_OPEN_FLAGS {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(flags);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS);
    }
    let dir = opts.open(dir_path)?;
    let meta = dir.metadata()?;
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
    if !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Target descriptor is not a directory",
        ));
    }
    Ok(dir)
}

/// List a pinned directory's entries. On Unix the handle is enumerated through
/// `/dev/fd` or `/proc/self/fd`, so the names come from the opened directory
/// rather than a fresh path lookup. Only if neither descriptor path exists is
/// the path re-resolved, after an inode/device recheck.
fn read_dir_entries(
    dir: &File,
    logical_path: &Path,
) -> io::Result<Vec<(OsString, std::fs::FileType)>> {
    #[cfg(not(unix))]
    let _ = dir;
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = dir.as_raw_fd();
        for prefix in ["/dev/fd/", "/proc/self/fd/"] {
            let fd_path = format!("{}{}", prefix, fd);
            if let Ok(rd) = std::fs::read_dir(&fd_path) {
                let mut entries = Vec::new();
                for entry in rd {
                    let entry = entry?;
                    let Ok(file_type) = entry.file_type() else {
                        continue;
                    };
                    entries.push((entry.file_name(), file_type));
                }
                return Ok(entries);
            }
        }
        use std::os::unix::fs::MetadataExt;
        let fd_meta = dir.metadata()?;
        let path_meta = std::fs::symlink_metadata(logical_path)?;
        if fd_meta.dev() != path_meta.dev() || fd_meta.ino() != path_meta.ino() {
            return Err(invalid_input(
                "TOCTOU race detected: directory changed during traversal",
            ));
        }
    }
    let mut entries = Vec::new();
    for entry in std::fs::read_dir(logical_path)? {
        let entry = entry?;
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        entries.push((entry.file_name(), file_type));
    }
    Ok(entries)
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

        let folded = (h ^ (h >> 6) ^ (h >> 12) ^ (h >> 18) ^ (h >> 24) ^ (h >> 30)) & 0x3F;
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
    ctps_fuzzy_hash_stream(&mut file, file_size)
}

fn choose_block_size(file_size: u64) -> u64 {
    let mut b: u64 = MIN_BLOCK_SIZE;
    while b * (MAX_SIGNATURE_LEN as u64) < file_size && b < MAX_BLOCK_SIZE {
        b *= 2;
    }
    b
}

/// Stream a file of `file_size` bytes into a CTPS fuzzy hash.
///
/// Chunking is content-defined (Gear rolling hash) with three guards:
/// - a cut needs at least `b` bytes, so 64 signature characters always cover
///   the whole file for the chosen `b` (no silent tail loss);
/// - a chunk is force-cut at `MAX_CHUNK_FACTOR * b` bytes, so a region that
///   never triggers (e.g. a long constant run) cannot collapse to one chunk;
/// - triggers are ignored once 64 identical bytes have driven the Gear hash to
///   its fixed point `-GEAR[x]`, which otherwise either never fires (zero runs)
///   or fires on every byte (some other byte values at small `b`).
fn ctps_fuzzy_hash_stream<R: Read>(reader: &mut R, file_size: u64) -> io::Result<String> {
    if file_size == 0 {
        return Ok("4:A:A:0:0".to_string());
    }

    let b = choose_block_size(file_size);
    let b2 = b * 2;

    let shift_b = 64 - b.trailing_zeros();
    let mask_b = b - 1;
    let shift_2b = 64 - b2.trailing_zeros();
    let mask_2b = b2 - 1;

    let min_b = b;
    let max_b = b.saturating_mul(MAX_CHUNK_FACTOR);
    let min_2b = b2;
    let max_2b = b2.saturating_mul(MAX_CHUNK_FACTOR);

    let mut sig_b = String::with_capacity(MAX_SIGNATURE_LEN);
    let mut sig_2b = String::with_capacity(MAX_SIGNATURE_LEN);
    let mut ent_b = String::with_capacity(MAX_SIGNATURE_LEN);
    let mut ent_2b = String::with_capacity(MAX_SIGNATURE_LEN);

    let mut state_b = ChunkState::new();
    let mut state_2b = ChunkState::new();
    let mut rolling_hash = 0u64;
    let mut run_byte = 0u8;
    let mut run_len: u32 = 0;

    let mut buf = [0u8; STREAM_BUF_SIZE];

    loop {
        let bytes_read = reader.read(&mut buf)?;
        if bytes_read == 0 {
            break;
        }

        for &byte in &buf[..bytes_read] {
            rolling_hash = (rolling_hash << 1).wrapping_add(GEAR_MATRIX[byte as usize]);

            if run_len > 0 && byte == run_byte {
                run_len = run_len.saturating_add(1);
            } else {
                run_byte = byte;
                run_len = 1;
            }
            let constant_run = run_len >= CONSTANT_RUN_BYTES;

            state_b.update(byte);
            state_2b.update(byte);

            let trigger_b =
                !constant_run && (rolling_hash >> shift_b) == mask_b && state_b.len >= min_b;
            if (trigger_b || state_b.len >= max_b) && sig_b.len() < MAX_SIGNATURE_LEN - 1 {
                sig_b.push(state_b.finalize_base64_char());
                ent_b.push(state_b.finalize_entropy_char());
                state_b.reset();
            }

            let trigger_2b =
                !constant_run && (rolling_hash >> shift_2b) == mask_2b && state_2b.len >= min_2b;
            if (trigger_2b || state_2b.len >= max_2b) && sig_2b.len() < MAX_SIGNATURE_LEN - 1 {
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

/// True when `a` and `b` share a contiguous run of at least `min_len`
/// characters. Prevents unrelated signatures from scoring through incidental
/// single-character matches.
fn has_common_substring(a: &str, b: &str, min_len: usize) -> bool {
    if min_len == 0 {
        return true;
    }
    let av: Vec<char> = a.chars().take(MAX_SIGNATURE_LEN).collect();
    let bv: Vec<char> = b.chars().take(MAX_SIGNATURE_LEN).collect();
    if av.len() < min_len || bv.len() < min_len {
        return false;
    }
    av.windows(min_len)
        .any(|window| bv.windows(min_len).any(|other| other == window))
}

/// Score one signature pair. Entropy only modulates the signature score
/// (`sig * (0.8 + 0.2 * ent)`), so two unrelated high-entropy files can no
/// longer collect a 20% floor from matching entropy characters alone.
fn score_pair(s1: &str, e1: Option<&str>, s2: &str, e2: Option<&str>) -> f64 {
    let sig_score = normalized_similarity(s1, s2);
    if sig_score <= 0.0 {
        return 0.0;
    }
    let len1 = s1.chars().take(MAX_SIGNATURE_LEN).count();
    let len2 = s2.chars().take(MAX_SIGNATURE_LEN).count();
    let shorter = len1.min(len2);
    // Short signatures require a proportionally shorter shared run; long ones
    // use the classic 7-character guard.
    let guard = (shorter / 2).clamp(1, MIN_COMMON_SUBSTRING);
    if !has_common_substring(s1, s2, guard) {
        return 0.0;
    }
    match (e1, e2) {
        (Some(e1), Some(e2)) => {
            let ent_score = normalized_similarity(e1, e2);
            sig_score * (0.8 + 0.2 * (ent_score / 100.0))
        }
        _ => sig_score,
    }
}

fn entropy_segment<'a>(parts: &[&'a str], index: usize) -> Option<&'a str> {
    parts.get(index).copied().filter(|segment| !segment.is_empty())
}

pub fn compare_ctps_hashes(h1: &str, h2: &str) -> f64 {
    if !is_valid_ctps_hash(h1) || !is_valid_ctps_hash(h2) {
        return 0.0;
    }

    let p1: Vec<&str> = h1.split(':').collect();
    let p2: Vec<&str> = h2.split(':').collect();
    let b1: u64 = p1[0].parse::<u64>().unwrap_or(0);
    let b2: u64 = p2[0].parse::<u64>().unwrap_or(0);

    let e1_b = entropy_segment(&p1, 3);
    let e1_2b = entropy_segment(&p1, 4);
    let e2_b = entropy_segment(&p2, 3);
    let e2_2b = entropy_segment(&p2, 4);

    if b1 == b2 {
        // Both resolutions are available: take the better alignment instead of
        // discarding the 2b signature.
        let at_b = score_pair(p1[1], e1_b, p2[1], e2_b);
        let at_2b = score_pair(p1[2], e1_2b, p2[2], e2_2b);
        return at_b.max(at_2b);
    }
    if b2.checked_mul(2) == Some(b1) {
        // h1 is the finer resolution: its b-signature lines up with h2's
        // 2b-signature, and entropy_b with entropy_2b.
        return score_pair(p1[1], e1_b, p2[2], e2_2b);
    }
    if b1.checked_mul(2) == Some(b2) {
        return score_pair(p1[2], e1_2b, p2[1], e2_b);
    }
    0.0
}

// -- Similarity search -------------------------------------------------------

#[derive(Debug)]
struct SearchMatch {
    score: f64,
    label: String,
    hash: String,
}

#[derive(Debug, Default)]
struct SearchReport {
    scanned: usize,
    dirs: usize,
    skipped: usize,
    malformed: usize,
    matches: Vec<SearchMatch>,
    manifest: bool,
}

struct ManifestEntry {
    hash: String,
    label: String,
    line: usize,
}

fn invalid_input(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

/// A CTPS hash is `b:sig_b:sig_2b[:entropy_b[:entropy_2b]]` with a
/// power-of-two chunk size of at least four and two non-empty base64 signature
/// segments of at most 64 characters. Entropy segments are optional (3-, 4- and
/// 5-part hashes are all accepted) and, when present, must be hex.
fn is_valid_ctps_hash(hash: &str) -> bool {
    const MAX_HASH_INPUT_LEN: usize = 4096;
    if hash.is_empty() || hash.len() > MAX_HASH_INPUT_LEN {
        return false;
    }
    if hash.chars().any(char::is_whitespace) {
        return false;
    }
    let parts: Vec<&str> = hash.split(':').collect();
    if !(3..=5).contains(&parts.len()) {
        return false;
    }
    let Ok(chunk_size) = parts[0].parse::<u64>() else {
        return false;
    };
    let valid_entropy = |segment: &str| {
        segment.chars().count() <= MAX_SIGNATURE_LEN
            && segment.bytes().all(|byte| byte.is_ascii_hexdigit())
    };
    chunk_size >= 4
        && chunk_size.is_power_of_two()
        && !parts[1].is_empty()
        && !parts[2].is_empty()
        && parts[1].chars().count() <= MAX_SIGNATURE_LEN
        && parts[2].chars().count() <= MAX_SIGNATURE_LEN
        && parts[1].bytes().all(|byte| BASE64_CHARS.contains(&byte))
        && parts[2].bytes().all(|byte| BASE64_CHARS.contains(&byte))
        && parts.get(3).is_none_or(|segment| valid_entropy(segment))
        && parts.get(4).is_none_or(|tail| valid_entropy(tail))
}

/// Scan a directory recursively (or parse a manifest) and return every entry
/// whose fuzzy similarity to `target` is strictly above 50%.
fn search_fuzzy(target: &str, source: &Path) -> io::Result<SearchReport> {
    if !is_valid_ctps_hash(target) {
        return Err(invalid_input(
            "Target is not a valid CTPS fuzzy hash (expected b:sig_b:sig_2b[:entropy_b[:entropy_2b]])",
        ));
    }
    let meta = fs::symlink_metadata(source)?;
    if meta.file_type().is_symlink() {
        return Err(invalid_input("Refusing to search through a symlink"));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(invalid_input("Refusing to search through a reparse point"));
        }
    }
    if meta.is_dir() {
        search_directory(target, source)
    } else if meta.is_file() {
        search_manifest(target, source)
    } else {
        Err(invalid_input(
            "Search target must be a directory or a regular manifest file",
        ))
    }
}

fn search_directory(target: &str, root: &Path) -> io::Result<SearchReport> {
    let mut report = SearchReport::default();
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];

    while let Some((directory, depth)) = stack.pop() {
        // Pin the directory with O_NOFOLLOW|O_DIRECTORY (verified platforms) so
        // a subdirectory swapped for a symlink after enumeration is refused.
        let pinned_dir = match open_dir_no_follow(&directory) {
            Ok(dir) => dir,
            Err(err) if directory == root => return Err(err),
            Err(_) => {
                report.skipped += 1;
                continue;
            }
        };
        let entries = match read_dir_entries(&pinned_dir, &directory) {
            Ok(entries) => entries,
            Err(err) if directory == root => return Err(err),
            Err(_) => {
                report.skipped += 1;
                continue;
            }
        };
        report.dirs += 1;

        for (name, file_type) in entries {
            let path = directory.join(&name);
            #[cfg(windows)]
            if is_reparse_point(&path) {
                report.skipped += 1;
                continue;
            }

            if file_type.is_symlink() {
                report.skipped += 1;
                continue;
            }
            if file_type.is_dir() {
                if depth < SEARCH_MAX_DEPTH {
                    stack.push((path, depth + 1));
                } else {
                    report.skipped += 1;
                }
                continue;
            }
            if !file_type.is_file() {
                report.skipped += 1;
                continue;
            }

            match get_ctps_fuzzy_hash(&path) {
                Ok(hash) => {
                    report.scanned += 1;
                    let score = compare_ctps_hashes(target, &hash);
                    if score > SEARCH_THRESHOLD {
                        report.matches.push(SearchMatch {
                            score,
                            label: path.to_string_lossy().into_owned(),
                            hash,
                        });
                    }
                }
                Err(_) => report.skipped += 1,
            }
        }
    }

    sort_search_matches(&mut report.matches);
    Ok(report)
}

fn search_manifest(target: &str, manifest: &Path) -> io::Result<SearchReport> {
    let (entries, malformed) = parse_manifest(manifest)?;
    Ok(rank_manifest_entries(target, entries, malformed))
}

fn rank_manifest_entries(
    target: &str,
    entries: Vec<ManifestEntry>,
    malformed: usize,
) -> SearchReport {
    let mut report = SearchReport {
        manifest: true,
        malformed,
        ..SearchReport::default()
    };

    for entry in entries {
        report.scanned += 1;
        let score = compare_ctps_hashes(target, &entry.hash);
        if score > SEARCH_THRESHOLD {
            let label = if entry.label.is_empty() {
                format!("(manifest entry {})", entry.line)
            } else {
                entry.label
            };
            report.matches.push(SearchMatch {
                score,
                label,
                hash: entry.hash,
            });
        }
    }

    sort_search_matches(&mut report.matches);
    report
}

fn sort_search_matches(matches: &mut [SearchMatch]) {
    matches.sort_by(|left, right| {
        right
            .score
            .total_cmp(&left.score)
            .then_with(|| left.label.cmp(&right.label))
            .then_with(|| left.hash.cmp(&right.hash))
    });
}

fn parse_manifest(path: &Path) -> io::Result<(Vec<ManifestEntry>, usize)> {
    let file = open_regular_file_no_follow(path)?;
    let size = file.metadata()?.len();
    if size > MAX_MANIFEST_BYTES {
        return Err(invalid_input(format!(
            "Manifest is larger than {} MiB",
            MAX_MANIFEST_BYTES / (1024 * 1024)
        )));
    }

    let mut bytes = Vec::with_capacity(size as usize);
    file.take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(invalid_input(format!(
            "Manifest grew beyond {} MiB while reading",
            MAX_MANIFEST_BYTES / (1024 * 1024)
        )));
    }

    Ok(parse_manifest_text(&String::from_utf8_lossy(&bytes)))
}

fn parse_manifest_text(text: &str) -> (Vec<ManifestEntry>, usize) {
    let mut entries = Vec::new();
    let mut malformed = 0usize;

    for (index, raw_line) in text.lines().enumerate() {
        let line_number = index + 1;
        let line = if index == 0 {
            raw_line.trim_start_matches('\u{feff}')
        } else {
            raw_line
        };
        if line.len() > MAX_MANIFEST_LINE {
            malformed += 1;
            continue;
        }
        if is_ignorable_manifest_line(line) {
            continue;
        }
        match parse_manifest_line(line) {
            Some((hash, label)) => entries.push(ManifestEntry {
                hash,
                label,
                line: line_number,
            }),
            None => malformed += 1,
        }
    }

    (entries, malformed)
}

fn is_ignorable_manifest_line(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.is_empty() || trimmed.starts_with('#')
}

/// Accept `hash [path]` (hash first, the usual form) and `path hash` (path
/// first). Paths may contain spaces; in hash-first lines everything after the
/// first token is the label.
fn parse_manifest_line(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    if is_valid_ctps_hash(trimmed) {
        return Some((trimmed.to_string(), String::new()));
    }
    if let Some((first, rest)) = trimmed
        .split_once(char::is_whitespace)
        .filter(|(first, _)| is_valid_ctps_hash(first))
    {
        return Some((first.to_string(), rest.trim().to_string()));
    }
    if let Some((label, last)) = trimmed.rsplit_once(char::is_whitespace) {
        let label = label.trim();
        let last = last.trim();
        if !label.is_empty() && is_valid_ctps_hash(last) {
            return Some((last.to_string(), label.to_string()));
        }
    }
    None
}

fn print_search_report(target: &str, source: &Path, report: &SearchReport) {
    println!("--- ITH-Fuzzy: similarity search ---");
    println!("Target: {}", sanitize_display(target));
    println!(
        "Source: {} ({})",
        sanitize_path(source),
        if report.manifest {
            "manifest"
        } else {
            "directory, recursive"
        }
    );

    if report.manifest {
        println!(
            "Entries: {} valid ({} malformed/skipped)",
            report.scanned, report.malformed
        );
    } else {
        println!(
            "Scanned: {} files in {} directories ({} skipped)",
            report.scanned, report.dirs, report.skipped
        );
    }
    println!("Threshold: > {:.2}% similarity", SEARCH_THRESHOLD);
    println!(
        "Matches above threshold: {}",
        report.matches.len()
    );
    println!();

    if report.matches.is_empty() {
        if report.manifest && report.scanned == 0 {
            println!("No CTPS fuzzy hashes found in the manifest.");
            println!("Expected one hash per line, optionally followed by a path.");
        } else if !report.manifest && report.scanned == 0 {
            println!("No regular files were found to scan.");
        } else {
            println!("No entries above the threshold.");
        }
        return;
    }

    println!("{:>4}  {:>8}  Path / label", "#", "Score");
    for (index, matched) in report.matches.iter().enumerate() {
        println!(
            "{:>4}  {:>7.2}%  {}",
            index + 1,
            matched.score,
            sanitize_display(&matched.label)
        );
        println!("      {}", sanitize_display(&matched.hash));
    }
}

fn run_search(target: &str, source: &Path) {
    if !is_valid_ctps_hash(target) {
        eprintln!(
            "{}Error: '{}' is not a valid CTPS fuzzy hash.{}",
            COLOR_RED,
            sanitize_display(target),
            COLOR_RESET
        );
        std::process::exit(1);
    }
    match search_fuzzy(target, source) {
        Ok(report) => print_search_report(target, source, &report),
        Err(err) => {
            eprintln!(
                "{}Error searching '{}': {}{}",
                COLOR_RED,
                sanitize_path(source),
                sanitize_display(&err.to_string()),
                COLOR_RESET
            );
            std::process::exit(1);
        }
    }
}

/// Entry point shared by the standalone `ith_fuzzy` binary and `ith_hash /fuzzy`.
pub fn run_mode(args: &[OsString]) {
    // `env::args()` panics on non-UTF-8 arguments; hash paths must tolerate them.
    let raw_args: Vec<OsString> = args.iter().skip(1).cloned().collect();
    if raw_args.is_empty() {
        println!("--- ITH-Fuzzy: CTPS Fuzzy Hashing Tool ---");
        println!("Generation:  ith_fuzzy <file_path>");
        println!("Comparison:  ith_fuzzy /compare <hash_1> <hash_2>");
        println!("Search:      ith_fuzzy /search <target_hash> <directory_or_manifest>");
        println!("             ranks every match above 50% similarity");
        return;
    }

    let first_flag = raw_args[0]
        .to_str()
        .map(|value| value.to_ascii_lowercase());
    if let Some(flag) = first_flag.as_deref() {
        if matches!(flag, "/help" | "--help" | "-h" | "-help") {
            println!("--- ITH-Fuzzy: CTPS Fuzzy Hashing Tool ---");
            println!("Generation:  ith_fuzzy <file_path>");
            println!("Comparison:  ith_fuzzy /compare <hash_1> <hash_2>");
            println!("Search:      ith_fuzzy /search <target_hash> <directory_or_manifest>");
            println!();
            println!("A manifest is a text file with one CTPS fuzzy hash per line,");
            println!("optionally followed by a path or label: '<hash> [path]'.");
            println!("A path-first line '<path> <hash>' is also accepted. Lines starting");
            println!("with '#' are ignored. Matches are ranked by descending similarity;");
            println!("only scores above 50% are listed.");
            return;
        }
        if matches!(flag, "/compare" | "--compare") {
            if raw_args.len() != 3 {
                eprintln!(
                    "{}Error: /compare requires exactly two hashes: /compare <hash_1> <hash_2>.{}",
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
            for (label, hash) in [("hash_1", h1), ("hash_2", h2)] {
                if !is_valid_ctps_hash(hash) {
                    eprintln!(
                        "{}Error: {} is not a valid CTPS fuzzy hash (expected b:sig_b:sig_2b[:entropy_b[:entropy_2b]] with b a power of two >= 4 and segments of at most {} characters).{}",
                        COLOR_RED, label, MAX_SIGNATURE_LEN, COLOR_RESET
                    );
                    std::process::exit(1);
                }
            }
            let score = compare_ctps_hashes(h1, h2);
            if score > SEARCH_THRESHOLD {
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
        if matches!(flag, "/search" | "--search") {
            if raw_args.len() < 3 {
                eprintln!(
                    "{}Error: /search requires <target_hash> [--] <directory_or_manifest>.{}",
                    COLOR_RED, COLOR_RESET
                );
                std::process::exit(1);
            }
            let Some(target) = raw_args[1].to_str() else {
                eprintln!(
                    "{}Error: The target hash must be valid UTF-8.{}",
                    COLOR_RED, COLOR_RESET
                );
                std::process::exit(1);
            };
            // `single_target_path` handles a leading `--`, so
            // `/search <hash> -- <path>` works and a second positional is
            // still rejected.
            let source = match single_target_path(&raw_args[2..]) {
                Ok(path) => path,
                Err(msg) => {
                    eprintln!("{}Error: {}{}", COLOR_RED, msg, COLOR_RESET);
                    std::process::exit(1);
                }
            };
            run_search(target, &source);
            return;
        }
    }

    let file_path = match single_target_path(&raw_args) {
        Ok(path) => path,
        Err(msg) => {
            eprintln!("{}Error: {}{}", COLOR_RED, msg, COLOR_RESET);
            std::process::exit(1);
        }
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
        return Err("no file path provided. Usage: ith_fuzzy [--] <file_path>".to_string());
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
            let sig = normalized_similarity("ABCDEF", "ABCDEF");
            let ent = normalized_similarity(e1, e2);
            let expected = sig * (0.8 + 0.2 * (ent / 100.0));
            let score = compare_ctps_hashes(&a, &b);
            assert!((score - expected).abs() < 1e-9, "composite score must be sig * (0.8 + 0.2 * ent) ({e1}/{e2})");
            assert!((80.0..=100.0).contains(&score), "identical signatures bound the score to [80, 100]");
        }
    }

    #[test]
    fn entropy_alone_cannot_inflate_unrelated_signatures() {
        // High-entropy unrelated files share the 'f' entropy chars; that must
        // not grant a similarity floor on its own.
        let a = "4096:AAAAAAAA:CCCCCCCC:ffff:ffff";
        let b = "4096:BBBBBBBB:DDDDDDDD:ffff:ffff";
        assert_eq!(compare_ctps_hashes(a, b), 0.0);
        assert!(normalized_similarity("AAAAAAAA", "BBBBBBBB") == 0.0);
    }

    #[test]
    fn short_match_guard_rejects_incidental_overlap() {
        // 70% Levenshtein similarity, but the longest common run is only 3
        // characters (guard needs 5 for a 10-char signature), so the pair is
        // treated as unrelated.
        let a = "4096:ABCDEFGHIJ:ABCDEFGHIJ";
        let b = "4096:XBCDYFGHZJ:XBCDYFGHZJ";
        assert!((normalized_similarity("ABCDEFGHIJ", "XBCDYFGHZJ") - 70.0).abs() < 1e-9);
        assert!(!has_common_substring("ABCDEFGHIJ", "XBCDYFGHZJ", 5));
        assert_eq!(compare_ctps_hashes(a, b), 0.0);

        // A genuine edit that keeps a long shared run still matches.
        let c = "4096:ABCDEFGHIJ:ABCDEFGHIJ";
        let d = "4096:ABCDEFGHIX:ABCDEFGHIX";
        assert!((compare_ctps_hashes(c, d) - 90.0).abs() < 1e-9);
    }

    #[test]
    fn same_resolution_uses_both_signature_levels() {
        // b-signatures differ, 2b-signatures match: the 2b alignment must win.
        let a = "4096:AAAAAAAA:CCCCCCCC:0000:0000";
        let b = "4096:BBBBBBBB:CCCCCCCC:0000:0000";
        assert_eq!(compare_ctps_hashes(a, b), 100.0);
    }

    #[test]
    fn three_and_four_part_hashes_are_valid_and_compared() {
        assert!(is_valid_ctps_hash("4096:ABCD:EFGH"));
        assert!(is_valid_ctps_hash("4096:ABCD:EFGH:0123"));
        assert!(is_valid_ctps_hash("4096:ABCD:EFGH:"));
        assert!(is_valid_ctps_hash("4096:ABCD:EFGH:0123:0123"));
        assert!(!is_valid_ctps_hash("4096:ABCD:EFGH:zzzz"));
        assert!(!is_valid_ctps_hash("4096:ABCD:EFGH:0123:0123:0123"));
        assert_eq!(compare_ctps_hashes("4096:ABCD:ABCD", "4096:ABCD:ABCD"), 100.0);
        assert_eq!(compare_ctps_hashes("4096:ABCD:ABCD", "4096:ABCD:ABCD:0000"), 100.0);
        assert_eq!(
            compare_ctps_hashes("4096:EFGH:ABCD", "8192:ABCD:WXYZ"),
            100.0,
            "3-part finer hash: its 2b signature aligns with the coarser hash's b signature"
        );
        // Invalid characters are rejected instead of being silently truncated.
        assert_eq!(compare_ctps_hashes("4096:AB!D:ABCD", "4096:ABCD:ABCD"), 0.0);
    }

    #[test]
    fn repeated_zero_runs_do_not_collapse_the_signature() {
        // 100 random header bytes + 65,436 zero bytes, two variants differing
        // in the header: previously both collapsed to one chunk and scored 20%.
        let mut header_a = vec![0u8; 100];
        let mut header_b = vec![0u8; 100];
        let mut x: u64 = 0x1234_5678_9abc_def0;
        for i in 0..100 {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            header_a[i] = (x >> 33) as u8;
            header_b[i] = header_a[i];
        }
        header_b[17] ^= 0x5a;
        let mut data_a = header_a.clone();
        data_a.resize(65_536, 0u8);
        let mut data_b = header_b;
        data_b.resize(65_536, 0u8);

        let hash_a = ctps_fuzzy_hash_stream(&mut &data_a[..], data_a.len() as u64).unwrap();
        let hash_b = ctps_fuzzy_hash_stream(&mut &data_b[..], data_b.len() as u64).unwrap();
        let score = compare_ctps_hashes(&hash_a, &hash_b);
        assert!(score > 70.0, "99.85%-identical zero-padded files scored {score:.2}% ({hash_a} vs {hash_b})");

        let sig_len = hash_a.split(':').nth(1).unwrap().chars().count();
        assert!(sig_len >= 4, "64 KiB of zeros must not collapse to a single chunk (sig={hash_a})");
        assert!(sig_len <= MAX_SIGNATURE_LEN);
    }

    #[test]
    fn constant_byte_files_are_bounded_and_distinguishable() {
        for byte in [0x00u8, 0x20, 0xff] {
            let data = vec![byte; 65_536];
            let hash = ctps_fuzzy_hash_stream(&mut &data[..], data.len() as u64).unwrap();
            let sig_len = hash.split(':').nth(1).unwrap().chars().count();
            assert!(
                (2..=MAX_SIGNATURE_LEN).contains(&sig_len),
                "constant {byte:#04x} file produced {sig_len} chunks ({hash})"
            );
        }
        let zero = vec![0u8; 65_536];
        let space = vec![0x20u8; 65_536];
        let hz = ctps_fuzzy_hash_stream(&mut &zero[..], zero.len() as u64).unwrap();
        let hs = ctps_fuzzy_hash_stream(&mut &space[..], space.len() as u64).unwrap();
        assert_ne!(hz, hs);
    }

    #[test]
    fn block_size_grows_past_the_old_four_megabyte_cap_for_huge_files() {
        // A 400 MiB file needs b = 8 MiB so 64 chunks still cover it; the old
        // 4 MiB cap would have dumped the tail into the last character.
        let total: u64 = 400 * 1024 * 1024;
        assert_eq!(choose_block_size(total), 8 * 1024 * 1024);
        assert_eq!(choose_block_size(65_536), 1024);
        assert_eq!(choose_block_size(1), 4);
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
        assert_eq!(compare_ctps_hashes("4096:a:b", "4096:a:b:z"), 0.0, "non-hex entropy is rejected");
        assert_eq!(compare_ctps_hashes("4096:a:b:z", "4096:a:b"), 0.0);
        assert_eq!(compare_ctps_hashes("4096:a:b", "4096:a:b"), 100.0, "3-part hashes are valid");
        assert_eq!(compare_ctps_hashes("4096:a:b", "4096:a:b:c"), 100.0, "optional entropy segment");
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

    #[test]
    fn search_directory_ranks_matches_from_a_real_tree() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join("Bin");
        let anchor_path = root.join("ith_fuzzy.rs");
        let target = get_ctps_fuzzy_hash(&anchor_path).expect("hash the anchor source file");
        let report = search_fuzzy(&target, &root).expect("search the source directory");

        assert!(
            search_fuzzy("not a fuzzy hash", &root).is_err(),
            "an invalid search target must be rejected"
        );

        assert!(!report.manifest);
        assert!(report.scanned >= 3, "expected several regular source files");
        // The directory may legitimately contain tooling subdirectories, so only
        // require that the walk descended at least one level.
        assert!(report.dirs >= 1, "expected at least one subdirectory");
        assert!(!report.matches.is_empty(), "the anchor itself must match");
        assert_eq!(report.matches[0].score, 100.0);
        assert!(report.matches[0].label.ends_with("ith_fuzzy.rs"));
        assert_eq!(report.matches[0].hash, target);
        for pair in report.matches.windows(2) {
            assert!(
                pair[0].score >= pair[1].score,
                "matches must be ranked in descending order"
            );
        }
        for matched in &report.matches {
            assert!(
                matched.score > SEARCH_THRESHOLD,
                "{} entered the list with {:.2}%",
                matched.label,
                matched.score
            );
        }
    }

    #[test]
    fn search_manifest_parses_hash_first_and_path_first_lines() {
        let target = "4096:AAAABBBB:CCCCDDDD:0123:0123";
        let other = "4096:AAAABBBE:CCCCDDDD:0124:0124";
        let unrelated = "4:A:A:0:0";
        let manifest = format!(
            "\u{feff}# fuzzy manifest\n\
             {target}  anchor file with spaces\n\
             {other}\n\
             C:\\path\\first.exe {other}\n\
             {unrelated}\n\
             this line is not a hash\n"
        );

        let (entries, malformed) = parse_manifest_text(&manifest);
        assert_eq!(entries.len(), 4);
        assert_eq!(malformed, 1);
        assert_eq!(entries[0].hash, target);
        assert_eq!(entries[0].label, "anchor file with spaces");
        assert_eq!(entries[1].hash, other);
        assert_eq!(entries[1].label, "");
        assert_eq!(entries[2].hash, other);
        assert_eq!(entries[2].label, "C:\\path\\first.exe");

        let report = rank_manifest_entries(target, entries, malformed);
        assert!(report.manifest);
        assert_eq!(report.scanned, 4);
        assert_eq!(report.malformed, 1);
        assert_eq!(report.matches.len(), 3, "the incompatible resolution must be filtered");
        assert_eq!(report.matches[0].score, 100.0);
        assert_eq!(report.matches[0].hash, target);
        assert_eq!(report.matches[0].label, "anchor file with spaces");
    }

    #[test]
    fn manifest_line_parser_handles_forms_and_rejects_noise() {
        let hash = "2048:QUJD:REVG:0123:0123";
        assert_eq!(
            parse_manifest_line(hash),
            Some((hash.to_string(), String::new()))
        );
        assert_eq!(
            parse_manifest_line(&format!("  {hash}   path with spaces  ")),
            Some((hash.to_string(), "path with spaces".to_string()))
        );
        assert_eq!(
            parse_manifest_line(&format!("path with spaces   {hash}")),
            Some((hash.to_string(), "path with spaces".to_string()))
        );
        assert_eq!(parse_manifest_line("# comment"), None);
        assert_eq!(parse_manifest_line("not a hash at all"), None);
        assert_eq!(parse_manifest_line(""), None);
    }

    #[test]
    fn search_hash_validation_matches_generated_shape() {
        assert!(is_valid_ctps_hash("4:A:A:0:0"));
        assert!(is_valid_ctps_hash("4096:ABCD:EFGH:0123:0123"));
        assert!(!is_valid_ctps_hash(""));
        assert!(!is_valid_ctps_hash("4096:"));
        assert!(!is_valid_ctps_hash("3:A:A:0:0"));
        assert!(!is_valid_ctps_hash("4097:A:A:0:0"));
        assert!(!is_valid_ctps_hash("4096::A:0:0"));
    }

    #[test]
    fn oversized_segments_are_not_valid_hashes() {
        // The comparator only looks at the first MAX_SIGNATURE_LEN characters, so a
        // longer segment must be rejected instead of silently truncated.
        let long_sig = "A".repeat(MAX_SIGNATURE_LEN + 1);
        let at_limit = "A".repeat(MAX_SIGNATURE_LEN);
        assert!(!is_valid_ctps_hash(&format!("4:{long_sig}:{at_limit}:0:0")));
        assert!(!is_valid_ctps_hash(&format!("4:{at_limit}:{long_sig}:0:0")));
        assert!(!is_valid_ctps_hash(&format!("4:{at_limit}:{at_limit}:{}:0", "0".repeat(65))));
        assert!(!is_valid_ctps_hash(&format!("4:{at_limit}:{at_limit}:0:{}", "0".repeat(65))));
        assert!(is_valid_ctps_hash(&format!("4:{at_limit}:{at_limit}:0:0")));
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
        assert!(single_target_path(&[]).is_err());
    }
}