//! Lightweight byte-statistics engine used by `ith_entropy` and `ith_hash /entropy`.
//!
//! It reports Shannon entropy, a complete 256-bin byte histogram, and a
//! chi-square based randomness score. No hash, key, or temporary copy of the
//! input is produced: the file is streamed once through a fixed 64 KiB buffer.

use std::env;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

const STREAM_BUF_SIZE: usize = 64 * 1024;
const CHI_SQUARE_DF: f64 = 255.0;
/// The chi-square approximation is normally used only when every bin has an
/// expected count of at least five: 256 bins * 5 = 1,280 bytes.
pub const CHI_SQUARE_MIN_SAMPLE: u64 = 256 * 5;
const HEAT_SCALE: [char; 10] = [' ', '.', ':', '-', '=', '+', '*', '#', '%', '@'];
const COLOR_RESET: &str = "\x1b[0m";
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

/// Open a regular file without following symlinks or blocking on a FIFO.
///
/// This mirrors the hardened open used by the other engines so entropy mode
/// cannot be pointed at a device or swapped-out path.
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

/// Result of one pass over a byte stream.
#[derive(Debug, Clone)]
pub struct EntropyReport {
    pub bytes: u64,
    pub counts: [u64; 256],
    /// Shannon entropy in bits per byte (0..8).
    pub entropy: f64,
    /// Shannon entropy divided by 8 (0..1).
    pub normalized_entropy: f64,
    /// Pearson chi-square statistic against a uniform 256-bin distribution.
    pub chi_square: f64,
    /// Chi-square divided by its 255 degrees of freedom.
    pub reduced_chi_square: f64,
    /// Upper-tail probability for the chi-square statistic. `None` for an
    /// empty input. This value is only reliable when
    /// [`EntropyReport::chi_square_reliable`] is true.
    pub p_value: Option<f64>,
    /// Cramér's V effect size for the 256-bin chi-square test, in `0..=1`.
    /// Zero means a perfectly uniform histogram; one means every byte is in
    /// the same bin. Unlike the raw statistic, this is normalized for sample
    /// size, so growing a file does not collapse the score merely because a
    /// tiny frequency deviation becomes statistically significant.
    pub chi_square_effect_size: f64,
    /// 0..100 histogram-shape score combining normalized entropy and
    /// chi-square uniformity:
    /// `100 * (H/8) * (1 - Cramér's V)`. 100 means eight bits per byte and a
    /// perfectly uniform histogram. The score is only meaningful when
    /// [`EntropyReport::chi_square_reliable`] is true.
    pub randomness_score: f64,
    pub distinct_bytes: usize,
}

impl EntropyReport {
    /// Whether the sample is large enough for the usual chi-square rule of an
    /// expected count of at least five per bin.
    pub fn chi_square_reliable(&self) -> bool {
        self.bytes >= CHI_SQUARE_MIN_SAMPLE
    }
    pub fn peak_count(&self) -> u64 {
        self.counts.iter().copied().max().unwrap_or(0)
    }

    /// Most common byte values, descending by count and then ascending by
    /// value so the order is deterministic.
    pub fn most_common(&self, limit: usize) -> Vec<(u8, u64)> {
        let mut values: Vec<(u8, u64)> = self
            .counts
            .iter()
            .copied()
            .enumerate()
            .filter(|(_, count)| *count > 0)
            .map(|(value, count)| (value as u8, count))
            .collect();
        values.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        values.truncate(limit);
        values
    }

    pub fn verdict(&self) -> &'static str {
        if self.bytes == 0 {
            "empty"
        } else if !self.chi_square_reliable() {
            "small sample"
        } else if self.entropy >= 7.5 && self.randomness_score >= 70.0 {
            "random-like"
        } else if self.entropy < 5.0 || self.randomness_score < 20.0 {
            "structured"
        } else {
            "mixed"
        }
    }

    /// One-line summary suitable for the clipboard.
    pub fn clipboard_summary(&self) -> String {
        if self.bytes == 0 {
            return "Entropy: 0.0000 bits/byte (empty input); randomness score: 0.0/100 [empty]"
                .to_string();
        }
        if !self.chi_square_reliable() {
            return format!(
                "Entropy: {:.4} bits/byte ({:.2}% of maximum); sample only {} bytes (chi-square randomness score needs at least {} bytes)",
                self.entropy,
                self.normalized_entropy * 100.0,
                format_count(self.bytes),
                format_count(CHI_SQUARE_MIN_SAMPLE)
            );
        }
        let p = self
            .p_value
            .map(format_p_value)
            .unwrap_or_else(|| "n/a".to_string());
        format!(
            "Entropy: {:.4} bits/byte ({:.2}% of maximum); chi-square: {:.2} (df 255, p {}); randomness score: {:.1}/100 [{}]",
            self.entropy,
            self.normalized_entropy * 100.0,
            self.chi_square,
            p,
            self.randomness_score,
            self.verdict()
        )
    }
}

/// Stream a regular file and compute its byte statistics.
pub fn analyze_file(path: &Path) -> io::Result<EntropyReport> {
    let mut file = open_regular_file_no_follow(path)?;
    let mut counts = [0u64; 256];
    let mut buf = [0u8; STREAM_BUF_SIZE];
    let mut total = 0u64;

    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        total = total
            .checked_add(read as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "input is too large"))?;
        for &byte in &buf[..read] {
            let slot = &mut counts[byte as usize];
            *slot = slot.saturating_add(1);
        }
    }

    Ok(finalize_counts(counts, total))
}

#[cfg(test)]
fn analyze_bytes(data: &[u8]) -> EntropyReport {
    let mut counts = [0u64; 256];
    for &byte in data {
        counts[byte as usize] += 1;
    }
    finalize_counts(counts, data.len() as u64)
}

fn finalize_counts(counts: [u64; 256], bytes: u64) -> EntropyReport {
    let distinct_bytes = counts.iter().filter(|count| **count > 0).count();
    if bytes == 0 {
        return EntropyReport {
            bytes,
            counts,
            entropy: 0.0,
            normalized_entropy: 0.0,
            chi_square: 0.0,
            reduced_chi_square: 0.0,
            p_value: None,
            chi_square_effect_size: 0.0,
            randomness_score: 0.0,
            distinct_bytes,
        };
    }

    let total = bytes as f64;
    let expected = total / 256.0;
    let mut entropy = 0.0f64;
    let mut chi_square = 0.0f64;

    for &count in &counts {
        if count > 0 {
            let probability = count as f64 / total;
            entropy -= probability * probability.log2();
        }
        let delta = count as f64 - expected;
        chi_square += (delta * delta) / expected;
    }

    let entropy = entropy.clamp(0.0, 8.0);
    let reduced_chi_square = chi_square / CHI_SQUARE_DF;
    let chi_square_effect_size = (chi_square / (CHI_SQUARE_DF * total))
        .sqrt()
        .clamp(0.0, 1.0);
    let randomness_score =
        (100.0 * (entropy / 8.0) * (1.0 - chi_square_effect_size)).clamp(0.0, 100.0);

    EntropyReport {
        bytes,
        counts,
        entropy,
        normalized_entropy: entropy / 8.0,
        chi_square,
        reduced_chi_square,
        p_value: Some(chi_square_sf(chi_square, CHI_SQUARE_DF)),
        chi_square_effect_size,
        randomness_score,
        distinct_bytes,
    }
}

/// Map a byte count onto the ten-level histogram ramp, relative to the peak.
pub fn heat_char(count: u64, peak: u64) -> char {
    if peak == 0 || count == 0 {
        return HEAT_SCALE[0];
    }
    let level = (u128::from(count) * (HEAT_SCALE.len() - 1) as u128 / u128::from(peak)) as usize;
    HEAT_SCALE[level.min(HEAT_SCALE.len() - 1)]
}

pub fn format_count(value: u64) -> String {
    let digits = value.to_string();
    let mut reversed = String::with_capacity(digits.len() + digits.len() / 3);
    let mut group = 0usize;
    for ch in digits.chars().rev() {
        if group == 3 {
            reversed.push(',');
            group = 0;
        }
        reversed.push(ch);
        group += 1;
    }
    reversed.chars().rev().collect()
}

pub fn format_p_value(p: f64) -> String {
    if !p.is_finite() {
        return "n/a".to_string();
    }
    if p == 0.0 {
        "0".to_string()
    } else if p < 0.0001 {
        format!("{p:.3e}")
    } else {
        format!("{p:.4}")
    }
}

fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.2} {}", UNITS[unit])
}

/// Plain-text report shared by the standalone CLI and the UI's line mode.
pub fn write_report<W: Write>(out: &mut W, path: &Path, report: &EntropyReport) -> io::Result<()> {
    writeln!(out, "--- ITH-Entropy: Shannon entropy, byte histogram, chi-square ---")?;
    writeln!(out, "Target: {}", sanitize_path(path))?;
    writeln!(
        out,
        "Size: {} ({} bytes, {} distinct values)",
        format_size(report.bytes),
        format_count(report.bytes),
        report.distinct_bytes
    )?;
    writeln!(
        out,
        "Shannon entropy: {:.4} bits/byte ({:.2}% of the 8-bit maximum)",
        report.entropy,
        report.normalized_entropy * 100.0
    )?;

    if report.bytes == 0 {
        writeln!(out, "Chi-square: n/a (empty input)")?;
        writeln!(out, "Randomness score: 0.0/100 [empty]")?;
        writeln!(out)?;
        writeln!(out, "Byte histogram: empty input")?;
        return Ok(());
    }

    writeln!(
        out,
        "Chi-square: {:.2} (df=255, reduced={:.3})",
        report.chi_square, report.reduced_chi_square
    )?;
    writeln!(
        out,
        "Chi-square effect size: {:.3} (Cramer's V; 0 = perfectly uniform histogram)",
        report.chi_square_effect_size
    )?;
    if report.chi_square_reliable() {
        if let Some(p) = report.p_value {
            writeln!(
                out,
                "Chi-square p-value: {} (upper tail; high = consistent with uniform; sensitive to sample size)",
                format_p_value(p)
            )?;
        }
        writeln!(
            out,
            "Randomness score: {:.1}/100 [{}] (entropy x histogram uniformity; 100 = both maximal)",
            report.randomness_score,
            report.verdict()
        )?;
    } else {
        writeln!(
            out,
            "Chi-square p-value: n/a (sample too small; the usual rule needs an expected count of 5 per bin)"
        )?;
        writeln!(
            out,
            "Randomness score: n/a [small sample] (needs at least {} bytes)",
            format_count(CHI_SQUARE_MIN_SAMPLE)
        )?;
        writeln!(
            out,
            "Note: only {} bytes; the chi-square statistic is shown for completeness but is not scored.",
            format_count(report.bytes)
        )?;
    }

    writeln!(out)?;
    writeln!(
        out,
        "Byte histogram (16x16, rows = high nibble; characters scale to the peak count {}):",
        format_count(report.peak_count())
    )?;
    write!(out, "        ")?;
    for column in 0..16 {
        write!(out, "{column:02X} ")?;
    }
    writeln!(out)?;
    for row in 0..16 {
        write!(out, "  0x{:02X}  ", row * 16)?;
        for column in 0..16 {
            let count = report.counts[row * 16 + column];
            write!(out, "{} ", heat_char(count, report.peak_count()))?;
        }
        writeln!(out)?;
    }

    writeln!(out)?;
    writeln!(out, "Most frequent bytes:")?;
    let top = report.most_common(8);
    let top_count = top.first().map(|(_, count)| *count).unwrap_or(0);
    for (byte, count) in top {
        let percent = count as f64 / report.bytes as f64 * 100.0;
        let bar_len = if top_count == 0 {
            0
        } else {
            (u128::from(count) * 24 / u128::from(top_count)) as usize
        };
        writeln!(
            out,
            "  0x{byte:02X}  {:>12}  {percent:>6.2}%  {}",
            format_count(count),
            "#".repeat(bar_len)
        )?;
    }
    Ok(())
}

fn print_usage() {
    println!("--- ITH-Entropy: byte statistics ---");
    println!("Usage: ith_entropy [--] <file_path>");
    println!();
    println!("Reports Shannon entropy (bits/byte), a complete 256-bin histogram,");
    println!("and a chi-square based randomness score. The file is streamed once.");
    println!();
    println!("Merged form: ith_hash /entropy <file_path>");
}

/// Entry point shared by the standalone `ith_entropy` binary and `ith_hash /entropy`.
pub fn run_mode(args: &[OsString]) {
    let raw_args: Vec<OsString> = args.iter().skip(1).cloned().collect();
    if raw_args.is_empty() {
        print_usage();
        return;
    }

    let help_requested = raw_args[0].to_str().is_some_and(|first| {
        matches!(
            first.to_ascii_lowercase().as_str(),
            "/help" | "--help" | "-h" | "-help"
        )
    });
    if help_requested {
        print_usage();
        return;
    }

    let mut path_args = &raw_args[..];
    if path_args[0].to_str() == Some("--") {
        path_args = &path_args[1..];
    }
    if path_args.is_empty() {
        print_usage();
        return;
    }

    let path = match single_target_path(path_args) {
        Ok(path) => path,
        Err(msg) => {
            eprintln!("{}Error: {}{}", COLOR_RED, msg, COLOR_RESET);
            std::process::exit(1);
        }
    };
    match analyze_file(&path) {
        Ok(report) => {
            let stdout = io::stdout();
            let mut out = stdout.lock();
            if let Err(err) = write_report(&mut out, &path, &report) {
                eprintln!(
                    "{}Error writing report: {}{}",
                    COLOR_RED,
                    sanitize_display(&err.to_string()),
                    COLOR_RESET
                );
                std::process::exit(1);
            }
        }
        Err(err) => {
            eprintln!(
                "{}Error reading target file '{}': {}{}",
                COLOR_RED,
                sanitize_path(&path),
                sanitize_display(&err.to_string()),
                COLOR_RESET
            );
            std::process::exit(1);
        }
    }
}

/// Resolve exactly one positional path argument.
///
/// A path is one argv element; the caller quotes spaces. Joining several
/// positionals with spaces would silently analyse a different file than the ones
/// named, so any extra positional is an error.
fn single_target_path(args: &[OsString]) -> Result<PathBuf, String> {
    let args = match args.first().and_then(|a| a.to_str()) {
        Some("--") => &args[1..],
        _ => args,
    };
    let Some(first) = args.first() else {
        return Err("no file path provided. Usage: ith_entropy [--] <file_path>".to_string());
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

// -- Chi-square survival function --------------------------------------------

/// `P(X >= x)` for a chi-square distribution with `degrees` of freedom.
///
/// Uses the regularized upper incomplete gamma function `Q(df/2, x/2)`.
fn chi_square_sf(x: f64, degrees: f64) -> f64 {
    if !x.is_finite() || !degrees.is_finite() || degrees <= 0.0 || x < 0.0 {
        return f64::NAN;
    }
    if x == 0.0 {
        return 1.0;
    }
    regularized_gamma_q(degrees / 2.0, x / 2.0)
}

fn regularized_gamma_q(a: f64, x: f64) -> f64 {
    if a <= 0.0 || x < 0.0 {
        return f64::NAN;
    }
    if x == 0.0 {
        return 1.0;
    }
    if x < a + 1.0 {
        1.0 - regularized_gamma_p_series(a, x)
    } else {
        regularized_gamma_q_fraction(a, x)
    }
}

fn regularized_gamma_p_series(a: f64, x: f64) -> f64 {
    let log_prefactor = -x + a * x.ln() - ln_gamma(a);
    if log_prefactor < -745.0 {
        return 0.0;
    }
    let mut ap = a;
    let mut sum = 1.0 / a;
    let mut term = sum;
    for _ in 0..10_000 {
        ap += 1.0;
        term *= x / ap;
        sum += term;
        if term.abs() < sum.abs() * 1e-15 {
            break;
        }
    }
    (sum * log_prefactor.exp()).clamp(0.0, 1.0)
}

fn regularized_gamma_q_fraction(a: f64, x: f64) -> f64 {
    let log_prefactor = -x + a * x.ln() - ln_gamma(a);
    if log_prefactor < -745.0 {
        return 0.0;
    }
    const TINY: f64 = 1e-300;
    let mut b = x + 1.0 - a;
    let mut c = 1.0 / TINY;
    let mut d = 1.0 / b;
    let mut h = d;
    for index in 1..10_000 {
        let index = index as f64;
        let an = -index * (index - a);
        b += 2.0;
        d = an * d + b;
        if d.abs() < TINY {
            d = TINY;
        }
        c = b + an / c;
        if c.abs() < TINY {
            c = TINY;
        }
        d = 1.0 / d;
        let delta = d * c;
        h *= delta;
        if (delta - 1.0).abs() < 1e-15 {
            break;
        }
    }
    (log_prefactor.exp() * h).clamp(0.0, 1.0)
}

fn ln_gamma(x: f64) -> f64 {
    const LANCZOS: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];

    if x < 0.5 {
        return std::f64::consts::PI.ln() - (std::f64::consts::PI * x).sin().ln() - ln_gamma(1.0 - x);
    }
    let shifted = x - 1.0;
    let mut series = LANCZOS[0];
    for (index, coefficient) in LANCZOS.iter().enumerate().skip(1) {
        series += coefficient / (shifted + index as f64);
    }
    let t = shifted + 7.5;
    0.5 * (2.0 * std::f64::consts::PI).ln() + (shifted + 0.5) * t.ln() - t + series.ln()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uniform_bytes(repeats: usize) -> Vec<u8> {
        let mut data = Vec::with_capacity(256 * repeats);
        for _ in 0..repeats {
            for byte in 0..=255u8 {
                data.push(byte);
            }
        }
        data
    }

    #[test]
    fn empty_input_is_reported_as_empty() {
        let report = analyze_bytes(&[]);
        assert_eq!(report.bytes, 0);
        assert_eq!(report.distinct_bytes, 0);
        assert_eq!(report.entropy, 0.0);
        assert_eq!(report.randomness_score, 0.0);
        assert!(report.p_value.is_none());
        assert_eq!(report.verdict(), "empty");
        assert!(report.most_common(8).is_empty());
    }

    #[test]
    fn uniform_alphabet_reaches_eight_bits() {
        let report = analyze_bytes(&uniform_bytes(16));
        assert_eq!(report.distinct_bytes, 256);
        assert!((report.entropy - 8.0).abs() < 1e-12);
        assert!((report.normalized_entropy - 1.0).abs() < 1e-12);
        assert!(report.chi_square.abs() < 1e-9);
        assert!(report.chi_square_effect_size.abs() < 1e-12);
        assert!((report.randomness_score - 100.0).abs() < 1e-9);
        assert_eq!(report.verdict(), "random-like");
    }

    #[test]
    fn effect_score_does_not_collapse_when_a_file_grows() {
        // 40% zero bytes, with the other 60% spread uniformly over 1..=255.
        // This is clearly non-uniform, but not a degenerate single-byte file.
        let mut base = vec![0u8; 40_000];
        for value in 0..60_000 {
            base.push((value % 255 + 1) as u8);
        }
        let small = analyze_bytes(&base);

        let mut larger = Vec::with_capacity(base.len() * 3);
        for _ in 0..3 {
            larger.extend_from_slice(&base);
        }
        let large = analyze_bytes(&larger);

        assert!(
            large.chi_square > small.chi_square * 2.9,
            "raw chi-square should grow with the sample"
        );
        assert!(
            (large.randomness_score - small.randomness_score).abs() < 1e-9,
            "effect score changed with sample size: {} -> {}",
            small.randomness_score,
            large.randomness_score
        );
        assert!(
            large.randomness_score > 10.0,
            "a large skewed sample should retain a usable score, got {}",
            large.randomness_score
        );
        assert_eq!(large.verdict(), "mixed");
    }

    #[test]
    fn single_value_input_has_zero_entropy_and_a_poor_score() {
        let report = analyze_bytes(&[0xA5; 4096]);
        assert_eq!(report.distinct_bytes, 1);
        assert_eq!(report.entropy, 0.0);
        assert_eq!(report.counts[0xA5], 4096);
        assert!(report.chi_square > 1_000_000.0);
        assert!(report.randomness_score < 1.0);
        assert_eq!(report.verdict(), "structured");
    }

    #[test]
    fn two_symbol_input_has_one_bit_of_entropy() {
        let mut data = Vec::with_capacity(8192);
        for index in 0..8192 {
            data.push(if index % 2 == 0 { 0x00 } else { 0xFF });
        }
        let report = analyze_bytes(&data);
        assert_eq!(report.distinct_bytes, 2);
        assert!((report.entropy - 1.0).abs() < 1e-12);
        assert!(report.randomness_score < 5.0);
    }

    #[test]
    fn histogram_heat_scale_is_bounded() {
        assert_eq!(heat_char(0, 100), ' ');
        assert_eq!(heat_char(100, 100), '@');
        assert_eq!(heat_char(50, 100), '=');
        assert_eq!(heat_char(1, 0), ' ');
        assert_eq!(format_count(0), "0");
        assert_eq!(format_count(999), "999");
        assert_eq!(format_count(1_000), "1,000");
        assert_eq!(format_count(1_280), "1,280");
        assert_eq!(format_count(1_234_567), "1,234,567");
    }

    #[test]
    fn p_value_matches_known_chi_square_probabilities() {
        // Q(1, 1) = e^-1 for chi-square with 2 df at x = 2.
        let p = chi_square_sf(2.0, 2.0);
        assert!((p - std::f64::consts::E.recip()).abs() < 1e-12, "p = {p}");

        // Q(2, 1) = 2e^-1 for chi-square with 4 df at x = 2.
        let p = chi_square_sf(2.0, 4.0);
        let expected = 2.0 * std::f64::consts::E.recip();
        assert!((p - expected).abs() < 1e-12, "p = {p}");

        // Standard 1-df critical value: P(X >= 3.8414588) ~= 0.05.
        let p = chi_square_sf(3.841_458_820_694_3, 1.0);
        assert!((p - 0.05).abs() < 1e-8, "p = {p}");

        assert_eq!(chi_square_sf(0.0, 255.0), 1.0);
        assert!(chi_square_sf(1_000_000.0, 255.0) < 1e-100);
    }

    #[test]
    fn random_like_bytes_score_high() {
        let mut state = 0x1234_5678_9ABC_DEF0u64;
        let mut data = Vec::with_capacity(1 << 16);
        for _ in 0..(1 << 16) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            data.push((state >> 24) as u8);
        }
        let report = analyze_bytes(&data);
        assert!(report.entropy > 7.9, "entropy = {}", report.entropy);
        assert!(report.randomness_score > 50.0, "score = {}", report.randomness_score);
        assert_eq!(report.verdict(), "random-like");
        assert_eq!(report.distinct_bytes, 256);
    }

    #[test]
    fn small_sample_reports_metrics_but_no_chi_square_score() {
        let report = analyze_bytes(b"abc");
        assert!(!report.chi_square_reliable());
        assert_eq!(report.verdict(), "small sample");
        assert!(report.p_value.is_some());
        let mut output = Vec::new();
        write_report(&mut output, Path::new("tiny.bin"), &report).unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains("Randomness score: n/a [small sample]"), "{text}");
        assert!(text.contains("Chi-square p-value: n/a"), "{text}");
        assert!(text.contains("needs at least 1,280 bytes"), "{text}");
        assert!(report.clipboard_summary().contains("sample only 3 bytes"));
    }

    #[test]
    fn report_text_contains_all_three_metrics() {
        let report = analyze_bytes(&uniform_bytes(1));
        let mut output = Vec::new();
        write_report(&mut output, Path::new("sample.bin"), &report).unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains("Shannon entropy"));
        assert!(text.contains("Byte histogram"));
        assert!(text.contains("Chi-square"));
        assert!(text.contains("Chi-square effect size"));
        assert!(text.contains("Randomness score"));
        assert!(text.contains("sample.bin"));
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
