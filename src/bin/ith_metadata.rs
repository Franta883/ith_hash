use std::collections::BTreeSet;
use std::convert::TryFrom;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::process;
use std::io::{self, Read};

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

fn sanitize_path(path: &std::path::Path) -> String {
    sanitize_display(&path.to_string_lossy())
}

fn read_regular_file(path: &std::path::Path) -> io::Result<Vec<u8>> {
    let sym_meta = fs::symlink_metadata(path)?;
    if sym_meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to follow symlink",
        ));
    }
    if !sym_meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target is not a regular file",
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
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to follow reparse point / symlink",
            ));
        }
    }
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target descriptor is not a regular file",
        ));
    }

    let capacity = usize::try_from(meta.len()).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "file is too large to address on this platform")
    })?;
    let mut data = Vec::new();
    data.try_reserve_exact(capacity)
        .map_err(|_| io::Error::new(io::ErrorKind::OutOfMemory, "insufficient memory to load file"))?;
    file.take(meta.len()).read_to_end(&mut data)?;
    Ok(data)
}


fn ru16(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o.checked_add(2)?).map(|s| u16::from_le_bytes([s[0], s[1]]))
}
fn ru32(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o.checked_add(4)?).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn ru64(b: &[u8], o: usize) -> Option<u64> {
    let s = b.get(o..o.checked_add(8)?)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Some(u64::from_le_bytes(a))
}
fn ru16b(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o.checked_add(2)?).map(|s| u16::from_be_bytes([s[0], s[1]]))
}
fn ru32b(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o.checked_add(4)?).map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}
fn ru64b(b: &[u8], o: usize) -> Option<u64> {
    let s = b.get(o..o.checked_add(8)?)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Some(u64::from_be_bytes(a))
}

const MAX_SYM_LEN: usize = 1024 * 1024;

const MAX_NAME_SCAN_BYTES: usize = 256 * 1024 * 1024;
/// Upper bounds on retained import/export entries, independent of file size.
const MAX_IMPORT_ENTRIES: usize = 262_144;
const MAX_EXPORT_ENTRIES: usize = 262_144;

struct ScanBudget {
    remaining: usize,
}

impl ScanBudget {
    fn new() -> Self {
        Self { remaining: MAX_NAME_SCAN_BYTES }
    }

        fn charge(&mut self, n: usize) -> bool {
        match self.remaining.checked_sub(n) {
            Some(rest) => {
                self.remaining = rest;
                true
            }
            None => {
                self.remaining = 0;
                false
            }
        }
    }

    fn exhausted(&self) -> bool {
        self.remaining == 0
    }
}

fn read_cbytes_budgeted(b: &[u8], o: usize, budget: &mut ScanBudget) -> Option<Vec<u8>> {
    if budget.exhausted() {
        return None;
    }
    let s = b.get(o..)?;
    // Never inspect more bytes than the remaining budget: every byte scanned
    // is charged, so a hostile unterminated string cannot be re-scanned for
    // free once the budget is nearly spent.
    let limit = s.len().min(MAX_SYM_LEN).min(budget.remaining);
    if limit == 0 {
        return None;
    }
    let window = &s[..limit];
    match window.iter().position(|&c| c == 0) {
        Some(e) => {
            if !budget.charge(e + 1) {
                return None;
            }
            Some(window[..e].to_vec())
        }
        None => {
            let _ = budget.charge(limit);
            None
        }
    }
}

fn slice(b: &[u8], off: u64, len: u64) -> Option<&[u8]> {
    let s = usize::try_from(off).ok()?;
    let end_u64 = off.checked_add(len)?;
    let e = usize::try_from(end_u64).ok()?;
    b.get(s..e)
}


const K: [u32; 64] = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
];

struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u128,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    fn compress_block(h: &mut [u32; 8], chunk: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4*i], chunk[4*i+1], chunk[4*i+2], chunk[4*i+3]]);
        }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e); h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g); h[7] = h[7].wrapping_add(hh);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.saturating_add(data.len() as u128);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                Self::compress_block(&mut self.h, &self.buf);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let (block, rest) = data.split_at(64);
            let mut aligned = [0u8; 64];
            aligned.copy_from_slice(block);
            Self::compress_block(&mut self.h, &aligned);
            data = rest;
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

            fn update_len_prefixed(&mut self, data: &[u8]) {
        let len = data.len() as u64;
        self.update(&len.to_be_bytes());
        self.update(data);
    }

    fn update_u64(&mut self, val: u64) {
        self.update(&val.to_be_bytes());
    }

    fn finalize(mut self) -> [u8; 32] {
        let bitlen = (self.total_bytes << 3) as u64;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] { *b = 0; }
            Self::compress_block(&mut self.h, &self.buf);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] { *b = 0; }
        self.buf[56..64].copy_from_slice(&bitlen.to_be_bytes());
        Self::compress_block(&mut self.h, &self.buf);

        let mut out = [0u8; 32];
        for i in 0..8 {
            out[4*i..4*i+4].copy_from_slice(&self.h[i].to_be_bytes());
        }
        out
    }
}


#[derive(Clone, Ord, PartialOrd, Eq, PartialEq)]
enum ImportEntry {
    ElfNeededLib(Vec<u8>),
    ElfSymbol(Vec<u8>),
    PeNamed { dll_lower: Vec<u8>, func: Vec<u8> },
    PeOrdinal { dll_lower: Vec<u8>, ordinal: u64 },
}

#[derive(Clone, Ord, PartialOrd, Eq, PartialEq)]
struct SectionEntry {
    name: Vec<u8>,
        flags: u64,
        vsize: u64,
        rsize: u64,
}

impl ImportEntry {
    fn display(&self) -> String {
        match self {
            ImportEntry::ElfNeededLib(lib) => format!("lib:{}", String::from_utf8_lossy(lib)),
            ImportEntry::ElfSymbol(sym) => String::from_utf8_lossy(sym).into_owned(),
            ImportEntry::PeNamed { dll_lower, func } => {
                format!("{}!{}", String::from_utf8_lossy(dll_lower), String::from_utf8_lossy(func))
            }
            ImportEntry::PeOrdinal { dll_lower, ordinal } => {
                format!("{}!#{}", String::from_utf8_lossy(dll_lower), ordinal)
            }
        }
    }
}

#[derive(Default)]
struct Findings {
    format: &'static str,
    arch: String,
    imports: BTreeSet<ImportEntry>,
    exports: BTreeSet<Vec<u8>>,
    // A `Vec`, not a set: two byte-identical section headers are still two
    // sections. Deriving `Ord` keeps the hashed order canonical, and the `sort`
    // before returning makes it independent of header order in the file.
    sections: Vec<SectionEntry>,
    comments: BTreeSet<Vec<u8>>,
    rdata_strings: BTreeSet<String>,
}


fn parse_elf(data: &[u8]) -> Option<Findings> {
    if data.len() < 64 || !data.starts_with(b"\x7fELF") { return None; }
    let class = data[4];
    let enc   = data[5];
    if (class != 1 && class != 2) || (enc != 1 && enc != 2) { return None; }
    let is64  = class == 2;
    let is_le = enc == 1;

    macro_rules! rd {
        (16, $o:expr_2021) => { if is_le { ru16(data, $o)? } else { ru16b(data, $o)? } };
        (32, $o:expr_2021) => { if is_le { ru32(data, $o)? } else { ru32b(data, $o)? } };
        (64, $o:expr_2021) => { if is_le { ru64(data, $o)? } else { ru64b(data, $o)? } };
    }
    // Fallible readers for loop bodies: a short read breaks the loop instead of
    // aborting the whole parse via `?`.
    let read_u32 = |o: usize| if is_le { ru32(data, o) } else { ru32b(data, o) };
    let read_u64 = |o: usize| if is_le { ru64(data, o) } else { ru64b(data, o) };

    let e_machine = rd!(16, 18);
    let (e_phoff, e_shoff, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) = if is64 {
        (
            rd!(64, 32), rd!(64, 40), rd!(16, 54), rd!(16, 56),
            rd!(16, 58), rd!(16, 60), rd!(16, 62),
        )
    } else {
        (
            rd!(32, 28) as u64, rd!(32, 32) as u64, rd!(16, 42), rd!(16, 44),
            rd!(16, 46), rd!(16, 48), rd!(16, 50),
        )
    };

    let mut f = Findings::default();
    f.format = "ELF";
    f.arch = match e_machine {
        0x03 => "x86", 0x3e => "x86_64", 0x28 => "ARM", 0xb7 => "AArch64",
        0x08 => "MIPS", 0x14 => "PowerPC", 0x16 => "S390", 0xf3 => "RISC-V",
        _ => "other",
    }.to_string();

    let mut budget = ScanBudget::new();
    let mut found_dynamic = false;

    // Section header table. `e_shentsize` must be at least one real header
    // (otherwise a zero/one-byte stride re-reads the same bytes thousands of
    // times); extended numbering is honoured (e_shnum == 0 -> sh_size of
    // section 0, e_shstrndx == SHN_XINDEX -> sh_link of section 0). A missing
    // or malformed table is not fatal: the program-header dynamic path below
    // still extracts DT_NEEDED from stripped/packed ELFs.
    let shdr_min = if is64 { 64usize } else { 40usize };
    let shentsize = e_shentsize as usize;
    if e_shoff != 0 && shentsize >= shdr_min {
        if let Some(shoff) = usize::try_from(e_shoff).ok() {
            // (name, type, offset, size, entsize, link, flags)
            let read_shdr = |base: usize| -> Option<(u32, u32, u64, u64, u64, u32, u64)> {
                Some(if is64 {
                    (
                        rd!(32, base),
                        rd!(32, base.checked_add(4)?),
                        rd!(64, base.checked_add(24)?),
                        rd!(64, base.checked_add(32)?),
                        rd!(64, base.checked_add(56)?),
                        rd!(32, base.checked_add(40)?),
                        rd!(64, base.checked_add(8)?),
                    )
                } else {
                    (
                        rd!(32, base),
                        rd!(32, base.checked_add(4)?),
                        rd!(32, base.checked_add(16)?) as u64,
                        rd!(32, base.checked_add(20)?) as u64,
                        rd!(32, base.checked_add(36)?) as u64,
                        rd!(32, base.checked_add(24)?),
                        rd!(32, base.checked_add(8)?) as u64,
                    )
                })
            };
            if let Some(sh0) = read_shdr(shoff) {
                let count_u64 = if e_shnum != 0 { u64::from(e_shnum) } else { sh0.3 };
                let count = usize::try_from(count_u64).unwrap_or(0);
                let table_ok = count > 0
                    && count
                        .checked_mul(shentsize)
                        .and_then(|bytes| shoff.checked_add(bytes))
                        .is_some_and(|end| end <= data.len());
                if table_ok {
                    let mut secs: Vec<(u32, u32, u64, u64, u64, u32, u64)> = Vec::new();
                    if secs.try_reserve_exact(count).is_ok() {
                        secs.push(sh0);
                        for i in 1..count {
                            let Some(base) = i
                                .checked_mul(shentsize)
                                .and_then(|delta| shoff.checked_add(delta))
                            else { break; };
                            let Some(sh) = read_shdr(base) else { break; };
                            secs.push(sh);
                        }
                    }
                    if secs.len() == count {
                        let shstrndx_eff = if e_shstrndx == 0xffff {
                            sh0.5 as usize
                        } else {
                            e_shstrndx as usize
                        };
                        let names: Vec<Vec<u8>> = match secs
                            .get(shstrndx_eff)
                            .and_then(|tab| slice(data, tab.2, tab.3))
                        {
                            Some(shstr_data) => secs
                                .iter()
                                .map(|s| {
                                    read_cbytes_budgeted(shstr_data, s.0 as usize, &mut budget)
                                        .unwrap_or_default()
                                })
                                .collect(),
                            None => vec![Vec::new(); secs.len()],
                        };

                        for (i, n) in names.iter().enumerate() {
                            if n.is_empty() { continue; }
                            let sh = secs[i];
                            // SHT_NOBITS (.bss) occupies no bytes in the file.
                            let rsize = if sh.1 == 8 { 0 } else { sh.3 };
                            f.sections.push(SectionEntry {
                                name: n.clone(),
                                flags: sh.6,
                                vsize: sh.3,
                                rsize,
                            });
                        }

                        // .comment: deduplicated by range and charged per byte
                        // so duplicate section headers cannot multiply the scan.
                        let mut seen_comments: BTreeSet<(u64, u64)> = BTreeSet::new();
                        for (i, name) in names.iter().enumerate() {
                            if name.as_slice() != b".comment" { continue; }
                            if budget.exhausted() { break; }
                            let (off, size) = (secs[i].2, secs[i].3);
                            if !seen_comments.insert((off, size)) { continue; }
                            if let Some(seg) = slice(data, off, size) {
                                if !budget.charge(seg.len()) { break; }
                                for c in seg.split(|&b| b == 0) {
                                    if !c.is_empty() && c.len() < 256 {
                                        f.comments.insert(c.to_vec());
                                    }
                                }
                            }
                        }

                        // SHT_DYNAMIC (6) sections; the string table is sh_link.
                        let dyn_entsize: u64 = if is64 { 16 } else { 8 };
                        let mut seen_dynamic: BTreeSet<(u64, u64, u32)> = BTreeSet::new();
                        for &(_, sh_type, sh_off, sh_size, sh_entsize, sh_link, _) in &secs {
                            if sh_type != 6 { continue; }
                            if budget.exhausted() { break; }
                            if sh_entsize != 0 && sh_entsize < dyn_entsize { continue; }
                            if !seen_dynamic.insert((sh_off, sh_size, sh_link)) { continue; }
                            found_dynamic = true;
                            let dynstr_data = secs
                                .get(sh_link as usize)
                                .and_then(|st| slice(data, st.2, st.3));
                            let Some(count) = sh_size.checked_div(dyn_entsize) else { continue; };
                            for j in 0..count {
                                // Charge every entry, including ignored tags.
                                if f.imports.len() >= MAX_IMPORT_ENTRIES
                                    || !budget.charge(dyn_entsize as usize)
                                {
                                    break;
                                }
                                let Some(b_u64) = j
                                    .checked_mul(dyn_entsize)
                                    .and_then(|d| sh_off.checked_add(d))
                                else { break; };
                                let Some(b) = usize::try_from(b_u64).ok() else { break; };
                                let tag = if is64 { read_u64(b) } else { read_u32(b).map(u64::from) };
                                let val = if is64 {
                                    b.checked_add(8).and_then(read_u64)
                                } else {
                                    b.checked_add(4).and_then(read_u32).map(u64::from)
                                };
                                let (Some(tag), Some(val)) = (tag, val) else { break; };
                                match tag {
                                    0 => break,
                                    1 => if let Some(sd) = dynstr_data {
                                        if let Ok(val_usize) = usize::try_from(val) {
                                            if let Some(lib) = read_cbytes_budgeted(sd, val_usize, &mut budget) {
                                                f.imports.insert(ImportEntry::ElfNeededLib(lib));
                                            }
                                        }
                                    },
                                    _ => {}
                                }
                            }
                        }

                        // Symbol tables (SHT_SYMTAB=2, SHT_DYNSYM=11). An
                        // sh_entsize smaller than the ABI symbol struct would
                        // step into the middle of entries and loop for billions
                        // of iterations; skip such sections. Every entry is
                        // charged even when st_name == 0.
                        let sym_min: u64 = if is64 { 24 } else { 16 };
                        let mut seen_symtab: BTreeSet<(u64, u64, u64, u32)> = BTreeSet::new();
                        for &(_, sh_type, sh_off, sh_size, sh_entsize, sh_link, _) in &secs {
                            if sh_type != 2 && sh_type != 11 { continue; }
                            if budget.exhausted() { break; }
                            if f.imports.len() >= MAX_IMPORT_ENTRIES
                                && f.exports.len() >= MAX_EXPORT_ENTRIES
                            {
                                break;
                            }
                            let entsize = if sh_entsize == 0 { sym_min } else { sh_entsize };
                            if entsize < sym_min { continue; }
                            if !seen_symtab.insert((sh_off, sh_size, entsize, sh_link)) { continue; }
                            let Some(strtab) = secs.get(sh_link as usize) else { continue; };
                            let Some(sd) = slice(data, strtab.2, strtab.3) else { continue; };
                            let Some(count) = sh_size.checked_div(entsize) else { continue; };
                            let (info_off, shndx_off) = if is64 { (4usize, 6usize) } else { (12, 14) };
                            for k in 0..count {
                                if !budget.charge(entsize as usize) { break; }
                                let Some(b_u64) = k
                                    .checked_mul(entsize)
                                    .and_then(|d| sh_off.checked_add(d))
                                else { break; };
                                let Some(b) = usize::try_from(b_u64).ok() else { break; };
                                let Some(st_name) = read_u32(b) else { break; };
                                if st_name == 0 { continue; }
                                let Some(&st_info) = b.checked_add(info_off).and_then(|o| data.get(o)) else { break; };
                                let Some(shndx_pos) = b.checked_add(shndx_off) else { break; };
                                let st_shndx = if is_le {
                                    ru16(data, shndx_pos).unwrap_or(0)
                                } else {
                                    ru16b(data, shndx_pos).unwrap_or(0)
                                };
                                let Some(sym) = read_cbytes_budgeted(sd, st_name as usize, &mut budget) else { continue };
                                let (bind, typ) = (st_info >> 4, st_info & 0xf);
                                let global = bind == 1 || bind == 2;
                                let exportable = typ == 1 || typ == 2;
                                if st_shndx == 0 && global {
                                    if f.imports.len() < MAX_IMPORT_ENTRIES {
                                        f.imports.insert(ImportEntry::ElfSymbol(sym));
                                    }
                                } else if st_shndx != 0 && global && exportable {
                                    if f.exports.len() < MAX_EXPORT_ENTRIES {
                                        f.exports.insert(sym);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Stripped/packed ELFs without a usable section table: read DT_NEEDED
    // from PT_DYNAMIC in the program headers.
    if !found_dynamic {
        parse_elf_phdr_dynamic(
            data, is64, is_le, e_phoff, e_phentsize, e_phnum, &mut budget, &mut f,
        );
    }

    f.sections.sort();
    Some(f)
}

/// Extract DT_NEEDED library names from program headers (PT_DYNAMIC + PT_LOAD),
/// used when an ELF has no usable section header table.
#[allow(clippy::too_many_arguments)]
fn parse_elf_phdr_dynamic(
    data: &[u8],
    is64: bool,
    is_le: bool,
    e_phoff: u64,
    e_phentsize: u16,
    e_phnum: u16,
    budget: &mut ScanBudget,
    f: &mut Findings,
) {
    let ph_min = if is64 { 56usize } else { 32usize };
    let phentsize = e_phentsize as usize;
    if e_phoff == 0 || phentsize < ph_min {
        return;
    }
    let Ok(phoff) = usize::try_from(e_phoff) else { return; };
    if phoff >= data.len() {
        return;
    }
    let max_phnum = (data.len() - phoff) / phentsize;
    let phnum = (e_phnum as usize).min(max_phnum);
    if phnum == 0 {
        return;
    }

    let read_u32 = |o: usize| if is_le { ru32(data, o) } else { ru32b(data, o) };
    let read_u64 = |o: usize| if is_le { ru64(data, o) } else { ru64b(data, o) };

    let mut loads: Vec<(u64, u64, u64)> = Vec::new(); // (p_offset, p_vaddr, p_filesz)
    let mut dynamic_segments: Vec<(u64, u64)> = Vec::new(); // (p_offset, p_filesz)
    for i in 0..phnum {
        let Some(base) = i
            .checked_mul(phentsize)
            .and_then(|delta| phoff.checked_add(delta))
        else { break; };
        let Some(p_type) = read_u32(base) else { break; };
        let (p_offset, p_vaddr, p_filesz) = if is64 {
            (
                read_u64(base + 8),
                read_u64(base + 16),
                read_u64(base + 32),
            )
        } else {
            (
                read_u32(base + 4).map(u64::from),
                read_u32(base + 8).map(u64::from),
                read_u32(base + 16).map(u64::from),
            )
        };
        let (Some(p_offset), Some(p_vaddr), Some(p_filesz)) = (p_offset, p_vaddr, p_filesz)
        else { break; };
        match p_type {
            1 => loads.push((p_offset, p_vaddr, p_filesz)),     // PT_LOAD
            2 => dynamic_segments.push((p_offset, p_filesz)),   // PT_DYNAMIC
            _ => {}
        }
    }

    let dyn_entsize: u64 = if is64 { 16 } else { 8 };
    for (dyn_off, dyn_size) in dynamic_segments {
        if budget.exhausted() { break; }
        let Some(count) = dyn_size.checked_div(dyn_entsize) else { continue; };
        let mut needed: Vec<u64> = Vec::new();
        let mut strtab_va: Option<u64> = None;
        let mut strtab_size: u64 = 0;
        for j in 0..count {
            if !budget.charge(dyn_entsize as usize) { break; }
            let Some(b_u64) = j
                .checked_mul(dyn_entsize)
                .and_then(|delta| dyn_off.checked_add(delta))
            else { break; };
            let Some(b) = usize::try_from(b_u64).ok() else { break; };
            let (tag, val) = if is64 {
                let Some(tag) = read_u64(b) else { break; };
                let Some(val) = b.checked_add(8).and_then(read_u64) else { break; };
                (tag as i64, val)
            } else {
                let Some(tag) = read_u32(b) else { break; };
                let Some(val) = b.checked_add(4).and_then(read_u32) else { break; };
                (i64::from(tag as i32), u64::from(val))
            };
            match tag {
                0 => break,                 // DT_NULL
                1 => if needed.len() < MAX_IMPORT_ENTRIES {
                    needed.push(val);       // DT_NEEDED
                },
                5 => strtab_va = Some(val), // DT_STRTAB
                10 => strtab_size = val,    // DT_STRSZ
                _ => {}
            }
        }
        let Some(strtab_va) = strtab_va else { continue; };
        if strtab_size == 0 {
            continue;
        }
        // Map the string table's virtual address through a PT_LOAD segment.
        let Some(file_off) = loads.iter().find_map(|&(p_offset, p_vaddr, p_filesz)| {
            let delta = strtab_va.checked_sub(p_vaddr)?;
            if delta < p_filesz {
                p_offset.checked_add(delta)
            } else {
                None
            }
        }) else { continue; };
        let Some(sd) = slice(data, file_off, strtab_size) else { continue; };
        for name_off in needed {
            if f.imports.len() >= MAX_IMPORT_ENTRIES || budget.exhausted() { break; }
            if let Ok(off) = usize::try_from(name_off) {
                if let Some(lib) = read_cbytes_budgeted(sd, off, budget) {
                    f.imports.insert(ImportEntry::ElfNeededLib(lib));
                }
            }
        }
    }
}


#[derive(Clone)]
struct PeSection {
    name: Vec<u8>,
    vaddr: u32,
    vsize: u32,
    rawsize: u32,
    rawptr: u32,
    chars: u32,
}

fn rva_to_off(secs: &[PeSection], rva: u32) -> Option<usize> {
    for s in secs {
        if rva >= s.vaddr {
            let delta = rva - s.vaddr;
            if delta < s.rawsize {
                let file_off = s.rawptr.checked_add(delta)?;
                return usize::try_from(file_off).ok();
            }
        }
    }
    None
}

fn parse_pe(data: &[u8]) -> Option<Findings> {
    if data.len() < 64 || !data.starts_with(b"MZ") { return None; }
    let pe_off = ru32(data, 0x3c)? as usize;
    if data.get(pe_off..pe_off.checked_add(4)?)? != b"PE\0\0" { return None; }

    let coff = pe_off.checked_add(4)?;
    let machine      = ru16(data, coff)?;
    let num_sections = ru16(data, coff.checked_add(2)?)? as usize;
    let opt_size     = ru16(data, coff.checked_add(16)?)? as usize;
    let opt          = coff.checked_add(20)?;
    let magic        = ru16(data, opt)?;

    let (nrva_off, dd_off, ptr_bits) = match magic {
        0x10b => (92usize,  96usize,  32u32),
        0x20b => (108usize, 112usize, 64u32),
        _ => return None,
    };
    // NumberOfRvaAndSizes must lie inside the optional header. Directory
    // entries are read only when both opt_size and this count include them;
    // otherwise opt + dd_off would run into the section header table.
    if opt_size < nrva_off + 4 {
        return None;
    }
    let nrva = ru32(data, opt.checked_add(nrva_off)?)?;

    let sec_tab = opt.checked_add(opt_size)?;
    let mut secs: Vec<PeSection> = Vec::with_capacity(num_sections);
    for i in 0..num_sections {
        let b = sec_tab.checked_add(i.checked_mul(40)?)?;
        let nb = data.get(b..b.checked_add(8)?)?;
        let name: Vec<u8> = nb.iter().take_while(|&&c| c != 0).copied().collect();
        let vsize   = ru32(data, b.checked_add(8)?)?;
        let vaddr   = ru32(data, b.checked_add(12)?)?;
        let rawsize = ru32(data, b.checked_add(16)?)?;
        let rawptr  = ru32(data, b.checked_add(20)?)?;
        let chars   = ru32(data, b.checked_add(36)?)?;
        secs.push(PeSection { name, vaddr, vsize, rawsize, rawptr, chars });
    }

    let mut budget = ScanBudget::new();

    let mut f = Findings::default();
    f.format = "PE";
    f.arch = match machine {
        0x14c => "x86", 0x8664 => "x86_64", 0xaa64 => "AArch64",
        0x1c0 => "ARM", 0x1c4 => "ARMNT", _ => "other",
    }.to_string();
    for s in &secs {
        if s.name.is_empty() { continue; }
        f.sections.push(SectionEntry {
            name: s.name.clone(),
            flags: u64::from(s.chars),
            vsize: u64::from(s.vsize),
            rsize: u64::from(s.rawsize),
        });
    }

    let imp_rva = if nrva >= 2 && opt_size >= dd_off + 16 {
        opt.checked_add(dd_off).and_then(|o| o.checked_add(8)).and_then(|o| ru32(data, o)).unwrap_or(0)
    } else {
        0
    };
    if imp_rva != 0 {
        if let Some(mut id_off) = rva_to_off(&secs, imp_rva) {
            const MAX_IMPORT_DLLS: usize = 16_384;
            // Global cap across all descriptors: a crafted file could otherwise
            // combine 16k descriptors with a shared 65k-thunk table for >1e9
            // iterations and allocations.
            const MAX_TOTAL_THUNKS: usize = 262_144;
            let mut total_thunks: usize = 0;
            'dlls: for _ in 0..MAX_IMPORT_DLLS {
                if id_off.checked_add(20).map_or(true, |end| end > data.len()) { break; }
                let ilt  = ru32(data, id_off).unwrap_or(0);
                let name = id_off.checked_add(12).and_then(|o| ru32(data, o)).unwrap_or(0);
                let iat  = id_off.checked_add(16).and_then(|o| ru32(data, o)).unwrap_or(0);
                if ilt == 0 && name == 0 && iat == 0 { break; }

                let dll_lower: Vec<u8> = rva_to_off(&secs, name)
                    .and_then(|o| read_cbytes_budgeted(data, o, &mut budget))
                    .map(|mut b| { b.make_ascii_lowercase(); b })
                    .unwrap_or_else(|| b"?".to_vec());

                let thunk_rva = if ilt != 0 { ilt } else { iat };
                if let Some(mut toff) = rva_to_off(&secs, thunk_rva) {
                    let sz = if ptr_bits == 64 { 8usize } else { 4usize };
                    const MAX_THUNKS: usize = 65_536;
                    for _ in 0..MAX_THUNKS {
                        if total_thunks >= MAX_TOTAL_THUNKS
                            || f.imports.len() >= MAX_IMPORT_ENTRIES
                            || budget.exhausted()
                        {
                            break 'dlls;
                        }
                        // Charge every thunk (ordinal ones included) so the
                        // scan budget covers ordinal-only import tables too.
                        if !budget.charge(sz) {
                            break 'dlls;
                        }
                        total_thunks += 1;
                        let tv = if ptr_bits == 64 {
                            let Some(v) = ru64(data, toff) else { break };
                            v
                        } else {
                            let Some(v) = ru32(data, toff) else { break };
                            v as u64
                        };
                        if tv == 0 { break; }
                        let hi_bit = 1u64 << (ptr_bits - 1);
                        if tv & hi_bit == 0 {
                            if let Ok(rva32) = u32::try_from(tv & 0x7fff_ffff) {
                                if let Some(hn) = rva_to_off(&secs, rva32) {
                                    if let Some(name_off) = hn.checked_add(2) {
                                        if let Some(fname) =
                                            read_cbytes_budgeted(data, name_off, &mut budget)
                                        {
                                            f.imports.insert(ImportEntry::PeNamed {
                                                dll_lower: dll_lower.clone(),
                                                func: fname,
                                            });
                                        }
                                    }
                                }
                            }
                        } else {
                            f.imports.insert(ImportEntry::PeOrdinal {
                                dll_lower: dll_lower.clone(),
                                ordinal: tv & 0xffff,
                            });
                        }
                        let Some(next_toff) = toff.checked_add(sz) else { break };
                        toff = next_toff;
                    }
                }
                let Some(next_id) = id_off.checked_add(20) else { break };
                id_off = next_id;
            }
        }
    }

    let exp_rva = if nrva >= 1 && opt_size >= dd_off + 8 {
        opt.checked_add(dd_off).and_then(|o| ru32(data, o)).unwrap_or(0)
    } else {
        0
    };
    if exp_rva != 0 {
        if let Some(eo) = rva_to_off(&secs, exp_rva) {
            let n_names = eo.checked_add(24).and_then(|o| ru32(data, o)).unwrap_or(0) as usize;
            let names_rva = eo.checked_add(32).and_then(|o| ru32(data, o)).unwrap_or(0);
            if let Some(no) = rva_to_off(&secs, names_rva) {
                let capped_names = n_names.min(MAX_EXPORT_ENTRIES);
                for i in 0..capped_names {
                    if budget.exhausted() || f.exports.len() >= MAX_EXPORT_ENTRIES { break; }
                    let Some(entry_off) = i.checked_mul(4).and_then(|x| no.checked_add(x)) else { break };
                    let Some(nr) = ru32(data, entry_off) else { break };
                    if let Some(o) = rva_to_off(&secs, nr) {
                        if let Some(n) = read_cbytes_budgeted(data, o, &mut budget) {
                            f.exports.insert(n);
                        }
                    }
                }
            }
        }
    }

    const MAX_RDATA_STRINGS: usize = 65_536;
    const MARKERS: [&str; 7] = ["rustc", "golang", "go.buildinfo", "msvc", "clang", "gcc ", "go1."];
    // Duplicate section headers pointing at the same bytes are scanned once,
    // and every scanned byte is charged to the shared budget.
    let mut seen_rdata_ranges: BTreeSet<(usize, usize)> = BTreeSet::new();
    for s in &secs {
        if s.name.as_slice() != b".rdata" && s.name.as_slice() != b".rodata" { continue; }
        if budget.exhausted() { break; }
        let start = s.rawptr as usize;
        let end = start.saturating_add(s.rawsize as usize).min(data.len());
        if start >= end { continue; }
        if !seen_rdata_ranges.insert((start, end)) { continue; }
        if !budget.charge(end - start) { break; }
        for_each_ascii_string(&data[start..end], 8, |txt| {
            if f.rdata_strings.len() >= MAX_RDATA_STRINGS {
                return;
            }
            if MARKERS.iter().any(|m| contains_ascii_ignore_case(txt, m)) {
                f.rdata_strings.insert(txt.to_string());
            }
        });
    }

    f.sections.sort();
    Some(f)
}


fn for_each_ascii_string(data: &[u8], min_len: usize, mut emit: impl FnMut(&str)) {
    let mut start = 0usize;
    for i in 0..=data.len() {
        let printable = i < data.len() && (data[i].is_ascii_graphic() || data[i] == b' ');
        if printable {
            continue;
        }
        if i - start >= min_len {
            if let Ok(s) = std::str::from_utf8(&data[start..i]) {
                emit(s);
            }
        }
        start = i + 1;
    }
}

fn contains_ascii_ignore_case(haystack: &str, needle: &str) -> bool {
    let (h, n) = (haystack.as_bytes(), needle.as_bytes());
    !n.is_empty() && h.len() >= n.len() && h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}


fn is_rust_legacy(s: &str) -> bool {
    s.starts_with("_ZN") && s.ends_with('E') && s.contains("17h")
}
fn is_rust_v0(s: &str) -> bool {
    s.starts_with("_RN") || (s.starts_with("_R") && s.len() > 4 && s.as_bytes()[2].is_ascii_uppercase())
}
fn is_cpp_itanium(s: &str) -> bool {
    if !s.starts_with("_Z") || s.len() < 3 { return false; }
    let c = s.as_bytes()[2];
    c.is_ascii_digit() || c.is_ascii_uppercase()
}

/// Matches a Go release marker like `go1.21` (the dot must be followed by a
/// digit), so an arbitrary string containing the bare prefix `go1.` does not
/// count as a compiler marker.
fn contains_go_version(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i + 4 <= bytes.len() {
        if &bytes[i..i + 4] == b"go1." {
            if bytes.get(i + 4).is_some_and(u8::is_ascii_digit) {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn detect_language(f: &Findings) -> String {
    let mut score: Vec<(&'static str, u32)> = vec![
        ("Rust", 0), ("C++", 0), ("Go", 0), ("C", 0),
    ];
    let mut add = |lang: &'static str, v: u32| {
        if let Some(e) = score.iter_mut().find(|(l, _)| *l == lang) {
            e.1 = e.1.saturating_add(v);
        }
    };

    for c in &f.comments {
        let lc = String::from_utf8_lossy(c).to_lowercase();
        if lc.contains("rustc")                        { add("Rust", 100); }
        if contains_go_version(&lc) || lc.contains("golang") { add("Go", 100); }
        if lc.contains("clang")                        { add("C", 30); add("C++", 30); }
        if lc.contains("gnu c") || lc.contains("gcc")  { add("C", 30); add("C++", 30); }
        if lc.contains("msvc") || lc.contains("microsoft") { add("C", 20); add("C++", 20); }
    }

    let sym_strings = f.exports.iter()
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .chain(f.imports.iter().map(|i| i.display()));

    for sym in sym_strings {
        if is_rust_legacy(&sym) || is_rust_v0(&sym)           { add("Rust", 40); }
        else if is_cpp_itanium(&sym)                          { add("C++", 40); }
        let lc = sym.to_lowercase();
        if lc.contains("rust_begin_unwind") || lc.contains("__rust") { add("Rust", 60); }
        if lc.contains("runtime.main") || lc.contains("runtime.goexit")
            || lc.contains("runtime.morestack")               { add("Go", 100); }
        if sym.starts_with("go.") || lc.contains("golang.")   { add("Go", 40); }
        if lc.contains("__cxa_") || lc.contains("operator new") { add("C++", 40); }
    }

    for imp in &f.imports {
        let lc = imp.display().to_lowercase();
        if lc.contains("vcruntime") || lc.contains("msvcp") || lc.contains("ucrtbase") {
            add("C++", 15); add("Rust", 10);
        }
        if lc.contains("libstdc++") || lc.contains("libgcc_s") { add("C++", 30); }
        if lc.contains("libc.so") || lc.contains("libc.so.6")  { add("C", 5); }
        if lc.contains("libgo") || lc.contains("golang")       { add("Go", 60); }
    }

    for s in &f.sections {
        let n = s.name.as_slice();
        if n == b".note.go.buildid" || n == b".gopclntab" { add("Go", 100); }
        if n == b".rustc"                                 { add("Rust", 100); }
    }

    for s in &f.rdata_strings {
        let lc = s.to_lowercase();
        if lc.contains("rustc") || lc.contains("__rust")        { add("Rust", 60); }
        if lc.contains("go.buildinfo") || lc.contains("golang") { add("Go", 60); }
        if lc.contains("clang") || lc.contains("msvc")          { add("C", 20); add("C++", 20); }
    }

    // Explicit tie-break: the earlier entry in [Rust, C++, Go, C] wins, so a
    // GCC/Clang `.comment` that scores C and C++ equally resolves to C++
    // instead of depending on `max_by_key`'s last-element behaviour.
    let mut best: Option<(&'static str, u32)> = None;
    for (lang, value) in score {
        if value > 0 && best.is_none_or(|(_, best_value)| value > best_value) {
            best = Some((lang, value));
        }
    }
    best.map(|(lang, _)| lang.to_string())
        .unwrap_or_else(|| "Unknown".into())
}


fn structural_hash(f: &Findings, lang: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();

    hasher.update_len_prefixed(b"ith-structural-hash-v3");
    hasher.update_len_prefixed(f.format.as_bytes());
    hasher.update_len_prefixed(f.arch.as_bytes());
    // `lang` is a heuristic derived from comments, symbol shapes, section names
    // and compiler marker strings, so those inputs reach the digest through this
    // field even though the raw strings are not hashed themselves.
    hasher.update_len_prefixed(lang.as_bytes());

    hasher.update_u64(f.imports.len() as u64);
    for imp in &f.imports {
        match imp {
            ImportEntry::ElfNeededLib(lib) => {
                hasher.update(&[0x01]);
                hasher.update_len_prefixed(lib);
            }
            ImportEntry::ElfSymbol(sym) => {
                hasher.update(&[0x02]);
                hasher.update_len_prefixed(sym);
            }
            ImportEntry::PeNamed { dll_lower, func } => {
                hasher.update(&[0x03]);
                hasher.update_len_prefixed(dll_lower);
                hasher.update_len_prefixed(func);
            }
            ImportEntry::PeOrdinal { dll_lower, ordinal } => {
                hasher.update(&[0x04]);
                hasher.update_len_prefixed(dll_lower);
                hasher.update_u64(*ordinal);
            }
        }
    }

    hasher.update_u64(f.exports.len() as u64);
    for exp in &f.exports {
        hasher.update_len_prefixed(exp);
    }

    hasher.update_u64(f.sections.len() as u64);
    for sec in &f.sections {
        hasher.update_len_prefixed(&sec.name);
        hasher.update_u64(sec.flags);
        hasher.update_u64(sec.vsize);
        hasher.update_u64(sec.rsize);
    }

    hasher.finalize()
}


/// Entry point shared by the standalone `ith_metadata` binary and `ith_hash /metadata`.
pub fn run_mode(args: &[OsString]) {
    // `env::args()` panics on non-UTF-8 arguments; binary paths must tolerate them.
    let program = args
        .first()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    // Exactly one positional path; `--` ends flag parsing (paths may start
    // with `/` on Unix). Extra positionals are rejected instead of ignored.
    let mut positional: Vec<&OsString> = Vec::new();
    let mut end_of_flags = false;
    for arg in args.iter().skip(1) {
        if !end_of_flags {
            if let Some(s) = arg.to_str() {
                if s == "--" {
                    end_of_flags = true;
                    continue;
                }
            }
        }
        positional.push(arg);
    }
    if positional.len() != 1 {
        eprintln!("usage: {} [--] <binary>", sanitize_display(&program));
        process::exit(1);
    }
    let path = std::path::PathBuf::from(positional[0]);
    let data = match read_regular_file(&path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("read error: {}", sanitize_display(&e.to_string()));
            process::exit(1);
        }
    };

    let findings = if data.starts_with(b"\x7fELF") {
        parse_elf(&data)
    } else if data.starts_with(b"MZ") {
        parse_pe(&data)
    } else {
        None
    };

    let f = match findings {
        Some(f) => f,
        None => { eprintln!("unrecognized or malformed binary"); process::exit(1); }
    };

    let lang = detect_language(&f);
    let h    = structural_hash(&f, &lang);
    let hex: String = h.iter().map(|b| format!("{:02x}", b)).collect();

    println!("=== Binary: {} ===", sanitize_path(&path));
    println!("Format    : {}", f.format);
    println!("Arch      : {}", f.arch);
    println!("Language  : {}", lang);
    println!("Sections  : {}", f.sections.len());
    println!("Imports   : {}", f.imports.len());
    println!("Exports   : {}", f.exports.len());
    println!();

    if !f.comments.is_empty() {
        println!("--- Compiler comments ---");
        for c in f.comments.iter().take(8) {
            println!("  {}", sanitize_display(&String::from_utf8_lossy(c)));
        }
        println!();
    }
    if !f.rdata_strings.is_empty() {
        println!("--- .rdata artifacts ---");
        for c in f.rdata_strings.iter().take(5) {
            println!("  {}", sanitize_display(c));
        }
        println!();
    }

    println!("--- Imports (first 30) ---");
    for i in f.imports.iter().take(30) {
        println!("  {}", sanitize_display(&i.display()));
    }
    println!();

    println!("--- Exports (first 30) ---");
    for e in f.exports.iter().take(30) {
        println!("  {}", sanitize_display(&String::from_utf8_lossy(e)));
    }
    println!();

    println!("=== Structural SHA-256 ===");
    println!("{hex}");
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

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn sha(data: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(data);
        to_hex(&hasher.finalize())
    }

    fn findings() -> Findings {
        Findings {
            format: "PE",
            arch: "x86_64".to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn sha256_handles_every_padding_boundary() {
        let cases = [
            (55usize, "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"),
            (56, "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"),
            (63, "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34"),
            (64, "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"),
            (65, "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0"),
            (1_000, "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"),
        ];
        for (len, expected) in cases {
            let data = vec![b'a'; len];
            assert_eq!(sha(&data), expected, "SHA-256 mismatch at {len} bytes");
        }
    }

    #[test]
    fn sha256_streaming_matches_one_shot() {
        let data: Vec<u8> = (0..300u32).map(|i| (i.wrapping_mul(31) ^ 0x5A) as u8).collect();
        let expected = sha(&data);
        for split in [0usize, 1, 55, 56, 63, 64, 65, 127, 128, 129, 299, 300] {
            let mut hasher = Sha256::new();
            hasher.update(&data[..split]);
            hasher.update(b"");
            hasher.update(&data[split..]);
            assert_eq!(to_hex(&hasher.finalize()), expected, "streaming split at {split}");
        }
    }

    #[test]
    fn sha256_is_length_prefixed_and_field_separated() {
        let mut a = Sha256::new();
        a.update_len_prefixed(b"a");
        let prefix_a = to_hex(&a.finalize());

        let mut b = Sha256::new();
        b.update_len_prefixed(b"");
        b.update_len_prefixed(b"a");
        assert_ne!(prefix_a, to_hex(&b.finalize()));

        let mut c = Sha256::new();
        c.update_u64(1);
        assert_ne!(prefix_a, to_hex(&c.finalize()));
    }

    #[test]
    fn sha256_scales_to_a_megabyte() {
        let data = vec![b'a'; 1_000_000];
        assert_eq!(
            sha(&data),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn readers_are_endian_and_bounds_correct() {
        let data: Vec<u8> = (0..16u8).collect();
        assert_eq!(ru16(&data, 0), Some(0x0100));
        assert_eq!(ru32(&data, 0), Some(0x0302_0100));
        assert_eq!(ru64(&data, 0), Some(0x0706_0504_0302_0100));
        assert_eq!(ru16b(&data, 0), Some(0x0001));
        assert_eq!(ru32b(&data, 0), Some(0x0001_0203));
        assert_eq!(ru64b(&data, 0), Some(0x0001_0203_0405_0607));
        assert_eq!(ru16(&data, 15), None);
        assert_eq!(ru32(&data, 13), None);
        assert_eq!(ru64(&data, 9), None);
        assert_eq!(ru32(&data, usize::MAX), None);
        assert_eq!(ru64b(&data, usize::MAX), None);
        assert_eq!(slice(&data, 8, 8), Some(&data[8..]));
        assert_eq!(slice(&data, 8, 9), None);
        assert_eq!(slice(&data, u64::MAX, 1), None);
        assert_eq!(slice(&data, 0, u64::MAX), None);
    }

    #[test]
    fn cstring_reader_stops_at_nul_and_rejects_truncation() {
        let mut budget = ScanBudget::new();
        assert_eq!(read_cbytes_budgeted(b"abc\0def", 0, &mut budget).as_deref(), Some(&b"abc"[..]));
        assert_eq!(read_cbytes_budgeted(b"abc\0def\0", 4, &mut budget).as_deref(), Some(&b"def"[..]));
        assert_eq!(read_cbytes_budgeted(b"abc", 0, &mut budget), None);
        assert_eq!(read_cbytes_budgeted(b"abc\0", 4, &mut budget), None);
        assert_eq!(read_cbytes_budgeted(b"\0", 0, &mut budget).as_deref(), Some(&b""[..]));

        // Unterminated scans are charged and eventually exhaust the budget.
        let mut small = ScanBudget { remaining: 8 };
        assert_eq!(read_cbytes_budgeted(b"abcdefghij", 0, &mut small), None);
        assert_eq!(small.remaining, 0);
        assert_eq!(read_cbytes_budgeted(b"a\0", 0, &mut small), None);
    }

    #[test]
    fn ascii_string_scanner_respects_minimum_and_boundaries() {
        let mut seen = Vec::new();
        for_each_ascii_string(b"rust\0\0go1.20\0\xff\xfehi", 3, |s| seen.push(s.to_string()));
        assert_eq!(seen, ["rust".to_string(), "go1.20".to_string()]);

        let mut all = Vec::new();
        for_each_ascii_string(b"a b\ncd", 1, |s| all.push(s.to_string()));
        assert_eq!(all, ["a b".to_string(), "cd".to_string()]);

        let mut none = Vec::new();
        for_each_ascii_string(b"", 1, |s| none.push(s.to_string()));
        assert!(none.is_empty());
    }

    #[test]
    fn language_detection_uses_structural_markers() {
        assert_eq!(detect_language(&findings()), "Unknown");

        let mut rust = findings();
        rust.sections.push(SectionEntry {
            name: b".rustc".to_vec(),
            flags: 0,
            vsize: 0,
            rsize: 0,
        });
        assert_eq!(detect_language(&rust), "Rust");

        let mut go = findings();
        go.exports.insert(b"runtime.main".to_vec());
        assert_eq!(detect_language(&go), "Go");

        let mut cpp = findings();
        cpp.exports.insert(b"_Z3foov".to_vec());
        assert_eq!(detect_language(&cpp), "C++");

        let mut commented = findings();
        commented.comments.insert(b"rustc version 1.99.1".to_vec());
        assert_eq!(detect_language(&commented), "Rust");
    }

    #[test]
    fn structural_hash_binds_every_structural_field() {
        let base = findings();
        let baseline = structural_hash(&base, "Unknown");
        assert_eq!(structural_hash(&findings(), "Unknown"), baseline);

        let mut arch = findings();
        arch.arch = "x86".to_string();
        assert_ne!(structural_hash(&arch, "Unknown"), baseline);

        let mut lang = findings();
        assert_ne!(structural_hash(&lang, "Rust"), baseline);

        let mut sec = findings();
        sec.sections.push(SectionEntry { name: b".text".to_vec(), flags: 0x6000_0020, vsize: 100, rsize: 96 });
        let with_section = structural_hash(&sec, "Unknown");
        assert_ne!(with_section, baseline);
        let mut sec2 = findings();
        sec2.sections.push(SectionEntry { name: b".text".to_vec(), flags: 0x6000_0020, vsize: 100, rsize: 96 });
        assert_eq!(structural_hash(&sec2, "Unknown"), with_section);

        let mut flag = findings();
        flag.sections.push(SectionEntry { name: b".text".to_vec(), flags: 0, vsize: 100, rsize: 96 });
        assert_ne!(structural_hash(&flag, "Unknown"), with_section);

        // Multiplicity must count: a second byte-identical header is a different
        // binary, even though the set of (name, flags, vsize, rsize) tuples is not.
        let mut dup = findings();
        for _ in 0..2 {
            dup.sections.push(SectionEntry { name: b".text".to_vec(), flags: 0x6000_0020, vsize: 100, rsize: 96 });
        }
        assert_ne!(structural_hash(&dup, "Unknown"), with_section);

        // Order independence must survive the switch away from a set.
        let mut reversed = findings();
        let mut entries = vec![
            SectionEntry { name: b".data".to_vec(), flags: 0x4000_0040, vsize: 8, rsize: 8 },
            SectionEntry { name: b".text".to_vec(), flags: 0x6000_0020, vsize: 100, rsize: 96 },
        ];
        for e in entries.drain(..).rev() {
            reversed.sections.push(e);
        }
        reversed.sections.sort();
        let mut forward = findings();
        for e in [
            SectionEntry { name: b".data".to_vec(), flags: 0x4000_0040, vsize: 8, rsize: 8 },
            SectionEntry { name: b".text".to_vec(), flags: 0x6000_0020, vsize: 100, rsize: 96 },
        ] {
            forward.sections.push(e);
        }
        forward.sections.sort();
        assert_eq!(structural_hash(&reversed, "Unknown"), structural_hash(&forward, "Unknown"));

        let mut imp = findings();
        imp.imports.insert(ImportEntry::PeNamed { dll_lower: b"kernel32.dll".to_vec(), func: b"CreateFileW".to_vec() });
        assert_ne!(structural_hash(&imp, "Unknown"), baseline);

        let mut exp = findings();
        exp.exports.insert(b"main".to_vec());
        assert_ne!(structural_hash(&exp, "Unknown"), baseline);

        let mut unrelated = findings();
        unrelated.comments.insert(b"noise".to_vec());
        unrelated.rdata_strings.insert("noise".to_string());
        assert_eq!(structural_hash(&unrelated, "Unknown"), baseline, "comments and rdata strings are not part of the structural hash");

        // ...but they are not inert either: the language heuristic is part of the
        // digest and it reads compiler marker strings, so a *marker* in .rdata or
        // .comment does move the hash. Pin that behaviour instead of implying the
        // strings are ignored outright.
        let mut marker = findings();
        marker.rdata_strings.insert("clang version 18.1.8".to_string());
        let marker_lang = detect_language(&marker);
        assert_eq!(marker_lang, "C++");
        assert_ne!(structural_hash(&marker, &marker_lang), baseline);

        let mut marker_comment = findings();
        marker_comment.comments.insert(b"rustc version 1.99.1".to_vec());
        let comment_lang = detect_language(&marker_comment);
        assert_eq!(comment_lang, "Rust");
        assert_ne!(structural_hash(&marker_comment, &comment_lang), baseline);

        lang.arch = "x86_64".to_string();
        assert_eq!(structural_hash(&lang, "Rust"), structural_hash(&findings(), "Rust"));
    }

    fn elf32_fixture() -> Vec<u8> {
        let mut data = vec![0u8; 160];
        data[..4].copy_from_slice(b"\x7fELF");
        data[4] = 1;
        data[5] = 1;
        data[18..20].copy_from_slice(&0x3eu16.to_le_bytes());
        data[32..36].copy_from_slice(&64u32.to_le_bytes());
        data[46..48].copy_from_slice(&40u16.to_le_bytes());
        data[48..50].copy_from_slice(&2u16.to_le_bytes());
        data[50..52].copy_from_slice(&1u16.to_le_bytes());
        let s1 = 64 + 40;
        data[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes());
        data[s1 + 4..s1 + 8].copy_from_slice(&3u32.to_le_bytes());
        data[s1 + 16..s1 + 20].copy_from_slice(&152u32.to_le_bytes());
        data[s1 + 20..s1 + 24].copy_from_slice(&8u32.to_le_bytes());
        data[152..160].copy_from_slice(b"\0.shstr\0");
        data
    }

    #[test]
    fn elf_parser_handles_a_minimal_valid_object() {
        let f = parse_elf(&elf32_fixture()).expect("minimal ELF fixture must parse");
        assert_eq!(f.format, "ELF");
        assert_eq!(f.arch, "x86_64");
        assert!(f.sections.iter().any(|s| s.name == b".shstr"));
        assert!(parse_elf(b"\x7fELF").is_none());
        assert!(parse_elf(&[0u8; 200]).is_none());
    }

    #[test]
    fn parsers_never_panic_on_hostile_prefixes() {
        let mut seed = 0x1234_5678u64;
        for _ in 0..300 {
            let len = 64 + (seed as usize % 512);
            let mut data = vec![0u8; len];
            for b in data.iter_mut() {
                seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                *b = (seed >> 33) as u8;
            }
            let mut pe = data.clone();
            pe[..2].copy_from_slice(b"MZ");
            let mut elf = data.clone();
            elf[..4].copy_from_slice(b"\x7fELF");
            let _ = parse_pe(&pe);
            let _ = parse_elf(&elf);
        }
    }

    #[test]
    fn pe_parser_reads_the_running_test_binary() {
        let path = std::env::current_exe().expect("test executable path");
        let data = read_regular_file(&path).expect("read the test executable");
        let f = parse_pe(&data).expect("the test executable must parse as PE");
        assert_eq!(f.format, "PE");
        assert_eq!(f.arch, "x86_64");
        assert!(!f.sections.is_empty(), "a real PE must report sections");
        assert!(parse_elf(&data).is_none());
        for cut in [64usize, 128, 256, 1024] {
            if cut < data.len() {
                let _ = parse_pe(&data[..cut]);
            }
        }
    }

    // ── Hostile-parser regression fixtures ──────────────────────────────────

    fn put_u16(data: &mut [u8], off: usize, value: u16) {
        data[off..off + 2].copy_from_slice(&value.to_le_bytes());
    }
    fn put_u32(data: &mut [u8], off: usize, value: u32) {
        data[off..off + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn put_u64(data: &mut [u8], off: usize, value: u64) {
        data[off..off + 8].copy_from_slice(&value.to_le_bytes());
    }

    /// PE32 with `num_dlls` import descriptors (distinct 5-byte DLL names), all
    /// sharing one `num_thunks`-entry ordinal thunk table.
    fn pe32_ordinal_bomb(num_dlls: usize, num_thunks: usize) -> Vec<u8> {
        let pe_off = 0x40usize;
        let opt_off = pe_off + 24;
        let opt_size = 224usize;
        let sec_tab = opt_off + opt_size;
        let raw = 0x1000usize;
        let import_off = raw;
        let thunk_off = import_off + num_dlls * 20;
        let name_off = thunk_off + (num_thunks + 1) * 4;
        let total = name_off + num_dlls * 6;
        let mut data = vec![0u8; total];
        data[..2].copy_from_slice(b"MZ");
        put_u32(&mut data, 0x3c, pe_off as u32);
        data[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
        put_u16(&mut data, pe_off + 4, 0x14c);
        put_u16(&mut data, pe_off + 6, 1);
        put_u16(&mut data, pe_off + 20, opt_size as u16);
        put_u16(&mut data, opt_off, 0x10b);
        put_u32(&mut data, opt_off + 92, 16);
        put_u32(&mut data, opt_off + 104, import_off as u32);
        put_u32(&mut data, opt_off + 108, (num_dlls * 20) as u32);
        data[sec_tab..sec_tab + 6].copy_from_slice(b".data\0");
        put_u32(&mut data, sec_tab + 8, total as u32);
        put_u32(&mut data, sec_tab + 12, raw as u32);
        put_u32(&mut data, sec_tab + 16, total as u32);
        put_u32(&mut data, sec_tab + 20, raw as u32);
        put_u32(&mut data, sec_tab + 36, 0xC000_0040);
        for i in 0..num_dlls {
            let d = import_off + i * 20;
            put_u32(&mut data, d, thunk_off as u32);
            put_u32(&mut data, d + 12, (name_off + i * 6) as u32);
            put_u32(&mut data, d + 16, thunk_off as u32);
            let n = name_off + i * 6;
            data[n] = b'd';
            data[n + 1..n + 5].copy_from_slice(format!("{:04x}", i % 0x10000).as_bytes());
            data[n + 5] = 0;
        }
        for j in 0..num_thunks {
            put_u32(&mut data, thunk_off + j * 4, 0x8000_0000 | ((j as u32 + 1) & 0xffff));
        }
        data
    }

    /// Minimal PE32 whose optional header ends at `opt_size` and whose section
    /// header starts right there (so truncated-directory reads would land on
    /// the section header, which begins with the valid RVA `raw`).
    fn pe32_truncated_optional_fixture(opt_size: usize, nrva: u32) -> Vec<u8> {
        let pe_off = 0x40usize;
        let opt_off = pe_off + 24;
        let sec_tab = opt_off + opt_size;
        let raw = 0x1000usize;
        let mut data = vec![0u8; raw + 0x100];
        data[..2].copy_from_slice(b"MZ");
        put_u32(&mut data, 0x3c, pe_off as u32);
        data[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
        put_u16(&mut data, pe_off + 4, 0x14c);
        put_u16(&mut data, pe_off + 6, 1);
        put_u16(&mut data, pe_off + 20, opt_size as u16);
        put_u16(&mut data, opt_off, 0x10b);
        if opt_size >= 96 {
            put_u32(&mut data, opt_off + 92, nrva);
        }
        if opt_size >= 112 {
            put_u32(&mut data, opt_off + 104, raw as u32);
        }
        // Section header begins with the little-endian RVA 0x1000.
        put_u32(&mut data, sec_tab, raw as u32);
        put_u32(&mut data, sec_tab + 8, 0x100);
        put_u32(&mut data, sec_tab + 12, raw as u32);
        put_u32(&mut data, sec_tab + 16, 0x100);
        put_u32(&mut data, sec_tab + 20, raw as u32);
        put_u32(&mut data, sec_tab + 36, 0x4000_0040);
        // Import descriptor at raw -> one ordinal thunk.
        put_u32(&mut data, raw, (raw + 64) as u32);
        put_u32(&mut data, raw + 16, (raw + 64) as u32);
        put_u32(&mut data, raw + 64, 0x8000_0001);
        data
    }

    #[test]
    fn pe_ordinal_import_bomb_is_bounded() {
        use std::time::{Duration, Instant};
        let data = pe32_ordinal_bomb(16_384, 65_536);
        assert!(data.len() < 700 * 1024, "fixture is {} bytes", data.len());
        let start = Instant::now();
        let f = parse_pe(&data).expect("bomb fixture must still parse");
        let elapsed = start.elapsed();
        assert!(
            f.imports.len() <= MAX_IMPORT_ENTRIES,
            "imports grew past the cap: {}",
            f.imports.len()
        );
        assert!(
            elapsed < Duration::from_secs(10),
            "ordinal bomb took {elapsed:?} (cap bypassed?)"
        );
    }

    #[test]
    fn pe_data_directories_respect_optional_header_bounds() {
        // Truncated optional header: the second directory entry would sit on
        // the section header, which encodes a valid RVA in its first 4 bytes.
        let truncated = pe32_truncated_optional_fixture(104, 16);
        let f = parse_pe(&truncated).expect("fixture parses");
        assert!(f.imports.is_empty(), "import directory read past opt_size");

        // Same file with the import directory inside the optional header.
        let full = pe32_truncated_optional_fixture(112, 16);
        let f = parse_pe(&full).expect("fixture parses");
        assert_eq!(f.imports.len(), 1, "in-bounds import directory must be parsed");
        assert!(f.imports.contains(&ImportEntry::PeOrdinal {
            dll_lower: b"?".to_vec(),
            ordinal: 1,
        }));

        // Enough opt_size, but NumberOfRvaAndSizes says there are no directories.
        let zero_dirs = pe32_truncated_optional_fixture(224, 0);
        let f = parse_pe(&zero_dirs).expect("fixture parses");
        assert!(f.imports.is_empty(), "directories ignored when nrva == 0");
    }

    fn init_elf64(
        data: &mut [u8],
        phoff: u64,
        shoff: u64,
        phentsize: u16,
        phnum: u16,
        shentsize: u16,
        shnum: u16,
        shstrndx: u16,
    ) {
        data[..4].copy_from_slice(b"\x7fELF");
        data[4] = 2; // ELFCLASS64
        data[5] = 1; // ELFDATA2LSB
        data[6] = 1;
        put_u16(data, 16, 2);
        put_u16(data, 18, 0x3e);
        put_u32(data, 20, 1);
        put_u64(data, 32, phoff);
        put_u64(data, 40, shoff);
        put_u16(data, 52, 64);
        put_u16(data, 54, phentsize);
        put_u16(data, 56, phnum);
        put_u16(data, 58, shentsize);
        put_u16(data, 60, shnum);
        put_u16(data, 62, shstrndx);
    }

    #[allow(clippy::too_many_arguments)]
    fn write_shdr64(
        data: &mut [u8],
        base: usize,
        name: u32,
        sh_type: u32,
        flags: u64,
        offset: u64,
        size: u64,
        link: u32,
        entsize: u64,
    ) {
        put_u32(data, base, name);
        put_u32(data, base + 4, sh_type);
        put_u64(data, base + 8, flags);
        put_u64(data, base + 24, offset);
        put_u64(data, base + 32, size);
        put_u32(data, base + 40, link);
        put_u64(data, base + 56, entsize);
    }

    #[test]
    fn elf_section_table_bombs_are_bounded() {
        use std::time::{Duration, Instant};

        // e_shentsize == 0 would duplicate section 0 65,535 times.
        let mut zero_entsize = vec![0u8; 512];
        init_elf64(&mut zero_entsize, 0, 64, 0, 0, 0, 0xffff, 0);
        let f = parse_elf(&zero_entsize).expect("malformed table falls back gracefully");
        assert!(f.sections.is_empty() && f.imports.is_empty());

        // sh_entsize == 1 on a 64 KiB zero symbol table: previously ~65k
        // iterations of st_name == 0 per section, with no budget charge.
        let mut bad_entsize = vec![0u8; 0x10200];
        init_elf64(&mut bad_entsize, 0, 64, 0, 0, 64, 3, 1);
        write_shdr64(&mut bad_entsize, 64, 0, 0, 0, 0, 0, 0, 0);
        write_shdr64(&mut bad_entsize, 128, 1, 3, 0, 0x100, 19, 0, 0);
        write_shdr64(&mut bad_entsize, 192, 11, 2, 0, 0x200, 0x10000, 1, 1);
        bad_entsize[0x100..0x113].copy_from_slice(b"\0.shstrtab\0.symtab\0");
        let start = Instant::now();
        let f = parse_elf(&bad_entsize).expect("fixture parses");
        assert!(f.imports.is_empty() && f.exports.is_empty());
        assert!(f.sections.iter().any(|s| s.name == b".symtab"));
        assert!(start.elapsed() < Duration::from_secs(5));

        // 998 duplicate symbol-table sections pointing at the same zero region.
        let mut dup_sections = vec![0u8; 0x20100];
        init_elf64(&mut dup_sections, 0, 64, 0, 0, 64, 1000, 1);
        write_shdr64(&mut dup_sections, 64, 0, 0, 0, 0, 0, 0, 0);
        write_shdr64(&mut dup_sections, 128, 1, 3, 0, 0x10000, 19, 0, 0);
        for i in 2..1000usize {
            write_shdr64(&mut dup_sections, 64 + i * 64, 11, 2, 0, 0x10100, 0x10000, 1, 24);
        }
        dup_sections[0x10000..0x10013].copy_from_slice(b"\0.shstrtab\0.symtab\0");
        let start = Instant::now();
        let f = parse_elf(&dup_sections).expect("fixture parses");
        assert!(f.imports.is_empty() && f.exports.is_empty());
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn elf_dynamic_uses_section_type_and_nobits_has_no_file_image() {
        let mut data = vec![0u8; 0x700];
        init_elf64(&mut data, 0, 64, 0, 0, 64, 5, 1);
        write_shdr64(&mut data, 64, 0, 0, 0, 0, 0, 0, 0);
        write_shdr64(&mut data, 128, 1, 3, 0, 0x400, 31, 0, 0);          // .shstrtab
        write_shdr64(&mut data, 192, 11, 8, 3, 0x500, 0x2000, 0, 0);      // .bss (NOBITS)
        write_shdr64(&mut data, 256, 16, 6, 2, 0x500, 32, 4, 16);         // SHT_DYNAMIC named .mydyn
        write_shdr64(&mut data, 320, 23, 3, 0, 0x600, 11, 0, 0);          // .dynstr
        data[0x400..0x41f].copy_from_slice(b"\0.shstrtab\0.bss\0.mydyn\0.dynstr\0");
        put_u64(&mut data, 0x500, 1);      // DT_NEEDED
        put_u64(&mut data, 0x508, 1);      // offset 1 -> "libc.so.6"
        put_u64(&mut data, 0x510, 0);      // DT_NULL
        data[0x600..0x60b].copy_from_slice(b"\0libc.so.6\0");

        let f = parse_elf(&data).expect("fixture parses");
        let bss = f.sections.iter().find(|s| s.name == b".bss").expect(".bss present");
        assert_eq!(bss.vsize, 0x2000);
        assert_eq!(bss.rsize, 0, "SHT_NOBITS must not claim a file image");
        assert!(f.sections.iter().any(|s| s.name == b".mydyn"));
        assert!(f.imports.contains(&ImportEntry::ElfNeededLib(b"libc.so.6".to_vec())));
    }

    #[test]
    fn elf_without_section_headers_reads_pt_dynamic() {
        let mut data = vec![0u8; 0x300];
        init_elf64(&mut data, 64, 0, 56, 2, 0, 0, 0);
        // PT_LOAD: file offset 0x200, vaddr 0x400000, filesz 0x200.
        put_u32(&mut data, 64, 1);
        put_u32(&mut data, 68, 5);
        put_u64(&mut data, 72, 0x200);
        put_u64(&mut data, 80, 0x40_0000);
        put_u64(&mut data, 96, 0x200);
        put_u64(&mut data, 104, 0x200);
        // PT_DYNAMIC: file offset 0x200, filesz 64.
        put_u32(&mut data, 120, 2);
        put_u32(&mut data, 124, 6);
        put_u64(&mut data, 128, 0x200);
        put_u64(&mut data, 136, 0x40_0000);
        put_u64(&mut data, 152, 64);
        put_u64(&mut data, 160, 64);
        // Dynamic table: DT_STRTAB, DT_STRSZ, DT_NEEDED, DT_NULL.
        put_u64(&mut data, 0x200, 5);
        put_u64(&mut data, 0x208, 0x40_0040);
        put_u64(&mut data, 0x210, 10);
        put_u64(&mut data, 0x218, 11);
        put_u64(&mut data, 0x220, 1);
        put_u64(&mut data, 0x228, 1);
        data[0x240..0x24b].copy_from_slice(b"\0libm.so.6\0");

        let f = parse_elf(&data).expect("section-less ELF must parse");
        assert_eq!(f.format, "ELF");
        assert!(f.sections.is_empty());
        assert!(f.imports.contains(&ImportEntry::ElfNeededLib(b"libm.so.6".to_vec())));
    }

    #[test]
    fn elf_extended_section_numbering_is_honoured() {
        let mut data = vec![0u8; 0x300];
        init_elf64(&mut data, 0, 64, 0, 0, 64, 0, 0xffff);
        // Section 0 carries the real count (3) in sh_size and shstrndx (1) in sh_link.
        write_shdr64(&mut data, 64, 0, 0, 0, 0, 3, 1, 0);
        write_shdr64(&mut data, 128, 0, 3, 0, 0x200, 7, 0, 0);
        write_shdr64(&mut data, 192, 1, 1, 6, 0x220, 0x10, 0, 0);
        data[0x200..0x207].copy_from_slice(b"\0.text\0");
        let f = parse_elf(&data).expect("extended numbering must parse");
        assert_eq!(f.sections.len(), 1);
        assert_eq!(f.sections[0].name, b".text");
        assert_eq!(f.sections[0].flags, 6);
        assert_eq!(f.sections[0].vsize, 0x10);
        assert_eq!(f.sections[0].rsize, 0x10);
    }

    #[test]
    fn language_detection_tie_break_and_markers() {
        let mut gcc = findings();
        gcc.comments.insert(b"GCC: (GNU) 13.2.0".to_vec());
        assert_eq!(detect_language(&gcc), "C++", "explicit tie-break prefers C++ over C");

        assert!(contains_go_version("go1.21"));
        assert!(contains_go_version("prefix go1.9 suffix"));
        assert!(!contains_go_version("go1. is not a version"));
        assert!(!contains_go_version("golang"));

        // rdata "clang" must award C and C++ equally: libc.so.6 gives C +5,
        // so C must now win (previously only C++ received the rdata points).
        let mut sym = findings();
        sym.comments.insert(b"clang version 18.1.8".to_vec());
        sym.rdata_strings.insert("clang version 18.1.8".to_string());
        sym.imports.insert(ImportEntry::ElfNeededLib(b"libc.so.6".to_vec()));
        assert_eq!(detect_language(&sym), "C");
    }
}