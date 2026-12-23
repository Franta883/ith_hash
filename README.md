# ith_hash

> current version: v3.8.0

A single-crate, dependency-free hashing toolkit for Windows consoles (it also builds on Linux and macOS). The toolkit ships one front-end binary, `ith_hash`, whose default engine is a Keccak-f[1600] sponge XOF, plus six additional engines: a parallel Merkle-tree root engine, an algebraic ring-sponge lattice hash, a CTPS fuzzy-signature tool with directory/manifest search, a PE/ELF structural report, a byte-statistics entropy report, and CM-KDFv2, a parallel memory-hard key-derivation function. The first five also ship as standalone executables; CM-KDFv2 is reached through `/kdf` and the interactive UI.

> Scope note: the default engine is the vetted cryptographic hash, and CM-KDFv2 is the only key-derivation construction. The rewritten `/spectral` ring-sponge is a custom experimental hash that has not had external cryptanalysis; `/fuzzy` is a similarity fingerprint and is intentionally not collision resistant; `/entropy` is a statistical description, not a hash or a cryptographic randomness test. See [Security notes](#security-notes).

## What's new

- **One entry point, seven engines.** `ith_hash` dispatches `/tree`, `/spectral`, `/fuzzy`, `/metadata`, and `/entropy` to the same code paths as the standalone engines, and `/kdf` to CM-KDFv2. Exactly one engine flag may be supplied, and `/ui` takes precedence.
- **Lightweight entropy report.** `/entropy` (or the `ith_entropy` binary) streams a file once and reports Shannon entropy in bits/byte, a complete 256-bin byte histogram, the Pearson chi-square statistic against a uniform distribution with its p-value, and a 0..100 randomness score. It is available as a full-screen UI mode and in the line menu.
- **Fuzzy similarity hunting.** `/fuzzy /search <target_hash> <dir_or_manifest>` hashes every regular file in a directory tree (or reads one CTPS hash per manifest line) and ranks every result above 50% similarity. Directory scanning skips symlinks and special files and never follows links.
- **CM-KDFv2.** `/kdf` adds a parallel memory-hard key-derivation function: 1024-byte blocks, p memory lanes, four slice barriers per pass, a 512-bit seed, and a feedback-hash output stage. Defaults are t=3, m=65536 blocks (64 MiB), p=4, and a 32-byte OKM.
- **Full-screen `/ui`.** The current console can host file, folder, Merkle, and entropy forms, plus a dedicated CM-KDFv2 form with its own cost parameters. The file modes share the 16-colour/custom accent picker and the filesystem browser; CM-KDFv2 uses the same colour picker. Redirected consoles get the equivalent line menu.
- **Rewritten spectral engine.** `/spectral` is now an algebraic ring-sponge over `R_12289[X]/(X^512+1)` with a 5-polynomial state, a 1024-bit rate, 16 rounds of an `x^5` S-box and NTT-domain Cauchy-MDS mixing, and the primitive 1024-th root of unity `49`. It is a custom experimental construction, not externally cryptanalysed; the old entropy-driven Goldilocks fingerprint has been replaced.
- **Hardened command lines.** Every single-target engine takes exactly one positional path; extra arguments are rejected with a message showing the quoted form instead of being joined into a different filename. `--` ends flag parsing everywhere, quotes are no longer stripped from argument text, and `/fuzzy /compare` validates both hashes instead of reporting malformed input as a mismatch. See [Path arguments](#path-arguments).
- **Documentation rebuilt.** This README now matches the code: the default engine is documented as a genuine Keccak-f[1600] sponge with the real rate/capacity values, and the spectral, fuzzy, tree, entropy, and CM-KDFv2 designs are described for what they are.

## Engines

| Engine | Flag / standalone binary | Output | Purpose |
| :--- | :--- | :--- | :--- |
| Sponge XOF (default) | _(none)_ / `ith_hash` | 64..1,048,576 hex chars (default 128 = 512 bits) | file hashing, directory manifests, Merkle roots, `/check` |
| Merkle tree | `/tree` / `ith_tree` | 64 hex chars (256-bit root) | Merkle root over 1 MiB leaves, built in parallel |
| Spectral ring-sponge | `/spectral` / `ith_spectral` | even hex, default 128 hex chars | experimental algebraic ring-sponge cryptographic hash |
| CTPS fuzzy | `/fuzzy` / `ith_fuzzy` | up to 64-char signature segments | similarity signature, `/compare`, `/search` |
| Metadata | `/metadata` / `ith_metadata` | text report + structural SHA-256 | PE/ELF structure summary |
| Entropy | `/entropy` / `ith_entropy` | text report (no digest) | Shannon entropy, byte histogram, chi-square |
| CM-KDFv2 | `/kdf` | `2ℓ` hex chars (default 64 = 32-byte OKM) | parallel memory-hard key derivation |

## Requirements

- Rust 1.85 or newer (edition 2024) and Cargo.
- No third-party crates. `[dependencies]` is empty.
- A real console with VT support is only needed for the full-screen `/ui`; everywhere else the tool is a normal command-line program.

## Build

```powershell
cargo build --release
```

Six binaries are produced in `target\release\`:

```text
ith_hash.exe       main entry point (default sponge engine + merged engines + /kdf)
ith_tree.exe       standalone Merkle tree engine
ith_spectral.exe   standalone algebraic ring-sponge hasher
ith_metadata.exe   standalone PE/ELF report
ith_fuzzy.exe      standalone CTPS fuzzy hash / compare / search
ith_entropy.exe    standalone Shannon entropy / histogram / chi-square report
```

CM-KDFv2 is compiled into `ith_hash.exe`; there is no separate `ith_kdf.exe`.

Run the main binary through Cargo with `cargo run --release -- <args>`.

## Quick start

```powershell
# default 128-hex (512-bit) digest of a file
ith_hash.exe "C:\path\to\file.bin"

# 500-hex XOF output
ith_hash.exe "C:\path\to\file.bin" 500

# standard profile (faster, smaller capacity)
ith_hash.exe /standard "C:\path\to\file.bin"

# directory content hash and Merkle root
ith_hash.exe /folder "C:\path\to\dir"
ith_hash.exe /folder /usemerkletree "C:\path\to\dir"

# CM-KDFv2: default 32-byte OKM from UTF-8 password, salt, and optional context
ith_hash.exe /kdf "correct horse battery staple" "random-salt" "context"

# CM-KDFv2 with explicit cost parameters and hex-only output
ith_hash.exe /kdf /t:4 /m:131072 /p:8 /len:64 /raw "password" "salt"

# merged engines
ith_hash.exe /tree "C:\path\to\file.bin"
ith_hash.exe /spectral "C:\path\to\file.bin"
ith_hash.exe /fuzzy "C:\path\to\file.bin"
ith_hash.exe /metadata "C:\path\to\app.exe"
ith_hash.exe /entropy "C:\path\to\file.bin"

# fuzzy similarity hunting: rank every file above 50% similarity
ith_hash.exe /fuzzy /search "<target CTPS hash>" "C:\path\to\dir"
ith_hash.exe /fuzzy /search "<target CTPS hash>" "C:\path\to\hashes.txt"

# interactive form
ith_hash.exe /ui "C:\path\to\dir"
```

## Command-line reference (default engine)

```text
ith_hash [flags] [--] <file_path> [output_length]
ith_hash [flags] /folder [/usemerkletree] [--] <dir_path> [output_length]
ith_hash [flags] /check [--] <path> <expected_hash>
```

| Flag | Meaning |
| :--- | :--- |
| `/paranoid` | Profile with 1536-bit capacity, 64-bit rate (default). |
| `/standard` | Profile with 1024-bit capacity, 576-bit rate. |
| `/folder` | Hash the contents of a directory instead of a single file. |
| `/usemerkletree` | With `/folder`, compute a Merkle root instead of a flat manifest digest. |
| `/check` | Compare a computed digest against an expected hex string. |
| `/len:<N>` | Explicit digest length in hex characters, `64..=1048576`, even only. |
| `/maxdepth:<N>` | Directory traversal depth limit (default `64`). |
| `--` | End of flags; the remaining arguments are positional. |

Flags are matched case-insensitively and also accept `--flag` and `-flag` spellings. Providing an output length both positionally and through `/len:` is an error.

- Without an output length the digest is 128 hex characters (512 bits).
- `/folder` prints a statistics line (`Files`, `Folders`, `Symlinks`, `Special`, `Total size`) before the digest.
- `/usemerkletree` requires `/folder`.
- Exit status is `0` on success, `1` on usage/IO/verification failure, and `2` when more than one engine flag is supplied.

### Path arguments

```text
ith_hash [flags] [--] <file_path> [output_length]
ith_hash /tree [/boostc] [--] <file_path>
ith_hash /spectral [/len:<N>] [--] <file_path>
ith_hash /fuzzy [--] <file_path>
ith_hash /entropy [--] <file_path>
```

- Each command takes **exactly one** target path, and a path is one argument. Quote it when it contains spaces: `ith_hash.exe "C:\my files\a.bin"`.
- Passing several arguments to a single-target engine is an error (exit `1`). They are never concatenated into a new filename: `ith_tree g1.bin g2.bin` must not silently hash a file named `g1.bin g2.bin`. The error message prints the quoted form that was probably intended.
- Arguments are used verbatim. Quotes are shell syntax and are not removed from the value, so a stray leading or trailing `"` makes the path invalid instead of being ignored.
- `--` ends flag parsing. Everything after it is a path, which is how a file whose name starts with `/` or equals `/boostc` can be addressed.

### Profiles

| Profile | Rate | Capacity | Block | Domain byte | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `/paranoid` (default) | 64 bits (8 B) | 1536 bits | 8 B | `0x06` | Maximum capacity, slowest absorption. |
| `/standard` | 576 bits (72 B) | 1024 bits | 72 B | `0x0A` | Faster, capacity still above the 1024-bit floor. |

Both profiles run the same 24-round Keccak-f[1600] permutation; they differ in rate and domain tag. Digests are project-defined sponge outputs and are not SHA-3 digests. At the default 128-hex output both profiles share the same generic security bound (about 2^256 collision and 2^512 preimage); `/standard` is roughly 8x faster, and `/paranoid` only adds capacity margin for outputs longer than 520 bits.

### Verification (`/check`)

```powershell
ith_hash.exe /check "C:\path\to\file.bin" <128-hex-digest>
ith_hash.exe /check /len:64 "C:\path\to\file.bin" <64-hex-digest>
```

- `/check` defaults strictly to the canonical 128-hex (512-bit) length. To verify any other length, pass the same `/len:<N>` that produced it.
- The expected string must be ASCII hexadecimal and exactly the requested length.
- The comparison is constant-time. On success it prints `[OK] Hash matches!`; on failure it prints `[FAIL]` with both digests and exits `1`.
- `/check` recomputes the **default engine** output only. It cannot verify `/tree`, `/spectral`, `/fuzzy`, `/metadata`, `/entropy`, or `/kdf` output.

### Directory digest semantics

- A directory digest covers the entries' relative paths and names, the file contents, and each entry's metadata bits: POSIX `st_mode` (file type and permission bits), or Windows file attributes (`FILE_ATTRIBUTE_*`). Timestamps are not covered.
- The directory's own path and name are **not** covered. The same tree copied to another location verifies identically, which is what makes the digest portable across checkout directories.
- An attribute-only change does change the digest: on Windows, `attrib +H file` adds `FILE_ATTRIBUTE_HIDDEN` and produces a different root. A cross-platform comparison of the same tree is therefore not meaningful, because the recorded metadata differs (POSIX modes versus Windows attribute bits).
- The flat manifest digest and the `/usemerkletree` root both use the same per-entry records, so these properties apply to both.

## Merged engines

The engine flags may appear anywhere before `--` and are matched case-insensitively. They hand the rest of the arguments to the corresponding engine: the five standalone engines behave exactly like their own executable, and `/kdf` is built into `ith_hash`. Supply exactly one engine flag; supplying two is an error (exit `2`). `/ui` takes precedence over every engine flag. Arguments after `--` are positional, so a password or salt that starts with `/` can be passed there.

### `/entropy` - Shannon entropy and byte statistics

```text
ith_hash /entropy [--] <file_path>
ith_entropy [--] <file_path>
```

- The file is streamed once in 64 KiB buffers. Nothing is retained except 256 `u64` counters, so memory use is constant.
- **Shannon entropy** is reported in bits/byte (`0..8`) and as a percentage of the 8-bit maximum. English text and source code typically land near 4-5 bits/byte; compressed or encrypted data approaches 8.
- **Chi-square** compares the 256-bin byte histogram with a uniform distribution: `χ² = Σ (count_i - n/256)² / (n/256)`, with 255 degrees of freedom. The report includes the reduced value `χ²/255`, Cramér's V effect size, and the upper-tail p-value. A high p-value means the histogram is consistent with uniform sampling; a p-value near zero means it is not. The p-value is sample-size sensitive: a tiny frequency deviation can be significant in a large file.
- **Randomness score** is `100 · (H/8) · (1 − V)`, where `H` is Shannon entropy and `V = √(χ² / (255·n))` is Cramér's V effect size for histogram uniformity, clamped to `0..100`. A score of 100 means eight bits/byte and a perfectly uniform histogram. Using an effect size rather than raw χ² keeps the score from collapsing to zero for ordinary large files merely because a small deviation is statistically significant; the p-value remains the significance measure. Plain text/code commonly lands in the 30-50 range, ordinary executables can sit around 60, and compressed/encrypted or genuinely random data approaches 100. It is a quick histogram-shape indicator, not a cryptographic or sequence-randomness verdict.
- The report prints a 16x16 heatmap of all 256 byte values plus the eight most frequent bytes with counts, percentages, and bars. An empty file is handled explicitly (`n/a` / `[empty]`).
- The chi-square approximation is reported only when every bin has an expected count of at least five, i.e. at least **1,280 bytes**. Smaller samples still get entropy and the histogram, but the p-value and randomness score are shown as `n/a [small sample]` with an explanatory note instead of a misleading number.

The full-screen UI exposes the same analysis as the **Entropy report** mode; its result screen shows an 8x32 compressed version of the histogram. Press `c` on that screen to copy a one-line summary.

### `/kdf` - CM-KDFv2

```text
ith_hash /kdf [/t:<N>] [/m:<blocks>] [/p:<N>] [/len:<bytes>] [/raw] [--] <password> <salt> [context]
```

- H is the default engine's Keccak-f[1600] sponge, fixed to the **standard** profile (576-bit rate, 1024-bit capacity) with dedicated KDF domain bytes. The master seed is 512 bits.
- `t` is the number of mixing passes (`1..=1000000`, default `3`). `m` is the total memory in 1024-byte blocks (default `65536` = 64 MiB; maximum `1048576` = 1 GiB) and must be a multiple of `4p`. `p` is the number of lanes/threads (`1..=64`, default `4`). `ℓ` is the OKM length in bytes (`1..=1048576`, default `32`). Each lane holds `q = m/p` blocks, split into four equal slices.
- `K0 = H(enc(t) || enc(m) || enc(p) || enc(ℓ) || enc(|S|) || S || enc(|P|) || P || enc(|C|) || C)`, where `enc` is a 64-bit little-endian integer and `S`, `P`, `C` are the UTF-8 salt, password, and optional context. Each lane block starts as `H(K0 || enc(i) || enc(j))`.
- For each pass and slice, the p workers update their own lane. `alpha = B_prev[0] mod p` (forced to the own lane in the first slice of pass 1), and `beta` is selected from a lane-dependent window by `(B_prev[1] * (r + j + sigma)) mod |W|`. Other-lane windows exclude the slice currently being written; own-lane pass 1 is restricted to earlier columns (falling back to the current column when none exist), and later passes exclude the immediate predecessor. One barrier separates slices. `B[i][j] = Phi(B[i][j-1], B[alpha][beta]) xor B[i][j]`.
- The block compression is expressed over 16 eight-word vectors: `C[k] = M(A[k] xor B[(k+1) mod 16], B[k] + A[(k+7) mod 16])` and `M(x,y) = ((x + y) xor rol(x*y, 19)) + rol(x xor y, 37)`, with wrapping 64-bit arithmetic. The portable Rust implementation keeps the same eight-word vector structure and leaves vectorization to the compiler; no target-specific intrinsics are required.
- The final fold XORs every lane's last block into `A_final`. `T1 = H(K0 || A_final || enc(1))`, `Tk = H(T(k-1) || A_final || enc(k))`, and the OKM is the requested prefix of `T1 || T2 || ...`.
- Same inputs and parameters produce the same OKM. `p` is part of the seed, so changing the lane count changes the output even when the total memory is the same.
- `/raw` prints only the OKM hex. With `--`, passwords or salts that start with `/` are accepted as positional arguments.
- CM-KDFv2 has no standalone executable; it is available as `ith_hash /kdf` and in `/ui`.

### `/tree` - parallel Merkle root

```text
ith_hash /tree [--] <file_path>
ith_tree [--] <file_path>
```

- Returns a 64-hex (256-bit) Merkle root over 1 MiB leaves. Leaves are hashed in parallel with up to 32 workers.
- The tree is built pairwise; an unpaired node is hashed with a dedicated odd-node domain. The final root binds the total input size and chunk count.
- Sponge parameters: 1024-bit capacity, 576-bit rate. `/boostc` is still accepted for compatibility but ignored: for a 256-bit digest `c = 1024` already exceeds every security bound, so raising the capacity to 1536 bits (64-bit rate) only costs ~9x the permutations.
- The permutation is the standard 24-round Keccak-f[1600] (theta/rho/pi/chi/iota with the FIPS 202 round constants), the same primitive as the default engine. Tree roots changed when the earlier project-defined 25-lane chi/iota variant was replaced.

### `/spectral` - algebraic ring-sponge hash

```text
ith_hash /spectral [/len:<N>] [--] <file_path>
ith_spectral [/len:<N>] [--] <file_path>
```

- State: five polynomials in `R_12289[X]/(X^512 + 1)`, two rate polynomials and three capacity polynomials; 1024-bit rate (128-byte blocks); effective capacity above 20,866 bits.
- Permutation: 16 full rounds of NTT-domain 5x5 Cauchy MDS mixing, dense round constants, coordinate-wise `x^5 mod 12289` (bijective), and negacyclic lane shifts, plus a closing MDS mix. Padding is `pad10*1`.
- Output: hexadecimal digest, default 128 hex chars (512 bits); `/len:<N>` accepts an even length from 64 up to 2,097,152 hex chars. The hash API rejects zero-length outputs and caps output at 1 MiB.
- **Experimental.** This is a custom construction that has not had external cryptanalysis; its 16 rounds and low-degree S-box have no published security proof. Use the default engine for integrity protection; see [Security notes](#security-notes).

### `/fuzzy` - CTPS similarity signature

```text
ith_hash /fuzzy [--] <file_path>
ith_fuzzy [--] <file_path>
ith_hash /fuzzy /compare <hash_1> <hash_2>
ith_hash /fuzzy /search <target_hash> [--] <directory_or_manifest>
```

- A signature is colon-separated: `b:sig_b:sig_2b[:entropy_b[:entropy_2b]]`, for example `4:uSo3:K:2240:5`. Each signature and entropy segment is capped at 64 characters; 3-, 4- and 5-part hashes are accepted, and the entropy segments are optional. `b` is a power of two of at least 4 and grows up to 2^32 for very large files.
- Chunk boundaries come from a gear-hash rolling window. A cut needs at least `b` bytes, a chunk is force-cut at `8b`, and triggers are suppressed during runs of 64 identical bytes (where the Gear hash reaches a fixed point); this keeps constant runs from collapsing into one chunk or cutting every step. Each chunk contributes an FNV-folded base64 character and a 4-bit entropy nibble.
- `/compare` takes exactly two hashes and validates both **before** scoring: `b` must be a power of two of at least 4, both signature segments must be 1-64 base64 characters, and the optional entropy segments must be at most 64 hex characters. Malformed input exits `1` with the offending argument named; it is never reported as `0.00% [MISMATCH]`. Scoring normalizes a capped Levenshtein distance over the signatures, requires a shared contiguous run (7 characters for long signatures, proportionally shorter for short ones), and takes the better of the two resolutions when both hashes share the same `b`. Entropy similarity scales the signature score (`sig * (0.8 + 0.2 * ent)`) rather than adding a fixed 20% floor, so unrelated high-entropy files score near zero. It prints a percentage and `[MATCH]` above 50%, `[MISMATCH]` otherwise.
- `/search` ranks every candidate strictly above 50% similarity, highest first. A directory source is scanned recursively; only regular files are hashed, symlinks and special files are skipped, the root itself may not be a symlink, and traversal stops at depth 64. Each match prints its score, path (or manifest label), and the opaque CTPS hash. Ties are resolved by label and hash, so output is deterministic.
- A manifest source is a UTF-8 text file with one CTPS hash per line. A line may contain only the hash, `hash [path or label]`, or `[path or label] hash`; blank lines and lines starting with `#` are ignored. Labels may contain spaces and are printed as-is (terminal control characters are escaped). Malformed lines are counted and skipped; the command fails if the target or manifest structure is invalid. Manifests are capped at 64 MiB and lines at 1 MiB.
- Directory scanning is I/O-bound and intentionally simple: there is no size cap per file and no progress display. It is a hunting aid, not an index.
- Similarity only; this is not a content hash.

### `/metadata` - PE/ELF structural report

```text
ith_hash /metadata <binary_path>
```

- Parses PE or ELF and prints format, architecture, heuristic language marker, section/import/export counts, up to 8 compiler comments, up to 5 `.rdata` strings, the first 30 imports and exports, and a `=== Structural SHA-256 ===` value.
- The SHA-256 is computed over the parsed structural fields (format, architecture, section table, imports, exports, and related metadata), **not** over the raw file bytes. Two files that differ only in data outside those fields can share it. Use the default engine for file integrity.

## Interactive UI

```text
ith_hash /ui [optional-path]
```

`/ui` turns the current console into a selectable form: mode (file, folder, folder Merkle, entropy report, CM-KDFv2), profile when applicable, output length (blank = automatic 128 hex), and accent colour. Entropy mode uses the same path browser but hides the profile and length rows. In CM-KDFv2 mode the form takes password, salt, optional context, passes, memory blocks, lanes, and OKM bytes; the passphrase is masked. Nothing is launched in a second window and no child process is spawned; the previous prompt state is restored on exit.

- **Browse files** walks the drives, the home directory, and the current directory; `.` toggles hidden entries, `/` filters the list, `g` goes to a typed path, `Backspace` goes up, and `s` selects the current folder.
- `Ctrl+V` pastes into path fields.
- Accent colours: the 16 classic console colour names, `#RRGGBB` / `RRGGBB`, or `rgb(r,g,b)` / `r,g,b`. Very dark choices are lightened for readability.
- Keys: `Up`/`Down` move, `Left`/`Right` change a value, `Enter` opens/activates, `Tab`/`Shift+Tab` cycle fields, `Esc` goes back or cancels, `q` quits. Mouse clicks and scrolling work too.
- On the result screen: `c` copies the digest, or a one-line entropy summary for an entropy report; `r` runs again, `Esc` returns to the form, `q` quits. KDF results also show the `t`, `m`, and `p` values used. Entropy results show entropy, chi-square with p-value, the randomness score and verdict, and a compressed byte histogram.
- The line menu does not hide the passphrase typed at `pass`; use the full-screen form for shoulder-surfing-sensitive input.

The full-screen form needs a real console on both stdin and stdout. With redirected streams or no VT support, the same settings are offered as a plain line menu instead:

```text
mode <file|folder|merkle|entropy|kdf>   profile <paranoid|standard>
path <target>                   len <n|auto>
color <name|#rrggbb|rgb(r,g,b)>
KDF: pass <text>   salt <text>   context <text>
     t <passes>    m <blocks>   p <lanes>   len <bytes>
ls [folder]   run   help   quit
```

In `mode entropy`, `profile` and `len` are ignored and `run` analyzes the single file at `path`. In `mode kdf`, `len` is the OKM size in **bytes**, not hex characters, and the profile is fixed to the standard sponge; the KDF form has no profile row.

## Security notes

- **Default engine.** A genuine Keccak-f[1600] sponge: 24 rounds of standard theta/rho/pi/chi/iota, 1600-bit state, pad10*1 framing, and domain-separated object types (file data, directory root, and Merkle node variants). The permutation and sponge are checked against an independent reference implementation. The XOF is a prefix stream: squeezing more output never changes an earlier prefix. The construction is not NIST SHA-3 compatible: rates, domains, and padding parameters differ.
- **Tree engine.** Uses the standard 24-round Keccak-f[1600] permutation (the same primitive as the default engine) with the 1024-bit-capacity sponge, domain-separated leaves/nodes/root, and a parallel 1 MiB-chunk Merkle construction. Tree roots are project-specific values because of the domain tags and padding, not because of a custom permutation.
- **Spectral engine.** A custom experimental algebraic ring-sponge over `R_12289[X]/(X^512+1)`. It aims to be a cryptographic hash (512-bit default output, >20,866-bit capacity) but has not had external cryptanalysis, so treat it as experimental and prefer the default sponge XOF engine for integrity protection, signatures, commitments, password storage, or key derivation.
- **Fuzzy engine.** A lossy similarity fingerprint, not collision resistant and not suitable for integrity protection, signatures, commitments, password storage, or key derivation.
- **Entropy engine.** `/entropy` is a descriptive byte-frequency report, not a cryptographic randomness test. It measures Shannon entropy, a 256-bin chi-square statistic, and a heuristic histogram-shape score; it does not test for predictability, compression, or structural patterns across byte positions, and an adversary can shape a file to produce any desired score. The score is suppressed for inputs below 1,280 bytes because the chi-square approximation is unreliable there. Do not use it to certify keys, cryptographic outputs, or password strength.
- **Metadata engine.** The structural SHA-256 covers parsed fields, not raw bytes; it is a clustering aid, not a file-integrity check.
- **CM-KDFv2.** A project-defined memory-hard construction, not Argon2, scrypt, PBKDF2, or a standardized KDF, and it has not had third-party cryptanalysis. Its sponge is the default engine's Keccak-f[1600] permutation with the standard profile and KDF-only domains; the surrounding lane schedule, `Phi` compression, and feedback output chain are specified in this repository. Use a fresh random salt per derivation, treat the OKM as secret key material, and prefer the full-screen UI for passphrases: command-line arguments are visible in process listings and shell history, and the line menu echoes typed input. The implementation wipes its lane memory and uses zeroizing buffers for the CLI's KDF inputs and OKM hex, but no userspace program can guarantee removal from OS buffers, crash dumps, or swap. For production password storage, use a reviewed password-hashing scheme.
- **Input handling.** Files are read in bounded streaming buffers; symlinks and Windows reparse points are refused rather than followed; the PE/ELF parsers are bounds-checked and are not allowed to panic on malformed prefixes. Control and bidirectional-override characters in paths and extracted strings are escaped before being printed. Every single-target engine accepts exactly one positional path and rejects extras instead of joining them, so `ith_tree a b` cannot silently hash a file called `a b`; argument text is used verbatim (quotes are not stripped) and `--` ends flag parsing.
- **Do not** use spectral or fuzzy values as keys, MACs, or secret comparisons.

## Tests

```powershell
cargo test
cargo clippy
```

The test suite contains 180 tests across the six test binaries. Highlights:

- Keccak-f permutation and padded-stream known-answer tests against independent Python reference implementations, including cross-profile and cross-domain separation.
- Streaming absorption equals one-shot hashing; XOF squeezing is a true prefix stream; absorbing after squeezing is rejected.
- Avalanche checks: every single-bit input flip reaches the 650..=950 band of the 1600-bit state after 24 rounds, and single-bit message flips change about half of the output bits for both profiles.
- Differential/avalanche guards for the tree and spectral permutations.
- Ring-sponge checks: field arithmetic and `x^5` bijectivity over `Z_12289`, negacyclic NTT/schoolbook equivalence, permutation invertibility/bijectivity, output-length bounds, streaming equivalence, and domain separation.
- CM-KDFv2 known-answer vectors, parameter binding, output-length boundaries, input validation, and an independent single-lane reference schedule compared with the parallel implementation.
- CLI argument handling: one positional path per target with extra arguments rejected, `--` honoured, quotes left intact, and `/fuzzy /compare` rejecting malformed, empty, or oversized signature segments.
- PE/ELF parser round-trips and hostile-prefix handling, CTPS signature invariants, fuzzy directory/manifest search ranking and threshold filtering, entropy/chi-square identities, sample-size-normalized effect scoring, small-sample handling, thermometer-level mask validation, path sanitization, and CLI length validation.

`analysis/stage1/verify_fixes.py` re-checks the CLI contracts above and the known-answer digests end to end against the built binaries.

## Repository layout

```text
Cargo.toml
src/ith_ui.rs            full-screen console form (compiled into ith_hash only)
src/ith_kdf.rs           CM-KDFv2 engine (compiled into ith_hash only)
src/Bin/ith_hash.rs      default engine + merged-engine dispatch
src/Bin/ith_tree.rs      Merkle tree engine
src/Bin/ith_spectral.rs  algebraic ring-sponge hasher
src/Bin/ith_fuzzy.rs     CTPS fuzzy hashing engine (+ /compare, /search)
src/Bin/ith_entropy.rs   Shannon entropy / histogram / chi-square engine
src/Bin/ith_metadata.rs  PE/ELF structural report
analysis/stage1/         reference models and the CLI regression harness (verify_fixes.py)
src/Bin/AUDIT_REPORT.md   security/performance audit notes
```

## License

MIT License.
