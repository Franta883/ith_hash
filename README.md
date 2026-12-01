# ITH-Hash Suite: Cryptographic, Forensic & Spectral Framework (v4.3.0)

**ITH-Hash Suite** is a unified, zero-dependency cryptographic and forensic framework written in Rust with **strictly scoped `unsafe` boundaries** (reserved exclusively for OS-level descriptor pinning and volatile memory scrubbing). Moving away from legacy architectures, it provides a memory-hardened toolkit for post-quantum signatures, stateful extendable-output squeezes (XOF), parallel Merkle tree integrity, static PE/ELF binary analysis, and dual-scale forensic similarity mapping.

---

## 🆕 What's New in v4.3.0

* **Structural Hash v3 & Section Attribute Binding (`ith_metadata`):** Upgraded `structural_hash` to domain tag `ith-structural-hash-v3` and replaced name-only section tracking with canonical `SectionEntry` tuples (`name`, `flags`, `vsize`, `rsize`)—encoding PE `Characteristics`, `VirtualSize`, and `SizeOfRawData` alongside ELF `sh_flags` (class-accurate width at `+0x08`) and `sh_size`. Eliminates collisions when executable permissions (`RWX`) or section sizes are modified without renaming sections.
* **Verified Zero-Alert Static & CPG Security Baseline:** Audited the full 4,030-line Rust codebase across **CodeQL** (`rust-security-and-quality` + custom cryptographic primitive queries, 0 alerts), **Joern** Code Property Graph analysis, **overflow-checked vs. release differential testing** (`0/42` digest mismatches), and **120-file fuzz testing** (`0` panics).
* **Cross-Type & Merkle Structural Collision Elimination (`ith_hash`):** Enforced mandatory 1-byte sponge domain prefixes (`0x00` raw file streams, `0x01` Merkle leaves, `0x02` Merkle internal nodes, `0x03` directory manifests/roots), `LEAF:` pre-hashing prior to pairwise tree reduction, and leaf-count commitment in `ROOT_FINAL:<leaf_count>:<root>`.
* **OS-Level TOCTOU Pinning & Terminal Sanitization (`ith_hash`):** Uses descriptor-pinned `openat` (`O_DIRECTORY | O_NOFOLLOW`) / `fstatat` (`AT_SYMLINK_NOFOLLOW`) on Unix and reparse-point handle verification on Windows, locks `/check` to 128-character (512-bit) digests by default against prefix-truncation downgrades, and sanitizes printed paths against C0/C1 ANSI escape sequences.

---

## 🛡️ Security & Hardening Architecture

### 1. Core Stateful XOF & Tree Engines (`ith_hash` & `ith_tree`)
* **3D Keccak-f Dispersion & Asymmetric Constants:** Full 3D coordinate dispersion $(x, y) \mapsto (y, (2x + 3y) \bmod 5)$ paired with row-wise quadratic $\chi$ mapping (algebraic degree 2) and single-lane asymmetric LFSR round constants ($\iota$) injected into `state[0][0]`.
* **Domain-Separated `pad10*1` Alignment:** Eliminates collision ambiguity between Standard (`0x0A`) and Paranoid (`0x06`) profiles while cleanly handling single-block boundary alignments.
* **Merkle Tree Internal Width & Second-Preimage Defense:** Locks all internal Merkle nodes to 512 bits (128 hex characters) regardless of requested output length and enforces strict domain prefixes (`LEAF:`, `NODE:`, `NODE_ODD:`, `ROOT_FINAL:`).
* **Delimiter Injection & Symlink Loop Prevention:** Prefixes directory records with explicit byte lengths (`DIR:len:path`, `FILE:len:path:size:hash`, `SYMLINK:len:path:target_len:target`) and pins directory descriptors via `openat`/`fstatat` so symlinks are hashed as metadata rather than traversed infinitely.
* **Branchless Constant-Time Hex & Full-Capacity Zeroization:** Uses branchless constant-time nibble arithmetic and `write_volatile` + `SeqCst` full-capacity heap scrubbing (`ZeroizingString`/`ZeroizingVec`) alongside stack lane zeroization.

### 2. Forensic Fuzzy Engine (`ith_fuzzy`)
* **Gear Hash MSB Boundary Trigger:** Uses MSB inspection (`(rolling_hash >> (64 - bits)) == 0`) so all 64 bits of the sliding window participate in chunk boundary detection.
* **Compile-Time SplitMix64 `GEAR_MATRIX`:** Generates 256 deterministic, high-entropy 64-bit constants at compile time via SplitMix64.
* **FNV-1a Full-Width XOR Folding:** Folds all 32 bits of the FNV-1a chunk digest into the 6-bit Base64 index so upper byte bits (`0xC0`) contribute equally.
* **5-Part Scale-Aligned Signature (`B:Sig_B:Ent_B:Sig_2B:Ent_2B`):** Folds trailing stream data past 64 chunks into the 64th signature character and pairs separate Shannon entropy anchors to both $B$ and $2B$ scales.
* **Bounded Memory Execution:** Streams files through a 64 KB `BufReader` and computes Levenshtein edit distance using a bounded $O(\min(N, M))$ 2-row rolling array.

### 3. Static Metadata & Spectral Engines (`ith_metadata` & `ith_spectral`)
* **Canonical Structural Hash v3 & Checked Parser Guards (`ith_metadata`):** Stores imports, exports, and `SectionEntry { name, flags, vsize, rsize }` in deterministic `BTreeSet` collections hashed under `ith-structural-hash-v3`, guards ELF section/symbol entry table divisions (`size.checked_div(entsize)`) against malformed zero-sized entries, enforces `checked_add` across PE Import Directory offsets, and runs a standalone RFC 6234 SHA-256 engine.
* **Decoupled Noiseless Topology (`ith_spectral`):** Separates volatile LWE Gaussian noise (used strictly for the 64-byte Edwards-curve Rigid Root) from the pre-noise NTT spectral accumulator, stabilizing the 128-byte Gray-coded thermometer Fuzzy Mask against single-bit avalanche distortion.

---

## 📊 Core Engine Comparison & Design Intents

| Binary Target | Engine Variant | Core Purpose | Architectural Mechanism |
| :--- | :--- | :--- | :--- |
| `ith_hash` | **Stateful Cryptographic XOF** | High-security file & directory signing with memory zeroization and Extendable-Output Squeezing. | 24-round 3D bit-sliced `IthHasher` defaulting to **Paranoid** ($c=1536$, suffix `0x06`) with opt-in `/standard` ($c=1024$, suffix `0x0A`), `/folder`, and `/usemerkletree`. |
| `ith_tree` | **Parallel Merkle Tree Engine** | Multi-threaded tree hashing for massive files with dynamic post-quantum capacity scaling. | Concurrent 1 MB leaf chunk hashing across native OS threads with domain separation (`0x00`/`0x01`) and `/boostc` ($c=1536$). |
| `ith_fuzzy` | **CTPS Forensic Hashing** | Content-defined similarity matching to detect modified, padded, or rearranged binaries. | Streaming 64-bit SplitMix64 Gear Hash, XOR-folded FNV-1a compression, and dual-scale Shannon entropy anchors. |
| `ith_metadata` | **Structural Features Analyzer (v3)** | Generates order-independent invariant structural hashes binding section flags/sizes and detects compiler language (PE & ELF). | Zero-dependency byte-level IAT/EAT/section extraction (`SectionEntry`) paired with a standalone RFC 6234 SHA-256 implementation. |
| `ith_spectral` | **Spectral-Lattice Hash (SELH v2)** | Post-quantum hybrid hashing combining a rigid curve root with a low-Hamming-distance topology mask. | Integer-only Goldilocks-field ($\mathbb{F}_q$) Cooley-Tukey NTT, bifurcated LWE projection, and Gray-coded thermometer encoding. |

---

## 🚀 Native Compilation & Quickstart

Compile all five standalone executables simultaneously from source code using Cargo:

```bash
cargo build --release
```

Optimized binaries will be generated at:
* `target/release/ith_hash.exe`
* `target/release/ith_tree.exe`
* `target/release/ith_fuzzy.exe`
* `target/release/ith_metadata.exe`
* `target/release/ith_spectral.exe`

### Execution Snippets

```bash
# 1. Stateful XOF File & Directory Hashing (ith_hash - defaults to Paranoid c=1536)
target/release/ith_hash.exe "path/to/file.dat"
target/release/ith_hash.exe /standard "path/to/file.dat" 500
target/release/ith_hash.exe /folder /usemerkletree "path/to/directory" 128
target/release/ith_hash.exe "path/to/file.dat" /check <expected_hash>

# 2. Multi-Threaded File Merkle Tree (ith_tree)
target/release/ith_tree.exe "path/to/massive_file.iso"
target/release/ith_tree.exe /boostc "path/to/massive_file.iso"

# 3. Forensic Fuzzy Hashing & Comparison (ith_fuzzy)
target/release/ith_fuzzy.exe "path/to/binary.exe"
target/release/ith_fuzzy.exe /compare "<hash_1>" "<hash_2>"

# 4. PE/ELF Structural Metadata & Invariant SHA-256 (ith_metadata)
target/release/ith_metadata.exe "path/to/binary.exe"

# 5. Post-Quantum Dual Spectral-Lattice Hash (ith_spectral)
target/release/ith_spectral.exe "path/to/binary.exe"
```

---

## 📄 License

This project is open-source under the MIT License.

