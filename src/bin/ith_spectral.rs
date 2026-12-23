//! Algebraic Ring-Sponge Cryptographic Hashing Engine over R_q^5
//!
//! Parameters:
//! - Ring: R_q = Z_12289[X] / (X^512 + 1), n = 512, q = 12289
//! - State: 5 polynomials in R_q (rate = v_0, v_1; capacity = v_2, v_3, v_4)
//! - Bitrate: r = 1024 bits (128 bytes)
//! - Effective capacity: > 20,866 bits (far exceeding the 1536-bit target)
//! - Permutation: 16 full rounds of (Cauchy-MDS NTT Mix -> Dense RC -> x^5 S-box -> Negacyclic Shift)
//!   followed by a closing Cauchy-MDS NTT Mix.
//!
//! NOTE: This is a custom experimental cryptographic construction and has not
//! undergone external formal cryptanalysis.

// The module exposes a standalone library API plus the CLI entry point; some
// public helpers are only exercised by the test suite in the merged build.
#![allow(dead_code)]

use core::ptr::write_volatile;
use core::sync::atomic::{compiler_fence, Ordering};
use std::sync::OnceLock;

/// Prime modulus q = 12289 = 12 * 1024 + 1 (14-bit prime, full NTT splitting).
pub const Q: u16 = 12_289;
const Q_U32: u32 = Q as u32;

/// Cyclotomic ring dimension n = 512.
pub const N: usize = 512;

/// Number of polynomials in the sponge state (2 rate + 3 capacity).
pub const K: usize = 5;

/// Number of full permutation rounds.
pub const ROUNDS: usize = 16;

/// Sponge absorption / squeeze bitrate in bytes (1024 bits).
pub const RATE_BYTES: usize = 128;

/// Output length bounds for hashing and XOF APIs.
pub const MIN_OUTPUT_BYTES: usize = 1;
pub const MAX_OUTPUT_BYTES: usize = 1_048_576;

/// Validate a requested digest or XOF output length in bytes.
pub fn validate_output_bytes(out_bytes: usize) -> Result<(), String> {
    if !(MIN_OUTPUT_BYTES..=MAX_OUTPUT_BYTES).contains(&out_bytes) {
        return Err(format!(
            "Requested output length {} bytes must be between {} and {} bytes",
            out_bytes, MIN_OUTPUT_BYTES, MAX_OUTPUT_BYTES
        ));
    }
    Ok(())
}

/// Smallest primitive 2n-th (1024-th) root of unity modulo 12289: 49^512 ≡ -1 (mod 12289).
const PSI: u16 = 49;
/// Modular inverse of PSI mod 12289: 49 * 1254 ≡ 1 (mod 12289).
const PSI_INV: u16 = 1_254;
/// Modular inverse of N = 512 mod 12289: 512 * 12265 ≡ 1 (mod 12289).
const N_INV: u16 = 12_265;

/// Negacyclic shift offsets r = (0, 1, 7, 31, 127) for X^{r_x} mod (X^512 + 1).
const SHIFTS: [usize; K] = [0, 1, 7, 31, 127];

/// Barrett reduction constant: floor(2^32 / 12289) = 349496.
/// Proven exact with a single branchless subtraction for all x <= 5 * (Q - 1)^2 = 754,974,720.
const BARRETT_MU: u64 = 349_496;

/// Domain separation tags stored in capacity polynomial v_4[0].
const DOMAIN_FIXED: u16 = 1;
const DOMAIN_XOF: u16 = 2;

/// NUMS seeds for SHAKE-256 constant expansion.
const SEED_MATRIX_A: &[u8] = b"LATTICE-SPONGE-R12289-N512-K5-MATRIX-A-V1";
const SEED_RCONST: &[u8] = b"LATTICE-SPONGE-R12289-N512-K5-RCONST-V1";

// ============================================================================
// Constant-Time Field Arithmetic over Z_12289
// ============================================================================

#[inline(always)]
fn add_mod(a: u16, b: u16) -> u16 {
    let d = (a as u32 + b as u32).wrapping_sub(Q_U32);
    d.wrapping_add((d >> 31).wrapping_mul(Q_U32)) as u16
}

#[inline(always)]
fn sub_mod(a: u16, b: u16) -> u16 {
    let d = (a as u32).wrapping_sub(b as u32);
    d.wrapping_add((d >> 31).wrapping_mul(Q_U32)) as u16
}

#[inline(always)]
fn neg_mod(a: u16) -> u16 {
    sub_mod(0, a)
}

#[inline(always)]
fn barrett_reduce(x: u32) -> u16 {
    let q_hat = ((x as u64 * BARRETT_MU) >> 32) as u32;
    let r = x - q_hat * Q_U32;
    let d = r.wrapping_sub(Q_U32);
    d.wrapping_add((d >> 31).wrapping_mul(Q_U32)) as u16
}

#[inline(always)]
fn mul_mod(a: u16, b: u16) -> u16 {
    barrett_reduce((a as u32) * (b as u32))
}

/// Constant-time bijective S-box: x -> x^5 mod 12289 (3 Barrett multiplications).
#[inline(always)]
fn sbox_pow5(x: u16) -> u16 {
    let x2 = mul_mod(x, x);
    let x4 = mul_mod(x2, x2);
    mul_mod(x4, x)
}

/// Modular exponentiation (used during public NUMS setup and test inversion).
fn pow_mod(mut base: u16, mut exp: u16) -> u16 {
    let mut acc: u16 = 1;
    while exp > 0 {
        if (exp & 1) == 1 {
            acc = mul_mod(acc, base);
        }
        base = mul_mod(base, base);
        exp >>= 1;
    }
    acc
}

/// Modular inverse in Z_12289* via Fermat's Little Theorem: a^(q-2) mod q.
fn inv_mod(a: u16) -> u16 {
    debug_assert!(a > 0 && a < Q);
    pow_mod(a, Q - 2)
}

// ============================================================================
// Negacyclic NTT / INTT over Z_12289[X] / (X^512 + 1)
// ============================================================================

fn bitrev9(mut x: usize) -> usize {
    let mut r = 0usize;
    for _ in 0..9 {
        r = (r << 1) | (x & 1);
        x >>= 1;
    }
    r
}

/// Forward Cooley-Tukey negacyclic NTT (standard order -> bit-reversed order).
fn ntt(f: &mut [u16; N], zetas: &[u16; N]) {
    let mut k_idx = 0usize;
    let mut len = N / 2;
    while len >= 1 {
        let mut start = 0usize;
        while start < N {
            k_idx += 1;
            let zeta = zetas[k_idx];
            for j in start..(start + len) {
                let t = mul_mod(zeta, f[j + len]);
                f[j + len] = sub_mod(f[j], t);
                f[j] = add_mod(f[j], t);
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

/// Inverse Gentleman-Sande negacyclic INTT (bit-reversed order -> standard order).
fn intt(f: &mut [u16; N], zetas_inv: &[u16; N]) {
    let mut len = 1usize;
    while len < N {
        let num_blocks = N / (2 * len);
        let k_base = num_blocks;
        for block in 0..num_blocks {
            let start = block * 2 * len;
            let zeta_inv = zetas_inv[k_base + block];
            for j in start..(start + len) {
                let t = f[j];
                f[j] = add_mod(t, f[j + len]);
                let diff = sub_mod(t, f[j + len]);
                f[j + len] = mul_mod(diff, zeta_inv);
            }
        }
        len <<= 1;
    }
    for coeff in f.iter_mut() {
        *coeff = mul_mod(*coeff, N_INV);
    }
}

// ============================================================================
// Internal FIPS-202 SHAKE-256 (for Publicly Verifiable NUMS Constants)
// ============================================================================

const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001, 0x0000_0000_0000_8082, 0x8000_0000_0000_808a, 0x8000_0000_8000_8000,
    0x0000_0000_0000_808b, 0x0000_0000_8000_0001, 0x8000_0000_8000_8081, 0x8000_0000_0000_8009,
    0x0000_0000_0000_008a, 0x0000_0000_0000_0088, 0x0000_0000_8000_8009, 0x0000_0000_8000_000a,
    0x0000_0000_8000_808b, 0x8000_0000_0000_008b, 0x8000_0000_0000_8089, 0x8000_0000_0000_8003,
    0x8000_0000_0000_8002, 0x8000_0000_0000_0080, 0x0000_0000_0000_800a, 0x8000_0000_8000_000a,
    0x8000_0000_8000_8081, 0x8000_0000_0000_8080, 0x0000_0000_8000_0001, 0x8000_0000_8000_8008,
];

const KECCAK_RHO: [u32; 25] = [
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
];

fn keccak_f1600(st: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for i in 0..25 {
            st[i] ^= d[i % 5];
        }
        let mut b = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                let idx = x + 5 * y;
                let new_x = y;
                let new_y = (2 * x + 3 * y) % 5;
                b[new_x + 5 * new_y] = st[idx].rotate_left(KECCAK_RHO[idx]);
            }
        }
        for y in 0..5 {
            let base = 5 * y;
            for x in 0..5 {
                st[base + x] = b[base + x] ^ ((!b[base + (x + 1) % 5]) & b[base + (x + 2) % 5]);
            }
        }
        st[0] ^= rc;
    }
}

struct Shake256Xof {
    state: [u64; 25],
    buf: [u8; 136],
    pos: usize,
}

impl Shake256Xof {
    const RATE: usize = 136;

    fn new(seed: &[u8]) -> Self {
        let mut state = [0u64; 25];
        let mut offset = 0usize;

        while seed.len() - offset >= Self::RATE {
            for i in 0..(Self::RATE / 8) {
                let chunk: [u8; 8] = seed[offset + i * 8..offset + i * 8 + 8]
                    .try_into()
                    .unwrap();
                state[i] ^= u64::from_le_bytes(chunk);
            }
            keccak_f1600(&mut state);
            offset += Self::RATE;
        }

        let mut last = [0u8; Self::RATE];
        let rem = seed.len() - offset;
        last[..rem].copy_from_slice(&seed[offset..]);
        last[rem] = 0x1F;
        last[Self::RATE - 1] |= 0x80;

        for i in 0..(Self::RATE / 8) {
            let chunk: [u8; 8] = last[i * 8..i * 8 + 8].try_into().unwrap();
            state[i] ^= u64::from_le_bytes(chunk);
        }
        keccak_f1600(&mut state);
        for b in last.iter_mut() {
            unsafe { write_volatile(b, 0) };
        }
        compiler_fence(Ordering::SeqCst);

        let mut xof = Self {
            state,
            buf: [0u8; Self::RATE],
            pos: 0,
        };
        xof.fill_buf();
        xof
    }

    fn fill_buf(&mut self) {
        for i in 0..(Self::RATE / 8) {
            self.buf[i * 8..i * 8 + 8].copy_from_slice(&self.state[i].to_le_bytes());
        }
        self.pos = 0;
    }

    fn squeeze_bytes(&mut self, mut out: &mut [u8]) {
        while !out.is_empty() {
            if self.pos == Self::RATE {
                keccak_f1600(&mut self.state);
                self.fill_buf();
            }
            let avail = Self::RATE - self.pos;
            let take = avail.min(out.len());
            out[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            out = &mut out[take..];
        }
    }

    /// Unbiased rejection sampler for uniform elements in Z_12289.
    fn next_zq(&mut self) -> u16 {
        let mut raw = [0u8; 2];
        loop {
            self.squeeze_bytes(&mut raw);
            let candidate = u16::from_le_bytes(raw) & 0x3FFF;
            if candidate < Q {
                return candidate;
            }
        }
    }
}

impl Drop for Shake256Xof {
    fn drop(&mut self) {
        for word in self.state.iter_mut() {
            unsafe { write_volatile(word, 0) };
        }
        for b in self.buf.iter_mut() {
            unsafe { write_volatile(b, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}

// ============================================================================
// Precomputed NUMS Engine Parameters (Heap-Allocated OnceLock)
// ============================================================================

struct EngineParams {
    zetas: [u16; N],
    zetas_inv: [u16; N],
    /// 512 independent 5x5 Cauchy MDS matrices in the NTT domain: a_hat[slot][row][col].
    a_hat: [[[u16; K]; K]; N],
    /// 16 rounds of dense round constants in R_q^5: rc[round][poly][coeff].
    rc: [[[u16; N]; K]; ROUNDS],
}

static PARAMS: OnceLock<Box<EngineParams>> = OnceLock::new();

fn params() -> &'static EngineParams {
    PARAMS.get_or_init(|| {
        let mut zetas = [0u16; N];
        let mut zetas_inv = [0u16; N];
        for i in 0..N {
            let br = bitrev9(i) as u16;
            zetas[i] = pow_mod(PSI, br);
            zetas_inv[i] = pow_mod(PSI_INV, br);
        }

        // Generate 512 independent 5x5 Cauchy MDS matrices in NTT domain from SHAKE-256
        let mut s_a = Shake256Xof::new(SEED_MATRIX_A);
        let mut a_hat = [[[0u16; K]; K]; N];
        for slot in 0..N {
            let mut xs = [0u16; K];
            let mut x_len = 0usize;
            while x_len < K {
                let v = s_a.next_zq();
                if !xs[..x_len].contains(&v) {
                    xs[x_len] = v;
                    x_len += 1;
                }
            }
            let mut ys = [0u16; K];
            let mut y_len = 0usize;
            while y_len < K {
                let v = s_a.next_zq();
                let distinct_y = !ys[..y_len].contains(&v);
                let nonzero_sums = xs.iter().all(|&x| add_mod(x, v) != 0);
                if distinct_y && nonzero_sums {
                    ys[y_len] = v;
                    y_len += 1;
                }
            }
            for r in 0..K {
                for c in 0..K {
                    a_hat[slot][r][c] = inv_mod(add_mod(xs[r], ys[c]));
                }
            }
        }

        // Generate 16 rounds of dense NUMS round constants in R_q^5
        let mut s_rc = Shake256Xof::new(SEED_RCONST);
        let mut rc = [[[0u16; N]; K]; ROUNDS];
        for r in 0..ROUNDS {
            for poly in 0..K {
                for coeff in 0..N {
                    rc[r][poly][coeff] = s_rc.next_zq();
                }
            }
        }

        Box::new(EngineParams {
            zetas,
            zetas_inv,
            a_hat,
            rc,
        })
    })
}

// ============================================================================
// Core Bijective Sponge Permutation f on R_q^5
// ============================================================================

pub type State = [[u16; N]; K];

fn linear_mix(state: &mut State, mat_hat: &[[[u16; K]; K]; N], p: &EngineParams) {
    let mut v_hat = *state;
    for poly in v_hat.iter_mut() {
        ntt(poly, &p.zetas);
    }

    let mut out_hat = [[0u16; N]; K];
    for j in 0..N {
        let m = &mat_hat[j];
        let c0 = v_hat[0][j] as u32;
        let c1 = v_hat[1][j] as u32;
        let c2 = v_hat[2][j] as u32;
        let c3 = v_hat[3][j] as u32;
        let c4 = v_hat[4][j] as u32;
        for r in 0..K {
            let sum = (m[r][0] as u32) * c0
                + (m[r][1] as u32) * c1
                + (m[r][2] as u32) * c2
                + (m[r][3] as u32) * c3
                + (m[r][4] as u32) * c4;
            out_hat[r][j] = barrett_reduce(sum);
        }
    }

    for r in 0..K {
        intt(&mut out_hat[r], &p.zetas_inv);
        state[r] = out_hat[r];
    }

    zeroize_state(&mut v_hat);
    zeroize_state(&mut out_hat);
}

/// Negacyclic polynomial shift: v(X) <- X^shift * v(X) mod (X^512 + 1).
fn negacyclic_shift(poly: &mut [u16; N], shift: usize) {
    if shift == 0 {
        return;
    }
    let mut src = *poly;
    for j in 0..N {
        let dst = j + shift;
        if dst < N {
            poly[dst] = src[j];
        } else {
            poly[dst - N] = neg_mod(src[j]);
        }
    }
    zeroize_poly(&mut src);
}

/// Full 16-round bijective permutation f over R_q^5.
pub fn permute(state: &mut State) {
    let p = params();
    for round in 0..ROUNDS {
        // 1. Linear Ring-MDS Diffusion in NTT domain
        linear_mix(state, &p.a_hat, p);

        // 2. Pre-S-box Dense Round Constant Injection
        for x in 0..K {
            for j in 0..N {
                state[x][j] = add_mod(state[x][j], p.rc[round][x][j]);
            }
        }

        // 3. Bijective Non-Linear S-box (x^5 mod 12289)
        for x in 0..K {
            for j in 0..N {
                state[x][j] = sbox_pow5(state[x][j]);
            }
        }

        // 4. Negacyclic ShiftRows (X^{r_x} mod X^512 + 1)
        for x in 0..K {
            negacyclic_shift(&mut state[x], SHIFTS[x]);
        }
    }

    // Closing linear diffusion prevents peeling off round 15's S-box from the rate
    linear_mix(state, &p.a_hat, p);
}

// ============================================================================
// Sponge Absorption, Unbiased Squeezing, and Memory Zeroization
// ============================================================================

/// Bijectively absorb a 128-byte (1024-bit) block into the rate polynomials (v_0, v_1).
fn absorb_block(state: &mut State, block: &[u8; RATE_BYTES]) {
    for byte_i in 0..64 {
        let b0 = block[byte_i];
        let b1 = block[64 + byte_i];
        for bit in 0..8 {
            let idx = byte_i * 8 + bit;
            state[0][idx] = add_mod(state[0][idx], ((b0 >> bit) & 1) as u16);
            state[1][idx] = add_mod(state[1][idx], ((b1 >> bit) & 1) as u16);
        }
    }
}

/// Extract 128 bytes (1024 bits) from the rate polynomials (v_0, v_1).
///
/// Each 64-coefficient chunk is packed as a base-Q integer. If those 64
/// coefficients were independent and uniform in [0, Q), the packed value
/// would be uniform in [0, Q^64), so reducing modulo 2^64 leaves a relative
/// bias of at most 2^64 / Q^64 (about 2^-805). This bounds only the
/// extraction step and assumes the permutation output is uniform.
fn squeeze_block(state: &State) -> [u8; RATE_BYTES] {
    let mut out = [0u8; RATE_BYTES];
    let mut out_offset = 0usize;
    for poly_idx in 0..2 {
        let poly = &state[poly_idx];
        for chunk_idx in 0..8 {
            let base = chunk_idx * 64;
            let mut acc: u64 = 0;
            for j in 0..64 {
                acc = acc
                    .wrapping_mul(Q as u64)
                    .wrapping_add(poly[base + j] as u64);
            }
            out[out_offset..out_offset + 8].copy_from_slice(&acc.to_le_bytes());
            out_offset += 8;
        }
    }
    out
}

fn zeroize_poly(poly: &mut [u16; N]) {
    for coeff in poly.iter_mut() {
        unsafe { write_volatile(coeff, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

fn zeroize_state(state: &mut State) {
    for poly in state.iter_mut() {
        for coeff in poly.iter_mut() {
            unsafe { write_volatile(coeff, 0) };
        }
    }
    compiler_fence(Ordering::SeqCst);
}

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

// ============================================================================
// Public Streaming API (Typestate Separation: FixedHasher / XofHasher / XofReader)
// ============================================================================

/// Domain-separated fixed-length cryptographic hasher.
pub struct FixedHasher {
    state: State,
    buf: [u8; RATE_BYTES],
    buf_len: usize,
    digest_bytes: usize,
}

impl FixedHasher {
    /// Create a fixed-length hasher domain-separated for `digest_bytes` output length.
    ///
    /// Panics if `digest_bytes` is zero or above `MAX_OUTPUT_BYTES`.
    pub fn new(digest_bytes: usize) -> Self {
        Self::try_new(digest_bytes).unwrap_or_else(|msg| panic!("{}", msg))
    }

    /// Validated constructor that rejects zero and unbounded output lengths.
    pub fn try_new(digest_bytes: usize) -> Result<Self, String> {
        validate_output_bytes(digest_bytes)?;
        let mut state = [[0u16; N]; K];
        // Domain separation in capacity v_4[0..7]
        state[4][0] = DOMAIN_FIXED;
        let mut val = digest_bytes as u64;
        for i in 1..7 {
            state[4][i] = (val % (Q as u64)) as u16;
            val /= Q as u64;
        }
        Ok(Self {
            state,
            buf: [0u8; RATE_BYTES],
            buf_len: 0,
            digest_bytes,
        })
    }

    /// Create a default 512-bit (64-byte) hasher.
    pub fn new_512() -> Self {
        Self::new(64)
    }

    /// Incrementally absorb arbitrary input bytes.
    pub fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let take = (RATE_BYTES - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == RATE_BYTES {
                absorb_block(&mut self.state, &self.buf);
                permute(&mut self.state);
                self.buf_len = 0;
            }
        }
        while data.len() >= RATE_BYTES {
            let block: &[u8; RATE_BYTES] = data[..RATE_BYTES].try_into().unwrap();
            absorb_block(&mut self.state, block);
            permute(&mut self.state);
            data = &data[RATE_BYTES..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    /// Apply `pad10*1` and squeeze the fixed-length digest.
    pub fn finalize(mut self) -> Vec<u8> {
        self.buf[self.buf_len..].fill(0);
        self.buf[self.buf_len] = 0x01;
        self.buf[RATE_BYTES - 1] |= 0x80;
        absorb_block(&mut self.state, &self.buf);
        permute(&mut self.state);

        let mut reader = XofReader::from_permuted_state(self.state);
        let mut out = vec![0u8; self.digest_bytes];
        reader.squeeze(&mut out);
        out
    }
}

impl Drop for FixedHasher {
    fn drop(&mut self) {
        zeroize_state(&mut self.state);
        zeroize_bytes(&mut self.buf);
    }
}

/// Extendable-Output Function (XOF) hasher. Consumed on `finalize_xof()` to produce an `XofReader`.
pub struct XofHasher {
    state: State,
    buf: [u8; RATE_BYTES],
    buf_len: usize,
}

impl XofHasher {
    pub fn new() -> Self {
        let mut state = [[0u16; N]; K];
        state[4][0] = DOMAIN_XOF;
        Self {
            state,
            buf: [0u8; RATE_BYTES],
            buf_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let take = (RATE_BYTES - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == RATE_BYTES {
                absorb_block(&mut self.state, &self.buf);
                permute(&mut self.state);
                self.buf_len = 0;
            }
        }
        while data.len() >= RATE_BYTES {
            let block: &[u8; RATE_BYTES] = data[..RATE_BYTES].try_into().unwrap();
            absorb_block(&mut self.state, block);
            permute(&mut self.state);
            data = &data[RATE_BYTES..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    /// Finalize absorption with `pad10*1` and transition to squeezing mode.
    pub fn finalize_xof(mut self) -> XofReader {
        self.buf[self.buf_len..].fill(0);
        self.buf[self.buf_len] = 0x01;
        self.buf[RATE_BYTES - 1] |= 0x80;
        absorb_block(&mut self.state, &self.buf);
        permute(&mut self.state);
        XofReader::from_permuted_state(self.state)
    }
}

impl Default for XofHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for XofHasher {
    fn drop(&mut self) {
        zeroize_state(&mut self.state);
        zeroize_bytes(&mut self.buf);
    }
}

/// Streaming squeeze reader for XOF outputs.
pub struct XofReader {
    state: State,
    buf: [u8; RATE_BYTES],
    pos: usize,
}

impl XofReader {
    fn from_permuted_state(state: State) -> Self {
        let buf = squeeze_block(&state);
        Self { state, buf, pos: 0 }
    }

    /// Fill `out` with the next pseudorandom bytes from the sponge.
    pub fn squeeze(&mut self, mut out: &mut [u8]) {
        while !out.is_empty() {
            if self.pos == RATE_BYTES {
                permute(&mut self.state);
                self.buf = squeeze_block(&self.state);
                self.pos = 0;
            }
            let avail = RATE_BYTES - self.pos;
            let take = avail.min(out.len());
            out[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            out = &mut out[take..];
        }
    }
}

impl Drop for XofReader {
    fn drop(&mut self) {
        zeroize_state(&mut self.state);
        zeroize_bytes(&mut self.buf);
    }
}

// ============================================================================
// One-Shot Convenience Functions
// ============================================================================

/// Compute a 512-bit (64-byte) domain-separated digest.
pub fn hash_512(data: &[u8]) -> [u8; 64] {
    let mut h = FixedHasher::new_512();
    h.update(data);
    h.finalize().try_into().unwrap()
}

/// Compute a fixed-length domain-separated digest of `digest_bytes` bytes.
pub fn hash_fixed(data: &[u8], digest_bytes: usize) -> Vec<u8> {
    let mut h = FixedHasher::new(digest_bytes);
    h.update(data);
    h.finalize()
}

/// Compute `out_len` bytes of extendable output (XOF mode).
///
/// Panics if `out_len` is zero or above `MAX_OUTPUT_BYTES`.
pub fn xof(data: &[u8], out_len: usize) -> Vec<u8> {
    if let Err(msg) = validate_output_bytes(out_len) {
        panic!("{}", msg);
    }
    let mut h = XofHasher::new();
    h.update(data);
    let mut reader = h.finalize_xof();
    let mut out = vec![0u8; out_len];
    reader.squeeze(&mut out);
    out
}

// ============================================================================
// CLI entry point (standalone `ith_spectral` and merged `ith_hash /spectral`)
// ============================================================================

const COLOR_RESET: &str = "\x1b[0m";
const COLOR_RED: &str = "\x1b[31m";
const CLI_MAX_HEX_LEN: usize = MAX_OUTPUT_BYTES * 2;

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

fn print_usage() {
    println!("--- ITH-Spectral: algebraic ring-sponge cryptographic hash ---");
    println!("Usage:");
    println!("  ith_spectral [--] <file_path>");
    println!("  ith_spectral /len:<hex_chars> [--] <file_path>");
    println!();
    println!("Merged form: ith_hash /spectral [/len:<hex_chars>] [--] <file_path>");
    println!("Parameters: R_12289[X]/(X^512+1), 5-lane state, 1024-bit rate,");
    println!("16-round x^5/NTT permutation, pad10*1 sponge.");
    println!("Output: even-length hex digest, default 128 hex chars (512 bits).");
    println!(
        "  /len:<N>  explicit even output length (64..={})",
        CLI_MAX_HEX_LEN
    );
    println!("NOTE: custom experimental construction; not externally cryptanalysed.");
}

fn open_regular_file_no_follow(file_path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let sym_meta = std::fs::symlink_metadata(file_path)?;
    if sym_meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Refusing to follow symlink",
        ));
    }
    if !sym_meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Target is not a regular file",
        ));
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        #[allow(unused_imports)]
        use std::os::unix::fs::OpenOptionsExt;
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
        {
            #[cfg(any(target_arch = "arm", target_arch = "aarch64"))]
            const O_NOFOLLOW: i32 = 0o100000;
            #[cfg(not(any(target_arch = "arm", target_arch = "aarch64")))]
            const O_NOFOLLOW: i32 = 0o400000;
            const O_NONBLOCK: i32 = 0o4000;
            const O_CLOEXEC: i32 = 0o2000000;
            opts.custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        }
        #[cfg(all(target_os = "macos", any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            opts.custom_flags(0x0100 | 0x0004 | 0x0100_0000);
        }
        #[cfg(all(target_os = "freebsd", any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            opts.custom_flags(0x0100 | 0x0004 | 0x0010_0000);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let file = opts.open(file_path)?;
    let meta = file.metadata()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x0000_0400 != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Refusing to follow reparse point / symlink",
            ));
        }
    }
    if !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Target descriptor is not a regular file",
        ));
    }
    Ok(file)
}

fn single_target_path(args: &[std::ffi::OsString]) -> Result<std::path::PathBuf, String> {
    let Some(first) = args.first() else {
        return Err("no file path provided. Usage: ith_spectral [--] <file_path>".to_string());
    };
    if args.len() > 1 {
        let mut joined = std::ffi::OsString::new();
        for (i, part) in args.iter().enumerate() {
            if i > 0 {
                joined.push(" ");
            }
            joined.push(part);
        }
        return Err(format!(
            "expected exactly one path but got {} arguments; quote paths containing spaces, e.g. \"{}\"",
            args.len(),
            sanitize_display(&joined.to_string_lossy())
        ));
    }
    Ok(std::path::PathBuf::from(first))
}

fn parse_len_flag(arg: &str) -> Option<Result<usize, String>> {
    let lower = arg.to_ascii_lowercase();
    for prefix in ["/len:", "--len:", "-len:", "/len=", "--len=", "-len="] {
        if lower.starts_with(prefix) {
            let rest = &arg[prefix.len()..];
            return Some(rest.parse::<usize>().map_err(|_| {
                format!(
                    "invalid numeric value for '{}': '{}'",
                    prefix,
                    sanitize_display(rest)
                )
            }));
        }
    }
    None
}

fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Entry point shared by standalone `ith_spectral` and `ith_hash /spectral`.
pub fn run_mode(args: &[std::ffi::OsString]) {
    let raw_args: Vec<std::ffi::OsString> = args.iter().skip(1).cloned().collect();
    if raw_args.is_empty() {
        print_usage();
        return;
    }

    let mut out_hex_len: usize = 128;
    let mut end_of_flags = false;
    let mut positionals: Vec<std::ffi::OsString> = Vec::new();

    for arg in raw_args {
        if !end_of_flags
            && let Some(s) = arg.to_str()
        {
            if s == "--" {
                end_of_flags = true;
                continue;
            }
            if matches!(
                s.to_ascii_lowercase().as_str(),
                "/help" | "--help" | "-h" | "-help"
            ) {
                print_usage();
                return;
            }
            if let Some(parsed) = parse_len_flag(s) {
                match parsed {
                    Ok(n) if n % 2 == 0 && (64..=CLI_MAX_HEX_LEN).contains(&n) => {
                        out_hex_len = n;
                        continue;
                    }
                    Ok(n) => {
                        eprintln!(
                            "{}Error: /len must be an even value between 64 and {} (got {}).{}",
                            COLOR_RED, CLI_MAX_HEX_LEN, n, COLOR_RESET
                        );
                        std::process::exit(1);
                    }
                    Err(msg) => {
                        eprintln!("{}Error: {}{}", COLOR_RED, msg, COLOR_RESET);
                        std::process::exit(1);
                    }
                }
            }
        }
        positionals.push(arg);
    }

    let path = match single_target_path(&positionals) {
        Ok(path) => path,
        Err(msg) => {
            eprintln!("{}Error: {}{}", COLOR_RED, msg, COLOR_RESET);
            std::process::exit(1);
        }
    };

    let mut hasher = match FixedHasher::try_new(out_hex_len / 2) {
        Ok(h) => h,
        Err(msg) => {
            eprintln!("{}Error: {}{}", COLOR_RED, msg, COLOR_RESET);
            std::process::exit(1);
        }
    };

    let mut file = match open_regular_file_no_follow(&path) {
        Ok(f) => f,
        Err(err) => {
            eprintln!(
                "{}Error reading target file '{}': {}{}",
                COLOR_RED,
                sanitize_display(&path.to_string_lossy()),
                sanitize_display(&err.to_string()),
                COLOR_RESET
            );
            std::process::exit(1);
        }
    };

    let mut buf = [0u8; 65_536];
    use std::io::Read;
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                eprintln!(
                    "{}Error reading target file '{}': {}{}",
                    COLOR_RED,
                    sanitize_display(&path.to_string_lossy()),
                    sanitize_display(&err.to_string()),
                    COLOR_RESET
                );
                std::process::exit(1);
            }
        }
    }
    for b in buf.iter_mut() {
        unsafe { write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);

    let digest = hasher.finalize();
    println!("{}", encode_hex(&digest));
}

// Only the standalone binary uses this entry point; dead code once merged into `ith_hash`.
#[allow(dead_code)]
fn main() {
    let argv: Vec<std::ffi::OsString> = std::env::args_os().collect();
    run_mode(&argv);
}

// ============================================================================
// Cryptographic Verification Test Suite
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    #[test]
    fn test_shake256_fips202_vectors() {
        let mut x1 = Shake256Xof::new(b"");
        let mut out1 = [0u8; 32];
        x1.squeeze_bytes(&mut out1);
        assert_eq!(
            to_hex(&out1),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        );

        let mut x2 = Shake256Xof::new(b"abc");
        let mut out2 = [0u8; 32];
        x2.squeeze_bytes(&mut out2);
        assert_eq!(
            to_hex(&out2),
            "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
        );
    }

    #[test]
    fn test_field_arithmetic_and_sbox_bijectivity() {
        const D_INV: u16 = 7_373; // 5 * 7373 ≡ 1 (mod 12288)
        let mut seen = [false; Q as usize];
        for x in 0..Q {
            let y = sbox_pow5(x);
            assert!(y < Q);
            assert!(!seen[y as usize], "S-box collision at x={}", x);
            seen[y as usize] = true;
            assert_eq!(pow_mod(y, D_INV), x);
            assert_eq!(neg_mod(x), if x == 0 { 0 } else { Q - x });
        }

        // Verify Barrett reduction up to maximum 5-product sum: 5 * (Q - 1)^2
        let max_sum = 5 * (Q_U32 - 1) * (Q_U32 - 1);
        for x in (max_sum - 50_000)..=max_sum {
            assert_eq!(barrett_reduce(x) as u32, x % Q_U32);
        }
    }

    #[test]
    fn test_ntt_matches_schoolbook_negacyclic() {
        let p = params();
        let mut a = [0u16; N];
        let mut b = [0u16; N];
        for i in 0..N {
            a[i] = ((i * 137 + 19) % (Q as usize)) as u16;
            b[i] = ((i * 251 + 73) % (Q as usize)) as u16;
        }

        // Schoolbook multiplication in Z_12289[X] / (X^512 + 1)
        let mut expected = [0u16; N];
        for i in 0..N {
            for j in 0..N {
                let prod = mul_mod(a[i], b[j]);
                if i + j < N {
                    expected[i + j] = add_mod(expected[i + j], prod);
                } else {
                    expected[i + j - N] = sub_mod(expected[i + j - N], prod);
                }
            }
        }

        let mut a_hat = a;
        let mut b_hat = b;
        ntt(&mut a_hat, &p.zetas);
        ntt(&mut b_hat, &p.zetas);
        let mut c_hat = [0u16; N];
        for i in 0..N {
            c_hat[i] = mul_mod(a_hat[i], b_hat[i]);
        }
        intt(&mut c_hat, &p.zetas_inv);

        assert_eq!(c_hat, expected);
    }

    #[test]
    fn test_permutation_is_strictly_bijective() {
        const D_INV: u16 = 7_373;
        let p = params();

        // Invert every 5x5 Cauchy matrix in A_hat via Gauss-Jordan elimination
        let mut a_hat_inv = [[[0u16; K]; K]; N];
        for slot in 0..N {
            let mut aug = [[0u16; 2 * K]; K];
            for r in 0..K {
                for c in 0..K {
                    aug[r][c] = p.a_hat[slot][r][c];
                }
                aug[r][K + r] = 1;
            }
            for col in 0..K {
                let piv = (col..K)
                    .find(|&r| aug[r][col] != 0)
                    .expect("Cauchy matrix must never be singular");
                aug.swap(col, piv);
                let inv_p = inv_mod(aug[col][col]);
                for c in 0..(2 * K) {
                    aug[col][c] = mul_mod(aug[col][c], inv_p);
                }
                for r in 0..K {
                    if r != col && aug[r][col] != 0 {
                        let factor = aug[r][col];
                        for c in 0..(2 * K) {
                            let term = mul_mod(factor, aug[col][c]);
                            aug[r][c] = sub_mod(aug[r][c], term);
                        }
                    }
                }
            }
            for r in 0..K {
                for c in 0..K {
                    a_hat_inv[slot][r][c] = aug[r][K + c];
                }
            }
        }

        // Build deterministic test state
        let mut orig = [[0u16; N]; K];
        for x in 0..K {
            for j in 0..N {
                orig[x][j] = ((x * 997 + j * 31 + 7) % (Q as usize)) as u16;
            }
        }

        let mut st = orig;
        permute(&mut st);
        assert_ne!(st, orig);

        // Apply exact inverse permutation f^{-1}
        linear_mix(&mut st, &a_hat_inv, p);
        for round in (0..ROUNDS).rev() {
            for x in 0..K {
                let shift = SHIFTS[x];
                if shift > 0 {
                    let src = st[x];
                    for j in 0..N {
                        let idx = j + shift;
                        st[x][j] = if idx < N {
                            src[idx]
                        } else {
                            neg_mod(src[idx - N])
                        };
                    }
                }
            }
            for x in 0..K {
                for j in 0..N {
                    st[x][j] = pow_mod(st[x][j], D_INV);
                }
            }
            for x in 0..K {
                for j in 0..N {
                    st[x][j] = sub_mod(st[x][j], p.rc[round][x][j]);
                }
            }
            linear_mix(&mut st, &a_hat_inv, p);
        }

        assert_eq!(st, orig, "f^-1(f(S)) must equal S exactly");
    }

    #[test]
    fn test_cross_verified_reference_vectors() {
        assert_eq!(
            to_hex(&hash_512(b"")),
            "0666d6ddcf42596d536a8a97dfa1b7f4c276cc943bf7a8786edfe4e035311d02b6188bdbd5157a8dc4ca14a1373cb5914db1f67374fb8db8f464ae196aa6fb10"
        );
        assert_eq!(
            to_hex(&hash_512(b"abc")),
            "16c31d9c222598030c52f68a3c67a31af8624f323f2e6d045b578d6a3d1c96aaacc3bcdf93852a933f7f516792293d79928f3d74295cfe684c2c6c9fd0667330"
        );
        assert_eq!(
            to_hex(&hash_fixed(b"abc", 32)),
            "bab8d5e35e03b986daed7a035792aa2b82ce699920fd2228d9b41a62fbccf617"
        );
        assert_eq!(
            to_hex(&xof(b"abc", 64)),
            "f9d176eec5ff3be9ec806b6f74a3121d9249ed0b674800177992b0ecf19545f04e572b6f7b6777290bad64c6bf82156901f5f7694612e92d5fd8cc4b2c5d481a"
        );
    }

    #[test]
    fn test_streaming_boundaries_and_domain_separation() {
        // Test critical pad10*1 lengths: 0, 1, 126, 127, 128, 129, 255, 256, 300
        for &len in &[0usize, 1, 126, 127, 128, 129, 255, 256, 300] {
            let msg: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let oneshot = hash_512(&msg);

            let mut streamed = FixedHasher::new_512();
            for chunk in msg.chunks(13) {
                streamed.update(chunk);
            }
            assert_eq!(streamed.finalize().as_slice(), &oneshot[..]);
        }

        // Domain separation between 32-byte hash, 64-byte hash, and XOF
        let h32 = hash_fixed(b"abc", 32);
        let h64 = hash_512(b"abc");
        let x64 = xof(b"abc", 64);
        let x160 = xof(b"abc", 160);
        assert_ne!(h32.as_slice(), &h64[..32]);
        assert_ne!(x64.as_slice(), &h64[..]);
        assert_eq!(x64.as_slice(), &x160[..64]);

        // Incremental XOF squeezing matches one-shot XOF
        let mut xh = XofHasher::new();
        xh.update(b"abc");
        let mut reader = xh.finalize_xof();
        let mut streamed_xof = vec![0u8; 160];
        reader.squeeze(&mut streamed_xof[..17]);
        reader.squeeze(&mut streamed_xof[17..131]);
        reader.squeeze(&mut streamed_xof[131..]);
        assert_eq!(streamed_xof, x160);
    }

    #[test]
    fn test_strict_avalanche() {
        let base = b"RustLattice";
        let h0 = hash_512(base);
        let mut total_diff_bits = 0u32;
        for bit in 0..8 {
            let mut mutated = *base;
            mutated[0] ^= 1 << bit;
            let h1 = hash_512(&mutated);
            let hd: u32 = h0.iter().zip(h1.iter()).map(|(a, b)| (a ^ b).count_ones()).sum();
            total_diff_bits += hd;
        }
        let avg = total_diff_bits as f64 / 8.0;
        assert!(
            (220.0..=292.0).contains(&avg),
            "Avalanche out of expected range: avg={}",
            avg
        );
    }

    #[test]
    fn test_output_length_bounds_are_enforced() {
        assert!(validate_output_bytes(1).is_ok());
        assert!(validate_output_bytes(MAX_OUTPUT_BYTES).is_ok());
        assert!(validate_output_bytes(0).is_err());
        assert!(validate_output_bytes(MAX_OUTPUT_BYTES + 1).is_err());
        assert!(FixedHasher::try_new(0).is_err());
        assert!(FixedHasher::try_new(MAX_OUTPUT_BYTES + 1).is_err());
        assert!(FixedHasher::try_new(64).is_ok());
    }

    #[test]
    #[should_panic]
    fn test_hash_fixed_rejects_zero_length() {
        let _ = hash_fixed(b"x", 0);
    }

    #[test]
    #[should_panic]
    fn test_xof_rejects_zero_output() {
        let _ = xof(b"x", 0);
    }
}