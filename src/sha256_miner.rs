//! Pure-Rust SHA-256d mining core for `cyd-miner-rs`.
//!
//! Includes:
//! - Full SHA-256 & double-SHA-256 for coinbase / merkle root / verification
//! - Midstate-cached SW miner with 16-bit early prefilter on final `H[7]`
//! - Pure-Rust ESP32 HW SHA-256 pipelined driver (using the on-chip SHA engine)

use core::arch::global_asm;
use core::ptr::read_volatile;
use core::sync::atomic::{AtomicPtr, AtomicU8, AtomicU32, Ordering};

pub static HW_FALSE_HITS: AtomicU32 = AtomicU32::new(0);
static HW_RUN_PTR: AtomicPtr<AtomicU32> = AtomicPtr::new(core::ptr::null_mut());
static HW_LOOP_TIER: AtomicU8 = AtomicU8::new(0); // 0=fast (247c), 1=margin (257c), 2=wide (317c)

/// Signal any active Core 1 `cyd_hw_mine_v2` loop to stop on the very next nonce check.
#[esp_hal::ram]
pub fn abort_hw_mining() {
    let ptr = HW_RUN_PTR.load(Ordering::Acquire);
    if !ptr.is_null() {
        unsafe { (*ptr).store(0, Ordering::Release) };
    }
}

/// Standard SHA-256 initial hash values (H0..H7).
pub const IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// Standard SHA-256 round constants (K0..K63).
pub const K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5,
    0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
    0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3,
    0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
    0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc,
    0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
    0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
    0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
    0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13,
    0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
    0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3,
    0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
    0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5,
    0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208,
    0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
];

#[inline(always)]
const fn rotr(x: u32, n: u32) -> u32 {
    x.rotate_right(n)
}

#[inline(always)]
const fn ch(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (!x & z)
}

#[inline(always)]
const fn maj(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (x & z) ^ (y & z)
}

#[inline(always)]
const fn bsig0(x: u32) -> u32 {
    rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22)
}

#[inline(always)]
const fn bsig1(x: u32) -> u32 {
    rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25)
}

#[inline(always)]
const fn ssig0(x: u32) -> u32 {
    rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3)
}

#[inline(always)]
const fn ssig1(x: u32) -> u32 {
    rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10)
}

/// DRAM-resident copy of SHA-256 round constants so Core 1 hit verification never stalls on SPI0 flash cache.
#[esp_hal::ram]
static K_DRAM: [u32; 64] = K;

/// Compress a single 64-byte block (16 big-endian u32 words) into `state` (IRAM-resident).
#[esp_hal::ram]
pub fn sha256_compress(state: &mut [u32; 8], w_in: &[u32; 16]) {
    let mut w = [0u32; 64];
    w[..16].copy_from_slice(w_in);
    let mut i = 16;
    while i < 64 {
        w[i] = ssig1(w[i - 2])
            .wrapping_add(w[i - 7])
            .wrapping_add(ssig0(w[i - 15]))
            .wrapping_add(w[i - 16]);
        i += 1;
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    let mut r = 0;
    while r < 64 {
        let t1 = h
            .wrapping_add(bsig1(e))
            .wrapping_add(ch(e, f, g))
            .wrapping_add(K_DRAM[r])
            .wrapping_add(w[r]);
        let t2 = bsig0(a).wrapping_add(maj(a, b, c));
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
        r += 1;
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Fast IRAM-only double-SHA-256 of an 80-byte Bitcoin header from its precomputed 64-byte `midstate`,
/// big-endian tail words (`header[64..76]`), and big-endian `nonce_be`. Skips block 1 and avoids SPI0 flash.
#[esp_hal::ram]
pub fn sha256d_midstate(midstate: &[u32; 8], tail12_be: &[u32; 3], nonce_be: u32) -> [u8; 32] {
    let mut state = *midstate;
    let mut w = [0u32; 16];
    w[0] = tail12_be[0];
    w[1] = tail12_be[1];
    w[2] = tail12_be[2];
    w[3] = nonce_be;
    w[4] = 0x8000_0000;
    w[15] = 640;
    sha256_compress(&mut state, &w);

    let mut w2 = [0u32; 16];
    w2[..8].copy_from_slice(&state);
    w2[8] = 0x8000_0000;
    w2[15] = 256;
    let mut state2 = IV;
    sha256_compress(&mut state2, &w2);

    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 8 {
        let b = state2[i].to_be_bytes();
        out[i * 4] = b[0];
        out[i * 4 + 1] = b[1];
        out[i * 4 + 2] = b[2];
        out[i * 4 + 3] = b[3];
        i += 1;
    }
    out
}

#[inline(always)]
fn compress_block_bytes(state: &mut [u32; 8], block: &[u8]) {
    let mut w = [0u32; 16];
    for (j, chunk) in block[..64].chunks_exact(4).enumerate() {
        w[j] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    sha256_compress(state, &w);
}

/// Streaming SHA-256 hasher (`no_std`, zero-alloc) for arbitrary-length coinbases.
#[derive(Clone, Copy)]
pub struct Sha256State {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha256State {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256State {
    pub const fn new() -> Self {
        Self {
            state: IV,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len += data.len() as u64;
        if self.buf_len > 0 {
            let need = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + need].copy_from_slice(&data[..need]);
            self.buf_len += need;
            data = &data[need..];
            if self.buf_len == 64 {
                compress_block_bytes(&mut self.state, &self.buf);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            compress_block_bytes(&mut self.state, &data[..64]);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            compress_block_bytes(&mut self.state, &self.buf);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        let bit_len = self.total_len * 8;
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        compress_block_bytes(&mut self.state, &self.buf);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// Compute single SHA-256 of an arbitrary byte slice.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256State::new();
    h.update(data);
    h.finalize()
}

/// Compute double-SHA-256 of an arbitrary byte slice.
pub fn sha256d(data: &[u8]) -> [u8; 32] {
    let first = sha256(data);
    sha256(&first)
}

/// Streaming RFC 2104 HMAC-SHA256 for optional OTA cryptographic authenticity (`X-Firmware-Sig`).
#[derive(Clone, Copy)]
pub struct HmacSha256 {
    inner: Sha256State,
    outer_pad: [u8; 64],
}

impl HmacSha256 {
    pub fn new(key: &[u8]) -> Self {
        let mut k_block = [0u8; 64];
        if key.len() > 64 {
            k_block[..32].copy_from_slice(&sha256(key));
        } else {
            k_block[..key.len()].copy_from_slice(key);
        }
        let mut inner_pad = [0x36u8; 64];
        let mut outer_pad = [0x5Cu8; 64];
        for i in 0..64 {
            inner_pad[i] ^= k_block[i];
            outer_pad[i] ^= k_block[i];
        }
        let mut inner = Sha256State::new();
        inner.update(&inner_pad);
        Self { inner, outer_pad }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    pub fn finalize(self) -> [u8; 32] {
        let inner_hash = self.inner.finalize();
        let mut outer = Sha256State::new();
        outer.update(&self.outer_pad);
        outer.update(&inner_hash);
        outer.finalize()
    }
}

/// Constant-time 32-byte equality check (for HMAC/SHA-256 verification).
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

pub fn active_hw_loop_tier() -> u8 {
    HW_LOOP_TIER.load(Ordering::Relaxed)
}

pub const fn hw_loop_tier_name(tier: u8) -> &'static str {
    match tier {
        0 => "fast (247c)",
        1 => "margin (257c)",
        _ => "wide (317c)",
    }
}

/// Precomputed job context for fast 80-byte Bitcoin block header mining.
#[derive(Clone, Copy)]
pub struct PreparedHeader {
    pub midstate: [u32; 8],
    pub bake: [u32; 15],
}

impl PreparedHeader {
    /// Prepare midstate and baked constants from an 80-byte block header.
    pub fn from_header(header: &[u8; 80]) -> Self {
        let mut midstate = IV;
        compress_block_bytes(&mut midstate, header);

        let b0 = u32::from_be_bytes([header[64], header[65], header[66], header[67]]);
        let b1 = u32::from_be_bytes([header[68], header[69], header[70], header[71]]);
        let b2 = u32::from_be_bytes([header[72], header[73], header[74], header[75]]);

        let mut bake = [0u32; 15];
        bake[0] = b0;
        bake[1] = b1;
        bake[2] = b2;
        bake[3] = ssig0(b1).wrapping_add(b0);
        bake[4] = ssig1(640).wrapping_add(ssig0(b2)).wrapping_add(b1);

        let mut a = midstate;
        macro_rules! p_round {
            ($a:expr, $b:expr, $c:expr, $d:expr, $e:expr, $f:expr, $g:expr, $h:expr, $x:expr, $k:expr) => {{
                let t1 = $h
                    .wrapping_add(bsig1($e))
                    .wrapping_add(ch($e, $f, $g))
                    .wrapping_add($k)
                    .wrapping_add($x);
                let t2 = bsig0($a).wrapping_add(maj($a, $b, $c));
                $d = $d.wrapping_add(t1);
                $h = t1.wrapping_add(t2);
            }};
        }
        p_round!(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], b0, K[0]);
        p_round!(a[7], a[0], a[1], a[2], a[3], a[4], a[5], a[6], b1, K[1]);
        p_round!(a[6], a[7], a[0], a[1], a[2], a[3], a[4], a[5], b2, K[2]);

        bake[5..13].copy_from_slice(&a);
        bake[13] = a[4]
            .wrapping_add(bsig1(a[1]))
            .wrapping_add(ch(a[1], a[2], a[3]))
            .wrapping_add(K[3]);
        bake[14] = bsig0(a[5]).wrapping_add(maj(a[5], a[6], a[7]));

        Self { midstate, bake }
    }
}

global_asm!(include_str!("sw_sha256d_prefilter.inc"));

unsafe extern "C" {
    fn nerd_sha256d_prefilter(
        midstate: *const u32,
        tail16: *const u8,
        bake: *const u32,
    ) -> bool;
}

/// Xtensa-scheduled SW miner (`core::arch::global_asm!` `nerd_sha256d_prefilter`).
/// Hashes `count` consecutive nonces starting at `start_nonce`, verifying any
/// 16-bit prefilter candidate with full `sha256d`.
#[esp_hal::ram]
pub fn mine_chunk_sw(
    job: &PreparedHeader,
    start_nonce: u32,
    count: u32,
) -> (Option<(u32, [u8; 32])>, u32) {
    let mut tail16 = [0u32; 4];
    let tail_bytes = unsafe { core::slice::from_raw_parts_mut(tail16.as_mut_ptr() as *mut u8, 16) };
    tail_bytes[0..4].copy_from_slice(&job.bake[0].to_be_bytes());
    tail_bytes[4..8].copy_from_slice(&job.bake[1].to_be_bytes());
    tail_bytes[8..12].copy_from_slice(&job.bake[2].to_be_bytes());

    let end = start_nonce.wrapping_add(count);
    let mut nonce = start_nonce;
    while nonce != end {
        tail16[3] = nonce.to_le();
        let hit = unsafe {
            nerd_sha256d_prefilter(
                job.midstate.as_ptr(),
                tail16.as_ptr() as *const u8,
                job.bake.as_ptr(),
            )
        };
        if hit {
            let tail12_be = [job.bake[0], job.bake[1], job.bake[2]];
            let hash = sha256d_midstate(&job.midstate, &tail12_be, nonce.swap_bytes());
            if hash[30] == 0 && hash[31] == 0 {
                let done = nonce.wrapping_sub(start_nonce).wrapping_add(1);
                return (Some((nonce, hash)), done);
            }
        }
        nonce = nonce.wrapping_add(1);
    }
    (None, count)
}

// ---------------------------------------------------------------------------
// Pure-Rust ESP32 Hardware SHA-256 Engine (direct peripheral register driver)
// ---------------------------------------------------------------------------
// Classic ESP32 SHA peripheral base: 0x3FF0_3000
const SHA_TEXT_BASE: usize = 0x3FF0_3000;
const SHA_SHA256_BUSY_REG: *const u32 = 0x3FF0_309C as *const u32;

/// Pure-Rust HW SHA-256d miner using the ESP32's hardware SHA engine.
///
/// Caller must keep the `esp_hal::sha::Sha<'d>` peripheral alive (which enables
/// the SHA peripheral clock via `esp-hal`).
/// `#[repr(C)]` context matching the exact field offsets of `cyd_hw_mine_v2`.
#[repr(C)]
pub struct PlCtx {
    /// Header words 0..15 (big-endian u32s) + words 16..18 (bytes 64..76).
    hdr: [u32; 19],
    /// Padding/unused alignment word (offset 76) -> wait:
    /// offset 64 = hdr[16..19] (12 bytes: 64..76), offset 76 = pad, offset 80 = nonce!
    _pad0: u32,
    nonce: u32,
    budget: u32,
    run: AtomicU32,
    pad80: u32,
}

global_asm!(
    r#"
    .macro NOPS n
    .rept \n
    nop.n
    .endr
    .endm

    .macro ENGINE_SETTLE
    movi.n  a7, 28
1:  addi.n  a7, a7, -1
    bnez    a7, 1b
    .endm

    .macro COPY src, dst, wgap
    l32i    a7, a3, \src
    s32i.n  a7, a2, \dst
    NOPS    \wgap
    .endm

    .macro ZERO dst, wgap
    s32i.n  a8, a2, \dst
    nop.n
    NOPS    \wgap
    .endm

    .macro HDRW k, lpos, wgap
    COPY    \k * 4, \k * 4, \wgap
    .if \lpos == \k + 1
    l16ui   a6, a2, 28
    .endif
    .endm

    .macro PL_MINE name, p1, d2, p2, pl1, d3, p3, pl2, lpos, wgap
    .section .iram1.plmine2, "ax"
    .global \name
    .type   \name, @function
    .balign 4
\name:
    entry   a1, 32
    l32i    a4, a3, 80
    l32i    a5, a3, 84
    movi.n  a8, 0
    ENGINE_SETTLE
    COPY    0, 0, \wgap
    COPY    4, 4, \wgap
    COPY    8, 8, \wgap
    COPY    12, 12, \wgap
    COPY    16, 16, \wgap
    COPY    20, 20, \wgap
    COPY    24, 24, \wgap
    COPY    28, 28, \wgap
    COPY    32, 32, \wgap
    COPY    36, 36, \wgap
    COPY    40, 40, \wgap
    COPY    44, 44, \wgap
    COPY    48, 48, \wgap
    COPY    52, 52, \wgap
    COPY    56, 56, \wgap
    COPY    60, 60, \wgap
    movi.n  a6, 1
    s32i    a6, a2, 0x90
    j       .Lhead_\name

    .balign 4
.Lw2b_\name:
    NOPS    \p2
    s32i    a6, a2, 0x98
    NOPS    \pl1
    s32i    a6, a2, 0x90
    NOPS    \d3
    COPY    32, 32, \wgap
    COPY    36, 36, \wgap
    COPY    40, 40, \wgap
    COPY    44, 44, \wgap
    COPY    48, 48, \wgap
    COPY    52, 52, \wgap
    COPY    56, 56, \wgap
    COPY    60, 60, \wgap
    NOPS    \p3
    s32i    a6, a2, 0x98
    NOPS    \pl2
    HDRW    0, \lpos, \wgap
    HDRW    1, \lpos, \wgap
    HDRW    2, \lpos, \wgap
    HDRW    3, \lpos, \wgap
    HDRW    4, \lpos, \wgap
    HDRW    5, \lpos, \wgap
    HDRW    6, \lpos, \wgap
    HDRW    7, \lpos, \wgap
    movi.n  a7, 1
    s32i    a7, a2, 0x90

.Lhead_\name:
    NOPS    5
    beqz    a6, .Lhit_\name
    beqz    a5, .Lstop_\name
    l32i    a7, a3, 88
    beqz    a7, .Lstop_\name
    addi.n  a5, a5, -1
    movi.n  a6, 1

    COPY    64, 0, \wgap
    COPY    68, 4, \wgap
    COPY    72, 8, \wgap
    l32i    a7, a3, 92
    s32i.n  a4, a2, 12
    addi.n  a4, a4, 1
    NOPS    \wgap
    s32i.n  a7, a2, 16
    nop.n
    NOPS    \wgap
    ZERO    20, \wgap
    ZERO    24, \wgap
    ZERO    28, \wgap
    ZERO    32, \wgap
    ZERO    36, \wgap
    ZERO    40, \wgap
    ZERO    44, \wgap
    ZERO    48, \wgap
    ZERO    52, \wgap
    ZERO    56, \wgap
    movi    a7, 640
    s32i.n  a7, a2, 60
    NOPS    \p1
    s32i    a6, a2, 0x94

    NOPS    \d2
    COPY    92, 32, \wgap
    movi    a7, 256
    s32i.n  a7, a2, 60
    j       .Lw2b_\name

.Lhit_\name:
    movi.n  a6, 1
    j       .Lout_\name
.Lstop_\name:
    movi.n  a6, 0
.Lout_\name:
    ENGINE_SETTLE
    s32i    a4, a3, 80
    s32i    a5, a3, 84
    mov.n   a2, a6
    retw.n
    .size   \name, . - \name
    .endm

    PL_MINE cyd_hw_mine_v2,        4, 16, 40, 10, 14, 27, 10, 2, 1
    PL_MINE cyd_hw_mine_v2_margin, 6, 16, 42, 12, 14, 29, 12, 2, 1
    PL_MINE cyd_hw_mine_v2_wide,  18, 16, 54, 24, 14, 41, 24, 2, 1
    "#
);

type PlMineFn = unsafe extern "C" fn(*mut u32, *mut PlCtx) -> u32;

unsafe extern "C" {
    fn cyd_hw_mine_v2(sha_text_base: *mut u32, ctx: *mut PlCtx) -> u32;
    fn cyd_hw_mine_v2_margin(sha_text_base: *mut u32, ctx: *mut PlCtx) -> u32;
    fn cyd_hw_mine_v2_wide(sha_text_base: *mut u32, ctx: *mut PlCtx) -> u32;
}

#[esp_hal::ram]
fn active_pl_fn(tier: u8) -> PlMineFn {
    match tier {
        0 => cyd_hw_mine_v2,
        1 => cyd_hw_mine_v2_margin,
        _ => cyd_hw_mine_v2_wide,
    }
}

fn pl_selftest_fn(pl_fn: PlMineFn) -> bool {
    const EXPECTED: [u32; 6] = [0xa94c, 0xe496, 0x1f476, 0x302f0, 0x35af9, 0x3cf5c];
    const FIRST: u32 = 0x1000;
    let mut ctx = PlCtx {
        hdr: [0u32; 19],
        _pad0: 0,
        nonce: FIRST,
        budget: 262_144,
        run: AtomicU32::new(1),
        pad80: 0x8000_0000,
    };
    for i in 0..19 {
        ctx.hdr[i] = 0x9E37_79B9u32.wrapping_mul((i + 1) as u32);
    }
    let mut found = 0usize;
    unsafe {
        while read_volatile(SHA_SHA256_BUSY_REG) != 0 {}
        while ctx.budget > 0 && pl_fn(SHA_TEXT_BASE as *mut u32, &mut ctx as *mut PlCtx) != 0 {
            let rel = ctx.nonce.wrapping_sub(1).wrapping_sub(FIRST);
            if found >= EXPECTED.len() || EXPECTED[found] != rel {
                return false;
            }
            found += 1;
        }
    }
    found == EXPECTED.len() && ctx.budget == 0
}

/// Power-on 262,144-nonce known-answer self-test selecting the fastest verified HW SHA schedule
/// (`fast` 247c -> `margin` 257c -> `wide` 317c), matching `NerdMiner-Modded`'s `pl_select_loop`.
pub fn select_hw_loop(_sha_guard: &mut esp_hal::sha::Sha<'_>) -> &'static str {
    const NAMES: [&str; 3] = ["fast (247c)", "margin (257c)", "wide (317c)"];
    for tier in 0u8..3 {
        let f = active_pl_fn(tier);
        // Require 2 consecutive passes so marginal silicon schedules cannot pass by luck.
        if pl_selftest_fn(f) && pl_selftest_fn(f) {
            HW_LOOP_TIER.store(tier, Ordering::Relaxed);
            return NAMES[tier as usize];
        }
    }
    HW_LOOP_TIER.store(2, Ordering::Relaxed);
    NAMES[2]
}

impl PlCtx {
    pub fn from_header(header: &[u8; 80]) -> Self {
        let mut ctx = Self {
            hdr: [0u32; 19],
            _pad0: 0,
            nonce: 0x8000_0000,
            budget: 0,
            run: AtomicU32::new(1),
            pad80: 0x8000_0000,
        };
        for i in 0..19 {
            let off = i * 4;
            ctx.hdr[i] = u32::from_be_bytes([
                header[off],
                header[off + 1],
                header[off + 2],
                header[off + 3],
            ]);
        }
        ctx
    }

    /// Update the 32-bit Bitcoin block version word (`header[0..4]`) in-place for BIP-310 rolling.
    #[inline(always)]
    pub fn set_version_le(&mut self, ver_le: u32) {
        self.hdr[0] = ver_le.swap_bytes();
    }

    /// Reset the big-endian nonce cursor (e.g. `0x8000_0000` for upper-half or `0` for full rolled version).
    #[inline(always)]
    pub fn set_nonce_be(&mut self, nonce_be: u32) {
        self.nonce = nonce_be;
    }

    #[esp_hal::ram]
    fn compute_midstate(&self) -> [u32; 8] {
        let mut mid = IV;
        let w: &[u32; 16] = self.hdr[..16].try_into().unwrap();
        sha256_compress(&mut mid, w);
        mid
    }
}

/// Wrapper proving a [`PlCtx`] lives in `'static` storage so cross-core `HW_RUN_PTR` aborts can never UAF,
/// paired with its cached 64-byte `midstate` and runtime HW candidate health counters.
pub struct StaticPlCtx {
    ctx: &'static mut PlCtx,
    midstate: [u32; 8],
    health_hits: u16,
    health_bad: u16,
}

impl StaticPlCtx {
    pub fn new(ctx: &'static mut PlCtx) -> Self {
        let midstate = ctx.compute_midstate();
        Self {
            ctx,
            midstate,
            health_hits: 0,
            health_bad: 0,
        }
    }

    #[inline(always)]
    pub fn reset_from_header(&mut self, header: &[u8; 80]) {
        *self.ctx = PlCtx::from_header(header);
        self.midstate = self.ctx.compute_midstate();
    }

    #[inline(always)]
    pub fn set_version_le(&mut self, ver_le: u32) {
        self.ctx.set_version_le(ver_le);
        self.midstate = self.ctx.compute_midstate();
    }

    #[inline(always)]
    pub fn set_nonce_be(&mut self, nonce_be: u32) {
        self.ctx.set_nonce_be(nonce_be);
    }

    #[esp_hal::ram]
    fn record_health(&mut self, confirmed: bool) {
        self.health_hits = self.health_hits.wrapping_add(1);
        if !confirmed {
            self.health_bad = self.health_bad.wrapping_add(1);
        }
        if self.health_hits >= 256 {
            if self.health_bad >= 8 {
                let tier = HW_LOOP_TIER.load(Ordering::Relaxed);
                if tier < 2 {
                    HW_LOOP_TIER.store(tier + 1, Ordering::Relaxed);
                }
            }
            self.health_hits = 0;
            self.health_bad = 0;
        }
    }
}

/// Pipelined HW SHA-256d miner running continuously across the full `count` budget in IRAM,
/// verifying every 16-bit candidate via IRAM midstate SHA-256d and invoking `on_hit` without
/// exiting `HW_RUN_PTR` or polling `BUSY` between hits. Flushes completed hashes to `hw_hashes`
/// on every hit (~67 ms) and at chunk exit so 1-second UI readouts stay smooth without chunk aliasing.
#[esp_hal::ram]
pub fn mine_chunk_hw_ctx<F>(
    _sha_guard: &mut esp_hal::sha::Sha<'_>,
    sctx: &mut StaticPlCtx,
    count: u32,
    hw_hashes: &AtomicU32,
    mut on_hit: F,
) -> u32
where
    F: FnMut(u32, &[u8; 32]),
{
    sctx.ctx.budget = count;
    sctx.ctx.run.store(1, Ordering::Release);
    let mut prev_budget = count;
    let tail12_be = [sctx.ctx.hdr[16], sctx.ctx.hdr[17], sctx.ctx.hdr[18]];

    unsafe {
        while read_volatile(SHA_SHA256_BUSY_REG) != 0 {}
        HW_RUN_PTR.store(&raw mut sctx.ctx.run, Ordering::Release);
        while sctx.ctx.run.load(Ordering::Acquire) != 0 && sctx.ctx.budget > 0 {
            let pl_fn = active_pl_fn(HW_LOOP_TIER.load(Ordering::Relaxed));
            let hit = pl_fn(SHA_TEXT_BASE as *mut u32, sctx.ctx as *mut PlCtx);
            let cur_budget = sctx.ctx.budget;
            let step = prev_budget.saturating_sub(cur_budget);
            if step > 0 {
                hw_hashes.fetch_add(step, Ordering::Relaxed);
                prev_budget = cur_budget;
            }
            if hit == 0 {
                break;
            }
            let nonce_be = sctx.ctx.nonce.wrapping_sub(1);
            let hash = sha256d_midstate(&sctx.midstate, &tail12_be, nonce_be);
            if hash[30] == 0 && hash[31] == 0 {
                sctx.record_health(true);
                on_hit(nonce_be.swap_bytes(), &hash);
            } else {
                HW_FALSE_HITS.fetch_add(1, Ordering::Relaxed);
                sctx.record_health(false);
            }
        }
        HW_RUN_PTR.store(core::ptr::null_mut(), Ordering::Release);
        let rem = prev_budget.saturating_sub(sctx.ctx.budget);
        if rem > 0 {
            hw_hashes.fetch_add(rem, Ordering::Relaxed);
        }
        count.saturating_sub(sctx.ctx.budget)
    }
}

/// Pipelined HW SHA-256d miner starting at explicit little-endian `start_nonce` (for boot self-test).
pub fn mine_chunk_hw(
    _sha_guard: &mut esp_hal::sha::Sha<'_>,
    header: &[u8; 80],
    start_nonce: u32,
    count: u32,
) -> (Option<(u32, [u8; 32])>, u32) {
    let mut ctx = PlCtx::from_header(header);
    ctx.nonce = start_nonce.swap_bytes();
    ctx.budget = count;
    ctx.run.store(1, Ordering::Relaxed);
    let mid = ctx.compute_midstate();
    let tail12_be = [ctx.hdr[16], ctx.hdr[17], ctx.hdr[18]];
    unsafe {
        while read_volatile(SHA_SHA256_BUSY_REG) != 0 {}
        let pl_fn = active_pl_fn(HW_LOOP_TIER.load(Ordering::Relaxed));
        let hit = pl_fn(SHA_TEXT_BASE as *mut u32, &mut ctx as *mut PlCtx);
        let done = count.saturating_sub(ctx.budget);
        if hit != 0 {
            let nonce_be = ctx.nonce.wrapping_sub(1);
            let hash = sha256d_midstate(&mid, &tail12_be, nonce_be);
            if hash[30] == 0 && hash[31] == 0 {
                return (Some((nonce_be.swap_bytes(), hash)), done);
            }
            HW_FALSE_HITS.fetch_add(1, Ordering::Relaxed);
        }
        (None, done)
    }
}

/// Conservative upper bound on the top 64-bit little-endian word (`hash[24..32]`) for any hash
/// that could meet `pool_diff` (or any Bitcoin `nbits` block target). Used to skip `f64` math and
/// cross-core `critical_section` locks on >99.9% of 16-bit HW candidates.
pub fn pool_diff_top64_thresh(pool_diff: f64) -> u64 {
    // DIFF1 >> 192 = 0x0000_0000_FFFF_0000 = 4_294_901_760
    const DIFF1_TOP64: f64 = 4_294_901_760.0;
    if !pool_diff.is_finite() || pool_diff <= 0.0001 {
        return u64::MAX;
    }
    let thresh = (DIFF1_TOP64 / pool_diff) + 2.0;
    if thresh >= (u64::MAX as f64) {
        u64::MAX
    } else {
        (thresh as u64).max(0x0000_0000_FFFF_0002)
    }
}

/// Convert a 32-byte SHA-256d hash (little-endian 256-bit integer as used by Bitcoin)
/// into Bitcoin pool difficulty (`diff1 / hash`).
pub fn hash_to_difficulty(hash: &[u8; 32]) -> f64 {
    // True diff1 = 0x00000000FFFF0000 << 192 ≈ 2^224 * 65535 / 65536
    const DIFF1: f64 = 2.695_953_529_101_131e67;
    let mut val = 0.0_f64;
    // Sum from most significant 64-bit word (bytes 24..32) down to 0..8
    for chunk_idx in (0..4).rev() {
        let off = chunk_idx * 8;
        let w = u64::from_le_bytes([
            hash[off],
            hash[off + 1],
            hash[off + 2],
            hash[off + 3],
            hash[off + 4],
            hash[off + 5],
            hash[off + 6],
            hash[off + 7],
        ]);
        val = val * 18_446_744_073_709_551_616.0 + (w as f64);
    }
    if val <= 0.0 {
        return f64::MAX;
    }
    DIFF1 / val
}
