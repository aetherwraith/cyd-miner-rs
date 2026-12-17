//! Pure-Rust SHA-256d mining core for `cyd-miner-rs`.
//!
//! Includes:
//! - Full SHA-256 & double-SHA-256 for coinbase / merkle root / verification
//! - Midstate-cached SW miner with 16-bit early prefilter on final `H[7]`
//! - Pure-Rust ESP32 HW SHA-256 pipelined driver (using the on-chip SHA engine)

use core::ptr::{read_volatile, write_volatile};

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

/// Compress a single 64-byte block (16 big-endian u32 words) into `state`.
#[inline(always)]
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
            .wrapping_add(K[r])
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

/// Compute single SHA-256 of an arbitrary byte slice.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state = IV;
    let mut buf = [0u8; 64];
    let mut buf_len = 0usize;

    for &byte in data {
        buf[buf_len] = byte;
        buf_len += 1;
        if buf_len == 64 {
            let mut w = [0u32; 16];
            for (j, chunk) in buf.chunks_exact(4).enumerate() {
                w[j] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            }
            sha256_compress(&mut state, &w);
            buf_len = 0;
        }
    }

    buf[buf_len] = 0x80;
    buf_len += 1;
    if buf_len > 56 {
        for b in &mut buf[buf_len..64] {
            *b = 0;
        }
        let mut w = [0u32; 16];
        for (j, chunk) in buf.chunks_exact(4).enumerate() {
            w[j] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        sha256_compress(&mut state, &w);
        buf_len = 0;
    }
    for b in &mut buf[buf_len..56] {
        *b = 0;
    }
    let bit_len = (data.len() as u64) * 8;
    buf[56..64].copy_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 16];
    for (j, chunk) in buf.chunks_exact(4).enumerate() {
        w[j] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    sha256_compress(&mut state, &w);

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Compute double-SHA-256 of an arbitrary byte slice.
pub fn sha256d(data: &[u8]) -> [u8; 32] {
    let first = sha256(data);
    sha256(&first)
}

/// Precomputed job context for fast 80-byte Bitcoin block header mining.
#[derive(Clone, Copy)]
pub struct PreparedHeader {
    pub midstate: [u32; 8],
    /// Words 0, 1, 2 of the second 64-byte block (bytes 64..76 of header).
    pub tail_w: [u32; 3],
}

impl PreparedHeader {
    /// Prepare midstate and tail words from an 80-byte block header.
    pub fn from_header(header: &[u8; 80]) -> Self {
        let mut midstate = IV;
        let mut w0 = [0u32; 16];
        for i in 0..16 {
            let off = i * 4;
            w0[i] = u32::from_be_bytes([
                header[off],
                header[off + 1],
                header[off + 2],
                header[off + 3],
            ]);
        }
        sha256_compress(&mut midstate, &w0);

        let tail_w = [
            u32::from_be_bytes([header[64], header[65], header[66], header[67]]),
            u32::from_be_bytes([header[68], header[69], header[70], header[71]]),
            u32::from_be_bytes([header[72], header[73], header[74], header[75]]),
        ];
        Self { midstate, tail_w }
    }
}

/// Pure-Rust SW miner: hashes `count` consecutive nonces starting at `start_nonce`.
/// Returns `Some((nonce, hash))` for the first candidate whose top 16 bits of
/// the Bitcoin little-endian hash (bytes `[30..32]`) are zero, so the caller can
/// evaluate full target / best difficulty.
#[esp_hal::ram]
pub fn mine_chunk_sw(
    job: &PreparedHeader,
    start_nonce: u32,
    count: u32,
) -> Option<(u32, [u8; 32])> {
    macro_rules! sw_round {
        ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $k:expr, $w:expr) => {{
            let t1 = $h
                .wrapping_add(bsig1($e))
                .wrapping_add(ch($e, $f, $g))
                .wrapping_add($k)
                .wrapping_add($w);
            let t2 = bsig0($a).wrapping_add(maj($a, $b, $c));
            $h = $g;
            $g = $f;
            $f = $e;
            $e = $d.wrapping_add(t1);
            $d = $c;
            $c = $b;
            $b = $a;
            $a = t1.wrapping_add(t2);
        }};
    }

    macro_rules! sw_expand {
        ($w0:ident, $w1:ident, $w9:ident, $w14:ident) => {{
            $w0 = ssig1($w14)
                .wrapping_add($w9)
                .wrapping_add(ssig0($w1))
                .wrapping_add($w0);
        }};
    }

    let tail0 = job.tail_w[0];
    let tail1 = job.tail_w[1];
    let tail2 = job.tail_w[2];
    let w16_const = ssig0(tail1).wrapping_add(tail0);
    let w17_const = ssig1(640).wrapping_add(ssig0(tail2)).wrapping_add(tail1);

    let [m0, m1, m2, m3, m4, m5, m6, m7] = job.midstate;

    let end = start_nonce.wrapping_add(count);
    let mut nonce = start_nonce;
    while nonce != end {
        let mut w0 = tail0;
        let mut w1 = tail1;
        let mut w2 = tail2;
        let mut w3 = nonce.swap_bytes();
        let mut w4 = 0x8000_0000u32;
        let mut w5 = 0u32;
        let mut w6 = 0u32;
        let mut w7 = 0u32;
        let mut w8 = 0u32;
        let mut w9 = 0u32;
        let mut w10 = 0u32;
        let mut w11 = 0u32;
        let mut w12 = 0u32;
        let mut w13 = 0u32;
        let mut w14 = 0u32;
        let mut w15 = 640u32;

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] =
            [m0, m1, m2, m3, m4, m5, m6, m7];

        // Pass 1 Rounds 0..15
        sw_round!(a, b, c, d, e, f, g, h, K[0], w0);
        sw_round!(a, b, c, d, e, f, g, h, K[1], w1);
        sw_round!(a, b, c, d, e, f, g, h, K[2], w2);
        sw_round!(a, b, c, d, e, f, g, h, K[3], w3);
        sw_round!(a, b, c, d, e, f, g, h, K[4], w4);
        sw_round!(a, b, c, d, e, f, g, h, K[5], 0);
        sw_round!(a, b, c, d, e, f, g, h, K[6], 0);
        sw_round!(a, b, c, d, e, f, g, h, K[7], 0);
        sw_round!(a, b, c, d, e, f, g, h, K[8], 0);
        sw_round!(a, b, c, d, e, f, g, h, K[9], 0);
        sw_round!(a, b, c, d, e, f, g, h, K[10], 0);
        sw_round!(a, b, c, d, e, f, g, h, K[11], 0);
        sw_round!(a, b, c, d, e, f, g, h, K[12], 0);
        sw_round!(a, b, c, d, e, f, g, h, K[13], 0);
        sw_round!(a, b, c, d, e, f, g, h, K[14], 0);
        sw_round!(a, b, c, d, e, f, g, h, K[15], 640);

        // Pass 1 Rounds 16..63 (fully unrolled)
        w0 = w16_const;
        sw_round!(a, b, c, d, e, f, g, h, K[16], w0);
        w1 = w17_const;
        sw_round!(a, b, c, d, e, f, g, h, K[17], w1);
        sw_expand!(w2, w3, w11, w0);
        sw_round!(a, b, c, d, e, f, g, h, K[18], w2);
        sw_expand!(w3, w4, w12, w1);
        sw_round!(a, b, c, d, e, f, g, h, K[19], w3);
        sw_expand!(w4, w5, w13, w2);
        sw_round!(a, b, c, d, e, f, g, h, K[20], w4);
        sw_expand!(w5, w6, w14, w3);
        sw_round!(a, b, c, d, e, f, g, h, K[21], w5);
        sw_expand!(w6, w7, w15, w4);
        sw_round!(a, b, c, d, e, f, g, h, K[22], w6);
        sw_expand!(w7, w8, w0, w5);
        sw_round!(a, b, c, d, e, f, g, h, K[23], w7);
        sw_expand!(w8, w9, w1, w6);
        sw_round!(a, b, c, d, e, f, g, h, K[24], w8);
        sw_expand!(w9, w10, w2, w7);
        sw_round!(a, b, c, d, e, f, g, h, K[25], w9);
        sw_expand!(w10, w11, w3, w8);
        sw_round!(a, b, c, d, e, f, g, h, K[26], w10);
        sw_expand!(w11, w12, w4, w9);
        sw_round!(a, b, c, d, e, f, g, h, K[27], w11);
        sw_expand!(w12, w13, w5, w10);
        sw_round!(a, b, c, d, e, f, g, h, K[28], w12);
        sw_expand!(w13, w14, w6, w11);
        sw_round!(a, b, c, d, e, f, g, h, K[29], w13);
        sw_expand!(w14, w15, w7, w12);
        sw_round!(a, b, c, d, e, f, g, h, K[30], w14);
        sw_expand!(w15, w0, w8, w13);
        sw_round!(a, b, c, d, e, f, g, h, K[31], w15);

        sw_expand!(w0, w1, w9, w14);
        sw_round!(a, b, c, d, e, f, g, h, K[32], w0);
        sw_expand!(w1, w2, w10, w15);
        sw_round!(a, b, c, d, e, f, g, h, K[33], w1);
        sw_expand!(w2, w3, w11, w0);
        sw_round!(a, b, c, d, e, f, g, h, K[34], w2);
        sw_expand!(w3, w4, w12, w1);
        sw_round!(a, b, c, d, e, f, g, h, K[35], w3);
        sw_expand!(w4, w5, w13, w2);
        sw_round!(a, b, c, d, e, f, g, h, K[36], w4);
        sw_expand!(w5, w6, w14, w3);
        sw_round!(a, b, c, d, e, f, g, h, K[37], w5);
        sw_expand!(w6, w7, w15, w4);
        sw_round!(a, b, c, d, e, f, g, h, K[38], w6);
        sw_expand!(w7, w8, w0, w5);
        sw_round!(a, b, c, d, e, f, g, h, K[39], w7);
        sw_expand!(w8, w9, w1, w6);
        sw_round!(a, b, c, d, e, f, g, h, K[40], w8);
        sw_expand!(w9, w10, w2, w7);
        sw_round!(a, b, c, d, e, f, g, h, K[41], w9);
        sw_expand!(w10, w11, w3, w8);
        sw_round!(a, b, c, d, e, f, g, h, K[42], w10);
        sw_expand!(w11, w12, w4, w9);
        sw_round!(a, b, c, d, e, f, g, h, K[43], w11);
        sw_expand!(w12, w13, w5, w10);
        sw_round!(a, b, c, d, e, f, g, h, K[44], w12);
        sw_expand!(w13, w14, w6, w11);
        sw_round!(a, b, c, d, e, f, g, h, K[45], w13);
        sw_expand!(w14, w15, w7, w12);
        sw_round!(a, b, c, d, e, f, g, h, K[46], w14);
        sw_expand!(w15, w0, w8, w13);
        sw_round!(a, b, c, d, e, f, g, h, K[47], w15);

        sw_expand!(w0, w1, w9, w14);
        sw_round!(a, b, c, d, e, f, g, h, K[48], w0);
        sw_expand!(w1, w2, w10, w15);
        sw_round!(a, b, c, d, e, f, g, h, K[49], w1);
        sw_expand!(w2, w3, w11, w0);
        sw_round!(a, b, c, d, e, f, g, h, K[50], w2);
        sw_expand!(w3, w4, w12, w1);
        sw_round!(a, b, c, d, e, f, g, h, K[51], w3);
        sw_expand!(w4, w5, w13, w2);
        sw_round!(a, b, c, d, e, f, g, h, K[52], w4);
        sw_expand!(w5, w6, w14, w3);
        sw_round!(a, b, c, d, e, f, g, h, K[53], w5);
        sw_expand!(w6, w7, w15, w4);
        sw_round!(a, b, c, d, e, f, g, h, K[54], w6);
        sw_expand!(w7, w8, w0, w5);
        sw_round!(a, b, c, d, e, f, g, h, K[55], w7);
        sw_expand!(w8, w9, w1, w6);
        sw_round!(a, b, c, d, e, f, g, h, K[56], w8);
        sw_expand!(w9, w10, w2, w7);
        sw_round!(a, b, c, d, e, f, g, h, K[57], w9);
        sw_expand!(w10, w11, w3, w8);
        sw_round!(a, b, c, d, e, f, g, h, K[58], w10);
        sw_expand!(w11, w12, w4, w9);
        sw_round!(a, b, c, d, e, f, g, h, K[59], w11);
        sw_expand!(w12, w13, w5, w10);
        sw_round!(a, b, c, d, e, f, g, h, K[60], w12);
        sw_expand!(w13, w14, w6, w11);
        sw_round!(a, b, c, d, e, f, g, h, K[61], w13);
        sw_expand!(w14, w15, w7, w12);
        sw_round!(a, b, c, d, e, f, g, h, K[62], w14);
        sw_expand!(w15, w0, w8, w13);
        sw_round!(a, b, c, d, e, f, g, h, K[63], w15);

        // Pass 2: W[0..8] = pass 1 result, W[8] = 0x8000_0000, W[9..15] = 0, W[15] = 256
        w0 = m0.wrapping_add(a);
        w1 = m1.wrapping_add(b);
        w2 = m2.wrapping_add(c);
        w3 = m3.wrapping_add(d);
        w4 = m4.wrapping_add(e);
        w5 = m5.wrapping_add(f);
        w6 = m6.wrapping_add(g);
        w7 = m7.wrapping_add(h);
        w8 = 0x8000_0000;
        w9 = 0;
        w10 = 0;
        w11 = 0;
        w12 = 0;
        w13 = 0;
        w14 = 0;
        w15 = 256;

        let [mut a2, mut b2, mut c2, mut d2, mut e2, mut f2, mut g2, mut h2] = IV;

        // Pass 2 Rounds 0..15
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[0], w0);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[1], w1);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[2], w2);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[3], w3);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[4], w4);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[5], w5);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[6], w6);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[7], w7);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[8], w8);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[9], 0);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[10], 0);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[11], 0);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[12], 0);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[13], 0);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[14], 0);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[15], 256);

        // Pass 2 Rounds 16..60 (unrolled, stopping at round 60 to check final H[7])
        sw_expand!(w0, w1, w9, w14);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[16], w0);
        sw_expand!(w1, w2, w10, w15);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[17], w1);
        sw_expand!(w2, w3, w11, w0);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[18], w2);
        sw_expand!(w3, w4, w12, w1);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[19], w3);
        sw_expand!(w4, w5, w13, w2);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[20], w4);
        sw_expand!(w5, w6, w14, w3);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[21], w5);
        sw_expand!(w6, w7, w15, w4);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[22], w6);
        sw_expand!(w7, w8, w0, w5);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[23], w7);
        sw_expand!(w8, w9, w1, w6);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[24], w8);
        sw_expand!(w9, w10, w2, w7);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[25], w9);
        sw_expand!(w10, w11, w3, w8);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[26], w10);
        sw_expand!(w11, w12, w4, w9);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[27], w11);
        sw_expand!(w12, w13, w5, w10);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[28], w12);
        sw_expand!(w13, w14, w6, w11);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[29], w13);
        sw_expand!(w14, w15, w7, w12);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[30], w14);
        sw_expand!(w15, w0, w8, w13);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[31], w15);

        sw_expand!(w0, w1, w9, w14);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[32], w0);
        sw_expand!(w1, w2, w10, w15);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[33], w1);
        sw_expand!(w2, w3, w11, w0);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[34], w2);
        sw_expand!(w3, w4, w12, w1);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[35], w3);
        sw_expand!(w4, w5, w13, w2);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[36], w4);
        sw_expand!(w5, w6, w14, w3);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[37], w5);
        sw_expand!(w6, w7, w15, w4);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[38], w6);
        sw_expand!(w7, w8, w0, w5);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[39], w7);
        sw_expand!(w8, w9, w1, w6);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[40], w8);
        sw_expand!(w9, w10, w2, w7);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[41], w9);
        sw_expand!(w10, w11, w3, w8);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[42], w10);
        sw_expand!(w11, w12, w4, w9);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[43], w11);
        sw_expand!(w12, w13, w5, w10);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[44], w12);
        sw_expand!(w13, w14, w6, w11);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[45], w13);
        sw_expand!(w14, w15, w7, w12);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[46], w14);
        sw_expand!(w15, w0, w8, w13);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[47], w15);

        sw_expand!(w0, w1, w9, w14);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[48], w0);
        sw_expand!(w1, w2, w10, w15);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[49], w1);
        sw_expand!(w2, w3, w11, w0);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[50], w2);
        sw_expand!(w3, w4, w12, w1);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[51], w3);
        sw_expand!(w4, w5, w13, w2);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[52], w4);
        sw_expand!(w5, w6, w14, w3);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[53], w5);
        sw_expand!(w6, w7, w15, w4);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[54], w6);
        sw_expand!(w7, w8, w0, w5);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[55], w7);
        sw_expand!(w8, w9, w1, w6);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[56], w8);
        sw_expand!(w9, w10, w2, w7);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[57], w9);
        sw_expand!(w10, w11, w3, w8);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[58], w10);
        sw_expand!(w11, w12, w4, w9);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[59], w11);
        sw_expand!(w12, w13, w5, w10);
        sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[60], w12);

        let final_h7 = IV[7].wrapping_add(e2);
        if (final_h7 & 0x0000_FFFF) == 0 {
            sw_expand!(w13, w14, w6, w11);
            sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[61], w13);
            sw_expand!(w14, w15, w7, w12);
            sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[62], w14);
            sw_expand!(w15, w0, w8, w13);
            sw_round!(a2, b2, c2, d2, e2, f2, g2, h2, K[63], w15);

            let words = [
                IV[0].wrapping_add(a2),
                IV[1].wrapping_add(b2),
                IV[2].wrapping_add(c2),
                IV[3].wrapping_add(d2),
                IV[4].wrapping_add(e2),
                IV[5].wrapping_add(f2),
                IV[6].wrapping_add(g2),
                IV[7].wrapping_add(h2),
            ];
            let mut hash = [0u8; 32];
            for (idx, word) in words.iter().enumerate() {
                hash[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
            }
            return Some((nonce, hash));
        }

        nonce = nonce.wrapping_add(1);
    }

    None
}

// ---------------------------------------------------------------------------
// Pure-Rust ESP32 Hardware SHA-256 Engine (direct peripheral register driver)
// ---------------------------------------------------------------------------
// Classic ESP32 SHA peripheral base: 0x3FF0_3000
const SHA_TEXT_BASE: usize = 0x3FF0_3000;
const SHA_SHA256_START_REG: *mut u32 = 0x3FF0_3090 as *mut u32;
const SHA_SHA256_CONTINUE_REG: *mut u32 = 0x3FF0_3094 as *mut u32;
const SHA_SHA256_LOAD_REG: *mut u32 = 0x3FF0_3098 as *mut u32;
const SHA_SHA256_BUSY_REG: *const u32 = 0x3FF0_309C as *const u32;

/// Pure-Rust HW SHA-256d miner using the ESP32's hardware SHA engine.
///
/// Caller must keep the `esp_hal::sha::Sha<'d>` peripheral alive (which enables
/// the SHA peripheral clock via `esp-hal`).
#[esp_hal::ram]
pub fn mine_chunk_hw(
    _sha_guard: &mut esp_hal::sha::Sha<'_>,
    header: &[u8; 80],
    start_nonce: u32,
    count: u32,
) -> Option<(u32, [u8; 32])> {
    let b0 = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    let b1 = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
    let b2 = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
    let b3 = u32::from_be_bytes([header[12], header[13], header[14], header[15]]);
    let b4 = u32::from_be_bytes([header[16], header[17], header[18], header[19]]);
    let b5 = u32::from_be_bytes([header[20], header[21], header[22], header[23]]);
    let b6 = u32::from_be_bytes([header[24], header[25], header[26], header[27]]);
    let b7 = u32::from_be_bytes([header[28], header[29], header[30], header[31]]);
    let b8 = u32::from_be_bytes([header[32], header[33], header[34], header[35]]);
    let b9 = u32::from_be_bytes([header[36], header[37], header[38], header[39]]);
    let b10 = u32::from_be_bytes([header[40], header[41], header[42], header[43]]);
    let b11 = u32::from_be_bytes([header[44], header[45], header[46], header[47]]);
    let b12 = u32::from_be_bytes([header[48], header[49], header[50], header[51]]);
    let b13 = u32::from_be_bytes([header[52], header[53], header[54], header[55]]);
    let b14 = u32::from_be_bytes([header[56], header[57], header[58], header[59]]);
    let b15 = u32::from_be_bytes([header[60], header[61], header[62], header[63]]);
    let tail0 = u32::from_be_bytes([header[64], header[65], header[66], header[67]]);
    let tail1 = u32::from_be_bytes([header[68], header[69], header[70], header[71]]);
    let tail2 = u32::from_be_bytes([header[72], header[73], header[74], header[75]]);

    let text = SHA_TEXT_BASE as *mut u32;
    let end = start_nonce.wrapping_add(count);
    let mut nonce = start_nonce;

    unsafe {
        while read_volatile(SHA_SHA256_BUSY_REG) != 0 {}
        while nonce != end {
            let w3 = nonce.swap_bytes();

            // 1. Load block 0 (first 64 bytes) and START
            write_volatile(text.add(0), b0);
            write_volatile(text.add(1), b1);
            write_volatile(text.add(2), b2);
            write_volatile(text.add(3), b3);
            write_volatile(text.add(4), b4);
            write_volatile(text.add(5), b5);
            write_volatile(text.add(6), b6);
            write_volatile(text.add(7), b7);
            write_volatile(text.add(8), b8);
            write_volatile(text.add(9), b9);
            write_volatile(text.add(10), b10);
            write_volatile(text.add(11), b11);
            write_volatile(text.add(12), b12);
            write_volatile(text.add(13), b13);
            write_volatile(text.add(14), b14);
            write_volatile(text.add(15), b15);
            write_volatile(SHA_SHA256_START_REG, 1);

            // 2. Wait for block 0, load block 1 (bytes 64..80 + padding), CONTINUE
            while read_volatile(SHA_SHA256_BUSY_REG) != 0 {}
            write_volatile(text.add(0), tail0);
            write_volatile(text.add(1), tail1);
            write_volatile(text.add(2), tail2);
            write_volatile(text.add(3), w3);
            write_volatile(text.add(4), 0x8000_0000);
            write_volatile(text.add(5), 0);
            write_volatile(text.add(6), 0);
            write_volatile(text.add(7), 0);
            write_volatile(text.add(8), 0);
            write_volatile(text.add(9), 0);
            write_volatile(text.add(10), 0);
            write_volatile(text.add(11), 0);
            write_volatile(text.add(12), 0);
            write_volatile(text.add(13), 0);
            write_volatile(text.add(14), 0);
            write_volatile(text.add(15), 640);
            write_volatile(SHA_SHA256_CONTINUE_REG, 1);

            // 3. LOAD intermediate hash into SHA_TEXT[0..8]; SHA_TEXT[9..14] are still 0
            while read_volatile(SHA_SHA256_BUSY_REG) != 0 {}
            write_volatile(SHA_SHA256_LOAD_REG, 1);
            while read_volatile(SHA_SHA256_BUSY_REG) != 0 {}
            write_volatile(text.add(8), 0x8000_0000);
            write_volatile(text.add(15), 256);
            write_volatile(SHA_SHA256_START_REG, 1);

            // 4. LOAD final hash and inspect H[7]
            while read_volatile(SHA_SHA256_BUSY_REG) != 0 {}
            write_volatile(SHA_SHA256_LOAD_REG, 1);
            while read_volatile(SHA_SHA256_BUSY_REG) != 0 {}

            let h7 = read_volatile(text.add(7));
            if (h7 & 0x0000_FFFF) == 0 {
                let mut hash = [0u8; 32];
                for i in 0..8 {
                    let w = read_volatile(text.add(i));
                    hash[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
                }
                return Some((nonce, hash));
            }

            nonce = nonce.wrapping_add(1);
        }
    }

    None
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
