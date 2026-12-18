//! Zero-allocation `no_std` Stratum V1 parser & Bitcoin block header builder.

use crate::sha256_miner::sha256d;
use core::fmt::Write;
use heapless::{String, Vec};

pub const MAX_MERKLE_BRANCHES: usize = 24;

#[derive(Clone)]
pub struct StratumJob {
    pub job_id: String<64>,
    pub prevhash: [u8; 32],
    pub coinb1: Vec<u8, 384>,
    pub coinb2: Vec<u8, 384>,
    pub merkle_branches: Vec<[u8; 32], MAX_MERKLE_BRANCHES>,
    pub version: [u8; 4],
    pub nbits: [u8; 4],
    pub ntime: [u8; 4],
    pub ntime_hex: String<10>,
    pub clean_jobs: bool,
}

impl Default for StratumJob {
    fn default() -> Self {
        Self {
            job_id: String::new(),
            prevhash: [0u8; 32],
            coinb1: Vec::new(),
            coinb2: Vec::new(),
            merkle_branches: Vec::new(),
            version: [0u8; 4],
            nbits: [0u8; 4],
            ntime: [0u8; 4],
            ntime_hex: String::new(),
            clean_jobs: false,
        }
    }
}

#[derive(Clone)]
pub struct PreparedWork {
    pub job_id: String<64>,
    pub ntime_hex: String<10>,
    pub extranonce2_hex: String<16>,
    pub header: [u8; 80],
    pub nbits: [u8; 4],
    pub pool_diff: f64,
}

/// Check if a 32-byte little-endian `sha256d` hash meets the block's compact `nbits` network target.
pub fn hash_meets_nbits(hash: &[u8; 32], nbits: &[u8; 4]) -> bool {
    let bits = u32::from_be_bytes(*nbits);
    if bits == 0 || (bits & 0x0080_0000) != 0 {
        return false;
    }
    let exp = (bits >> 24) as isize;
    let mant = bits & 0x007F_FFFF;
    let mut target = [0u8; 32];
    for k in 0..3isize {
        let pos = exp - 3 + k;
        if (0..32).contains(&pos) {
            target[pos as usize] = ((mant >> (8 * k)) & 0xFF) as u8;
        }
    }
    for i in (0..32).rev() {
        if hash[i] != target[i] {
            return hash[i] < target[i];
        }
    }
    true
}

/// Convert compact `nbits` (`[u8; 4]` big-endian) into network mining difficulty.
pub fn compact_nbits_to_diff(nbits: &[u8; 4]) -> f64 {
    let bits = u32::from_be_bytes(*nbits);
    if bits == 0 || (bits & 0x0080_0000) != 0 {
        return 0.0;
    }
    let exp = (bits >> 24) as i32;
    let mant = (bits & 0x007F_FFFF) as f64;
    if mant <= 0.0 {
        return 0.0;
    }
    let mut diff = 65535.0 / mant;
    let shift_bytes = 0x1D - exp;
    if shift_bytes > 0 {
        for _ in 0..shift_bytes {
            diff *= 256.0;
        }
    } else {
        for _ in 0..(-shift_bytes) {
            diff /= 256.0;
        }
    }
    diff
}

#[derive(Clone)]
pub struct SubscribeInfo {
    pub extranonce1: Vec<u8, 16>,
    pub extranonce2_size: usize,
}

pub enum StratumEvent {
    SubscribeOk(SubscribeInfo),
    ShareReply { id: u32, accepted: bool },
    SetDifficulty(f64),
    Notify(StratumJob),
    Unknown,
}

pub fn hex_to_bytes(hex: &str, out: &mut [u8]) -> Result<usize, ()> {
    let bytes = hex.as_bytes();
    if bytes.len() % 2 != 0 || bytes.len() / 2 > out.len() {
        return Err(());
    }
    for (i, pair) in bytes.chunks_exact(2).enumerate() {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(bytes.len() / 2)
}

fn hex_nibble(b: u8) -> Result<u8, ()> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(()),
    }
}

pub fn build_header(job: &StratumJob, en1: &[u8], en2: &[u8]) -> [u8; 80] {
    // 1. Coinbase = coinb1 + extranonce1 + extranonce2 + coinbase2
    let mut cb: Vec<u8, 800> = Vec::new();
    let _ = cb.extend_from_slice(&job.coinb1);
    let _ = cb.extend_from_slice(en1);
    let _ = cb.extend_from_slice(en2);
    let _ = cb.extend_from_slice(&job.coinb2);

    let mut merkle_root = sha256d(&cb);
    let mut pair = [0u8; 64];
    for branch in &job.merkle_branches {
        pair[0..32].copy_from_slice(&merkle_root);
        pair[32..64].copy_from_slice(branch);
        merkle_root = sha256d(&pair);
    }

    // 2. Assemble 80-byte Bitcoin block header
    let mut hdr = [0u8; 80];
    // version (4 bytes, LE)
    hdr[0] = job.version[3];
    hdr[1] = job.version[2];
    hdr[2] = job.version[1];
    hdr[3] = job.version[0];

    // prevhash (8x 32-bit words, each word byte-reversed)
    for (i, chunk) in job.prevhash.chunks_exact(4).enumerate() {
        let off = 4 + i * 4;
        hdr[off] = chunk[3];
        hdr[off + 1] = chunk[2];
        hdr[off + 2] = chunk[1];
        hdr[off + 3] = chunk[0];
    }

    // merkle_root
    hdr[36..68].copy_from_slice(&merkle_root);

    // ntime (4 bytes, LE)
    hdr[68] = job.ntime[3];
    hdr[69] = job.ntime[2];
    hdr[70] = job.ntime[1];
    hdr[71] = job.ntime[0];

    // nbits (4 bytes, LE)
    hdr[72] = job.nbits[3];
    hdr[73] = job.nbits[2];
    hdr[74] = job.nbits[1];
    hdr[75] = job.nbits[0];

    hdr
}

pub fn format_subscribe(id: u32, out: &mut String<384>) {
    out.clear();
    let _ = write!(
        out,
        "{{\"id\":{},\"method\":\"mining.subscribe\",\"params\":[\"cyd-miner-rs/{}\"]}}\n",
        id,
        env!("CARGO_PKG_VERSION")
    );
}

pub fn format_extranonce_subscribe(id: u32, out: &mut String<384>) {
    out.clear();
    let _ = write!(
        out,
        "{{\"id\":{},\"method\":\"mining.extranonce.subscribe\",\"params\":[]}}\n",
        id
    );
}

pub fn format_suggest_difficulty(id: u32, diff: u32, out: &mut String<384>) {
    out.clear();
    let _ = write!(
        out,
        "{{\"id\":{},\"method\":\"mining.suggest_difficulty\",\"params\":[{}]}}\n",
        id, diff
    );
}

pub fn format_authorize(id: u32, user: &str, pw: &str, out: &mut String<384>) {
    out.clear();
    let _ = write!(out, "{{\"id\":{},\"method\":\"mining.authorize\",\"params\":[", id);
    crate::write_json_str(out, user);
    let _ = out.push(',');
    crate::write_json_str(out, pw);
    let _ = out.push_str("]}\n");
}

pub fn format_submit(
    id: u32,
    user: &str,
    job_id: &str,
    en2_hex: &str,
    ntime_hex: &str,
    nonce: u32,
    out: &mut String<384>,
) {
    out.clear();
    let _ = write!(out, "{{\"id\":{},\"method\":\"mining.submit\",\"params\":[", id);
    crate::write_json_str(out, user);
    let _ = out.push(',');
    crate::write_json_str(out, job_id);
    let _ = write!(out, ",\"{}\",\"{}\",\"{:08x}\"]}}\n", en2_hex, ntime_hex, nonce);
}

/// Parse a single JSON-RPC line from a Stratum V1 server without heap allocation.
pub fn parse_line(line: &str) -> StratumEvent {
    let trimmed = line.trim();
    if trimmed.is_empty() || !trimmed.starts_with('{') {
        return StratumEvent::Unknown;
    }

    if let Some(method) = find_json_str(trimmed, "\"method\"") {
        match method {
            "mining.set_difficulty" => {
                if let Some(params) = find_array_after(trimmed, "\"params\"") {
                    let num_str = params
                        .trim_start_matches(['[', ' ', '\t'])
                        .split([',', ']', ' '])
                        .next()
                        .unwrap_or("");
                    if let Ok(d) = num_str.parse::<f64>() {
                        return StratumEvent::SetDifficulty(d);
                    }
                }
            }
            "mining.notify" => {
                if let Some(params) = find_array_after(trimmed, "\"params\"") {
                    if let Some(job) = parse_notify_params(params) {
                        return StratumEvent::Notify(job);
                    }
                }
            }
            _ => {}
        }
        return StratumEvent::Unknown;
    }

    // Response with "id"
    if let Some(id_val) = find_json_u32(trimmed, "\"id\"") {
        if id_val == 1 {
            // Subscribe reply: {"id":1,"result":[[...],"extranonce1",4],"error":null}
            if let Some(res) = find_array_after(trimmed, "\"result\"") {
                if let Some(info) = parse_subscribe_result(res) {
                    return StratumEvent::SubscribeOk(info);
                }
            }
            return StratumEvent::Unknown;
        }
        let accepted = find_json_bool(trimmed, "\"result\"") == Some(true)
            && !has_non_null_error(trimmed);
        return StratumEvent::ShareReply {
            id: id_val,
            accepted,
        };
    }

    StratumEvent::Unknown
}

fn has_non_null_error(s: &str) -> bool {
    let Some(idx) = s.find("\"error\"") else {
        return false;
    };
    let Some(colon) = s[idx + 7..].trim_start().strip_prefix(':') else {
        return false;
    };
    let v = colon.trim_start();
    !(v.starts_with("null") || v.starts_with("false"))
}

fn find_json_str<'a>(s: &'a str, key: &str) -> Option<&'a str> {
    let idx = s.find(key)?;
    let mut rest = s[idx + key.len()..].trim_start().strip_prefix(':')?.trim_start();
    next_quoted_str(&mut rest)
}

fn find_json_u32(s: &str, key: &str) -> Option<u32> {
    let idx = s.find(key)?;
    let rest = s[idx + key.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let num: &str = rest.split([',', '}', ' ']).next()?;
    num.parse::<u32>().ok()
}

fn find_json_bool(s: &str, key: &str) -> Option<bool> {
    let idx = s.find(key)?;
    let rest = s[idx + key.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn find_balanced_array(s: &str) -> Option<&str> {
    if !s.starts_with('[') {
        return None;
    }
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    for (i, b) in s.bytes().enumerate() {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&s[..=i]);
                }
            }
            _ => {}
        }
    }
    None
}

fn find_array_after<'a>(s: &'a str, key: &str) -> Option<&'a str> {
    let idx = s.find(key)?;
    let rest = s[idx + key.len()..].trim_start().strip_prefix(':')?.trim_start();
    find_balanced_array(rest)
}

fn next_quoted_str<'a>(s: &mut &'a str) -> Option<&'a str> {
    let start = s.find('"')?;
    let after = &s[start + 1..];
    let mut esc = false;
    for (i, b) in after.bytes().enumerate() {
        if esc {
            esc = false;
        } else if b == b'\\' {
            esc = true;
        } else if b == b'"' {
            let val = &after[..i];
            *s = &after[i + 1..];
            return Some(val);
        }
    }
    None
}

fn parse_subscribe_result(arr: &str) -> Option<SubscribeInfo> {
    // Skip nested subscription array `[[...],`
    let inner = arr.strip_prefix('[')?.trim_start();
    let rest = if let Some(nested) = find_balanced_array(inner) {
        &inner[nested.len()..]
    } else {
        inner
    };

    let mut cur = rest;
    let en1_hex = next_quoted_str(&mut cur)?;
    let mut en1: Vec<u8, 16> = Vec::new();
    let mut tmp = [0u8; 16];
    let len = hex_to_bytes(en1_hex, &mut tmp).ok()?;
    let _ = en1.extend_from_slice(&tmp[..len]);

    let num_str = cur
        .trim_start_matches([',', ' '])
        .split([',', ']', ' '])
        .next()
        .unwrap_or("4");
    let en2_size = num_str.parse::<usize>().unwrap_or(4).clamp(1, 8);

    Some(SubscribeInfo {
        extranonce1: en1,
        extranonce2_size: en2_size,
    })
}

fn parse_notify_params(arr: &str) -> Option<StratumJob> {
    let mut job = StratumJob::default();
    let mut cur = arr.strip_prefix('[')?;

    let jid = next_quoted_str(&mut cur)?;
    if job.job_id.push_str(jid).is_err() {
        return None;
    }

    let prev = next_quoted_str(&mut cur)?;
    if hex_to_bytes(prev, &mut job.prevhash).ok()? != 32 {
        return None;
    }

    let mut tmp = [0u8; 384];
    let cb1 = next_quoted_str(&mut cur)?;
    let l1 = hex_to_bytes(cb1, &mut tmp).ok()?;
    if job.coinb1.extend_from_slice(&tmp[..l1]).is_err() {
        return None;
    }

    let cb2 = next_quoted_str(&mut cur)?;
    let l2 = hex_to_bytes(cb2, &mut tmp).ok()?;
    if job.coinb2.extend_from_slice(&tmp[..l2]).is_err() {
        return None;
    }

    // Merkle branch array `[...]`
    let br_start = cur.find('[')?;
    let mut br_end = None;
    for (i, b) in cur[br_start..].bytes().enumerate() {
        if b == b']' {
            br_end = Some(br_start + i);
            break;
        }
    }
    let br_end = br_end?;
    let mut br_slice = &cur[br_start..=br_end];
    while let Some(b_hex) = next_quoted_str(&mut br_slice) {
        let mut branch = [0u8; 32];
        if hex_to_bytes(b_hex, &mut branch).ok()? == 32 {
            let _ = job.merkle_branches.push(branch);
        }
    }
    cur = &cur[br_end + 1..];

    let ver = next_quoted_str(&mut cur)?;
    if hex_to_bytes(ver, &mut job.version).ok()? != 4 {
        return None;
    }

    let nbits = next_quoted_str(&mut cur)?;
    if hex_to_bytes(nbits, &mut job.nbits).ok()? != 4 {
        return None;
    }

    let ntime = next_quoted_str(&mut cur)?;
    if hex_to_bytes(ntime, &mut job.ntime).ok()? != 4 {
        return None;
    }
    let _ = job.ntime_hex.push_str(ntime);

    job.clean_jobs = cur.contains("true");
    Some(job)
}
