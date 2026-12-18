//! Zero-allocation `no_std` Stratum V1 parser & Bitcoin block header builder.

use crate::sha256_miner::{Sha256State, sha256, sha256d};
use core::fmt::Write;
use heapless::{String, Vec};

pub const MAX_MERKLE_BRANCHES: usize = 24;

#[derive(Clone)]
pub struct StratumJob {
    pub job_id: String<64>,
    pub prevhash: [u8; 32],
    pub coinb1_state: Sha256State,
    pub coinb2: Vec<u8, 1536>,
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
            coinb1_state: Sha256State::new(),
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
    pub version_bits: Option<u32>,
    pub version_mask: u32,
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
    ConfigureOk { version_mask: u32 },
    SubscribeOk(SubscribeInfo),
    SetExtranonce(SubscribeInfo),
    ShareReply { id: u32, accepted: bool, stale: bool, error: Option<String<64>> },
    SetDifficulty(f64),
    Notify(StratumJob),
    Ping { id: Option<u32> },
    Reconnect { host: Option<String<64>>, port: Option<u16>, wait_s: u32 },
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

pub fn build_header(
    job: &StratumJob,
    en1: &[u8],
    en2: &[u8],
    version_mask: u32,
    roll_val: u32,
) -> ([u8; 80], Option<u32>) {
    // 1. Streaming double-SHA-256 of coinbase (supports arbitrary coinb1 length)
    let mut cb_hash = job.coinb1_state;
    cb_hash.update(en1);
    cb_hash.update(en2);
    cb_hash.update(&job.coinb2);
    let first = cb_hash.finalize();
    let mut merkle_root = sha256(&first);

    let mut pair = [0u8; 64];
    for branch in &job.merkle_branches {
        pair[0..32].copy_from_slice(&merkle_root);
        pair[32..64].copy_from_slice(branch);
        merkle_root = sha256d(&pair);
    }

    // 2. Assemble 80-byte Bitcoin block header (with optional BIP-310 version rolling)
    let mut hdr = [0u8; 80];
    let orig_ver = u32::from_be_bytes(job.version);
    let (rolled_ver, version_bits) = if version_mask != 0 {
        let shift = version_mask.trailing_zeros();
        let bits = roll_val.wrapping_shl(shift) & version_mask;
        let v = (orig_ver & !version_mask) | bits;
        (v, Some(v & version_mask))
    } else {
        (orig_ver, None)
    };
    hdr[0..4].copy_from_slice(&rolled_ver.to_le_bytes());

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

    (hdr, version_bits)
}

pub fn format_configure(id: u32, out: &mut String<384>) {
    out.clear();
    let _ = write!(
        out,
        "{{\"id\":{},\"method\":\"mining.configure\",\"params\":[[\"version-rolling\"],{{\"version-rolling.mask\":\"1fffe000\",\"version-rolling.min-bit-count\":2}}]}}\n",
        id
    );
}

pub fn format_pong(id: Option<u32>, out: &mut String<384>) {
    out.clear();
    if let Some(i) = id {
        let _ = write!(out, "{{\"id\":{},\"result\":\"pong\",\"error\":null}}\n", i);
    } else {
        let _ = out.push_str("{\"id\":null,\"result\":\"pong\",\"error\":null}\n");
    }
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
    version_bits: Option<u32>,
    out: &mut String<384>,
) {
    out.clear();
    let _ = write!(out, "{{\"id\":{},\"method\":\"mining.submit\",\"params\":[", id);
    crate::write_json_str(out, user);
    let _ = out.push(',');
    crate::write_json_str(out, job_id);
    if let Some(vb) = version_bits {
        let _ = write!(out, ",\"{}\",\"{}\",\"{:08x}\",\"{:08x}\"]}}\n", en2_hex, ntime_hex, nonce, vb);
    } else {
        let _ = write!(out, ",\"{}\",\"{}\",\"{:08x}\"]}}\n", en2_hex, ntime_hex, nonce);
    }
}

/// Parse a single JSON-RPC line from a Stratum V1 server without heap allocation.
pub fn parse_line(line: &str, conf_id: u32, sub_id: u32) -> StratumEvent {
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
            "mining.ping" => {
                return StratumEvent::Ping {
                    id: find_json_u32(trimmed, "\"id\""),
                };
            }
            "mining.set_extranonce" => {
                if let Some(params) = find_array_after(trimmed, "\"params\"") {
                    if let Some(info) = parse_extranonce_pair(params) {
                        return StratumEvent::SetExtranonce(info);
                    }
                }
            }
            "client.reconnect" => {
                let mut host: Option<String<64>> = None;
                let mut port: Option<u16> = None;
                let mut wait_s = 0u32;
                if let Some(params) = find_array_after(trimmed, "\"params\"") {
                    let mut cur = params.strip_prefix('[').unwrap_or("").trim_start();
                    if let Some(after_null) = cur.strip_prefix("null") {
                        cur = after_null;
                    } else if let Some(h) = next_quoted_str(&mut cur) {
                        if !h.is_empty() {
                            let mut hs = String::new();
                            if hs.push_str(h).is_ok() {
                                host = Some(hs);
                            }
                        }
                    }
                    let mut toks = cur
                        .split([',', ']', ' ', '\t'])
                        .map(|t| t.trim_matches('"'))
                        .filter(|t| !t.is_empty());
                    if let Some(p_s) = toks.next() {
                        if !p_s.eq_ignore_ascii_case("null") {
                            port = p_s.parse::<u16>().ok();
                        }
                    }
                    if let Some(w_s) = toks.next() {
                        wait_s = w_s.parse::<u32>().unwrap_or(0);
                    }
                }
                return StratumEvent::Reconnect { host, port, wait_s };
            }
            _ => {}
        }
        return StratumEvent::Unknown;
    }

    // Response with "id"
    if let Some(id_val) = find_json_u32(trimmed, "\"id\"") {
        if conf_id > 0 && id_val == conf_id {
            let mut mask = 0u32;
            if find_json_bool(trimmed, "\"version-rolling\"") == Some(true) {
                if let Some(m_hex) = find_json_str(trimmed, "\"version-rolling.mask\"") {
                    let clean = m_hex.trim_start_matches("0x").trim_start_matches("0X");
                    mask = u32::from_str_radix(clean, 16).unwrap_or(0);
                }
            }
            return StratumEvent::ConfigureOk { version_mask: mask };
        }
        if id_val == sub_id {
            // Subscribe reply: {"id":...,"result":[[...],"extranonce1",4],"error":null}
            if let Some(res) = find_array_after(trimmed, "\"result\"") {
                if let Some(info) = parse_subscribe_result(res) {
                    return StratumEvent::SubscribeOk(info);
                }
            }
            return StratumEvent::Unknown;
        }
        let accepted = find_json_bool(trimmed, "\"result\"") == Some(true)
            && !has_non_null_error(trimmed);
        let stale = !accepted && has_stale_error(trimmed);
        let error = if accepted { None } else { extract_error_msg(trimmed) };
        return StratumEvent::ShareReply {
            id: id_val,
            accepted,
            stale,
            error,
        };
    }

    StratumEvent::Unknown
}

fn has_stale_error(s: &str) -> bool {
    let b = s.as_bytes();
    b.windows(5).any(|w| w.eq_ignore_ascii_case(b"stale"))
        || b.windows(13).any(|w| w.eq_ignore_ascii_case(b"job not found"))
        || b.windows(7).any(|w| w.eq_ignore_ascii_case(b"expired"))
}

fn extract_error_msg(s: &str) -> Option<String<64>> {
    let v = find_json_val(s, "\"error\"")?;
    if v.starts_with("null") || v.starts_with("false") {
        return None;
    }
    if v.starts_with('"') {
        let mut cur = v;
        if let Some(msg) = next_quoted_str(&mut cur) {
            if !msg.is_empty() {
                return Some(crate::hstr(msg));
            }
        }
    } else if let Some(arr) = find_balanced_array(v) {
        let mut cur = arr;
        if let Some(msg) = next_quoted_str(&mut cur) {
            if !msg.is_empty() {
                return Some(crate::hstr(msg));
            }
        }
        let compact = arr.trim_matches(['[', ']', ' ']);
        if !compact.is_empty() {
            return Some(crate::hstr(compact));
        }
    }
    Some(crate::hstr("rejected"))
}

fn find_json_val<'a>(s: &'a str, key: &str) -> Option<&'a str> {
    let b = s.as_bytes();
    let kb = key.as_bytes();
    let mut i = 0usize;
    let mut in_str = false;
    let mut esc = false;
    while i < b.len() {
        if in_str {
            if esc {
                esc = false;
            } else if b[i] == b'\\' {
                esc = true;
            } else if b[i] == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b[i] == b'"' {
            if i + kb.len() <= b.len() && &b[i..i + kb.len()] == kb {
                let after = s[i + kb.len()..].trim_start();
                if let Some(val) = after.strip_prefix(':') {
                    return Some(val.trim_start());
                }
            }
            in_str = true;
        }
        i += 1;
    }
    None
}

fn has_non_null_error(s: &str) -> bool {
    let Some(v) = find_json_val(s, "\"error\"") else {
        return false;
    };
    !(v.starts_with("null") || v.starts_with("false"))
}

fn find_json_str<'a>(s: &'a str, key: &str) -> Option<&'a str> {
    let mut rest = find_json_val(s, key)?;
    if !rest.starts_with('"') {
        return None;
    }
    next_quoted_str(&mut rest)
}

fn find_json_u32(s: &str, key: &str) -> Option<u32> {
    let rest = find_json_val(s, key)?;
    let num: &str = rest.split([',', '}', ']', ' ', '\t']).next()?;
    num.parse::<u32>().ok()
}

fn find_json_bool(s: &str, key: &str) -> Option<bool> {
    let rest = find_json_val(s, key)?;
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
    find_balanced_array(find_json_val(s, key)?)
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

fn parse_extranonce_pair(arr: &str) -> Option<SubscribeInfo> {
    let cur = arr.strip_prefix('[')?.trim_start();
    parse_extranonce_tail(cur)
}

fn parse_subscribe_result(arr: &str) -> Option<SubscribeInfo> {
    // Skip nested subscription array `[[...],`
    let inner = arr.strip_prefix('[')?.trim_start();
    let rest = if let Some(nested) = find_balanced_array(inner) {
        &inner[nested.len()..]
    } else {
        inner
    };
    parse_extranonce_tail(rest)
}

fn parse_extranonce_tail(mut cur: &str) -> Option<SubscribeInfo> {
    let en1_hex = next_quoted_str(&mut cur)?;
    let mut en1: Vec<u8, 16> = Vec::new();
    let bytes = en1_hex.as_bytes();
    if bytes.len() % 2 != 0 || bytes.len() / 2 > 16 {
        return None;
    }
    for pair in bytes.chunks_exact(2) {
        let _ = en1.push((hex_nibble(pair[0]).ok()? << 4) | hex_nibble(pair[1]).ok()?);
    }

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

    // Stream coinb1 hex directly into Sha256State (arbitrary coinbase size)
    let cb1 = next_quoted_str(&mut cur)?;
    let cb1_b = cb1.as_bytes();
    if cb1_b.len() % 2 != 0 {
        return None;
    }
    let mut chunk = [0u8; 64];
    let mut ci = 0usize;
    for pair in cb1_b.chunks_exact(2) {
        chunk[ci] = (hex_nibble(pair[0]).ok()? << 4) | hex_nibble(pair[1]).ok()?;
        ci += 1;
        if ci == chunk.len() {
            job.coinb1_state.update(&chunk);
            ci = 0;
        }
    }
    if ci > 0 {
        job.coinb1_state.update(&chunk[..ci]);
    }

    let cb2 = next_quoted_str(&mut cur)?;
    let cb2_b = cb2.as_bytes();
    if cb2_b.len() % 2 != 0 || cb2_b.len() / 2 > 1024 {
        return None;
    }
    for pair in cb2_b.chunks_exact(2) {
        if job
            .coinb2
            .push((hex_nibble(pair[0]).ok()? << 4) | hex_nibble(pair[1]).ok()?)
            .is_err()
        {
            return None;
        }
    }

    // Merkle branch array `[...]`
    let br_start = cur.find('[')?;
    let mut br_slice = find_balanced_array(&cur[br_start..])?;
    cur = &cur[br_start + br_slice.len()..];
    while let Some(b_hex) = next_quoted_str(&mut br_slice) {
        let mut branch = [0u8; 32];
        if hex_to_bytes(b_hex, &mut branch).ok()? == 32 {
            let _ = job.merkle_branches.push(branch);
        }
    }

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

struct NotifyStream {
    job: StratumJob,
    field: u8,
    in_str: bool,
    esc: bool,
    in_merkle: bool,
    merkle_buf: [u8; 32],
    hex_half: Option<u8>,
    pos: usize,
    cb1_chunk: [u8; 64],
    cb1_len: usize,
    clean_buf: [u8; 8],
    clean_len: usize,
    failed: bool,
    small_raw: String<128>,
    small_overflow: bool,
}

impl NotifyStream {
    fn new() -> Self {
        Self {
            job: StratumJob::default(),
            field: 0,
            in_str: false,
            esc: false,
            in_merkle: false,
            merkle_buf: [0u8; 32],
            hex_half: None,
            pos: 0,
            cb1_chunk: [0u8; 64],
            cb1_len: 0,
            clean_buf: [0u8; 8],
            clean_len: 0,
            failed: false,
            small_raw: String::new(),
            small_overflow: false,
        }
    }

    fn is_done(&self) -> bool {
        self.field >= 9
    }

    fn feed(&mut self, b: u8) {
        if !self.small_overflow && b.is_ascii() {
            if self.small_raw.push(b as char).is_err() {
                self.small_overflow = true;
            }
        } else {
            self.small_overflow = true;
        }
        if self.failed || self.field >= 9 {
            return;
        }
        if !self.in_str {
            match b {
                b'"' => {
                    if self.field != 4 || self.in_merkle {
                        self.in_str = true;
                        self.esc = false;
                        self.hex_half = None;
                        self.pos = 0;
                    }
                }
                b'[' if self.field == 4 && !self.in_merkle => {
                    self.in_merkle = true;
                }
                b']' if self.field == 4 && self.in_merkle => {
                    self.in_merkle = false;
                    self.field = 5;
                }
                b']' | b'}' if self.field == 8 => {
                    self.field = 9;
                }
                _ if self.field == 8 && b.is_ascii_alphabetic() => {
                    if self.clean_len < self.clean_buf.len() {
                        self.clean_buf[self.clean_len] = b;
                        self.clean_len += 1;
                    }
                }
                _ => {}
            }
            return;
        }

        if self.esc {
            self.esc = false;
            return;
        }
        if b == b'\\' {
            self.esc = true;
            return;
        }
        if b == b'"' {
            if self.hex_half.is_some() {
                self.failed = true;
            }
            match self.field {
                0 => {
                    if self.job.job_id.is_empty() {
                        self.failed = true;
                    }
                    self.field = 1;
                }
                1 => {
                    if self.pos != 32 {
                        self.failed = true;
                    }
                    self.field = 2;
                }
                2 => {
                    if self.cb1_len > 0 {
                        self.job.coinb1_state.update(&self.cb1_chunk[..self.cb1_len]);
                        self.cb1_len = 0;
                    }
                    self.field = 3;
                }
                3 => self.field = 4,
                4 => {
                    if self.pos == 32 && self.job.merkle_branches.push(self.merkle_buf).is_err() {
                        self.failed = true;
                    }
                }
                5 => {
                    if self.pos != 4 {
                        self.failed = true;
                    }
                    self.field = 6;
                }
                6 => {
                    if self.pos != 4 {
                        self.failed = true;
                    }
                    self.field = 7;
                }
                7 => {
                    if self.pos != 4 {
                        self.failed = true;
                    }
                    self.field = 8;
                }
                8 => {
                    self.field = 9;
                }
                _ => {}
            }
            self.in_str = false;
            return;
        }

        match self.field {
            0 => {
                if self.job.job_id.push(b as char).is_err() {
                    self.failed = true;
                }
            }
            8 if b.is_ascii_alphabetic() => {
                if self.clean_len < self.clean_buf.len() {
                    self.clean_buf[self.clean_len] = b;
                    self.clean_len += 1;
                }
            }
            1..=7 => {
                if self.field == 7 && self.job.ntime_hex.push(b as char).is_err() {
                    self.failed = true;
                    return;
                }
                let Ok(n) = hex_nibble(b) else {
                    self.failed = true;
                    return;
                };
                if let Some(hi) = self.hex_half.take() {
                    let byte = (hi << 4) | n;
                    match self.field {
                        1 => {
                            if self.pos >= 32 {
                                self.failed = true;
                            } else {
                                self.job.prevhash[self.pos] = byte;
                                self.pos += 1;
                            }
                        }
                        2 => {
                            self.cb1_chunk[self.cb1_len] = byte;
                            self.cb1_len += 1;
                            if self.cb1_len == self.cb1_chunk.len() {
                                self.job.coinb1_state.update(&self.cb1_chunk);
                                self.cb1_len = 0;
                            }
                        }
                        3 => {
                            if self.job.coinb2.push(byte).is_err() {
                                self.failed = true;
                            }
                        }
                        4 => {
                            if self.pos >= 32 {
                                self.failed = true;
                            } else {
                                self.merkle_buf[self.pos] = byte;
                                self.pos += 1;
                            }
                        }
                        5 => {
                            if self.pos >= 4 {
                                self.failed = true;
                            } else {
                                self.job.version[self.pos] = byte;
                                self.pos += 1;
                            }
                        }
                        6 => {
                            if self.pos >= 4 {
                                self.failed = true;
                            } else {
                                self.job.nbits[self.pos] = byte;
                                self.pos += 1;
                            }
                        }
                        7 => {
                            if self.pos >= 4 {
                                self.failed = true;
                            } else {
                                self.job.ntime[self.pos] = byte;
                                self.pos += 1;
                            }
                        }
                        _ => {}
                    }
                } else {
                    self.hex_half = Some(n);
                }
            }
            _ => {}
        }
    }

    fn finish(mut self) -> Option<StratumJob> {
        if self.failed || self.field < 8 {
            return None;
        }
        self.job.clean_jobs = self.clean_buf[..self.clean_len].eq_ignore_ascii_case(b"true");
        Some(self.job)
    }
}

/// Incremental line decoder that streams arbitrary-length `mining.notify` coinbases without large RAM buffers.
pub struct StratumLineDecoder {
    line_buf: String<768>,
    pre_params: String<96>,
    notify: Option<NotifyStream>,
    notify_had_method: bool,
    notify_tail_mode: bool,
    discard: bool,
}

impl Default for StratumLineDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl StratumLineDecoder {
    pub const fn new() -> Self {
        Self {
            line_buf: String::new(),
            pre_params: String::new(),
            notify: None,
            notify_had_method: false,
            notify_tail_mode: false,
            discard: false,
        }
    }

    pub fn clear(&mut self) {
        self.line_buf.clear();
        self.pre_params.clear();
        self.notify = None;
        self.notify_had_method = false;
        self.notify_tail_mode = false;
        self.discard = false;
    }

    pub fn feed_byte(&mut self, b: u8, conf_id: u32, sub_id: u32) -> Option<StratumEvent> {
        if b == b'\n' {
            let ev = if let Some(ns) = self.notify.take() {
                let is_notify = self.notify_had_method
                    || find_json_str(&self.line_buf, "\"method\"") == Some("mining.notify");
                if is_notify {
                    Some(ns.finish().map_or(StratumEvent::Unknown, StratumEvent::Notify))
                } else if !ns.small_overflow {
                    let mut full: String<768> = String::new();
                    let _ = full.push_str(&self.pre_params);
                    let _ = full.push_str(&ns.small_raw);
                    let _ = full.push_str(&self.line_buf);
                    Some(parse_line(&full, conf_id, sub_id))
                } else {
                    Some(StratumEvent::Unknown)
                }
            } else if self.discard {
                None
            } else {
                Some(parse_line(&self.line_buf, conf_id, sub_id))
            };
            self.clear();
            return ev;
        }

        if self.notify_tail_mode {
            if b.is_ascii() {
                let _ = self.line_buf.push(b as char);
            }
            return None;
        }
        if let Some(ref mut ns) = self.notify {
            ns.feed(b);
            if ns.is_done() {
                self.notify_tail_mode = true;
            }
            return None;
        }
        if self.discard || !b.is_ascii() {
            return None;
        }
        if self.line_buf.push(b as char).is_err() {
            self.discard = true;
            self.line_buf.clear();
            return None;
        }
        if b == b'[' && self.line_buf.len() < 192 {
            let method = find_json_str(&self.line_buf, "\"method\"");
            let before_bracket = self.line_buf[..self.line_buf.len() - 1].trim_end();
            let after_params = before_bracket.ends_with(':')
                && before_bracket[..before_bracket.len() - 1]
                    .trim_end()
                    .ends_with("\"params\"");
            if after_params && (method == Some("mining.notify") || method.is_none()) {
                self.notify_had_method = method == Some("mining.notify");
                self.pre_params.clear();
                if !self.notify_had_method {
                    let _ = self.pre_params.push_str(&self.line_buf);
                }
                self.notify = Some(NotifyStream::new());
                self.notify_tail_mode = false;
                self.line_buf.clear();
            }
        }
        None
    }
}
