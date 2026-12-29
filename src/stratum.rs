//! Zero-allocation `no_std` Stratum V1 parser & Bitcoin block header builder.

use crate::sha256_miner::{Sha256State, sha256, sha256d};
use core::fmt::Write;
use heapless::{String, Vec};

pub const MAX_MERKLE_BRANCHES: usize = 20;

/// Parse an optional Stratum URI scheme prefix (`stratum+ssl://`, `stratum+tls://`, `tls://`,
/// `ssl://`, `stratum+tcp://`, `tcp://`), returning `(clean_host, use_tls)`.
pub fn parse_stratum_host(raw: &str) -> (&str, bool) {
    let s = raw.trim_ascii();
    for pfx in ["stratum+ssl://", "stratum+tls://", "tls://", "ssl://"] {
        if let Some(rest) = crate::strip_prefix_ascii_case(s, pfx) {
            return (rest.trim_end_matches('/'), true);
        }
    }
    for pfx in ["stratum+tcp://", "tcp://"] {
        if let Some(rest) = crate::strip_prefix_ascii_case(s, pfx) {
            return (rest.trim_end_matches('/'), false);
        }
    }
    (s.trim_end_matches('/'), false)
}

#[derive(Clone)]
pub struct StratumJob {
    pub job_id: String<64>,
    pub prevhash: [u8; 32],
    pub coinb1_state: Sha256State,
    pub coinb2: Vec<u8, 1024>,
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
    SetVersionMask(u32),
    SubscribeOk(SubscribeInfo),
    SubscribeErr,
    SetExtranonce(SubscribeInfo),
    ShareReply { id: u32, accepted: bool, stale: bool, error: Option<String<64>> },
    SetDifficulty(f64),
    Notify(alloc::boxed::Box<StratumJob>),
    Ping { id: Option<u32> },
    GetVersion { id: Option<u32> },
    ShowMessage(String<96>),
    Reconnect { host: Option<String<64>>, port: Option<u16>, wait_s: u32 },
    Unknown,
}

#[allow(clippy::result_unit_err)]
pub fn hex_to_bytes(hex: &str, out: &mut [u8]) -> Result<usize, ()> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) || bytes.len() / 2 > out.len() {
        return Err(());
    }
    for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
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
    for (i, chunk) in job.prevhash.as_chunks::<4>().0.iter().enumerate() {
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
    let _ = writeln!(
        out,
        "{{\"id\":{},\"method\":\"mining.configure\",\"params\":[[\"version-rolling\"],{{\"version-rolling.mask\":\"1fffe000\",\"version-rolling.min-bit-count\":2}}]}}",
        id
    );
}

pub fn format_pong(id: Option<u32>, out: &mut String<384>) {
    out.clear();
    if let Some(i) = id {
        let _ = writeln!(out, "{{\"id\":{},\"result\":\"pong\",\"error\":null}}", i);
    } else {
        let _ = out.push_str("{\"id\":null,\"result\":\"pong\",\"error\":null}\n");
    }
}

pub fn format_version_reply(id: Option<u32>, out: &mut String<384>) {
    out.clear();
    if let Some(i) = id {
        let _ = writeln!(
            out,
            "{{\"id\":{},\"result\":\"cyd-miner-rs/{}\",\"error\":null}}",
            i,
            env!("CARGO_PKG_VERSION")
        );
    } else {
        let _ = writeln!(
            out,
            "{{\"id\":null,\"result\":\"cyd-miner-rs/{}\",\"error\":null}}",
            env!("CARGO_PKG_VERSION")
        );
    }
}

pub fn format_subscribe(id: u32, out: &mut String<384>) {
    out.clear();
    let _ = writeln!(
        out,
        "{{\"id\":{},\"method\":\"mining.subscribe\",\"params\":[\"cyd-miner-rs/{}\"]}}",
        id,
        env!("CARGO_PKG_VERSION")
    );
}

pub fn format_extranonce_subscribe(id: u32, out: &mut String<384>) {
    out.clear();
    let _ = writeln!(
        out,
        "{{\"id\":{},\"method\":\"mining.extranonce.subscribe\",\"params\":[]}}",
        id
    );
}

pub fn format_suggest_difficulty(id: u32, diff: u32, out: &mut String<384>) {
    out.clear();
    let _ = writeln!(
        out,
        "{{\"id\":{},\"method\":\"mining.suggest_difficulty\",\"params\":[{}]}}",
        id, diff
    );
}

pub fn format_authorize(id: u32, user: &str, pw: &str, out: &mut String<384>) {
    out.clear();
    let _ = write!(out, "{{\"id\":{},\"method\":\"mining.authorize\",\"params\":[", id);
    let _ = crate::write_json_str(out, user);
    let _ = out.push(',');
    let _ = crate::write_json_str(out, pw);
    let _ = out.push_str("]}\n");
}

#[allow(clippy::too_many_arguments)]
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
    let _ = crate::write_json_str(out, user);
    let _ = out.push(',');
    let _ = crate::write_json_str(out, job_id);
    if let Some(vb) = version_bits {
        let _ = writeln!(out, ",\"{}\",\"{}\",\"{:08x}\",\"{:08x}\"]}}", en2_hex, ntime_hex, nonce, vb);
    } else {
        let _ = writeln!(out, ",\"{}\",\"{}\",\"{:08x}\"]}}", en2_hex, ntime_hex, nonce);
    }
}

/// Parse a single JSON-RPC line from a Stratum V1 server.
pub fn parse_line(line: &str, conf_id: u32, sub_id: u32) -> StratumEvent {
    let trimmed = line.trim_ascii();
    if trimmed.is_empty() || !trimmed.starts_with('{') {
        return StratumEvent::Unknown;
    }

    if let Some(method) = crate::json_str(trimmed, &["method"])
        && !method.is_empty()
    {
        match method {
            "mining.set_difficulty" => {
                if let Some(params) = find_array_after(trimmed, "params") {
                    let num_str = params
                        .trim_start_matches(['[', ' ', '\t'])
                        .split([',', ']', ' ', '\t'])
                        .next()
                        .unwrap_or("")
                        .trim_matches('"');
                    if let Some(d) = crate::parse_f64_ascii(num_str)
                        && d > 0.0
                    {
                        return StratumEvent::SetDifficulty(d);
                    }
                }
            }
            "mining.notify" => {
                if let Some(params) = find_array_after(trimmed, "params")
                    && let Some(job) = parse_notify_params(params)
                {
                    return StratumEvent::Notify(job);
                }
            }
            "mining.ping" => {
                return StratumEvent::Ping {
                    id: crate::json_u32(trimmed, &["id"]),
                };
            }
            "mining.set_extranonce" => {
                if let Some(params) = find_array_after(trimmed, "params")
                    && let Some(info) = parse_extranonce_pair(params)
                {
                    return StratumEvent::SetExtranonce(info);
                }
            }
            "mining.set_version_mask" => {
                if let Some(params) = find_array_after(trimmed, "params") {
                    let mut cur = params.strip_prefix('[').unwrap_or("").trim_ascii_start();
                    if cur.starts_with('"')
                        && let Some(m_hex) = next_quoted_str(&mut cur)
                    {
                        let clean = m_hex.trim_start_matches("0x").trim_start_matches("0X");
                        let mask = u32::from_str_radix(clean, 16).unwrap_or(0) & 0x1FFF_E000;
                        return StratumEvent::SetVersionMask(mask);
                    }
                }
            }
            "client.get_version" => {
                return StratumEvent::GetVersion {
                    id: crate::json_u32(trimmed, &["id"]),
                };
            }
            "client.show_message" => {
                if let Some(params) = find_array_after(trimmed, "params") {
                    let mut cur = params.strip_prefix('[').unwrap_or("").trim_ascii_start();
                    if cur.starts_with('"')
                        && let Some(msg) = next_quoted_str(&mut cur)
                    {
                        return StratumEvent::ShowMessage(crate::hstr(msg));
                    }
                }
            }
            "client.reconnect" => {
                let mut host: Option<String<64>> = None;
                let mut port: Option<u16> = None;
                let mut wait_s = 0u32;
                if let Some(params) = find_array_after(trimmed, "params") {
                    let mut cur = params
                        .strip_prefix('[')
                        .unwrap_or("")
                        .trim_ascii_start();
                    if let Some(after_null) = cur.strip_prefix("null") {
                        cur = after_null;
                    } else if cur.starts_with('"')
                        && let Some(h) = next_quoted_str(&mut cur)
                        && !h.is_empty()
                    {
                        let mut hs = String::new();
                        if hs.push_str(h).is_ok() {
                            host = Some(hs);
                        } else {
                            // Oversized redirect host: ignore entire reconnect so we never dial old host on new port.
                            return StratumEvent::Unknown;
                        }
                    }
                    // Preserve positional commas so `["pool.x", "", 10]` doesn't shift wait_s into port.
                    let rest = cur
                        .trim_ascii_start()
                        .strip_prefix(',')
                        .unwrap_or("")
                        .trim_end_matches([']', ' ', '\t']);
                    let mut parts = rest.split(',');
                    if let Some(p_raw) = parts.next() {
                        let p_s = p_raw.trim_ascii().trim_matches('"');
                        if !p_s.is_empty() && !p_s.eq_ignore_ascii_case("null") {
                            port = p_s.parse::<u16>().ok().filter(|&p| p > 0);
                        }
                    }
                    if let Some(w_raw) = parts.next() {
                        let w_s = w_raw.trim_ascii().trim_matches('"');
                        if !w_s.is_empty() && !w_s.eq_ignore_ascii_case("null") {
                            wait_s = w_s.parse::<u32>().unwrap_or(0);
                        }
                    }
                }
                return StratumEvent::Reconnect { host, port, wait_s };
            }
            _ => {}
        }
        return StratumEvent::Unknown;
    }

    // Response with "id"
    if let Some(id_val) = crate::json_u32(trimmed, &["id"]) {
        if conf_id > 0 && id_val == conf_id {
            let mut mask = 0u32;
            if !has_non_null_error(trimmed)
                && crate::json_bool_in(trimmed, &["version-rolling"], None) == Some(true)
                && let Some(m_hex) = crate::json_str_in(trimmed, &["version-rolling.mask"], None)
            {
                let clean = m_hex.trim_start_matches("0x").trim_start_matches("0X");
                // Clamp to the BIP-310 mask we advertised (`0x1fffe000`) so pools can't corrupt header bits.
                mask = u32::from_str_radix(clean, 16).unwrap_or(0) & 0x1FFF_E000;
            }
            return StratumEvent::ConfigureOk { version_mask: mask };
        }
        if id_val == sub_id {
            // Subscribe reply: {"id":...,"result":[[...],"extranonce1",4],"error":null}
            if !has_non_null_error(trimmed)
                && let Some(res) = find_array_after(trimmed, "result")
                && let Some(info) = parse_subscribe_result(res)
            {
                return StratumEvent::SubscribeOk(info);
            }
            return StratumEvent::SubscribeErr;
        }
        let accepted = crate::json_bool(trimmed, &["result"]) == Some(true)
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
    if let Some(err_val) = crate::find_json_val(s, "error")
        && let Some(inner) = err_val.strip_prefix('[')
    {
        let code_tok = inner.trim_ascii_start().split([',', ']']).next().unwrap_or("").trim_ascii();
        if code_tok == "21" {
            return true;
        }
    }
    let b = s.as_bytes();
    b.windows(5).any(|w| w.eq_ignore_ascii_case(b"stale"))
        || b.windows(13).any(|w| w.eq_ignore_ascii_case(b"job not found"))
        || b.windows(7).any(|w| w.eq_ignore_ascii_case(b"expired"))
}

fn extract_error_msg(s: &str) -> Option<String<64>> {
    let v = crate::find_json_val(s, "error")?;
    if v.starts_with("null") || v.starts_with("false") {
        return None;
    }
    if v.starts_with('"') {
        let mut cur = v;
        if let Some(msg) = next_quoted_str(&mut cur)
            && !msg.is_empty()
        {
            return Some(crate::hstr(msg));
        }
    } else if let Some(arr) = find_balanced_array(v) {
        let mut cur = arr;
        if let Some(msg) = next_quoted_str(&mut cur)
            && !msg.is_empty()
        {
            return Some(crate::hstr(msg));
        }
        let compact = arr.trim_matches(['[', ']', ' ']);
        if !compact.is_empty() {
            return Some(crate::hstr(compact));
        }
    }
    Some(crate::hstr("rejected"))
}

fn has_non_null_error(s: &str) -> bool {
    let Some(v) = crate::find_json_val(s, "error") else {
        return false;
    };
    !(v.starts_with("null")
        || v.starts_with("false")
        || v.starts_with("\"\"")
        || v.starts_with("[]"))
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
    find_balanced_array(crate::find_json_val(s, key)?)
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
    let cur = arr.strip_prefix('[')?.trim_ascii_start();
    parse_extranonce_tail(cur)
}

fn parse_subscribe_result(arr: &str) -> Option<SubscribeInfo> {
    // Skip nested subscription array `[[...],`
    let inner = arr.strip_prefix('[')?.trim_ascii_start();
    let rest = if let Some(nested) = find_balanced_array(inner) {
        &inner[nested.len()..]
    } else {
        inner
    };
    parse_extranonce_tail(rest)
}

fn parse_extranonce_tail(mut cur: &str) -> Option<SubscribeInfo> {
    let en1_hex = next_quoted_str(&mut cur)?;
    let mut tmp = [0u8; 16];
    let len = hex_to_bytes(en1_hex, &mut tmp).ok()?;
    let mut en1: Vec<u8, 16> = Vec::new();
    let _ = en1.extend_from_slice(&tmp[..len]);

    let num_str = cur
        .trim_start_matches([',', ' ', '\t'])
        .split([',', ']', ' ', '\t'])
        .next()?
        .trim_matches('"');
    let en2_size = num_str.parse::<usize>().ok()?;
    if en2_size == 0 || en2_size > 8 {
        return None;
    }

    Some(SubscribeInfo {
        extranonce1: en1,
        extranonce2_size: en2_size,
    })
}

fn parse_notify_params(arr: &str) -> Option<alloc::boxed::Box<StratumJob>> {
    let cur = arr.strip_prefix('[')?;
    let mut ns = NotifyStream::new(false);
    for &b in cur.as_bytes() {
        ns.feed(b);
    }
    ns.finish()
}

struct NotifyStream {
    job: Option<alloc::boxed::Box<StratumJob>>,
    job_id_raw: Vec<u8, 64>,
    field: u8,
    in_str: bool,
    esc: bool,
    in_merkle: bool,
    merkle_buf: [u8; 32],
    hex_half: Option<u8>,
    pos: usize,
    clean_buf: [u8; 8],
    clean_len: usize,
    failed: bool,
    raw_cap: Option<alloc::boxed::Box<(String<512>, String<256>)>>,
    small_overflow: bool,
}

impl NotifyStream {
    fn new(capture_raw: bool) -> Self {
        Self {
            job: Some(alloc::boxed::Box::default()),
            job_id_raw: Vec::new(),
            field: 0,
            in_str: false,
            esc: false,
            in_merkle: false,
            merkle_buf: [0u8; 32],
            hex_half: None,
            pos: 0,
            clean_buf: [0u8; 8],
            clean_len: 0,
            failed: false,
            raw_cap: capture_raw.then(|| alloc::boxed::Box::new((String::new(), String::new()))),
            small_overflow: false,
        }
    }

    fn reset(&mut self, capture_raw: bool) {
        if let Some(ref mut j) = self.job {
            j.job_id.clear();
            j.prevhash = [0u8; 32];
            j.coinb1_state = Sha256State::new();
            j.coinb2.clear();
            j.merkle_branches.clear();
            j.version = [0u8; 4];
            j.nbits = [0u8; 4];
            j.ntime = [0u8; 4];
            j.ntime_hex.clear();
            j.clean_jobs = false;
        } else {
            self.job = Some(alloc::boxed::Box::default());
        }
        self.job_id_raw.clear();
        self.field = 0;
        self.in_str = false;
        self.esc = false;
        self.in_merkle = false;
        self.merkle_buf = [0u8; 32];
        self.hex_half = None;
        self.pos = 0;
        self.clean_buf = [0u8; 8];
        self.clean_len = 0;
        self.failed = false;
        self.small_overflow = false;
        if capture_raw {
            match self.raw_cap {
                Some(ref mut cap) => {
                    cap.0.clear();
                    cap.1.clear();
                }
                None => {
                    self.raw_cap = Some(alloc::boxed::Box::new((String::new(), String::new())));
                }
            }
        } else {
            self.raw_cap = None;
        }
    }

    fn is_done(&self) -> bool {
        self.field >= 9
    }

    fn push_fixed(dst: &mut [u8], pos: &mut usize, byte: u8, failed: &mut bool) {
        if *pos >= dst.len() {
            *failed = true;
        } else {
            dst[*pos] = byte;
            *pos += 1;
        }
    }

    fn feed(&mut self, b: u8) {
        if let Some(ref mut cap) = self.raw_cap
            && !self.small_overflow
            && (!b.is_ascii() || cap.1.push(b as char).is_err())
        {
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
                b',' | b']' | b'}' if self.field == 8 && self.clean_len > 0 => {
                    self.field = 9;
                }
                b']' | b'}' if self.field == 8 => {
                    self.field = 9;
                }
                _ if self.field == 8
                    && (b.is_ascii_alphabetic() || b == b'0' || b == b'1')
                    && self.clean_len < self.clean_buf.len() =>
                {
                    self.clean_buf[self.clean_len] = b;
                    self.clean_len += 1;
                }
                _ => {}
            }
            return;
        }

        if self.esc {
            self.esc = false;
            if self.field == 0 {
                let out_b = match b {
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    _ => b,
                };
                if self.job_id_raw.push(out_b).is_err() {
                    self.failed = true;
                }
            }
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
                    if self.job_id_raw.is_empty() {
                        self.failed = true;
                    } else if let Ok(s) = core::str::from_utf8(&self.job_id_raw) {
                        let job = self.job.as_mut().unwrap();
                        job.job_id.clear();
                        if job.job_id.push_str(s).is_err() {
                            self.failed = true;
                        }
                    } else {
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
                2 => self.field = 3,
                3 => self.field = 4,
                4 => {
                    let job = self.job.as_mut().unwrap();
                    if self.pos != 32 || job.merkle_branches.push(self.merkle_buf).is_err() {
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
                if self.job_id_raw.push(b).is_err() {
                    self.failed = true;
                }
            }
            8 if b.is_ascii_alphabetic() || b == b'0' || b == b'1' => {
                if self.clean_len < self.clean_buf.len() {
                    self.clean_buf[self.clean_len] = b;
                    self.clean_len += 1;
                }
            }
            1..=7 => {
                let job = self.job.as_mut().unwrap();
                if self.field == 7 && job.ntime_hex.push(b as char).is_err() {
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
                        1 => Self::push_fixed(&mut job.prevhash, &mut self.pos, byte, &mut self.failed),
                        2 => job.coinb1_state.update(&[byte]),
                        3 => {
                            if job.coinb2.push(byte).is_err() {
                                self.failed = true;
                            }
                        }
                        4 => Self::push_fixed(&mut self.merkle_buf, &mut self.pos, byte, &mut self.failed),
                        5 => Self::push_fixed(&mut job.version, &mut self.pos, byte, &mut self.failed),
                        6 => Self::push_fixed(&mut job.nbits, &mut self.pos, byte, &mut self.failed),
                        7 => Self::push_fixed(&mut job.ntime, &mut self.pos, byte, &mut self.failed),
                        _ => {}
                    }
                } else {
                    self.hex_half = Some(n);
                }
            }
            _ => {}
        }
    }

    fn take_job(&mut self) -> Option<alloc::boxed::Box<StratumJob>> {
        if self.failed || self.field < 8 {
            return None;
        }
        let cb = &self.clean_buf[..self.clean_len];
        let mut job = self.job.take()?;
        job.clean_jobs = cb.eq_ignore_ascii_case(b"true") || cb == b"1";
        Some(job)
    }

    fn finish(mut self) -> Option<alloc::boxed::Box<StratumJob>> {
        self.take_job()
    }
}

/// Incremental line decoder that streams arbitrary-length `mining.notify` coinbases without large RAM buffers.
pub struct StratumLineDecoder {
    line_buf: Vec<u8, 768>,
    notify: Option<alloc::boxed::Box<NotifyStream>>,
    notify_active: bool,
    notify_had_method: bool,
    notify_tail_mode: bool,
    tail: [u8; 15],
    tail_len: u8,
    discard: bool,
}

impl Default for StratumLineDecoder {
    fn default() -> Self {
        Self::new()
    }
}

#[inline(never)]
fn parse_reconstructed_line(
    pre: &str,
    mid: &str,
    post: &str,
    conf_id: u32,
    sub_id: u32,
) -> StratumEvent {
    let mut full: String<768> = String::new();
    if full.push_str(pre).is_err()
        || full.push_str(mid).is_err()
        || full.push_str(post).is_err()
    {
        return StratumEvent::Unknown;
    }
    parse_line(&full, conf_id, sub_id)
}

impl StratumLineDecoder {
    pub const fn new() -> Self {
        Self {
            line_buf: Vec::new(),
            notify: None,
            notify_active: false,
            notify_had_method: false,
            notify_tail_mode: false,
            tail: [0u8; 15],
            tail_len: 0,
            discard: false,
        }
    }

    pub fn clear(&mut self) {
        self.line_buf.clear();
        self.notify_active = false;
        self.notify_had_method = false;
        self.notify_tail_mode = false;
        self.tail_len = 0;
        self.discard = false;
    }

    /// Release heap-boxed `NotifyStream` / `StratumJob` buffers (~2.9 KB) across disconnects and OTA.
    pub fn release_buffers(&mut self) {
        self.clear();
        self.notify = None;
    }

    /// Recycle a previously taken `Box<StratumJob>` back into the decoder so the next `mining.notify`
    /// reuses its ~1.8 KB heap allocation instead of malloc/free on every job.
    pub fn recycle_job(&mut self, mut job: alloc::boxed::Box<StratumJob>) {
        if let Some(ref mut ns) = self.notify
            && ns.job.is_none()
        {
            job.job_id.clear();
            job.prevhash = [0u8; 32];
            job.coinb1_state = Sha256State::new();
            job.coinb2.clear();
            job.merkle_branches.clear();
            job.version = [0u8; 4];
            job.nbits = [0u8; 4];
            job.ntime = [0u8; 4];
            job.ntime_hex.clear();
            job.clean_jobs = false;
            ns.job = Some(job);
        }
    }

    pub fn feed_byte(&mut self, b: u8, conf_id: u32, sub_id: u32) -> Option<StratumEvent> {
        if b == b'\n' {
            let line_str = core::str::from_utf8(&self.line_buf).unwrap_or("");
            let ev = if self.notify_active {
                if let Some(ref mut ns) = self.notify {
                    if self.notify_had_method {
                        Some(ns.take_job().map_or(StratumEvent::Unknown, StratumEvent::Notify))
                    } else if !ns.small_overflow
                        && let Some(ref cap) = ns.raw_cap
                    {
                        Some(parse_reconstructed_line(&cap.0, &cap.1, line_str, conf_id, sub_id))
                    } else {
                        Some(StratumEvent::Unknown)
                    }
                } else {
                    Some(StratumEvent::Unknown)
                }
            } else if self.discard || core::str::from_utf8(&self.line_buf).is_err() {
                None
            } else {
                Some(parse_line(line_str, conf_id, sub_id))
            };
            self.clear();
            return ev;
        }

        if self.notify_tail_mode {
            let n = self.tail_len as usize;
            if n < self.tail.len() {
                self.tail[n] = b;
                self.tail_len += 1;
            } else {
                self.tail.copy_within(1..15, 0);
                self.tail[14] = b;
            }
            if self.tail_len == 15 && &self.tail == b"\"mining.notify\"" {
                self.notify_had_method = true;
            }
            if !self.notify_had_method
                && self.line_buf.push(b).is_err()
                && let Some(ref mut ns) = self.notify
            {
                ns.small_overflow = true;
            }
            return None;
        }
        if self.notify_active
            && let Some(ref mut ns) = self.notify
        {
            ns.feed(b);
            if ns.is_done() {
                self.notify_tail_mode = true;
                self.tail_len = 0;
            }
            return None;
        }
        if self.discard {
            return None;
        }
        if self.line_buf.push(b).is_err() {
            self.discard = true;
            self.line_buf.clear();
            return None;
        }
        if b == b'['
            && let Ok(line_str) = core::str::from_utf8(&self.line_buf)
        {
            let method = crate::json_str(line_str, &["method"]);
            let before_bracket = line_str[..line_str.len() - 1].trim_ascii_end();
            let after_params = before_bracket.ends_with(':')
                && before_bracket[..before_bracket.len() - 1]
                    .trim_ascii_end()
                    .ends_with("\"params\"");
            if after_params && (method == Some("mining.notify") || method.is_none()) {
                self.notify_had_method = method == Some("mining.notify");
                let ns = match self.notify {
                    Some(ref mut existing) => {
                        existing.reset(!self.notify_had_method);
                        existing
                    }
                    None => {
                        self.notify =
                            Some(alloc::boxed::Box::new(NotifyStream::new(!self.notify_had_method)));
                        self.notify.as_mut().unwrap()
                    }
                };
                if let Some(ref mut cap) = ns.raw_cap
                    && cap.0.push_str(line_str).is_err()
                {
                    ns.small_overflow = true;
                }
                self.notify_active = true;
                self.notify_tail_mode = false;
                self.tail_len = 0;
                self.line_buf.clear();
            }
        }
        None
    }
}
