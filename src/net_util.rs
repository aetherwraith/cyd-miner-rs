//! Pure-Rust HTTP, IPv4/CIDR, Base64, and optional Auth helpers (no HAL/runtime deps; host-testable).

use core::net::Ipv4Addr;

/// Validate a clean `http://` (and optionally `https://`) URL with printable ASCII, non-empty host,
/// and valid optional port (`1..=65535`).
pub fn is_valid_http_url(url: &str, allow_https: bool) -> bool {
    let s = url.trim_ascii();
    if s.is_empty() || s.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
        return false;
    }
    let rest = if let Some(r) = strip_prefix_ascii_case(s, "http://") {
        r
    } else if allow_https && let Some(r) = strip_prefix_ascii_case(s, "https://") {
        r
    } else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let (host, port_opt) = if let Some(b) = authority.strip_prefix('[') {
        let Some((h, tail)) = b.split_once(']') else {
            return false;
        };
        if tail.is_empty() {
            (h, None)
        } else if let Some(p) = tail.strip_prefix(':') {
            (h, Some(p))
        } else {
            return false;
        }
    } else {
        match authority.split_once(':') {
            Some((h, p)) if !p.contains(':') => (h, Some(p)),
            Some(_) => return false,
            None => (authority, None),
        }
    };
    if host.is_empty() {
        return false;
    }
    if let Some(ps) = port_opt
        && !ps.parse::<u16>().is_ok_and(|p| p > 0)
    {
        return false;
    }
    true
}

/// Find the end offset (`+ 4`) of HTTP headers (`\r\n\r\n`).
pub fn find_http_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

/// Case-insensitively find an HTTP header value by `name` (without trailing `:`).
pub fn find_http_header<'a>(hdr_bytes: &'a [u8], name: &str) -> Option<&'a str> {
    let name_b = name.as_bytes();
    for raw_line in hdr_bytes.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.len() > name_b.len()
            && line[..name_b.len()].eq_ignore_ascii_case(name_b)
            && line[name_b.len()] == b':'
        {
            return core::str::from_utf8(&line[name_b.len() + 1..])
                .ok()
                .map(|s| s.trim_ascii());
        }
    }
    None
}

/// Parse `Content-Length` from an HTTP header slice (case-insensitive).
/// Returns `Ok(None)` if absent, `Ok(Some(n))` if valid, or `Err(())` if malformed/overflowing.
#[allow(clippy::result_unit_err)]
pub fn parse_content_length(hdr_bytes: &[u8]) -> Result<Option<usize>, ()> {
    match find_http_header(hdr_bytes, "content-length") {
        None => Ok(None),
        Some(v) => v.parse::<usize>().map(Some).map_err(|_| ()),
    }
}

/// Parse CLI/text boolean (`on`/`1`/`true` -> `Some(true)`, `off`/`0`/`false` -> `Some(false)`).
pub fn parse_bool_flag(s: &str) -> Option<bool> {
    let t = s.trim_ascii();
    if t.eq_ignore_ascii_case("on") || t == "1" || t.eq_ignore_ascii_case("true") {
        Some(true)
    } else if t.eq_ignore_ascii_case("off") || t == "0" || t.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        None
    }
}

/// Parse prefix length (`"/24"`, `"24"`) or dotted IPv4 netmask (`"255.255.255.0"`), rejecting non-contiguous/`0.0.0.0`.
pub fn mask_to_prefix(mask: &str) -> Option<u8> {
    let t = mask.trim_ascii();
    if t.is_empty() {
        return None;
    }
    let num_part = t.strip_prefix('/').unwrap_or(t);
    if !num_part.contains('.') {
        let p = num_part.parse::<u8>().ok()?;
        return (1..=32).contains(&p).then_some(p);
    }
    let ip = t.parse::<Ipv4Addr>().ok()?;
    let bits = u32::from(ip);
    let ones = bits.leading_ones() as u8;
    let zeros = bits.trailing_zeros() as u8;
    if ones >= 1 && ones + zeros == 32 {
        Some(ones)
    } else {
        None
    }
}

/// Check that `s` is a valid unicast host IPv4 address (rejecting `0.0.0.0`, multicast, and broadcast).
pub fn is_valid_ipv4(s: &str) -> bool {
    s.trim_ascii()
        .parse::<Ipv4Addr>()
        .is_ok_and(|ip| !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast())
}

/// Constant-time, constant-work byte comparison to avoid length/content timing side-channels on auth tokens.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = u8::from(a.len() != b.len());
    for i in 0..max_len {
        let x = if i < a.len() { a[i] } else { 0 };
        let y = if i < b.len() { b[i] } else { 0 };
        diff |= x ^ y;
    }
    diff == 0
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Minimal `no_std` Base64 decoder (ignores ASCII whitespace, validates `=` padding).
pub fn decode_base64(input: &str, out: &mut [u8]) -> Option<usize> {
    let mut acc = 0u32;
    let mut bits = 0u8;
    let mut out_len = 0usize;
    let mut pad_count = 0usize;
    let mut chars = 0usize;
    for &b in input.trim_ascii().as_bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        chars += 1;
        if b == b'=' {
            pad_count += 1;
            if pad_count > 2 {
                return None;
            }
            continue;
        }
        if pad_count > 0 {
            return None;
        }
        let v = b64_val(b)?;
        acc = (acc << 6) | (v as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            if out_len >= out.len() {
                return None;
            }
            out[out_len] = ((acc >> bits) & 0xFF) as u8;
            out_len += 1;
        }
    }
    if bits == 6 || (pad_count > 0 && !chars.is_multiple_of(4)) {
        return None;
    }
    Some(out_len)
}

/// Case-insensitively strip `prefix` from `s`, returning the remaining tail.
#[inline]
pub fn strip_prefix_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    (s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes()))
        .then(|| &s[prefix.len()..])
}

/// Extract the raw value token after `"key":` at `target_depth` (`Some(1)` for top-level, `None` for any depth).
pub(crate) fn find_json_val_depth<'a>(
    body: &'a str,
    key: &str,
    target_depth: Option<i32>,
) -> Option<&'a str> {
    let mut depth = 0i32;
    let b = body.as_bytes();
    let kb = key.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth -= 1;
                i += 1;
            }
            b'"' => {
                let start = i + 1;
                let mut end = start;
                let mut k_esc = false;
                while end < b.len() {
                    if k_esc {
                        k_esc = false;
                    } else if b[end] == b'\\' {
                        k_esc = true;
                    } else if b[end] == b'"' {
                        break;
                    }
                    end += 1;
                }
                if end >= b.len() {
                    return None;
                }
                let depth_ok = target_depth.is_none_or(|td| depth == td);
                if depth_ok && &b[start..end] == kb {
                    let after_q = body[end + 1..].trim_ascii_start();
                    if let Some(val) = after_q.strip_prefix(':') {
                        return Some(val.trim_ascii_start());
                    }
                }
                i = end + 1;
            }
            _ => i += 1,
        }
    }
    None
}

/// Extract the raw value token after `"key":` from top-level JSON object (`depth == 1`).
#[inline]
pub(crate) fn find_json_val<'a>(body: &'a str, key: &str) -> Option<&'a str> {
    find_json_val_depth(body, key, Some(1))
}

/// Lightweight ASCII decimal float parser (handles optional sign, fraction, and `e`/`E` exponent)
/// avoiding `core::num::dec2flt`'s 10.4 KB `POWER_OF_FIVE_128` `.rodata` table.
pub fn parse_f64_ascii(s: &str) -> Option<f64> {
    let b = s.trim_ascii().as_bytes();
    if b.is_empty() {
        return None;
    }
    let mut i = 0usize;
    let neg = if b[0] == b'-' {
        i += 1;
        true
    } else if b[0] == b'+' {
        i += 1;
        false
    } else {
        false
    };
    let mut mant: u64 = 0;
    let mut digits = 0u32;
    let mut scale: i32 = 0;
    let mut seen_dot = false;
    let mut seen_exp = false;
    while i < b.len() {
        match b[i] {
            b'0'..=b'9' => {
                digits += 1;
                let d = (b[i] - b'0') as u64;
                if mant <= (u64::MAX - 9) / 10 {
                    mant = mant * 10 + d;
                    if seen_dot {
                        scale -= 1;
                    }
                } else if !seen_dot {
                    scale += 1;
                }
                i += 1;
            }
            b'.' if !seen_dot => {
                seen_dot = true;
                i += 1;
            }
            b'e' | b'E' => {
                seen_exp = true;
                i += 1;
                break;
            }
            _ => return None,
        }
    }
    if digits == 0 {
        return None;
    }
    if seen_exp {
        if i >= b.len() {
            return None;
        }
        let eneg = if b[i] == b'-' {
            i += 1;
            true
        } else if b[i] == b'+' {
            i += 1;
            false
        } else {
            false
        };
        let mut exp: i32 = 0;
        let mut edigits = 0u32;
        while i < b.len() {
            let c = b[i];
            if !c.is_ascii_digit() {
                return None;
            }
            edigits += 1;
            exp = exp.saturating_mul(10).saturating_add((c - b'0') as i32).min(400);
            i += 1;
        }
        if edigits == 0 {
            return None;
        }
        scale += if eneg { -exp } else { exp };
    } else if i != b.len() {
        return None;
    }
    let mut val = mant as f64;
    if scale != 0 && val != 0.0 {
        // Split huge negative exponents so `10^|scale|` doesn't overflow to `inf` before dividing.
        while scale < -300 {
            val /= 1e250_f64;
            scale += 250;
        }
        let mut e = scale.unsigned_abs();
        let mut p = 10.0_f64;
        let mut factor = 1.0_f64;
        while e > 0 {
            if (e & 1) != 0 {
                factor *= p;
            }
            e >>= 1;
            if e > 0 {
                p *= p;
            }
        }
        if scale > 0 {
            val *= factor;
        } else {
            val /= factor;
        }
    }
    if !val.is_finite() {
        return None;
    }
    Some(if neg { -val } else { val })
}

fn parse_u16_hex4(bytes: &[u8]) -> Option<u16> {
    if bytes.len() < 4 {
        return None;
    }
    let mut v = 0u16;
    for &b in &bytes[..4] {
        let d = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return None,
        };
        v = (v << 4) | (d as u16);
    }
    Some(v)
}

/// Single non-generic JSON string unescaper (`\"`, `\\`, `\/`, `\b`, `\f`, `\t`, `\r`, `\n`, `\uXXXX`
/// including UTF-16 surrogate pairs) writing UTF-8 bytes into `dst`.
/// If `strict` is `false`, truncates cleanly at UTF-8 char boundaries when `dst` is full.
pub fn unescape_json_bytes(
    raw: &str,
    dst: &mut [u8],
    strict: bool,
) -> Result<usize, &'static str> {
    let b = raw.as_bytes();
    let mut i = 0usize;
    let mut pos = 0usize;
    while i < b.len() {
        if b[i] == b'\\' {
            i += 1;
            if i >= b.len() {
                return Err("invalid json escape");
            }
            let ch = match b[i] {
                b'"' => { i += 1; '"' }
                b'\\' => { i += 1; '\\' }
                b'/' => { i += 1; '/' }
                b'b' => { i += 1; '\x08' }
                b'f' => { i += 1; '\x0c' }
                b't' => { i += 1; '\t' }
                b'r' => { i += 1; '\r' }
                b'n' => { i += 1; '\n' }
                b'u' => {
                    i += 1;
                    let code = parse_u16_hex4(&b[i..]).ok_or("invalid json escape")?;
                    i += 4;
                    if (0xD800..=0xDBFF).contains(&code)
                        && i + 6 <= b.len()
                        && b[i] == b'\\'
                        && b[i + 1] == b'u'
                        && let Some(low) = parse_u16_hex4(&b[i + 2..])
                        && (0xDC00..=0xDFFF).contains(&low)
                    {
                        i += 6;
                        let cp = 0x10000
                            + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                        char::from_u32(cp).unwrap_or('\u{FFFD}')
                    } else if let Some(c) = char::from_u32(code as u32) {
                        c
                    } else if strict {
                        return Err("invalid json escape");
                    } else {
                        '\u{FFFD}'
                    }
                }
                _ => {
                    let s = &raw[i..];
                    let c = s.chars().next().ok_or("invalid json escape")?;
                    i += c.len_utf8();
                    c
                }
            };
            let mut enc = [0u8; 4];
            let s = ch.encode_utf8(&mut enc);
            if pos + s.len() > dst.len() {
                return if strict {
                    Err("string exceeds max length")
                } else {
                    Ok(pos)
                };
            }
            dst[pos..pos + s.len()].copy_from_slice(s.as_bytes());
            pos += s.len();
        } else {
            let s = &raw[i..];
            let c = s.chars().next().unwrap();
            let clen = c.len_utf8();
            if pos + clen > dst.len() {
                return if strict {
                    Err("string exceeds max length")
                } else {
                    Ok(pos)
                };
            }
            dst[pos..pos + clen].copy_from_slice(&b[i..i + clen]);
            pos += clen;
            i += clen;
        }
    }
    Ok(pos)
}

/// Walk a flat or nested top-level JSON object `{ "k": raw_val, ... }` in a single O(N) pass,
/// validating braces, brackets, colons, commas, quotes, and nesting.
#[inline]
pub fn walk_json_object<'a>(
    body: &'a str,
    mut on_kv: impl FnMut(&'a str, &'a str) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    walk_json_object_dyn(body, &mut on_kv)
}

fn walk_json_object_dyn<'a>(
    body: &'a str,
    on_kv: &mut dyn FnMut(&'a str, &'a str) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let b = body.as_bytes();
    let skip_ws = |mut i: usize| -> usize {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        i
    };
    let scan_str = |start_q: usize| -> Result<usize, &'static str> {
        let mut i = start_q + 1;
        while i < b.len() {
            if b[i] == b'\\' {
                i += 2;
                continue;
            }
            if b[i] == b'"' {
                return Ok(i);
            }
            i += 1;
        }
        Err("unterminated json string")
    };

    let mut i = skip_ws(0);
    if i >= b.len() || b[i] != b'{' {
        return Err("expected json object");
    }
    i = skip_ws(i + 1);
    if i < b.len() && b[i] == b'}' {
        i = skip_ws(i + 1);
        return if i == b.len() { Ok(()) } else { Err("trailing data") };
    }

    loop {
        if i >= b.len() || b[i] != b'"' {
            return Err("expected json key");
        }
        let key_end = scan_str(i)?;
        let key = &body[i + 1..key_end];
        i = skip_ws(key_end + 1);
        if i >= b.len() || b[i] != b':' {
            return Err("expected colon");
        }
        i = skip_ws(i + 1);
        if i >= b.len() {
            return Err("missing json value");
        }

        let v_start = i;
        let v_end = match b[i] {
            b'"' => scan_str(i)? + 1,
            b'{' | b'[' => {
                let mut stack: u32 = 0; // bit `d`: 1 = '{', 0 = '['
                let mut depth = 0u32;
                let mut j = i;
                while j < b.len() {
                    match b[j] {
                        b'"' => j = scan_str(j)? + 1,
                        b'{' | b'[' => {
                            if depth >= 32 {
                                return Err("json nesting too deep");
                            }
                            if b[j] == b'{' {
                                stack |= 1 << depth;
                            } else {
                                stack &= !(1 << depth);
                            }
                            depth += 1;
                            j += 1;
                        }
                        b'}' | b']' => {
                            if depth == 0 {
                                return Err("mismatched json container");
                            }
                            depth -= 1;
                            let expect_brace = ((stack >> depth) & 1) != 0;
                            if (b[j] == b'}') != expect_brace {
                                return Err("mismatched json container");
                            }
                            j += 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => j += 1,
                    }
                }
                if depth != 0 {
                    return Err("unclosed json container");
                }
                j
            }
            _ => {
                let mut j = i;
                while j < b.len() && !b[j].is_ascii_whitespace() && b[j] != b',' && b[j] != b'}' {
                    j += 1;
                }
                if j == v_start {
                    return Err("empty json value");
                }
                j
            }
        };

        on_kv(key, &body[v_start..v_end])?;
        i = skip_ws(v_end);
        if i >= b.len() {
            return Err("unclosed json object");
        }
        match b[i] {
            b',' => i = skip_ws(i + 1),
            b'}' => {
                i = skip_ws(i + 1);
                return if i == b.len() { Ok(()) } else { Err("trailing data") };
            }
            _ => return Err("expected comma or closing brace"),
        }
    }
}

pub fn json_str_in<'a>(body: &'a str, keys: &[&str], target_depth: Option<i32>) -> Option<&'a str> {
    for &k in keys {
        if let Some(rest) = find_json_val_depth(body, k, target_depth)
            && let Some(inner) = rest.strip_prefix('"')
        {
            let ib = inner.as_bytes();
            let mut idx = 0usize;
            while idx < ib.len() {
                if ib[idx] == b'\\' {
                    idx += 2;
                    continue;
                }
                if ib[idx] == b'"' {
                    return Some(&inner[..idx]);
                }
                idx += 1;
            }
        }
    }
    None
}

/// Extract a string value (raw JSON slice; handles `\"` and `\\`) for `"key"` or alias.
pub fn json_str<'a>(body: &'a str, keys: &[&str]) -> Option<&'a str> {
    json_str_in(body, keys, Some(1))
}

pub(crate) fn json_tok<'a>(
    body: &'a str,
    keys: &[&str],
    target_depth: Option<i32>,
) -> Option<&'a str> {
    for &k in keys {
        if let Some(rest) = find_json_val_depth(body, k, target_depth)
            && let Some(tok) = rest.split([',', '}', ']', ' ', '\t', '\r', '\n']).next()
        {
            return Some(tok.trim_matches('"'));
        }
    }
    None
}

fn json_parse_in<T>(
    body: &str,
    keys: &[&str],
    target_depth: Option<i32>,
    parse: impl Fn(&str) -> Option<T>,
) -> Option<T> {
    for &k in keys {
        if let Some(tok) = json_tok(body, &[k], target_depth)
            && let Some(v) = parse(tok)
        {
            return Some(v);
        }
    }
    None
}

pub fn json_u32_in(body: &str, keys: &[&str], target_depth: Option<i32>) -> Option<u32> {
    json_parse_in(body, keys, target_depth, |t| t.parse::<u32>().ok())
}

/// Extract a `u32` (decimal, optionally quoted) for the first matching JSON key/alias.
pub fn json_u32(body: &str, keys: &[&str]) -> Option<u32> {
    json_u32_in(body, keys, Some(1))
}

/// Extract an `i32` (decimal, optionally quoted) for the first matching JSON key/alias.
pub fn json_i32(body: &str, keys: &[&str]) -> Option<i32> {
    json_parse_in(body, keys, Some(1), |t| t.parse::<i32>().ok())
}

/// Extract an `f32` (float, optionally quoted) for the first matching JSON key/alias.
pub fn json_f32(body: &str, keys: &[&str]) -> Option<f32> {
    json_parse_in(body, keys, Some(1), |t| {
        let v = parse_f64_ascii(t)? as f32;
        v.is_finite().then_some(v)
    })
}

/// Extract an `f64` (float, optionally quoted) for the first matching JSON key/alias.
pub fn json_f64(body: &str, keys: &[&str]) -> Option<f64> {
    json_parse_in(body, keys, Some(1), parse_f64_ascii)
}

/// Parse `#RRGGBB`, `0xRRGGBB`, or `RRGGBB` hex color strings into 24-bit RGB.
pub fn parse_hex_rgb(s: &str) -> Option<u32> {
    let trimmed = s.trim_ascii();
    let hex = trimmed
        .strip_prefix('#')
        .or_else(|| trimmed.strip_prefix("0x"))
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex.len() == 6 {
        u32::from_str_radix(hex, 16)
            .ok()
            .map(|v| v & 0x00FF_FFFF)
    } else {
        None
    }
}

pub fn json_bool_in(body: &str, keys: &[&str], target_depth: Option<i32>) -> Option<bool> {
    for &k in keys {
        if let Some(rest) = find_json_val_depth(body, k, target_depth) {
            if rest.starts_with("true") {
                return Some(true);
            }
            if rest.starts_with("false") {
                return Some(false);
            }
        }
    }
    None
}

/// Extract a JSON boolean for the first matching key/alias.
pub fn json_bool(body: &str, keys: &[&str]) -> Option<bool> {
    json_bool_in(body, keys, Some(1))
}

/// Walk a DNS wire-format QNAME starting at `off` (following up to 4 backward/bounded `0xC0` pointers),
/// invoking `on_label` for each uncompressed/compressed label, and returning the packet offset right
/// after the QNAME in the question section.
pub fn dns_walk_qname(
    pkt: &[u8],
    off: usize,
    mut on_label: impl FnMut(&[u8]) -> bool,
) -> Option<usize> {
    let mut cur = off;
    let mut after_name = None;
    let mut hops = 0u8;
    loop {
        if cur >= pkt.len() {
            return None;
        }
        let l = pkt[cur];
        if l == 0 {
            return Some(after_name.unwrap_or(cur + 1));
        }
        if (l & 0xC0) == 0xC0 {
            if cur + 1 >= pkt.len() || hops >= 4 {
                return None;
            }
            let ptr = (((l & 0x3F) as usize) << 8) | (pkt[cur + 1] as usize);
            if ptr < 12 || ptr >= pkt.len() || ptr >= cur {
                return None;
            }
            if after_name.is_none() {
                after_name = Some(cur + 2);
            }
            cur = ptr;
            hops += 1;
            continue;
        }
        if (l & 0xC0) != 0 {
            return None;
        }
        let l = l as usize;
        cur += 1;
        if cur + l > pkt.len() {
            return None;
        }
        if !on_label(&pkt[cur..cur + l]) {
            return None;
        }
        cur += l;
    }
}

/// Skip a DNS wire-format QNAME at `off`, returning the offset right after it.
pub fn dns_skip_qname(pkt: &[u8], off: usize) -> Option<usize> {
    dns_walk_qname(pkt, off, |_| true)
}

/// Step arbitrary (even non-contiguous) BIP-310 version-rolling bits inside `mask`.
#[inline(always)]
pub const fn step_version_mask(cur_bits: u32, mask: u32) -> u32 {
    if mask == 0 {
        return 0;
    }
    ((cur_bits | !mask).wrapping_add(1)) & mask
}

/// Parse next CLI token (`"quoted string"` or whitespace-delimited token), returning `(token, rest)`.
pub fn next_cli_arg(input: &str) -> Option<(&str, &str)> {
    let s = input.trim_ascii_start();
    if s.is_empty() {
        return None;
    }
    if let Some(after_q) = s.strip_prefix('"') {
        if let Some(end_q) = after_q.find('"') {
            return Some((&after_q[..end_q], &after_q[end_q + 1..]));
        }
        return Some((after_q, ""));
    }
    match s.find(|c: char| c.is_ascii_whitespace()) {
        Some(idx) => Some((&s[..idx], &s[idx..])),
        None => Some((s, "")),
    }
}

/// Verify optional local HTTP auth via `Authorization: Bearer <pw>`, `X-Api-Key: <pw>`,
/// or `Authorization: Basic base64(<user>:<pw>)`.
pub fn check_http_auth(hdr_bytes: &[u8], expected_pass: &str) -> bool {
    if expected_pass.is_empty() {
        return true;
    }
    if let Some(key) = find_http_header(hdr_bytes, "x-api-key")
        && ct_eq(key.as_bytes(), expected_pass.as_bytes())
    {
        return true;
    }
    let Some(auth) = find_http_header(hdr_bytes, "authorization") else {
        return false;
    };
    if let Some(rest) = strip_prefix_ascii_case(auth, "bearer ") {
        return ct_eq(rest.trim_ascii().as_bytes(), expected_pass.as_bytes());
    }
    if let Some(rest) = strip_prefix_ascii_case(auth, "basic ") {
        let mut raw = [0u8; 160];
        if let Some(n) = decode_base64(rest.trim_ascii(), &mut raw)
            && let Ok(decoded) = core::str::from_utf8(&raw[..n])
        {
            let pw = decoded.split_once(':').map(|(_, p)| p).unwrap_or(decoded);
            return ct_eq(pw.as_bytes(), expected_pass.as_bytes());
        }
    }
    false
}

/// Pure parser for Open-Meteo `current=pressure_msl` JSON (skips `"current_units"`, tolerates whitespace).
pub fn parse_open_meteo_qnh(body: &str) -> Option<f32> {
    let mut rest = body;
    let tail = loop {
        let idx = rest.find("\"current\"")?;
        let after_key = rest[idx + 9..].trim_ascii_start();
        if let Some(after_colon) = after_key.strip_prefix(':') {
            let after_ws = after_colon.trim_ascii_start();
            if after_ws.starts_with('{') {
                break after_ws;
            }
        }
        rest = &rest[idx + 9..];
    };
    let p_idx = tail.find("\"pressure_msl\"")?;
    let after = tail[p_idx + 14..].trim_start_matches(|c: char| c == ':' || c.is_ascii_whitespace());
    let end = after
        .bytes()
        .position(|b| !(b.is_ascii_digit() || b == b'.' || b == b'-'))
        .unwrap_or(after.len());
    let val = parse_f64_ascii(&after[..end])? as f32;
    (val.is_finite() && (850.0..=1100.0).contains(&val)).then_some(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mask_to_prefix() {
        assert_eq!(mask_to_prefix("255.255.255.0"), Some(24));
        assert_eq!(mask_to_prefix("255.255.0.0"), Some(16));
        assert_eq!(mask_to_prefix("24"), Some(24));
        assert_eq!(mask_to_prefix("/24"), Some(24));
        assert_eq!(mask_to_prefix("/32"), Some(32));
        assert_eq!(mask_to_prefix("0.0.0.0"), None);
        assert_eq!(mask_to_prefix("255.0.255.0"), None);
        assert_eq!(mask_to_prefix("/33"), None);
        assert_eq!(mask_to_prefix(""), None);
    }

    #[test]
    fn test_http_auth_variants() {
        let bearer = b"POST /api/config HTTP/1.1\r\nAuthorization: Bearer secret123\r\n\r\n";
        assert!(check_http_auth(bearer, "secret123"));
        assert!(!check_http_auth(bearer, "wrong"));

        // Basic user:secret123 -> dXNlcjpzZWNyZXQxMjM=
        let basic = b"POST /api/reboot HTTP/1.1\r\nAuthorization: Basic dXNlcjpzZWNyZXQxMjM=\r\n\r\n";
        assert!(check_http_auth(basic, "secret123"));
        assert!(!check_http_auth(basic, "secret124"));

        let api_key = b"POST /update HTTP/1.1\r\nX-Api-Key: secret123\r\n\r\n";
        assert!(check_http_auth(api_key, "secret123"));
        assert!(!check_http_auth(b"POST /update HTTP/1.1\r\nHost: x\r\n\r\n", "secret123"));
        assert!(check_http_auth(b"POST /update HTTP/1.1\r\nHost: x\r\n\r\n", ""));
    }

    #[test]
    fn test_content_length_and_json_helpers() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n\r\n";
        assert_eq!(parse_content_length(ok), Ok(Some(1024)));
        assert_eq!(parse_content_length(b"GET / HTTP/1.1\r\n\r\n"), Ok(None));
        assert!(parse_content_length(b"POST / HTTP/1.1\r\nContent-Length: 999999999999999999999\r\n\r\n").is_err());

        // UTF-16 surrogate pair unescaping (rocket emoji U+1F680)
        let mut out = [0u8; 32];
        let n = unescape_json_bytes(r"hi\uD83D\uDE80\n", &mut out, true).unwrap();
        assert_eq!(core::str::from_utf8(&out[..n]).unwrap(), "hi🚀\n");

        // Mismatched container rejection
        assert!(walk_json_object(r#"{"a":[1}}"#, |_, _| Ok(())).is_err());

        // Custom ASCII float parser
        assert!((parse_f64_ascii("51.5074").unwrap() - 51.5074).abs() < 1e-6);
        assert!((parse_f64_ascii("-0.1278").unwrap() + 0.1278).abs() < 1e-6);
        assert!((parse_f64_ascii("1.0e-5").unwrap() - 1e-5).abs() < 1e-12);
        assert!(parse_f64_ascii("abc").is_none());
    }

    #[test]
    fn test_bool_and_ipv4() {
        assert_eq!(parse_bool_flag("ON"), Some(true));
        assert_eq!(parse_bool_flag("false"), Some(false));
        assert_eq!(parse_bool_flag("maybe"), None);
        assert!(is_valid_ipv4("192.168.4.67"));
        assert!(!is_valid_ipv4("999.1.1.1"));
    }

    #[test]
    fn test_step_version_mask_and_cli_arg() {
        // Non-contiguous mask 0x1000_2000 has 4 distinct values: 0 -> 0x2000 -> 0x10000000 -> 0x10002000 -> 0
        let m = 0x1000_2000u32;
        let a = step_version_mask(0, m);
        let b = step_version_mask(a, m);
        let c = step_version_mask(b, m);
        let d = step_version_mask(c, m);
        assert_eq!([a, b, c, d], [0x2000, 0x1000_0000, 0x1000_2000, 0]);

        let (t1, r1) = next_cli_arg(" \"My WiFi\" \"pass 123\"").unwrap();
        let (t2, _) = next_cli_arg(r1).unwrap();
        assert_eq!(t1, "My WiFi");
        assert_eq!(t2, "pass 123");

        let obj = r#"{"url":"https://example.com/fw.bin","port":3333,"on":true,"nested":{"on":false}}"#;
        assert_eq!(json_str(obj, &["url"]), Some("https://example.com/fw.bin"));
        assert_eq!(json_u32(obj, &["port"]), Some(3333));
        assert_eq!(json_bool(obj, &["on"]), Some(true));
        assert_eq!(json_bool_in(obj, &["on"], None), Some(true));
        assert!(!is_valid_ipv4("0.0.0.0"));
        assert!(!is_valid_ipv4("255.255.255.255"));
        assert!(!is_valid_ipv4("224.0.0.1"));

        let mut pairs = 0usize;
        walk_json_object(obj, |_, _| {
            pairs += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(pairs, 4);
        assert!(walk_json_object(r#"{"a":1 "b":2}"#, |_, _| Ok(())).is_err());

        // DNS QNAME pointer self-loop & valid backward pointer
        let mut bad_dns = [0u8; 16];
        bad_dns[12] = 0xC0;
        bad_dns[13] = 0x0C;
        assert!(dns_skip_qname(&bad_dns, 12).is_none());
    }

    #[test]
    fn test_parse_open_meteo_qnh() {
        let normal = r#"{"latitude":54.6,"current_units":{"time":"iso8601","pressure_msl":"hPa"},"current":{"time":"2026-04-12T10:00","pressure_msl":1018.4}}"#;
        assert!((parse_open_meteo_qnh(normal).unwrap() - 1018.4).abs() < 0.01);

        let spaced = r#"{ "current_units" : { "pressure_msl" : "hPa" }, "current" : { "pressure_msl" : 992.75 } }"#;
        assert!((parse_open_meteo_qnh(spaced).unwrap() - 992.75).abs() < 0.01);

        let out_of_range = r#"{"current":{"pressure_msl":1250.0}}"#;
        assert!(parse_open_meteo_qnh(out_of_range).is_none());

        let missing = r#"{"current_units":{"pressure_msl":"hPa"}}"#;
        assert!(parse_open_meteo_qnh(missing).is_none());
    }
}
