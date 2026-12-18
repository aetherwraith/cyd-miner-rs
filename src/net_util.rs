//! Pure-Rust HTTP, IPv4/CIDR, Base64, and optional Auth helpers (no HAL/runtime deps; host-testable).

use core::net::Ipv4Addr;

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
                .map(|s| s.trim());
        }
    }
    None
}

/// Parse `Content-Length` from an HTTP header slice (case-insensitive).
pub fn parse_content_length(hdr_bytes: &[u8]) -> usize {
    find_http_header(hdr_bytes, "content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0)
}

/// Parse HTTP status code (e.g. `200`, `302`) and optional `Location` header from raw response headers.
pub fn parse_http_status_and_location<'a>(hdr_bytes: &'a [u8]) -> (u16, Option<&'a str>) {
    let hdr_slice = hdr_bytes.strip_suffix(b"\r\n\r\n").unwrap_or(hdr_bytes);
    let status = core::str::from_utf8(hdr_slice)
        .ok()
        .and_then(|h| h.lines().next())
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    let location = find_http_header(hdr_slice, "location");
    (status, location)
}

/// Parse CLI/text boolean (`on`/`1`/`true` -> `Some(true)`, `off`/`0`/`false` -> `Some(false)`).
pub fn parse_bool_flag(s: &str) -> Option<bool> {
    let t = s.trim();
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
    let t = mask.trim();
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

pub fn is_valid_ipv4(s: &str) -> bool {
    s.trim().parse::<Ipv4Addr>().is_ok()
}

/// Constant-time byte comparison to avoid timing side-channels on auth tokens.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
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

/// Minimal `no_std` Base64 decoder (ignores ASCII whitespace, rejects misaligned lengths).
pub fn decode_base64(input: &str, out: &mut [u8]) -> Option<usize> {
    let mut acc = 0u32;
    let mut bits = 0u8;
    let mut out_len = 0usize;
    let mut seen_pad = false;
    for &b in input.trim().as_bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            seen_pad = true;
            continue;
        }
        if seen_pad {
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
    // 1 leftover base64 char (6 bits) cannot encode a whole byte
    if bits == 6 {
        return None;
    }
    Some(out_len)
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
    let s = input.trim_start();
    if s.is_empty() {
        return None;
    }
    if let Some(after_q) = s.strip_prefix('"') {
        if let Some(end_q) = after_q.find('"') {
            return Some((&after_q[..end_q], &after_q[end_q + 1..]));
        }
        return Some((after_q, ""));
    }
    match s.find(char::is_whitespace) {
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
    if let Some(key) = find_http_header(hdr_bytes, "x-api-key") {
        if ct_eq(key.as_bytes(), expected_pass.as_bytes()) {
            return true;
        }
    }
    let Some(auth) = find_http_header(hdr_bytes, "authorization") else {
        return false;
    };
    if let Some(rest) = auth.get(..7).filter(|p| p.eq_ignore_ascii_case("bearer ")) {
        let _ = rest;
        let tok = auth[7..].trim();
        return ct_eq(tok.as_bytes(), expected_pass.as_bytes());
    }
    if let Some(rest) = auth.get(..6).filter(|p| p.eq_ignore_ascii_case("basic ")) {
        let _ = rest;
        let mut raw = [0u8; 160];
        if let Some(n) = decode_base64(auth[6..].trim(), &mut raw) {
            if let Ok(decoded) = core::str::from_utf8(&raw[..n]) {
                let pw = decoded.split_once(':').map(|(_, p)| p).unwrap_or(decoded);
                return ct_eq(pw.as_bytes(), expected_pass.as_bytes());
            }
        }
    }
    false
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
    fn test_http_status_and_location() {
        let redir = b"HTTP/1.1 302 Found\r\nLocation: https://objects.githubusercontent.com/fw.bin\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(
            parse_http_status_and_location(redir),
            (302, Some("https://objects.githubusercontent.com/fw.bin"))
        );
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n\r\n";
        assert_eq!(parse_http_status_and_location(ok), (200, None));
        assert_eq!(parse_content_length(ok), 1024);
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
    }
}
