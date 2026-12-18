#![no_std]
#![feature(asm_experimental_arch)]

pub mod chain;
pub mod config;
pub mod dns;
pub mod mdns;
pub mod mqtt;
pub mod ota;
pub mod sha256_miner;
pub mod stratum;
pub mod time;
pub mod ui;
pub mod web;

use embassy_net::dns::DnsQueryType;
use embassy_net::{IpAddress, Stack};

/// Return at most `max_chars` Unicode scalar values from `s` without ever splitting UTF-8.
pub fn prefix_chars(s: &str, max_chars: usize) -> &str {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

/// Write a JSON-escaped string (without surrounding quotes) into any `core::fmt::Write`.
pub fn write_json_escaped(out: &mut impl core::fmt::Write, s: &str) {
    for c in s.chars() {
        match c {
            '"' => {
                let _ = out.write_str("\\\"");
            }
            '\\' => {
                let _ = out.write_str("\\\\");
            }
            c if (c as u32) < 0x20 => {}
            c => {
                let _ = out.write_char(c);
            }
        }
    }
}

/// Write a quoted JSON-escaped string into any `core::fmt::Write`.
pub fn write_json_str(out: &mut impl core::fmt::Write, s: &str) {
    let _ = out.write_char('"');
    write_json_escaped(out, s);
    let _ = out.write_char('"');
}

/// Find the end offset (`+ 4`) of HTTP headers (`\r\n\r\n`).
pub fn find_http_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

/// Case-insensitively find an HTTP header value by `name` (without trailing `:`).
pub fn find_http_header<'a>(hdr_bytes: &'a [u8], name: &str) -> Option<&'a str> {
    let name_b = name.as_bytes();
    let s = core::str::from_utf8(hdr_bytes).ok()?;
    for line in s.lines() {
        let lb = line.as_bytes();
        if lb.len() > name_b.len()
            && lb[..name_b.len()].eq_ignore_ascii_case(name_b)
            && lb[name_b.len()] == b':'
        {
            return Some(line[name_b.len() + 1..].trim());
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

/// Parse a literal IPv4/IPv6 address or resolve a hostname via DNS A query.
pub async fn resolve_host(stack: Stack<'_>, host: &str) -> Option<IpAddress> {
    match host.parse() {
        Ok(ip) => Some(ip),
        Err(_) => stack
            .dns_query(host, DnsQueryType::A)
            .await
            .ok()
            .and_then(|addrs| addrs.first().copied()),
    }
}
