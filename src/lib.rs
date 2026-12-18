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

/// Find the end offset (`+ 4`) of HTTP headers (`\r\n\r\n`).
pub fn find_http_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

/// Parse `Content-Length` from an HTTP header slice (case-insensitive).
pub fn parse_content_length(hdr_bytes: &[u8]) -> usize {
    let s = core::str::from_utf8(hdr_bytes).unwrap_or("");
    for line in s.lines() {
        if line.len() > 15 && line[..15].eq_ignore_ascii_case("content-length:") {
            if let Ok(n) = line[15..].trim().parse::<usize>() {
                return n;
            }
        }
    }
    0
}
