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
