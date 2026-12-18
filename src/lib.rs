#![no_std]
#![feature(asm_experimental_arch)]

pub mod chain;
pub mod cli;
pub mod config;
pub mod dns;
pub mod hw;
pub mod logs;
pub mod mdns;
pub mod mqtt;
pub mod net_util;
pub mod ota;
pub mod sha256_miner;
pub mod stratum;
pub mod time;
pub mod touch;
pub mod ui;
pub mod web;

use embassy_net::dns::DnsQueryType;
use embassy_net::{IpAddress, Stack};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::mutex::Mutex;

pub use net_util::*;

/// Shared gate preventing concurrent heavy TLS + Wi-Fi scan heap peaks (`chain_task`, OTA URL, scan).
pub static TLS_GATE: Mutex<CriticalSectionRawMutex, ()> = Mutex::new(());

/// Minimum TLS RX buffer size required by `embedded-tls` for full 16 KiB records (16 KiB + header/tag).
pub const TLS_RX_BUF_LEN: usize = 16640;
pub const TLS_TX_BUF_LEN: usize = 1024;

/// Construct a bounded `heapless::String` truncated safely at UTF-8 byte & char boundaries.
pub fn hstr<const N: usize>(s: &str) -> heapless::String<N> {
    let mut end = 0usize;
    for (i, ch) in s.char_indices() {
        let next = i + ch.len_utf8();
        if next > N {
            break;
        }
        end = next;
    }
    let mut out = heapless::String::new();
    let _ = out.push_str(&s[..end]);
    out
}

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
        let res = match c {
            '"' => out.write_str("\\\""),
            '\\' => out.write_str("\\\\"),
            c if (c as u32) < 0x20 => Ok(()),
            c => out.write_char(c),
        };
        if res.is_err() {
            break;
        }
    }
}

/// Write a quoted JSON-escaped string into any `core::fmt::Write`.
pub fn write_json_str(out: &mut impl core::fmt::Write, s: &str) {
    if out.write_char('"').is_err() {
        return;
    }
    write_json_escaped(out, s);
    let _ = out.write_char('"');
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
