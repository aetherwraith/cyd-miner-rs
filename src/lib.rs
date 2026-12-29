#![no_std]
#![feature(asm_experimental_arch)]

extern crate alloc;

pub mod chain;
pub mod cli;
pub mod config;
pub mod dns;
pub mod env;
pub mod https;
pub mod hw;
pub mod logs;
pub mod mdns;
pub mod migrate;
pub mod mqtt;
pub mod mqtt_ha;
pub mod net_util;
pub mod ota;
pub mod sdlog;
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

/// Reference-counted active TLS/OTA guard so Core 0 yields SW mining for snappy I/O.
pub static TLS_ACTIVE: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

/// Count of long-lived persistent TLS sessions (`stratum+ssl://` / `mqtts://`) currently holding 17.6 KB buffers.
/// OTA waits for this to reach 0 (up to 600 ms) after signalling pause instead of a blind 150 ms sleep.
pub static ACTIVE_PERSISTENT_TLS: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

pub struct PersistentTlsGuard;
impl PersistentTlsGuard {
    pub fn enter() -> Self {
        ACTIVE_PERSISTENT_TLS.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        Self
    }
}
impl Drop for PersistentTlsGuard {
    fn drop(&mut self) {
        let _ = ACTIVE_PERSISTENT_TLS.try_update(
            core::sync::atomic::Ordering::AcqRel,
            core::sync::atomic::Ordering::Acquire,
            |v| Some(v.saturating_sub(1)),
        );
    }
}

#[inline]
pub fn tls_active() -> bool {
    TLS_ACTIVE.load(core::sync::atomic::Ordering::Acquire) > 0
}

pub struct TlsActiveGuard;
impl TlsActiveGuard {
    pub fn enter() -> Self {
        TLS_ACTIVE.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        Self
    }
}
impl Drop for TlsActiveGuard {
    fn drop(&mut self) {
        let _ = TLS_ACTIVE.try_update(
            core::sync::atomic::Ordering::AcqRel,
            core::sync::atomic::Ordering::Acquire,
            |v| Some(v.saturating_sub(1)),
        );
    }
}

/// Minimum TLS RX buffer size required by `embedded-tls` for full 16 KiB records (16 KiB + header/tag).
pub const TLS_RX_BUF_LEN: usize = 16640;
pub const TLS_TX_BUF_LEN: usize = 1024;

/// Non-generic UTF-8 byte-boundary truncator backing `hstr<N>` (avoids 10× monomorphization).
pub fn truncate_utf8(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Construct a bounded `heapless::String` truncated safely at UTF-8 byte & char boundaries.
#[inline]
pub fn hstr<const N: usize>(s: &str) -> heapless::String<N> {
    let mut out = heapless::String::new();
    let _ = out.push_str(truncate_utf8(s, N));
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
pub fn write_json_escaped(out: &mut dyn core::fmt::Write, s: &str) -> core::fmt::Result {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for c in s.chars() {
        match c {
            '"' => out.write_str("\\\"")?,
            '\\' => out.write_str("\\\\")?,
            '\n' => out.write_str("\\n")?,
            '\r' => out.write_str("\\r")?,
            '\t' => out.write_str("\\t")?,
            c if (c as u32) < 0x20 => {
                let v = c as u8;
                let buf = [
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[(v >> 4) as usize],
                    HEX[(v & 0x0F) as usize],
                ];
                let esc = core::str::from_utf8(&buf).unwrap();
                out.write_str(esc)?;
            }
            c => out.write_char(c)?,
        }
    }
    Ok(())
}

/// Shared `&mut [u8]` `core::fmt::Write` adapter with an overflow latch (never emits partial tail bytes).
pub struct SliceWriter<'a> {
    buf: &'a mut [u8],
    pub len: usize,
    pub overflowed: bool,
}

impl<'a> SliceWriter<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self {
            buf,
            len: 0,
            overflowed: false,
        }
    }
}

impl core::fmt::Write for SliceWriter<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        if self.overflowed {
            return Err(core::fmt::Error);
        }
        let b = s.as_bytes();
        if self.len.saturating_add(b.len()) > self.buf.len() {
            self.overflowed = true;
            return Err(core::fmt::Error);
        }
        self.buf[self.len..self.len + b.len()].copy_from_slice(b);
        self.len += b.len();
        Ok(())
    }
}

/// Write a quoted JSON-escaped string into any `core::fmt::Write`.
pub fn write_json_str(out: &mut dyn core::fmt::Write, s: &str) -> core::fmt::Result {
    out.write_char('"')?;
    write_json_escaped(out, s)?;
    out.write_char('"')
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
