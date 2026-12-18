//! Live HTTPS chain & price feed (`mempool.space` + `api.coinbase.com`) via `embedded-tls`.

extern crate alloc;

use alloc::vec::Vec;
use core::fmt::Write;
use embassy_net::Stack;
use embassy_net::tcp::TcpSocket;
use embassy_time::{Duration, Timer};
use embedded_io_async::Write as AsyncWrite;
use embedded_tls::{Aes128GcmSha256, TlsConfig, TlsConnection, TlsContext, UnsecureProvider};
use esp_hal::rng::Rng;
use heapless::String;
use log::{info, warn};
use rand_core::{CryptoRng, RngCore};

pub struct HalRng(pub Rng);

impl RngCore for HalRng {
    fn next_u32(&mut self) -> u32 {
        self.0.random()
    }
    fn next_u64(&mut self) -> u64 {
        ((self.0.random() as u64) << 32) | (self.0.random() as u64)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(4) {
            let r = self.0.random().to_le_bytes();
            chunk.copy_from_slice(&r[..chunk.len()]);
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for HalRng {}

#[derive(Clone, Default)]
pub struct ChainStats {
    pub block_height: u32,
    pub fast_fee_sat: u16,
    pub btc_price: u32,
}

fn chunked_body_complete(body: &[u8]) -> bool {
    let mut r = 0usize;
    while r < body.len() {
        let Some(crlf) = body[r..].windows(2).position(|x| x == b"\r\n") else {
            return false;
        };
        let Ok(line) = core::str::from_utf8(&body[r..r + crlf]) else {
            return false;
        };
        let hex = line.split(';').next().unwrap_or("").trim();
        let Ok(sz) = usize::from_str_radix(hex, 16) else {
            return false;
        };
        r += crlf + 2;
        if sz == 0 {
            return body[r..].windows(2).any(|w| w == b"\r\n");
        }
        let Some(next) = r.checked_add(sz).and_then(|v| v.checked_add(2)) else {
            return false;
        };
        if next > body.len() {
            return false;
        }
        r = next;
    }
    false
}

async fn read_http_response(
    tls: &mut TlsConnection<'_, TcpSocket<'_>, Aes128GcmSha256>,
    body_out: &mut [u8],
) -> Option<usize> {
    let mut rx = [0u8; 128];
    let mut rx_len = 0usize;
    let mut rx_pos = 0usize;
    let mut line: [u8; 160] = [0u8; 160];
    let mut line_idx = 0usize;
    let mut status: u16 = 0;
    let mut cl: Option<usize> = None;
    let mut chunked = false;
    let mut hdr_line_count = 0u16;

    // Stream headers line-by-line so arbitrary CDN headers never overflow a fixed buffer.
    loop {
        if rx_pos >= rx_len {
            rx_pos = 0;
            rx_len = match embassy_time::with_timeout(Duration::from_secs(4), tls.read(&mut rx)).await
            {
                Ok(Ok(n)) if n > 0 => n,
                _ => return None,
            };
        }
        let b = rx[rx_pos];
        rx_pos += 1;
        if b == b'\r' {
            continue;
        }
        if b == b'\n' {
            if line_idx == 0 {
                break;
            }
            if let Ok(s) = core::str::from_utf8(&line[..line_idx]) {
                if hdr_line_count == 0 {
                    status = s
                        .split_whitespace()
                        .nth(1)
                        .and_then(|c| c.parse::<u16>().ok())
                        .unwrap_or(0);
                } else if let Some((k, v)) = s.split_once(':') {
                    let kt = k.trim();
                    let vt = v.trim();
                    if kt.eq_ignore_ascii_case("content-length") {
                        cl = vt.parse::<usize>().ok();
                    } else if kt.eq_ignore_ascii_case("transfer-encoding")
                        && vt.as_bytes().windows(7).any(|w| w.eq_ignore_ascii_case(b"chunked"))
                    {
                        chunked = true;
                    }
                }
            }
            hdr_line_count += 1;
            line_idx = 0;
            continue;
        }
        if line_idx < line.len() {
            line[line_idx] = b;
            line_idx += 1;
        }
    }

    if status != 200 {
        return None;
    }

    // Pull remaining body into `body_out` (handles plain CL, chunked, or close-terminated).
    let mut written = 0usize;
    let take_buffered = |rx: &[u8], rx_pos: &mut usize, rx_len: usize, dst: &mut [u8], w: &mut usize| {
        while *rx_pos < rx_len && *w < dst.len() {
            dst[*w] = rx[*rx_pos];
            *rx_pos += 1;
            *w += 1;
        }
    };

    if chunked {
        let mut raw_chunked = [0u8; 1280];
        let mut raw_len = 0usize;
        take_buffered(&rx, &mut rx_pos, rx_len, &mut raw_chunked, &mut raw_len);
        while raw_len < raw_chunked.len() && !chunked_body_complete(&raw_chunked[..raw_len]) {
            match embassy_time::with_timeout(Duration::from_secs(4), tls.read(&mut raw_chunked[raw_len..])).await {
                Ok(Ok(n)) if n > 0 => raw_len += n,
                _ => break,
            }
        }
        let end = decode_chunked_in_place(&mut raw_chunked, 0, raw_len)?;
        let n = end.min(body_out.len());
        body_out[..n].copy_from_slice(&raw_chunked[..n]);
        Some(n)
    } else {
        let target = cl.unwrap_or(body_out.len()).min(body_out.len());
        take_buffered(&rx, &mut rx_pos, rx_len, &mut body_out[..target], &mut written);
        while written < target {
            match embassy_time::with_timeout(Duration::from_secs(4), tls.read(&mut body_out[written..target])).await {
                Ok(Ok(n)) if n > 0 => written += n,
                _ => break,
            }
        }
        if let Some(expected) = cl {
            if written < expected.min(body_out.len()) {
                return None;
            }
            // Drain short unread tail if Content-Length exceeded body_out so keep-alive stays aligned.
            let mut rem = expected.saturating_sub(written);
            while rem > 0 {
                let take = rem.min(rx.len());
                match embassy_time::with_timeout(Duration::from_secs(2), tls.read(&mut rx[..take])).await {
                    Ok(Ok(n)) if n > 0 => rem -= n,
                    _ => return None,
                }
            }
            Some(written)
        } else {
            (written > 0).then_some(written)
        }
    }
}

async fn https_fetch<F: FnMut(usize, &str)>(
    stack: Stack<'static>,
    host: &str,
    paths: &[&str],
    tls_rx: &mut [u8],
    tls_tx: &mut [u8],
    body_buf: &mut [u8],
    mut on_resp: F,
) {
    let Some(embassy_net::IpAddress::Ipv4(ip)) = crate::resolve_host(stack, host).await else {
        warn!("TLS {}: DNS failed", host);
        return;
    };

    let mut rx_buf = [0u8; 2048];
    let mut tx_buf = [0u8; 512];
    let mut sock = TcpSocket::new(stack, &mut rx_buf, &mut tx_buf);
    sock.set_timeout(Some(Duration::from_secs(10)));
    if sock.connect((ip, 443)).await.is_err() {
        warn!("TLS {}: TCP connect failed", host);
        return;
    }

    let cfg = TlsConfig::new().with_server_name(host);
    let mut tls: TlsConnection<'_, TcpSocket<'_>, Aes128GcmSha256> =
        TlsConnection::new(sock, tls_rx, tls_tx);
    let mut rng = HalRng(Rng::new());

    if let Err(e) = tls
        .open(TlsContext::new(
            &cfg,
            UnsecureProvider::new::<Aes128GcmSha256>(&mut rng),
        ))
        .await
    {
        warn!("TLS {}: handshake failed: {:?}", host, e);
        return;
    }

    let mut req: String<192> = String::new();
    for (idx, &path) in paths.iter().enumerate() {
        let is_last = idx + 1 == paths.len();
        let conn = if is_last { "close" } else { "keep-alive" };
        req.clear();
        let _ = write!(
            req,
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: cyd-miner-rs/{}\r\nConnection: {}\r\n\r\n",
            path,
            host,
            env!("CARGO_PKG_VERSION"),
            conn
        );
        if tls.write_all(req.as_bytes()).await.is_err() {
            return;
        }
        let _ = tls.flush().await;
        if let Some(n) = read_http_response(&mut tls, body_buf).await {
            if let Ok(body) = core::str::from_utf8(&body_buf[..n]) {
                on_resp(idx, body);
            }
        } else {
            return;
        }
    }
}

fn decode_chunked_in_place(buf: &mut [u8], body_start: usize, end: usize) -> Option<usize> {
    let mut r = body_start;
    let mut w = body_start;
    while r < end {
        let crlf = buf[r..end].windows(2).position(|x| x == b"\r\n")?;
        let line = core::str::from_utf8(&buf[r..r + crlf]).ok()?;
        let hex = line.split(';').next()?.trim();
        let sz = usize::from_str_radix(hex, 16).ok()?;
        r += crlf + 2;
        if sz == 0 {
            return Some(w);
        }
        let next = r.checked_add(sz).and_then(|v| v.checked_add(2))?;
        if next > end {
            return None;
        }
        buf.copy_within(r..r + sz, w);
        w += sz;
        r = next;
    }
    None
}

fn parse_u32_field(s: &str, key: &str) -> Option<u32> {
    let idx = s.find(key)?;
    let rest = s[idx + key.len()..].trim_start().strip_prefix(':')?.trim_start();
    let tok = rest
        .trim_start_matches('"')
        .split([',', '}', '"', ' ', '\r', '\n'])
        .next()?;
    let (int_s, frac_s) = match tok.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (tok, None),
    };
    let mut val = int_s.parse::<u32>().ok()?;
    if let Some(f) = frac_s {
        let d0 = f.as_bytes().first().copied().unwrap_or(b'0');
        if val == 0 && f.bytes().any(|b| matches!(b, b'1'..=b'9')) {
            val = 1;
        } else if d0 >= b'5' {
            val = val.saturating_add(1);
        }
    }
    Some(val)
}

fn parse_bch_fee_sat(s: &str) -> Option<u16> {
    let idx = s.find("\"feerate\"")?;
    let rest = s[idx + 9..].trim_start().strip_prefix(':')?.trim_start();
    let tok = rest
        .trim_start_matches('"')
        .split([',', '}', '"', ' ', '\r', '\n'])
        .next()?;
    let (int_s, frac_s) = tok.split_once('.').unwrap_or((tok, ""));
    let int_val = int_s.parse::<u32>().ok()?;
    let fb = frac_s.as_bytes();
    let mut frac_5 = 0u32;
    for i in 0..5 {
        let d = fb.get(i).copied().filter(|c| c.is_ascii_digit()).unwrap_or(b'0') - b'0';
        frac_5 = frac_5 * 10 + d as u32;
    }
    if fb.get(5).is_some_and(|c| *c >= b'5') {
        frac_5 += 1;
    }
    let sat = int_val.saturating_mul(100_000).saturating_add(frac_5);
    Some(sat.clamp(1, u16::MAX as u32) as u16)
}

pub async fn run_chain_task<F, C, P, G>(
    stack: Stack<'static>,
    get_currency: F,
    get_coin: C,
    is_paused: P,
    mut on_update: G,
) -> !
where
    F: Fn() -> String<8>,
    C: Fn() -> &'static str,
    P: Fn() -> bool,
    G: FnMut(ChainStats),
{
    let mut resp_buf = [0u8; 1024];
    let mut stats = ChainStats::default();
    let mut last_cur = get_currency();
    let mut last_coin = get_coin();

    loop {
        if !stack.is_link_up() || is_paused() {
            Timer::after(Duration::from_secs(3)).await;
            continue;
        }
        stack.wait_config_up().await;

        let cur = get_currency();
        let coin = get_coin();
        if !cur.as_str().eq_ignore_ascii_case(last_cur.as_str()) || coin != last_coin {
            if coin != last_coin {
                stats = ChainStats::default();
            } else {
                stats.btc_price = 0;
            }
            on_update(stats.clone());
            last_cur = cur.clone();
            last_coin = coin;
        }
        let cur_upper = if cur.as_str().eq_ignore_ascii_case("usd") {
            "USD"
        } else if cur.as_str().eq_ignore_ascii_case("eur") {
            "EUR"
        } else {
            "GBP"
        };
        let coin_upper = if coin == "bch" { "BCH" } else { "BTC" };

        {
            let _gate = crate::TLS_GATE.lock().await;
            if is_paused() {
                continue;
            }
            let mut tls_rx = Vec::new();
            let mut tls_tx = Vec::new();
            if tls_rx.try_reserve_exact(16384).is_err() || tls_tx.try_reserve_exact(1024).is_err() {
                warn!("TLS chain: low heap, skipping poll");
                Timer::after(Duration::from_secs(10)).await;
                continue;
            }
            tls_rx.resize(16384, 0);
            tls_tx.resize(1024, 0);

            if coin == "bch" {
                https_fetch(
                    stack,
                    "api.bitcore.io",
                    &["/api/BCH/mainnet/block/tip", "/api/BCH/mainnet/fee/2"],
                    &mut tls_rx,
                    &mut tls_tx,
                    &mut resp_buf,
                    |idx, body| {
                        if idx == 0 {
                            if let Some(h) = parse_u32_field(body, "\"height\"") {
                                stats.block_height = h;
                            }
                        } else if let Some(fee) = parse_bch_fee_sat(body) {
                            stats.fast_fee_sat = fee;
                        }
                    },
                )
                .await;
            } else {
                let mut got_h = false;
                let mut got_fee = false;
                https_fetch(
                    stack,
                    "blockstream.info",
                    &["/api/blocks/tip/height", "/api/fee-estimates"],
                    &mut tls_rx,
                    &mut tls_tx,
                    &mut resp_buf,
                    |idx, body| {
                        if idx == 0 {
                            if let Ok(h) = body.trim().parse::<u32>() {
                                stats.block_height = h;
                                got_h = true;
                            }
                        } else if let Some(f) = parse_u32_field(body, "\"1\"") {
                            stats.fast_fee_sat = f.min(u16::MAX as u32) as u16;
                            got_fee = true;
                        }
                    },
                )
                .await;
                if !got_h || !got_fee {
                    let mempool_paths: &[&str] = match (got_h, got_fee) {
                        (false, false) => &["/api/blocks/tip/height", "/api/v1/fees/recommended"],
                        (false, true) => &["/api/blocks/tip/height"],
                        (true, false) => &["/api/v1/fees/recommended"],
                        (true, true) => &[],
                    };
                    https_fetch(
                        stack,
                        "mempool.space",
                        mempool_paths,
                        &mut tls_rx,
                        &mut tls_tx,
                        &mut resp_buf,
                        |idx, body| {
                            let path = mempool_paths[idx];
                            if path.ends_with("height") {
                                if let Ok(h) = body.trim().parse::<u32>() {
                                    stats.block_height = h;
                                }
                            } else if let Some(f) = parse_u32_field(body, "\"fastestFee\"") {
                                stats.fast_fee_sat = f.min(u16::MAX as u32) as u16;
                            }
                        },
                    )
                    .await;
                }
            }

            let mut got_price = false;
            let mut path: String<48> = String::new();
            let _ = write!(path, "/v2/prices/{}-{}/spot", coin_upper, cur_upper);
            https_fetch(
                stack,
                "api.coinbase.com",
                &[&path],
                &mut tls_rx,
                &mut tls_tx,
                &mut resp_buf,
                |_, body| {
                    if let Some(p) = parse_u32_field(body, "\"amount\"") {
                        stats.btc_price = p;
                        got_price = true;
                    }
                },
            )
            .await;
            if !got_price {
                let cg_id = if coin == "bch" { "bitcoin-cash" } else { "bitcoin" };
                let cg_cur = if cur_upper == "USD" {
                    "usd"
                } else if cur_upper == "EUR" {
                    "eur"
                } else {
                    "gbp"
                };
                let mut cg_path: String<96> = String::new();
                let _ = write!(cg_path, "/api/v3/simple/price?ids={}&vs_currencies={}", cg_id, cg_cur);
                let mut cur_key: String<8> = String::new();
                let _ = write!(cur_key, "\"{}\"", cg_cur);
                https_fetch(
                    stack,
                    "api.coingecko.com",
                    &[&cg_path],
                    &mut tls_rx,
                    &mut tls_tx,
                    &mut resp_buf,
                    |_, body| {
                        if let Some(p) = parse_u32_field(body, cur_key.as_str()) {
                            stats.btc_price = p;
                        }
                    },
                )
                .await;
            }
        }

        if stats.block_height > 0 || stats.btc_price > 0 {
            info!(
                "Chain stats ({}): height={} fee={} sat/vB price={}",
                coin_upper, stats.block_height, stats.fast_fee_sat, stats.btc_price
            );
            on_update(stats.clone());
            let total_steps = if stats.block_height > 0 && stats.btc_price > 0 { 60 } else { 15 };
            for _ in 0..total_steps {
                Timer::after(Duration::from_secs(2)).await;
                let now_cur = get_currency();
                let now_coin = get_coin();
                if !now_cur.as_str().eq_ignore_ascii_case(last_cur.as_str())
                    || now_coin != last_coin
                {
                    break;
                }
            }
        } else {
            Timer::after(Duration::from_secs(10)).await;
        }
    }
}
