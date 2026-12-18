//! Live HTTPS chain & price feed (`mempool.space` + `api.coinbase.com`) via `embedded-tls`.

extern crate alloc;

use alloc::vec::Vec;
use core::fmt::Write;
use embassy_net::Stack;
use embassy_net::dns::DnsQueryType;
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

fn is_chunked(hdr: &[u8]) -> bool {
    crate::find_http_header(hdr, "transfer-encoding")
        .is_some_and(|v| v.as_bytes().windows(7).any(|w| w.eq_ignore_ascii_case(b"chunked")))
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
        if r + sz + 2 > body.len() {
            return false;
        }
        r += sz + 2;
    }
    false
}

async fn read_http_response(
    tls: &mut TlsConnection<'_, TcpSocket<'_>, Aes128GcmSha256>,
    out: &mut [u8],
) -> Option<usize> {
    let mut total = 0usize;
    let mut hdr_end_pos: Option<usize> = None;
    let mut target_end: Option<usize> = None;
    let mut chunked = false;
    while total < out.len() {
        match embassy_time::with_timeout(Duration::from_secs(4), tls.read(&mut out[total..])).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => {
                total += n;
                if hdr_end_pos.is_none() {
                    if let Some(hdr_end) = crate::find_http_header_end(&out[..total]) {
                        hdr_end_pos = Some(hdr_end);
                        let cl = crate::parse_content_length(&out[..hdr_end]);
                        if cl > 0 {
                            let end = hdr_end.saturating_add(cl);
                            if end > out.len() {
                                return None;
                            }
                            target_end = Some(end);
                        } else if is_chunked(&out[..hdr_end]) {
                            chunked = true;
                        }
                    }
                }
                if let Some(end) = target_end {
                    if total >= end {
                        break;
                    }
                } else if let Some(he) = hdr_end_pos {
                    if chunked && chunked_body_complete(&out[he..total]) {
                        break;
                    }
                }
            }
        }
    }
    if total == 0 { None } else { Some(total) }
}

async fn https_fetch<F: FnMut(usize, &str)>(
    stack: Stack<'static>,
    host: &str,
    paths: &[&str],
    tls_rx: &mut [u8],
    tls_tx: &mut [u8],
    out: &mut [u8],
    mut on_resp: F,
) {
    let addrs = match stack.dns_query(host, DnsQueryType::A).await {
        Ok(a) if !a.is_empty() => a,
        _ => {
            warn!("TLS {}: DNS failed", host);
            return;
        }
    };
    let ip = addrs[0];

    let mut rx_buf = [0u8; 2048];
    let mut tx_buf = [0u8; 1024];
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
        if let Some(n) = read_http_response(&mut tls, out).await {
            if let Some(body) = extract_body(&mut out[..n]) {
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
        if r + sz + 2 > end {
            return None;
        }
        buf.copy_within(r..r + sz, w);
        w += sz;
        r += sz + 2;
    }
    None
}

fn extract_body(raw: &mut [u8]) -> Option<&str> {
    let pos = crate::find_http_header_end(raw)?;
    let is_200 = core::str::from_utf8(&raw[..pos - 4])
        .ok()
        .and_then(|h| h.lines().next())
        .is_some_and(|s| s.contains(" 200 "));
    if !is_200 {
        return None;
    }
    let chunked = is_chunked(&raw[..pos]);
    let end = if chunked {
        decode_chunked_in_place(raw, pos, raw.len())?
    } else {
        raw.len()
    };
    core::str::from_utf8(&raw[pos..end]).ok()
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
    let mut resp_buf = [0u8; 3072];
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

        if is_paused() {
            continue;
        }
        {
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
                    &["/api/BCH/mainnet/block/tip"],
                    &mut tls_rx,
                    &mut tls_tx,
                    &mut resp_buf,
                    |_, body| {
                        if let Some(h) = parse_u32_field(body, "\"height\"") {
                            stats.block_height = h;
                        }
                        if let Some(f) = parse_u32_field(body, "\"median\"") {
                            stats.fast_fee_sat = f.min(u16::MAX as u32) as u16;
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
                    https_fetch(
                        stack,
                        "mempool.space",
                        &["/api/blocks/tip/height", "/api/v1/fees/recommended"],
                        &mut tls_rx,
                        &mut tls_tx,
                        &mut resp_buf,
                        |idx, body| {
                            if idx == 0 && !got_h {
                                if let Ok(h) = body.trim().parse::<u32>() {
                                    stats.block_height = h;
                                }
                            } else if idx == 1 && !got_fee {
                                if let Some(f) = parse_u32_field(body, "\"fastestFee\"") {
                                    stats.fast_fee_sat = f.min(u16::MAX as u32) as u16;
                                }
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
            // Sleep 120s total, waking early if user switches fiat currency or coin
            for _ in 0..60 {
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
