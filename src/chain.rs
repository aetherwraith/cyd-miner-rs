//! Live HTTPS chain & price feed (`mempool.space` + `api.coinbase.com`) via `embedded-tls`.

extern crate alloc;

use alloc::vec;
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

struct HalRng(Rng);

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

async fn read_http_response(
    tls: &mut TlsConnection<'_, TcpSocket<'_>, Aes128GcmSha256>,
    out: &mut [u8],
    close_on_eof: bool,
) -> Option<usize> {
    let mut total = 0usize;
    let mut target_end: Option<usize> = None;
    let mut chunked = false;
    while total < out.len() {
        match embassy_time::with_timeout(Duration::from_secs(4), tls.read(&mut out[total..])).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => {
                total += n;
                if !close_on_eof {
                    if target_end.is_none() && !chunked {
                        if let Some(hdr_end) = crate::find_http_header_end(&out[..total]) {
                            let cl = crate::parse_content_length(&out[..hdr_end]);
                            if cl > 0 {
                                target_end = Some(hdr_end + cl);
                            } else {
                                let hdr = core::str::from_utf8(&out[..hdr_end]).unwrap_or("");
                                if hdr.lines().any(|l| {
                                    l.len() > 18
                                        && l[..18].eq_ignore_ascii_case("transfer-encoding:")
                                        && l[18..].to_ascii_lowercase().contains("chunked")
                                }) {
                                    chunked = true;
                                }
                            }
                        }
                    }
                    if let Some(end) = target_end {
                        if total >= end {
                            break;
                        }
                    } else if chunked && out[..total].windows(5).any(|w| w == b"0\r\n\r\n") {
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
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: cyd-miner-rs/0.6\r\nConnection: {}\r\n\r\n",
            path, host, conn
        );
        if tls.write_all(req.as_bytes()).await.is_err() {
            return;
        }
        let _ = tls.flush().await;
        if let Some(n) = read_http_response(&mut tls, out, is_last).await {
            if let Some(body) = extract_body(&out[..n]) {
                on_resp(idx, body);
            }
        } else {
            return;
        }
    }
}

fn extract_body(raw: &[u8]) -> Option<&str> {
    let pos = crate::find_http_header_end(raw)?;
    let hdr = core::str::from_utf8(&raw[..pos - 4]).ok()?;
    let status_line = hdr.lines().next()?;
    if !status_line.contains(" 200 ") {
        return None;
    }
    core::str::from_utf8(&raw[pos..]).ok()
}

fn parse_u32_field(s: &str, key: &str) -> Option<u32> {
    let idx = s.find(key)?;
    let rest = s[idx + key.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let num = rest
        .trim_start_matches('"')
        .split(['.', ',', '}', '"', ' '])
        .next()?;
    num.parse::<u32>().ok()
}

pub async fn run_chain_task<F, C, G>(
    stack: Stack<'static>,
    get_currency: F,
    get_coin: C,
    mut on_update: G,
) -> !
where
    F: Fn() -> String<8>,
    C: Fn() -> &'static str,
    G: FnMut(ChainStats),
{
    let mut resp_buf = [0u8; 2048];
    let mut stats = ChainStats::default();
    let mut last_cur = get_currency();
    let mut last_coin = get_coin();

    loop {
        if !stack.is_link_up() {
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
            let mut tls_rx = vec![0u8; 16384];
            let mut tls_tx = vec![0u8; 1024];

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
                            }
                        } else if let Some(f) = parse_u32_field(body, "\"1\"") {
                            stats.fast_fee_sat = f.min(u16::MAX as u32) as u16;
                        }
                    },
                )
                .await;
            }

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
                    }
                },
            )
            .await;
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
