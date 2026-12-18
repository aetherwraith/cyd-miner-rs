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
    while total < out.len() {
        match embassy_time::with_timeout(Duration::from_secs(4), tls.read(&mut out[total..])).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => {
                total += n;
                if !close_on_eof {
                    if target_end.is_none() {
                        if let Some(hdr_end) = crate::find_http_header_end(&out[..total]) {
                            let hdr = core::str::from_utf8(&out[..hdr_end]).unwrap_or("");
                            for line in hdr.lines() {
                                if line.len() > 15 && line[..15].eq_ignore_ascii_case("content-length:") {
                                    if let Ok(cl) = line[15..].trim().parse::<usize>() {
                                        target_end = Some(hdr_end + cl);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(end) = target_end {
                        if total >= end {
                            break;
                        }
                    }
                }
            }
        }
    }
    if total == 0 { None } else { Some(total) }
}

async fn https_get_two(
    stack: Stack<'static>,
    host: &str,
    path1: &str,
    path2: &str,
    tls_rx: &mut [u8],
    tls_tx: &mut [u8],
    out1: &mut [u8],
    out2: &mut [u8],
) -> (Option<usize>, Option<usize>) {
    let addrs = match stack.dns_query(host, DnsQueryType::A).await {
        Ok(a) if !a.is_empty() => a,
        _ => {
            warn!("TLS {}: DNS failed", host);
            return (None, None);
        }
    };
    let ip = addrs[0];

    let mut rx_buf = [0u8; 2048];
    let mut tx_buf = [0u8; 1024];
    let mut sock = TcpSocket::new(stack, &mut rx_buf, &mut tx_buf);
    sock.set_timeout(Some(Duration::from_secs(10)));
    if sock.connect((ip, 443)).await.is_err() {
        warn!("TLS {}: TCP connect failed", host);
        return (None, None);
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
        return (None, None);
    }

    let mut req: String<192> = String::new();
    let _ = write!(
        req,
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: cyd-miner-rs/0.5\r\nConnection: keep-alive\r\n\r\n",
        path1, host
    );
    if tls.write_all(req.as_bytes()).await.is_err() {
        return (None, None);
    }
    let _ = tls.flush().await;
    let n1 = read_http_response(&mut tls, out1, false).await;

    req.clear();
    let _ = write!(
        req,
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: cyd-miner-rs/0.5\r\nConnection: close\r\n\r\n",
        path2, host
    );
    if tls.write_all(req.as_bytes()).await.is_err() {
        return (n1, None);
    }
    let _ = tls.flush().await;
    let n2 = read_http_response(&mut tls, out2, true).await;
    (n1, n2)
}

async fn https_get(
    stack: Stack<'static>,
    host: &str,
    path: &str,
    tls_rx: &mut [u8],
    tls_tx: &mut [u8],
    out: &mut [u8],
) -> Option<usize> {
    let addrs = match stack.dns_query(host, DnsQueryType::A).await {
        Ok(a) if !a.is_empty() => a,
        _ => {
            warn!("TLS {}: DNS failed", host);
            return None;
        }
    };
    let ip = addrs[0];

    let mut rx_buf = [0u8; 2048];
    let mut tx_buf = [0u8; 1024];
    let mut sock = TcpSocket::new(stack, &mut rx_buf, &mut tx_buf);
    sock.set_timeout(Some(Duration::from_secs(10)));
    if sock.connect((ip, 443)).await.is_err() {
        warn!("TLS {}: TCP connect failed", host);
        return None;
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
        return None;
    }

    let mut req: String<192> = String::new();
    let _ = write!(
        req,
        "GET {} HTTP/1.0\r\nHost: {}\r\nUser-Agent: cyd-miner-rs/0.4\r\nConnection: close\r\n\r\n",
        path, host
    );
    if tls.write_all(req.as_bytes()).await.is_err() {
        return None;
    }
    let _ = tls.flush().await;

    let mut total = 0usize;
    while total < out.len() {
        match embassy_time::with_timeout(Duration::from_secs(4), tls.read(&mut out[total..])).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => total += n,
        }
    }
    if total == 0 {
        return None;
    }
    Some(total)
}

fn extract_body(raw: &[u8]) -> Option<&str> {
    let pos = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let hdr = core::str::from_utf8(&raw[..pos]).ok()?;
    let status_line = hdr.lines().next()?;
    if !status_line.contains(" 200 ") {
        return None;
    }
    core::str::from_utf8(&raw[pos + 4..]).ok()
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

pub async fn run_chain_task<F, G>(stack: Stack<'static>, get_currency: F, mut on_update: G) -> !
where
    F: Fn() -> String<8>,
    G: FnMut(ChainStats),
{
    let mut tls_rx = vec![0u8; 16384];
    let mut tls_tx = vec![0u8; 2048];
    let mut resp_buf = [0u8; 2048];
    let mut resp_buf2 = [0u8; 2048];
    let mut stats = ChainStats::default();

    loop {
        if !stack.is_link_up() {
            Timer::after(Duration::from_secs(3)).await;
            continue;
        }
        stack.wait_config_up().await;

        let (n_h, n_f) = https_get_two(
            stack,
            "blockstream.info",
            "/api/blocks/tip/height",
            "/api/fee-estimates",
            &mut tls_rx,
            &mut tls_tx,
            &mut resp_buf,
            &mut resp_buf2,
        )
        .await;
        if let Some(n) = n_h {
            if let Some(body) = extract_body(&resp_buf[..n]) {
                if let Ok(h) = body.trim().parse::<u32>() {
                    stats.block_height = h;
                }
            }
        }
        if let Some(n) = n_f {
            if let Some(body) = extract_body(&resp_buf2[..n]) {
                if let Some(f) = parse_u32_field(body, "\"1\"") {
                    stats.fast_fee_sat = f.min(u16::MAX as u32) as u16;
                }
            }
        }

        let cur = get_currency();
        let mut path: String<48> = String::new();
        let cur_upper = match cur.as_str() {
            "usd" | "USD" => "USD",
            "eur" | "EUR" => "EUR",
            _ => "GBP",
        };
        let _ = write!(path, "/v2/prices/BTC-{}/spot", cur_upper);
        if let Some(n) = https_get(
            stack,
            "api.coinbase.com",
            &path,
            &mut tls_rx,
            &mut tls_tx,
            &mut resp_buf,
        )
        .await
        {
            if let Some(body) = extract_body(&resp_buf[..n]) {
                if let Some(p) = parse_u32_field(body, "\"amount\"") {
                    stats.btc_price = p;
                }
            }
        }

        if stats.block_height > 0 || stats.btc_price > 0 {
            info!(
                "Chain stats: height={} fee={} sat/vB BTC={}",
                stats.block_height, stats.fast_fee_sat, stats.btc_price
            );
            on_update(stats.clone());
            Timer::after(Duration::from_secs(120)).await;
        } else {
            Timer::after(Duration::from_secs(10)).await;
        }
    }
}
