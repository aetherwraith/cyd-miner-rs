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

pub fn try_alloc_vec(len: usize, fill: u8) -> Option<Vec<u8>> {
    let mut v = Vec::new();
    if v.try_reserve_exact(len).is_err() {
        return None;
    }
    v.resize(len, fill);
    Some(v)
}

pub fn alloc_tls_bufs() -> Option<(Vec<u8>, Vec<u8>)> {
    let rx = try_alloc_vec(crate::TLS_RX_BUF_LEN, 0)?;
    let tx = try_alloc_vec(crate::TLS_TX_BUF_LEN, 0)?;
    Some((rx, tx))
}

struct BufReader<'a, 'b> {
    tls: &'a mut TlsConnection<'b, TcpSocket<'b>, Aes128GcmSha256>,
    rx: [u8; 128],
    rx_pos: usize,
    rx_len: usize,
}

impl<'a, 'b> BufReader<'a, 'b> {
    async fn read_byte(&mut self) -> Option<u8> {
        if self.rx_pos >= self.rx_len {
            self.rx_pos = 0;
            self.rx_len = match embassy_time::with_timeout(
                Duration::from_secs(4),
                self.tls.read(&mut self.rx),
            )
            .await
            {
                Ok(Ok(n)) if n > 0 => n,
                _ => return None,
            };
        }
        let b = self.rx[self.rx_pos];
        self.rx_pos += 1;
        Some(b)
    }
}

#[derive(Clone, Default)]
pub struct ChainStats {
    pub block_height: u32,
    pub fast_fee_sat: u16,
    pub btc_price: u32,
}

async fn read_http_response<'b>(
    tls: &mut TlsConnection<'b, TcpSocket<'b>, Aes128GcmSha256>,
    body_out: &mut [u8],
) -> Option<usize> {
    let mut br = BufReader {
        tls,
        rx: [0u8; 128],
        rx_pos: 0,
        rx_len: 0,
    };
    let mut line: [u8; 160] = [0u8; 160];
    let mut line_idx = 0usize;
    let mut status: u16 = 0;
    let mut cl: Option<usize> = None;
    let mut chunked = false;
    let mut hdr_line_count = 0u16;

    // Stream headers line-by-line so arbitrary CDN headers never overflow a fixed buffer.
    loop {
        let b = br.read_byte().await?;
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

    let mut written = 0usize;
    if chunked {
        // Stream chunked response directly into `body_out` without a staging `.bss` buffer.
        let mut sz_line = [0u8; 24];
        loop {
            let mut slen = 0usize;
            loop {
                let b = br.read_byte().await?;
                if b == b'\r' {
                    continue;
                }
                if b == b'\n' {
                    if slen == 0 {
                        continue;
                    }
                    break;
                }
                if slen < sz_line.len() {
                    sz_line[slen] = b;
                    slen += 1;
                }
            }
            let hex = core::str::from_utf8(&sz_line[..slen])
                .ok()?
                .split(';')
                .next()?
                .trim();
            let sz = usize::from_str_radix(hex, 16).ok()?;
            if sz == 0 {
                // Drain optional chunked trailers up to blank line so keep-alive stays synced.
                let mut tlen = 0usize;
                loop {
                    let Some(b) = br.read_byte().await else {
                        return Some(written);
                    };
                    if b == b'\r' {
                        continue;
                    }
                    if b == b'\n' {
                        if tlen == 0 {
                            return Some(written);
                        }
                        tlen = 0;
                    } else {
                        tlen += 1;
                    }
                }
            }
            let mut rem = sz;
            while rem > 0 {
                if br.rx_pos < br.rx_len {
                    let avail = (br.rx_len - br.rx_pos).min(rem);
                    let space = body_out.len().saturating_sub(written);
                    let copy_n = avail.min(space);
                    if copy_n > 0 {
                        body_out[written..written + copy_n]
                            .copy_from_slice(&br.rx[br.rx_pos..br.rx_pos + copy_n]);
                        written += copy_n;
                    }
                    br.rx_pos += avail;
                    rem -= avail;
                } else {
                    br.rx_pos = 0;
                    br.rx_len = match embassy_time::with_timeout(
                        Duration::from_secs(4),
                        br.tls.read(&mut br.rx),
                    )
                    .await
                    {
                        Ok(Ok(n)) if n > 0 => n,
                        _ => return None,
                    };
                }
            }
            // Consume trailing `\r\n` after chunk data
            let b1 = br.read_byte().await?;
            if b1 == b'\r' {
                if br.read_byte().await? != b'\n' {
                    return None;
                }
            } else if b1 != b'\n' {
                return None;
            }
        }
    } else {
        let target = cl.unwrap_or(body_out.len()).min(body_out.len());
        while br.rx_pos < br.rx_len && written < target {
            body_out[written] = br.rx[br.rx_pos];
            br.rx_pos += 1;
            written += 1;
        }
        while written < target {
            match embassy_time::with_timeout(
                Duration::from_secs(4),
                br.tls.read(&mut body_out[written..target]),
            )
            .await
            {
                Ok(Ok(n)) if n > 0 => written += n,
                _ => break,
            }
        }
        if let Some(expected) = cl {
            if written < expected.min(body_out.len()) {
                return None;
            }
            let mut rem = expected.saturating_sub(written);
            while rem > 0 {
                if br.rx_pos < br.rx_len {
                    let take = (br.rx_len - br.rx_pos).min(rem);
                    br.rx_pos += take;
                    rem -= take;
                } else {
                    let take = rem.min(br.rx.len());
                    match embassy_time::with_timeout(
                        Duration::from_secs(2),
                        br.tls.read(&mut br.rx[..take]),
                    )
                    .await
                    {
                        Ok(Ok(n)) if n > 0 => rem -= n,
                        _ => return None,
                    }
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
    let Ok(Some(embassy_net::IpAddress::Ipv4(ip))) =
        embassy_time::with_timeout(Duration::from_secs(5), crate::resolve_host(stack, host)).await
    else {
        warn!("TLS {}: DNS failed/timeout", host);
        return;
    };

    let mut rx_buf = [0u8; 2048];
    let mut tx_buf = [0u8; 512];
    let mut sock = TcpSocket::new(stack, &mut rx_buf, &mut tx_buf);
    sock.set_timeout(Some(Duration::from_secs(8)));
    if embassy_time::with_timeout(Duration::from_secs(8), sock.connect((ip, 443)))
        .await
        .is_err_and(|_| true)
    {
        warn!("TLS {}: TCP connect failed", host);
        return;
    }

    let cfg = TlsConfig::new().with_server_name(host);
    let mut tls: TlsConnection<'_, TcpSocket<'_>, Aes128GcmSha256> =
        TlsConnection::new(sock, tls_rx, tls_tx);
    let mut rng = HalRng(Rng::new());

    match embassy_time::with_timeout(
        Duration::from_secs(8),
        tls.open(TlsContext::new(
            &cfg,
            UnsecureProvider::new::<Aes128GcmSha256>(&mut rng),
        )),
    )
    .await
    {
        Ok(Ok(())) => {}
        _ => {
            warn!("TLS {}: handshake failed", host);
            return;
        }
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

        let mut round_ok = false;
        {
            let _gate = crate::TLS_GATE.lock().await;
            let Some((mut tls_rx, mut tls_tx)) = (!is_paused()).then(alloc_tls_bufs).flatten() else {
                if !is_paused() {
                    warn!("TLS chain: low heap, skipping poll");
                    Timer::after(Duration::from_secs(10)).await;
                }
                continue;
            };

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
                                round_ok = true;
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
                                round_ok = true;
                            }
                        } else if let Some(f) = parse_u32_field(body, "\"1\"") {
                            stats.fast_fee_sat = f.min(u16::MAX as u32) as u16;
                            got_fee = true;
                        }
                    },
                )
                .await;
                if (!got_h || !got_fee) && !is_paused() {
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
                                    round_ok = true;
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
            if !is_paused() {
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
                            round_ok = true;
                        }
                    },
                )
                .await;
            }
            if !got_price && !is_paused() {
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
                            round_ok = true;
                        }
                    },
                )
                .await;
            }
        }

        if !get_currency().as_str().eq_ignore_ascii_case(cur.as_str()) || get_coin() != coin {
            continue;
        }
        if round_ok && (stats.block_height > 0 || stats.btc_price > 0) {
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
