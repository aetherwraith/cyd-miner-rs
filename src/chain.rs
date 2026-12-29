//! Live HTTPS/HTTP chain & price feed (`mempool.space`, `blockstream.info`, `api.coinbase.com`)
//! plus lightweight outbound webhook alerts (`ntfy.sh` / Discord / custom HTTP(S)).

use crate::https::{
    BufferedStream, HttpStream, SplitTcp, alloc_tls_bufs, http_get_many, https_get_many_ip_port,
    open_tcp_with_timeout, open_tls_split, parse_http_url, read_http_head, try_alloc_vec,
};
use core::fmt::Write;
use embassy_net::Stack;
use embassy_net::tcp::TcpSocket;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use embassy_time::{Duration, Timer};
use embedded_io_async::Write as AsyncWrite;
use heapless::String;
use log::{info, warn};

#[derive(Clone, Default)]
pub struct ChainStats {
    pub block_height: u32,
    pub fast_fee_sat: u16,
    pub btc_price: u32,
}

fn parse_u32_field(s: &str, key: &str) -> Option<u32> {
    let tok = crate::net_util::json_tok(s, &[key], None)?;
    if let Some(f) = crate::parse_f64_ascii(tok)
        && f >= 0.0
    {
        if f > 0.0 && f < 1.0 {
            return Some(1);
        }
        return Some((f + 0.5).min(u32::MAX as f64) as u32);
    }
    None
}

fn parse_bch_fee_sat(s: &str) -> Option<u16> {
    let tok = crate::net_util::json_tok(s, &["feerate"], None)?;
    let rate_bch_per_kb = crate::parse_f64_ascii(tok)?;
    if rate_bch_per_kb <= 0.0 {
        return None;
    }
    let sat = (rate_bch_per_kb * 100_000.0 + 0.5).clamp(1.0, u16::MAX as f64) as u16;
    Some(sat)
}

#[allow(clippy::too_many_arguments)]
async fn gated_https_get_many_port<P: Fn() -> bool>(
    stack: Stack<'static>,
    host: &str,
    port: u16,
    hdr_host: &str,
    paths: &[&str],
    resp_buf: &mut [u8],
    is_paused: &P,
    on_resp: &mut dyn FnMut(usize, &str),
) -> bool {
    if is_paused() {
        return false;
    }
    // Resolve DNS before locking TLS_GATE, throttling Core 0 mining, or allocating 17.6 KB TLS buffers.
    let Ok(Some(ip)) =
        embassy_time::with_timeout(Duration::from_secs(5), crate::resolve_host(stack, host)).await
    else {
        warn!("TLS {}: DNS failed/timeout", host);
        return true;
    };
    if is_paused() {
        return false;
    }
    let _gate = crate::TLS_GATE.lock().await;
    if is_paused() {
        return false;
    }
    let _tls_active = crate::TlsActiveGuard::enter();
    let Some((mut tls_rx, mut tls_tx)) = alloc_tls_bufs() else {
        return false;
    };
    https_get_many_ip_port(
        stack,
        host,
        ip,
        port,
        hdr_host,
        paths,
        &mut tls_rx,
        &mut tls_tx,
        resp_buf,
        on_resp,
    )
    .await;
    true
}

#[allow(clippy::too_many_arguments)]
async fn gated_https_get_many<P: Fn() -> bool>(
    stack: Stack<'static>,
    host: &str,
    paths: &[&str],
    resp_buf: &mut [u8],
    is_paused: &P,
    on_resp: &mut dyn FnMut(usize, &str),
) -> bool {
    gated_https_get_many_port(stack, host, 443, host, paths, resp_buf, is_paused, on_resp).await
}

fn is_discord_host(host: &str) -> bool {
    let mut low: String<64> = String::new();
    for b in host.bytes().take(64) {
        let _ = low.push((b.to_ascii_lowercase()) as char);
    }
    let h = low.as_str();
    h == "discord.com"
        || h.ends_with(".discord.com")
        || h == "discordapp.com"
        || h.ends_with(".discordapp.com")
}

async fn post_webhook_stream(
    stream: &mut HttpStream<'_, '_, '_>,
    req: &[u8],
    payload: &[u8],
    title: &str,
) -> bool {
    // Coalesce headers + body into a single flush (1 TLS record / 1 TCP write).
    let wrote = stream.write_all(req).await.is_ok()
        && stream.write_all(payload).await.is_ok()
        && stream.flush().await.is_ok();
    if wrote {
        let mut bs = BufferedStream::new(stream, Duration::from_secs(4));
        if let Ok(head) = read_http_head(&mut bs, None).await {
            if head.status >= 200 && head.status < 300 {
                info!("Alert webhook '{}' -> HTTP {}", title, head.status);
                return true;
            }
            warn!("Alert webhook '{}' -> HTTP {}", title, head.status);
            return false;
        }
    }
    warn!("Alert webhook '{}' send/read failed", title);
    false
}

/// Send a lightweight webhook POST alert (`ntfy.sh`-compatible plain text or Discord JSON webhook).
/// Callers should `Box::pin(...)` this future so it never bloats permanent task `.bss`.
#[inline(never)]
pub async fn send_webhook_alert<P: Fn() -> bool>(
    stack: Stack<'static>,
    url: &str,
    title: &str,
    body: &str,
    is_paused: &P,
) -> bool {
    let Ok(u) = parse_http_url(url) else {
        warn!("Alert webhook URL invalid");
        return false;
    };
    if is_paused() {
        return false;
    }
    let Ok(Some(ip)) =
        embassy_time::with_timeout(Duration::from_secs(5), crate::resolve_host(stack, u.host)).await
    else {
        warn!("Alert webhook DNS failed for {}", u.host);
        return false;
    };
    if is_paused() {
        return false;
    }
    let Some(mut rx_buf) = try_alloc_vec(1536, 0u8) else {
        return false;
    };
    let Some(mut tx_buf) = try_alloc_vec(512, 0u8) else {
        return false;
    };

    let is_discord = is_discord_host(u.host);
    let mut payload: String<256> = String::new();
    if is_discord {
        let mut esc_title: String<64> = String::new();
        let _ = crate::write_json_escaped(&mut esc_title, title);
        let mut esc_body: String<160> = String::new();
        let _ = crate::write_json_escaped(&mut esc_body, body);
        let _ = payload.push_str("{\"content\":\"**");
        let _ = payload.push_str(&esc_title);
        let _ = payload.push_str("**\\n");
        let _ = payload.push_str(&esc_body);
        let _ = payload.push_str("\"}");
    } else {
        let _ = payload.push_str(crate::truncate_utf8(body, 256));
    }

    let hdr_host = u.header_host();
    let slash = if u.prepend_slash { "/" } else { "" };
    let mut req: String<512> = String::new();
    let ct = if is_discord {
        "application/json"
    } else {
        "text/plain; charset=utf-8"
    };
    if write!(
        req,
        "POST {}{} HTTP/1.1\r\nHost: {}\r\nUser-Agent: cyd-miner-rs/{}\r\nContent-Type: {}\r\n",
        slash,
        u.path,
        hdr_host,
        env!("CARGO_PKG_VERSION"),
        ct
    )
    .is_err()
    {
        return false;
    }
    if !is_discord {
        let mut clean_title: String<48> = String::new();
        for ch in title.chars() {
            let c = if matches!(ch, '\r' | '\n') { ' ' } else { ch };
            if clean_title.push(c).is_err() {
                break;
            }
        }
        let is_block = clean_title.contains("BLOCK") || clean_title.contains("Block");
        let is_warn = clean_title.contains("Thermal")
            || clean_title.contains("Stall")
            || clean_title.contains("Disconnect")
            || clean_title.contains("Storm")
            || clean_title.contains("Failover");
        let is_test = clean_title.contains("Test");
        if write!(req, "Title: {}\r\n", clean_title).is_err() {
            return false;
        }
        if is_block {
            if req.push_str("Priority: urgent\r\nTags: trophy,rotating_light\r\n").is_err() {
                return false;
            }
        } else if is_warn {
            if req.push_str("Priority: high\r\nTags: warning\r\n").is_err() {
                return false;
            }
        } else if is_test
            && req
                .push_str("Priority: default\r\nTags: white_check_mark\r\n")
                .is_err()
        {
            return false;
        }
    }
    if write!(
        req,
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    )
    .is_err()
    {
        return false;
    }

    // Connect TCP BEFORE locking TLS_GATE so a down/firewalled webhook never blocks OTA/mining for 4 s.
    let mut sock = TcpSocket::new(stack, &mut rx_buf, &mut tx_buf);
    if open_tcp_with_timeout(&mut sock, ip, u.port, 4, if u.is_tls { 8 } else { 6 })
        .await
        .is_err()
    {
        warn!("Alert webhook connect failed ({})", u.host);
        return false;
    }

    if u.is_tls {
        let _gate = crate::TLS_GATE.lock().await;
        if is_paused() {
            return false;
        }
        let _tls_active = crate::TlsActiveGuard::enter();
        let Some((mut tls_rx, mut tls_tx)) = alloc_tls_bufs() else {
            return false;
        };
        let (rx_raw, tx_raw) = sock.split();
        let rx_cell = core::cell::RefCell::new(rx_raw);
        let tx_cell = core::cell::RefCell::new(tx_raw);
        let Ok(mut tls) =
            open_tls_split(SplitTcp::new(&rx_cell, &tx_cell), u.host, &mut tls_rx, &mut tls_tx, 6)
                .await
        else {
            warn!("Alert webhook TLS failed ({})", u.host);
            return false;
        };
        let mut stream = HttpStream::Tls(&mut tls);
        post_webhook_stream(&mut stream, req.as_bytes(), payload.as_bytes(), title).await
    } else {
        let mut stream = HttpStream::Tcp(&mut sock);
        post_webhook_stream(&mut stream, req.as_bytes(), payload.as_bytes(), title).await
    }
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
async fn poll_chain_once<P: Fn() -> bool>(
    stack: Stack<'static>,
    coin: &str,
    coin_upper: &str,
    cur_upper: &str,
    chain_url: &str,
    local_only: bool,
    stats: &mut ChainStats,
    is_paused: &P,
) -> Option<bool> {
    if is_paused() {
        return Some(false);
    }
    let mut resp_buf = [0u8; 1024];
    let mut round_ok = false;
    let mut got_h = false;
    let mut got_fee = false;

    // Optional self-hosted HTTP or HTTPS mempool/esplora endpoint override (Umbrel/Start9/LAN proxy).
    if coin != "bch"
        && !chain_url.is_empty()
        && let Ok(u) = parse_http_url(chain_url)
    {
        let raw_base = u.path.split('?').next().unwrap_or("").trim_end_matches('/');
        let base = raw_base.strip_suffix("/api").unwrap_or(raw_base);
        let mut p_h: String<96> = String::new();
        let mut p_f: String<96> = String::new();
        let mut p_e: String<96> = String::new();
        if write!(p_h, "{}/api/blocks/tip/height", base).is_ok()
            && write!(p_f, "{}/api/v1/fees/recommended", base).is_ok()
            && write!(p_e, "{}/api/fee-estimates", base).is_ok()
        {
            let hdr_host = u.header_host();
            let mut handle_custom = |idx: usize, body: &str| {
                if idx == 0 {
                    if let Ok(h) = body.trim_ascii().parse::<u32>() {
                        stats.block_height = h;
                        got_h = true;
                        round_ok = true;
                    }
                } else if let Some(f) = parse_u32_field(body, "fastestFee")
                    .or_else(|| parse_u32_field(body, "1"))
                {
                    stats.fast_fee_sat = f.min(u16::MAX as u32) as u16;
                    got_fee = true;
                }
            };
            if u.is_tls {
                let _ = gated_https_get_many_port(
                    stack,
                    u.host,
                    u.port,
                    hdr_host,
                    &[p_h.as_str(), p_f.as_str()],
                    &mut resp_buf,
                    is_paused,
                    &mut handle_custom,
                )
                .await;
            } else {
                http_get_many(
                    stack,
                    u.host,
                    u.port,
                    hdr_host,
                    &[p_h.as_str(), p_f.as_str()],
                    &mut resp_buf,
                    &mut handle_custom,
                )
                .await;
            }
            if got_h && !got_fee {
                let mut handle_esplora = |_: usize, body: &str| {
                    if let Some(f) = parse_u32_field(body, "1") {
                        stats.fast_fee_sat = f.min(u16::MAX as u32) as u16;
                        got_fee = true;
                    }
                };
                if u.is_tls {
                    let _ = gated_https_get_many_port(
                        stack,
                        u.host,
                        u.port,
                        hdr_host,
                        &[p_e.as_str()],
                        &mut resp_buf,
                        is_paused,
                        &mut handle_esplora,
                    )
                    .await;
                } else {
                    http_get_many(
                        stack,
                        u.host,
                        u.port,
                        hdr_host,
                        &[p_e.as_str()],
                        &mut resp_buf,
                        &mut handle_esplora,
                    )
                    .await;
                }
            }
        }
    }

    if local_only {
        return Some(round_ok);
    }

    let mut alloc_ok = true;
    if coin == "bch" {
        alloc_ok &= gated_https_get_many(
            stack,
            "api.bitcore.io",
            &["/api/BCH/mainnet/block/tip", "/api/BCH/mainnet/fee/2"],
            &mut resp_buf,
            is_paused,
            &mut |idx, body| {
                if idx == 0 {
                    if let Some(h) = parse_u32_field(body, "height") {
                        stats.block_height = h;
                        round_ok = true;
                    }
                } else if let Some(fee) = parse_bch_fee_sat(body) {
                    stats.fast_fee_sat = fee;
                }
            },
        )
        .await;
    } else if !got_h || !got_fee {
        let bs_paths: &[&str] = match (got_h, got_fee) {
            (false, false) => &["/api/blocks/tip/height", "/api/fee-estimates"],
            (false, true) => &["/api/blocks/tip/height"],
            (true, false) => &["/api/fee-estimates"],
            (true, true) => &[],
        };
        alloc_ok &= gated_https_get_many(
            stack,
            "blockstream.info",
            bs_paths,
            &mut resp_buf,
            is_paused,
            &mut |idx, body| {
                if bs_paths[idx].ends_with("height") {
                    if let Ok(h) = body.trim_ascii().parse::<u32>() {
                        stats.block_height = h;
                        got_h = true;
                        round_ok = true;
                    }
                } else if let Some(f) = parse_u32_field(body, "1") {
                    stats.fast_fee_sat = f.min(u16::MAX as u32) as u16;
                    got_fee = true;
                }
            },
        )
        .await;
        if alloc_ok && (!got_h || !got_fee) && !is_paused() {
            let mempool_paths: &[&str] = match (got_h, got_fee) {
                (false, false) => &["/api/blocks/tip/height", "/api/v1/fees/recommended"],
                (false, true) => &["/api/blocks/tip/height"],
                (true, false) => &["/api/v1/fees/recommended"],
                (true, true) => &[],
            };
            alloc_ok &= gated_https_get_many(
                stack,
                "mempool.space",
                mempool_paths,
                &mut resp_buf,
                is_paused,
                &mut |idx, body| {
                    let path = mempool_paths[idx];
                    if path.ends_with("height") {
                        if let Ok(h) = body.trim_ascii().parse::<u32>() {
                            stats.block_height = h;
                            round_ok = true;
                        }
                    } else if let Some(f) = parse_u32_field(body, "fastestFee") {
                        stats.fast_fee_sat = f.min(u16::MAX as u32) as u16;
                    }
                },
            )
            .await;
        }
    }

    let mut got_price = false;
    if alloc_ok && !is_paused() {
        let mut path: String<48> = String::new();
        let _ = write!(path, "/v2/prices/{}-{}/spot", coin_upper, cur_upper);
        alloc_ok &= gated_https_get_many(
            stack,
            "api.coinbase.com",
            &[&path],
            &mut resp_buf,
            is_paused,
            &mut |_, body| {
                if let Some(p) = parse_u32_field(body, "amount") {
                    stats.btc_price = p;
                    got_price = true;
                    round_ok = true;
                }
            },
        )
        .await;
    }
    if alloc_ok && !got_price && !is_paused() {
        let cg_id = if coin == "bch" { "bitcoin-cash" } else { "bitcoin" };
        let cg_cur = if cur_upper == "USD" {
            "usd"
        } else if cur_upper == "EUR" {
            "eur"
        } else {
            "gbp"
        };
        let mut cg_path: String<96> = String::new();
        let _ = write!(
            cg_path,
            "/api/v3/simple/price?ids={}&vs_currencies={}",
            cg_id, cg_cur
        );
        alloc_ok &= gated_https_get_many(
            stack,
            "api.coingecko.com",
            &[&cg_path],
            &mut resp_buf,
            is_paused,
            &mut |_, body| {
                if let Some(p) = parse_u32_field(body, cg_cur) {
                    stats.btc_price = p;
                    round_ok = true;
                }
            },
        )
        .await;
    }

    if !alloc_ok && !round_ok {
        None
    } else {
        Some(round_ok)
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run_chain_task<F, C, U, L, A, W, R, P, G>(
    stack: Stack<'static>,
    get_currency: F,
    get_coin: C,
    get_chain_url: U,
    get_local_only: L,
    get_alert_url: A,
    mut pop_alert: W,
    mut requeue_alert: R,
    alert_sig: &'static Signal<CriticalSectionRawMutex, ()>,
    is_paused: P,
    mut on_update: G,
) -> !
where
    F: Fn() -> String<8>,
    C: Fn() -> &'static str,
    U: Fn() -> String<96>,
    L: Fn() -> bool,
    A: Fn() -> String<160>,
    W: FnMut() -> Option<(String<32>, String<96>)>,
    R: FnMut(String<32>, String<96>),
    P: Fn() -> bool,
    G: FnMut(ChainStats),
{
    let mut stats = ChainStats::default();
    let mut last_cur = get_currency();
    let mut last_coin = get_coin();
    let mut fail_streak: u8 = 0;
    let mut boot_staggered = false;

    async fn drain_alerts<
        A: Fn() -> String<160>,
        W: FnMut() -> Option<(String<32>, String<96>)>,
        R: FnMut(String<32>, String<96>),
        P: Fn() -> bool,
    >(
        stack: Stack<'static>,
        get_alert_url: &A,
        pop_alert: &mut W,
        requeue_alert: &mut R,
        is_paused: &P,
    ) {
        while !is_paused() && stack.is_link_up() {
            let Some((title, body)) = pop_alert() else {
                break;
            };
            let url = get_alert_url();
            if !url.is_empty() {
                let mut sent = alloc::boxed::Box::pin(send_webhook_alert(
                    stack,
                    url.as_str(),
                    title.as_str(),
                    body.as_str(),
                    is_paused,
                ))
                .await;
                if !sent && !is_paused() && stack.is_link_up() {
                    // Single delayed retry for transient WAN blips (e.g. during pool failover)
                    Timer::after(Duration::from_secs(3)).await;
                    if !is_paused() && stack.is_link_up() {
                        sent = alloc::boxed::Box::pin(send_webhook_alert(
                            stack,
                            url.as_str(),
                            title.as_str(),
                            body.as_str(),
                            is_paused,
                        ))
                        .await;
                    }
                }
                if !sent && (is_paused() || !stack.is_link_up()) {
                    // Preserve critical alerts (e.g. BLOCK FOUND!) interrupted by OTA or link drop.
                    requeue_alert(title, body);
                    break;
                }
            }
        }
    }

    loop {
        if !stack.is_link_up() || is_paused() {
            Timer::after(Duration::from_secs(3)).await;
            continue;
        }
        stack.wait_config_up().await;
        if !boot_staggered {
            boot_staggered = true;
            // Stagger first TLS poll by 4s so Wi-Fi/Stratum/mDNS/MQTT finish initial handshake before TLS peak.
            Timer::after(Duration::from_secs(4)).await;
            continue;
        }
        drain_alerts(stack, &get_alert_url, &mut pop_alert, &mut requeue_alert, &is_paused).await;

        let cur = get_currency();
        let coin = get_coin();
        let chain_url = get_chain_url();
        let local_only = get_local_only();
        if local_only && (chain_url.is_empty() || coin == "bch") {
            let _ = embassy_futures::select::select(
                Timer::after(Duration::from_secs(5)),
                alert_sig.wait(),
            )
            .await;
            continue;
        }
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

        // Box::pin keeps poll_chain_once's ~5 KB future off permanent chain_task .bss during 120s sleeps.
        let round_ok = match alloc::boxed::Box::pin(poll_chain_once(
            stack,
            coin,
            coin_upper,
            cur_upper,
            chain_url.as_str(),
            local_only,
            &mut stats,
            &is_paused,
        ))
        .await
        {
            Some(ok) => ok,
            None => {
                if !is_paused() {
                    warn!("TLS chain: low heap, skipping poll");
                    let _ = embassy_futures::select::select(
                        Timer::after(Duration::from_secs(10)),
                        alert_sig.wait(),
                    )
                    .await;
                }
                continue;
            }
        };

        if !get_currency().as_str().eq_ignore_ascii_case(cur.as_str()) || get_coin() != coin {
            continue;
        }
        let total_secs = if round_ok && (stats.block_height > 0 || stats.btc_price > 0) {
            fail_streak = 0;
            info!(
                "Chain stats ({}): height={} fee={} sat/vB price={}",
                coin_upper, stats.block_height, stats.fast_fee_sat, stats.btc_price
            );
            on_update(stats.clone());
            if stats.block_height > 0 && (stats.btc_price > 0 || local_only) { 120 } else { 30 }
        } else {
            fail_streak = fail_streak.saturating_add(1);
            match fail_streak {
                1 => 10,
                2 => 20,
                3 => 60,
                _ => 120,
            }
        };
        let deadline = embassy_time::Instant::now() + Duration::from_secs(total_secs);
        loop {
            drain_alerts(stack, &get_alert_url, &mut pop_alert, &mut requeue_alert, &is_paused).await;
            let now = embassy_time::Instant::now();
            if now >= deadline {
                break;
            }
            let step = (deadline - now).min(Duration::from_secs(5));
            let _ = embassy_futures::select::select(Timer::after(step), alert_sig.wait()).await;
            let now_cur = get_currency();
            let now_coin = get_coin();
            if !now_cur.as_str().eq_ignore_ascii_case(last_cur.as_str()) || now_coin != last_coin {
                fail_streak = 0;
                break;
            }
        }
    }
}
