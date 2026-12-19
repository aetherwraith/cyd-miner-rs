//! Live HTTPS chain & price feed (`mempool.space`, `blockstream.info`, `api.coinbase.com`).

use crate::https::{alloc_tls_bufs, https_get_many};
use core::fmt::Write;
use embassy_net::Stack;
use embassy_time::{Duration, Timer};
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
async fn gated_https_get_many<P: Fn() -> bool>(
    stack: Stack<'static>,
    host: &str,
    paths: &[&str],
    tls_rx: &mut [u8],
    tls_tx: &mut [u8],
    resp_buf: &mut [u8],
    is_paused: &P,
    on_resp: &mut dyn FnMut(usize, &str),
) {
    if is_paused() {
        return;
    }
    let _gate = crate::TLS_GATE.lock().await;
    if is_paused() {
        return;
    }
    let _tls_active = crate::TlsActiveGuard::enter();
    https_get_many(stack, host, paths, tls_rx, tls_tx, resp_buf, on_resp).await;
}

#[inline(never)]
async fn poll_chain_once<P: Fn() -> bool>(
    stack: Stack<'static>,
    coin: &str,
    coin_upper: &str,
    cur_upper: &str,
    stats: &mut ChainStats,
    is_paused: &P,
) -> Option<bool> {
    if is_paused() {
        return Some(false);
    }
    // Allocate TLS buffers once while checking TLS_GATE per-host so OTA/QNH/WiFi scan never starve.
    let (mut tls_rx, mut tls_tx) = {
        let _gate = crate::TLS_GATE.lock().await;
        if is_paused() {
            return Some(false);
        }
        alloc_tls_bufs()?
    };
    let mut resp_buf = [0u8; 1024];
    let mut round_ok = false;

    if coin == "bch" {
        gated_https_get_many(
            stack,
            "api.bitcore.io",
            &["/api/BCH/mainnet/block/tip", "/api/BCH/mainnet/fee/2"],
            &mut tls_rx,
            &mut tls_tx,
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
    } else {
        let mut got_h = false;
        let mut got_fee = false;
        gated_https_get_many(
            stack,
            "blockstream.info",
            &["/api/blocks/tip/height", "/api/fee-estimates"],
            &mut tls_rx,
            &mut tls_tx,
            &mut resp_buf,
            is_paused,
            &mut |idx, body| {
                if idx == 0 {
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
        if (!got_h || !got_fee) && !is_paused() {
            let mempool_paths: &[&str] = match (got_h, got_fee) {
                (false, false) => &["/api/blocks/tip/height", "/api/v1/fees/recommended"],
                (false, true) => &["/api/blocks/tip/height"],
                (true, false) => &["/api/v1/fees/recommended"],
                (true, true) => &[],
            };
            gated_https_get_many(
                stack,
                "mempool.space",
                mempool_paths,
                &mut tls_rx,
                &mut tls_tx,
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
    if !is_paused() {
        let mut path: String<48> = String::new();
        let _ = write!(path, "/v2/prices/{}-{}/spot", coin_upper, cur_upper);
        gated_https_get_many(
            stack,
            "api.coinbase.com",
            &[&path],
            &mut tls_rx,
            &mut tls_tx,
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
        let _ = write!(
            cg_path,
            "/api/v3/simple/price?ids={}&vs_currencies={}",
            cg_id, cg_cur
        );
        gated_https_get_many(
            stack,
            "api.coingecko.com",
            &[&cg_path],
            &mut tls_rx,
            &mut tls_tx,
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

    Some(round_ok)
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
    let mut stats = ChainStats::default();
    let mut last_cur = get_currency();
    let mut last_coin = get_coin();
    let mut fail_streak: u8 = 0;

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

        // Box::pin keeps poll_chain_once's ~5 KB future off permanent chain_task .bss during 120s sleeps.
        let round_ok = match alloc::boxed::Box::pin(poll_chain_once(
            stack,
            coin,
            coin_upper,
            cur_upper,
            &mut stats,
            &is_paused,
        ))
        .await
        {
            Some(ok) => ok,
            None => {
                if !is_paused() {
                    warn!("TLS chain: low heap, skipping poll");
                    Timer::after(Duration::from_secs(10)).await;
                }
                continue;
            }
        };

        if !get_currency().as_str().eq_ignore_ascii_case(cur.as_str()) || get_coin() != coin {
            continue;
        }
        if round_ok && (stats.block_height > 0 || stats.btc_price > 0) {
            fail_streak = 0;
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
            fail_streak = fail_streak.saturating_add(1);
            let wait_s = match fail_streak {
                1 => 10,
                2 => 20,
                3 => 60,
                _ => 120,
            };
            for _ in 0..(wait_s / 2) {
                Timer::after(Duration::from_secs(2)).await;
                let now_cur = get_currency();
                let now_coin = get_coin();
                if !now_cur.as_str().eq_ignore_ascii_case(last_cur.as_str())
                    || now_coin != last_coin
                {
                    fail_streak = 0;
                    break;
                }
            }
        }
    }
}
