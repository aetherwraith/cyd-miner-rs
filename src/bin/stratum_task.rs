use core::fmt::Write;
use core::sync::atomic::Ordering;
use cyd_miner_rs::https::{TransportRx, TransportTx};
use cyd_miner_rs::logs::record_incident;
use cyd_miner_rs::sha256_miner::abort_hw_mining;
use cyd_miner_rs::stratum::{
    PreparedWork, StratumEvent, StratumJob, StratumLineDecoder, SubscribeInfo, build_header,
    compact_nbits_to_diff, format_authorize, format_configure, format_extranonce_subscribe,
    format_pong, format_submit, format_subscribe, format_suggest_difficulty, format_version_reply,
    parse_stratum_host,
};
use cyd_miner_rs::web::NotableShare;
use embassy_net::Stack;
use embassy_net::tcp::TcpSocket;
use embassy_time::{Duration, Instant, Timer};
use esp_hal::rng::Rng;
use heapless::String;
use log::{info, warn};

use crate::state::*;

#[allow(clippy::large_stack_frames)]
fn publish_stratum_job(
    job: &StratumJob,
    sub: &SubscribeInfo,
    en2_counter: &mut u32,
    version_mask: u32,
    pool_diff: f64,
    clear_stale: bool,
) {
    let en2_val = *en2_counter;
    *en2_counter = en2_val.wrapping_add(1);
    let mut en2 = [0u8; 8];
    let len = sub.extranonce2_size.min(8);
    let raw = en2_val.to_le_bytes();
    let copy_n = len.min(4);
    en2[..copy_n].copy_from_slice(&raw[..copy_n]);
    let mut en2_hex: String<16> = String::new();
    for byte in &en2[..len] {
        let _ = write!(en2_hex, "{:02x}", byte);
    }
    let nbits = job.nbits;
    let ndiff = compact_nbits_to_diff(&nbits);
    let (hdr, vbits) = build_header(job, &sub.extranonce1, &en2[..len], version_mask, en2_val);
    let work = PreparedWork {
        job_id: job.job_id.clone(),
        ntime_hex: job.ntime_hex.clone(),
        extranonce2_hex: en2_hex,
        header: hdr,
        nbits,
        pool_diff,
        version_bits: vbits,
        version_mask,
    };
    NET_DIFF.set(ndiff);
    critical_section::with(|cs| {
        if clear_stale && job.clean_jobs {
            let mut q = SHARE_QUEUE.borrow(cs).borrow_mut();
            if !q.is_empty() {
                SHARES_STALE.set(SHARES_STALE.get().saturating_add(q.len() as u32));
                q.clear();
            }
        }
        *CURRENT_WORK.borrow(cs).borrow_mut() = Some(work);
    });
    ROLL_EN2_REQ.store(false, Ordering::Release);
    LAST_JOB_UPTIME_S.set(Instant::now().as_secs() as u32);
    JOBS_RECV.inc();
    WORK_GEN.fetch_add(1, Ordering::Release);
    abort_hw_mining();
}

/// Non-disruptive 2.5s TCP probe to test primary pool reachability without dropping an active backup session.
#[inline(never)]
async fn probe_primary_reachable(stack: Stack<'static>, host: String<64>, port: u16) -> bool {
    if OTA_ACTIVE.load(Ordering::Acquire) {
        return false;
    }
    let (dial_host, _) = parse_stratum_host(host.as_str());
    let Ok(Some(ip)) = embassy_time::with_timeout(
        Duration::from_millis(2500),
        cyd_miner_rs::resolve_host(stack, dial_host),
    )
    .await
    else {
        return false;
    };
    if OTA_ACTIVE.load(Ordering::Acquire) {
        return false;
    }
    let mut rx = [0u8; 64];
    let mut tx = [0u8; 64];
    let mut sock = TcpSocket::new(stack, &mut rx, &mut tx);
    sock.set_timeout(Some(Duration::from_millis(2500)));
    if matches!(
        embassy_futures::select::select(
            OTA_PAUSE_STRATUM.wait(),
            embassy_time::with_timeout(Duration::from_millis(2500), sock.connect((ip, port))),
        )
        .await,
        embassy_futures::select::Either::Second(Ok(Ok(())))
    ) {
        sock.abort();
        true
    } else {
        sock.abort();
        false
    }
}

#[allow(clippy::large_stack_frames)]
fn record_primary_fail(
    has_backup: bool,
    use_backup: &mut bool,
    primary_fails: &mut u8,
    backup_started_at: &mut Instant,
    reason: &str,
    immediate: bool,
) {
    if !*use_backup {
        *primary_fails = if immediate {
            3
        } else {
            primary_fails.saturating_add(1)
        };
        if has_backup && *primary_fails >= 3 {
            *use_backup = true;
            *backup_started_at = Instant::now();
            FAILOVER_RETRY_S.set(600);
            FAILOVER_REASON.with_mut(|r| *r = cyd_miner_rs::hstr(reason));
            record_incident(Instant::now().as_secs() as u32, reason);
            let (host_name, b_host, b_port) = with_config(|cfg| {
                (
                    cfg.resolved_hostname(),
                    cfg.backup_pool_host.clone(),
                    cfg.backup_pool_port,
                )
            });
            warn!("Switching to backup pool {}:{} ({})", b_host, b_port, reason);
            let mut bmsg: String<96> = String::new();
            let _ = write!(
                bmsg,
                "{} switched to backup {}:{} ({})",
                host_name, b_host, b_port, reason
            );
            cyd_miner_rs::mqtt::queue_mqtt_event("pool_failover", &bmsg);
            queue_alert("Pool Failover", &bmsg);
        }
    }
}

fn next_backoff(backoff: &mut u64, ok: bool) -> u64 {
    if ok {
        *backoff = 3;
        3
    } else {
        let w = *backoff;
        *backoff = (*backoff * 2).min(60);
        w
    }
}

async fn wait_pool_backoff(secs: u64, honor_reconnect_wait: bool, has_reconnect_target: bool) {
    for _ in 0..(secs * 2) {
        if POOL_RECONNECT.load(Ordering::Relaxed)
            || !WIFI_CONNECTED.load(Ordering::Relaxed)
            || !MINING_ENABLED.load(Ordering::Relaxed)
            || (!honor_reconnect_wait && has_reconnect_target)
        {
            break;
        }
        Timer::after(Duration::from_millis(500)).await;
    }
}

#[embassy_executor::task]
pub async fn stratum_task(stack: Stack<'static>) {
    alloc::boxed::Box::pin(stratum_task_inner(stack)).await
}

#[allow(clippy::large_stack_frames)]
async fn stratum_task_inner(stack: Stack<'static>) -> ! {
    let mut rx_buf = [0u8; 2048];
    let mut tx_buf = [0u8; 512];
    let mut read_buf = [0u8; 256];
    let mut decoder = StratumLineDecoder::new();
    let mut tx_msg: String<384> = String::new();
    let mut en2_counter = Rng::new().random().max(1);
    let mut primary_fails = 0u8;
    let mut use_backup = false;
    let mut manual_backup = false;
    let mut backup_started_at = Instant::now();
    let mut reconnect_backoff_s: u64 = 3;
    let mut ever_connected_pool = false;
    let mut reconnect_target: Option<(String<64>, u16)> = None;

    loop {
        if !WIFI_CONNECTED.load(Ordering::Relaxed)
            || !stack.is_link_up()
            || !MINING_ENABLED.load(Ordering::Relaxed)
        {
            POOL_CONNECTED.store(false, Ordering::Relaxed);
            USING_BACKUP.set(false);
            FAILOVER_RETRY_S.set(0);
            reconnect_backoff_s = 3;
            decoder.release_buffers();
            Timer::after(Duration::from_millis(500)).await;
            continue;
        }
        stack.wait_config_up().await;

        let switch_cmd = POOL_SWITCH_CMD.replace(0);
        if POOL_RECONNECT.swap(false, Ordering::AcqRel) || switch_cmd != 0 {
            let has_bk = with_config(|cfg| !cfg.backup_pool_host.trim_ascii().is_empty());
            match switch_cmd {
                2 if has_bk => {
                    use_backup = true;
                    manual_backup = true;
                    FAILOVER_RETRY_S.set(0);
                    FAILOVER_REASON.with_mut(|r| *r = cyd_miner_rs::hstr("manual"));
                }
                _ => {
                    use_backup = false;
                    manual_backup = false;
                    primary_fails = 0;
                    FAILOVER_RETRY_S.set(0);
                    FAILOVER_REASON.with_mut(|r| r.clear());
                }
            }
            reconnect_backoff_s = 3;
            reconnect_target = None;
        }

        if use_backup && !manual_backup {
            let el = backup_started_at.elapsed().as_secs() as u32;
            if el >= 600 {
                use_backup = false;
                primary_fails = 0;
                FAILOVER_RETRY_S.set(0);
                reconnect_target = None;
                FAILOVER_REASON.with_mut(|r| r.clear());
            } else {
                FAILOVER_RETRY_S.set(600 - el);
            }
        } else {
            FAILOVER_RETRY_S.set(0);
        }

        let (has_backup, mut p, tls_pin) = with_config(|cfg| {
            let hb = !cfg.backup_pool_host.trim_ascii().is_empty();
            let ub = use_backup && hb;
            (hb, cfg.pool_params(ub), cfg.active_tls_pin())
        });
        if !has_backup {
            use_backup = false;
            manual_backup = false;
            FAILOVER_RETRY_S.set(0);
        }
        let orig_use_tls = parse_stratum_host(p.host.as_str()).1;
        // Peek reconnect_target BEFORE taking it so OTA pause preserves it, AND never allow
        // client.reconnect to downgrade a TLS pool to plaintext TCP.
        let eff_tls_preview = if let Some((ref rh, _)) = reconnect_target {
            orig_use_tls || parse_stratum_host(rh.as_str()).1
        } else {
            orig_use_tls
        };
        if eff_tls_preview && OTA_ACTIVE.load(Ordering::Acquire) {
            // Defer TLS Stratum reconnect while OTA is running without losing reconnect_target or escalating backoff.
            decoder.release_buffers();
            Timer::after(Duration::from_millis(500)).await;
            continue;
        }
        if let Some((rh, rp)) = reconnect_target.take() {
            if !rh.is_empty() {
                p.host = rh;
            }
            if rp > 0 {
                p.port = rp;
            }
        }
        USING_BACKUP.set(use_backup && has_backup);

        let (dial_host, parsed_tls) = parse_stratum_host(p.host.as_str());
        let use_tls = parsed_tls || orig_use_tls;
        let Ok(Some(remote_ip)) = embassy_time::with_timeout(
            Duration::from_secs(5),
            cyd_miner_rs::resolve_host(stack, dial_host),
        )
        .await
        else {
            warn!("DNS lookup failed/timeout for {}", dial_host);
            record_primary_fail(
                has_backup,
                &mut use_backup,
                &mut primary_fails,
                &mut backup_started_at,
                "dns",
                false,
            );
            wait_pool_backoff(
                next_backoff(&mut reconnect_backoff_s, false),
                false,
                reconnect_target.is_some(),
            )
            .await;
            continue;
        };

        // Run TCP + optional TLS session in an inner scope so socket and 17.6 KB TLS buffers
        // always drop BEFORE `wait_pool_backoff`.
        let mut authorized = false;
        let mut got_job = false;
        let mut fail_tag: &str = "disconnect";
        let mut intentional_break = false;
        let mut ota_deferred = false;
        let mut reconnect_wait_s: Option<u64> = None;
        let mut skip_cleanup = false;

        {
            let mut raw_sock = TcpSocket::new(stack, &mut rx_buf, &mut tx_buf);
            raw_sock.set_timeout(Some(Duration::from_secs(10)));
            raw_sock.set_keep_alive(Some(Duration::from_secs(30)));
            let tcp_ok = matches!(
                embassy_time::with_timeout(
                    Duration::from_secs(8),
                    raw_sock.connect((remote_ip, p.port)),
                )
                .await,
                Ok(Ok(()))
            );
            if !tcp_ok {
                warn!("Stratum TCP connect failed/timeout ({}:{})", dial_host, p.port);
                record_primary_fail(
                    has_backup,
                    &mut use_backup,
                    &mut primary_fails,
                    &mut backup_started_at,
                    "tcp",
                    false,
                );
                skip_cleanup = true;
            } else {
                // Acquire TLS_GATE + check 44 KB heap floor AFTER TCP connect succeeds so
                // an unreachable pool never holds TLS_GATE across an 8 s connect timeout!
                let tls_gate = if use_tls {
                    let g = cyd_miner_rs::TLS_GATE.lock().await;
                    if OTA_ACTIVE.load(Ordering::Acquire) {
                        ota_deferred = true;
                        skip_cleanup = true;
                        None
                    } else {
                        Some(g)
                    }
                } else {
                    None
                };
                let mut tls_bufs = if use_tls && !skip_cleanup {
                    if esp_alloc::HEAP.free() < 44_000 {
                        warn!("Stratum TLS: heap below 44 KB safety floor");
                        record_primary_fail(
                            has_backup,
                            &mut use_backup,
                            &mut primary_fails,
                            &mut backup_started_at,
                            "tls_heap",
                            false,
                        );
                        skip_cleanup = true;
                        None
                    } else {
                        match cyd_miner_rs::https::alloc_tls_bufs() {
                            Some(b) => Some(b),
                            None => {
                                warn!("Stratum TLS: low heap for TLS buffers");
                                record_primary_fail(
                                    has_backup,
                                    &mut use_backup,
                                    &mut primary_fails,
                                    &mut backup_started_at,
                                    "tls_heap",
                                    false,
                                );
                                skip_cleanup = true;
                                None
                            }
                        }
                    }
                } else {
                    None
                };

                if !skip_cleanup {
                    raw_sock.set_timeout(Some(Duration::from_secs(190)));
                    let (tcp_rx_raw, tcp_tx_raw) = raw_sock.split();
                    let tcp_rx_cell = core::cell::RefCell::new(tcp_rx_raw);
                    let tcp_tx_cell = core::cell::RefCell::new(tcp_tx_raw);

                    let _persist_tls = if use_tls {
                        Some(cyd_miner_rs::PersistentTlsGuard::enter())
                    } else {
                        None
                    };
                    let mut tls_conn = if let Some((ref mut tls_rx, ref mut tls_tx)) = tls_bufs {
                        let split_io =
                            cyd_miner_rs::https::SplitTcp::new(&tcp_rx_cell, &tcp_tx_cell);
                        let tls_res = {
                            let _tls_act = cyd_miner_rs::TlsActiveGuard::enter();
                            cyd_miner_rs::https::open_tls_io_pinned(
                                split_io, dial_host, tls_rx, tls_tx, 8, tls_pin,
                            )
                            .await
                        };
                        drop(tls_gate);
                        if OTA_ACTIVE.load(Ordering::Acquire) {
                            skip_cleanup = true;
                            None
                        } else {
                            match tls_res {
                                Ok(t) => Some(t),
                                Err(e) => {
                                    warn!(
                                        "Stratum TLS handshake failed ({}:{}): {}",
                                        dial_host, p.port, e
                                    );
                                    record_primary_fail(
                                        has_backup,
                                        &mut use_backup,
                                        &mut primary_fails,
                                        &mut backup_started_at,
                                        "tls",
                                        false,
                                    );
                                    skip_cleanup = true;
                                    None
                                }
                            }
                        }
                    } else {
                        drop(tls_gate);
                        None
                    };

                    if !skip_cleanup {
                        let (mut rx_io, mut tx_io) = match tls_conn.as_mut() {
                            Some(t) => {
                                let (r, w) = t.split();
                                (TransportRx::Tls(r), TransportTx::Tls(w))
                            }
                            None => {
                                (TransportRx::Tcp(&tcp_rx_cell), TransportTx::Tcp(&tcp_tx_cell))
                            }
                        };

                        info!(
                            "Stratum {} connected to {}:{}",
                            if use_tls { "TLS" } else { "TCP" },
                            dial_host,
                            p.port
                        );
                        if ever_connected_pool {
                            POOL_RECONNECTS.inc();
                        } else {
                            ever_connected_pool = true;
                        }
                        // Coalesce Stratum handshake messages into a single flush (1-2 TCP/TLS frames instead of 5).
                        let mut msg_id = 1u32;
                        let conf_id = msg_id;
                        format_configure(conf_id, &mut tx_msg);
                        msg_id += 1;
                        let sub_id = msg_id;
                        msg_id += 1;
                        let auth_id = msg_id;
                        msg_id += 1;
                        let mut handshake_ok = tx_msg.ends_with('\n')
                            && tx_io.write_raw(tx_msg.as_bytes()).await.is_ok();
                        if handshake_ok {
                            format_subscribe(sub_id, &mut tx_msg);
                            handshake_ok = tx_msg.ends_with('\n')
                                && tx_io.write_raw(tx_msg.as_bytes()).await.is_ok();
                        }
                        if handshake_ok {
                            format_authorize(auth_id, &p.user, &p.pass, &mut tx_msg);
                            handshake_ok = tx_msg.ends_with('\n')
                                && tx_io.write_raw(tx_msg.as_bytes()).await.is_ok();
                        }
                        if handshake_ok && p.extranonce_sub {
                            format_extranonce_subscribe(msg_id, &mut tx_msg);
                            let _ = tx_io.write_raw(tx_msg.as_bytes()).await;
                            msg_id += 1;
                        }
                        if handshake_ok && p.suggest_diff > 0 {
                            format_suggest_difficulty(msg_id, p.suggest_diff, &mut tx_msg);
                            let _ = tx_io.write_raw(tx_msg.as_bytes()).await;
                            msg_id += 1;
                        }
                        if handshake_ok {
                            handshake_ok = tx_io.flush().await.is_ok();
                        }
                        if !handshake_ok {
                            record_primary_fail(
                                has_backup,
                                &mut use_backup,
                                &mut primary_fails,
                                &mut backup_started_at,
                                "tx",
                                false,
                            );
                            skip_cleanup = true;
                        } else {
                            let first_submit_id = msg_id;

                            let mut sub_info = None;
                            let mut last_job: Option<alloc::boxed::Box<StratumJob>> = None;
                            let mut version_mask = 0u32;
                            let mut pool_diff = 1.0_f64;
                            let session_started = Instant::now();
                            let mut last_rx = Instant::now();
                            let mut sent_shares: [(u32, f64, f64, Option<Instant>); 8] =
                                [(0, 1.0, 0.0, None); 8];
                            let mut consec_rej = 0u8;
                            decoder.clear();
                            ROLL_EN2_REQ.store(false, Ordering::Relaxed);

                            'session: loop {
                                // Keep `read_fut` pinned across 1s ticks & share flushes so split TLS
                                // records are NEVER cancelled mid-frame!
                                let read_res = {
                                    let mut read_fut = core::pin::pin!(rx_io.read(&mut read_buf));
                                    loop {
                                        if !WIFI_CONNECTED.load(Ordering::Relaxed)
                                            || WIFI_RECONNECT.load(Ordering::Relaxed)
                                            || POOL_RECONNECT.load(Ordering::Relaxed)
                                            || !MINING_ENABLED.load(Ordering::Relaxed)
                                            || (use_tls && OTA_ACTIVE.load(Ordering::Acquire))
                                        {
                                            intentional_break = true;
                                            break 'session;
                                        }
                                        if use_backup && !manual_backup {
                                            let el = backup_started_at.elapsed().as_secs() as u32;
                                            if el >= 600 {
                                                let (prim_host, prim_port) = with_config(|c| {
                                                    (c.pool_host.clone(), c.pool_port)
                                                });
                                                if alloc::boxed::Box::pin(probe_primary_reachable(
                                                    stack, prim_host, prim_port,
                                                ))
                                                .await
                                                {
                                                    use_backup = false;
                                                    primary_fails = 0;
                                                    FAILOVER_RETRY_S.set(0);
                                                    reconnect_target = None;
                                                    FAILOVER_REASON.with_mut(|r| r.clear());
                                                    info!(
                                                        "Primary pool reachable after 600s; switching back"
                                                    );
                                                    intentional_break = true;
                                                    break 'session;
                                                } else {
                                                    backup_started_at = Instant::now();
                                                    FAILOVER_RETRY_S.set(600);
                                                    info!(
                                                        "Primary pool still unreachable; remaining on backup pool"
                                                    );
                                                }
                                            } else {
                                                FAILOVER_RETRY_S.set(600 - el);
                                            }
                                        }
                                        if last_rx.elapsed() >= Duration::from_secs(180) {
                                            fail_tag = "silence_180s";
                                            break 'session;
                                        }
                                        if ROLL_EN2_REQ.swap(false, Ordering::AcqRel)
                                            && let (Some(sub), Some(job)) =
                                                (sub_info.as_ref(), last_job.as_deref())
                                        {
                                            info!(
                                                "Rolling extranonce2 (nonce/version window exhausted)"
                                            );
                                            publish_stratum_job(
                                                job,
                                                sub,
                                                &mut en2_counter,
                                                version_mask,
                                                pool_diff,
                                                false,
                                            );
                                        }
                                        if !use_backup
                                            && primary_fails > 0
                                            && authorized
                                            && got_job
                                            && consec_rej == 0
                                            && session_started.elapsed() >= Duration::from_secs(200)
                                        {
                                            primary_fails = 0;
                                            FAILOVER_REASON.with_mut(|r| r.clear());
                                        }
                                        // Flush queued shares via `tx_io` without touching pinned `read_fut`
                                        while let Some(sh) = critical_section::with(|cs| {
                                            let mut q = SHARE_QUEUE.borrow(cs).borrow_mut();
                                            if q.is_empty() {
                                                None
                                            } else {
                                                Some(q.remove(0))
                                            }
                                        }) {
                                            let sid = msg_id;
                                            sent_shares[((sid - first_submit_id) as usize) & 7] = (
                                                sid,
                                                sh.pool_diff,
                                                sh.share_diff,
                                                Some(Instant::now()),
                                            );
                                            format_submit(
                                                sid,
                                                &p.user,
                                                &sh.job_id,
                                                &sh.en2_hex,
                                                &sh.ntime_hex,
                                                sh.nonce,
                                                sh.version_bits,
                                                &mut tx_msg,
                                            );
                                            msg_id += 1;
                                            if tx_msg.ends_with('\n')
                                                && tx_io
                                                    .write_and_flush(tx_msg.as_bytes())
                                                    .await
                                                    .is_err()
                                            {
                                                break 'session;
                                            }
                                        }

                                        // Only wake on OTA_PAUSE_STRATUM when using TLS (plain TCP uses 0 TLS heap).
                                        let ota_wait = async {
                                            if use_tls {
                                                OTA_PAUSE_STRATUM.wait().await;
                                            } else {
                                                core::future::pending::<()>().await;
                                            }
                                        };
                                        match embassy_futures::select::select4(
                                            Timer::after(Duration::from_secs(1)),
                                            SHARE_SIGNAL.wait(),
                                            ota_wait,
                                            &mut read_fut,
                                        )
                                        .await
                                        {
                                            embassy_futures::select::Either4::First(())
                                            | embassy_futures::select::Either4::Second(())
                                            | embassy_futures::select::Either4::Third(()) => {}
                                            embassy_futures::select::Either4::Fourth(res) => {
                                                break res;
                                            }
                                        }
                                    }
                                };

                                match read_res {
                                    Ok(0) | Err(_) => break 'session,
                                    Ok(n) => {
                                        last_rx = Instant::now();
                                        for &b in &read_buf[..n] {
                                            let Some(ev) = decoder.feed_byte(b, conf_id, sub_id)
                                            else {
                                                continue;
                                            };
                                            match ev {
                                                StratumEvent::ConfigureOk { version_mask: m } => {
                                                    let changed = m != version_mask;
                                                    version_mask = m;
                                                    if m != 0 {
                                                        info!(
                                                            "Stratum BIP-310 version-rolling mask=0x{:08x}",
                                                            m
                                                        );
                                                    }
                                                    if changed
                                                        && let (Some(sub), Some(job)) =
                                                            (sub_info.as_ref(), last_job.as_deref())
                                                    {
                                                        publish_stratum_job(
                                                            job,
                                                            sub,
                                                            &mut en2_counter,
                                                            version_mask,
                                                            pool_diff,
                                                            false,
                                                        );
                                                    }
                                                }
                                                StratumEvent::SetVersionMask(m) => {
                                                    if m != version_mask {
                                                        version_mask = m;
                                                        info!(
                                                            "Stratum BIP-310 mask updated -> 0x{:08x}",
                                                            m
                                                        );
                                                        if let (Some(sub), Some(job)) =
                                                            (sub_info.as_ref(), last_job.as_deref())
                                                        {
                                                            publish_stratum_job(
                                                                job,
                                                                sub,
                                                                &mut en2_counter,
                                                                version_mask,
                                                                pool_diff,
                                                                false,
                                                            );
                                                        }
                                                    }
                                                }
                                                StratumEvent::SubscribeOk(info) => {
                                                    info!(
                                                        "Stratum subscribed (en2_size={})",
                                                        info.extranonce2_size
                                                    );
                                                    sub_info = Some(info);
                                                    if let (Some(sub), Some(job)) =
                                                        (sub_info.as_ref(), last_job.as_deref())
                                                        && !got_job
                                                    {
                                                        got_job = true;
                                                        publish_stratum_job(
                                                            job,
                                                            sub,
                                                            &mut en2_counter,
                                                            version_mask,
                                                            pool_diff,
                                                            true,
                                                        );
                                                    }
                                                }
                                                StratumEvent::SubscribeErr => {
                                                    fail_tag = "subscribe";
                                                    warn!("Stratum subscribe failed; reconnecting...");
                                                    break 'session;
                                                }
                                                StratumEvent::SetExtranonce(info) => {
                                                    info!(
                                                        "Stratum extranonce updated (en2_size={})",
                                                        info.extranonce2_size
                                                    );
                                                    sub_info = Some(info);
                                                    critical_section::with(|cs| {
                                                        let mut q =
                                                            SHARE_QUEUE.borrow(cs).borrow_mut();
                                                        if !q.is_empty() {
                                                            SHARES_STALE.set(
                                                                SHARES_STALE
                                                                    .get()
                                                                    .saturating_add(q.len() as u32),
                                                            );
                                                            q.clear();
                                                        }
                                                    });
                                                    if let (Some(sub), Some(job)) =
                                                        (sub_info.as_ref(), last_job.as_deref())
                                                    {
                                                        publish_stratum_job(
                                                            job,
                                                            sub,
                                                            &mut en2_counter,
                                                            version_mask,
                                                            pool_diff,
                                                            false,
                                                        );
                                                    }
                                                }
                                                StratumEvent::Ping { id } => {
                                                    format_pong(id, &mut tx_msg);
                                                    if tx_io
                                                        .write_and_flush(tx_msg.as_bytes())
                                                        .await
                                                        .is_err()
                                                    {
                                                        break 'session;
                                                    }
                                                }
                                                StratumEvent::GetVersion { id } => {
                                                    format_version_reply(id, &mut tx_msg);
                                                    if tx_io
                                                        .write_and_flush(tx_msg.as_bytes())
                                                        .await
                                                        .is_err()
                                                    {
                                                        break 'session;
                                                    }
                                                }
                                                StratumEvent::ShowMessage(msg) => {
                                                    info!("Pool message: {}", msg);
                                                }
                                                StratumEvent::Reconnect { host, port, wait_s } => {
                                                    warn!(
                                                        "Stratum client.reconnect requested (wait={}s)",
                                                        wait_s
                                                    );
                                                    if host.is_some() || port.is_some() {
                                                        reconnect_target = Some((
                                                            host.unwrap_or_default(),
                                                            port.unwrap_or(p.port),
                                                        ));
                                                    }
                                                    reconnect_wait_s = Some(wait_s.clamp(2, 30) as u64);
                                                    intentional_break = true;
                                                    break 'session;
                                                }
                                                StratumEvent::SetDifficulty(d) => {
                                                    pool_diff = d;
                                                    POOL_DIFF.set(d);
                                                    info!("Stratum difficulty: {}", d);
                                                }
                                                StratumEvent::Notify(job) => {
                                                    if let Some(ref sub) = sub_info {
                                                        got_job = true;
                                                        publish_stratum_job(
                                                            &job,
                                                            sub,
                                                            &mut en2_counter,
                                                            version_mask,
                                                            pool_diff,
                                                            true,
                                                        );
                                                    }
                                                    if let Some(old) = last_job.replace(job) {
                                                        decoder.recycle_job(old);
                                                    }
                                                }
                                                StratumEvent::ShareReply {
                                                    id,
                                                    accepted,
                                                    stale,
                                                    error,
                                                } => {
                                                    if id == auth_id {
                                                        if accepted {
                                                            authorized = true;
                                                            reconnect_backoff_s = 3;
                                                            POOL_CONNECTED
                                                                .store(true, Ordering::Relaxed);
                                                            info!("Stratum authorized!");
                                                        } else {
                                                            fail_tag = "auth";
                                                            warn!(
                                                                "Stratum authorize failed; reconnecting..."
                                                            );
                                                            break 'session;
                                                        }
                                                    } else if id >= first_submit_id {
                                                        let slot_idx =
                                                            ((id - first_submit_id) as usize) & 7;
                                                        let slot = sent_shares[slot_idx];
                                                        let (s_pdiff, s_diff) = if slot.0 == id {
                                                            if let Some(t) = slot.3 {
                                                                POOL_PING_MS.set(
                                                                    t.elapsed().as_millis().min(9999)
                                                                        as u32,
                                                                );
                                                            }
                                                            sent_shares[slot_idx].3 = None;
                                                            (slot.1, slot.2)
                                                        } else {
                                                            (pool_diff, pool_diff)
                                                        };
                                                        let ns = NotableShare {
                                                            uptime_s: Instant::now().as_secs()
                                                                as u32,
                                                            diff: s_diff,
                                                            accepted,
                                                        };
                                                        if !stale || accepted {
                                                            SHARED_HISTORY.with_mut(|h| {
                                                                let n = (h.notable_len as usize)
                                                                    .min(h.notable.len());
                                                                if n < h.notable.len() {
                                                                    h.notable[n] = ns;
                                                                    h.notable_len = (n + 1) as u8;
                                                                } else {
                                                                    h.notable.rotate_left(1);
                                                                    h.notable[7] = ns;
                                                                }
                                                            });
                                                        }
                                                        if accepted {
                                                            consec_rej = 0;
                                                            if !use_backup && primary_fails > 0 {
                                                                primary_fails = 0;
                                                                FAILOVER_REASON
                                                                    .with_mut(|r| r.clear());
                                                            }
                                                            SHARES_OK.inc();
                                                            OK_WORK_DIFF
                                                                .set(OK_WORK_DIFF.get() + s_pdiff);
                                                            set_evt(EVT_SHARE_FLASH);
                                                            UDP_CELEBRATE_SIG.signal(());
                                                            LAST_SHARE_ERR.with_mut(|e| e.clear());
                                                            info!("Share #{} ACCEPTED!", id);
                                                        } else {
                                                            let err_s = error.unwrap_or_else(|| {
                                                                cyd_miner_rs::hstr(if stale {
                                                                    "stale"
                                                                } else {
                                                                    "rejected"
                                                                })
                                                            });
                                                            LAST_SHARE_ERR
                                                                .with_mut(|e| *e = err_s.clone());
                                                            if stale {
                                                                SHARES_STALE.inc();
                                                                warn!(
                                                                    "Share #{} stale ({})",
                                                                    id, err_s
                                                                );
                                                            } else {
                                                                SHARES_REJ.inc();
                                                                consec_rej =
                                                                    consec_rej.saturating_add(1);
                                                                warn!(
                                                                    "Share #{} rejected ({})",
                                                                    id, err_s
                                                                );
                                                                if consec_rej >= 10 {
                                                                    fail_tag = "rej_10x";
                                                                    record_incident(
                                                                        Instant::now().as_secs()
                                                                            as u32,
                                                                        "rej_10x",
                                                                    );
                                                                    warn!(
                                                                        "10x consecutive share rejections; reconnecting/failing over"
                                                                    );
                                                                    record_primary_fail(
                                                                        has_backup,
                                                                        &mut use_backup,
                                                                        &mut primary_fails,
                                                                        &mut backup_started_at,
                                                                        "rej_10x",
                                                                        true,
                                                                    );
                                                                    break 'session;
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                                StratumEvent::Unknown => {}
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        decoder.release_buffers();

        if skip_cleanup {
            if ota_deferred {
                Timer::after(Duration::from_millis(500)).await;
            } else {
                wait_pool_backoff(
                    next_backoff(&mut reconnect_backoff_s, false),
                    false,
                    reconnect_target.is_some(),
                )
                .await;
            }
            continue;
        }

        if !intentional_break && (!authorized || !got_job || fail_tag == "silence_180s") {
            record_primary_fail(
                has_backup,
                &mut use_backup,
                &mut primary_fails,
                &mut backup_started_at,
                fail_tag,
                false,
            );
        }
        POOL_CONNECTED.store(false, Ordering::Relaxed);
        ROLL_EN2_REQ.store(false, Ordering::Relaxed);
        POOL_DIFF.set(1.0);
        critical_section::with(|cs| {
            *CURRENT_WORK.borrow(cs).borrow_mut() = None;
            SHARE_QUEUE.borrow(cs).borrow_mut().clear();
        });
        WORK_GEN.fetch_add(1, Ordering::Release);
        abort_hw_mining();
        let wait_s = if let Some(rw) = reconnect_wait_s {
            reconnect_backoff_s = 3;
            rw
        } else {
            next_backoff(
                &mut reconnect_backoff_s,
                (authorized && got_job && fail_tag != "silence_180s" && fail_tag != "rej_10x")
                    || intentional_break,
            )
        };
        warn!("Stratum disconnected; reconnecting in {}s...", wait_s);
        if wait_s > 0 {
            wait_pool_backoff(wait_s, reconnect_wait_s.is_some(), reconnect_target.is_some()).await;
        }
    }
}
