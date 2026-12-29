use core::fmt::Write;
use core::net::Ipv4Addr;
use core::sync::atomic::Ordering;
use cyd_miner_rs::chain::{ChainStats, run_chain_task};
use cyd_miner_rs::dns::{run_ap_dhcp_server, run_captive_dns};
use cyd_miner_rs::env::run_env_sensor_task;
use cyd_miner_rs::mdns::{MdnsMeta, run_mdns_responder};
use cyd_miner_rs::mqtt::run_mqtt_client;
use cyd_miner_rs::sdlog::run_sd_logger_task;
use cyd_miner_rs::time::local_offset_secs;
use cyd_miner_rs::web::{WebAction, run_http_server};
use embassy_net::udp::{PacketMetadata, UdpSocket};
use embassy_net::{Runner, Stack};
use embassy_time::{Duration, Instant, Timer};
use esp_hal::gpio::AnyPin;
use esp_hal::peripherals::{GPIO5, GPIO18, GPIO19, GPIO23, I2C0, SPI3};
use esp_hal::rng::Rng;
use esp_radio::wifi::Interface;
use heapless::String;
use log::info;

use crate::ota_tasks::{OtaJob, ota_progress_opt, queue_ota_url, run_ota_job, run_ota_rollback};
use crate::state::*;

#[embassy_executor::task]
pub async fn net_runner_task(mut runner: Runner<'static, Interface>) {
    runner.run().await
}

#[embassy_executor::task]
pub async fn sd_task(
    spi3: SPI3<'static>,
    cs: GPIO5<'static>,
    sck: GPIO18<'static>,
    miso: GPIO19<'static>,
    mosi: GPIO23<'static>,
) {
    run_sd_logger_task(
        spi3,
        cs,
        sck,
        miso,
        mosi,
        read_telemetry,
        || {
            let boot_epoch = BOOT_EPOCH_SECS.get();
            if boot_epoch > 0 {
                boot_epoch.saturating_add(Instant::now().as_secs() as u32)
            } else {
                0
            }
        },
        || OTA_ACTIVE.load(Ordering::Acquire) || has_evt(EVT_REBOOT | EVT_FACTORY_RESET),
    )
    .await
}

#[embassy_executor::task]
pub async fn env_task(
    i2c0: I2C0<'static>,
    pin_a: AnyPin<'static>,
    pin_b: AnyPin<'static>,
    stack: Stack<'static>,
) {
    run_env_sensor_task(
        i2c0,
        pin_a,
        pin_b,
        stack,
        || {
            with_config(|c| {
                let eff_off = if !MINING_ENABLED.load(Ordering::Relaxed)
                    && c.env_idle_offset.abs() > 0.001
                {
                    c.env_idle_offset
                } else {
                    c.env_temp_offset
                };
                (
                    eff_off,
                    c.qnh_hpa,
                    c.auto_qnh,
                    c.latitude,
                    c.longitude,
                    c.local_only_chain,
                    c.ina_shunt_mohm,
                )
            })
        },
        || {
            let boot_epoch = BOOT_EPOCH_SECS.get();
            if boot_epoch == 0 {
                return None;
            }
            let utc_now = boot_epoch.saturating_add(Instant::now().as_secs() as u32);
            let off_s = with_config(|c| local_offset_secs(utc_now, &c.timezone, c.tz_offset_mins));
            let local_secs = (utc_now as i64) + (off_s as i64);
            let day = local_secs.div_euclid(86_400) as i32;
            let tod = local_secs.rem_euclid(86_400);
            Some((day, (tod / 3600) as u8, ((tod % 3600) / 60) as u8))
        },
        || OTA_ACTIVE.load(Ordering::Acquire) || has_evt(EVT_REBOOT | EVT_FACTORY_RESET),
        || ENV_QNH_SYNC_REQ.swap(false, Ordering::AcqRel),
        || ENV_RESET_EXT_REQ.swap(false, Ordering::AcqRel),
        |snap, hist| {
            let need_box = SHARED_ENV_HIST.with(Option::is_none);
            let new_box = if need_box {
                Some(alloc::boxed::Box::new(hist))
            } else {
                None
            };
            SHARED_ENV.with_mut(|s| *s = snap);
            SHARED_ENV_HIST.with_mut(|h_slot| match *h_slot {
                Some(ref mut b) => **b = hist,
                None => *h_slot = new_box,
            });
        },
    )
    .await
}

#[embassy_executor::task]
pub async fn mdns_task(stack: Stack<'static>) {
    run_mdns_responder(stack, || {
        let bkup = USING_BACKUP.get();
        let env_sensor = SHARED_ENV.with(|e| if e.connected { e.sensor.as_str() } else { "none" });
        with_config(|c| MdnsMeta {
            hostname: c.resolved_hostname(),
            worker: c.worker.clone(),
            coin: c.resolved_coin(bkup),
            env_sensor,
        })
    })
    .await
}

#[embassy_executor::task]
pub async fn mqtt_task(stack: Stack<'static>) {
    run_mqtt_client(
        stack,
        || CFG_GEN.get(),
        read_telemetry,
        read_mqtt_conn,
        |cmd| {
            let _ = PENDING_MQTT_CMD.try_send(cmd);
        },
        || OTA_ACTIVE.load(Ordering::Acquire),
        &OTA_PAUSE_MQTT,
    )
    .await
}

#[embassy_executor::task]
pub async fn chain_task(stack: Stack<'static>) {
    alloc::boxed::Box::pin(run_chain_task(
        stack,
        || with_config(|c| c.currency.clone()),
        || {
            let bkup = USING_BACKUP.get();
            with_config(|c| c.resolved_coin(bkup))
        },
        || with_config(|c| c.chain_api_url.clone()),
        || with_config(|c| c.local_only_chain),
        || with_config(|c| c.alert_url.clone()),
        || ALERT_QUEUE.try_receive().ok().map(|b| *b),
        |title, body| {
            let _ = ALERT_QUEUE.try_send(alloc::boxed::Box::new((title, body)));
        },
        &ALERT_SIG,
        || OTA_ACTIVE.load(Ordering::Acquire),
        |st: ChainStats| {
            BLOCK_HEIGHT.set(st.block_height);
            FAST_FEE_SAT.set(st.fast_fee_sat as u32);
            BTC_PRICE.set(st.btc_price);
        },
    ))
    .await
}

#[embassy_executor::task]
pub async fn udp_celebration_task(stack: Stack<'static>) {
    alloc::boxed::Box::pin(udp_celebration_inner(stack)).await
}

#[allow(clippy::large_stack_frames)]
async fn udp_celebration_inner(stack: Stack<'static>) -> ! {
    let mut rx_meta = [PacketMetadata::EMPTY; 2];
    let mut rx_buf = [0u8; 128];
    let mut tx_meta = [PacketMetadata::EMPTY; 1];
    let mut tx_buf = [0u8; 128];
    let mut pkt = [0u8; 128];

    loop {
        if !stack.is_link_up() {
            Timer::after(Duration::from_secs(2)).await;
            continue;
        }
        stack.wait_config_up().await;

        let mut sock = UdpSocket::new(stack, &mut rx_meta, &mut rx_buf, &mut tx_meta, &mut tx_buf);
        if sock.bind(33339).is_err() {
            Timer::after(Duration::from_secs(5)).await;
            continue;
        }

        let mut last_hb: Option<Instant> = None;
        let mut last_rx_flash: Option<Instant> = None;
        loop {
            if !stack.is_link_up() {
                break;
            }
            if last_hb.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                last_hb = Some(Instant::now());
                let host = with_config(|c| c.resolved_hostname());
                let (len, ok) = {
                    let mut sw = cyd_miner_rs::SliceWriter::new(&mut pkt);
                    let _ = sw.write_str("{\"event\":\"hb\",\"host\":");
                    let _ = cyd_miner_rs::write_json_str(&mut sw, &host);
                    let _ = sw.write_char('}');
                    (sw.len, !sw.overflowed)
                };
                if ok {
                    let _ = sock.send_to(&pkt[..len], (Ipv4Addr::BROADCAST, 33339)).await;
                }
            }
            match embassy_futures::select::select3(
                Timer::after(Duration::from_secs(5)),
                UDP_CELEBRATE_SIG.wait(),
                sock.recv_from(&mut pkt),
            )
            .await
            {
                embassy_futures::select::Either3::First(()) => {}
                embassy_futures::select::Either3::Second(()) => {
                    let is_block = UDP_CELEBRATE_BLOCK.swap(false, Ordering::AcqRel);
                    let host = with_config(|c| c.resolved_hostname());
                    let best = critical_section::with(|cs| SESSION_BEST.borrow(cs).get());
                    let (len, ok) = {
                        let mut sw = cyd_miner_rs::SliceWriter::new(&mut pkt);
                        let _ = sw.write_str(if is_block {
                            "{\"event\":\"block\",\"host\":"
                        } else {
                            "{\"event\":\"share\",\"host\":"
                        });
                        let _ = cyd_miner_rs::write_json_str(&mut sw, &host);
                        let _ = write!(sw, ",\"best\":{:.2}}}", best);
                        (sw.len, !sw.overflowed)
                    };
                    if ok {
                        let _ = sock.send_to(&pkt[..len], (Ipv4Addr::BROADCAST, 33339)).await;
                    }
                }
                embassy_futures::select::Either3::Third(Ok((n, ep))) if n > 0 => {
                    let Some(local_ip) = stack
                        .config_v4()
                        .map(|c| embassy_net::IpAddress::Ipv4(c.address.address()))
                    else {
                        continue;
                    };
                    if local_ip != ep.endpoint.addr
                        && let Ok(s) = core::str::from_utf8(&pkt[..n])
                    {
                        let ev = cyd_miner_rs::json_str(s, &["event"]);
                        if matches!(ev, Some("hb" | "share" | "block")) {
                            let sender = cyd_miner_rs::json_str(s, &["host"]).unwrap_or("");
                            let embassy_net::IpAddress::Ipv4(v4) = ep.endpoint.addr;
                            let now = Instant::now();
                            cyd_miner_rs::web::record_lan_peer(
                                v4.octets(),
                                sender,
                                now.as_secs() as u32,
                            );
                            let cooled = last_rx_flash
                                .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(5));
                            if cooled {
                                match ev {
                                    Some("block") => {
                                        let name = if sender.is_empty() { "peer" } else { sender };
                                        info!("Fleet block celebration received from {}", name);
                                        set_evt(EVT_BLOCK_FLASH);
                                        last_rx_flash = Some(now);
                                    }
                                    Some("share") => {
                                        set_evt(EVT_SHARE_FLASH);
                                        last_rx_flash = Some(now);
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
                embassy_futures::select::Either3::Third(_) => {}
            }
        }
        Timer::after(Duration::from_secs(2)).await;
    }
}

#[embassy_executor::task]
pub async fn captive_dns_task(stack: Stack<'static>) {
    run_captive_dns(stack, [192, 168, 4, 1]).await
}

#[embassy_executor::task]
pub async fn ap_dhcp_task(stack: Stack<'static>) {
    run_ap_dhcp_server(stack, [192, 168, 4, 1]).await
}

#[embassy_executor::task(pool_size = 4)]
pub async fn http_task(stack: Stack<'static>) {
    run_http_server(
        stack,
        read_telemetry,
        read_config,
        || CFG_GEN.get(),
        read_history,
        read_env_history,
        read_scan_json,
        async || {
            if AP_MODE.get() || WIFI_CONNECTED.load(Ordering::Relaxed) {
                let prev = WIFI_SCAN_DONE.load(Ordering::Acquire);
                WIFI_SCAN_REQ.store(true, Ordering::Release);
                for _ in 0..80 {
                    if WIFI_SCAN_DONE.load(Ordering::Acquire) != prev {
                        break;
                    }
                    Timer::after(Duration::from_millis(100)).await;
                }
            }
        },
        ota_progress_opt,
        |action| match action {
            WebAction::UpdateConfig(json_patch) => PENDING_WEB_PATCH.try_send(json_patch).is_ok(),
            WebAction::Preview(p) => PENDING_PREVIEW.try_send(p).is_ok(),
            WebAction::SetScreen(on) => {
                SCREEN_CMD.set(if on { 1 } else { 2 });
                true
            }
            WebAction::Identify => {
                set_evt(EVT_IDENTIFY);
                true
            }
            WebAction::CalibrateTouch => {
                set_evt(EVT_TOUCH_CAL);
                true
            }
            WebAction::SyncQnh => {
                ENV_QNH_SYNC_REQ.store(true, Ordering::Release);
                true
            }
            WebAction::ResetEnvExtremes => {
                ENV_RESET_EXT_REQ.store(true, Ordering::Release);
                true
            }
            WebAction::ResetStats => {
                set_evt(EVT_STATS_RESET);
                true
            }
            WebAction::SwitchPool(target) => {
                POOL_SWITCH_CMD.set(target as u32);
                POOL_RECONNECT.store(true, Ordering::Release);
                true
            }
            WebAction::TestAlert => {
                let (has_url, host) = with_config(|c| {
                    (!c.alert_url.trim_ascii().is_empty(), c.resolved_hostname())
                });
                if !has_url {
                    return false;
                }
                let mut msg: String<96> = String::new();
                let _ = write!(
                    msg,
                    "Test alert from {} (cyd-miner-rs v{})",
                    host,
                    env!("CARGO_PKG_VERSION")
                );
                let ok = ALERT_QUEUE
                    .try_send(alloc::boxed::Box::new((
                        cyd_miner_rs::hstr("Test Alert"),
                        msg,
                    )))
                    .is_ok();
                if ok {
                    ALERT_SIG.signal(());
                }
                ok
            }
            WebAction::Reboot => {
                set_evt(EVT_REBOOT);
                true
            }
            WebAction::FactoryReset => {
                set_evt(EVT_FACTORY_RESET);
                true
            }
        },
        async |sock, init_body, cl, boundary, sha_opt, sig_opt| {
            alloc::boxed::Box::pin(run_ota_job(
                OtaJob::Upload(sock, init_body, cl, boundary),
                sha_opt,
                sig_opt,
            ))
            .await
        },
        queue_ota_url,
        async || alloc::boxed::Box::pin(run_ota_rollback()).await,
    )
    .await
}

#[embassy_executor::task]
pub async fn sntp_task(stack: Stack<'static>) {
    alloc::boxed::Box::pin(sntp_task_inner(stack)).await
}

#[allow(clippy::large_stack_frames)]
async fn sntp_task_inner(stack: Stack<'static>) -> ! {
    const NTP_SERVERS: [&str; 3] = ["pool.ntp.org", "time.cloudflare.com", "time.google.com"];
    let mut rx_meta = [PacketMetadata::EMPTY; 1];
    let mut rx_buf = [0u8; 96];
    let mut tx_meta = [PacketMetadata::EMPTY; 1];
    let mut tx_buf = [0u8; 64];
    let mut srv_idx = 0usize;
    let rng = Rng::new();

    loop {
        if !WIFI_CONNECTED.load(Ordering::Relaxed) || !stack.is_link_up() {
            Timer::after(Duration::from_secs(2)).await;
            continue;
        }
        stack.wait_config_up().await;

        let (custom_ntp, local_only) = with_config(|c| (c.ntp_host.clone(), c.local_only_chain));
        let cfg_gen_at_sync = CFG_GEN.get();
        let host_s: String<48> =
            if !custom_ntp.is_empty() && (local_only || srv_idx.is_multiple_of(2)) {
                custom_ntp
            } else if local_only {
                Timer::after(Duration::from_secs(30)).await;
                continue;
            } else {
                let pub_idx = if custom_ntp.is_empty() { srv_idx } else { srv_idx / 2 };
                cyd_miner_rs::hstr(NTP_SERVERS[pub_idx % NTP_SERVERS.len()])
            };
        let host = host_s.as_str();
        let addr = match embassy_time::with_timeout(
            Duration::from_secs(5),
            cyd_miner_rs::resolve_host(stack, host),
        )
        .await
        {
            Ok(Some(ip)) => ip,
            _ => {
                srv_idx = srv_idx.wrapping_add(1);
                Timer::after(Duration::from_secs(15)).await;
                continue;
            }
        };

        let synced = {
            let mut sock =
                UdpSocket::new(stack, &mut rx_meta, &mut rx_buf, &mut tx_meta, &mut tx_buf);
            if sock.bind(0).is_err() {
                false
            } else {
                let mut pkt = [0u8; 48];
                pkt[0] = 0x1B; // LI=0, VN=3, Mode=3 (client)
                let mut tx_ts = [0u8; 8];
                tx_ts[0..4].copy_from_slice(&rng.random().to_be_bytes());
                tx_ts[4..8].copy_from_slice(&rng.random().to_be_bytes());
                pkt[40..48].copy_from_slice(&tx_ts);
                if sock.send_to(&pkt, (addr, 123)).await.is_ok()
                    && let Ok(Ok((n, ep))) =
                        embassy_time::with_timeout(Duration::from_secs(4), sock.recv_from(&mut pkt))
                            .await
                    && ep.endpoint.addr == addr
                    && ep.endpoint.port == 123
                    && n >= 48
                    && pkt[24..32] == tx_ts
                    && (pkt[0] >> 6) != 3
                    && (pkt[0] & 0x07) == 4
                    && (1..=15).contains(&pkt[1])
                {
                    let ntp_secs = u32::from_be_bytes([pkt[40], pkt[41], pkt[42], pkt[43]]);
                    const NTP_UNIX_DELTA: u32 = 2_208_988_800;
                    let unix = ntp_secs.wrapping_sub(NTP_UNIX_DELTA);
                    if ntp_secs != 0 && unix >= 1_700_000_000 {
                        let boot_epoch = unix.saturating_sub(Instant::now().as_secs() as u32);
                        BOOT_EPOCH_SECS.set(boot_epoch);
                        info!("SNTP synced via {} (unix={})", host, unix);
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
        };
        if synced {
            srv_idx = 0;
            let wake_at = Instant::now() + Duration::from_secs(6 * 3600);
            while Instant::now() < wake_at {
                Timer::after(Duration::from_secs(30)).await;
                if CFG_GEN.get() != cfg_gen_at_sync || !WIFI_CONNECTED.load(Ordering::Relaxed) {
                    break;
                }
            }
        } else {
            srv_idx = srv_idx.wrapping_add(1);
            Timer::after(Duration::from_secs(15)).await;
        }
    }
}
