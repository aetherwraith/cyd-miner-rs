use core::fmt::Write;
use core::net::Ipv4Addr;
use core::sync::atomic::Ordering;
use cyd_miner_rs::chain::{ChainStats, run_chain_task};
use cyd_miner_rs::dns::{run_ap_dhcp_server, run_captive_dns};
use cyd_miner_rs::env::run_env_sensor_task;
use cyd_miner_rs::https::{TransportRx, TransportTx};
use cyd_miner_rs::hw::set_force_ap;
use cyd_miner_rs::logs::record_incident;
use cyd_miner_rs::mdns::{MdnsMeta, run_mdns_responder};
use cyd_miner_rs::mqtt::run_mqtt_client;
use cyd_miner_rs::ota::{rollback_ota_slot, stream_ota_from_url, stream_ota_upload};
use cyd_miner_rs::sdlog::run_sd_logger_task;
use cyd_miner_rs::sha256_miner::abort_hw_mining;
use cyd_miner_rs::stratum::{
    PreparedWork, StratumEvent, StratumJob, StratumLineDecoder, SubscribeInfo, build_header,
    compact_nbits_to_diff, format_authorize, format_configure, format_extranonce_subscribe,
    format_pong, format_submit, format_subscribe, format_suggest_difficulty, parse_stratum_host,
};
use cyd_miner_rs::time::local_offset_secs;
use cyd_miner_rs::web::{NotableShare, WebAction, last_http_activity_secs, run_http_server};
use embassy_net::tcp::TcpSocket;
use embassy_net::udp::{PacketMetadata, UdpSocket};
use embassy_net::{Runner, Stack};
use embassy_time::{Duration, Instant, Timer};
use esp_hal::gpio::AnyPin;
use esp_hal::peripherals::{GPIO5, GPIO18, GPIO19, GPIO23, I2C0, SPI3};
use esp_hal::rng::Rng;
use esp_radio::wifi::ap::AccessPointConfig;
use esp_radio::wifi::scan::ScanConfig;
use esp_radio::wifi::sta::StationConfig;
use esp_radio::wifi::{AuthenticationMethodConfig, Config as WifiModeConfig, Interface, WifiController};
use heapless::String;
use log::{info, warn};

use crate::state::*;

#[embassy_executor::task]
pub async fn net_runner_task(mut runner: Runner<'static, Interface>) {
    runner.run().await
}

#[allow(clippy::large_stack_frames)]
async fn update_wifi_scan(controller: &mut WifiController<'static>) {
    let _gate = cyd_miner_rs::TLS_GATE.lock().await;
    if let Ok(aps) = controller.scan_async(&ScanConfig::default()).await {
        let mut js: String<512> = String::new();
        let _ = js.push('[');
        for ap in aps.iter().take(10) {
            if ap.ssid.is_empty() {
                continue;
            }
            let mut item: String<96> = String::new();
            let _ = item.push_str("{\"ssid\":\"");
            let _ = cyd_miner_rs::write_json_escaped(&mut item, ap.ssid.as_str());
            let _ = write!(item, "\",\"rssi\":{}}}", ap.signal_strength);
            let need_comma = js.len() > 1;
            if js.len() + usize::from(need_comma) + item.len() < js.capacity() {
                if need_comma {
                    let _ = js.push(',');
                }
                let _ = js.push_str(&item);
            } else {
                break;
            }
        }
        let _ = js.push(']');
        if let Ok(mut g) = WIFI_SCAN_JSON.try_lock() {
            *g = Some(alloc::boxed::Box::new(js));
        }
    }
}

#[allow(clippy::large_stack_frames)]
#[embassy_executor::task]
pub async fn wifi_task(mut controller: WifiController<'static>) {
    let mut ever_connected = false;
    let mut boot_sta_fails: u8 = 0;

    loop {
        let (ssid, pw) = with_config(|cfg| (cfg.ssid.clone(), cfg.wifi_pw.clone()));

        if AP_MODE.load(Ordering::Relaxed) || ssid.is_empty() {
            WIFI_CONNECTED.store(false, Ordering::Relaxed);
            let ap_cfg = AccessPointConfig::default()
                .with_ssid("cyd-miner-setup".try_into().unwrap_or_default());
            if controller
                .set_config(&WifiModeConfig::AccessPointStation(
                    StationConfig::default(),
                    ap_cfg,
                ))
                .is_ok()
            {
                info!("Soft-AP 'cyd-miner-setup' active (192.168.4.1)");
                alloc::boxed::Box::pin(update_wifi_scan(&mut controller)).await;
            }
            let ap_started = Instant::now();
            while !WIFI_RECONNECT.load(Ordering::Relaxed) {
                if WIFI_SCAN_REQ.swap(false, Ordering::AcqRel) {
                    alloc::boxed::Box::pin(update_wifi_scan(&mut controller)).await;
                    WIFI_SCAN_DONE.fetch_add(1, Ordering::Release);
                }
                let now_s = Instant::now().as_secs() as u32;
                let web_idle = now_s.saturating_sub(last_http_activity_secs());
                if STA_FALLBACK_AP.load(Ordering::Relaxed)
                    && ap_started.elapsed() >= Duration::from_secs(600)
                    && web_idle >= 120
                {
                    info!("AP fallback idle 10m; retrying STA Wi-Fi...");
                    set_evt(EVT_REBOOT);
                    break;
                }
                Timer::after(Duration::from_millis(250)).await;
            }
            WIFI_RECONNECT.store(false, Ordering::Relaxed);
            set_evt(EVT_REBOOT);
            Timer::after(Duration::from_secs(5)).await;
            continue;
        }

        WIFI_RECONNECT.store(false, Ordering::Relaxed);
        let sta_cfg = if pw.is_empty() {
            StationConfig::default()
                .with_ssid(ssid.as_str().try_into().unwrap_or_default())
                .with_authentication(AuthenticationMethodConfig::Open)
        } else {
            StationConfig::default()
                .with_ssid(ssid.as_str().try_into().unwrap_or_default())
                .with_authentication(AuthenticationMethodConfig::WpaWpa2Personal(
                    pw.as_str().try_into().unwrap_or_default(),
                ))
        };

        if let Err(e) = controller.set_config(&WifiModeConfig::Station(sta_cfg)) {
            warn!("WiFi set_config err: {:?}", e);
            if !ever_connected {
                boot_sta_fails = boot_sta_fails.saturating_add(1);
                if boot_sta_fails >= 6 {
                    warn!("STA set_config failed 6 times; entering Soft-AP setup portal");
                    set_force_ap();
                    set_evt(EVT_REBOOT);
                    Timer::after(Duration::from_secs(5)).await;
                }
            }
            Timer::after(Duration::from_secs(3)).await;
            continue;
        }

        info!("WiFi connecting to '{}'...", ssid);
        match controller.connect_async().await {
            Ok(_) => {
                info!("WiFi connected!");
                ever_connected = true;
                boot_sta_fails = 0;
                WIFI_CONNECTED.store(true, Ordering::Relaxed);
                let mut tx_low_power = false;
                let mut tx_next_eval = Instant::now() + Duration::from_secs(5);
                let mut tx_streak: u8 = 0;
                loop {
                    let mut rssi_sample: Option<i8> = None;
                    let disconnected = {
                        let disc_fut = controller.wait_for_disconnect_async();
                        let poll_fut = async {
                            let mut ticks = 0u32;
                            loop {
                                if WIFI_RECONNECT.load(Ordering::Relaxed)
                                    || WIFI_SCAN_REQ.load(Ordering::Relaxed)
                                {
                                    break;
                                }
                                if ticks > 0
                                    && ticks.is_multiple_of(20)
                                    && let Ok(r) = controller.rssi()
                                {
                                    let r8 = r.clamp(-127, 0) as i8;
                                    WIFI_RSSI.store(r8, Ordering::Relaxed);
                                    if r8 < 0 && Instant::now() >= tx_next_eval {
                                        let want_switch = (!tx_low_power && r8 > -58)
                                            || (tx_low_power && r8 < -66);
                                        if want_switch {
                                            tx_streak = tx_streak.saturating_add(1);
                                            if tx_streak >= 2 {
                                                rssi_sample = Some(r8);
                                                break;
                                            }
                                        } else {
                                            tx_streak = 0;
                                        }
                                    }
                                }
                                ticks = ticks.wrapping_add(1);
                                Timer::after(Duration::from_millis(250)).await;
                            }
                        };
                        matches!(
                            embassy_futures::select::select(disc_fut, poll_fut).await,
                            embassy_futures::select::Either::First(_)
                        )
                    };
                    if disconnected || WIFI_RECONNECT.load(Ordering::Relaxed) {
                        break;
                    }
                    if let Some(r8) = rssi_sample {
                        tx_streak = 0;
                        tx_next_eval = Instant::now() + Duration::from_secs(30);
                        if !tx_low_power && r8 > -58 {
                            if controller.set_max_tx_power(52).is_ok() {
                                tx_low_power = true;
                                info!("WiFi RSSI {} dBm: TX power backed off to 13 dBm", r8);
                            }
                        } else if tx_low_power && r8 < -66 && controller.set_max_tx_power(78).is_ok() {
                            tx_low_power = false;
                            info!("WiFi RSSI {} dBm: TX power restored to 19.5 dBm", r8);
                        }
                    }
                    if WIFI_SCAN_REQ.swap(false, Ordering::AcqRel) {
                        alloc::boxed::Box::pin(update_wifi_scan(&mut controller)).await;
                        WIFI_SCAN_DONE.fetch_add(1, Ordering::Release);
                        if !controller.is_connected() {
                            break;
                        }
                    }
                }
                if tx_low_power {
                    let _ = controller.set_max_tx_power(78);
                }
                if WIFI_SCAN_REQ.swap(false, Ordering::AcqRel) {
                    WIFI_SCAN_DONE.fetch_add(1, Ordering::Release);
                }
                WIFI_RSSI.store(0, Ordering::Relaxed);
                WIFI_CONNECTED.store(false, Ordering::Relaxed);
                POOL_CONNECTED.store(false, Ordering::Relaxed);
                WIFI_RECONNECTS.fetch_add(1, Ordering::Relaxed);
                record_incident(Instant::now().as_secs() as u32, "wifi_drop");
                let _ = controller.disconnect_async().await;
            }
            Err(e) => {
                warn!("WiFi connect err: {:?}", e);
                WIFI_CONNECTED.store(false, Ordering::Relaxed);
                if !ever_connected {
                    boot_sta_fails = boot_sta_fails.saturating_add(1);
                    if boot_sta_fails >= 6 {
                        warn!("STA connection failed 6 times; entering Soft-AP setup portal");
                        set_force_ap();
                        set_evt(EVT_REBOOT);
                        Timer::after(Duration::from_secs(5)).await;
                    }
                }
                Timer::after(Duration::from_secs(4)).await;
            }
        }
    }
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
            let boot_epoch = BOOT_EPOCH_SECS.load(Ordering::Relaxed);
            if boot_epoch > 0 {
                boot_epoch.saturating_add(Instant::now().as_secs() as u32)
            } else {
                0
            }
        },
        || {
            OTA_ACTIVE.load(Ordering::Acquire) || has_evt(EVT_REBOOT | EVT_FACTORY_RESET)
        },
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
            let boot_epoch = BOOT_EPOCH_SECS.load(Ordering::Relaxed);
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
        || {
            OTA_ACTIVE.load(Ordering::Acquire) || has_evt(EVT_REBOOT | EVT_FACTORY_RESET)
        },
        || ENV_QNH_SYNC_REQ.swap(false, Ordering::AcqRel),
        || ENV_RESET_EXT_REQ.swap(false, Ordering::AcqRel),
        |snap, hist| {
            let need_box = SHARED_ENV_HIST.lock(|c| c.borrow().is_none());
            let new_box = if need_box {
                Some(alloc::boxed::Box::new(hist))
            } else {
                None
            };
            SHARED_ENV.lock(|c| *c.borrow_mut() = snap);
            SHARED_ENV_HIST.lock(|c| {
                let mut h_slot = c.borrow_mut();
                match *h_slot {
                    Some(ref mut b) => **b = hist,
                    None => *h_slot = new_box,
                }
            });
        },
    )
    .await
}

#[embassy_executor::task]
pub async fn mdns_task(stack: Stack<'static>) {
    run_mdns_responder(stack, || {
        let bkup = USING_BACKUP.load(Ordering::Relaxed);
        let env_sensor = SHARED_ENV.lock(|c| {
            let e = c.borrow();
            if e.connected { e.sensor.as_str() } else { "none" }
        });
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
        || CFG_GEN.load(Ordering::Relaxed),
        read_telemetry,
        read_mqtt_conn,
        |cmd| {
            let _ = PENDING_MQTT_CMD.try_send(cmd);
        },
        || OTA_ACTIVE.load(Ordering::Acquire),
        &OTA_PAUSE_SIG,
    )
    .await
}

#[embassy_executor::task]
pub async fn chain_task(stack: Stack<'static>) {
    alloc::boxed::Box::pin(run_chain_task(
        stack,
        || with_config(|c| c.currency.clone()),
        || {
            let bkup = USING_BACKUP.load(Ordering::Relaxed);
            with_config(|c| c.resolved_coin(bkup))
        },
        || with_config(|c| c.chain_api_url.clone()),
        || with_config(|c| c.local_only_chain),
        || with_config(|c| c.alert_url.clone()),
        || ALERT_QUEUE.try_receive().ok().map(|b| *b),
        || OTA_ACTIVE.load(Ordering::Relaxed),
        |st: ChainStats| {
            BLOCK_HEIGHT.store(st.block_height, Ordering::Relaxed);
            FAST_FEE_SAT.store(st.fast_fee_sat as u32, Ordering::Relaxed);
            BTC_PRICE.store(st.btc_price, Ordering::Relaxed);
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
                    let local_ip = stack.config_v4().map(|c| embassy_net::IpAddress::Ipv4(c.address.address()));
                    if local_ip != Some(ep.endpoint.addr)
                        && let Ok(s) = core::str::from_utf8(&pkt[..n])
                    {
                        let ev = cyd_miner_rs::json_str(s, &["event"]);
                        if matches!(ev, Some("hb" | "share" | "block")) {
                            let sender = cyd_miner_rs::json_str(s, &["host"]).unwrap_or("");
                            let embassy_net::IpAddress::Ipv4(v4) = ep.endpoint.addr;
                            cyd_miner_rs::web::record_lan_peer(
                                v4.octets(),
                                sender,
                                Instant::now().as_secs() as u32,
                            );
                            match ev {
                                Some("block") => {
                                    let name = if sender.is_empty() { "peer" } else { sender };
                                    info!("Fleet block celebration received from {}", name);
                                    set_evt(EVT_BLOCK_FLASH);
                                }
                                Some("share") => {
                                    set_evt(EVT_SHARE_FLASH);
                                }
                                _ => {}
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

enum OtaJob<'a, 's> {
    Upload(&'a mut TcpSocket<'s>, &'a [u8], usize, Option<&'a str>),
    Url(Stack<'static>, &'a str),
}

struct OtaActiveGuard;
impl Drop for OtaActiveGuard {
    fn drop(&mut self) {
        OTA_ACTIVE.store(false, Ordering::Release);
    }
}

fn on_ota_progress(pct: u8) {
    OTA_PROGRESS_PCT.store(pct as u32, Ordering::Release);
}

#[allow(clippy::large_stack_frames)]
async fn run_ota_job(
    job: OtaJob<'_, '_>,
    sha_opt: Option<[u8; 32]>,
    sig_opt: Option<[u8; 32]>,
) -> Result<usize, &'static str> {
    let hmac_key: Option<String<32>> =
        with_config(|c| c.active_ota_hmac_key().map(cyd_miner_rs::hstr));
    let expected_hmac = match (hmac_key.as_deref(), sig_opt) {
        (Some(k), Some(sig)) => Some((k.as_bytes(), sig)),
        (Some(_), None) => return Err("firmware hmac signature required"),
        (None, _) => None,
    };
    if OTA_ACTIVE
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err("ota already in progress");
    }
    let _ota_guard = OtaActiveGuard;
    // Wake Stratum TLS / mqtts:// so they immediately release their 17.6 KB TLS buffers.
    OTA_PAUSE_SIG.signal(());
    Timer::after(Duration::from_millis(150)).await;
    let _gate = cyd_miner_rs::TLS_GATE.lock().await;
    let _tls_active = cyd_miner_rs::TlsActiveGuard::enter();
    cyd_miner_rs::hw::record_phase(
        cyd_miner_rs::hw::PHASE_OTA,
        Instant::now().as_secs() as u32,
    );
    let mut fguard = SHARED_FLASH.lock().await;
    let Some(ref mut flash) = *fguard else {
        return Err("flash busy");
    };
    OTA_PROGRESS_PCT.store(0, Ordering::Release);
    let res = match job {
        OtaJob::Upload(sock, init_body, cl, boundary) => alloc::boxed::Box::pin(stream_ota_upload(
            sock,
            flash,
            init_body,
            cl,
            boundary,
            sha_opt,
            expected_hmac,
            enter_flash_pause,
            exit_flash_pause,
            on_ota_progress,
        ))
        .await,
        OtaJob::Url(stack, url) => alloc::boxed::Box::pin(stream_ota_from_url(
            stack,
            flash,
            url,
            sha_opt,
            expected_hmac,
            enter_flash_pause,
            exit_flash_pause,
            on_ota_progress,
        ))
        .await,
    };
    if res.is_err() {
        OTA_PROGRESS_PCT.store(255, Ordering::Release);
        ALT_OTA_META.lock(|c| {
            let mut m = c.borrow_mut();
            m.valid = false;
            m.version.clear();
            m.build_date.clear();
        });
    }
    res
}

/// Background worker for async `POST /api/ota_url` (`202 Accepted`): frees the HTTP socket immediately
/// and tracks progress via `OTA_PROGRESS_PCT` (`GET /api/system/update`).
#[allow(clippy::large_stack_frames)]
#[embassy_executor::task]
pub async fn ota_url_worker_task(stack: Stack<'static>) {
    loop {
        let req = OTA_URL_REQ.receive().await;
        let (url, sha_hex, sig_hex) = *req;
        let sha_opt = sha_hex.as_deref().and_then(cyd_miner_rs::ota::parse_sha256_hex);
        let sig_opt = sig_hex.as_deref().and_then(cyd_miner_rs::ota::parse_sha256_hex);
        info!("Async URL OTA starting: {}", url);
        match alloc::boxed::Box::pin(run_ota_job(OtaJob::Url(stack, &url), sha_opt, sig_opt)).await
        {
            Ok(n) => {
                info!("Async URL OTA complete ({} bytes), scheduling reboot", n);
                Timer::after(Duration::from_millis(500)).await;
                set_evt(EVT_REBOOT);
            }
            Err(e) => {
                warn!("Async URL OTA failed: {}", e);
                record_incident(Instant::now().as_secs() as u32, e);
            }
        }
    }
}

async fn run_ota_rollback() -> Result<&'static str, &'static str> {
    if OTA_ACTIVE
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err("ota already in progress");
    }
    let _ota_guard = OtaActiveGuard;
    let _gate = cyd_miner_rs::TLS_GATE.lock().await;
    let mut fguard = SHARED_FLASH.lock().await;
    let Some(ref mut flash) = *fguard else {
        return Err("flash busy");
    };
    rollback_ota_slot(flash, enter_flash_pause, exit_flash_pause).await
}

#[embassy_executor::task(pool_size = 4)]
pub async fn http_task(stack: Stack<'static>) {
    run_http_server(
        stack,
        read_telemetry,
        read_config,
        || CFG_GEN.load(Ordering::Acquire),
        read_history,
        read_env_history,
        read_scan_json,
        async || {
            if AP_MODE.load(Ordering::Relaxed) || WIFI_CONNECTED.load(Ordering::Relaxed) {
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
        || {
            OTA_ACTIVE
                .load(Ordering::Acquire)
                .then(|| OTA_PROGRESS_PCT.load(Ordering::Acquire).min(100) as u8)
        },
        |action| match action {
            WebAction::UpdateConfig(json_patch) => PENDING_WEB_PATCH.try_send(json_patch).is_ok(),
            WebAction::Preview(p) => PENDING_PREVIEW.try_send(p).is_ok(),
            WebAction::SetScreen(on) => {
                SCREEN_CMD.store(if on { 1 } else { 2 }, Ordering::Relaxed);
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
                POOL_SWITCH_CMD.store(target as u32, Ordering::Release);
                POOL_RECONNECT.store(true, Ordering::Release);
                true
            }
            WebAction::TestAlert => {
                let host = with_config(|c| c.resolved_hostname());
                let mut msg: String<96> = String::new();
                let _ = write!(
                    msg,
                    "Test alert from {} (cyd-miner-rs v{})",
                    host,
                    env!("CARGO_PKG_VERSION")
                );
                ALERT_QUEUE
                    .try_send(alloc::boxed::Box::new((
                        cyd_miner_rs::hstr("Test Alert"),
                        msg,
                    )))
                    .is_ok()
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
        #[allow(clippy::large_stack_frames)]
        |url, sha_hex, sig_hex| {
            if OTA_ACTIVE.load(Ordering::Acquire) {
                return Err("ota already in progress");
            }
            let hmac_req = with_config(|c| c.active_ota_hmac_key().is_some());
            if hmac_req && sig_hex.is_none() {
                return Err("firmware hmac signature required");
            }
            OTA_URL_REQ
                .try_send(alloc::boxed::Box::new((url, sha_hex, sig_hex)))
                .map_err(|_| "ota already queued")
        },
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

        let (custom_ntp, local_only) =
            with_config(|c| (c.ntp_host.clone(), c.local_only_chain));
        let host_s: String<48> = if !custom_ntp.is_empty() && (local_only || srv_idx.is_multiple_of(2))
        {
            custom_ntp
        } else if local_only {
            Timer::after(Duration::from_secs(30)).await;
            continue;
        } else {
            cyd_miner_rs::hstr(NTP_SERVERS[srv_idx % NTP_SERVERS.len()])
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
                        BOOT_EPOCH_SECS.store(boot_epoch, Ordering::Relaxed);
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
        } else {
            srv_idx = srv_idx.wrapping_add(1);
        }
        Timer::after(Duration::from_secs(if synced { 6 * 3600 } else { 15 })).await;
    }
}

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
                SHARES_STALE.fetch_add(q.len() as u32, Ordering::Relaxed);
                q.clear();
            }
        }
        *CURRENT_WORK.borrow(cs).borrow_mut() = Some(work);
    });
    ROLL_EN2_REQ.store(false, Ordering::Release);
    LAST_JOB_UPTIME_S.store(Instant::now().as_secs() as u32, Ordering::Relaxed);
    JOBS_RECV.fetch_add(1, Ordering::Relaxed);
    WORK_GEN.fetch_add(1, Ordering::Release);
    abort_hw_mining();
}

/// Non-disruptive 3s TCP probe to test primary pool reachability without dropping an active backup session.
#[inline(never)]
async fn probe_primary_reachable(stack: Stack<'static>, host: String<64>, port: u16) -> bool {
    let (dial_host, _) = parse_stratum_host(host.as_str());
    let Ok(Some(ip)) = embassy_time::with_timeout(
        Duration::from_secs(3),
        cyd_miner_rs::resolve_host(stack, dial_host),
    )
    .await
    else {
        return false;
    };
    let mut rx = [0u8; 64];
    let mut tx = [0u8; 64];
    let mut sock = TcpSocket::new(stack, &mut rx, &mut tx);
    sock.set_timeout(Some(Duration::from_secs(3)));
    if matches!(
        embassy_time::with_timeout(Duration::from_secs(3), sock.connect((ip, port))).await,
        Ok(Ok(()))
    ) {
        sock.abort();
        true
    } else {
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
            FAILOVER_RETRY_S.store(600, Ordering::Relaxed);
            FAILOVER_REASON.lock(|c| *c.borrow_mut() = cyd_miner_rs::hstr(reason));
            record_incident(Instant::now().as_secs() as u32, reason);
            let (host_name, b_host, b_port, has_alert) = with_config(|cfg| {
                (
                    cfg.resolved_hostname(),
                    cfg.backup_pool_host.clone(),
                    cfg.backup_pool_port,
                    !cfg.alert_url.is_empty(),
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
            if has_alert {
                let _ = ALERT_QUEUE.try_send(alloc::boxed::Box::new((
                    cyd_miner_rs::hstr("Pool Failover"),
                    bmsg,
                )));
            }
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
            USING_BACKUP.store(false, Ordering::Relaxed);
            FAILOVER_RETRY_S.store(0, Ordering::Relaxed);
            reconnect_backoff_s = 3;
            Timer::after(Duration::from_millis(500)).await;
            continue;
        }
        stack.wait_config_up().await;

        let switch_cmd = POOL_SWITCH_CMD.swap(0, Ordering::AcqRel);
        if POOL_RECONNECT.swap(false, Ordering::AcqRel) || switch_cmd != 0 {
            let has_bk = with_config(|cfg| !cfg.backup_pool_host.trim_ascii().is_empty());
            match switch_cmd {
                2 if has_bk => {
                    use_backup = true;
                    manual_backup = true;
                    FAILOVER_RETRY_S.store(0, Ordering::Relaxed);
                    FAILOVER_REASON.lock(|c| *c.borrow_mut() = cyd_miner_rs::hstr("manual"));
                }
                _ => {
                    use_backup = false;
                    manual_backup = false;
                    primary_fails = 0;
                    FAILOVER_RETRY_S.store(0, Ordering::Relaxed);
                    FAILOVER_REASON.lock(|c| c.borrow_mut().clear());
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
                FAILOVER_RETRY_S.store(0, Ordering::Relaxed);
                reconnect_target = None;
                FAILOVER_REASON.lock(|c| c.borrow_mut().clear());
            } else {
                FAILOVER_RETRY_S.store(600 - el, Ordering::Relaxed);
            }
        } else {
            FAILOVER_RETRY_S.store(0, Ordering::Relaxed);
        }

        let (has_backup, mut p) = with_config(|cfg| {
            let hb = !cfg.backup_pool_host.trim_ascii().is_empty();
            let ub = use_backup && hb;
            (hb, cfg.pool_params(ub))
        });
        if !has_backup {
            use_backup = false;
            manual_backup = false;
            FAILOVER_RETRY_S.store(0, Ordering::Relaxed);
        }
        let orig_use_tls = parse_stratum_host(p.host.as_str()).1;
        let mut preserve_tls = false;
        if let Some((rh, rp)) = reconnect_target.take() {
            if !rh.is_empty() {
                preserve_tls = orig_use_tls && !rh.contains("://");
                p.host = rh;
            }
            if rp > 0 {
                p.port = rp;
            }
        }
        USING_BACKUP.store(use_backup && has_backup, Ordering::Relaxed);

        let (dial_host, parsed_tls) = parse_stratum_host(p.host.as_str());
        let use_tls = parsed_tls || preserve_tls;
        if use_tls && OTA_ACTIVE.load(Ordering::Acquire) {
            // Defer TLS Stratum reconnect while OTA is running so 17.6 KB TLS RAM stays free.
            Timer::after(Duration::from_millis(500)).await;
            continue;
        }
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
            wait_pool_backoff(next_backoff(&mut reconnect_backoff_s, false), false, reconnect_target.is_some()).await;
            continue;
        };

        // Run TCP + optional TLS session in an inner scope so socket and 17.6 KB TLS buffers
        // always drop BEFORE `wait_pool_backoff`.
        let mut authorized = false;
        let mut got_job = false;
        let mut fail_tag: &str = "disconnect";
        let mut intentional_break = false;
        let mut reconnect_wait_s: Option<u64> = None;
        let mut skip_cleanup = false;

        {
            // Acquire TLS_GATE BEFORE heap floor check, TLS alloc, and TCP connect when use_tls!
            let tls_gate = if use_tls {
                let g = cyd_miner_rs::TLS_GATE.lock().await;
                if OTA_ACTIVE.load(Ordering::Acquire) {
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
                    skip_cleanup = true;
                    None
                } else {
                    match cyd_miner_rs::https::alloc_tls_bufs() {
                        Some(b) => Some(b),
                        None => {
                            warn!("Stratum TLS: low heap for TLS buffers");
                            skip_cleanup = true;
                            None
                        }
                    }
                }
            } else {
                None
            };

            let mut raw_sock = TcpSocket::new(stack, &mut rx_buf, &mut tx_buf);
            raw_sock.set_timeout(Some(Duration::from_secs(10)));
            raw_sock.set_keep_alive(Some(Duration::from_secs(30)));
            let tcp_ok = if skip_cleanup {
                false
            } else {
                matches!(
                    embassy_time::with_timeout(
                        Duration::from_secs(8),
                        raw_sock.connect((remote_ip, p.port)),
                    )
                    .await,
                    Ok(Ok(()))
                )
            };
            if !tcp_ok && !skip_cleanup {
                drop(tls_gate);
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
            } else if !skip_cleanup {
                raw_sock.set_timeout(Some(Duration::from_secs(190)));
                let (tcp_rx_raw, tcp_tx_raw) = raw_sock.split();
                let tcp_rx_cell = core::cell::RefCell::new(tcp_rx_raw);
                let tcp_tx_cell = core::cell::RefCell::new(tcp_tx_raw);

                let mut tls_conn = if let Some((ref mut tls_rx, ref mut tls_tx)) = tls_bufs {
                    let split_io = cyd_miner_rs::https::SplitTcp::new(&tcp_rx_cell, &tcp_tx_cell);
                    let tls_res = {
                        let _tls_act = cyd_miner_rs::TlsActiveGuard::enter();
                        cyd_miner_rs::https::open_tls_io(split_io, dial_host, tls_rx, tls_tx, 8).await
                    };
                    drop(tls_gate);
                    match tls_res {
                        Ok(t) => Some(t),
                        Err(e) => {
                            warn!("Stratum TLS handshake failed ({}:{}): {}", dial_host, p.port, e);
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
                        None => (TransportRx::Tcp(&tcp_rx_cell), TransportTx::Tcp(&tcp_tx_cell)),
                    };

                    info!(
                        "Stratum {} connected to {}:{}",
                        if use_tls { "TLS" } else { "TCP" },
                        dial_host,
                        p.port
                    );
                    if ever_connected_pool {
                        POOL_RECONNECTS.fetch_add(1, Ordering::Relaxed);
                    } else {
                        ever_connected_pool = true;
                    }
                    let mut msg_id = 1u32;
                    let conf_id = msg_id;
                    format_configure(conf_id, &mut tx_msg);
                    msg_id += 1;
                    let sub_id = msg_id;
                    msg_id += 1;
                    let auth_id = msg_id;
                    msg_id += 1;
                    let mut handshake_ok =
                        tx_msg.ends_with('\n') && tx_io.write_and_flush(tx_msg.as_bytes()).await.is_ok();
                    if handshake_ok {
                        format_subscribe(sub_id, &mut tx_msg);
                        handshake_ok = tx_msg.ends_with('\n')
                            && tx_io.write_and_flush(tx_msg.as_bytes()).await.is_ok();
                    }
                    if handshake_ok {
                        format_authorize(auth_id, &p.user, &p.pass, &mut tx_msg);
                        handshake_ok = tx_msg.ends_with('\n')
                            && tx_io.write_and_flush(tx_msg.as_bytes()).await.is_ok();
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
                        if p.extranonce_sub {
                            format_extranonce_subscribe(msg_id, &mut tx_msg);
                            let _ = tx_io.write_and_flush(tx_msg.as_bytes()).await;
                            msg_id += 1;
                        }
                        if p.suggest_diff > 0 {
                            format_suggest_difficulty(msg_id, p.suggest_diff, &mut tx_msg);
                            let _ = tx_io.write_and_flush(tx_msg.as_bytes()).await;
                            msg_id += 1;
                        }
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
                                            let (prim_host, prim_port) =
                                                with_config(|c| (c.pool_host.clone(), c.pool_port));
                                            if alloc::boxed::Box::pin(probe_primary_reachable(
                                                stack, prim_host, prim_port,
                                            ))
                                            .await
                                            {
                                                use_backup = false;
                                                primary_fails = 0;
                                                FAILOVER_RETRY_S.store(0, Ordering::Relaxed);
                                                reconnect_target = None;
                                                FAILOVER_REASON.lock(|c| c.borrow_mut().clear());
                                                info!(
                                                    "Primary pool reachable after 600s; switching back"
                                                );
                                                intentional_break = true;
                                                break 'session;
                                            } else {
                                                backup_started_at = Instant::now();
                                                FAILOVER_RETRY_S.store(600, Ordering::Relaxed);
                                                info!(
                                                    "Primary pool still unreachable; remaining on backup pool"
                                                );
                                            }
                                        } else {
                                            FAILOVER_RETRY_S.store(600 - el, Ordering::Relaxed);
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
                                        FAILOVER_REASON.lock(|c| c.borrow_mut().clear());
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
                                        sent_shares[((sid - first_submit_id) as usize) & 7] =
                                            (sid, sh.pool_diff, sh.share_diff, Some(Instant::now()));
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
                                            && tx_io.write_and_flush(tx_msg.as_bytes()).await.is_err()
                                        {
                                            break 'session;
                                        }
                                    }

                                    match embassy_futures::select::select4(
                                        Timer::after(Duration::from_secs(1)),
                                        SHARE_SIGNAL.wait(),
                                        OTA_PAUSE_SIG.wait(),
                                        &mut read_fut,
                                    )
                                    .await
                                    {
                                        embassy_futures::select::Either4::First(())
                                        | embassy_futures::select::Either4::Second(())
                                        | embassy_futures::select::Either4::Third(()) => {}
                                        embassy_futures::select::Either4::Fourth(res) => break res,
                                    }
                                }
                            };

                            match read_res {
                                Ok(0) | Err(_) => break 'session,
                                Ok(n) => {
                                    last_rx = Instant::now();
                                    for &b in &read_buf[..n] {
                                        let Some(ev) = decoder.feed_byte(b, conf_id, sub_id) else {
                                            continue;
                                        };
                                        match ev {
                                            StratumEvent::ConfigureOk { version_mask: m } => {
                                                version_mask = m;
                                                if m != 0 {
                                                    info!(
                                                        "Stratum BIP-310 version-rolling mask=0x{:08x}",
                                                        m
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
                                                    let mut q = SHARE_QUEUE.borrow(cs).borrow_mut();
                                                    if !q.is_empty() {
                                                        SHARES_STALE.fetch_add(
                                                            q.len() as u32,
                                                            Ordering::Relaxed,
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
                                                if tx_io.write_and_flush(tx_msg.as_bytes()).await.is_err() {
                                                    break 'session;
                                                }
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
                                                reconnect_wait_s = Some((wait_s.min(30)) as u64);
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
                                                last_job = Some(job);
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
                                                        POOL_CONNECTED.store(true, Ordering::Relaxed);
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
                                                            POOL_PING_MS.store(
                                                                t.elapsed().as_millis().min(9999)
                                                                    as u32,
                                                                Ordering::Relaxed,
                                                            );
                                                        }
                                                        sent_shares[slot_idx].3 = None;
                                                        (slot.1, slot.2)
                                                    } else {
                                                        (pool_diff, pool_diff)
                                                    };
                                                    let ns = NotableShare {
                                                        uptime_s: Instant::now().as_secs() as u32,
                                                        diff: s_diff,
                                                        accepted,
                                                    };
                                                    if !stale || accepted {
                                                        SHARED_HISTORY.lock(|c| {
                                                            let mut h = c.borrow_mut();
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
                                                                .lock(|c| c.borrow_mut().clear());
                                                        }
                                                        SHARES_OK.fetch_add(1, Ordering::Relaxed);
                                                        OK_WORK_DIFF.set(OK_WORK_DIFF.get() + s_pdiff);
                                                        set_evt(EVT_SHARE_FLASH);
                                                        UDP_CELEBRATE_SIG.signal(());
                                                        LAST_SHARE_ERR
                                                            .lock(|c| c.borrow_mut().clear());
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
                                                            .lock(|c| *c.borrow_mut() = err_s.clone());
                                                        if stale {
                                                            SHARES_STALE
                                                                .fetch_add(1, Ordering::Relaxed);
                                                            warn!(
                                                                "Share #{} stale ({})",
                                                                id, err_s
                                                            );
                                                        } else {
                                                            SHARES_REJ
                                                                .fetch_add(1, Ordering::Relaxed);
                                                            consec_rej =
                                                                consec_rej.saturating_add(1);
                                                            warn!(
                                                                "Share #{} rejected ({})",
                                                                id, err_s
                                                            );
                                                            if consec_rej >= 10 {
                                                                fail_tag = "rej_10x";
                                                                record_incident(
                                                                    Instant::now().as_secs() as u32,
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

        if skip_cleanup {
            wait_pool_backoff(next_backoff(&mut reconnect_backoff_s, false), false, reconnect_target.is_some()).await;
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
