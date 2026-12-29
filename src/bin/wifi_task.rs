use core::fmt::Write;
use core::sync::atomic::Ordering;
use cyd_miner_rs::hw::set_force_ap;
use cyd_miner_rs::logs::record_incident;
use cyd_miner_rs::web::last_http_activity_secs;
use embassy_time::{Duration, Instant, Timer};
use esp_radio::wifi::ap::AccessPointConfig;
use esp_radio::wifi::scan::ScanConfig;
use esp_radio::wifi::sta::StationConfig;
use esp_radio::wifi::{
    AuthenticationMethodConfig, Config as WifiModeConfig, PowerSaveMode, WifiController,
};
use heapless::String;
use log::{info, warn};

use crate::state::*;

#[allow(clippy::large_stack_frames)]
async fn update_wifi_scan(controller: &mut WifiController<'static>) -> bool {
    if OTA_ACTIVE.load(Ordering::Acquire) {
        return false;
    }
    let Ok(_gate) = cyd_miner_rs::TLS_GATE.try_lock() else {
        return false;
    };
    if let Ok(mut aps) = controller.scan_async(&ScanConfig::default().with_max(16)).await {
        // Sort by strongest RSSI first and deduplicate multi-BSSID mesh APs so top 10 unique SSIDs appear.
        aps.sort_by_key(|a| core::cmp::Reverse(a.signal_strength));
        let mut js: String<512> = String::new();
        let _ = js.push('[');
        let mut seen: heapless::Vec<heapless::String<32>, 10> = heapless::Vec::new();
        for ap in aps.iter() {
            if ap.ssid.is_empty() || seen.iter().any(|s| s.as_str() == ap.ssid.as_str()) {
                continue;
            }
            if seen.push(cyd_miner_rs::hstr(ap.ssid.as_str())).is_err() {
                break;
            }
            let open = matches!(ap.auth_method, Some(esp_radio::wifi::AuthenticationMethod::None));
            let mut item: String<112> = String::new();
            let _ = item.push_str("{\"ssid\":\"");
            let _ = cyd_miner_rs::write_json_escaped(&mut item, ap.ssid.as_str());
            let _ = write!(
                item,
                "\",\"rssi\":{},\"ch\":{},\"open\":{}}}",
                ap.signal_strength, ap.channel, open
            );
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
        WIFI_SCAN_JSON.with_mut(|slot| {
            *slot = Some(alloc::boxed::Box::new(js));
        });
        return true;
    }
    false
}

#[allow(clippy::large_stack_frames)]
#[embassy_executor::task]
pub async fn wifi_task(mut controller: WifiController<'static>) {
    let mut ever_connected = false;
    let mut boot_sta_fails: u8 = 0;

    loop {
        let (ssid, pw) = with_config(|cfg| (cfg.ssid.clone(), cfg.wifi_pw.clone()));

        if AP_MODE.get() || ssid.is_empty() {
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
                if WIFI_SCAN_REQ.swap(false, Ordering::AcqRel)
                    && alloc::boxed::Box::pin(update_wifi_scan(&mut controller)).await
                {
                    WIFI_SCAN_DONE.fetch_add(1, Ordering::Release);
                }
                let now_s = Instant::now().as_secs() as u32;
                let web_idle = now_s.saturating_sub(last_http_activity_secs());
                if STA_FALLBACK_AP.get()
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

        if controller.set_config(&WifiModeConfig::Station(sta_cfg)).is_err() {
            warn!("WiFi set_config err");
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
        let conn_res = embassy_futures::select::select(
            embassy_time::with_timeout(Duration::from_secs(20), controller.connect_async()),
            async {
                while !WIFI_RECONNECT.load(Ordering::Relaxed) {
                    Timer::after(Duration::from_millis(250)).await;
                }
            },
        )
        .await;
        match conn_res {
            embassy_futures::select::Either::First(Ok(Ok(_))) => {
                info!("WiFi connected!");
                ever_connected = true;
                boot_sta_fails = 0;
                WIFI_CONNECTED.store(true, Ordering::Relaxed);
                let _ = controller.set_power_saving(PowerSaveMode::None);
                let mut ps_min = false;
                let mut tx_low_power = false;
                let mut tx_next_eval = Instant::now() + Duration::from_secs(5);
                let mut tx_streak: u8 = 0;
                loop {
                    let mut rssi_sample: Option<i8> = None;
                    let mut want_ps_min = ps_min;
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
                                let now_s = Instant::now().as_secs() as u32;
                                let http_idle = now_s.saturating_sub(last_http_activity_secs()) >= 15;
                                let desired_ps = (!MINING_ENABLED.load(Ordering::Relaxed)
                                    || THERMAL_THROTTLE.load(Ordering::Relaxed)
                                    || ECO_MODE.load(Ordering::Relaxed))
                                    && !OTA_ACTIVE.load(Ordering::Acquire)
                                    && !cyd_miner_rs::tls_active()
                                    && http_idle;
                                if desired_ps != ps_min {
                                    want_ps_min = desired_ps;
                                    break;
                                }
                                if ticks > 0
                                    && ticks.is_multiple_of(20)
                                    && let Ok(r) = controller.rssi()
                                {
                                    let r8 = r.clamp(-127, 0) as i8;
                                    WIFI_RSSI.set(r8);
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
                    if want_ps_min != ps_min {
                        let mode = if want_ps_min {
                            PowerSaveMode::Minimum
                        } else {
                            PowerSaveMode::None
                        };
                        if controller.set_power_saving(mode).is_ok() {
                            ps_min = want_ps_min;
                        }
                    }
                    if let Some(r8) = rssi_sample {
                        tx_streak = 0;
                        tx_next_eval = Instant::now() + Duration::from_secs(30);
                        if !tx_low_power && r8 > -58 {
                            if controller.set_max_tx_power(52).is_ok() {
                                tx_low_power = true;
                                info!("WiFi RSSI {} dBm: TX power backed off to 13 dBm", r8);
                            }
                        } else if tx_low_power
                            && r8 < -66
                            && controller.set_max_tx_power(78).is_ok()
                        {
                            tx_low_power = false;
                            info!("WiFi RSSI {} dBm: TX power restored to 19.5 dBm", r8);
                        }
                    }
                    if WIFI_SCAN_REQ.swap(false, Ordering::AcqRel) {
                        if alloc::boxed::Box::pin(update_wifi_scan(&mut controller)).await {
                            WIFI_SCAN_DONE.fetch_add(1, Ordering::Release);
                        }
                        if !controller.is_connected() {
                            break;
                        }
                    }
                }
                if ps_min {
                    let _ = controller.set_power_saving(PowerSaveMode::None);
                }
                if tx_low_power {
                    let _ = controller.set_max_tx_power(78);
                }
                if WIFI_SCAN_REQ.swap(false, Ordering::AcqRel) {
                    WIFI_SCAN_DONE.fetch_add(1, Ordering::Release);
                }
                WIFI_RSSI.set(0);
                WIFI_CONNECTED.store(false, Ordering::Relaxed);
                POOL_CONNECTED.store(false, Ordering::Relaxed);
                WIFI_RECONNECTS.inc();
                record_incident(Instant::now().as_secs() as u32, "wifi_drop");
                let _ = controller.disconnect_async().await;
            }
            embassy_futures::select::Either::Second(()) => {
                info!("WiFi connect interrupted by config update");
                let _ = controller.disconnect_async().await;
            }
            embassy_futures::select::Either::First(_) => {
                warn!("WiFi connect err/timeout");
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
