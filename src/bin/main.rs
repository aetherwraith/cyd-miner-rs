#![no_std]
#![no_main]
#![deny(
    clippy::mem_forget,
    reason = "mem::forget is generally not safe to do with esp_hal types, especially those \
    holding buffers for the duration of a data transfer."
)]
#![deny(clippy::large_stack_frames)]

use core::cell::{Cell, RefCell};
use core::fmt::Write;
use core::net::Ipv4Addr;
use core::sync::atomic::{AtomicBool, AtomicI8, AtomicU32, Ordering};
use critical_section::Mutex as CsMutex;
use cyd_miner_rs::chain::{ChainStats, run_chain_task};
use cyd_miner_rs::cli::{CliStatus, handle_cli_line};
use cyd_miner_rs::config::{MinerConfig, load_config, save_config};
use cyd_miner_rs::dns::{run_ap_dhcp_server, run_captive_dns};
use cyd_miner_rs::hw::{
    clear_boot_loop_guard, finish_tsens_sample, record_boot_attempt, reset_reason_str,
    set_force_ap, start_tsens_sample, take_force_ap,
};
use cyd_miner_rs::mdns::run_mdns_responder;
use cyd_miner_rs::mqtt::{MqttCmd, MqttConnCfg, run_mqtt_client};
use cyd_miner_rs::ota::{stream_ota_from_url, stream_ota_upload, validate_ota_on_boot};
use cyd_miner_rs::sha256_miner::{
    HW_FALSE_HITS, PlCtx, PreparedHeader, abort_hw_mining, hash_to_difficulty, mine_chunk_hw,
    mine_chunk_hw_ctx, mine_chunk_sw, sha256d,
};
use cyd_miner_rs::stratum::{
    PreparedWork, StratumEvent, StratumJob, StratumLineDecoder, build_header,
    compact_nbits_to_diff, format_authorize, format_configure, format_extranonce_subscribe,
    format_pong, format_submit, format_subscribe, format_suggest_difficulty, hash_meets_nbits,
};
use cyd_miner_rs::time::{SolarCache, local_offset_secs};
use cyd_miner_rs::touch::TouchXpt2046;
use cyd_miner_rs::ui::{
    ScreenTab, UiSnapshot, dim_rgb565, draw_full, draw_info_buttons, draw_ota_progress,
    draw_touch_cal_target, draw_update_diff, rgb888_to_rgb565,
};
use cyd_miner_rs::web::{
    ConfigPatch, HistorySnapshot, NotableShare, PreviewPatch, WebAction, WebTelemetry,
    apply_config_patch, last_http_activity_secs, run_http_server,
};
use embassy_executor::Spawner;
use embassy_net::dns::DnsQueryType;
use embassy_net::tcp::TcpSocket;
use embassy_net::udp::{PacketMetadata, UdpSocket};
use embassy_net::{Config as NetConfig, Runner, Stack, StackResources};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_sync::mutex::Mutex;
use embassy_sync::signal::Signal;
use embassy_time::{Duration, Instant, Timer};
use embedded_hal_bus::spi::ExclusiveDevice;
use embedded_io_async::Write as AsyncWrite;
use esp_backtrace as _;
use esp_hal::Blocking;
use esp_hal::analog::adc::{Adc, AdcConfig, Attenuation};
use esp_hal::clock::CpuClock;
use esp_hal::delay::Delay;
use esp_hal::{dma_rx_buffer, dma_tx_buffer};
use esp_hal::flash::{Config as FlashConfig, Flash, MultiCoreStrategy};
use esp_hal::gpio::{DriveMode, Input, InputConfig, Level, Output, OutputConfig, Pull};
use esp_hal::ledc::channel::{self, ChannelIFace};
use esp_hal::ledc::timer::{self, TimerIFace};
use esp_hal::ledc::{LSGlobalClkSource, Ledc, LowSpeed};
use esp_hal::rng::Rng;
use esp_hal::sha::Sha;
use esp_hal::spi::Mode;
use esp_hal::spi::master::{Config as SpiConfig, Spi};
use esp_hal::system::{CpuControl, Stack as CoreStack, software_reset};
use esp_hal::time::Rate;
use esp_hal::timer::timg::{MwdtStage, TimerGroup};
use esp_hal::uart::{Config as UartConfig, Uart};
use esp_radio::wifi::ap::AccessPointConfig;
use esp_radio::wifi::scan::ScanConfig;
use esp_radio::wifi::sta::StationConfig;
use esp_radio::wifi::{AuthenticationMethodConfig, Config as WifiModeConfig, Interface, WifiController};
use heapless::{String, Vec};
use log::{info, warn};
use mipidsi::Builder;
use mipidsi::dcs::{InterfaceExt, SetInvertMode};
use mipidsi::interface::SpiInterface;
use mipidsi::models::ILI9341Rgb565;
use mipidsi::options::{ColorInversion, ColorOrder, Orientation, Rotation};
use static_cell::StaticCell;

extern crate alloc;

esp_bootloader_esp_idf::esp_app_desc!();

/// Bitcoin Genesis Block header (80 bytes, nonce = 2083236893 = 0x7c2bac1d).
fn genesis_header() -> [u8; 80] {
    let mut h = [0u8; 80];
    h[0..4].copy_from_slice(&1u32.to_le_bytes());
    let merkle: [u8; 32] = [
        0x3b, 0xa3, 0xed, 0xfd, 0x7a, 0x7b, 0x12, 0xb2,
        0x7a, 0xc7, 0x2c, 0x3e, 0x67, 0x76, 0x8f, 0x61,
        0x7f, 0xc8, 0x1b, 0xc3, 0x88, 0x8a, 0x51, 0x32,
        0x3a, 0x9f, 0xb8, 0xaa, 0x4b, 0x1e, 0x5e, 0x4a,
    ];
    h[36..68].copy_from_slice(&merkle);
    h[68..72].copy_from_slice(&1231006505u32.to_le_bytes());
    h[72..76].copy_from_slice(&0x1d00_ffffu32.to_le_bytes());
    h[76..80].copy_from_slice(&2083236893u32.to_le_bytes());
    h
}

fn verify_genesis(sha: &mut Sha<'_>) -> bool {
    let hdr = genesis_header();
    let full = sha256d(&hdr);
    let full_ok = full[28..32] == [0, 0, 0, 0];
    let prep = PreparedHeader::from_header(&hdr);
    let sw_ok = matches!(mine_chunk_sw(&prep, 2083236890, 10).0, Some((2083236893, _)));
    let (hw_res, _) = mine_chunk_hw(sha, &hdr, 2083236893, 1);
    let hw_ok = matches!(hw_res, Some((2083236893, _)));
    let nbits_ok = hash_meets_nbits(&full, &[0x1D, 0x00, 0xFF, 0xFF])
        && !hash_meets_nbits(&full, &[0x1C, 0x00, 0xFF, 0xFF]);
    info!(
        "Genesis self-test: full={} sw={} hw={} nbits={}",
        full_ok, sw_ok, hw_ok, nbits_ok
    );
    full_ok && sw_ok && hw_ok && nbits_ok
}

#[derive(Clone)]
struct ShareSubmit {
    job_id: String<64>,
    en2_hex: String<16>,
    ntime_hex: String<10>,
    nonce: u32,
    version_bits: Option<u32>,
    pool_diff: f64,
    share_diff: f64,
}

// Shared telemetry & mining state
static SW_HASHES: AtomicU32 = AtomicU32::new(0);
static HW_HASHES: AtomicU32 = AtomicU32::new(0);
static BEST_DIFF: CsMutex<Cell<f64>> = CsMutex::new(Cell::new(0.0));
static SESSION_BEST: CsMutex<Cell<f64>> = CsMutex::new(Cell::new(0.0));
static POOL_DIFF: CsMutex<Cell<f64>> = CsMutex::new(Cell::new(1.0));
static SHARES_OK: AtomicU32 = AtomicU32::new(0);
static SHARES_REJ: AtomicU32 = AtomicU32::new(0);
static SHARES_STALE: AtomicU32 = AtomicU32::new(0);
static OTA_PROGRESS_PCT: AtomicU32 = AtomicU32::new(255);
static THERMAL_THROTTLE: AtomicBool = AtomicBool::new(false);
static POOL_PING_MS: AtomicU32 = AtomicU32::new(0);
static USING_BACKUP: AtomicBool = AtomicBool::new(false);
static SHARE_FLASH: AtomicBool = AtomicBool::new(false);
static BOOT_EPOCH_SECS: AtomicU32 = AtomicU32::new(0);
static JOBS_RECV: AtomicU32 = AtomicU32::new(0);
static WIFI_CONNECTED: AtomicBool = AtomicBool::new(false);
static POOL_CONNECTED: AtomicBool = AtomicBool::new(false);
static WORK_GEN: AtomicU32 = AtomicU32::new(0);
static CONFIG_DIRTY: AtomicBool = AtomicBool::new(false);
static WIFI_RECONNECT: AtomicBool = AtomicBool::new(false);
static POOL_RECONNECT: AtomicBool = AtomicBool::new(false);
static FLASH_PAUSE: AtomicBool = AtomicBool::new(false);
static CORE1_PAUSED: AtomicBool = AtomicBool::new(false);
static BRIGHTNESS_PCT: AtomicU32 = AtomicU32::new(25);
static IDENTIFY_REQ: AtomicBool = AtomicBool::new(false);
static UDP_CELEBRATE_TX: AtomicBool = AtomicBool::new(false);
static BLOCK_HEIGHT: AtomicU32 = AtomicU32::new(0);
static FAST_FEE_SAT: AtomicU32 = AtomicU32::new(0);
static BTC_PRICE: AtomicU32 = AtomicU32::new(0);
static SCREEN_CMD: AtomicU32 = AtomicU32::new(0); // 1=on, 2=off
static HAS_DUAL_OTA: AtomicBool = AtomicBool::new(false);
static REBOOT_REQ: AtomicBool = AtomicBool::new(false);
static FACTORY_RESET_REQ: AtomicBool = AtomicBool::new(false);
static CFG_GEN: AtomicU32 = AtomicU32::new(1);
static AP_MODE: AtomicBool = AtomicBool::new(false);
static STA_FALLBACK_AP: AtomicBool = AtomicBool::new(false);
static OTA_ACTIVE: AtomicBool = AtomicBool::new(false);
static BLOCKS_FOUND: AtomicU32 = AtomicU32::new(0);
static BLOCK_FOUND_FLASH: AtomicBool = AtomicBool::new(false);
static NET_DIFF: CsMutex<Cell<f64>> = CsMutex::new(Cell::new(0.0));
static WIFI_RSSI: AtomicI8 = AtomicI8::new(0);
static FAILOVER_RETRY_S: AtomicU32 = AtomicU32::new(0);
static FAILOVER_REASON: CsMutex<RefCell<String<32>>> = CsMutex::new(RefCell::new(String::new()));
static LAST_SHARE_ERR: CsMutex<RefCell<String<64>>> = CsMutex::new(RefCell::new(String::new()));
static TOUCH_CAL_REQ: AtomicBool = AtomicBool::new(false);
static HW_THERMAL_SLEEP: AtomicBool = AtomicBool::new(false);
static ROLL_EN2_REQ: AtomicBool = AtomicBool::new(false);
static WIFI_SCAN_REQ: AtomicBool = AtomicBool::new(false);
static WIFI_SCAN_DONE: AtomicU32 = AtomicU32::new(0);
static SAFE_MODE_AP: AtomicBool = AtomicBool::new(false);
static WIFI_SCAN_JSON: Mutex<CriticalSectionRawMutex, String<512>> = Mutex::new(String::new());
static OTA_SLOT: Mutex<CriticalSectionRawMutex, &'static str> = Mutex::new("factory");
static SHARED_FLASH: Mutex<CriticalSectionRawMutex, Option<Flash<'static, Blocking>>> =
    Mutex::new(None);
static PENDING_MQTT_CMD: Channel<CriticalSectionRawMutex, MqttCmd, 4> = Channel::new();

fn build_sta_v4(cfg: &MinerConfig) -> embassy_net::ConfigV4 {
    if let Ok(ip) = cfg.static_ip.trim().parse::<embassy_net::Ipv4Address>() {
        let prefix = cyd_miner_rs::mask_to_prefix(&cfg.static_mask).unwrap_or(24);
        let gateway = cfg.static_gw.trim().parse::<embassy_net::Ipv4Address>().ok();
        let mut static_cfg = embassy_net::StaticConfigV4 {
            address: embassy_net::Ipv4Cidr::new(ip, prefix),
            gateway,
            dns_servers: Default::default(),
        };
        if let Ok(d) = cfg.static_dns.trim().parse::<embassy_net::Ipv4Address>() {
            let _ = static_cfg.dns_servers.push(d);
        } else if let Some(gw) = gateway {
            let _ = static_cfg.dns_servers.push(gw);
        }
        embassy_net::ConfigV4::Static(static_cfg)
    } else {
        embassy_net::ConfigV4::Dhcp(Default::default())
    }
}

#[esp_hal::ram]
fn park_core1_in_iram() {
    CORE1_PAUSED.store(true, Ordering::Release);
    while FLASH_PAUSE.load(Ordering::Acquire) {}
    CORE1_PAUSED.store(false, Ordering::Release);
}

async fn enter_flash_pause() {
    FLASH_PAUSE.store(true, Ordering::Release);
    abort_hw_mining();
    while !CORE1_PAUSED.load(Ordering::Acquire) {
        abort_hw_mining();
        Timer::after(Duration::from_millis(1)).await;
    }
}

async fn exit_flash_pause() {
    FLASH_PAUSE.store(false, Ordering::Release);
    while CORE1_PAUSED.load(Ordering::Acquire) {
        Timer::after(Duration::from_millis(1)).await;
    }
}

async fn with_flash_paused<R, F: core::future::Future<Output = R>>(f: F) -> R {
    enter_flash_pause().await;
    let res = f.await;
    exit_flash_pause().await;
    res
}

static SHARED_CFG: CsMutex<RefCell<Option<MinerConfig>>> = CsMutex::new(RefCell::new(None));
static SHARED_TELEMETRY: CsMutex<RefCell<Option<WebTelemetry>>> = CsMutex::new(RefCell::new(None));
static SHARED_HISTORY: CsMutex<RefCell<HistorySnapshot>> = CsMutex::new(RefCell::new(HistorySnapshot {
    rate_1m: [0; 60],
    temp_1m: [0; 60],
    count: 0,
    notable: [NotableShare {
        uptime_s: 0,
        diff: 0.0,
        accepted: false,
    }; 8],
    notable_len: 0,
}));
static OK_WORK_DIFF: CsMutex<Cell<f64>> = CsMutex::new(Cell::new(0.0));
static PENDING_WEB_PATCH: Channel<CriticalSectionRawMutex, alloc::boxed::Box<ConfigPatch>, 2> =
    Channel::new();
static PENDING_PREVIEW: Channel<CriticalSectionRawMutex, PreviewPatch, 4> = Channel::new();
static RECONNECT_TARGET: Mutex<CriticalSectionRawMutex, Option<(String<64>, u16)>> =
    Mutex::new(None);
static CURRENT_WORK: Mutex<CriticalSectionRawMutex, Option<PreparedWork>> = Mutex::new(None);
static SHARE_QUEUE: CsMutex<RefCell<Vec<ShareSubmit, 8>>> = CsMutex::new(RefCell::new(Vec::new()));
static SHARE_SIGNAL: Signal<CriticalSectionRawMutex, ()> = Signal::new();

static mut APP_CORE_STACK: CoreStack<4096> = CoreStack::new();
static NET_RESOURCES: StaticCell<StackResources<12>> = StaticCell::new();

const fn disp_rotation(flip: bool) -> Rotation {
    if flip {
        Rotation::Deg270
    } else {
        Rotation::Deg90
    }
}

fn update_best_diff(hash: &[u8; 32]) -> f64 {
    let diff = hash_to_difficulty(hash);
    critical_section::with(|cs| {
        let sb = SESSION_BEST.borrow(cs);
        if diff > sb.get() {
            sb.set(diff);
        }
        let ab = BEST_DIFF.borrow(cs);
        if diff > ab.get() {
            ab.set(diff);
        }
    });
    diff
}

fn maybe_queue_share(work: &PreparedWork, nonce: u32, version_bits: Option<u32>, hash: &[u8; 32]) {
    let diff = update_best_diff(hash);
    if hash_meets_nbits(hash, &work.nbits) {
        BLOCKS_FOUND.fetch_add(1, Ordering::AcqRel);
        BLOCK_FOUND_FLASH.store(true, Ordering::Release);
        UDP_CELEBRATE_TX.store(true, Ordering::Relaxed);
    }
    if POOL_CONNECTED.load(Ordering::Relaxed) && diff >= work.pool_diff {
        let pushed = critical_section::with(|cs| {
            SHARE_QUEUE
                .borrow(cs)
                .borrow_mut()
                .push(ShareSubmit {
                    job_id: work.job_id.clone(),
                    en2_hex: work.extranonce2_hex.clone(),
                    ntime_hex: work.ntime_hex.clone(),
                    nonce,
                    version_bits,
                    pool_diff: work.pool_diff,
                    share_diff: diff,
                })
                .is_ok()
        });
        if pushed {
            SHARE_SIGNAL.signal(());
        }
    }
}

#[embassy_executor::task]
async fn net_runner_task(mut runner: Runner<'static, Interface>) {
    runner.run().await
}

async fn update_wifi_scan(controller: &mut WifiController<'static>) {
    let _gate = cyd_miner_rs::TLS_GATE.lock().await;
    if let Ok(aps) = controller.scan_async(&ScanConfig::default()).await {
        let mut js: String<512> = String::new();
        let _ = js.push('[');
        for ap in aps.iter().take(10) {
            if ap.ssid.is_empty() {
                continue;
            }
            if js.len() > 1 {
                let _ = js.push(',');
            }
            let mut item: String<96> = String::new();
            let _ = item.push_str("{\"ssid\":\"");
            cyd_miner_rs::write_json_escaped(&mut item, ap.ssid.as_str());
            let _ = write!(item, "\",\"rssi\":{}}}", ap.signal_strength);
            if js.len() + item.len() + 1 < js.capacity() {
                let _ = js.push_str(&item);
            } else {
                break;
            }
        }
        let _ = js.push(']');
        if let Ok(mut g) = WIFI_SCAN_JSON.try_lock() {
            *g = js;
        }
    }
}

#[embassy_executor::task]
async fn wifi_task(mut controller: WifiController<'static>) {
    let mut ever_connected = false;
    let mut boot_sta_fails: u8 = 0;

    loop {
        let (ssid, pw) = {
            let cfg = read_config();
            (cfg.ssid, cfg.wifi_pw)
        };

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
                update_wifi_scan(&mut controller).await;
            }
            let ap_started = Instant::now();
            while !WIFI_RECONNECT.load(Ordering::Relaxed) {
                if WIFI_SCAN_REQ.swap(false, Ordering::AcqRel) {
                    update_wifi_scan(&mut controller).await;
                    WIFI_SCAN_DONE.fetch_add(1, Ordering::Release);
                }
                let now_s = Instant::now().as_secs() as u32;
                let web_idle = now_s.saturating_sub(last_http_activity_secs());
                if STA_FALLBACK_AP.load(Ordering::Relaxed)
                    && ap_started.elapsed() >= Duration::from_secs(600)
                    && web_idle >= 120
                {
                    info!("AP fallback idle 10m; retrying STA Wi-Fi...");
                    REBOOT_REQ.store(true, Ordering::Relaxed);
                    break;
                }
                Timer::after(Duration::from_millis(250)).await;
            }
            WIFI_RECONNECT.store(false, Ordering::Relaxed);
            REBOOT_REQ.store(true, Ordering::Relaxed);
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
                loop {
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
                                if ticks % 20 == 0 {
                                    if let Ok(r) = controller.rssi() {
                                        WIFI_RSSI.store(r.clamp(-127, 0) as i8, Ordering::Relaxed);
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
                    if WIFI_SCAN_REQ.swap(false, Ordering::AcqRel) {
                        update_wifi_scan(&mut controller).await;
                        WIFI_SCAN_DONE.fetch_add(1, Ordering::Release);
                        if !controller.is_connected() {
                            break;
                        }
                    }
                }
                WIFI_SCAN_REQ.store(false, Ordering::Relaxed);
                WIFI_RSSI.store(0, Ordering::Relaxed);
                WIFI_CONNECTED.store(false, Ordering::Relaxed);
                POOL_CONNECTED.store(false, Ordering::Relaxed);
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
                        REBOOT_REQ.store(true, Ordering::Relaxed);
                        Timer::after(Duration::from_secs(5)).await;
                    }
                }
                Timer::after(Duration::from_secs(4)).await;
            }
        }
    }
}

#[embassy_executor::task]
async fn mdns_task(stack: Stack<'static>) {
    run_mdns_responder(stack, || with_config(|c| cyd_miner_rs::hstr(c.resolved_hostname()))).await
}

fn with_config<R>(f: impl FnOnce(&MinerConfig) -> R) -> R {
    critical_section::with(|cs| {
        let g = SHARED_CFG.borrow(cs).borrow();
        f(g.as_ref().expect("cfg init"))
    })
}

fn read_telemetry() -> WebTelemetry {
    critical_section::with(|cs| SHARED_TELEMETRY.borrow(cs).borrow().clone()).unwrap_or_default()
}

fn read_config() -> MinerConfig {
    with_config(|c| c.clone())
}

fn read_mqtt_conn() -> Option<MqttConnCfg> {
    with_config(|c| {
        if !c.mqtt_enabled || c.mqtt_host.trim().is_empty() {
            return None;
        }
        Some(MqttConnCfg {
            host: c.mqtt_host.clone(),
            port: c.mqtt_port,
            topic: c.mqtt_topic.clone(),
            user: c.mqtt_user.clone(),
            pass: c.mqtt_pass.clone(),
            hostname: cyd_miner_rs::hstr(c.resolved_hostname()),
        })
    })
}

fn read_history() -> HistorySnapshot {
    critical_section::with(|cs| SHARED_HISTORY.borrow(cs).borrow().clone())
}

#[embassy_executor::task]
async fn mqtt_task(stack: Stack<'static>) {
    run_mqtt_client(
        stack,
        || CFG_GEN.load(Ordering::Relaxed),
        read_telemetry,
        read_mqtt_conn,
        |cmd| {
            let _ = PENDING_MQTT_CMD.try_send(cmd);
        },
    )
    .await
}

#[embassy_executor::task]
async fn chain_task(stack: Stack<'static>) {
    run_chain_task(
        stack,
        || with_config(|c| c.currency.clone()),
        || {
            let bkup = USING_BACKUP.load(Ordering::Relaxed);
            with_config(|c| c.resolved_coin(bkup))
        },
        || OTA_ACTIVE.load(Ordering::Relaxed),
        |st: ChainStats| {
            BLOCK_HEIGHT.store(st.block_height, Ordering::Relaxed);
            FAST_FEE_SAT.store(st.fast_fee_sat as u32, Ordering::Relaxed);
            BTC_PRICE.store(st.btc_price, Ordering::Relaxed);
        },
    )
    .await
}

#[embassy_executor::task]
async fn udp_celebration_task(stack: Stack<'static>) {
    let mut rx_meta = [PacketMetadata::EMPTY; 2];
    let mut rx_buf = [0u8; 256];
    let mut tx_meta = [PacketMetadata::EMPTY; 2];
    let mut tx_buf = [0u8; 256];
    let mut msg: String<128> = String::new();
    let mut pkt = [0u8; 192];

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

        loop {
            if !stack.is_link_up() {
                break;
            }
            if UDP_CELEBRATE_TX.swap(false, Ordering::AcqRel) {
                let host = with_config(|c| c.worker.clone());
                msg.clear();
                let _ = msg.push_str("{\"event\":\"share\",\"host\":");
                cyd_miner_rs::write_json_str(&mut msg, &host);
                let _ = write!(
                    msg,
                    ",\"best\":{:.2}}}",
                    critical_section::with(|cs| SESSION_BEST.borrow(cs).get())
                );
                let _ = sock
                    .send_to(msg.as_bytes(), (Ipv4Addr::BROADCAST, 33339))
                    .await;
            }

            if let Ok(Ok((n, _))) =
                embassy_time::with_timeout(Duration::from_millis(200), sock.recv_from(&mut pkt)).await
            {
                if n > 0 {
                    SHARE_FLASH.store(true, Ordering::Relaxed);
                }
            }
        }
        Timer::after(Duration::from_secs(2)).await;
    }
}

#[embassy_executor::task]
async fn captive_dns_task(stack: Stack<'static>) {
    run_captive_dns(stack, [192, 168, 4, 1]).await
}

#[embassy_executor::task]
async fn ap_dhcp_task(stack: Stack<'static>) {
    run_ap_dhcp_server(stack, [192, 168, 4, 1]).await
}

fn read_scan_json() -> String<512> {
    WIFI_SCAN_JSON
        .try_lock()
        .map(|g| {
            if g.is_empty() {
                cyd_miner_rs::hstr("[]")
            } else {
                g.clone()
            }
        })
        .unwrap_or_else(|_| cyd_miner_rs::hstr("[]"))
}

enum OtaJob<'a, 's> {
    Upload(&'a mut TcpSocket<'s>, &'a [u8], usize, Option<&'a str>),
    Url(Stack<'static>, &'a str),
}

async fn run_ota_job(job: OtaJob<'_, '_>, sha_opt: Option<[u8; 32]>) -> Result<usize, &'static str> {
    if OTA_ACTIVE
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err("ota already in progress");
    }
    let _gate = cyd_miner_rs::TLS_GATE.lock().await;
    let mut fguard = SHARED_FLASH.lock().await;
    let Some(ref mut flash) = *fguard else {
        OTA_ACTIVE.store(false, Ordering::Release);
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
            enter_flash_pause,
            exit_flash_pause,
            |pct| {
                OTA_PROGRESS_PCT.store(pct as u32, Ordering::Release);
            },
        ))
        .await,
        OtaJob::Url(stack, url) => alloc::boxed::Box::pin(stream_ota_from_url(
            stack,
            flash,
            url,
            sha_opt,
            enter_flash_pause,
            exit_flash_pause,
            |pct| {
                OTA_PROGRESS_PCT.store(pct as u32, Ordering::Release);
            },
        ))
        .await,
    };
    OTA_PROGRESS_PCT.store(255, Ordering::Release);
    OTA_ACTIVE.store(false, Ordering::Release);
    res
}

#[embassy_executor::task(pool_size = 3)]
async fn http_task(stack: Stack<'static>) {
    run_http_server(
        stack,
        read_telemetry,
        read_config,
        || CFG_GEN.load(Ordering::Acquire),
        read_history,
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
            read_scan_json()
        },
        || OTA_ACTIVE.load(Ordering::Acquire),
        |action| match action {
            WebAction::UpdateConfig(patch) => PENDING_WEB_PATCH.try_send(patch).is_ok(),
            WebAction::Preview(p) => PENDING_PREVIEW.try_send(p).is_ok(),
            WebAction::SetScreen(on) => {
                SCREEN_CMD.store(if on { 1 } else { 2 }, Ordering::Relaxed);
                true
            }
            WebAction::Identify => {
                IDENTIFY_REQ.store(true, Ordering::Relaxed);
                true
            }
            WebAction::CalibrateTouch => {
                TOUCH_CAL_REQ.store(true, Ordering::Relaxed);
                true
            }
            WebAction::Reboot => {
                REBOOT_REQ.store(true, Ordering::Relaxed);
                true
            }
            WebAction::FactoryReset => {
                FACTORY_RESET_REQ.store(true, Ordering::Relaxed);
                true
            }
        },
        async |sock, init_body, cl, boundary, sha_opt| {
            alloc::boxed::Box::pin(run_ota_job(OtaJob::Upload(sock, init_body, cl, boundary), sha_opt))
                .await
        },
        async |url, sha_opt| {
            alloc::boxed::Box::pin(run_ota_job(OtaJob::Url(stack, url), sha_opt)).await
        },
    )
    .await
}

#[embassy_executor::task]
async fn sntp_task(stack: Stack<'static>) {
    let mut rx_meta = [PacketMetadata::EMPTY; 2];
    let mut rx_buf = [0u8; 128];
    let mut tx_meta = [PacketMetadata::EMPTY; 2];
    let mut tx_buf = [0u8; 128];

    loop {
        if !WIFI_CONNECTED.load(Ordering::Relaxed) || !stack.is_link_up() {
            Timer::after(Duration::from_secs(2)).await;
            continue;
        }
        stack.wait_config_up().await;

        let addr = match stack.dns_query("pool.ntp.org", DnsQueryType::A).await {
            Ok(addrs) if !addrs.is_empty() => addrs[0],
            _ => {
                Timer::after(Duration::from_secs(30)).await;
                continue;
            }
        };

        let mut sock = UdpSocket::new(stack, &mut rx_meta, &mut rx_buf, &mut tx_meta, &mut tx_buf);
        if sock.bind(0).is_err() {
            Timer::after(Duration::from_secs(30)).await;
            continue;
        }

        let mut pkt = [0u8; 48];
        pkt[0] = 0x1B; // LI=0, VN=3, Mode=3 (client)
        if sock.send_to(&pkt, (addr, 123)).await.is_ok() {
            let mut resp = [0u8; 48];
            if let Ok(Ok((n, _))) =
                embassy_time::with_timeout(Duration::from_secs(4), sock.recv_from(&mut resp)).await
            {
                if n >= 48 && (resp[0] >> 6) != 3 && (1..=15).contains(&resp[1]) {
                    let ntp_secs = u32::from_be_bytes([resp[40], resp[41], resp[42], resp[43]]);
                    const NTP_UNIX_DELTA: u32 = 2_208_988_800;
                    // Wrapping delta handles NTP Era 0 (2023..2036) and Era 1 (2036..2106)
                    let unix = ntp_secs.wrapping_sub(NTP_UNIX_DELTA);
                    if ntp_secs != 0 && unix >= 1_700_000_000 {
                        let boot_epoch = unix.saturating_sub(Instant::now().as_secs() as u32);
                        BOOT_EPOCH_SECS.store(boot_epoch, Ordering::Relaxed);
                        info!("SNTP synced (unix={})", unix);
                        Timer::after(Duration::from_secs(6 * 3600)).await;
                        continue;
                    }
                }
            }
        }
        Timer::after(Duration::from_secs(30)).await;
    }
}

#[embassy_executor::task]
async fn stratum_task(stack: Stack<'static>) {
    let mut rx_buf = [0u8; 2048];
    let mut tx_buf = [0u8; 512];
    let mut read_buf = [0u8; 1024];
    let mut decoder = StratumLineDecoder::new();
    let mut tx_msg: String<384> = String::new();
    let mut en2_counter = Rng::new().random().max(1);
    let mut primary_fails = 0u8;
    let mut use_backup = false;
    let mut backup_started_at = Instant::now();
    let mut reconnect_backoff_s: u64 = 3;

    loop {
        if !WIFI_CONNECTED.load(Ordering::Relaxed) || !stack.is_link_up() {
            POOL_CONNECTED.store(false, Ordering::Relaxed);
            USING_BACKUP.store(false, Ordering::Relaxed);
            FAILOVER_RETRY_S.store(0, Ordering::Relaxed);
            reconnect_backoff_s = 3;
            Timer::after(Duration::from_millis(500)).await;
            continue;
        }
        stack.wait_config_up().await;

        if POOL_RECONNECT.swap(false, Ordering::AcqRel) {
            use_backup = false;
            primary_fails = 0;
            reconnect_backoff_s = 3;
            critical_section::with(|cs| {
                FAILOVER_REASON.borrow(cs).borrow_mut().clear();
            });
        }
        let cfg = read_config();

        if use_backup {
            let el = backup_started_at.elapsed().as_secs() as u32;
            if el >= 600 {
                use_backup = false;
                primary_fails = 0;
                FAILOVER_RETRY_S.store(0, Ordering::Relaxed);
                critical_section::with(|cs| {
                    FAILOVER_REASON.borrow(cs).borrow_mut().clear();
                });
            } else {
                FAILOVER_RETRY_S.store(600 - el, Ordering::Relaxed);
            }
        } else {
            FAILOVER_RETRY_S.store(0, Ordering::Relaxed);
        }
        let has_backup = !cfg.backup_pool_host.trim().is_empty();
        if !has_backup {
            use_backup = false;
            FAILOVER_RETRY_S.store(0, Ordering::Relaxed);
        }
        let mut p = cfg.pool_params(use_backup);
        if let Some((rh, rp)) = RECONNECT_TARGET.lock().await.take() {
            if !rh.is_empty() {
                p.host = rh;
            }
            if rp > 0 {
                p.port = rp;
            }
        }
        USING_BACKUP.store(use_backup && has_backup, Ordering::Relaxed);

        let record_fail = |use_backup: &mut bool,
                           primary_fails: &mut u8,
                           backup_started_at: &mut Instant,
                           reason: &str| {
            if !*use_backup {
                *primary_fails = primary_fails.saturating_add(1);
                if has_backup && *primary_fails >= 3 {
                    *use_backup = true;
                    *backup_started_at = Instant::now();
                    FAILOVER_RETRY_S.store(600, Ordering::Relaxed);
                    critical_section::with(|cs| {
                        *FAILOVER_REASON.borrow(cs).borrow_mut() = cyd_miner_rs::hstr(reason);
                    });
                    warn!(
                        "Switching to backup pool {}:{} ({})",
                        cfg.backup_pool_host, cfg.backup_pool_port, reason
                    );
                }
            }
        };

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

        let Some(remote_ip) = cyd_miner_rs::resolve_host(stack, p.host.as_str()).await else {
            warn!("DNS lookup failed for {}", p.host);
            record_fail(&mut use_backup, &mut primary_fails, &mut backup_started_at, "dns");
            let w = next_backoff(&mut reconnect_backoff_s, false);
            for _ in 0..(w * 2) {
                if POOL_RECONNECT.load(Ordering::Relaxed) || !WIFI_CONNECTED.load(Ordering::Relaxed) {
                    break;
                }
                Timer::after(Duration::from_millis(500)).await;
            }
            continue;
        };

        let mut socket = TcpSocket::new(stack, &mut rx_buf, &mut tx_buf);
        socket.set_timeout(Some(Duration::from_secs(190)));
        if let Err(e) = socket.connect((remote_ip, p.port)).await {
            warn!("Stratum TCP connect failed ({}): {:?}", p.host, e);
            record_fail(&mut use_backup, &mut primary_fails, &mut backup_started_at, "tcp");
            let w = next_backoff(&mut reconnect_backoff_s, false);
            for _ in 0..(w * 2) {
                if POOL_RECONNECT.load(Ordering::Relaxed) || !WIFI_CONNECTED.load(Ordering::Relaxed) {
                    break;
                }
                Timer::after(Duration::from_millis(500)).await;
            }
            continue;
        }

        info!("Stratum TCP connected to {}:{}", p.host, p.port);
        let mut msg_id = 1u32;
        let conf_id = msg_id;
        format_configure(conf_id, &mut tx_msg);
        if socket.write_all(tx_msg.as_bytes()).await.is_err() {
            record_fail(&mut use_backup, &mut primary_fails, &mut backup_started_at, "tx");
            Timer::after(Duration::from_secs(next_backoff(&mut reconnect_backoff_s, false))).await;
            continue;
        }
        msg_id += 1;
        let sub_id = msg_id;
        format_subscribe(sub_id, &mut tx_msg);
        if socket.write_all(tx_msg.as_bytes()).await.is_err() {
            record_fail(&mut use_backup, &mut primary_fails, &mut backup_started_at, "tx");
            Timer::after(Duration::from_secs(next_backoff(&mut reconnect_backoff_s, false))).await;
            continue;
        }
        msg_id += 1;
        let auth_id = msg_id;
        format_authorize(auth_id, &p.user, &p.pass, &mut tx_msg);
        if socket.write_all(tx_msg.as_bytes()).await.is_err() {
            record_fail(&mut use_backup, &mut primary_fails, &mut backup_started_at, "tx");
            Timer::after(Duration::from_secs(next_backoff(&mut reconnect_backoff_s, false))).await;
            continue;
        }
        msg_id += 1;
        if p.extranonce_sub {
            format_extranonce_subscribe(msg_id, &mut tx_msg);
            let _ = socket.write_all(tx_msg.as_bytes()).await;
            msg_id += 1;
        }
        if p.suggest_diff > 0 {
            format_suggest_difficulty(msg_id, p.suggest_diff, &mut tx_msg);
            let _ = socket.write_all(tx_msg.as_bytes()).await;
            msg_id += 1;
        }
        let first_submit_id = msg_id;

        let mut sub_info = None;
        let mut early_job: Option<StratumJob> = None;
        let mut last_job: Option<StratumJob> = None;
        let mut version_mask = 0u32;
        let mut authorized = false;
        let mut got_job = false;
        let mut pool_diff = 1.0_f64;
        let mut share_sent_at: Option<Instant> = None;
        let mut last_rx = Instant::now();
        let mut sent_shares = [(0u32, 1.0_f64, 0.0_f64); 8];
        let mut consec_rej = 0u8;
        decoder.clear();

        let publish_job = async |job: &StratumJob,
                                 sub: &cyd_miner_rs::stratum::SubscribeInfo,
                                 en2_counter: &mut u32,
                                 version_mask: u32,
                                 pool_diff: f64,
                                 clear_stale: bool| {
            let en2_val = *en2_counter;
            *en2_counter = en2_val.wrapping_add(1);
            let mut en2 = [0u8; 8];
            let len = sub.extranonce2_size.min(8);
            let raw = en2_val.to_le_bytes();
            for i in 0..len.min(4) {
                en2[i] = raw[i];
            }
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
            critical_section::with(|cs| {
                NET_DIFF.borrow(cs).set(ndiff);
                if clear_stale && job.clean_jobs {
                    let mut q = SHARE_QUEUE.borrow(cs).borrow_mut();
                    if !q.is_empty() {
                        SHARES_STALE.fetch_add(q.len() as u32, Ordering::Relaxed);
                        q.clear();
                    }
                }
            });
            {
                let mut cw = CURRENT_WORK.lock().await;
                *cw = Some(work);
            }
            ROLL_EN2_REQ.store(false, Ordering::Release);
            JOBS_RECV.fetch_add(1, Ordering::Relaxed);
            WORK_GEN.fetch_add(1, Ordering::Release);
            abort_hw_mining();
        };

        ROLL_EN2_REQ.store(false, Ordering::Relaxed);
        let mut fail_tag: &str = "disconnect";
        let mut intentional_break = false;
        'session: loop {
            if !WIFI_CONNECTED.load(Ordering::Relaxed)
                || WIFI_RECONNECT.load(Ordering::Relaxed)
                || POOL_RECONNECT.load(Ordering::Relaxed)
            {
                intentional_break = true;
                break;
            }
            if use_backup {
                let el = backup_started_at.elapsed().as_secs() as u32;
                if el >= 600 {
                    use_backup = false;
                    primary_fails = 0;
                    FAILOVER_RETRY_S.store(0, Ordering::Relaxed);
                    critical_section::with(|cs| {
                        FAILOVER_REASON.borrow(cs).borrow_mut().clear();
                    });
                    info!("Backup window elapsed (600s); retrying primary pool");
                    intentional_break = true;
                    break;
                }
                FAILOVER_RETRY_S.store(600 - el, Ordering::Relaxed);
            }
            if last_rx.elapsed() >= Duration::from_secs(180) {
                fail_tag = "silence_180s";
                break;
            }
            if ROLL_EN2_REQ.swap(false, Ordering::AcqRel) {
                if let (Some(sub), Some(job)) = (sub_info.as_ref(), last_job.as_ref()) {
                    info!("Rolling extranonce2 (nonce/version window exhausted)");
                    publish_job(job, sub, &mut en2_counter, version_mask, pool_diff, false).await;
                }
            }

            // Flush any queued shares first (FIFO via remove(0) since len <= 8)
            while let Some(sh) = critical_section::with(|cs| {
                let mut q = SHARE_QUEUE.borrow(cs).borrow_mut();
                if q.is_empty() { None } else { Some(q.remove(0)) }
            }) {
                let sid = msg_id;
                sent_shares[((sid - first_submit_id) as usize) & 7] =
                    (sid, sh.pool_diff, sh.share_diff);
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
                if share_sent_at.is_none() {
                    share_sent_at = Some(Instant::now());
                }
                if socket.write_all(tx_msg.as_bytes()).await.is_err() {
                    break 'session;
                }
            }

            match embassy_futures::select::select3(
                Timer::after(Duration::from_secs(1)),
                SHARE_SIGNAL.wait(),
                socket.read(&mut read_buf),
            )
            .await
            {
                embassy_futures::select::Either3::First(())
                | embassy_futures::select::Either3::Second(()) => {}
                embassy_futures::select::Either3::Third(Ok(0))
                | embassy_futures::select::Either3::Third(Err(_)) => break,
                embassy_futures::select::Either3::Third(Ok(n)) => {
                    last_rx = Instant::now();
                    for &b in &read_buf[..n] {
                        let Some(ev) = decoder.feed_byte(b, conf_id, sub_id) else {
                            continue;
                        };
                        match ev {
                            StratumEvent::ConfigureOk { version_mask: m } => {
                                version_mask = m;
                                if m != 0 {
                                    info!("Stratum BIP-310 version-rolling mask=0x{:08x}", m);
                                }
                            }
                            StratumEvent::SubscribeOk(info) => {
                                info!(
                                    "Stratum subscribed (en2_size={})",
                                    info.extranonce2_size
                                );
                                sub_info = Some(info);
                                if let (Some(sub), Some(job)) = (sub_info.as_ref(), early_job.take()) {
                                    got_job = true;
                                    primary_fails = 0;
                                    publish_job(&job, sub, &mut en2_counter, version_mask, pool_diff, true)
                                        .await;
                                    last_job = Some(job);
                                }
                            }
                            StratumEvent::SetExtranonce(info) => {
                                info!("Stratum extranonce updated (en2_size={})", info.extranonce2_size);
                                sub_info = Some(info);
                                if let (Some(sub), Some(job)) = (sub_info.as_ref(), last_job.as_ref()) {
                                    publish_job(job, sub, &mut en2_counter, version_mask, pool_diff, true).await;
                                }
                            }
                            StratumEvent::Ping { id } => {
                                format_pong(id, &mut tx_msg);
                                if socket.write_all(tx_msg.as_bytes()).await.is_err() {
                                    break 'session;
                                }
                            }
                            StratumEvent::Reconnect { host, port, wait_s } => {
                                warn!("Stratum client.reconnect requested (wait={}s)", wait_s);
                                if host.is_some() || port.is_some() {
                                    *RECONNECT_TARGET.lock().await = Some((
                                        host.unwrap_or_default(),
                                        port.unwrap_or(p.port),
                                    ));
                                }
                                if wait_s > 0 {
                                    Timer::after(Duration::from_secs(wait_s.min(30) as u64)).await;
                                }
                                break 'session;
                            }
                            StratumEvent::SetDifficulty(d) => {
                                pool_diff = d;
                                critical_section::with(|cs| {
                                    POOL_DIFF.borrow(cs).set(d);
                                });
                                info!("Stratum difficulty: {}", d);
                            }
                            StratumEvent::Notify(job) => {
                                if let Some(ref sub) = sub_info {
                                    got_job = true;
                                    primary_fails = 0;
                                    publish_job(&job, sub, &mut en2_counter, version_mask, pool_diff, true).await;
                                    last_job = Some(job);
                                } else {
                                    early_job = Some(job);
                                }
                            }
                            StratumEvent::ShareReply { id, accepted, stale, error } => {
                                if id == auth_id {
                                    if accepted {
                                        authorized = true;
                                        reconnect_backoff_s = 3;
                                        POOL_CONNECTED.store(true, Ordering::Relaxed);
                                        if !use_backup {
                                            primary_fails = 0;
                                            critical_section::with(|cs| {
                                                FAILOVER_REASON.borrow(cs).borrow_mut().clear();
                                            });
                                        }
                                        info!("Stratum authorized!");
                                    } else {
                                        fail_tag = "auth";
                                        warn!("Stratum authorize failed; reconnecting...");
                                        break 'session;
                                    }
                                } else if id >= first_submit_id {
                                    if let Some(t) = share_sent_at.take() {
                                        POOL_PING_MS.store(
                                            t.elapsed().as_millis().min(9999) as u32,
                                            Ordering::Relaxed,
                                        );
                                    }
                                    let slot = sent_shares[((id - first_submit_id) as usize) & 7];
                                    let (s_pdiff, s_diff) = if slot.0 == id {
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
                                        critical_section::with(|cs| {
                                            let mut h = SHARED_HISTORY.borrow(cs).borrow_mut();
                                            let n = (h.notable_len as usize).min(h.notable.len());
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
                                        SHARES_OK.fetch_add(1, Ordering::Relaxed);
                                        critical_section::with(|cs| {
                                            let cell = OK_WORK_DIFF.borrow(cs);
                                            cell.set(cell.get() + s_pdiff);
                                        });
                                        SHARE_FLASH.store(true, Ordering::Relaxed);
                                        UDP_CELEBRATE_TX.store(true, Ordering::Relaxed);
                                        critical_section::with(|cs| {
                                            LAST_SHARE_ERR.borrow(cs).borrow_mut().clear();
                                        });
                                        info!("Share #{} ACCEPTED!", id);
                                    } else {
                                        let err_s = error.unwrap_or_else(|| {
                                            cyd_miner_rs::hstr(if stale { "stale" } else { "rejected" })
                                        });
                                        critical_section::with(|cs| {
                                            *LAST_SHARE_ERR.borrow(cs).borrow_mut() = err_s.clone();
                                        });
                                        if stale {
                                            SHARES_STALE.fetch_add(1, Ordering::Relaxed);
                                            warn!("Share #{} stale ({})", id, err_s);
                                        } else {
                                            SHARES_REJ.fetch_add(1, Ordering::Relaxed);
                                            consec_rej = consec_rej.saturating_add(1);
                                            warn!("Share #{} rejected ({})", id, err_s);
                                            if consec_rej >= 10 {
                                                fail_tag = "rej_10x";
                                                warn!("10x consecutive share rejections; reconnecting/failing over");
                                                record_fail(
                                                    &mut use_backup,
                                                    &mut primary_fails,
                                                    &mut backup_started_at,
                                                    "rej_10x",
                                                );
                                                intentional_break = true;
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

        if !intentional_break && (!authorized || !got_job) {
            record_fail(&mut use_backup, &mut primary_fails, &mut backup_started_at, fail_tag);
        }
        POOL_CONNECTED.store(false, Ordering::Relaxed);
        ROLL_EN2_REQ.store(false, Ordering::Relaxed);
        *CURRENT_WORK.lock().await = None;
        critical_section::with(|cs| {
            SHARE_QUEUE.borrow(cs).borrow_mut().clear();
            POOL_DIFF.borrow(cs).set(1.0);
        });
        let wait_s = next_backoff(&mut reconnect_backoff_s, (authorized && got_job) || intentional_break);
        warn!("Stratum disconnected; reconnecting in {}s...", wait_s);
        for _ in 0..(wait_s * 2) {
            if POOL_RECONNECT.load(Ordering::Relaxed) || RECONNECT_TARGET.lock().await.is_some() {
                break;
            }
            Timer::after(Duration::from_millis(500)).await;
        }
    }
}

#[allow(
    clippy::large_stack_frames,
    reason = "display buffer and initialization live in main"
)]
#[esp_rtos::main]
async fn main(spawner: Spawner) -> ! {
    esp_println::println!("CYD-MINER-RS: early boot");
    cyd_miner_rs::logs::init_logger(log::LevelFilter::Info);

    let config = esp_hal::Config::default().with_cpu_clock(CpuClock::max());
    let peripherals = esp_hal::init(config);

    esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: 98768);

    let timg0 = TimerGroup::new(peripherals.TIMG0);
    esp_rtos::start(timg0.timer0);

    let timg1 = TimerGroup::new(peripherals.TIMG1);
    let mut wdt = timg1.wdt;
    wdt.set_timeout(MwdtStage::Stage0, esp_hal::time::Duration::from_secs(30));
    wdt.enable();

    let reset_reason = reset_reason_str();
    info!("cyd-miner-rs booting on ESP32-2432S028R (reset={})...", reset_reason);

    let mut flash = Flash::new(
        peripherals.FLASH,
        FlashConfig::default().with_multi_core_strategy(unsafe { MultiCoreStrategy::ignore() }),
    )
    .expect("Flash init");
    let (dual_ota, ota_slot) = validate_ota_on_boot(&mut flash);
    HAS_DUAL_OTA.store(dual_ota, Ordering::Relaxed);
    {
        let mut sguard = OTA_SLOT.lock().await;
        *sguard = ota_slot;
    }
    info!("OTA partition check: has_dual_ota={} slot={}", dual_ota, ota_slot);
    let mut cfg = load_config(&mut flash);
    {
        let mut fguard = SHARED_FLASH.lock().await;
        *fguard = Some(flash);
    }
    critical_section::with(|cs| {
        BEST_DIFF.borrow(cs).set(cfg.best_diff);
    });
    BLOCKS_FOUND.store(cfg.blocks_found, Ordering::Relaxed);
    SHARES_OK.store(cfg.shares_ok_total, Ordering::Relaxed);
    SHARES_REJ.store(cfg.shares_rej_total, Ordering::Relaxed);
    SHARES_STALE.store(cfg.shares_stale_total, Ordering::Relaxed);
    BRIGHTNESS_PCT.store(cfg.brightness.clamp(1, 100) as u32, Ordering::Relaxed);
    critical_section::with(|cs| {
        *SHARED_CFG.borrow(cs).borrow_mut() = Some(cfg.clone());
    });
    info!(
        "Loaded config: ssid='{}' pw_set={} pool={}:{} worker={}",
        cfg.ssid,
        !cfg.wifi_pw.is_empty(),
        cfg.pool_host,
        cfg.pool_port,
        cfg.worker
    );

    // UART0 RX/TX for Serial CLI (GPIO1=TX, GPIO3=RX)
    let mut uart0 = Uart::new(peripherals.UART0, UartConfig::default().with_baudrate(115200))
        .expect("UART0 init")
        .with_tx(peripherals.GPIO1)
        .with_rx(peripherals.GPIO3);

    // Backlight GPIO 21 + Active-low RGB LED (R=4, G=17, B=16) via LEDC PWM
    let mut ledc = Ledc::new(peripherals.LEDC);
    ledc.set_global_slow_clock(LSGlobalClkSource::APBClk);
    let mut bl_timer = ledc.timer::<LowSpeed>(timer::Number::Timer0);
    bl_timer
        .configure(timer::config::Config {
            duty: timer::config::Duty::Duty8Bit,
            clock_source: timer::LSClockSource::APBClk,
            frequency: Rate::from_khz(5),
        })
        .expect("BL timer");
    let mut bl_ch = ledc.channel(channel::Number::Channel0, peripherals.GPIO21);
    bl_ch
        .configure(channel::config::Config {
            timer: &bl_timer,
            duty_pct: cfg.brightness.min(100),
            drive_mode: DriveMode::PushPull,
        })
        .expect("BL channel");

    let mut rgb_timer = ledc.timer::<LowSpeed>(timer::Number::Timer1);
    rgb_timer
        .configure(timer::config::Config {
            duty: timer::config::Duty::Duty8Bit,
            clock_source: timer::LSClockSource::APBClk,
            frequency: Rate::from_khz(5),
        })
        .expect("RGB timer");
    let mut ch_r = ledc.channel(channel::Number::Channel1, peripherals.GPIO4);
    let mut ch_g = ledc.channel(channel::Number::Channel2, peripherals.GPIO17);
    let mut ch_b = ledc.channel(channel::Number::Channel3, peripherals.GPIO16);
    for ch in [&mut ch_r, &mut ch_g, &mut ch_b] {
        ch.configure(channel::config::Config {
            timer: &rgb_timer,
            duty_pct: 100, // active-low OFF
            drive_mode: DriveMode::PushPull,
        })
        .expect("RGB channel");
    }
    let _ = ch_r.set_duty(60); // Boot red pulse

    // Display SPI2 with DMA
    let dma_rx_buf = dma_rx_buffer!(32).expect("DMA rx buf");
    let dma_tx_buf = dma_tx_buffer!(2048).expect("DMA tx buf");
    let spi = Spi::new(
        peripherals.SPI2,
        SpiConfig::default()
            .with_frequency(Rate::from_mhz(60))
            .with_mode(Mode::_0),
    )
    .expect("SPI2 init")
    .with_sck(peripherals.GPIO14)
    .with_mosi(peripherals.GPIO13)
    .with_miso(peripherals.GPIO12)
    .with_dma(peripherals.DMA_SPI2)
    .with_buffers(dma_rx_buf, dma_tx_buf);

    let cs = Output::new(peripherals.GPIO15, Level::High, OutputConfig::default());
    let dc = Output::new(peripherals.GPIO2, Level::Low, OutputConfig::default());
    let spi_dev = ExclusiveDevice::new_no_delay(spi, cs).expect("SPI device");

    let mut di_buf = [0u8; 2048];
    let di = SpiInterface::new(spi_dev, dc, &mut di_buf);
    let mut delay = Delay::new();
    let mut display = Builder::new(ILI9341Rgb565, di)
        .orientation(Orientation::new().rotate(disp_rotation(cfg.flip_display)))
        .color_order(ColorOrder::Rgb)
        .invert_colors(if cfg.invert_colors {
            ColorInversion::Inverted
        } else {
            ColorInversion::Normal
        })
        .display_size(240, 320)
        .init(&mut delay)
        .expect("ILI9341 init");

    // Onboard LDR on GPIO34 (ADC1) for automatic ambient-light backlight
    let mut adc1_cfg = AdcConfig::new();
    let mut ldr_pin = adc1_cfg.enable_pin(peripherals.GPIO34, Attenuation::_11dB);
    let mut adc1 = Adc::new(peripherals.ADC1, adc1_cfg).expect("ADC1 init");
    let mut ldr_smooth: u32 = 1500;

    let boot_btn = Input::new(peripherals.GPIO0, InputConfig::default().with_pull(Pull::Up));

    let mut touch = TouchXpt2046 {
        clk: Output::new(peripherals.GPIO25, Level::Low, OutputConfig::default()),
        cs: Output::new(peripherals.GPIO33, Level::High, OutputConfig::default()),
        mosi: Output::new(peripherals.GPIO32, Level::Low, OutputConfig::default()),
        miso: Input::new(peripherals.GPIO39, InputConfig::default()),
        irq: Input::new(peripherals.GPIO36, InputConfig::default().with_pull(Pull::Up)),
    };

    let mut sha = Sha::new(peripherals.SHA);
    let genesis_ok = verify_genesis(&mut sha);
    if genesis_ok {
        let _ = ch_r.set_duty(100);
        let _ = ch_g.set_duty(60);
        let _ = ch_b.set_duty(100);
    }

    // Initialize WiFi + embassy-net (AP captive portal if SSID empty, BOOT held, STA fallback, or 3x rapid boot guard)
    let rtc_force_ap = take_force_ap();
    let boot_fail_count = record_boot_attempt();
    let safe_mode = boot_fail_count >= 3 && !cfg.ssid.is_empty();
    if safe_mode {
        clear_boot_loop_guard();
        warn!("Safe-Mode Soft-AP active after {} rapid resets (cause={})!", boot_fail_count, reset_reason);
    }
    let ap_mode = cfg.ssid.is_empty() || rtc_force_ap || safe_mode || boot_btn.is_low();
    AP_MODE.store(ap_mode, Ordering::Relaxed);
    SAFE_MODE_AP.store(safe_mode, Ordering::Relaxed);
    STA_FALLBACK_AP.store(rtc_force_ap && !cfg.ssid.is_empty(), Ordering::Relaxed);
    let wifi_ctrl = WifiController::new(peripherals.WIFI, Default::default())
        .expect("WiFi controller init");
    let wifi_iface = if ap_mode {
        Interface::access_point()
    } else {
        Interface::station()
    };
    let rng = Rng::new();
    let seed = (rng.random() as u64) << 32 | (rng.random() as u64);
    let net_res = NET_RESOURCES.init(StackResources::new());
    let net_cfg = if ap_mode {
        NetConfig::ipv4_static(embassy_net::StaticConfigV4 {
            address: embassy_net::Ipv4Cidr::new(embassy_net::Ipv4Address::new(192, 168, 4, 1), 24),
            gateway: Some(embassy_net::Ipv4Address::new(192, 168, 4, 1)),
            dns_servers: Default::default(),
        })
    } else {
        let mut nc = NetConfig::default();
        nc.ipv4 = build_sta_v4(&cfg);
        nc
    };
    let (stack, runner) = embassy_net::new(wifi_iface, net_cfg, net_res, seed);

    spawner.spawn(net_runner_task(runner).expect("spawn net"));
    spawner.spawn(wifi_task(wifi_ctrl).expect("spawn wifi"));
    spawner.spawn(http_task(stack).expect("spawn http0"));
    spawner.spawn(http_task(stack).expect("spawn http1"));
    spawner.spawn(http_task(stack).expect("spawn http2"));
    if ap_mode {
        spawner.spawn(captive_dns_task(stack).expect("spawn dns"));
        spawner.spawn(ap_dhcp_task(stack).expect("spawn dhcp"));
    } else {
        spawner.spawn(sntp_task(stack).expect("spawn sntp"));
        spawner.spawn(stratum_task(stack).expect("spawn stratum"));
        spawner.spawn(mdns_task(stack).expect("spawn mdns"));
        spawner.spawn(mqtt_task(stack).expect("spawn mqtt"));
        spawner.spawn(chain_task(stack).expect("spawn chain"));
        spawner.spawn(udp_celebration_task(stack).expect("spawn udp33339"));
    }

    let default_hdr = genesis_header();

    // Core 1 dedicated pipelined HW SHA miner (zero WiFi/display interrupts)
    let mut cpu_ctrl = CpuControl::new(peripherals.CPU_CTRL);
    let _app_core = cpu_ctrl
        .start_app_core(
            unsafe { &mut *core::ptr::addr_of_mut!(APP_CORE_STACK) },
            move || {
                let mut local_gen = 0u32;
                let mut active_work: Option<PreparedWork> = None;
                let mut hw_hdr = default_hdr;
                let mut hw_ctx = PlCtx::from_header(&hw_hdr);
                let mut cur_vbits: Option<u32> = None;
                let mut nonce_done_in_ver: u64 = 0;
                let mut roll_sent = false;
                const HW_CHUNK: u32 = 262_144;

                loop {
                    if FLASH_PAUSE.load(Ordering::Acquire) {
                        park_core1_in_iram();
                    }
                    let g = WORK_GEN.load(Ordering::Acquire);
                    if g != local_gen {
                        if let Ok(guard) = CURRENT_WORK.try_lock() {
                            if let Some(ref w) = *guard {
                                hw_hdr = w.header;
                                hw_ctx = PlCtx::from_header(&hw_hdr);
                                cur_vbits = w.version_bits;
                                active_work = Some(w.clone());
                                local_gen = g;
                                nonce_done_in_ver = 0;
                                roll_sent = false;
                            }
                        }
                    }
                    if FLASH_PAUSE.load(Ordering::Acquire) {
                        continue;
                    }

                    let hw_sleep = HW_THERMAL_SLEEP.load(Ordering::Relaxed);
                    let chunk = if hw_sleep { 32_768 } else { HW_CHUNK };
                    let (hw_res, hw_done) =
                        mine_chunk_hw_ctx(&mut sha, &mut hw_ctx, &hw_hdr, chunk);
                    if let Some((hit_nonce, hash)) = hw_res {
                        if let Some(ref w) = active_work {
                            maybe_queue_share(w, hit_nonce, cur_vbits, &hash);
                        } else {
                            update_best_diff(&hash);
                        }
                    }
                    HW_HASHES.fetch_add(hw_done, Ordering::Relaxed);
                    nonce_done_in_ver = nonce_done_in_ver.saturating_add(hw_done as u64);
                    if hw_sleep {
                        let t0 = esp_hal::time::Instant::now();
                        while t0.elapsed() < esp_hal::time::Duration::from_millis(60) {
                            if FLASH_PAUSE.load(Ordering::Acquire) {
                                park_core1_in_iram();
                            }
                            if WORK_GEN.load(Ordering::Acquire) != local_gen {
                                break;
                            }
                            core::hint::spin_loop();
                        }
                    }
                    if let Some(ref w) = active_work {
                        if w.version_mask != 0 && nonce_done_in_ver >= 0x8000_0000u64 {
                            // Pure in-IRAM BIP-310 version roll across mask bits before hitting Stratum en2 roll
                            let base_ver = u32::from_le_bytes([w.header[0], w.header[1], w.header[2], w.header[3]]);
                            let orig_bits = base_ver & w.version_mask;
                            let next_bits = cyd_miner_rs::step_version_mask(cur_vbits.unwrap_or(orig_bits), w.version_mask);
                            let rolled = (base_ver & !w.version_mask) | next_bits;
                            hw_hdr[0..4].copy_from_slice(&rolled.to_le_bytes());
                            hw_ctx.set_version_le(rolled);
                            cur_vbits = Some(next_bits);
                            nonce_done_in_ver = 0;
                            if next_bits == orig_bits && !roll_sent {
                                ROLL_EN2_REQ.store(true, Ordering::Release);
                                roll_sent = true;
                            }
                        } else if w.version_mask == 0 && !roll_sent && nonce_done_in_ver >= 2_000_000_000 {
                            ROLL_EN2_REQ.store(true, Ordering::Release);
                            roll_sent = true;
                        }
                    }
                }
            },
        )
        .expect("start Core 1");

    let mut snap = UiSnapshot::default();
    snap.genesis_ok = genesis_ok;
    snap.ap_mode = ap_mode;
    snap.safe_mode = safe_mode;
    snap.night_dim = cfg.night_dim;
    snap.ota_slot = ota_slot;
    snap.blocks_found = cfg.blocks_found;
    snap.flip_display = cfg.flip_display;
    snap.invert_colors = cfg.invert_colors;
    snap.brightness = cfg.brightness;
    snap.auto_brightness = cfg.auto_brightness;
    snap.shares_stale = cfg.shares_stale_total;
    let _ = snap.hostname.push_str(cfg.resolved_hostname());
    snap.worker = cfg.worker.clone();
    snap.pool_host.clear();
    let _ = snap.pool_host.push_str(&cfg.pool_host);
    snap.pool_port = cfg.pool_port;
    snap.coin = cfg.resolved_coin(false);
    snap.accent = rgb888_to_rgb565(cfg.accent_rgb);
    snap.accent_dim = dim_rgb565(snap.accent);
    snap.reset_reason = reset_reason;
    let _ = draw_full(&mut display, &snap);
    let mut prev_snap: Option<UiSnapshot> = Some(snap.clone());

    let mut sw_gen = 0u32;
    let mut sw_work: Option<PreparedWork> = None;
    let mut sw_prep = PreparedHeader::from_header(&default_hdr);
    let mut sw_nonce = 0u32;
    let mut last_tick = Instant::now();
    let mut last_disp = Instant::now();
    let mut last_activity = Instant::now();
    let mut last_btn_press = Instant::now();
    let mut last_best_save = Instant::now();
    let mut screen_on = true;
    let mut last_rgb_pwm: (u8, u8, u8) = (255, 255, 255);
    let mut last_rgb_tick = Instant::now();
    let mut ota_prev_pct: u32 = 255;
    start_tsens_sample();
    delay.delay_micros(250);
    let mut temp_smooth: f32 = finish_tsens_sample().unwrap_or(45.0) + (cfg.temp_offset as f32);
    start_tsens_sample();
    let mut solar_cache = SolarCache::new();
    let mut last_night_frac: f32 = 0.0;
    let mut night_wake_until: Option<Instant> = None;
    let mut cleared_boot_guard = false;
    let mut preview = PreviewPatch::default();
    let mut last_stats_save = Instant::now();
    let mut share_flash_until: Option<Instant> = None;
    let mut block_alert_until: Option<Instant> = None;
    let mut identify_until: Option<Instant> = None;
    let mut last_sw = 0u32;
    let mut last_hw = 0u32;
    let start_time = Instant::now();
    let mut last_touch = Instant::now();
    let mut touch_down_at: Option<Instant> = None;
    let mut touch_down_pos: (i32, i32) = (0, 0);
    let mut touch_last_seen = Instant::now();
    let mut touch_long_fired = false;
    let mut last_tap_info: Option<(Instant, bool)> = None;
    let mut cal_step: u8 = 0; // 0=idle, 1=wait top-left, 2=wait bottom-right
    let mut cal_p1: (u16, u16) = (0, 0);
    let mut cal_raw_cur: Option<(u16, u16)> = None;
    let mut cal_started = Instant::now();
    let mut rate_1s = [0u16; 60];
    let mut rate_1s_sum = 0u32;
    let mut rate_1s_idx = 0usize;
    let mut rate_1s_len = 0usize;
    let mut rate_1m = [0u16; 60];
    let mut temp_1m = [0u8; 60];
    let mut temp_1s_sum = 0u32;
    let mut rate_1m_idx = 0usize;
    let mut rate_1m_len = 0usize;
    let mut sess_pool_hashes: u64 = 0;
    let mut boot_was_low = boot_btn.is_low();
    let mut boot_down_at: Option<Instant> = None;
    let mut boot_cal_fired = false;
    let mut ldr_pct: u8 = cfg.brightness.clamp(1, 100);
    let mut cli_buf: String<192> = String::new();
    let mut uart_byte = [0u8; 1];
    let mut brightness_dirty = false;
    let mut pending_wifi_reconnect = false;
    let mut pending_ip_reconfig = false;
    let mut touch_save_at: Option<Instant> = None;
    let mut last_rate_log = Instant::now();

    esp_println::println!("CYD-RS CLI ready (type 'help')");
    wdt.feed();

    loop {
        let now = Instant::now();

        // Check for new Stratum job for Core 0 SW miner (nonces with byte[76] 0x00..=0x7F; HW owns 0x80..=0xFF)
        let g = WORK_GEN.load(Ordering::Acquire);
        if g != sw_gen {
            if let Ok(guard) = CURRENT_WORK.try_lock() {
                if let Some(ref w) = *guard {
                    sw_prep = PreparedHeader::from_header(&w.header);
                    sw_work = Some(w.clone());
                    sw_gen = g;
                    sw_nonce = 0;
                }
            }
        }

        // Mine one SW chunk on Core 0 (skip in safe_mode or thermal guard), then yield
        let cur_sw = if safe_mode || THERMAL_THROTTLE.load(Ordering::Relaxed) {
            Timer::after(Duration::from_millis(25)).await;
            SW_HASHES.load(Ordering::Relaxed)
        } else {
            const SW_CHUNK: u32 = 128;
            let (sw_res, sw_done) = mine_chunk_sw(&sw_prep, sw_nonce, SW_CHUNK);
            if let Some((hit_nonce, hash)) = sw_res {
                if let Some(ref w) = sw_work {
                    maybe_queue_share(w, hit_nonce, w.version_bits, &hash);
                } else {
                    update_best_diff(&hash);
                }
            }
            sw_nonce = sw_nonce.wrapping_add(if sw_res.is_some() { sw_done } else { 256 });
            if (sw_nonce & 0xFF) >= 128 {
                sw_nonce = (sw_nonce & !0xFF).wrapping_add(256);
            }
            SW_HASHES
                .fetch_add(sw_done, Ordering::Relaxed)
                .wrapping_add(sw_done)
        };

        // Drain any pending UART0 CLI bytes without blocking
        while uart0.read_ready() {
            if let Ok(1) = uart0.read(&mut uart_byte) {
                let b = uart_byte[0];
                if b == b'\r' || b == b'\n' {
                    if !cli_buf.is_empty() {
                        let st = CliStatus {
                            wifi_connected: WIFI_CONNECTED.load(Ordering::Relaxed),
                            pool_connected: POOL_CONNECTED.load(Ordering::Relaxed),
                            shares_ok: SHARES_OK.load(Ordering::Relaxed),
                            shares_rej: SHARES_REJ.load(Ordering::Relaxed),
                            best_diff: critical_section::with(|cs| BEST_DIFF.borrow(cs).get()),
                            reset_reason,
                        };
                        let fx = handle_cli_line(&cli_buf, &mut cfg, &st);
                        if fx.config_dirty {
                            CONFIG_DIRTY.store(true, Ordering::Relaxed);
                        }
                        if fx.wifi_reconnect {
                            pending_wifi_reconnect = true;
                        }
                        if fx.pool_reconnect {
                            POOL_RECONNECT.store(true, Ordering::Relaxed);
                        }
                        if fx.clear_price {
                            BTC_PRICE.store(0, Ordering::Relaxed);
                        }
                        if let Some(bp) = fx.brightness_pct {
                            BRIGHTNESS_PCT.store(bp as u32, Ordering::Relaxed);
                            if screen_on {
                                brightness_dirty = true;
                            }
                        }
                        if fx.touch_cal {
                            TOUCH_CAL_REQ.store(true, Ordering::Relaxed);
                        }
                        if fx.reboot {
                            REBOOT_REQ.store(true, Ordering::Relaxed);
                        }
                        cli_buf.clear();
                    }
                } else if b == 0x08 || b == 0x7F {
                    cli_buf.pop();
                } else if b >= 0x20 && b < 0x7F {
                    let _ = cli_buf.push(b as char);
                }
            } else {
                break;
            }
        }

        // Handle extended MQTT remote commands
        while let Ok(cmd) = PENDING_MQTT_CMD.try_receive() {
            match cmd {
                MqttCmd::Identify => IDENTIFY_REQ.store(true, Ordering::Relaxed),
                MqttCmd::ScreenOn => SCREEN_CMD.store(1, Ordering::Relaxed),
                MqttCmd::ScreenOff => SCREEN_CMD.store(2, Ordering::Relaxed),
                MqttCmd::Reboot => REBOOT_REQ.store(true, Ordering::Relaxed),
                MqttCmd::NightDim(b) => {
                    cfg.night_dim = b;
                    CONFIG_DIRTY.store(true, Ordering::Relaxed);
                }
                MqttCmd::AutoBrightness(b) => {
                    cfg.auto_brightness = b;
                    CONFIG_DIRTY.store(true, Ordering::Relaxed);
                }
                MqttCmd::Brightness(b) => {
                    cfg.auto_brightness = false;
                    cfg.brightness = b.clamp(1, 100);
                    BRIGHTNESS_PCT.store(cfg.brightness as u32, Ordering::Relaxed);
                    if screen_on {
                        brightness_dirty = true;
                    }
                    CONFIG_DIRTY.store(true, Ordering::Relaxed);
                }
            }
        }

        // Ephemeral web live preview (no flash write; don't wake a sleeping backlight)
        while let Ok(p) = PENDING_PREVIEW.try_receive() {
            if let Some(b) = p.brightness {
                let bp = b.clamp(1, 100);
                preview.brightness = Some(bp);
                BRIGHTNESS_PCT.store(bp as u32, Ordering::Relaxed);
                if screen_on {
                    brightness_dirty = true;
                }
            }
            if let Some(ac) = p.accent_rgb {
                preview.accent_rgb = Some(ac & 0x00FF_FFFF);
                let nc = rgb888_to_rgb565(ac);
                if nc != snap.accent {
                    snap.accent = nc;
                    snap.accent_dim = dim_rgb565(nc);
                    if screen_on && ota_prev_pct == 255 && !display.is_sleeping() {
                        let _ = draw_full(&mut display, &snap);
                        prev_snap = Some(snap.clone());
                    }
                }
            }
            if let Some(lc) = p.led_color {
                preview.led_color = Some(lc & 0x00FF_FFFF);
            }
            if let Some(lb) = p.led_brightness {
                preview.led_brightness = Some(lb.clamp(1, 100));
            }
            if let Some(lm) = p.led_mode {
                preview.led_mode = Some(lm);
            }
        }

        // Apply web config patch if received (queued via Channel<Box<ConfigPatch>, 2>)
        while let Ok(patch) = PENDING_WEB_PATCH.try_receive() {
            let prev_cur = cfg.currency.clone();
            let prev_auto = cfg.auto_brightness;
            preview = PreviewPatch::default();
            let (wifi_changed, ip_changed, pool_changed) = apply_config_patch(&mut cfg, &patch);
            if !cfg.currency.as_str().eq_ignore_ascii_case(prev_cur.as_str()) {
                BTC_PRICE.store(0, Ordering::Relaxed);
            }
            if !cfg.auto_brightness
                && !cfg.night_dim
                && (prev_auto || BRIGHTNESS_PCT.load(Ordering::Relaxed) != cfg.brightness as u32)
            {
                BRIGHTNESS_PCT.store(cfg.brightness as u32, Ordering::Relaxed);
                if screen_on && !display.is_sleeping() {
                    brightness_dirty = true;
                }
            }
            CONFIG_DIRTY.store(true, Ordering::Relaxed);
            if wifi_changed {
                pending_wifi_reconnect = true;
            }
            if ip_changed {
                pending_ip_reconfig = true;
            }
            if pool_changed {
                POOL_RECONNECT.store(true, Ordering::Relaxed);
            }
            info!(
                "Applied web config patch (wifi={}, ip={}, pool={})",
                wifi_changed, ip_changed, pool_changed
            );
        }

        // Never contend on SHARED_FLASH while OTA is streaming (prevents WDT starvation)
        let ota_busy = OTA_ACTIVE.load(Ordering::Acquire);

        if touch_save_at.is_some_and(|t| now >= t) {
            touch_save_at = None;
            CONFIG_DIRTY.store(true, Ordering::Relaxed);
        }

        // Handle factory reset request from web API
        if !ota_busy && FACTORY_RESET_REQ.swap(false, Ordering::AcqRel) {
            clear_boot_loop_guard();
            cfg = MinerConfig::factory_blank();
            let mut fguard = SHARED_FLASH.lock().await;
            if let Some(ref mut flash) = *fguard {
                let _ = with_flash_paused(async { save_config(flash, &cfg) }).await;
            }
            software_reset();
        }

        // Persist config to flash if updated via CLI, Web, or stats flush
        if !ota_busy && CONFIG_DIRTY.swap(false, Ordering::AcqRel) {
            critical_section::with(|cs| {
                *SHARED_CFG.borrow(cs).borrow_mut() = Some(cfg.clone());
            });
            CFG_GEN.fetch_add(1, Ordering::Release);
            let mut fguard = SHARED_FLASH.lock().await;
            if let Some(ref mut flash) = *fguard {
                let save_res = with_flash_paused(async { save_config(flash, &cfg) }).await;
                if save_res.is_ok() {
                    info!("Saved config to flash (0x{:06X})", MinerConfig::active_flash_offset());
                } else {
                    warn!("Failed to save config to flash!");
                }
            }
            if pending_ip_reconfig && !pending_wifi_reconnect {
                pending_ip_reconfig = false;
                if !ap_mode {
                    stack.set_config_v4(build_sta_v4(&cfg));
                }
            }
            if pending_wifi_reconnect {
                pending_wifi_reconnect = false;
                pending_ip_reconfig = false;
                if !ap_mode {
                    stack.set_config_v4(build_sta_v4(&cfg));
                }
                WIFI_RECONNECT.store(true, Ordering::Relaxed);
            }
            snap.night_dim = cfg.night_dim;
            snap.brightness = cfg.brightness;
            snap.auto_brightness = cfg.auto_brightness;
            snap.pool_port = cfg.pool_port;
            snap.worker = cfg.worker.clone();
            snap.hostname.clear();
            let _ = snap.hostname.push_str(cfg.resolved_hostname());
            snap.pool_host.clear();
            let _ = snap.pool_host.push_str(&cfg.pool_host);
            let new_accent = rgb888_to_rgb565(preview.accent_rgb.unwrap_or(cfg.accent_rgb));
            let mut full_redraw = false;
            if cfg.flip_display != snap.flip_display {
                snap.flip_display = cfg.flip_display;
                let _ = display.set_orientation(Orientation::new().rotate(disp_rotation(cfg.flip_display)));
                full_redraw = true;
            }
            if cfg.invert_colors != snap.invert_colors {
                snap.invert_colors = cfg.invert_colors;
                let inv = if cfg.invert_colors {
                    ColorInversion::Inverted
                } else {
                    ColorInversion::Normal
                };
                let _ = unsafe { display.dcs().write_command(SetInvertMode::new(inv)) };
                full_redraw = true;
            }
            if new_accent != snap.accent {
                snap.accent = new_accent;
                snap.accent_dim = dim_rgb565(new_accent);
                full_redraw = true;
            }
            if full_redraw && screen_on && !display.is_sleeping() {
                let _ = draw_full(&mut display, &snap);
                prev_snap = Some(snap.clone());
            }
        }

        // Flush unsaved share/best-diff/touch config and reboot cleanly
        if !ota_busy && REBOOT_REQ.swap(false, Ordering::AcqRel) {
            let touch_pending = touch_save_at.take().is_some();
            let cfg_pending = CONFIG_DIRTY.swap(false, Ordering::AcqRel);
            let cur_best = critical_section::with(|cs| BEST_DIFF.borrow(cs).get());
            let cur_ok = SHARES_OK.load(Ordering::Relaxed);
            let cur_rej = SHARES_REJ.load(Ordering::Relaxed);
            let cur_stale = SHARES_STALE.load(Ordering::Relaxed);
            let stats_dirty = cur_best > cfg.best_diff
                || cur_ok != cfg.shares_ok_total
                || cur_rej != cfg.shares_rej_total
                || cur_stale != cfg.shares_stale_total;
            if stats_dirty || touch_pending || cfg_pending {
                if stats_dirty {
                    cfg.sync_stats(cur_best, cur_ok, cur_rej, cur_stale);
                }
                let mut fguard = SHARED_FLASH.lock().await;
                if let Some(ref mut flash) = *fguard {
                    let _ = with_flash_paused(async { save_config(flash, &cfg) }).await;
                }
            }
            clear_boot_loop_guard();
            Timer::after(Duration::from_millis(50)).await;
            software_reset();
        }

        // Apply backlight duty changes (never drive >0 while panel sleeps)
        if brightness_dirty {
            brightness_dirty = false;
            if screen_on && !display.is_sleeping() {
                let pct = BRIGHTNESS_PCT.load(Ordering::Relaxed).min(100) as u8;
                let _ = bl_ch.set_duty(pct);
            }
        }

        macro_rules! wake_night {
            () => {{
                night_wake_until = Some(now + Duration::from_secs(60));
                BRIGHTNESS_PCT.store(25, Ordering::Relaxed);
                if display.is_sleeping() {
                    let _ = display.wake(&mut delay);
                    let _ = draw_full(&mut display, &snap);
                    prev_snap = Some(snap.clone());
                }
                let _ = bl_ch.set_duty(25);
            }};
        }

        // Screen wake/sleep macro (drives both LED backlight PWM and ILI9341 SLPIN/SLPOUT)
        macro_rules! set_screen {
            ($on:expr) => {{
                let on: bool = $on;
                screen_on = on;
                if on {
                    last_activity = Instant::now();
                    if cfg.night_dim && last_night_frac >= 0.95 {
                        night_wake_until = Some(last_activity + Duration::from_secs(60));
                        let wake_pct = cfg.brightness.clamp(1, 25);
                        BRIGHTNESS_PCT.store(wake_pct as u32, Ordering::Relaxed);
                    } else if BRIGHTNESS_PCT.load(Ordering::Relaxed) == 0 {
                        night_wake_until = Some(last_activity + Duration::from_secs(60));
                        BRIGHTNESS_PCT.store(25, Ordering::Relaxed);
                    }
                    if display.is_sleeping() {
                        let _ = display.wake(&mut delay);
                    }
                    let _ = draw_full(&mut display, &snap);
                    prev_snap = Some(snap.clone());
                    let _ = bl_ch.set_duty(BRIGHTNESS_PCT.load(Ordering::Relaxed).clamp(1, 100) as u8);
                } else {
                    let _ = bl_ch.set_duty(0);
                    if !display.is_sleeping() {
                        let _ = display.sleep(&mut delay);
                    }
                }
            }};
        }

        // MQTT remote screen command
        match SCREEN_CMD.swap(0, Ordering::AcqRel) {
            1 if !screen_on => set_screen!(true),
            2 if screen_on => set_screen!(false),
            _ => {}
        }

        // BOOT button (GPIO0): short press toggles screen / wakes night; >=3s hold starts touch calibration
        let boot_low = boot_btn.is_low();
        if boot_low && !boot_was_low {
            boot_down_at = Some(now);
            boot_cal_fired = false;
        } else if boot_low {
            if !boot_cal_fired
                && boot_down_at.is_some_and(|t| now.saturating_duration_since(t) >= Duration::from_secs(3))
            {
                boot_cal_fired = true;
                TOUCH_CAL_REQ.store(true, Ordering::Relaxed);
            }
        } else if boot_was_low {
            if boot_down_at.take().is_some()
                && !boot_cal_fired
                && last_btn_press.elapsed() >= Duration::from_millis(200)
            {
                last_btn_press = Instant::now();
                if !screen_on {
                    set_screen!(true);
                } else if BRIGHTNESS_PCT.load(Ordering::Relaxed) == 0 {
                    wake_night!();
                } else {
                    set_screen!(false);
                }
            }
        }
        boot_was_low = boot_low;

        // 2-point touchscreen calibration trigger & state machine
        if TOUCH_CAL_REQ.swap(false, Ordering::AcqRel) {
            cal_step = 1;
            cal_raw_cur = None;
            cal_started = now;
            if !screen_on {
                set_screen!(true);
            } else if BRIGHTNESS_PCT.load(Ordering::Relaxed) == 0 {
                wake_night!();
            } else if display.is_sleeping() {
                let _ = display.wake(&mut delay);
            }
            let _ = draw_touch_cal_target(&mut display, 1, snap.accent);
        }

        // Touch gestures / calibration
        if now.saturating_duration_since(last_touch) >= Duration::from_millis(40) {
            last_touch = now;
            if cal_step > 0 {
                if now.saturating_duration_since(cal_started) >= Duration::from_secs(15) {
                    cal_step = 0;
                    cal_raw_cur = None;
                    let _ = draw_full(&mut display, &snap);
                    prev_snap = Some(snap.clone());
                } else if let Some(raw) = touch.poll_raw() {
                    cal_raw_cur = Some(raw);
                    touch_last_seen = now;
                } else if let Some(pt) = cal_raw_cur.take() {
                    if now.saturating_duration_since(touch_last_seen) >= Duration::from_millis(60) {
                        if cal_step == 1 {
                            cal_p1 = pt;
                            cal_step = 2;
                            cal_started = now;
                            let _ = draw_touch_cal_target(&mut display, 2, snap.accent);
                        } else {
                            let (p_min, p_max) = if cfg.flip_display {
                                (pt, cal_p1)
                            } else {
                                (cal_p1, pt)
                            };
                            let dx = p_max.0 as i32 - p_min.0 as i32;
                            let dy = p_max.1 as i32 - p_min.1 as i32;
                            if dx > 400 && dy > 400 {
                                let x_min = (p_min.0 as i32 - dx * 20 / 280).clamp(0, 4000) as u16;
                                let x_max = (p_max.0 as i32 + dx * 20 / 280).clamp(x_min as i32 + 100, 4095) as u16;
                                let y_min = (p_min.1 as i32 - dy * 20 / 200).clamp(0, 4000) as u16;
                                let y_max = (p_max.1 as i32 + dy * 20 / 200).clamp(y_min as i32 + 100, 4095) as u16;
                                cfg.touch_cal = [x_min, x_max, y_min, y_max];
                                CONFIG_DIRTY.store(true, Ordering::Relaxed);
                                info!("Touch calibrated: {:?}", cfg.touch_cal);
                            } else {
                                warn!("Touch calibration rejected (points too close)");
                            }
                            cal_step = 0;
                            let _ = draw_full(&mut display, &snap);
                            prev_snap = Some(snap.clone());
                        }
                    } else {
                        cal_raw_cur = Some(pt);
                    }
                }
            } else if let Some((tx, ty)) = touch.poll(cfg.touch_cal, cfg.flip_display) {
                touch_last_seen = Instant::now();
                last_activity = Instant::now();
                if !screen_on {
                    set_screen!(true);
                    touch_down_at = Some(Instant::now());
                    touch_down_pos = (tx, ty);
                    touch_long_fired = true;
                } else if BRIGHTNESS_PCT.load(Ordering::Relaxed) == 0 {
                    wake_night!();
                    touch_down_at = Some(Instant::now());
                    touch_down_pos = (tx, ty);
                    touch_long_fired = true;
                } else if touch_down_at.is_none() {
                    touch_down_at = Some(Instant::now());
                    touch_down_pos = (tx, ty);
                    touch_long_fired = false;
                } else if !touch_long_fired
                    && touch_down_at.is_some_and(|t| t.elapsed() >= Duration::from_millis(750))
                {
                    touch_long_fired = true;
                    last_tap_info = None;
                    set_screen!(false);
                }
            } else if touch_down_at.is_some()
                && touch_last_seen.elapsed() >= Duration::from_millis(60)
            {
                let (tx, ty) = touch_down_pos;
                touch_down_at = None;
                if !touch_long_fired && screen_on {
                    if ty >= 204 {
                        last_tap_info = None;
                        let new_tab = if tx < 220 {
                            ScreenTab::Dash
                        } else if tx < 268 {
                            ScreenTab::Bench
                        } else {
                            ScreenTab::Info
                        };
                        if new_tab != snap.tab {
                            snap.tab = new_tab;
                            let _ = draw_full(&mut display, &snap);
                            prev_snap = Some(snap.clone());
                        }
                    } else if snap.tab == ScreenTab::Info && (164..=190).contains(&ty) {
                        last_tap_info = None;
                        if tx < 85 {
                            cfg.flip_display = !cfg.flip_display;
                            snap.flip_display = cfg.flip_display;
                            let _ = display.set_orientation(Orientation::new().rotate(disp_rotation(cfg.flip_display)));
                            let _ = draw_full(&mut display, &snap);
                            prev_snap = Some(snap.clone());
                        } else if tx < 159 {
                            cfg.night_dim = !cfg.night_dim;
                            snap.night_dim = cfg.night_dim;
                            let _ = draw_info_buttons(&mut display, &snap);
                        } else {
                            preview.brightness = None;
                            let base_br = if cfg.auto_brightness { ldr_pct } else { cfg.brightness };
                            cfg.auto_brightness = false;
                            cfg.brightness = if tx < 233 {
                                base_br.saturating_sub(15).clamp(5, 100)
                            } else {
                                base_br.saturating_add(15).clamp(5, 100)
                            };
                            snap.auto_brightness = false;
                            snap.brightness = cfg.brightness;
                            if cfg.night_dim && last_night_frac >= 0.99 && cfg.night_brightness == 0 {
                                night_wake_until = Some(now + Duration::from_secs(60));
                            }
                            BRIGHTNESS_PCT.store(cfg.brightness as u32, Ordering::Relaxed);
                            brightness_dirty = true;
                        }
                        touch_save_at = Some(now + Duration::from_secs(4));
                    } else {
                        let in_header = ty < 32;
                        if last_tap_info.is_some_and(|(t, h)| h == in_header && t.elapsed() <= Duration::from_millis(450)) {
                            last_tap_info = None;
                            if in_header {
                                IDENTIFY_REQ.store(true, Ordering::Relaxed);
                            } else {
                                snap.tab = match snap.tab {
                                    ScreenTab::Dash => ScreenTab::Bench,
                                    ScreenTab::Bench => ScreenTab::Info,
                                    ScreenTab::Info => ScreenTab::Dash,
                                };
                                let _ = draw_full(&mut display, &snap);
                                prev_snap = Some(snap.clone());
                            }
                        } else {
                            last_tap_info = Some((Instant::now(), in_header));
                        }
                    }
                }
            }
        }

        // Hardware PWM RGB LED controller (modes: off | status | steady, active-low)
        let mut set_rgb_pwm = |r_u8: u8, g_u8: u8, b_u8: u8, bright_pct: u8| {
            let scale = |v: u8| -> u8 {
                (((v as u32) * (bright_pct.min(100) as u32)) / 255).min(100) as u8
            };
            let duty = (100 - scale(r_u8), 100 - scale(g_u8), 100 - scale(b_u8));
            if duty == last_rgb_pwm {
                return;
            }
            last_rgb_pwm = duty;
            let _ = ch_r.set_duty(duty.0);
            let _ = ch_g.set_duty(duty.1);
            let _ = ch_b.set_duty(duty.2);
        };

        if IDENTIFY_REQ.swap(false, Ordering::AcqRel) {
            identify_until = Some(Instant::now() + Duration::from_secs(10));
            last_activity = Instant::now();
            if !screen_on {
                set_screen!(true);
            }
        }
        if SHARE_FLASH.swap(false, Ordering::AcqRel) {
            share_flash_until = Some(Instant::now() + Duration::from_millis(350));
        }
        if BLOCK_FOUND_FLASH.swap(false, Ordering::AcqRel) {
            block_alert_until = Some(Instant::now() + Duration::from_secs(30));
            last_activity = Instant::now();
            if !screen_on {
                set_screen!(true);
            }
        }
        if share_flash_until.is_some_and(|u| now >= u) {
            share_flash_until = None;
        }
        if now.saturating_duration_since(last_rgb_tick) >= Duration::from_millis(40) {
            last_rgb_tick = now;
            let eff_led_mode = preview
                .led_mode
                .as_deref()
                .unwrap_or(if cfg.led_enabled { cfg.led_mode.as_str() } else { "off" });
            let base_led_bright = preview.led_brightness.unwrap_or(cfg.led_brightness).clamp(1, 100);
            let eff_led_bright = if cfg.night_dim && last_night_frac > 0.0 {
                let night_cap = if cfg.night_brightness == 0 && !cfg.led_screen_off {
                    0.0
                } else {
                    (cfg.night_brightness.clamp(1, 10) as f32).min(base_led_bright as f32)
                };
                ((base_led_bright as f32) * (1.0 - last_night_frac) + night_cap * last_night_frac + 0.5)
                    as u8
            } else {
                base_led_bright
            };
            let eff_led_color = preview.led_color.unwrap_or(cfg.led_color);

            if let Some(until) = block_alert_until {
                if now < until {
                    let phase = (now.as_millis() / 120) % 3;
                    match phase {
                        0 => set_rgb_pwm(255, 200, 0, 100),
                        1 => set_rgb_pwm(0, 255, 255, 100),
                        _ => set_rgb_pwm(255, 0, 255, 100),
                    }
                } else {
                    block_alert_until = None;
                }
            } else if let Some(until) = identify_until {
                if now < until {
                    let phase = (now.as_millis() / 150) % 2 == 0;
                    if phase {
                        set_rgb_pwm(0, 255, 255, 100);
                    } else {
                        set_rgb_pwm(255, 255, 255, 100);
                    }
                } else {
                    identify_until = None;
                }
            } else if eff_led_mode == "off" || eff_led_bright == 0 || (!screen_on && !cfg.led_screen_off) {
                set_rgb_pwm(0, 0, 0, 0);
            } else if share_flash_until.is_some() {
                let flash_br = if cfg.night_dim && last_night_frac > 0.05 {
                    eff_led_bright.saturating_mul(2).clamp(8, 35)
                } else {
                    eff_led_bright.max(60)
                };
                set_rgb_pwm(0, 255, 110, flash_br);
            } else if !POOL_CONNECTED.load(Ordering::Relaxed) && eff_led_mode == "status" {
                set_rgb_pwm(255, 32, 0, eff_led_bright);
            } else {
                let lr = ((eff_led_color >> 16) & 0xFF) as u8;
                let lg = ((eff_led_color >> 8) & 0xFF) as u8;
                let lb = (eff_led_color & 0xFF) as u8;
                let br = if eff_led_mode == "status" {
                    let ph = (now.as_millis() % 2400) as u32;
                    let w = if ph < 1200 { (ph * 80) / 1200 } else { ((2400 - ph) * 80) / 1200 };
                    (((eff_led_bright as u32) * (20 + w)) / 100).max(2) as u8
                } else {
                    eff_led_bright
                };
                set_rgb_pwm(lr, lg, lb, br);
            }
        }

        // On-screen OTA progress overlay
        let ota_pct = OTA_PROGRESS_PCT.load(Ordering::Acquire);
        if ota_pct != ota_prev_pct {
            if ota_pct <= 100 {
                last_activity = now;
                let need_wake =
                    !screen_on || display.is_sleeping() || BRIGHTNESS_PCT.load(Ordering::Relaxed) == 0;
                if need_wake {
                    screen_on = true;
                    if BRIGHTNESS_PCT.load(Ordering::Relaxed) == 0 {
                        night_wake_until = Some(now + Duration::from_secs(60));
                        BRIGHTNESS_PCT.store(25, Ordering::Relaxed);
                    }
                    if display.is_sleeping() {
                        let _ = display.wake(&mut delay);
                    }
                }
                let _ = draw_ota_progress(&mut display, ota_pct as u8, snap.accent, ota_prev_pct == 255);
                if need_wake {
                    let _ = bl_ch.set_duty(BRIGHTNESS_PCT.load(Ordering::Relaxed).clamp(15, 100) as u8);
                }
            } else if screen_on {
                if display.is_sleeping() {
                    let _ = display.wake(&mut delay);
                }
                let _ = draw_full(&mut display, &snap);
                prev_snap = Some(snap.clone());
                let _ = bl_ch.set_duty(BRIGHTNESS_PCT.load(Ordering::Relaxed).clamp(1, 100) as u8);
            }
            ota_prev_pct = ota_pct;
        }

        // 1-second UI & telemetry tick
        let elapsed_ms = now.saturating_duration_since(last_tick).as_millis();
        if elapsed_ms >= 1000 {
            wdt.feed();
            let cur_hw = HW_HASHES.load(Ordering::Relaxed);
            let d_sw = cur_sw.wrapping_sub(last_sw);
            let d_hw = cur_hw.wrapping_sub(last_hw);
            last_sw = cur_sw;
            last_hw = cur_hw;
            last_tick = now;

            let dt = (elapsed_ms as f32) / 1000.0;
            snap.hw_khs = (d_hw as f32) / 1000.0 / dt;
            snap.sw_khs = (d_sw as f32) / 1000.0 / dt;
            snap.total_khs = snap.hw_khs + snap.sw_khs;
            snap.uptime_secs = now.saturating_duration_since(start_time).as_secs() as u32;
            if !cleared_boot_guard && snap.uptime_secs >= 15 {
                clear_boot_loop_guard();
                cleared_boot_guard = true;
            }
            snap.wifi_connected = WIFI_CONNECTED.load(Ordering::Relaxed);
            snap.pool_connected = POOL_CONNECTED.load(Ordering::Relaxed);
            snap.shares_ok = SHARES_OK.load(Ordering::Relaxed);
            snap.shares_rej = SHARES_REJ.load(Ordering::Relaxed);
            snap.shares_stale = SHARES_STALE.load(Ordering::Relaxed);
            snap.hw_false_hits = HW_FALSE_HITS.load(Ordering::Relaxed);
            if snap.pool_connected {
                sess_pool_hashes = sess_pool_hashes.saturating_add(d_hw as u64 + d_sw as u64);
            }
            if let Some(raw_temp) = finish_tsens_sample() {
                temp_smooth = temp_smooth * 0.7 + (raw_temp + (cfg.temp_offset as f32)) * 0.3;
            }
            snap.temp_c = temp_smooth;
            let was_hot = THERMAL_THROTTLE.load(Ordering::Relaxed);
            let now_hot = if cfg.temp_limit == 0 {
                false
            } else if was_hot {
                snap.temp_c >= (cfg.temp_limit as f32) - 3.0
            } else {
                snap.temp_c >= (cfg.temp_limit as f32)
            };
            if now_hot != was_hot {
                THERMAL_THROTTLE.store(now_hot, Ordering::Relaxed);
                if now_hot {
                    warn!("Thermal guard active ({:.1}C >= {}C)", snap.temp_c, cfg.temp_limit);
                }
            }
            let was_hw_sleep = HW_THERMAL_SLEEP.load(Ordering::Relaxed);
            let hw_sleep = cfg.temp_limit > 0
                && snap.temp_c >= (cfg.temp_limit as f32) + if was_hw_sleep { 2.0 } else { 5.0 };
            if hw_sleep != was_hw_sleep {
                HW_THERMAL_SLEEP.store(hw_sleep, Ordering::Relaxed);
            }
            snap.thermal_throttle = now_hot;
            snap.pool_diff = critical_section::with(|cs| POOL_DIFF.borrow(cs).get());
            snap.pool_ping_ms = POOL_PING_MS.load(Ordering::Relaxed);
            snap.using_backup = USING_BACKUP.load(Ordering::Relaxed);
            if snap.using_backup && !cfg.backup_pool_host.is_empty() {
                snap.pool_host = cfg.backup_pool_host.clone();
                snap.pool_port = cfg.backup_pool_port;
            } else {
                snap.pool_host = cfg.pool_host.clone();
                snap.pool_port = cfg.pool_port;
            }
            critical_section::with(|cs| {
                snap.session_best = SESSION_BEST.borrow(cs).get();
                snap.best_diff = BEST_DIFF.borrow(cs).get();
                snap.net_diff = NET_DIFF.borrow(cs).get();
            });
            snap.jobs_recv = JOBS_RECV.load(Ordering::Relaxed);
            snap.btc_price = BTC_PRICE.load(Ordering::Relaxed);
            snap.fast_fee_sat = FAST_FEE_SAT.load(Ordering::Relaxed) as u16;
            snap.blocks_found = BLOCKS_FOUND.load(Ordering::Relaxed);
            snap.block_alert = block_alert_until.is_some();
            snap.currency = cfg.currency.clone();
            snap.coin = cfg.resolved_coin(snap.using_backup);

            let boot_epoch = BOOT_EPOCH_SECS.load(Ordering::Relaxed);
            let utc_now = if boot_epoch > 0 {
                boot_epoch.saturating_add(now.as_secs() as u32)
            } else {
                0
            };
            if utc_now > 0 {
                let off_s = local_offset_secs(utc_now, &cfg.timezone, cfg.tz_offset_mins);
                let local_secs = (utc_now as i64) + (off_s as i64);
                let tod = local_secs.rem_euclid(86_400);
                snap.clock_hhmm = Some(((tod / 3600) as u8, ((tod % 3600) / 60) as u8));
            } else {
                snap.clock_hhmm = None;
            }

            // Persist new jackpot block immediately, new all-time best (<=300s), and periodic stats (<=3600s)
            let cur_best = snap.best_diff;
            let stats_changed = snap.shares_ok != cfg.shares_ok_total
                || snap.shares_rej != cfg.shares_rej_total
                || snap.shares_stale != cfg.shares_stale_total;
            let mut flush_stats = false;
            if snap.blocks_found > cfg.blocks_found {
                cfg.blocks_found = snap.blocks_found;
                flush_stats = true;
            }
            if cur_best > cfg.best_diff && now.saturating_duration_since(last_best_save).as_secs() >= 300 {
                flush_stats = true;
            }
            if stats_changed && now.saturating_duration_since(last_stats_save).as_secs() >= 3600 {
                flush_stats = true;
            }
            if flush_stats {
                cfg.sync_stats(cur_best, snap.shares_ok, snap.shares_rej, snap.shares_stale);
                last_best_save = now;
                last_stats_save = now;
                CONFIG_DIRTY.store(true, Ordering::Relaxed);
            }

            // Screen timeout check
            if screen_on
                && cfg.screen_timeout_mins > 0
                && now.saturating_duration_since(last_activity).as_secs()
                    >= (cfg.screen_timeout_mins as u64) * 60
            {
                screen_on = false;
                let _ = bl_ch.set_duty(0);
                if !display.is_sleeping() {
                    let _ = display.sleep(&mut delay);
                }
            }

            snap.ip_str.clear();
            if let Some(v4) = stack.config_v4() {
                let _ = write!(snap.ip_str, "{}", v4.address.address());
            } else {
                let _ = snap.ip_str.push_str("--");
            }
            // Rolling 1m / 15m / 1h hashrate & temp rings + estimated time-to-share (TTS) + luck
            let cur_khs_u16 = (snap.total_khs + 0.5) as u16;
            let cur_temp_u32 = (snap.temp_c + 0.5).clamp(0.0, 150.0) as u32;
            rate_1s_sum = rate_1s_sum - (rate_1s[rate_1s_idx] as u32) + (cur_khs_u16 as u32);
            temp_1s_sum = temp_1s_sum.saturating_add(cur_temp_u32);
            rate_1s[rate_1s_idx] = cur_khs_u16;
            rate_1s_idx = (rate_1s_idx + 1) % 60;
            if rate_1s_len < 60 {
                rate_1s_len += 1;
            }
            let rate_1m_khs = (rate_1s_sum as f32) / (rate_1s_len as f32);
            if rate_1s_idx == 0 {
                rate_1m[rate_1m_idx] = (rate_1m_khs + 0.5) as u16;
                temp_1m[rate_1m_idx] = (temp_1s_sum / 60).min(150) as u8;
                temp_1s_sum = 0;
                rate_1m_idx = (rate_1m_idx + 1) % 60;
                if rate_1m_len < 60 {
                    rate_1m_len += 1;
                }
                critical_section::with(|cs| {
                    let mut h = SHARED_HISTORY.borrow(cs).borrow_mut();
                    let cnt = rate_1m_len.min(60);
                    h.count = cnt as u8;
                    for i in 0..cnt {
                        let si = if rate_1m_len < 60 { i } else { (rate_1m_idx + i) % 60 };
                        h.rate_1m[i] = rate_1m[si];
                        h.temp_1m[i] = temp_1m[si];
                    }
                });
            } else if rate_1m_len == 0 {
                critical_section::with(|cs| {
                    let mut h = SHARED_HISTORY.borrow(cs).borrow_mut();
                    h.count = 1;
                    h.rate_1m[0] = (rate_1m_khs + 0.5) as u16;
                    h.temp_1m[0] = cur_temp_u32.min(150) as u8;
                });
            }
            let ok_work = critical_section::with(|cs| OK_WORK_DIFF.borrow(cs).get());
            let pool_luck_pct = if ok_work > 0.0 && sess_pool_hashes > 0 {
                (((ok_work * 4_294_967_296.0) / (sess_pool_hashes as f64)) * 100.0)
                    .clamp(0.0, 9999.0) as u16
            } else {
                0
            };
            let avg_last_mins = |n: usize, r_arr: &[u16; 60], idx: usize, len: usize| -> f32 {
                let cnt = n.min(len);
                if cnt == 0 {
                    return rate_1m_khs;
                }
                let mut sum = 0u32;
                for k in 1..=cnt {
                    sum += r_arr[(idx + 60 - k) % 60] as u32;
                }
                (sum as f32) / (cnt as f32)
            };
            let rate_15m_khs = avg_last_mins(15, &rate_1m, rate_1m_idx, rate_1m_len);
            let rate_1h_khs = avg_last_mins(60, &rate_1m, rate_1m_idx, rate_1m_len);
            let tts_secs = if snap.total_khs > 0.0 && snap.pool_diff > 0.0 {
                let est = (snap.pool_diff * 4_294_967.296) / (snap.total_khs as f64);
                est.clamp(0.0, u32::MAX as f64) as u32
            } else {
                0
            };
            let hstats = esp_alloc::HEAP.stats();
            let heap_free = hstats.size.saturating_sub(hstats.current_usage) as u32;
            let heap_min_free = hstats.size.saturating_sub(hstats.max_usage) as u32;
            snap.wifi_rssi = WIFI_RSSI.load(Ordering::Relaxed);
            snap.failover_retry_s = if snap.using_backup {
                FAILOVER_RETRY_S.load(Ordering::Relaxed)
            } else {
                0
            };
            snap.tts_secs = tts_secs;
            critical_section::with(|cs| {
                snap.last_share_err = LAST_SHARE_ERR.borrow(cs).borrow().clone();
                snap.failover_reason = FAILOVER_REASON.borrow(cs).borrow().clone();
            });

            let tel_snap = WebTelemetry {
                hostname: snap.hostname.clone(),
                worker: snap.worker.clone(),
                ip_str: snap.ip_str.clone(),
                pool_host: snap.pool_host.clone(),
                pool_port: snap.pool_port,
                wifi_connected: snap.wifi_connected,
                pool_connected: snap.pool_connected,
                using_backup: snap.using_backup,
                total_khs: snap.total_khs,
                hw_khs: snap.hw_khs,
                sw_khs: snap.sw_khs,
                shares_ok: snap.shares_ok,
                shares_rej: snap.shares_rej,
                shares_stale: snap.shares_stale,
                session_best: snap.session_best,
                best_diff: snap.best_diff,
                pool_diff: snap.pool_diff,
                pool_ping_ms: snap.pool_ping_ms,
                jobs_recv: snap.jobs_recv,
                uptime_secs: snap.uptime_secs,
                brightness: BRIGHTNESS_PCT.load(Ordering::Relaxed).min(100) as u8,
                screen_on,
                block_height: BLOCK_HEIGHT.load(Ordering::Relaxed),
                fast_fee_sat: FAST_FEE_SAT.load(Ordering::Relaxed) as u16,
                btc_price: BTC_PRICE.load(Ordering::Relaxed),
                has_dual_ota: HAS_DUAL_OTA.load(Ordering::Relaxed),
                ota_slot: OTA_SLOT.try_lock().map(|g| *g).unwrap_or("factory"),
                accent_rgb: preview.accent_rgb.unwrap_or(cfg.accent_rgb),
                currency: cfg.currency.clone(),
                coin: snap.coin,
                net_diff: snap.net_diff,
                blocks_found: snap.blocks_found,
                night_dimming: snap.night_dimming,
                flip_display: cfg.flip_display,
                invert_colors: cfg.invert_colors,
                temp_c: snap.temp_c,
                thermal_throttle: snap.thermal_throttle,
                heap_free,
                heap_min_free,
                wifi_rssi: snap.wifi_rssi,
                rate_1m_khs,
                rate_15m_khs,
                rate_1h_khs,
                tts_secs,
                last_share_err: snap.last_share_err.clone(),
                failover_reason: snap.failover_reason.clone(),
                failover_retry_s: snap.failover_retry_s,
                safe_mode: SAFE_MODE_AP.load(Ordering::Relaxed),
                ap_mode,
                reset_reason,
                auth_enabled: cfg.active_auth_pass().is_some(),
                night_dim_cfg: cfg.night_dim,
                hw_false_hits: snap.hw_false_hits,
                pool_luck_pct,
            };
            critical_section::with(|cs| {
                *SHARED_TELEMETRY.borrow(cs).borrow_mut() = Some(tel_snap);
            });

            if now.saturating_duration_since(last_rate_log).as_secs() >= 5 {
                last_rate_log = now;
                info!(
                    "Rate: {:.1} KH/s (HW {:.1} + SW {:.1}) | Temp={:.1}C | Shares={}/{}/{}",
                    snap.total_khs,
                    snap.hw_khs,
                    snap.sw_khs,
                    snap.temp_c,
                    snap.shares_ok,
                    snap.shares_rej,
                    snap.shares_stale
                );
            }

            if ota_prev_pct == 255
                && cal_step == 0
                && now.saturating_duration_since(last_disp).as_millis() >= 2000
            {
                last_disp = now;
                snap.history_khs.rotate_left(1);
                snap.history_khs[23] = snap.total_khs as u16;
                let night_frac = if cfg.night_dim && utc_now > 0 {
                    solar_cache.night_fraction(
                        utc_now,
                        cfg.latitude as f64,
                        cfg.longitude as f64,
                        cfg.night_fade_mins,
                    )
                } else {
                    0.0
                };
                last_night_frac = night_frac;
                snap.night_dimming = night_frac > 0.05;

                if screen_on {
                    if cfg.auto_brightness && preview.brightness.is_none() {
                        for _ in 0..8 {
                            if let Ok(raw) = adc1.read_oneshot(&mut ldr_pin) {
                                ldr_smooth = (ldr_smooth * 3 + raw as u32) / 4;
                                ldr_pct = if ldr_smooth >= 2500 {
                                    8
                                } else {
                                    (75 - ((ldr_smooth * 67) / 2500)) as u8
                                };
                                break;
                            }
                        }
                    }
                    let day_pct = preview.brightness.unwrap_or_else(|| {
                        if cfg.auto_brightness {
                            ldr_pct
                        } else {
                            cfg.brightness.clamp(1, 100)
                        }
                    });
                    let mut target_pct = ((day_pct as f32) * (1.0 - night_frac)
                        + (cfg.night_brightness.min(100) as f32) * night_frac
                        + 0.5) as u8;
                    if night_wake_until.is_some_and(|u| now < u) {
                        target_pct = target_pct.max(25);
                    } else {
                        night_wake_until = None;
                    }
                    if snap.thermal_throttle {
                        target_pct = target_pct.min(15);
                    }
                    let min_pct = if cfg.night_dim && night_frac >= 0.99 && cfg.night_brightness == 0 {
                        0
                    } else {
                        1
                    };
                    let target_pct = target_pct.clamp(min_pct, 100);
                    snap.brightness = target_pct;
                    snap.auto_brightness = cfg.auto_brightness && preview.brightness.is_none();
                    if target_pct == 0 {
                        if BRIGHTNESS_PCT.swap(0, Ordering::Relaxed) != 0 {
                            let _ = bl_ch.set_duty(0);
                        }
                        if !display.is_sleeping() {
                            let _ = display.sleep(&mut delay);
                        }
                    } else {
                        if display.is_sleeping() {
                            let _ = display.wake(&mut delay);
                            let _ = draw_full(&mut display, &snap);
                        } else {
                            let _ = draw_update_diff(&mut display, &snap, prev_snap.as_ref());
                        }
                        if BRIGHTNESS_PCT.swap(target_pct as u32, Ordering::Relaxed) != target_pct as u32 {
                            let _ = bl_ch.set_duty(target_pct);
                        }
                        prev_snap = Some(snap.clone());
                    }
                }
            }
            start_tsens_sample();
        }

        embassy_futures::yield_now().await;
    }
}
