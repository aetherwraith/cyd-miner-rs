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
use cyd_miner_rs::config::{MinerConfig, load_config, save_config};
use cyd_miner_rs::dns::{run_ap_dhcp_server, run_captive_dns};
use cyd_miner_rs::mdns::run_mdns_responder;
use cyd_miner_rs::mqtt::{MqttCmd, run_mqtt_client};
use cyd_miner_rs::ota::{stream_ota_from_url, stream_ota_upload, validate_ota_on_boot};
use cyd_miner_rs::sha256_miner::{
    PlCtx, PreparedHeader, abort_hw_mining, hash_to_difficulty, mine_chunk_hw, mine_chunk_hw_ctx,
    mine_chunk_sw, sha256d,
};
use cyd_miner_rs::stratum::{
    PreparedWork, StratumEvent, StratumJob, StratumLineDecoder, build_header,
    compact_nbits_to_diff, format_authorize, format_configure, format_extranonce_subscribe,
    format_pong, format_submit, format_subscribe, format_suggest_difficulty, hash_meets_nbits,
};
use cyd_miner_rs::time::{SolarCache, local_offset_secs};
use cyd_miner_rs::ui::{
    ScreenTab, UiSnapshot, dim_rgb565, draw_full, draw_ota_progress, draw_touch_cal_target,
    draw_update_diff, rgb888_to_rgb565,
};
use cyd_miner_rs::web::{
    ConfigPatch, PreviewPatch, WebAction, WebTelemetry, apply_config_patch,
    last_http_activity_secs, run_http_server,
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
static BRIGHTNESS_DIRTY: AtomicBool = AtomicBool::new(false);
static IDENTIFY_REQ: AtomicBool = AtomicBool::new(false);
static UDP_CELEBRATE_TX: AtomicBool = AtomicBool::new(false);
static BLOCK_HEIGHT: AtomicU32 = AtomicU32::new(0);
static FAST_FEE_SAT: AtomicU32 = AtomicU32::new(0);
static BTC_PRICE: AtomicU32 = AtomicU32::new(0);
static SCREEN_CMD: AtomicU32 = AtomicU32::new(0); // 1=on, 2=off
static HAS_DUAL_OTA: AtomicBool = AtomicBool::new(false);
static PENDING_WIFI_RECONNECT: AtomicBool = AtomicBool::new(false);
static REBOOT_REQ: AtomicBool = AtomicBool::new(false);
static FACTORY_RESET_REQ: AtomicBool = AtomicBool::new(false);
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
static ROLL_EN2_REQ: AtomicBool = AtomicBool::new(false);
static WIFI_SCAN_REQ: AtomicBool = AtomicBool::new(false);
static WIFI_SCAN_DONE: AtomicU32 = AtomicU32::new(0);
static SAFE_MODE_AP: AtomicBool = AtomicBool::new(false);
static WIFI_SCAN_JSON: Mutex<CriticalSectionRawMutex, String<512>> = Mutex::new(String::new());
static OTA_SLOT: Mutex<CriticalSectionRawMutex, &'static str> = Mutex::new("factory");
static SHARED_FLASH: Mutex<CriticalSectionRawMutex, Option<Flash<'static, Blocking>>> =
    Mutex::new(None);

#[esp_hal::ram(unstable(rtc_fast, persistent))]
static mut FORCE_AP_MAGIC: u32 = 0;
const FORCE_AP_TOKEN: u32 = 0xCAFE_A901;

#[esp_hal::ram(unstable(rtc_fast, persistent))]
static mut BOOT_LOOP_MAGIC: u32 = 0;
#[esp_hal::ram(unstable(rtc_fast, persistent))]
static mut BOOT_LOOP_COUNT: u32 = 0;
const BOOT_LOOP_TOKEN: u32 = 0xDEAD_C4D0;

fn clear_boot_loop_guard() {
    unsafe {
        BOOT_LOOP_MAGIC = BOOT_LOOP_TOKEN;
        BOOT_LOOP_COUNT = 0;
    }
}

fn mask_to_prefix(mask: &str) -> u8 {
    let t = mask.trim();
    if t.is_empty() {
        return 24;
    }
    if let Ok(p) = t.parse::<u8>() {
        return p.clamp(1, 32);
    }
    if let Ok(ip) = t.parse::<Ipv4Addr>() {
        return (u32::from(ip).leading_ones() as u8).clamp(1, 32);
    }
    24
}

fn build_sta_v4(cfg: &MinerConfig) -> embassy_net::ConfigV4 {
    if let Ok(ip) = cfg.static_ip.trim().parse::<embassy_net::Ipv4Address>() {
        let prefix = mask_to_prefix(&cfg.static_mask);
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

fn start_tsens_sample() {
    let sens = esp_hal::peripherals::SENS::regs();
    sens.sar_tsens_ctrl().modify(|_, w| unsafe {
        w.tsens_clk_div().bits(2);
        w.tsens_clk_gated().set_bit();
        w.tsens_power_up_force().set_bit();
        w.tsens_power_up().clear_bit();
        w.tsens_dump_out().clear_bit()
    });
    sens.sar_tsens_ctrl()
        .modify(|_, w| w.tsens_power_up().set_bit());
}

fn finish_tsens_sample() -> Option<f32> {
    let sens = esp_hal::peripherals::SENS::regs();
    sens.sar_tsens_ctrl()
        .modify(|_, w| w.tsens_dump_out().set_bit());
    Delay::new().delay_micros(5);
    let r = sens.sar_slave_addr3().read();
    let raw = r.tsens_out().bits();
    let out = if raw > 0 && raw < 255 {
        Some(((raw as f32) - 32.0) / 1.8)
    } else {
        None
    };
    sens.sar_tsens_ctrl().modify(|_, w| {
        w.tsens_dump_out()
            .clear_bit()
            .tsens_power_up()
            .clear_bit()
            .tsens_power_up_force()
            .clear_bit()
    });
    out
}

#[esp_hal::ram]
fn park_core1_in_iram() {
    CORE1_PAUSED.store(true, Ordering::Release);
    while FLASH_PAUSE.load(Ordering::Acquire) {}
    CORE1_PAUSED.store(false, Ordering::Release);
}

async fn with_flash_paused<R, F: core::future::Future<Output = R>>(f: F) -> R {
    FLASH_PAUSE.store(true, Ordering::Release);
    abort_hw_mining();
    while !CORE1_PAUSED.load(Ordering::Acquire) {
        abort_hw_mining();
        Timer::after(Duration::from_millis(1)).await;
    }
    let res = f.await;
    FLASH_PAUSE.store(false, Ordering::Release);
    while CORE1_PAUSED.load(Ordering::Acquire) {
        Timer::after(Duration::from_millis(1)).await;
    }
    res
}

static SHARED_CFG: CsMutex<RefCell<Option<MinerConfig>>> = CsMutex::new(RefCell::new(None));
static SHARED_TELEMETRY: CsMutex<RefCell<Option<WebTelemetry>>> = CsMutex::new(RefCell::new(None));
static PENDING_WEB_PATCH: Channel<CriticalSectionRawMutex, ConfigPatch, 2> = Channel::new();
static PENDING_PREVIEW: Channel<CriticalSectionRawMutex, PreviewPatch, 4> = Channel::new();
static RECONNECT_TARGET: Mutex<CriticalSectionRawMutex, Option<(String<64>, u16)>> =
    Mutex::new(None);
static CURRENT_WORK: Mutex<CriticalSectionRawMutex, Option<PreparedWork>> = Mutex::new(None);
static SHARE_QUEUE: CsMutex<RefCell<Vec<ShareSubmit, 8>>> = CsMutex::new(RefCell::new(Vec::new()));
static SHARE_SIGNAL: Signal<CriticalSectionRawMutex, ()> = Signal::new();

static mut APP_CORE_STACK: CoreStack<8192> = CoreStack::new();
static NET_RESOURCES: StaticCell<StackResources<14>> = StaticCell::new();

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

fn maybe_queue_share(work: &PreparedWork, nonce: u32, hash: &[u8; 32]) {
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
                    version_bits: work.version_bits,
                })
                .is_ok()
        });
        if pushed {
            SHARE_SIGNAL.signal(());
        }
    }
}

struct TouchXpt2046<'d> {
    clk: Output<'d>,
    cs: Output<'d>,
    mosi: Output<'d>,
    miso: Input<'d>,
    irq: Input<'d>,
}

impl<'d> TouchXpt2046<'d> {
    fn transfer_byte(&mut self, out: u8) -> u8 {
        let mut inp = 0u8;
        for bit in (0..8).rev() {
            if (out >> bit) & 1 != 0 {
                self.mosi.set_high();
            } else {
                self.mosi.set_low();
            }
            self.clk.set_high();
            inp = (inp << 1) | u8::from(self.miso.is_high());
            self.clk.set_low();
        }
        inp
    }

    fn read_channel(&mut self, cmd: u8) -> u16 {
        self.transfer_byte(cmd);
        let hi = self.transfer_byte(0x00) as u16;
        let lo = self.transfer_byte(0x00) as u16;
        ((hi << 8) | lo) >> 3
    }

    fn poll_raw(&mut self) -> Option<(u16, u16)> {
        if self.irq.is_high() {
            return None;
        }
        self.cs.set_low();
        let z1 = self.read_channel(0xB1);
        let x_raw = self.read_channel(0xD1);
        let y_raw = self.read_channel(0x91);
        let _ = self.read_channel(0x80);
        self.cs.set_high();

        if z1 < 100 || x_raw == 0 || y_raw >= 4095 {
            return None;
        }
        Some((x_raw, y_raw))
    }

    fn poll(&mut self, cal: [u16; 4], flip: bool) -> Option<(i32, i32)> {
        let (x_raw, y_raw) = self.poll_raw()?;
        let x_span = (cal[1] as i32 - cal[0] as i32).max(100);
        let y_span = (cal[3] as i32 - cal[2] as i32).max(100);
        let x = ((x_raw as i32 - cal[0] as i32) * 320 / x_span).clamp(0, 319);
        let y = ((y_raw as i32 - cal[2] as i32) * 240 / y_span).clamp(0, 239);
        Some(if flip { (319 - x, 239 - y) } else { (x, y) })
    }
}

#[embassy_executor::task]
async fn net_runner_task(mut runner: Runner<'static, Interface>) {
    runner.run().await
}

async fn update_wifi_scan(controller: &mut WifiController<'static>) {
    if let Ok(aps) = controller.scan_async(&ScanConfig::default()).await {
        let mut js: String<512> = String::new();
        let _ = js.push('[');
        for (i, ap) in aps.iter().take(10).enumerate() {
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
            let _ = i;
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
                Timer::after(Duration::from_secs(1)).await;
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
                        unsafe {
                            FORCE_AP_MAGIC = FORCE_AP_TOKEN;
                        }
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
    run_mdns_responder(stack, || {
        cyd_miner_rs::hstr(read_config().resolved_hostname())
    })
    .await
}

fn read_telemetry() -> WebTelemetry {
    critical_section::with(|cs| SHARED_TELEMETRY.borrow(cs).borrow().clone()).unwrap_or_default()
}

fn read_config() -> MinerConfig {
    critical_section::with(|cs| SHARED_CFG.borrow(cs).borrow().clone()).unwrap_or_default()
}

fn read_state() -> (WebTelemetry, MinerConfig) {
    (read_telemetry(), read_config())
}

#[embassy_executor::task]
async fn mqtt_task(stack: Stack<'static>) {
    run_mqtt_client(
        stack,
        read_state,
        |cmd| match cmd {
            MqttCmd::Identify => IDENTIFY_REQ.store(true, Ordering::Relaxed),
            MqttCmd::ScreenOn => SCREEN_CMD.store(1, Ordering::Relaxed),
            MqttCmd::ScreenOff => SCREEN_CMD.store(2, Ordering::Relaxed),
            MqttCmd::Reboot => REBOOT_REQ.store(true, Ordering::Relaxed),
        },
    )
    .await
}

#[embassy_executor::task]
async fn chain_task(stack: Stack<'static>) {
    run_chain_task(
        stack,
        || read_config().currency,
        || {
            let bkup = USING_BACKUP.load(Ordering::Relaxed);
            read_config().resolved_coin(bkup)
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
                let host = read_config().worker;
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

#[embassy_executor::task(pool_size = 3)]
async fn http_task(stack: Stack<'static>) {
    run_http_server(
        stack,
        read_telemetry,
        read_config,
        || {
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
        },
        async || {
            if !AP_MODE.load(Ordering::Relaxed) && WIFI_CONNECTED.load(Ordering::Relaxed) {
                let prev = WIFI_SCAN_DONE.load(Ordering::Acquire);
                WIFI_SCAN_REQ.store(true, Ordering::Release);
                for _ in 0..45 {
                    if WIFI_SCAN_DONE.load(Ordering::Acquire) != prev {
                        break;
                    }
                    Timer::after(Duration::from_millis(100)).await;
                }
            }
            WIFI_SCAN_JSON
                .try_lock()
                .map(|g| if g.is_empty() { cyd_miner_rs::hstr("[]") } else { g.clone() })
                .unwrap_or_else(|_| cyd_miner_rs::hstr("[]"))
        },
        |action| match action {
            WebAction::UpdateConfig(patch) => {
                let _ = PENDING_WEB_PATCH.try_send(patch);
            }
            WebAction::Preview(p) => {
                let _ = PENDING_PREVIEW.try_send(p);
            }
            WebAction::SetScreen(on) => {
                SCREEN_CMD.store(if on { 1 } else { 2 }, Ordering::Relaxed);
            }
            WebAction::Identify => {
                IDENTIFY_REQ.store(true, Ordering::Relaxed);
            }
            WebAction::CalibrateTouch => {
                TOUCH_CAL_REQ.store(true, Ordering::Relaxed);
            }
            WebAction::Reboot => {
                REBOOT_REQ.store(true, Ordering::Relaxed);
            }
            WebAction::FactoryReset => {
                FACTORY_RESET_REQ.store(true, Ordering::Relaxed);
            }
        },
        async |sock, init_body, cl, boundary, sha_opt| {
            OTA_ACTIVE.store(true, Ordering::Release);
            let mut fguard = SHARED_FLASH.lock().await;
            let Some(ref mut flash) = *fguard else {
                OTA_ACTIVE.store(false, Ordering::Release);
                return Err("flash busy");
            };
            OTA_PROGRESS_PCT.store(0, Ordering::Release);
            let res = stream_ota_upload(
                sock,
                flash,
                init_body,
                cl,
                boundary,
                sha_opt,
                async || {
                    FLASH_PAUSE.store(true, Ordering::Release);
                    abort_hw_mining();
                    while !CORE1_PAUSED.load(Ordering::Acquire) {
                        abort_hw_mining();
                        Timer::after(Duration::from_millis(1)).await;
                    }
                },
                async || {
                    FLASH_PAUSE.store(false, Ordering::Release);
                    while CORE1_PAUSED.load(Ordering::Acquire) {
                        Timer::after(Duration::from_millis(1)).await;
                    }
                },
                |pct| {
                    OTA_PROGRESS_PCT.store(pct as u32, Ordering::Release);
                },
            )
            .await;
            OTA_PROGRESS_PCT.store(255, Ordering::Release);
            OTA_ACTIVE.store(false, Ordering::Release);
            res
        },
        async |url, sha_opt| {
            OTA_ACTIVE.store(true, Ordering::Release);
            let mut fguard = SHARED_FLASH.lock().await;
            let Some(ref mut flash) = *fguard else {
                OTA_ACTIVE.store(false, Ordering::Release);
                return Err("flash busy");
            };
            OTA_PROGRESS_PCT.store(0, Ordering::Release);
            let res = stream_ota_from_url(
                stack,
                flash,
                url,
                sha_opt,
                async || {
                    FLASH_PAUSE.store(true, Ordering::Release);
                    abort_hw_mining();
                    while !CORE1_PAUSED.load(Ordering::Acquire) {
                        abort_hw_mining();
                        Timer::after(Duration::from_millis(1)).await;
                    }
                },
                async || {
                    FLASH_PAUSE.store(false, Ordering::Release);
                    while CORE1_PAUSED.load(Ordering::Acquire) {
                        Timer::after(Duration::from_millis(1)).await;
                    }
                },
                |pct| {
                    OTA_PROGRESS_PCT.store(pct as u32, Ordering::Release);
                },
            )
            .await;
            OTA_PROGRESS_PCT.store(255, Ordering::Release);
            OTA_ACTIVE.store(false, Ordering::Release);
            res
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
                if n >= 48 {
                    let ntp_secs = u32::from_be_bytes([resp[40], resp[41], resp[42], resp[43]]);
                    const NTP_UNIX_DELTA: u32 = 2_208_988_800;
                    if ntp_secs > NTP_UNIX_DELTA {
                        let unix = ntp_secs - NTP_UNIX_DELTA;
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

    loop {
        if !WIFI_CONNECTED.load(Ordering::Relaxed) || !stack.is_link_up() {
            POOL_CONNECTED.store(false, Ordering::Relaxed);
            USING_BACKUP.store(false, Ordering::Relaxed);
            Timer::after(Duration::from_millis(500)).await;
            continue;
        }
        stack.wait_config_up().await;

        if POOL_RECONNECT.swap(false, Ordering::AcqRel) {
            use_backup = false;
            primary_fails = 0;
        }
        let cfg = read_config();

        if use_backup {
            let el = backup_started_at.elapsed().as_secs() as u32;
            if el >= 600 {
                use_backup = false;
                primary_fails = 0;
                FAILOVER_RETRY_S.store(0, Ordering::Relaxed);
            } else {
                FAILOVER_RETRY_S.store(600 - el, Ordering::Relaxed);
            }
        } else {
            FAILOVER_RETRY_S.store(0, Ordering::Relaxed);
        }
        let has_backup = !cfg.backup_pool_host.is_empty();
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

        let Some(remote_ip) = cyd_miner_rs::resolve_host(stack, p.host.as_str()).await else {
            warn!("DNS lookup failed for {}", p.host);
            record_fail(&mut use_backup, &mut primary_fails, &mut backup_started_at, "dns");
            Timer::after(Duration::from_secs(5)).await;
            continue;
        };

        let mut socket = TcpSocket::new(stack, &mut rx_buf, &mut tx_buf);
        socket.set_timeout(Some(Duration::from_secs(190)));
        if let Err(e) = socket.connect((remote_ip, p.port)).await {
            warn!("Stratum TCP connect failed ({}): {:?}", p.host, e);
            record_fail(&mut use_backup, &mut primary_fails, &mut backup_started_at, "tcp");
            Timer::after(Duration::from_secs(5)).await;
            continue;
        }

        info!("Stratum TCP connected to {}:{}", p.host, p.port);
        let mut msg_id = 1u32;
        let conf_id = msg_id;
        format_configure(conf_id, &mut tx_msg);
        if socket.write_all(tx_msg.as_bytes()).await.is_err() {
            record_fail(&mut use_backup, &mut primary_fails, &mut backup_started_at, "tx");
            Timer::after(Duration::from_secs(3)).await;
            continue;
        }
        msg_id += 1;
        let sub_id = msg_id;
        format_subscribe(sub_id, &mut tx_msg);
        if socket.write_all(tx_msg.as_bytes()).await.is_err() {
            record_fail(&mut use_backup, &mut primary_fails, &mut backup_started_at, "tx");
            Timer::after(Duration::from_secs(3)).await;
            continue;
        }
        msg_id += 1;
        let auth_id = msg_id;
        format_authorize(auth_id, &p.user, &p.pass, &mut tx_msg);
        if socket.write_all(tx_msg.as_bytes()).await.is_err() {
            record_fail(&mut use_backup, &mut primary_fails, &mut backup_started_at, "tx");
            Timer::after(Duration::from_secs(3)).await;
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
        let mut last_job: Option<StratumJob> = None;
        let mut version_mask = 0u32;
        let mut authorized = false;
        let mut got_job = false;
        let mut pool_diff = 1.0_f64;
        let mut share_sent_at: Option<Instant> = None;
        let mut last_rx = Instant::now();
        decoder.clear();

        let publish_job = async |job: &StratumJob,
                                 sub: &cyd_miner_rs::stratum::SubscribeInfo,
                                 en2_counter: &mut u32,
                                 version_mask: u32,
                                 pool_diff: f64| {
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
            };
            critical_section::with(|cs| {
                NET_DIFF.borrow(cs).set(ndiff);
                if job.clean_jobs {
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
            JOBS_RECV.fetch_add(1, Ordering::Relaxed);
            WORK_GEN.fetch_add(1, Ordering::Release);
            abort_hw_mining();
        };

        let mut fail_tag: &str = "disconnect";
        'session: loop {
            if !WIFI_CONNECTED.load(Ordering::Relaxed)
                || WIFI_RECONNECT.load(Ordering::Relaxed)
                || POOL_RECONNECT.load(Ordering::Relaxed)
            {
                break;
            }
            if last_rx.elapsed() >= Duration::from_secs(180) {
                fail_tag = "silence_180s";
                break;
            }
            if ROLL_EN2_REQ.swap(false, Ordering::AcqRel) {
                if let (Some(sub), Some(job)) = (sub_info.as_ref(), last_job.as_ref()) {
                    info!("Rolling extranonce2 (32-bit nonce window exhausted)");
                    publish_job(job, sub, &mut en2_counter, version_mask, pool_diff).await;
                }
            }

            // Flush any queued shares first (FIFO via remove(0) since len <= 8)
            while let Some(sh) = critical_section::with(|cs| {
                let mut q = SHARE_QUEUE.borrow(cs).borrow_mut();
                if q.is_empty() { None } else { Some(q.remove(0)) }
            }) {
                format_submit(
                    msg_id,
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
                            }
                            StratumEvent::SetExtranonce(info) => {
                                info!("Stratum extranonce updated (en2_size={})", info.extranonce2_size);
                                sub_info = Some(info);
                                if let (Some(sub), Some(job)) = (sub_info.as_ref(), last_job.as_ref()) {
                                    publish_job(job, sub, &mut en2_counter, version_mask, pool_diff).await;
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
                                    publish_job(&job, sub, &mut en2_counter, version_mask, pool_diff).await;
                                    last_job = Some(job);
                                }
                            }
                            StratumEvent::ShareReply { id, accepted, stale, error } => {
                                if id == auth_id {
                                    if accepted {
                                        authorized = true;
                                        POOL_CONNECTED.store(true, Ordering::Relaxed);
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
                                    if accepted {
                                        SHARES_OK.fetch_add(1, Ordering::Relaxed);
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
                                            warn!("Share #{} rejected ({})", id, err_s);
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

        if !authorized || !got_job {
            record_fail(&mut use_backup, &mut primary_fails, &mut backup_started_at, fail_tag);
        }
        POOL_CONNECTED.store(false, Ordering::Relaxed);
        warn!("Stratum disconnected; reconnecting in 3s...");
        Timer::after(Duration::from_secs(3)).await;
    }
}

fn handle_cli_line(line: &str, cfg: &mut MinerConfig) {
    let mut parts = line.trim().split_whitespace();
    let Some(cmd) = parts.next() else {
        return;
    };
    match cmd {
        "help" | "?" => {
            esp_println::println!("Commands:");
            esp_println::println!("  status");
            esp_println::println!("  set wifi <ssid> <password>");
            esp_println::println!("  set pool <host> <port> <wallet> [worker]");
            esp_println::println!("  set backup <host> <port> [wallet]");
            esp_println::println!("  set brightness <0-100>");
            esp_println::println!("  set tz <hours>");
            esp_println::println!("  set timeout <mins>");
            esp_println::println!("  set led <on|off>");
            esp_println::println!("  set mqtt <host> <port> [topic]");
            esp_println::println!("  set currency <gbp|usd|eur>");
            esp_println::println!("  save");
            esp_println::println!("  reboot");
        }
        "status" => {
            esp_println::println!(
                "SSID='{}' pw_set={} Pool={}:{} Worker={}.{} WiFi={} Stratum={} Shares={}/{} Best={:.3}",
                cfg.ssid,
                !cfg.wifi_pw.is_empty(),
                cfg.pool_host,
                cfg.pool_port,
                cfg.wallet,
                cfg.worker,
                WIFI_CONNECTED.load(Ordering::Relaxed),
                POOL_CONNECTED.load(Ordering::Relaxed),
                SHARES_OK.load(Ordering::Relaxed),
                SHARES_REJ.load(Ordering::Relaxed),
                critical_section::with(|cs| BEST_DIFF.borrow(cs).get())
            );
        }
        "set" => match parts.next() {
            Some("wifi") => {
                if let (Some(ssid), Some(pw)) = (parts.next(), parts.next()) {
                    cfg.ssid.clear();
                    cfg.wifi_pw.clear();
                    let _ = cfg.ssid.push_str(ssid);
                    let _ = cfg.wifi_pw.push_str(pw);
                    CONFIG_DIRTY.store(true, Ordering::Relaxed);
                    PENDING_WIFI_RECONNECT.store(true, Ordering::Relaxed);
                    esp_println::println!("OK: WiFi updated (saving to flash & reconnecting)");
                } else {
                    esp_println::println!("ERR: usage: set wifi <ssid> <password>");
                }
            }
            Some("pool") => {
                if let (Some(host), Some(port_s), Some(wallet)) =
                    (parts.next(), parts.next(), parts.next())
                {
                    if let Ok(port) = port_s.parse::<u16>() {
                        cfg.pool_host.clear();
                        cfg.wallet.clear();
                        let _ = cfg.pool_host.push_str(host);
                        cfg.pool_port = port;
                        let _ = cfg.wallet.push_str(wallet);
                        if let Some(worker) = parts.next() {
                            cfg.worker.clear();
                            let _ = cfg.worker.push_str(worker);
                        }
                        CONFIG_DIRTY.store(true, Ordering::Relaxed);
                        POOL_RECONNECT.store(true, Ordering::Relaxed);
                        esp_println::println!("OK: Pool updated (saving to flash & reconnecting)");
                    } else {
                        esp_println::println!("ERR: invalid port");
                    }
                } else {
                    esp_println::println!("ERR: usage: set pool <host> <port> <wallet> [worker]");
                }
            }
            Some("brightness") => {
                if let Some(pct_s) = parts.next() {
                    if let Ok(pct) = pct_s.parse::<u8>() {
                        let clamped = pct.clamp(1, 100);
                        cfg.brightness = clamped;
                        cfg.auto_brightness = false;
                        BRIGHTNESS_PCT.store(clamped as u32, Ordering::Relaxed);
                        BRIGHTNESS_DIRTY.store(true, Ordering::Relaxed);
                        CONFIG_DIRTY.store(true, Ordering::Relaxed);
                        esp_println::println!("OK: Brightness set to {}% (auto=off)", clamped);
                    } else {
                        esp_println::println!("ERR: usage: set brightness <1-100>");
                    }
                } else {
                    esp_println::println!("ERR: usage: set brightness <1-100>");
                }
            }
            Some("backup") => {
                if let (Some(host), Some(port_s)) = (parts.next(), parts.next()) {
                    if let Ok(port) = port_s.parse::<u16>() {
                        cfg.backup_pool_host.clear();
                        let _ = cfg.backup_pool_host.push_str(host);
                        cfg.backup_pool_port = port;
                        if let Some(w) = parts.next() {
                            cfg.backup_wallet.clear();
                            let _ = cfg.backup_wallet.push_str(w);
                        }
                        if let Some(pw) = parts.next() {
                            cfg.backup_pool_pw.clear();
                            let _ = cfg.backup_pool_pw.push_str(pw);
                        }
                        if let Some(sd) = parts.next().and_then(|s| s.parse::<u32>().ok()) {
                            cfg.backup_suggest_diff = sd;
                        }
                        CONFIG_DIRTY.store(true, Ordering::Relaxed);
                        esp_println::println!("OK: Backup pool {}:{}", cfg.backup_pool_host, port);
                    } else {
                        esp_println::println!("ERR: invalid port");
                    }
                } else {
                    esp_println::println!("ERR: usage: set backup <host> <port> [user] [pw] [sdiff]");
                }
            }
            Some("tz") => {
                if let Some(v) = parts.next() {
                    if let Ok(hrs) = v.parse::<i16>() {
                        cfg.tz_offset_mins = hrs.clamp(-12, 14) * 60;
                        cfg.timezone.clear();
                        let _ = cfg.timezone.push_str("UTC0");
                        CONFIG_DIRTY.store(true, Ordering::Relaxed);
                        esp_println::println!("OK: Timezone UTC{:+}", hrs.clamp(-12, 14));
                    } else if v.len() <= cfg.timezone.capacity() {
                        cfg.timezone.clear();
                        let _ = cfg.timezone.push_str(v);
                        if v.eq_ignore_ascii_case("UTC") || v.eq_ignore_ascii_case("UTC0") {
                            cfg.tz_offset_mins = 0;
                        }
                        CONFIG_DIRTY.store(true, Ordering::Relaxed);
                        esp_println::println!("OK: timezone={}", cfg.timezone);
                    } else {
                        esp_println::println!("ERR: timezone too long");
                    }
                } else {
                    esp_println::println!("ERR: usage: set tz <IANA|POSIX|hours>");
                }
            }
            Some("timeout") => {
                if let Some(m_s) = parts.next() {
                    if let Ok(mins) = m_s.parse::<u8>() {
                        cfg.screen_timeout_mins = mins;
                        CONFIG_DIRTY.store(true, Ordering::Relaxed);
                        esp_println::println!("OK: Screen timeout {} min(s)", mins);
                    } else {
                        esp_println::println!("ERR: usage: set timeout <mins>");
                    }
                } else {
                    esp_println::println!("ERR: usage: set timeout <mins>");
                }
            }
            Some("led") => {
                if let Some(v) = parts.next() {
                    if v.eq_ignore_ascii_case("off")
                        || v.eq_ignore_ascii_case("status")
                        || v.eq_ignore_ascii_case("steady")
                    {
                        cfg.led_mode.clear();
                        for ch in v.chars() {
                            let _ = cfg.led_mode.push(ch.to_ascii_lowercase());
                        }
                        cfg.led_enabled = !v.eq_ignore_ascii_case("off");
                    } else {
                        cfg.led_enabled = v == "on" || v == "1" || v == "true";
                        cfg.led_mode.clear();
                        let _ = cfg.led_mode.push_str(if cfg.led_enabled { "status" } else { "off" });
                    }
                    if let Some(br_s) = parts.next() {
                        if let Ok(br) = br_s.parse::<u8>() {
                            cfg.led_brightness = br.clamp(1, 100);
                        }
                    }
                    CONFIG_DIRTY.store(true, Ordering::Relaxed);
                    esp_println::println!(
                        "OK: LED mode={} br={}%",
                        cfg.led_mode, cfg.led_brightness
                    );
                } else {
                    esp_println::println!("ERR: usage: set led <off|status|steady> [brightness]");
                }
            }
            Some("hostname") => {
                if let Some(h) = parts.next() {
                    cfg.hostname.clear();
                    let _ = cfg.hostname.push_str(h);
                    CONFIG_DIRTY.store(true, Ordering::Relaxed);
                    esp_println::println!("OK: hostname={}", cfg.resolved_hostname());
                } else {
                    esp_println::println!("ERR: usage: set hostname <name>");
                }
            }
            Some("templimit") => {
                if let Some(t_s) = parts.next() {
                    if let Ok(tl) = t_s.parse::<u8>() {
                        cfg.temp_limit = tl.min(95);
                        CONFIG_DIRTY.store(true, Ordering::Relaxed);
                        esp_println::println!("OK: temp_limit={}C", cfg.temp_limit);
                    } else {
                        esp_println::println!("ERR: usage: set templimit <0-95>");
                    }
                } else {
                    esp_println::println!("ERR: usage: set templimit <0-95>");
                }
            }
            Some("mqtt") => {
                if let (Some(host), Some(port_s)) = (parts.next(), parts.next()) {
                    if let Ok(port) = port_s.parse::<u16>() {
                        cfg.mqtt_host.clear();
                        let _ = cfg.mqtt_host.push_str(host);
                        cfg.mqtt_port = port;
                        if let Some(t) = parts.next() {
                            cfg.mqtt_topic.clear();
                            let _ = cfg.mqtt_topic.push_str(t);
                        }
                        CONFIG_DIRTY.store(true, Ordering::Relaxed);
                        esp_println::println!("OK: MQTT {}:{}", cfg.mqtt_host, port);
                    } else {
                        esp_println::println!("ERR: invalid port");
                    }
                } else {
                    esp_println::println!("ERR: usage: set mqtt <host> <port> [topic]");
                }
            }
            Some("currency") => {
                if let Some(c) = parts.next() {
                    cfg.currency.clear();
                    let _ = cfg.currency.push_str(c);
                    CONFIG_DIRTY.store(true, Ordering::Relaxed);
                    esp_println::println!("OK: Currency {}", cfg.currency);
                } else {
                    esp_println::println!("ERR: usage: set currency <gbp|usd|eur>");
                }
            }
            Some("accent") => {
                if let Some(hex_s) = parts.next() {
                    let clean = hex_s.trim_start_matches('#');
                    if let Ok(rgb) = u32::from_str_radix(clean, 16) {
                        cfg.accent_rgb = rgb & 0x00FF_FFFF;
                        CONFIG_DIRTY.store(true, Ordering::Relaxed);
                        esp_println::println!("OK: Accent #{:06x}", cfg.accent_rgb);
                    } else {
                        esp_println::println!("ERR: usage: set accent <rrggbb>");
                    }
                } else {
                    esp_println::println!("ERR: usage: set accent <rrggbb>");
                }
            }
            Some("auto") => {
                if let Some(v) = parts.next() {
                    cfg.auto_brightness = v == "on" || v == "1" || v == "true";
                    CONFIG_DIRTY.store(true, Ordering::Relaxed);
                    esp_println::println!(
                        "OK: Auto backlight {}",
                        if cfg.auto_brightness { "ON" } else { "OFF" }
                    );
                } else {
                    esp_println::println!("ERR: usage: set auto <on|off>");
                }
            }
            Some("coin") => {
                if let Some(v) = parts.next() {
                    if v.eq_ignore_ascii_case("auto")
                        || v.eq_ignore_ascii_case("btc")
                        || v.eq_ignore_ascii_case("bch")
                    {
                        cfg.coin.clear();
                        for ch in v.chars().take(4) {
                            let _ = cfg.coin.push(ch.to_ascii_lowercase());
                        }
                        CONFIG_DIRTY.store(true, Ordering::Relaxed);
                        esp_println::println!("OK: coin={}", cfg.coin);
                    } else {
                        esp_println::println!("ERR: coin must be auto, btc, or bch");
                    }
                } else {
                    esp_println::println!("ERR: usage: set coin <auto|btc|bch>");
                }
            }
            Some("flip") => {
                if let Some(v) = parts.next() {
                    cfg.flip_display = v == "on" || v == "1" || v == "true";
                    CONFIG_DIRTY.store(true, Ordering::Relaxed);
                    esp_println::println!("OK: flip_display={}", cfg.flip_display);
                } else {
                    esp_println::println!("ERR: usage: set flip <on|off>");
                }
            }
            Some("invert") => {
                if let Some(v) = parts.next() {
                    cfg.invert_colors = v == "on" || v == "1" || v == "true";
                    CONFIG_DIRTY.store(true, Ordering::Relaxed);
                    esp_println::println!("OK: invert_colors={}", cfg.invert_colors);
                } else {
                    esp_println::println!("ERR: usage: set invert <on|off>");
                }
            }
            Some("night") => {
                if let Some(v) = parts.next() {
                    cfg.night_dim = v == "on" || v == "1" || v == "true";
                    if let Some(br_s) = parts.next() {
                        if let Ok(br) = br_s.parse::<u8>() {
                            cfg.night_brightness = br.min(100);
                        }
                    }
                    if let Some(f_s) = parts.next() {
                        if let Ok(fm) = f_s.parse::<u8>() {
                            cfg.night_fade_mins = fm.min(120);
                        }
                    }
                    CONFIG_DIRTY.store(true, Ordering::Relaxed);
                    esp_println::println!(
                        "OK: night_dim={} br={}% fade={}m",
                        cfg.night_dim, cfg.night_brightness, cfg.night_fade_mins
                    );
                } else {
                    esp_println::println!("ERR: usage: set night <on|off> [brightness] [fade_mins]");
                }
            }
            Some("city") => {
                if let Some(c) = parts.next() {
                    let mut q = heapless::String::<32>::new();
                    let _ = q.push_str(c);
                    for extra in parts {
                        let _ = q.push(' ');
                        let _ = q.push_str(extra);
                    }
                    if let Some((name, lat, lon, tz)) = cyd_miner_rs::time::lookup_city(&q) {
                        cfg.latitude = lat;
                        cfg.longitude = lon;
                        cfg.timezone.clear();
                        let _ = cfg.timezone.push_str(tz);
                        cfg.tz_offset_mins = 0;
                        CONFIG_DIRTY.store(true, Ordering::Relaxed);
                        esp_println::println!("OK: city={} ({:.4}, {:.4}, {})", name, lat, lon, tz);
                    } else {
                        esp_println::println!("ERR: unknown city (try Belfast, London, Dublin, New York, Tokyo, Sydney)");
                    }
                } else {
                    esp_println::println!("ERR: usage: set city <name>");
                }
            }
            Some("tempoffset") => {
                if let Some(v_s) = parts.next() {
                    if let Ok(off) = v_s.parse::<i8>() {
                        cfg.temp_offset = off.clamp(-30, 30);
                        CONFIG_DIRTY.store(true, Ordering::Relaxed);
                        esp_println::println!("OK: temp_offset={}C", cfg.temp_offset);
                    } else {
                        esp_println::println!("ERR: usage: set tempoffset <-30..30>");
                    }
                } else {
                    esp_println::println!("ERR: usage: set tempoffset <-30..30>");
                }
            }
            _ => esp_println::println!("ERR: unknown set target (wifi|pool|backup|hostname|brightness|auto|accent|tz|city|timeout|led|templimit|tempoffset|mqtt|currency|coin|flip|invert|night)"),
        },
        "calibrate" => {
            TOUCH_CAL_REQ.store(true, Ordering::Relaxed);
            esp_println::println!("OK: tap touch targets on CYD screen");
        }
        "save" => {
            CONFIG_DIRTY.store(true, Ordering::Relaxed);
            esp_println::println!("OK: queued flash save");
        }
        "reboot" => {
            esp_println::println!("Rebooting...");
            REBOOT_REQ.store(true, Ordering::Relaxed);
        }
        _ => esp_println::println!("ERR: unknown command '{}' (try 'help')", cmd),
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

    info!("cyd-miner-rs booting on ESP32-2432S028R...");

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
        .orientation(Orientation::new().rotate(if cfg.flip_display {
            Rotation::Deg270
        } else {
            Rotation::Deg90
        }))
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
    let rtc_force_ap = unsafe {
        let v = FORCE_AP_MAGIC;
        FORCE_AP_MAGIC = 0;
        v == FORCE_AP_TOKEN
    };
    let boot_fail_count = unsafe {
        if BOOT_LOOP_MAGIC == BOOT_LOOP_TOKEN {
            BOOT_LOOP_COUNT = BOOT_LOOP_COUNT.saturating_add(1);
        } else {
            BOOT_LOOP_MAGIC = BOOT_LOOP_TOKEN;
            BOOT_LOOP_COUNT = 1;
        }
        BOOT_LOOP_COUNT
    };
    let safe_mode = boot_fail_count >= 3 && !cfg.ssid.is_empty();
    if safe_mode {
        clear_boot_loop_guard();
        warn!("Safe-Mode Soft-AP active after {} rapid resets!", boot_fail_count);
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
                let mut job_hashes: u32 = 0;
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
                                active_work = Some(w.clone());
                                local_gen = g;
                                job_hashes = 0;
                                roll_sent = false;
                            }
                        }
                    }
                    if FLASH_PAUSE.load(Ordering::Acquire) {
                        continue;
                    }

                    let (hw_res, hw_done) =
                        mine_chunk_hw_ctx(&mut sha, &mut hw_ctx, &hw_hdr, HW_CHUNK);
                    if let Some((hit_nonce, hash)) = hw_res {
                        if let Some(ref w) = active_work {
                            maybe_queue_share(w, hit_nonce, &hash);
                        } else {
                            update_best_diff(&hash);
                        }
                    }
                    HW_HASHES.fetch_add(hw_done, Ordering::Relaxed);
                    job_hashes = job_hashes.saturating_add(hw_done);
                    if active_work.is_some() && !roll_sent && job_hashes >= 2_000_000_000 {
                        ROLL_EN2_REQ.store(true, Ordering::Release);
                        roll_sent = true;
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
    snap.shares_stale = cfg.shares_stale_total;
    let _ = snap.hostname.push_str(cfg.resolved_hostname());
    snap.worker = cfg.worker.clone();
    snap.pool_host.clear();
    let _ = snap.pool_host.push_str(&cfg.pool_host);
    snap.pool_port = cfg.pool_port;
    snap.coin = cfg.resolved_coin(false);
    snap.accent = rgb888_to_rgb565(cfg.accent_rgb);
    snap.accent_dim = dim_rgb565(snap.accent);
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
    let mut rate_1m_idx = 0usize;
    let mut rate_1m_len = 0usize;
    let mut boot_was_low = boot_btn.is_low();
    let mut ldr_pct: u8 = cfg.brightness.clamp(1, 100);
    let mut cli_buf: String<192> = String::new();
    let mut uart_byte = [0u8; 1];

    esp_println::println!("CYD-RS CLI ready (type 'help')");

    loop {
        wdt.feed();
        let now = Instant::now();

        // Check for new Stratum job for Core 0 SW miner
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

        // Mine one SW chunk on Core 0 (skip if thermal guard active), then yield
        let cur_sw = if THERMAL_THROTTLE.load(Ordering::Relaxed) {
            Timer::after(Duration::from_millis(25)).await;
            SW_HASHES.load(Ordering::Relaxed)
        } else {
            const SW_CHUNK: u32 = 128;
            let (sw_res, sw_done) = mine_chunk_sw(&sw_prep, sw_nonce, SW_CHUNK);
            if let Some((hit_nonce, hash)) = sw_res {
                if let Some(ref w) = sw_work {
                    maybe_queue_share(w, hit_nonce, &hash);
                } else {
                    update_best_diff(&hash);
                }
            }
            sw_nonce = sw_nonce.wrapping_add(sw_done);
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
                        handle_cli_line(&cli_buf, &mut cfg);
                        cli_buf.clear();
                    }
                } else if b >= 0x20 && b < 0x7F {
                    let _ = cli_buf.push(b as char);
                }
            } else {
                break;
            }
        }

        // Ephemeral web live preview (no flash write; don't wake a sleeping backlight)
        while let Ok(p) = PENDING_PREVIEW.try_receive() {
            if let Some(b) = p.brightness {
                let bp = b.clamp(1, 100);
                preview.brightness = Some(bp);
                BRIGHTNESS_PCT.store(bp as u32, Ordering::Relaxed);
                if screen_on {
                    BRIGHTNESS_DIRTY.store(true, Ordering::Relaxed);
                }
            }
            if let Some(ac) = p.accent_rgb {
                preview.accent_rgb = Some(ac & 0x00FF_FFFF);
                let nc = rgb888_to_rgb565(ac);
                if nc != snap.accent {
                    snap.accent = nc;
                    snap.accent_dim = dim_rgb565(nc);
                    if screen_on && ota_prev_pct == 255 {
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

        // Apply web config patch if received (queued via Channel<ConfigPatch, 2>)
        while let Ok(patch) = PENDING_WEB_PATCH.try_receive() {
            let prev_cur = cfg.currency.clone();
            let prev_auto = cfg.auto_brightness;
            preview = PreviewPatch::default();
            let (wifi_changed, pool_changed) = apply_config_patch(&mut cfg, &patch);
            if !cfg.currency.as_str().eq_ignore_ascii_case(prev_cur.as_str()) {
                BTC_PRICE.store(0, Ordering::Relaxed);
            }
            if !cfg.auto_brightness
                && !cfg.night_dim
                && (prev_auto || BRIGHTNESS_PCT.load(Ordering::Relaxed) != cfg.brightness as u32)
            {
                BRIGHTNESS_PCT.store(cfg.brightness as u32, Ordering::Relaxed);
                if screen_on {
                    BRIGHTNESS_DIRTY.store(true, Ordering::Relaxed);
                }
            }
            CONFIG_DIRTY.store(true, Ordering::Relaxed);
            if wifi_changed {
                PENDING_WIFI_RECONNECT.store(true, Ordering::Relaxed);
            }
            if pool_changed {
                POOL_RECONNECT.store(true, Ordering::Relaxed);
            }
            info!(
                "Applied web config patch (wifi={}, pool={})",
                wifi_changed, pool_changed
            );
        }

        // Never contend on SHARED_FLASH while OTA is streaming (prevents WDT starvation)
        let ota_busy = OTA_ACTIVE.load(Ordering::Acquire);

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
            let mut fguard = SHARED_FLASH.lock().await;
            if let Some(ref mut flash) = *fguard {
                let save_res = with_flash_paused(async { save_config(flash, &cfg) }).await;
                if save_res.is_ok() {
                    info!("Saved config to flash (0x{:06X})", cfg.last_flash_offset());
                } else {
                    warn!("Failed to save config to flash!");
                }
            }
            if PENDING_WIFI_RECONNECT.swap(false, Ordering::AcqRel) {
                if !ap_mode {
                    stack.set_config_v4(build_sta_v4(&cfg));
                }
                WIFI_RECONNECT.store(true, Ordering::Relaxed);
            }
            snap.night_dim = cfg.night_dim;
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
                let _ = display.set_orientation(Orientation::new().rotate(if cfg.flip_display {
                    Rotation::Deg270
                } else {
                    Rotation::Deg90
                }));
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
            if full_redraw && screen_on {
                let _ = draw_full(&mut display, &snap);
                prev_snap = Some(snap.clone());
            }
        }

        // Flush unsaved share/best-diff stats and reboot cleanly
        if !ota_busy && REBOOT_REQ.swap(false, Ordering::AcqRel) {
            let cur_best = critical_section::with(|cs| BEST_DIFF.borrow(cs).get());
            let cur_ok = SHARES_OK.load(Ordering::Relaxed);
            let cur_rej = SHARES_REJ.load(Ordering::Relaxed);
            let cur_stale = SHARES_STALE.load(Ordering::Relaxed);
            if cur_best > cfg.best_diff
                || cur_ok != cfg.shares_ok_total
                || cur_rej != cfg.shares_rej_total
                || cur_stale != cfg.shares_stale_total
            {
                cfg.best_diff = cfg.best_diff.max(cur_best);
                cfg.best_diff_milli = (cfg.best_diff * 1000.0).min(u32::MAX as f64) as u32;
                cfg.shares_ok_total = cur_ok;
                cfg.shares_rej_total = cur_rej;
                cfg.shares_stale_total = cur_stale;
                let mut fguard = SHARED_FLASH.lock().await;
                if let Some(ref mut flash) = *fguard {
                    let _ = with_flash_paused(async { save_config(flash, &cfg) }).await;
                }
            }
            clear_boot_loop_guard();
            Timer::after(Duration::from_millis(50)).await;
            software_reset();
        }

        // Apply backlight duty changes
        if BRIGHTNESS_DIRTY.swap(false, Ordering::AcqRel) {
            let pct = BRIGHTNESS_PCT.load(Ordering::Relaxed).min(100) as u8;
            let _ = bl_ch.set_duty(pct);
        }

        // Screen wake/sleep helpers
        let set_screen = |on: bool,
                          screen_on: &mut bool,
                          last_activity: &mut Instant,
                          snap: &UiSnapshot,
                          prev_snap: &mut Option<UiSnapshot>,
                          display: &mut _| {
            *screen_on = on;
            if on {
                *last_activity = Instant::now();
                let _ = bl_ch.set_duty(BRIGHTNESS_PCT.load(Ordering::Relaxed).min(100) as u8);
                let _ = draw_full(display, snap);
                *prev_snap = Some(snap.clone());
            } else {
                let _ = bl_ch.set_duty(0);
            }
        };

        // MQTT remote screen command
        match SCREEN_CMD.swap(0, Ordering::AcqRel) {
            1 if !screen_on => set_screen(true, &mut screen_on, &mut last_activity, &snap, &mut prev_snap, &mut display),
            2 if screen_on => set_screen(false, &mut screen_on, &mut last_activity, &snap, &mut prev_snap, &mut display),
            _ => {}
        }

        // BOOT button (GPIO0) edge-triggered toggle (or temporary night wake if at 0% dim)
        let boot_low = boot_btn.is_low();
        if boot_low && !boot_was_low && last_btn_press.elapsed() >= Duration::from_millis(200) {
            last_btn_press = Instant::now();
            if screen_on && BRIGHTNESS_PCT.load(Ordering::Relaxed) == 0 {
                night_wake_until = Some(now + Duration::from_secs(60));
                BRIGHTNESS_PCT.store(25, Ordering::Relaxed);
                let _ = bl_ch.set_duty(25);
            } else {
                set_screen(!screen_on, &mut screen_on, &mut last_activity, &snap, &mut prev_snap, &mut display);
            }
        }
        boot_was_low = boot_low;

        // 2-point touchscreen calibration trigger & state machine
        if TOUCH_CAL_REQ.swap(false, Ordering::AcqRel) {
            cal_step = 1;
            cal_raw_cur = None;
            cal_started = now;
            if !screen_on {
                set_screen(true, &mut screen_on, &mut last_activity, &snap, &mut prev_snap, &mut display);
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
                    let logical = if cfg.flip_display {
                        (4095 - raw.0, 4095 - raw.1)
                    } else {
                        raw
                    };
                    cal_raw_cur = Some(logical);
                    touch_last_seen = now;
                } else if let Some(pt) = cal_raw_cur.take() {
                    if now.saturating_duration_since(touch_last_seen) >= Duration::from_millis(60) {
                        if cal_step == 1 {
                            cal_p1 = pt;
                            cal_step = 2;
                            cal_started = now;
                            let _ = draw_touch_cal_target(&mut display, 2, snap.accent);
                        } else {
                            let dx = pt.0 as i32 - cal_p1.0 as i32;
                            let dy = pt.1 as i32 - cal_p1.1 as i32;
                            if dx > 400 && dy > 400 {
                                let x_min = (cal_p1.0 as i32 - dx * 20 / 280).clamp(0, 4000) as u16;
                                let x_max = (pt.0 as i32 + dx * 20 / 280).clamp(x_min as i32 + 100, 4095) as u16;
                                let y_min = (cal_p1.1 as i32 - dy * 20 / 200).clamp(0, 4000) as u16;
                                let y_max = (pt.1 as i32 + dy * 20 / 200).clamp(y_min as i32 + 100, 4095) as u16;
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
                    set_screen(true, &mut screen_on, &mut last_activity, &snap, &mut prev_snap, &mut display);
                    touch_down_at = Some(Instant::now());
                    touch_down_pos = (tx, ty);
                    touch_long_fired = true;
                } else if BRIGHTNESS_PCT.load(Ordering::Relaxed) == 0 {
                    night_wake_until = Some(now + Duration::from_secs(60));
                    BRIGHTNESS_PCT.store(25, Ordering::Relaxed);
                    let _ = bl_ch.set_duty(25);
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
                    set_screen(false, &mut screen_on, &mut last_activity, &snap, &mut prev_snap, &mut display);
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
                        } else if tx < 159 {
                            cfg.night_dim = !cfg.night_dim;
                            snap.night_dim = cfg.night_dim;
                        } else if tx < 233 {
                            cfg.auto_brightness = false;
                            cfg.brightness = cfg.brightness.saturating_sub(15).clamp(5, 100);
                            BRIGHTNESS_PCT.store(cfg.brightness as u32, Ordering::Relaxed);
                            BRIGHTNESS_DIRTY.store(true, Ordering::Relaxed);
                        } else {
                            cfg.auto_brightness = false;
                            cfg.brightness = (cfg.brightness + 15).clamp(5, 100);
                            BRIGHTNESS_PCT.store(cfg.brightness as u32, Ordering::Relaxed);
                            BRIGHTNESS_DIRTY.store(true, Ordering::Relaxed);
                        }
                        CONFIG_DIRTY.store(true, Ordering::Relaxed);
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
                set_screen(true, &mut screen_on, &mut last_activity, &snap, &mut prev_snap, &mut display);
            }
        }
        if SHARE_FLASH.swap(false, Ordering::AcqRel) {
            share_flash_until = Some(Instant::now() + Duration::from_millis(350));
        }
        if BLOCK_FOUND_FLASH.swap(false, Ordering::AcqRel) {
            block_alert_until = Some(Instant::now() + Duration::from_secs(30));
            last_activity = Instant::now();
            if !screen_on {
                set_screen(true, &mut screen_on, &mut last_activity, &snap, &mut prev_snap, &mut display);
            }
        }
        if share_flash_until.is_some_and(|u| now >= u) {
            share_flash_until = None;
        }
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
            set_rgb_pwm(0, 255, 110, eff_led_bright.max(60));
        } else if !POOL_CONNECTED.load(Ordering::Relaxed) && eff_led_mode == "status" {
            set_rgb_pwm(255, 32, 0, eff_led_bright);
        } else if now.saturating_duration_since(last_rgb_tick) >= Duration::from_millis(40) {
            last_rgb_tick = now;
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

        // On-screen OTA progress overlay
        let ota_pct = OTA_PROGRESS_PCT.load(Ordering::Acquire);
        if ota_pct != ota_prev_pct {
            if ota_pct <= 100 {
                last_activity = now;
                if !screen_on {
                    screen_on = true;
                    let _ = bl_ch.set_duty(BRIGHTNESS_PCT.load(Ordering::Relaxed).clamp(15, 100) as u8);
                }
                let _ = draw_ota_progress(&mut display, ota_pct as u8, snap.accent, ota_prev_pct == 255);
            } else if screen_on {
                let _ = draw_full(&mut display, &snap);
                prev_snap = Some(snap.clone());
            }
            ota_prev_pct = ota_pct;
        }

        // 1-second UI & telemetry tick
        let elapsed_ms = now.saturating_duration_since(last_tick).as_millis();
        if elapsed_ms >= 1000 {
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

            // Persist new jackpot block immediately, new all-time best (<=300s), and periodic stats (<=900s)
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
            if stats_changed && now.saturating_duration_since(last_stats_save).as_secs() >= 900 {
                flush_stats = true;
            }
            if flush_stats {
                cfg.best_diff = cfg.best_diff.max(cur_best);
                cfg.best_diff_milli = (cfg.best_diff * 1000.0).min(u32::MAX as f64) as u32;
                cfg.shares_ok_total = snap.shares_ok;
                cfg.shares_rej_total = snap.shares_rej;
                cfg.shares_stale_total = snap.shares_stale;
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
            }

            snap.ip_str.clear();
            if let Some(v4) = stack.config_v4() {
                let _ = write!(snap.ip_str, "{}", v4.address.address());
            } else {
                let _ = snap.ip_str.push_str("--");
            }
            snap.history_khs.rotate_left(1);
            snap.history_khs[23] = snap.total_khs as u16;

            // Rolling 1m / 15m / 1h hashrate rings + estimated time-to-share (TTS)
            let cur_khs_u16 = (snap.total_khs + 0.5) as u16;
            rate_1s_sum = rate_1s_sum - (rate_1s[rate_1s_idx] as u32) + (cur_khs_u16 as u32);
            rate_1s[rate_1s_idx] = cur_khs_u16;
            rate_1s_idx = (rate_1s_idx + 1) % 60;
            if rate_1s_len < 60 {
                rate_1s_len += 1;
            }
            let rate_1m_khs = (rate_1s_sum as f32) / (rate_1s_len as f32);
            if rate_1s_idx == 0 {
                rate_1m[rate_1m_idx] = (rate_1m_khs + 0.5) as u16;
                rate_1m_idx = (rate_1m_idx + 1) % 60;
                if rate_1m_len < 60 {
                    rate_1m_len += 1;
                }
            }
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
            };
            critical_section::with(|cs| {
                *SHARED_TELEMETRY.borrow(cs).borrow_mut() = Some(tel_snap);
            });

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

            if screen_on
                && ota_prev_pct == 255
                && cal_step == 0
                && now.saturating_duration_since(last_disp).as_millis() >= 2000
            {
                last_disp = now;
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
                if BRIGHTNESS_PCT.swap(target_pct as u32, Ordering::Relaxed) != target_pct as u32 {
                    let _ = bl_ch.set_duty(target_pct);
                }
                let _ = draw_update_diff(&mut display, &snap, prev_snap.as_ref());
                prev_snap = Some(snap.clone());
            }
            start_tsens_sample();
        }

        embassy_futures::yield_now().await;
    }
}
