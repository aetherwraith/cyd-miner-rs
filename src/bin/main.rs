#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![deny(
    clippy::mem_forget,
    reason = "mem::forget is generally not safe to do with esp_hal types, especially those \
    holding buffers for the duration of a data transfer."
)]
#![deny(clippy::large_stack_frames)]

extern crate alloc;

mod net_tasks;
mod ota_tasks;
mod state;
mod stratum_task;
mod wifi_task;

use core::fmt::Write;
use core::sync::atomic::Ordering;
use cyd_miner_rs::cli::{CliStatus, handle_cli_line};
use cyd_miner_rs::config::{MinerConfig, load_config, save_config};
use cyd_miner_rs::hw::{
    PHASE_FLASH_SAVE, PHASE_MINING, PHASE_REBOOT, PHASE_WIFI, clear_boot_loop_guard,
    clear_rtc_view, dac2_chime_start, dac2_chime_stop, device_mac_id, load_rtc_view,
    read_tsens_celsius, record_boot_attempt, record_phase, reset_reason_str, reset_sha_peripheral,
    save_rtc_view, set_force_ap, take_force_ap, take_prev_crash_summary,
};
use cyd_miner_rs::logs::record_incident;
use cyd_miner_rs::mqtt::{MqttCmd, is_mqtt_connected, queue_mqtt_event, signal_mqtt_goodbye};
use cyd_miner_rs::ota::init_ota_on_boot;
use cyd_miner_rs::sha256_miner::{
    HW_FALSE_HITS, HW_TIER_DEMOTED, PlCtx, PreparedHeader, StaticPlCtx, abort_hw_mining,
    active_hw_loop_tier, hw_loop_tier_name, mine_chunk_hw, mine_chunk_hw_ctx, mine_chunk_sw,
    pool_diff_top64_thresh, select_hw_loop, sha256d,
};
use cyd_miner_rs::stratum::{PreparedWork, hash_meets_nbits};
use cyd_miner_rs::time::{SolarCache, fixed_night_fraction, local_datetime, local_offset_secs};
use cyd_miner_rs::touch::CydTouch;
use cyd_miner_rs::ui::{
    EnvPage, ScreenTab, UiSnapshot, dim_rgb565, draw_full, draw_info_buttons, draw_ota_progress,
    draw_touch_cal_target, draw_update_diff, rgb888_to_rgb565,
};
use cyd_miner_rs::web::{PreviewPatch, WebTelemetry};
use embassy_executor::Spawner;
use embassy_net::{Config as NetConfig, StackResources};
use embassy_time::{Duration, Instant, Timer};
use embedded_hal_bus::spi::ExclusiveDevice;
use esp_backtrace as _;
use esp_hal::analog::adc::{Adc, AdcConfig, Attenuation};
use esp_hal::clock::CpuClock;
use esp_hal::delay::Delay;
use esp_hal::flash::{Config as FlashConfig, Flash, MultiCoreStrategy};
use esp_hal::gpio::{AnyPin, DriveMode, Input, InputConfig, Level, Output, OutputConfig, Pull};
use esp_hal::ledc::channel::{self, ChannelHW, ChannelIFace};
use esp_hal::ledc::timer::{self, TimerIFace};
use esp_hal::ledc::{LSGlobalClkSource, Ledc, LowSpeed};
use esp_hal::rng::Rng;
use esp_hal::sha::Sha;
use esp_hal::spi::Mode;
use esp_hal::spi::master::{Config as SpiConfig, Spi};
use esp_hal::system::{CpuControl, software_reset};
use esp_hal::time::Rate;
use esp_hal::timer::timg::{MwdtStage, TimerGroup};
use esp_hal::uart::{Config as UartConfig, Uart};
use esp_hal::{dma_rx_buffer, dma_tx_buffer};
use esp_radio::wifi::{Interface, WifiController};
use heapless::String;
use log::{info, warn};
use mipidsi::Builder;
use mipidsi::dcs::{InterfaceExt, SetAddressMode, SetInvertMode};
use mipidsi::interface::SpiInterface;
use mipidsi::models::{ILI9341Rgb565, Model, ST7789};
use mipidsi::options::{ColorInversion, ColorOrder, ModelOptions, Orientation, RefreshOrder};

#[repr(align(4))]
struct AlignedDiBuf([u8; 512]);

/// Runtime-selectable CYD display driver (`ILI9341` default or `ST7789` for dual-USB CYD boards)
/// with a single concrete `mipidsi::Display` type (zero draw-code duplication / flash bloat).
enum CydPanel {
    Ili9341(ILI9341Rgb565),
    St7789(ST7789),
}

impl Model for CydPanel {
    type ColorFormat = embedded_graphics::pixelcolor::Rgb565;
    const FRAMEBUFFER_SIZE: (u16, u16) = (240, 320);

    fn init<DELAY, DI>(
        &mut self,
        di: &mut DI,
        delay: &mut DELAY,
        options: &ModelOptions,
    ) -> Result<SetAddressMode, DI::Error>
    where
        DELAY: embedded_hal::delay::DelayNs,
        DI: mipidsi::interface::Interface,
    {
        match self {
            Self::Ili9341(m) => m.init(di, delay, options),
            Self::St7789(m) => m.init(di, delay, options),
        }
    }
}

use net_tasks::{
    ap_dhcp_task, captive_dns_task, chain_task, env_task, http_task, mdns_task, mqtt_task,
    net_runner_task, sd_task, sntp_task, udp_celebration_task,
};
use ota_tasks::{ota_url_worker_task, run_ota_rollback};
use state::*;
use stratum_task::stratum_task;
use wifi_task::wifi_task;

fn apply_panel_mode<DI>(
    display: &mut mipidsi::Display<DI, CydPanel, mipidsi::NoResetPin>,
    flip: bool,
    bgr: bool,
) where
    DI: mipidsi::interface::Interface<Word = u8>,
{
    let orient = Orientation::new().rotate(disp_rotation(flip));
    let _ = display.set_orientation(orient);
    let order = if bgr { ColorOrder::Bgr } else { ColorOrder::Rgb };
    let madctl = SetAddressMode::new(order, orient, RefreshOrder::default());
    let _ = unsafe { display.dcs().write_command(madctl) };
}

/// Perceptual gamma (~2.0) mapping from 0..=100% UI brightness to 10-bit LEDC duty (0..=1023).
/// Gives ultra-smooth low-end dimming at 1-15% (1% = 2/1023 = 0.2% physical duty) for Night Clock.
#[inline]
fn bl_gamma_10bit(pct: u8) -> u32 {
    if pct == 0 {
        0
    } else {
        let p = (pct.min(100)) as u32;
        ((p * p * 1023) / 10_000).max(2)
    }
}

fn set_bl_duty<'a, CH: ChannelIFace<'a, LowSpeed> + ChannelHW>(
    bl_ch: &CH,
    cur_bl: &mut u8,
    target: u8,
    _fade_ms: u16,
) {
    let t = target.min(100);
    if t == *cur_bl {
        return;
    }
    bl_ch.set_duty_hw(bl_gamma_10bit(t));
    *cur_bl = t;
}

fn compute_night_frac(
    cfg: &MinerConfig,
    utc_secs: u32,
    local_secs_opt: Option<i64>,
    solar_cache: &mut SolarCache,
) -> f32 {
    if !cfg.night_dim || utc_secs == 0 {
        return 0.0;
    }
    if let Some(lsecs) = local_secs_opt
        && (0..1440).contains(&cfg.night_start_mins)
        && (0..1440).contains(&cfg.night_end_mins)
        && cfg.night_start_mins != cfg.night_end_mins
    {
        let lmins = (lsecs.rem_euclid(86_400) as f32) / 60.0;
        fixed_night_fraction(lmins, cfg.night_start_mins, cfg.night_end_mins, cfg.night_fade_mins)
    } else {
        solar_cache.night_fraction(utc_secs, cfg.latitude, cfg.longitude, cfg.night_fade_mins)
    }
}

fn sync_snap_from_cfg(
    snap: &mut UiSnapshot,
    cfg: &MinerConfig,
    using_backup: bool,
    mine_window_paused: bool,
) {
    let eff_m = cfg.mining_enabled && !mine_window_paused;
    snap.night_dim = cfg.night_dim;
    snap.brightness = cfg.brightness;
    snap.auto_brightness = cfg.auto_brightness;
    snap.worker = cfg.worker.clone();
    snap.hostname = cfg.resolved_hostname();
    snap.using_backup = using_backup;
    if using_backup && !cfg.backup_pool_host.trim_ascii().is_empty() {
        snap.pool_host = cfg.backup_pool_host.clone();
        snap.pool_port = cfg.backup_pool_port;
    } else {
        snap.pool_host = cfg.pool_host.clone();
        snap.pool_port = cfg.pool_port;
    }
    snap.use_fahrenheit = cfg.use_fahrenheit;
    snap.mining_enabled = eff_m;
    snap.mine_window_paused = mine_window_paused;
    snap.env_auto_cycle = cfg.env_auto_cycle;
    snap.env_cycle_secs = cfg.env_cycle_secs;
    snap.env_temp_offset = if !eff_m && cfg.env_idle_offset.abs() > 0.001 {
        cfg.env_idle_offset
    } else {
        cfg.env_temp_offset
    };
    snap.clock_12h = cfg.clock_12h;
    snap.night_clock_color = cfg.night_clock_color;
    snap.has_backup_pool = !cfg.backup_pool_host.trim_ascii().is_empty();
}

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
        && !hash_meets_nbits(&full, &[0x1B, 0x00, 0xFF, 0xFF]);
    info!(
        "Genesis self-test: full={} sw={} hw={} nbits={}",
        full_ok, sw_ok, hw_ok, nbits_ok
    );
    full_ok && sw_ok && hw_ok && nbits_ok
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn compute_rgb_target(
    now: Instant,
    cfg: &MinerConfig,
    preview: &PreviewPatch,
    last_night_frac: f32,
    screen_on: bool,
    share_flash: bool,
    block_alert_until: &mut Option<Instant>,
    identify_until: &mut Option<Instant>,
) -> (u8, u8, u8, u8) {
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
        ((base_led_bright as f32) * (1.0 - last_night_frac) + night_cap * last_night_frac + 0.5) as u8
    } else {
        base_led_bright
    };
    let eff_led_color = preview.led_color.unwrap_or(cfg.led_color);

    if let Some(until) = *block_alert_until {
        if now < until {
            return match (now.as_millis() / 120) % 3 {
                0 => (255, 200, 0, 100),
                1 => (0, 255, 255, 100),
                _ => (255, 0, 255, 100),
            };
        }
        *block_alert_until = None;
    }
    if let Some(until) = *identify_until {
        if now < until {
            return if (now.as_millis() / 150).is_multiple_of(2) {
                (0, 255, 255, 100)
            } else {
                (255, 255, 255, 100)
            };
        }
        *identify_until = None;
    }
    if eff_led_mode == "off" || eff_led_bright == 0 || (!screen_on && !cfg.led_screen_off) {
        (0, 0, 0, 0)
    } else if share_flash {
        let flash_br = if cfg.night_dim && last_night_frac > 0.05 {
            eff_led_bright.saturating_mul(2).clamp(8, 35)
        } else {
            eff_led_bright.max(60)
        };
        (0, 255, 110, flash_br)
    } else if !POOL_CONNECTED.load(Ordering::Relaxed) && eff_led_mode == "status" {
        (255, 32, 0, eff_led_bright)
    } else {
        let lr = ((eff_led_color >> 16) & 0xFF) as u8;
        let lg = ((eff_led_color >> 8) & 0xFF) as u8;
        let lb = (eff_led_color & 0xFF) as u8;
        let br = if eff_led_mode == "status" {
            let ph = (now.as_millis() % 2400) as u32;
            let w = if ph < 1200 {
                (ph * 80) / 1200
            } else {
                ((2400 - ph) * 80) / 1200
            };
            (((eff_led_bright as u32) * (20 + w)) / 100).max(2) as u8
        } else {
            eff_led_bright
        };
        (lr, lg, lb, br)
    }
}

struct RateHistory {
    rate_1s: [u16; 60],
    rate_1s_sum: u32,
    rate_1s_idx: usize,
    rate_1s_len: usize,
    rate_1m: [u16; 60],
    temp_1m: [u8; 60],
    temp_1s_sum: u32,
    rate_1m_idx: usize,
    rate_1m_len: usize,
}

impl RateHistory {
    const fn new() -> Self {
        Self {
            rate_1s: [0; 60],
            rate_1s_sum: 0,
            rate_1s_idx: 0,
            rate_1s_len: 0,
            rate_1m: [0; 60],
            temp_1m: [0; 60],
            temp_1s_sum: 0,
            rate_1m_idx: 0,
            rate_1m_len: 0,
        }
    }

    #[inline(never)]
    fn push(&mut self, total_khs: f32, temp_c: f32) -> (f32, f32, f32) {
        let cur_khs_u16 = (total_khs + 0.5) as u16;
        let cur_temp_u32 = (temp_c + 0.5).clamp(0.0, 150.0) as u32;
        self.rate_1s_sum = self.rate_1s_sum - (self.rate_1s[self.rate_1s_idx] as u32) + (cur_khs_u16 as u32);
        self.temp_1s_sum = self.temp_1s_sum.saturating_add(cur_temp_u32);
        self.rate_1s[self.rate_1s_idx] = cur_khs_u16;
        self.rate_1s_idx = (self.rate_1s_idx + 1) % 60;
        if self.rate_1s_len < 60 {
            self.rate_1s_len += 1;
        }
        let rate_1m_khs = (self.rate_1s_sum as f32) / (self.rate_1s_len as f32);
        if self.rate_1s_idx == 0 {
            self.rate_1m[self.rate_1m_idx] = (rate_1m_khs + 0.5) as u16;
            self.temp_1m[self.rate_1m_idx] = (self.temp_1s_sum / 60).min(150) as u8;
            self.temp_1s_sum = 0;
            self.rate_1m_idx = (self.rate_1m_idx + 1) % 60;
            if self.rate_1m_len < 60 {
                self.rate_1m_len += 1;
            }
            SHARED_HISTORY.lock(|c| {
                let mut h = c.borrow_mut();
                let cnt = self.rate_1m_len.min(60);
                h.count = cnt as u8;
                for i in 0..cnt {
                    let si = if self.rate_1m_len < 60 {
                        i
                    } else {
                        (self.rate_1m_idx + i) % 60
                    };
                    h.rate_1m[i] = self.rate_1m[si];
                    h.temp_1m[i] = self.temp_1m[si];
                }
            });
        } else if self.rate_1m_len == 0 {
            SHARED_HISTORY.lock(|c| {
                let mut h = c.borrow_mut();
                h.count = 1;
                h.rate_1m[0] = (rate_1m_khs + 0.5) as u16;
                h.temp_1m[0] = cur_temp_u32.min(150) as u8;
            });
        }
        let avg_last = |n: usize| -> f32 {
            let cnt = n.min(self.rate_1m_len);
            if cnt == 0 {
                return rate_1m_khs;
            }
            let mut sum = 0u32;
            for k in 1..=cnt {
                sum += self.rate_1m[(self.rate_1m_idx + 60 - k) % 60] as u32;
            }
            (sum as f32) / (cnt as f32)
        };
        (rate_1m_khs, avg_last(15), avg_last(60))
    }

    /// Fill 24 sparkline bars for `window == 1` (15m) or `window == 2` (1h),
    /// ensuring bar 23 (rightmost) always represents the newest sample.
    fn fill_spark_24(&self, window: u8, out: &mut [u16; 24]) {
        let target_mins = if window == 1 { 15usize } else { 60usize };
        let avail = self.rate_1m_len.min(target_mins);
        if avail >= 2 {
            for (i, slot) in out.iter_mut().enumerate() {
                let offset_from_oldest = (i * (avail - 1)) / 23;
                let back = avail - offset_from_oldest;
                let idx = (self.rate_1m_idx + 60 - back) % 60;
                *slot = self.rate_1m[idx];
            }
        } else if self.rate_1s_len > 0 {
            let s_avail = self.rate_1s_len.min(60);
            for (i, slot) in out.iter_mut().enumerate() {
                let offset = if s_avail > 1 { (i * (s_avail - 1)) / 23 } else { 0 };
                let back = s_avail - offset;
                let idx = (self.rate_1s_idx + 60 - back) % 60;
                *slot = self.rate_1s[idx];
            }
        } else {
            *out = [0; 24];
        }
    }
}

fn persist_ui_view(snap: &UiSnapshot) {
    let tab_u8 = match snap.tab {
        ScreenTab::Dash => 0,
        ScreenTab::Env => 1,
        ScreenTab::Bench => 2,
        ScreenTab::Info => 3,
    };
    let ep_u8 = match snap.env_page {
        EnvPage::Overview => 0,
        EnvPage::Temperature => 1,
        EnvPage::Barometer => 2,
        EnvPage::Extremes => 3,
        EnvPage::Clock => 4,
    };
    save_rtc_view(tab_u8, ep_u8, snap.spark_window, snap.env_pinned);
}

#[allow(clippy::too_many_arguments, clippy::large_stack_frames)]
#[inline(never)]
fn publish_telemetry(
    snap: &UiSnapshot,
    cfg: &MinerConfig,
    preview: &PreviewPatch,
    screen_on: bool,
    ap_mode: bool,
    reset_reason: &'static str,
    last_crash: &String<48>,
    mac_id: &String<12>,
    rates: (f32, f32, f32),
    pool_luck_pct: u16,
    tts_secs: u32,
    mine_window_paused: bool,
) {
    let hstats = esp_alloc::HEAP.stats();
    let heap_free = hstats.size.saturating_sub(hstats.current_usage) as u32;
    let heap_min_free = hstats.size.saturating_sub(hstats.max_usage) as u32;
    let last_job_s = LAST_JOB_UPTIME_S.get();
    let last_job_age_s = if last_job_s > 0 {
        snap.uptime_secs.saturating_sub(last_job_s)
    } else {
        0
    };
    let brightness = BRIGHTNESS_PCT.get().min(100) as u8;
    let block_height = BLOCK_HEIGHT.get();
    let fast_fee_sat = FAST_FEE_SAT.get() as u16;
    let btc_price = BTC_PRICE.get();
    let has_dual_ota = HAS_DUAL_OTA.get();
    let ota_slot = OTA_SLOT.get();
    let safe_mode = SAFE_MODE_AP.get();
    let hw_stalls = HW_STALLS.get();
    let pool_reconnects = POOL_RECONNECTS.get();
    let wifi_reconnects = WIFI_RECONNECTS.get();
    let ldr_raw = LDR_RAW.get().min(4095) as u16;
    let hw_loop_tier = active_hw_loop_tier();
    let hw_loop_name = hw_loop_tier_name(hw_loop_tier);
    let touch_chip = TOUCH_CHIP.get();
    let ota_state = ota_state_str(OTA_STATE.load(Ordering::Acquire));
    let ota_error = OTA_LAST_ERR.with(Clone::clone);
    let alt_meta = ALT_OTA_META.with(Clone::clone);
    let need_init = SHARED_TELEMETRY.with(Option::is_none);
    if need_init {
        let init_box = alloc::boxed::Box::new(WebTelemetry::default());
        SHARED_TELEMETRY.with_mut(|slot| {
            if slot.is_none() {
                *slot = Some(init_box);
            }
        });
    }
    SHARED_TELEMETRY.with_mut(|slot| {
        if let Some(t) = slot.as_deref_mut() {
            t.hostname.clone_from(&snap.hostname);
            t.worker.clone_from(&snap.worker);
            t.ip_str.clone_from(&snap.ip_str);
            t.pool_host.clone_from(&snap.pool_host);
            t.pool_port = snap.pool_port;
            t.wifi_connected = snap.wifi_connected;
            t.pool_connected = snap.pool_connected;
            t.using_backup = snap.using_backup;
            t.total_khs = snap.total_khs;
            t.hw_khs = snap.hw_khs;
            t.sw_khs = snap.sw_khs;
            t.shares_ok = snap.shares_ok;
            t.shares_rej = snap.shares_rej;
            t.shares_stale = snap.shares_stale;
            t.session_best = snap.session_best;
            t.best_diff = snap.best_diff;
            t.pool_diff = snap.pool_diff;
            t.pool_ping_ms = snap.pool_ping_ms;
            t.jobs_recv = snap.jobs_recv;
            t.uptime_secs = snap.uptime_secs;
            t.brightness = brightness;
            t.screen_on = screen_on;
            t.block_height = block_height;
            t.fast_fee_sat = fast_fee_sat;
            t.btc_price = btc_price;
            t.has_dual_ota = has_dual_ota;
            t.ota_slot = ota_slot;
            t.accent_rgb = preview.accent_rgb.unwrap_or(cfg.accent_rgb);
            t.currency.clone_from(&cfg.currency);
            t.coin = snap.coin;
            t.net_diff = snap.net_diff;
            t.blocks_found = snap.blocks_found;
            t.night_dimming = snap.night_dimming;
            t.flip_display = cfg.flip_display;
            t.invert_colors = cfg.invert_colors;
            t.temp_c = snap.temp_c;
            t.thermal_throttle = snap.thermal_throttle;
            t.heap_free = heap_free;
            t.heap_min_free = heap_min_free;
            t.wifi_rssi = snap.wifi_rssi;
            t.rate_1m_khs = rates.0;
            t.rate_15m_khs = rates.1;
            t.rate_1h_khs = rates.2;
            t.tts_secs = tts_secs;
            t.last_share_err.clone_from(&snap.last_share_err);
            t.failover_reason.clone_from(&snap.failover_reason);
            t.failover_retry_s = snap.failover_retry_s;
            t.safe_mode = safe_mode;
            t.ap_mode = ap_mode;
            t.reset_reason = reset_reason;
            t.auth_enabled = cfg.active_auth_pass().is_some();
            t.night_dim_cfg = cfg.night_dim;
            t.night_clock_cfg = cfg.night_clock;
            t.hw_false_hits = snap.hw_false_hits;
            t.pool_luck_pct = pool_luck_pct;
            t.env = snap.env;
            t.mac_id.clone_from(mac_id);
            t.use_fahrenheit = snap.use_fahrenheit;
            t.mining_enabled = snap.mining_enabled;
            t.auto_brightness = cfg.auto_brightness;
            t.last_crash.clone_from(last_crash);
            t.hw_stalls = hw_stalls;
            t.pool_reconnects = pool_reconnects;
            t.wifi_reconnects = wifi_reconnects;
            t.last_job_age_s = last_job_age_s;
            t.alt_slot = alt_meta.slot;
            t.alt_version.clone_from(&alt_meta.version);
            t.alt_date.clone_from(&alt_meta.build_date);
            t.alt_valid = alt_meta.valid;
            t.hmac_required = cfg.active_ota_hmac_key().is_some();
            t.ldr_raw = ldr_raw;
            t.hw_loop_tier = hw_loop_tier;
            t.hw_loop_name = hw_loop_name;
            t.mine_window_paused = mine_window_paused;
            t.touch_chip = touch_chip;
            t.ota_state = ota_state;
            t.ota_error.clone_from(&ota_error);
            t.sha256_required = cfg.ota_require_sha256;
            t.eco_mode = cfg.eco_mode;
            t.psu_sag = PSU_SAG_ACTIVE.load(Ordering::Relaxed);
            t.active_tab = match snap.tab {
                ScreenTab::Dash => "Dash",
                ScreenTab::Bench => "Bench",
                ScreenTab::Info => "Info",
                ScreenTab::Env => "Env",
            };
        }
    });
}

/// Unified clean reboot sequence (used by normal reboot and factory reset).
#[inline(never)]
async fn graceful_reboot(uptime_secs: u32, clear_rtc: bool) -> ! {
    clear_boot_loop_guard();
    record_phase(PHASE_REBOOT, uptime_secs);
    dac2_chime_stop();
    cyd_miner_rs::mdns::signal_mdns_goodbye();
    signal_mqtt_goodbye();
    cyd_miner_rs::sdlog::sd_csv_flush().await;
    quiesce_env_i2c().await;
    for _ in 0..16 {
        if !is_mqtt_connected() {
            break;
        }
        Timer::after(Duration::from_millis(5)).await;
    }
    Timer::after(Duration::from_millis(25)).await;
    quiesce_env_i2c().await;
    if clear_rtc {
        cyd_miner_rs::hw::clear_rtc_env();
        clear_rtc_view();
    }
    let _ = enter_flash_pause_bounded(80).await;
    software_reset()
}

fn read_env_history_if_needed(snap: &UiSnapshot) -> Option<cyd_miner_rs::env::EnvHistory> {
    if snap.tab == ScreenTab::Env
        && matches!(snap.env_page, EnvPage::Temperature | EnvPage::Barometer)
    {
        Some(read_env_history())
    } else {
        None
    }
}

#[inline(always)]
fn xtensa_nop_pause() {
    for _ in 0..2000 {
        unsafe { core::arch::asm!("nop") };
    }
}

/// Wait briefly for any in-flight `env_task` I2C or `sd_task` SPI3 transaction to finish before
/// `software_reset()`, preventing stranded I2C lines or mid-write FAT32 corruption.
#[inline(never)]
async fn quiesce_env_i2c() {
    for _ in 0..40 {
        if !cyd_miner_rs::env::ENV_I2C_BUSY.load(Ordering::Acquire)
            && !cyd_miner_rs::sdlog::SD_BUSY.load(Ordering::Acquire)
        {
            break;
        }
        Timer::after(Duration::from_millis(2)).await;
    }
}

#[allow(clippy::large_stack_frames)]
#[inline(never)]
fn redraw_active_ui<DI>(
    display: &mut mipidsi::Display<DI, CydPanel, mipidsi::NoResetPin>,
    snap: &UiSnapshot,
    prev_snap: &mut Option<alloc::boxed::Box<UiSnapshot>>,
    screen_on: bool,
    cal_step: u8,
    ota_prev_pct: u32,
) where
    DI: mipidsi::interface::Interface<Word = u8>,
{
    if screen_on && !display.is_sleeping() && cal_step == 0 && ota_prev_pct == 255 {
        let eh = read_env_history_if_needed(snap);
        let _ = draw_full(display, snap, eh.as_ref());
        match prev_snap {
            Some(p) => (**p).clone_from(snap),
            None => *prev_snap = Some(alloc::boxed::Box::new(snap.clone())),
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn ensure_screen_awake<'a, DI, CH>(
    display: &mut mipidsi::Display<DI, CydPanel, mipidsi::NoResetPin>,
    delay: &mut Delay,
    bl_ch: &mut CH,
    cur_bl: &mut u8,
    cfg: &MinerConfig,
    snap: &mut UiSnapshot,
    prev_snap: &mut Option<alloc::boxed::Box<UiSnapshot>>,
    screen_on: &mut bool,
    last_activity: &mut Instant,
    last_cycle: &mut Instant,
    night_wake_until: &mut Option<Instant>,
    last_night_frac: f32,
    cal_step: u8,
    ota_prev_pct: u32,
    now: Instant,
) where
    DI: mipidsi::interface::Interface<Word = u8>,
    CH: ChannelIFace<'a, LowSpeed> + ChannelHW,
{
    *screen_on = true;
    snap.night_clock_active = false;
    *last_activity = now;
    *last_cycle = now;
    let wake_floor = cfg.brightness.clamp(1, 25);
    let cur_br = BRIGHTNESS_PCT.get().min(100) as u8;
    if (cfg.night_dim && last_night_frac >= 0.95) || cur_br == 0 {
        *night_wake_until = Some(now + Duration::from_secs(60));
        BRIGHTNESS_PCT.set(cur_br.max(wake_floor) as u32);
    }
    if display.is_sleeping() {
        let _ = display.wake(delay);
    }
    redraw_active_ui(display, snap, prev_snap, *screen_on, cal_step, ota_prev_pct);
    set_bl_duty(bl_ch, cur_bl, BRIGHTNESS_PCT.get().clamp(1, 100) as u8, 220);
}

#[inline(never)]
fn sleep_screen<'a, DI, CH>(
    display: &mut mipidsi::Display<DI, CydPanel, mipidsi::NoResetPin>,
    delay: &mut Delay,
    bl_ch: &mut CH,
    cur_bl: &mut u8,
    screen_on: &mut bool,
) where
    DI: mipidsi::interface::Interface<Word = u8>,
    CH: ChannelIFace<'a, LowSpeed> + ChannelHW,
{
    *screen_on = false;
    set_bl_duty(bl_ch, cur_bl, 0, 0);
    if !display.is_sleeping() {
        let _ = display.sleep(delay);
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

    // Primary reclaimed SRAM1 heap (98.7 KB, 0x3FFE_xxxx) — allocate Core 1 PlCtx here first so it sits
    // in SRAM1, physically isolated from Core 0's stack and Wi-Fi .bss in SRAM2 (0x3FFB..0x3FFD).
    esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: 98768);
    let default_hdr = genesis_header();
    let sram1_hw_ctx: &'static mut PlCtx =
        alloc::boxed::Box::leak(alloc::boxed::Box::new(PlCtx::from_header(&default_hdr)));
    // 80 KB DRAM2 heap (+24 KB reclaimed from oversized .stack; still leaves ~40 KB Core 0 stack).
    esp_alloc::heap_allocator!(size: 81920);
    // Ensure DAC2 / speaker pin (GPIO26) is quiet at boot even when dac_chime is disabled.
    dac2_chime_stop();

    let timg0 = TimerGroup::new(peripherals.TIMG0);
    esp_rtos::start(timg0.timer0);

    let timg1 = TimerGroup::new(peripherals.TIMG1);
    let mut wdt = timg1.wdt;
    wdt.set_timeout(MwdtStage::Stage0, esp_hal::time::Duration::from_secs(30));
    wdt.enable();

    let reset_reason = reset_reason_str();
    let last_crash = take_prev_crash_summary(reset_reason);
    let mac_id = device_mac_id();
    info!("cyd-miner-rs booting on ESP32-2432S028R (id={}, reset={})...", mac_id, reset_reason);
    if !last_crash.is_empty() {
        warn!("Previous unexpected reset breadcrumb: {}", last_crash);
    }

    let mut flash = Flash::new(
        peripherals.FLASH,
        FlashConfig::default().with_multi_core_strategy(unsafe { MultiCoreStrategy::ignore() }),
    )
    .expect("Flash init");
    let (dual_ota, ota_slot, alt_meta, mut ota_pending_verify) = init_ota_on_boot(&mut flash);
    HAS_DUAL_OTA.set(dual_ota);
    OTA_SLOT.set(ota_slot);
    ALT_OTA_META.with_mut(|m| *m = alt_meta.clone());
    info!(
        "OTA partition check: has_dual_ota={} slot={} pending_verify={} alt={}({}/{})",
        dual_ota,
        ota_slot,
        ota_pending_verify,
        alt_meta.slot,
        if alt_meta.valid { alt_meta.version.as_str() } else { "empty" },
        alt_meta.build_date
    );
    let mut cfg = alloc::boxed::Box::new(load_config(&mut flash));
    {
        let mut fguard = SHARED_FLASH.lock().await;
        *fguard = Some(flash);
    }
    critical_section::with(|cs| {
        BEST_DIFF.borrow(cs).set(cfg.best_diff);
    });
    BLOCKS_FOUND.store(cfg.blocks_found, Ordering::Relaxed);
    SHARES_OK.set(cfg.shares_ok_total);
    SHARES_REJ.set(cfg.shares_rej_total);
    SHARES_STALE.set(cfg.shares_stale_total);
    MINING_ENABLED.store(cfg.mining_enabled, Ordering::Relaxed);
    ECO_MODE.store(cfg.eco_mode, Ordering::Relaxed);
    BRIGHTNESS_PCT.set(cfg.brightness.clamp(1, 100) as u32);
    let init_shared_cfg = cfg.clone();
    SHARED_CFG.with_mut(|c| *c = Some(init_shared_cfg));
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

    // Backlight GPIO 21 (10-bit gamma) + Active-low RGB LED (R=4, G=17, B=16) sharing 5 kHz LEDC Timer0
    let mut ledc = Ledc::new(peripherals.LEDC);
    ledc.set_global_slow_clock(LSGlobalClkSource::APBClk);
    let mut pwm_timer = ledc.timer::<LowSpeed>(timer::Number::Timer0);
    pwm_timer
        .configure(timer::config::Config {
            duty: timer::config::Duty::Duty10Bit,
            clock_source: timer::LSClockSource::APBClk,
            frequency: Rate::from_khz(5),
        })
        .expect("LEDC timer");
    // Brownout-safe staged startup: bring backlight up softly (<=15%) until Wi-Fi PHY init completes.
    let mut cur_bl: u8 = cfg.brightness.clamp(1, 15);
    let mut bl_ch = ledc.channel(channel::Number::Channel0, peripherals.GPIO21);
    bl_ch
        .configure(channel::config::Config {
            timer: &pwm_timer,
            duty_pct: 0,
            drive_mode: DriveMode::PushPull,
        })
        .expect("BL channel");
    bl_ch.set_duty_hw(bl_gamma_10bit(cur_bl));

    let mut ch_r = ledc.channel(channel::Number::Channel1, peripherals.GPIO4);
    let mut ch_g = ledc.channel(channel::Number::Channel2, peripherals.GPIO17);
    let mut ch_b = ledc.channel(channel::Number::Channel3, peripherals.GPIO16);
    for ch in [&mut ch_r, &mut ch_g, &mut ch_b] {
        ch.configure(channel::config::Config {
            timer: &pwm_timer,
            duty_pct: 100, // active-low OFF
            drive_mode: DriveMode::PushPull,
        })
        .expect("RGB channel");
    }
    let _ = ch_r.set_duty(60); // Boot red pulse

    // Display SPI2: 40 MHz (ESP32 GPIO matrix limit), 4-byte aligned 512 B `di_buf` matched to 512 B DMA staging buffer (-1.5 KB .bss).
    let dma_rx_buf = dma_rx_buffer!(32).expect("DMA rx buf");
    let dma_tx_buf = dma_tx_buffer!(512).expect("DMA tx buf");
    let spi = Spi::new(
        peripherals.SPI2,
        SpiConfig::default()
            .with_frequency(Rate::from_mhz(40))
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

    let mut di_buf = AlignedDiBuf([0u8; 512]);
    let di = SpiInterface::new(spi_dev, dc, &mut di_buf.0);
    let mut delay = Delay::new();
    let panel = if cfg.st7789 {
        CydPanel::St7789(ST7789)
    } else {
        CydPanel::Ili9341(ILI9341Rgb565)
    };
    let mut display = Builder::new(panel, di)
        .orientation(Orientation::new().rotate(disp_rotation(cfg.flip_display)))
        .color_order(if cfg.bgr_display {
            ColorOrder::Bgr
        } else {
            ColorOrder::Rgb
        })
        .invert_colors(if cfg.invert_colors {
            ColorInversion::Inverted
        } else {
            ColorInversion::Normal
        })
        .display_size(240, 320)
        .init(&mut delay)
        .expect("CYD display init");

    // Onboard LDR on GPIO34 (ADC1) for automatic ambient-light backlight
    let mut adc1_cfg = AdcConfig::new();
    let mut ldr_pin = adc1_cfg.enable_pin(peripherals.GPIO34, Attenuation::_11dB);
    let mut adc1 = Adc::new(peripherals.ADC1, adc1_cfg).expect("ADC1 init");
    let mut ldr_smooth: u32 = 1500;

    let boot_btn = Input::new(peripherals.GPIO0, InputConfig::default().with_pull(Pull::Up));

    let mut touch = CydTouch::detect(
        peripherals.I2C1,
        AnyPin::from(peripherals.GPIO25),
        AnyPin::from(peripherals.GPIO33),
        AnyPin::from(peripherals.GPIO32),
        AnyPin::from(peripherals.GPIO39),
        AnyPin::from(peripherals.GPIO36),
    );
    TOUCH_CHIP.set(touch.driver_name());
    info!("Touch controller detected: {}", touch.driver_name());

    let mut sha = Sha::new(peripherals.SHA);
    let hw_loop_name = select_hw_loop(&mut sha);
    info!("HW SHA loop selected: {}", hw_loop_name);
    let genesis_ok = verify_genesis(&mut sha);
    if genesis_ok {
        let _ = ch_r.set_duty(100);
        let _ = ch_g.set_duty(60);
        let _ = ch_b.set_duty(100);
    }

    // Initialize WiFi + embassy-net (AP captive portal if SSID empty, BOOT held, STA fallback, or 3x rapid boot guard)
    let rtc_force_ap = take_force_ap();
    let boot_fail_count = record_boot_attempt();
    let user_boot_hold = boot_btn.is_low();
    let safe_mode = boot_fail_count >= 3 && !cfg.ssid.is_empty() && !user_boot_hold;
    if safe_mode {
        clear_boot_loop_guard();
        warn!(
            "Safe-Mode Soft-AP active after {} rapid resets (cause={})!",
            boot_fail_count, reset_reason
        );
    }
    let ap_mode = cfg.ssid.is_empty() || rtc_force_ap || safe_mode || user_boot_hold;
    AP_MODE.set(ap_mode);
    SAFE_MODE_AP.set(safe_mode);
    STA_FALLBACK_AP.set(rtc_force_ap && !cfg.ssid.is_empty());
    record_phase(PHASE_WIFI, 0);
    let wifi_hw_cfg = esp_radio::wifi::ControllerConfig::default()
        .with_static_rx_buf_num(6)
        .with_dynamic_rx_buf_num(12)
        .with_dynamic_tx_buf_num(12)
        .with_rx_queue_size(12)
        .with_tx_queue_size(12)
        .with_rx_ba_win(6)
        .with_espnow_max_encrypt_num(0);
    let wifi_ctrl = WifiController::new(peripherals.WIFI, wifi_hw_cfg)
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
    spawner.spawn(http_task(stack).expect("spawn http3"));
    spawner.spawn(
        env_task(
            peripherals.I2C0,
            AnyPin::from(peripherals.GPIO22),
            AnyPin::from(peripherals.GPIO27),
            stack,
        )
        .expect("spawn env"),
    );
    spawner.spawn(
        sd_task(
            peripherals.SPI3,
            peripherals.GPIO5,
            peripherals.GPIO18,
            peripherals.GPIO19,
            peripherals.GPIO23,
        )
        .expect("spawn sd"),
    );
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
        spawner.spawn(ota_url_worker_task(stack).expect("spawn ota_url"));
    }
    // Stagger full backlight bring-up 200ms after Wi-Fi PHY init to smooth USB 5V inrush spikes.
    Timer::after(Duration::from_millis(200)).await;
    set_bl_duty(&bl_ch, &mut cur_bl, cfg.brightness.clamp(1, 100), 250);

    // Core 1 dedicated pipelined HW SHA miner (skipped in safe_mode for minimum power/brownout recovery)
    let mut cpu_ctrl = CpuControl::new(peripherals.CPU_CTRL);
    let _app_core = if !safe_mode {
        let mut hw_ctx = StaticPlCtx::new(sram1_hw_ctx);
        let guard = cpu_ctrl
            .start_app_core(
                unsafe { &mut *core::ptr::addr_of_mut!(APP_CORE_STACK) },
                move || {
                    let mut local_gen = 0u32;
                    let mut active_work: Option<PreparedWork> = None;
                    let mut cur_vbits: Option<u32> = None;
                    let mut nonce_done_in_ver: u64 = 0;
                    let mut roll_sent = false;
                    let mut best_top64: u64 = u64::MAX;
                    let mut pool_top64: u64 = 0;
                    const HW_CHUNK: u32 = 524_288;

                    loop {
                        if FLASH_PAUSE.load(Ordering::Acquire) {
                            park_core1_in_iram();
                        }
                        if CORE1_RESET_BEST.swap(false, Ordering::AcqRel) {
                            best_top64 = u64::MAX;
                        }
                        if !MINING_ENABLED.load(Ordering::Acquire) {
                            let t0 = esp_hal::time::Instant::now();
                            while t0.elapsed() < esp_hal::time::Duration::from_millis(25) {
                                if FLASH_PAUSE.load(Ordering::Acquire) {
                                    park_core1_in_iram();
                                }
                                if MINING_ENABLED.load(Ordering::Acquire) {
                                    break;
                                }
                                xtensa_nop_pause();
                            }
                            continue;
                        }
                        let g = WORK_GEN.load(Ordering::Acquire);
                        if g != local_gen {
                            let next_w = critical_section::with(|cs| CURRENT_WORK.borrow(cs).borrow().clone());
                            local_gen = g;
                            if let Some(w) = next_w {
                                hw_ctx.reset_from_header(&w.header);
                                cur_vbits = w.version_bits;
                                pool_top64 = pool_diff_top64_thresh(w.pool_diff);
                                active_work = Some(w);
                            } else {
                                hw_ctx.reset_from_header(&default_hdr);
                                cur_vbits = None;
                                pool_top64 = 0;
                                active_work = None;
                            }
                            nonce_done_in_ver = 0;
                            roll_sent = false;
                        }
                        if FLASH_PAUSE.load(Ordering::Acquire) {
                            continue;
                        }

                        let hw_sleep = HW_THERMAL_SLEEP.load(Ordering::Relaxed);
                        let mut chunk = if hw_sleep { 32_768 } else { HW_CHUNK };
                        let mut ver_limit: u64 = 0x8000_0000;
                        if let Some(ref w) = active_work {
                            let base_ver =
                                u32::from_le_bytes([w.header[0], w.header[1], w.header[2], w.header[3]]);
                            let orig_bits = base_ver & w.version_mask;
                            if w.version_mask != 0 && cur_vbits != Some(orig_bits) {
                                // Core 0 only mines orig_bits; Core 1 owns full 2^32 space on rolled versions
                                ver_limit = 0x1_0000_0000;
                            }
                            let rem = ver_limit.saturating_sub(nonce_done_in_ver);
                            if rem > 0 && rem < (chunk as u64) {
                                chunk = rem as u32;
                            }
                        }

                        let hw_done = mine_chunk_hw_ctx(
                            &mut sha,
                            &mut hw_ctx,
                            chunk,
                            &HW_HASHES,
                            |hit_nonce, hash| {
                                let top64 = u64::from_le_bytes([
                                    hash[24], hash[25], hash[26], hash[27],
                                    hash[28], hash[29], hash[30], hash[31],
                                ]);
                                if top64 <= best_top64 || top64 <= pool_top64 {
                                    if top64 < best_top64 {
                                        best_top64 = top64;
                                    }
                                    if let Some(ref w) = active_work {
                                        maybe_queue_share(w, hit_nonce, cur_vbits, hash);
                                    } else {
                                        update_best_diff(hash);
                                    }
                                }
                            },
                        );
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
                                xtensa_nop_pause();
                            }
                        }
                        if let Some(ref w) = active_work
                            && nonce_done_in_ver >= ver_limit
                        {
                            if w.version_mask != 0 {
                                // Pure in-IRAM BIP-310 version roll before requesting Stratum en2 roll
                                let base_ver = u32::from_le_bytes([
                                    w.header[0],
                                    w.header[1],
                                    w.header[2],
                                    w.header[3],
                                ]);
                                let orig_bits = base_ver & w.version_mask;
                                let next_bits = cyd_miner_rs::step_version_mask(
                                    cur_vbits.unwrap_or(orig_bits),
                                    w.version_mask,
                                );
                                let rolled = (base_ver & !w.version_mask) | next_bits;
                                hw_ctx.set_version_le(rolled);
                                hw_ctx.set_nonce_be(if next_bits == orig_bits {
                                    0x8000_0000
                                } else {
                                    0
                                });
                                cur_vbits = Some(next_bits);
                                nonce_done_in_ver = 0;
                                if next_bits == orig_bits && !roll_sent {
                                    ROLL_EN2_REQ.store(true, Ordering::Release);
                                    roll_sent = true;
                                }
                            } else {
                                hw_ctx.set_nonce_be(0x8000_0000);
                                nonce_done_in_ver = 0;
                                if !roll_sent {
                                    ROLL_EN2_REQ.store(true, Ordering::Release);
                                    roll_sent = true;
                                }
                            }
                        }
                    }
                },
            )
            .expect("start Core 1");
        CORE1_STARTED.store(true, Ordering::Release);
        Some(guard)
    } else {
        None
    };

    let mut snap = alloc::boxed::Box::new(UiSnapshot::default());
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
    let _ = snap.hostname.push_str(&cfg.resolved_hostname());
    snap.worker = cfg.worker.clone();
    snap.pool_host.clear();
    let _ = snap.pool_host.push_str(&cfg.pool_host);
    snap.pool_port = cfg.pool_port;
    snap.coin = cfg.resolved_coin(false);
    snap.accent = rgb888_to_rgb565(cfg.accent_rgb);
    snap.accent_dim = dim_rgb565(snap.accent);
    snap.reset_reason = reset_reason;
    snap.use_fahrenheit = cfg.use_fahrenheit;
    snap.mining_enabled = cfg.mining_enabled;
    snap.env_auto_cycle = cfg.env_auto_cycle;
    snap.env_cycle_secs = cfg.env_cycle_secs;
    snap.env_temp_offset = cfg.env_temp_offset;
    snap.clock_12h = cfg.clock_12h;
    snap.night_clock_color = cfg.night_clock_color;
    snap.has_backup_pool = !cfg.backup_pool_host.trim_ascii().is_empty();
    snap.touch_chip = TOUCH_CHIP.get();
    snap.hw_loop_name = hw_loop_name;
    let mut cur_bgr = cfg.bgr_display;
    if !ap_mode
        && let Some((tab_u8, ep_u8, sw, pinned)) = load_rtc_view()
    {
        snap.tab = match tab_u8 {
            1 => ScreenTab::Env,
            2 => ScreenTab::Bench,
            3 => ScreenTab::Info,
            _ => ScreenTab::Dash,
        };
        snap.env_page = match ep_u8 {
            1 => EnvPage::Temperature,
            2 => EnvPage::Barometer,
            3 => EnvPage::Extremes,
            4 => EnvPage::Clock,
            _ => EnvPage::Overview,
        };
        snap.spark_window = sw.min(2);
        snap.env_pinned = pinned;
    }
    let init_env_hist = read_env_history_if_needed(&snap);
    let _ = draw_full(&mut display, &snap, init_env_hist.as_ref());
    let mut prev_snap: Option<alloc::boxed::Box<UiSnapshot>> = Some(snap.clone());

    let mut sw_gen = 0u32;
    let mut sw_work: Option<PreparedWork> = None;
    let mut sw_prep = PreparedHeader::from_header(&default_hdr);
    let mut sw_nonce = 0u32;
    let mut last_tick = Instant::now();
    let mut last_disp = Instant::now();
    let mut last_hist = Instant::now();
    let mut last_activity = Instant::now();
    let mut last_btn_press = Instant::now();
    let mut last_best_save = Instant::now();
    let mut screen_on = true;
    let mut last_rgb_pwm: (u8, u8, u8) = (100, 100, 100);
    let mut last_rgb_tick = Instant::now();
    let mut last_rgb_fade = Instant::now();
    let mut ota_prev_pct: u32 = 255;
    let mut temp_smooth: f32 = read_tsens_celsius().unwrap_or(45.0) + (cfg.temp_offset as f32);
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
    let mut touch_last_pos: (i32, i32) = (0, 0);
    let mut touch_last_seen = Instant::now();
    let mut touch_long_fired = false;
    let mut last_tap_info: Option<(Instant, bool)> = None;
    let mut cal_step: u8 = 0; // 0=idle, 1=wait top-left, 2=wait bottom-right
    let mut cal_p1: (u16, u16) = (0, 0);
    let mut cal_raw_cur: Option<(u16, u16)> = None;
    let mut cal_started = Instant::now();
    let mut rate_hist = alloc::boxed::Box::new(RateHistory::new());
    let mut history_2m = [0u16; 24];
    let mut sess_pool_hashes: u64 = 0;
    let mut boot_was_low = boot_btn.is_low();
    let mut boot_down_at: Option<Instant> = None;
    let mut boot_cal_fired = false;
    let mut ldr_pct: u8 = cfg.brightness.clamp(1, 100);
    let mut cli_buf: String<256> = String::new();
    let mut uart_byte = [0u8; 1];
    let mut brightness_dirty = false;
    let mut pending_wifi_reconnect = false;
    let mut pending_ip_reconfig = false;
    let mut touch_save_at: Option<Instant> = None;
    let mut last_rate_log = Instant::now();
    let mut last_cycle = Instant::now();
    let mut manual_nav = false;
    let mut hw_zero_secs: u8 = 0;
    let mut chip_hot_active = false;
    let mut env_hot_active = false;
    let mut phase_tick: u8 = 0;
    let mut chime_until: Option<Instant> = None;
    let mut chime_notes: ([u16; 3], u8, u8) = ([0; 3], 0, 0); // (fsteps, next_idx, count)
    let mut psu_sag_streak: u8 = 0;
    let mut prev_storm_alert = false;
    let mut co2_alert_active = false;
    let mut mold_alert_active = false;
    let mut last_ldr_poll = Instant::now();
    let mut pool_disc_secs: u16 = 0;
    let mut pool_disc_alerted = false;
    let mut mine_window_paused = false;

    esp_println::println!("CYD-RS CLI ready (type 'help')");
    wdt.feed();

    loop {
        let now = Instant::now();

        // Check for new Stratum job for Core 0 SW miner (nonces with byte[76] 0x00..=0x7F; HW owns 0x80..=0xFF)
        let g = WORK_GEN.load(Ordering::Acquire);
        if g != sw_gen {
            let next_w = critical_section::with(|cs| CURRENT_WORK.borrow(cs).borrow().clone());
            sw_gen = g;
            if let Some(w) = next_w {
                sw_prep = PreparedHeader::from_header(&w.header);
                sw_work = Some(w);
            } else {
                sw_prep = PreparedHeader::from_header(&default_hdr);
                sw_work = None;
            }
            sw_nonce = 0;
        }

        // Mine a 3x128 (384-nonce, ~8.5 ms) SW batch on Core 0 to cut yield/APB overhead 3x
        // while staying safely inside UART0's 11.1 ms 128B FIFO window. Yield Core 0 SW mining
        // during active TLS handshakes / OTA transfers so network I/O stays snappy while Core 1 hashes.
        let cur_sw = if safe_mode
            || !MINING_ENABLED.load(Ordering::Relaxed)
            || THERMAL_THROTTLE.load(Ordering::Relaxed)
            || cfg.eco_mode
            || PSU_SAG_ACTIVE.load(Ordering::Relaxed)
        {
            Timer::after(Duration::from_millis(8)).await;
            SW_HASHES.load(Ordering::Relaxed)
        } else if cyd_miner_rs::tls_active()
            || OTA_ACTIVE.load(Ordering::Acquire)
        {
            Timer::after(Duration::from_millis(4)).await;
            SW_HASHES.load(Ordering::Relaxed)
        } else {
            const SW_CHUNK: u32 = 128;
            let mut batch_done = 0u32;
            for sub in 0..3 {
                if sub > 0 && WORK_GEN.load(Ordering::Relaxed) != sw_gen {
                    break;
                }
                let (sw_res, sw_done) = mine_chunk_sw(&sw_prep, sw_nonce, SW_CHUNK);
                if let Some((hit_nonce, hash)) = sw_res {
                    if let Some(ref w) = sw_work {
                        maybe_queue_share(w, hit_nonce, w.version_bits, &hash);
                    } else {
                        update_best_diff(&hash);
                    }
                }
                sw_nonce = (sw_nonce & !0xFF).wrapping_add(256);
                batch_done = batch_done.wrapping_add(sw_done);
            }
            SW_HASHES
                .fetch_add(batch_done, Ordering::Relaxed)
                .wrapping_add(batch_done)
        };

        // Drain any pending UART0 CLI bytes without blocking
        while uart0.read_ready() {
            if let Ok(1) = uart0.read(&mut uart_byte) {
                let b = uart_byte[0];
                if b == b'\r' || b == b'\n' {
                    if !cli_buf.is_empty() {
                        let hstats_cli = esp_alloc::HEAP.stats();
                        let tier_cli = active_hw_loop_tier();
                        let st = CliStatus {
                            wifi_connected: WIFI_CONNECTED.load(Ordering::Relaxed),
                            pool_connected: POOL_CONNECTED.load(Ordering::Relaxed),
                            shares_ok: SHARES_OK.get(),
                            shares_rej: SHARES_REJ.get(),
                            best_diff: critical_section::with(|cs| BEST_DIFF.borrow(cs).get()),
                            reset_reason,
                            hw_loop_tier: tier_cli,
                            hw_loop_name: hw_loop_tier_name(tier_cli),
                            hw_false_hits: HW_FALSE_HITS.load(Ordering::Relaxed),
                            hw_stalls: HW_STALLS.get(),
                            heap_free: hstats_cli.size.saturating_sub(hstats_cli.current_usage) as u32,
                            heap_min_free: hstats_cli.size.saturating_sub(hstats_cli.max_usage) as u32,
                            touch_chip: TOUCH_CHIP.get(),
                            env: snap.env,
                        };
                        let prev_coin_cli = cfg.resolved_coin(USING_BACKUP.get());
                        let fx = handle_cli_line(&cli_buf, &mut cfg, &st);
                        if fx.config_dirty {
                            let eff_m = cfg.mining_enabled && !mine_window_paused;
                            if MINING_ENABLED.swap(eff_m, Ordering::AcqRel) && !eff_m {
                                abort_hw_mining();
                            }
                            sync_snap_from_cfg(&mut snap, &cfg, USING_BACKUP.get(), mine_window_paused);
                            last_cycle = now;
                            set_evt(EVT_CONFIG_DIRTY);
                        }
                        if fx.wifi_reconnect {
                            pending_wifi_reconnect = true;
                        }
                        if let Some(target) = fx.pool_switch {
                            POOL_SWITCH_CMD.set(target as u32);
                            POOL_RECONNECT.store(true, Ordering::Release);
                        } else if fx.pool_reconnect {
                            POOL_RECONNECT.store(true, Ordering::Relaxed);
                        }
                        if fx.clear_price {
                            BTC_PRICE.set(0);
                            if cfg.resolved_coin(USING_BACKUP.get()) != prev_coin_cli {
                                BLOCK_HEIGHT.set(0);
                                FAST_FEE_SAT.set(0);
                            }
                        }
                        if let Some(bp) = fx.brightness_pct
                            && !(cfg.night_dim && last_night_frac > 0.0)
                        {
                            BRIGHTNESS_PCT.set(bp as u32);
                            if screen_on && !display.is_sleeping() {
                                brightness_dirty = true;
                            }
                        }
                        if fx.touch_cal {
                            set_evt(EVT_TOUCH_CAL);
                        }
                        if fx.qnh_sync {
                            ENV_QNH_SYNC_REQ.store(true, Ordering::Release);
                        }
                        if fx.env_reset {
                            ENV_RESET_EXT_REQ.store(true, Ordering::Release);
                        }
                        if fx.test_alert {
                            let mut amsg: String<96> = String::new();
                            let _ = write!(
                                amsg,
                                "Test alert from {} (cyd-miner-rs v{})",
                                cfg.resolved_hostname(),
                                env!("CARGO_PKG_VERSION")
                            );
                            queue_alert("Test Alert", &amsg);
                        }
                        if fx.ota_rollback {
                            set_evt(EVT_OTA_ROLLBACK);
                        }
                        if fx.reboot {
                            set_evt(EVT_REBOOT);
                        }
                        cli_buf.clear();
                    }
                } else if b == 0x08 || b == 0x7F {
                    cli_buf.pop();
                } else if (0x20..0x7F).contains(&b) {
                    let _ = cli_buf.push(b as char);
                }
            } else {
                break;
            }
        }

        // Never contend on SHARED_FLASH while OTA is streaming (prevents WDT starvation)
        let ota_busy = OTA_ACTIVE.load(Ordering::Acquire);
        let ota_rebooting = OTA_STATE.load(Ordering::Acquire) == OTA_ST_REBOOTING;

        // Defer marking a freshly-booted OTA slot Valid until 20 s of healthy uptime so boot-crash loops auto-rollback.
        if ota_pending_verify && !ota_busy && snap.uptime_secs >= 20 {
            let mut fguard = SHARED_FLASH.lock().await;
            if let Some(ref mut flash) = *fguard
                && with_flash_paused(|| cyd_miner_rs::ota::confirm_ota_valid(flash)).await
            {
                ota_pending_verify = false;
            }
        }

        if touch_save_at.is_some_and(|t| now >= t) {
            touch_save_at = None;
            set_evt(EVT_CONFIG_DIRTY);
        }

        // Single Relaxed load replaces idle S32C1I atomic RMWs per iteration
        if EVENT_FLAGS.load(Ordering::Relaxed) != 0 {
            if !ota_busy && take_evt(EVT_OTA_ROLLBACK) {
                match alloc::boxed::Box::pin(run_ota_rollback()).await {
                    Ok(slot) => {
                        info!("CLI OTA rollback switched to {}; rebooting...", slot);
                        set_evt(EVT_REBOOT);
                    }
                    Err(e) => {
                        warn!("CLI OTA rollback failed: {}", e);
                    }
                }
            }

            // Non-destructive stats reset (keeps WiFi, pool, display & env settings intact)
            if !ota_busy && take_evt(EVT_STATS_RESET) {
                SHARES_OK.set(0);
                SHARES_REJ.set(0);
                SHARES_STALE.set(0);
                BLOCKS_FOUND.store(0, Ordering::Relaxed);
                sess_pool_hashes = 0;
                OK_WORK_DIFF.set(0.0);
                critical_section::with(|cs| {
                    BEST_DIFF.borrow(cs).set(0.0);
                    SESSION_BEST.borrow(cs).set(0.0);
                });
                CORE1_RESET_BEST.store(true, Ordering::Release);
                cfg.best_diff = 0.0;
                cfg.blocks_found = 0;
                cfg.shares_ok_total = 0;
                cfg.shares_rej_total = 0;
                cfg.shares_stale_total = 0;
                set_evt(EVT_CONFIG_DIRTY);
                info!("Lifetime mining stats reset (non-destructive)");
            }

            // Handle factory reset request from web API (keep EVT_FACTORY_RESET set so env_task stays quiesced)
            if !ota_busy && has_evt(EVT_FACTORY_RESET) {
                *cfg = MinerConfig::default();
                let mut fguard = SHARED_FLASH.lock().await;
                if let Some(ref mut flash) = *fguard {
                    let _ = with_flash_paused(|| cyd_miner_rs::config::wipe_and_save_config(flash, &cfg)).await;
                }
                graceful_reboot(snap.uptime_secs, true).await;
            }

            // Persist config to flash if updated via CLI, Web, or stats flush
            if !ota_busy && take_evt(EVT_CONFIG_DIRTY) {
                record_phase(PHASE_FLASH_SAVE, snap.uptime_secs);
                ECO_MODE.store(cfg.eco_mode, Ordering::Relaxed);
                let cfg_clone = cfg.clone();
                SHARED_CFG.with_mut(|c| *c = Some(cfg_clone));
                CFG_GEN.inc();
                let mut fguard = SHARED_FLASH.lock().await;
                if let Some(ref mut flash) = *fguard {
                    let save_res = with_flash_paused(|| save_config(flash, &cfg)).await;
                    if save_res.is_ok() {
                        info!("Saved config to flash (0x{:06X})", MinerConfig::active_flash_offset());
                    } else {
                        warn!("Failed to save config to flash!");
                    }
                }
                record_phase(PHASE_MINING, snap.uptime_secs);
                if (pending_ip_reconfig || pending_wifi_reconnect) && cfg.ssid.is_empty() && !ap_mode {
                    set_force_ap();
                    set_evt(EVT_REBOOT);
                }
                if pending_ip_reconfig || pending_wifi_reconnect {
                    // Allow any concurrent `POST /api/config` `200 OK` HTTP packet to flush before L2/IP teardown.
                    Timer::after(Duration::from_millis(60)).await;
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
                sync_snap_from_cfg(&mut snap, &cfg, USING_BACKUP.get(), mine_window_paused);
                let new_accent = rgb888_to_rgb565(preview.accent_rgb.unwrap_or(cfg.accent_rgb));
                let mut full_redraw = false;
                if cfg.flip_display != snap.flip_display || cfg.bgr_display != cur_bgr {
                    snap.flip_display = cfg.flip_display;
                    cur_bgr = cfg.bgr_display;
                    apply_panel_mode(&mut display, cfg.flip_display, cur_bgr);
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
                if full_redraw {
                    redraw_active_ui(&mut display, &snap, &mut prev_snap, screen_on, cal_step, ota_prev_pct);
                }
            }

            // Flush unsaved share/best-diff/blocks/touch config and reboot cleanly
            // (keep EVT_REBOOT set so env_task stays quiesced through software_reset).
            // Note: post-OTA/rollback keeps OTA_ACTIVE=true with OTA_STATE=OTA_ST_REBOOTING so no
            // second OTA can race during the pre-reboot delay — allow that reboot through cleanly.
            if (!ota_busy || ota_rebooting) && has_evt(EVT_REBOOT) {
                if !ota_busy {
                    let touch_pending = touch_save_at.take().is_some();
                    let cfg_pending = take_evt(EVT_CONFIG_DIRTY);
                    let cur_best = critical_section::with(|cs| BEST_DIFF.borrow(cs).get());
                    let cur_ok = SHARES_OK.get();
                    let cur_rej = SHARES_REJ.get();
                    let cur_stale = SHARES_STALE.get();
                    let cur_blocks = BLOCKS_FOUND.load(Ordering::Relaxed);
                    let stats_dirty = cur_best > cfg.best_diff
                        || cur_blocks > cfg.blocks_found
                        || cur_ok != cfg.shares_ok_total
                        || cur_rej != cfg.shares_rej_total
                        || cur_stale != cfg.shares_stale_total;
                    if stats_dirty || touch_pending || cfg_pending {
                        if stats_dirty {
                            cfg.blocks_found = cfg.blocks_found.max(cur_blocks);
                            cfg.sync_stats(cur_best, cur_ok, cur_rej, cur_stale);
                        }
                        let mut fguard = SHARED_FLASH.lock().await;
                        if let Some(ref mut flash) = *fguard {
                            let _ = with_flash_paused(|| save_config(flash, &cfg)).await;
                        }
                    }
                }
                graceful_reboot(snap.uptime_secs, false).await;
            }

            // 2-point resistive touchscreen calibration trigger (skipped on capacitive CST820)
            if !ota_busy && ota_prev_pct == 255 && take_evt(EVT_TOUCH_CAL) {
                if touch.is_capacitive() {
                    info!("CST820 capacitive touch is factory-calibrated; ignoring 2-point cal");
                } else {
                    cal_step = 1;
                    cal_raw_cur = None;
                    cal_started = now;
                    if !screen_on
                        || display.is_sleeping()
                        || BRIGHTNESS_PCT.get() == 0
                        || snap.night_clock_active
                    {
                        ensure_screen_awake(
                            &mut display,
                            &mut delay,
                            &mut bl_ch,
                            &mut cur_bl,
                            &cfg,
                            &mut snap,
                            &mut prev_snap,
                            &mut screen_on,
                            &mut last_activity,
                            &mut last_cycle,
                            &mut night_wake_until,
                            last_night_frac,
                            cal_step,
                            ota_prev_pct,
                            now,
                        );
                    } else {
                        last_activity = now;
                    }
                    let _ = draw_touch_cal_target(&mut display, 1, snap.accent);
                }
            }

            if take_evt(EVT_IDENTIFY) {
                identify_until = Some(now + Duration::from_secs(10));
                if !screen_on
                    || display.is_sleeping()
                    || BRIGHTNESS_PCT.get() == 0
                    || snap.night_clock_active
                {
                    ensure_screen_awake(
                        &mut display,
                        &mut delay,
                        &mut bl_ch,
                        &mut cur_bl,
                        &cfg,
                        &mut snap,
                        &mut prev_snap,
                        &mut screen_on,
                        &mut last_activity,
                        &mut last_cycle,
                        &mut night_wake_until,
                        last_night_frac,
                        cal_step,
                        ota_prev_pct,
                        now,
                    );
                } else {
                    last_activity = now;
                }
            }
            if take_evt(EVT_SHARE_FLASH) {
                share_flash_until = Some(now + Duration::from_millis(350));
            }
            if take_evt(EVT_BLOCK_FLASH) {
                block_alert_until = Some(now + Duration::from_secs(30));
                if cfg.dac_chime && !(cfg.night_dim && last_night_frac > 0.05) {
                    // 3-note ascending melodic arpeggio for BLOCK FOUND!
                    dac2_chime_start(6);
                    chime_notes = ([6, 8, 10], 1, 3);
                    chime_until = Some(now + Duration::from_millis(120));
                }
                if !screen_on
                    || display.is_sleeping()
                    || BRIGHTNESS_PCT.get() == 0
                    || snap.night_clock_active
                {
                    ensure_screen_awake(
                        &mut display,
                        &mut delay,
                        &mut bl_ch,
                        &mut cur_bl,
                        &cfg,
                        &mut snap,
                        &mut prev_snap,
                        &mut screen_on,
                        &mut last_activity,
                        &mut last_cycle,
                        &mut night_wake_until,
                        last_night_frac,
                        cal_step,
                        ota_prev_pct,
                        now,
                    );
                } else {
                    last_activity = now;
                }
            }
        }

        // Apply backlight duty changes (never drive >0 while panel sleeps)
        if brightness_dirty {
            brightness_dirty = false;
            if screen_on && !display.is_sleeping() {
                let pct = BRIGHTNESS_PCT.get().min(100) as u8;
                set_bl_duty(&bl_ch, &mut cur_bl, pct, 250);
            }
        }

        // MQTT / Web remote screen command
        if SCREEN_CMD.get() != 0 {
            match SCREEN_CMD.replace(0) {
                1 if !screen_on
                    || display.is_sleeping()
                    || BRIGHTNESS_PCT.get() == 0
                    || snap.night_clock_active =>
                {
                    ensure_screen_awake(
                        &mut display,
                        &mut delay,
                        &mut bl_ch,
                        &mut cur_bl,
                        &cfg,
                        &mut snap,
                        &mut prev_snap,
                        &mut screen_on,
                        &mut last_activity,
                        &mut last_cycle,
                        &mut night_wake_until,
                        last_night_frac,
                        cal_step,
                        ota_prev_pct,
                        now,
                    );
                }
                2 if screen_on || !display.is_sleeping() => {
                    sleep_screen(&mut display, &mut delay, &mut bl_ch, &mut cur_bl, &mut screen_on);
                }
                _ => {}
            }
        }

        // 25 Hz control & input tick (MQTT/Web/Preview channels + BOOT button + Touch; keeps APB & spinlocks quiet for Core 1 SHA)
        if now.saturating_duration_since(last_touch) >= Duration::from_millis(40) {
            last_touch = now;

            while let Ok(cmd) = PENDING_MQTT_CMD.try_receive() {
                match cmd {
                    MqttCmd::Identify => set_evt(EVT_IDENTIFY),
                    MqttCmd::ScreenOn => SCREEN_CMD.set(1),
                    MqttCmd::ScreenOff => SCREEN_CMD.set(2),
                    MqttCmd::Reboot => set_evt(EVT_REBOOT),
                    MqttCmd::NightDim(b) => {
                        cfg.night_dim = b;
                        set_evt(EVT_CONFIG_DIRTY);
                    }
                    MqttCmd::NightClock(b) => {
                        cfg.night_clock = b;
                        set_evt(EVT_CONFIG_DIRTY);
                    }
                    MqttCmd::AutoBrightness(b) => {
                        cfg.auto_brightness = b;
                        set_evt(EVT_CONFIG_DIRTY);
                    }
                    MqttCmd::Brightness(b) => {
                        cfg.auto_brightness = false;
                        cfg.brightness = b.clamp(1, 100);
                        if !(cfg.night_dim && last_night_frac > 0.0) {
                            BRIGHTNESS_PCT.set(cfg.brightness as u32);
                            if screen_on && !display.is_sleeping() {
                                brightness_dirty = true;
                            }
                        }
                        set_evt(EVT_CONFIG_DIRTY);
                    }
                    MqttCmd::Mining(b) => {
                        if cfg.mining_enabled != b {
                            cfg.mining_enabled = b;
                            set_evt(EVT_CONFIG_DIRTY);
                        }
                        let eff_m = cfg.mining_enabled && !mine_window_paused;
                        snap.mining_enabled = eff_m;
                        if MINING_ENABLED.swap(eff_m, Ordering::AcqRel) && !eff_m {
                            abort_hw_mining();
                        }
                    }
                    MqttCmd::EcoMode(b) => {
                        if cfg.eco_mode != b {
                            cfg.eco_mode = b;
                            ECO_MODE.store(b, Ordering::Relaxed);
                            set_evt(EVT_CONFIG_DIRTY);
                        }
                    }
                    MqttCmd::Tab(t) => {
                        let next_tab = match t {
                            1 => ScreenTab::Bench,
                            2 => ScreenTab::Info,
                            3 if snap.env.connected => ScreenTab::Env,
                            _ => ScreenTab::Dash,
                        };
                        if snap.tab != next_tab {
                            snap.tab = next_tab;
                            persist_ui_view(&snap);
                            last_cycle = now;
                            manual_nav = true;
                            redraw_active_ui(&mut display, &snap, &mut prev_snap, screen_on, cal_step, ota_prev_pct);
                        }
                    }
                    MqttCmd::PoolPrimary => {
                        POOL_SWITCH_CMD.set(1);
                        POOL_RECONNECT.store(true, Ordering::Release);
                    }
                    MqttCmd::PoolBackup => {
                        if !cfg.backup_pool_host.trim_ascii().is_empty() {
                            POOL_SWITCH_CMD.set(2);
                            POOL_RECONNECT.store(true, Ordering::Release);
                        }
                    }
                }
            }

            while let Ok(p) = PENDING_PREVIEW.try_receive() {
                if let Some(b) = p.brightness {
                    let bp = b.clamp(1, 100);
                    preview.brightness = Some(bp);
                    BRIGHTNESS_PCT.set(bp as u32);
                    if screen_on && !display.is_sleeping() {
                        brightness_dirty = true;
                    }
                }
                if let Some(ac) = p.accent_rgb {
                    preview.accent_rgb = Some(ac & 0x00FF_FFFF);
                    let nc = rgb888_to_rgb565(ac);
                    if nc != snap.accent {
                        snap.accent = nc;
                        snap.accent_dim = dim_rgb565(nc);
                        redraw_active_ui(&mut display, &snap, &mut prev_snap, screen_on, cal_step, ota_prev_pct);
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

            while let Ok(patch_js) = PENDING_WEB_PATCH.try_receive() {
                let prev_cur = cfg.currency.clone();
                let prev_coin = cfg.resolved_coin(USING_BACKUP.get());
                let prev_auto = cfg.auto_brightness;
                let prev_auto_qnh = cfg.auto_qnh;
                let prev_lat = cfg.latitude;
                let prev_lon = cfg.longitude;
                preview = PreviewPatch::default();
                let mut next_cfg = cfg.clone();
                let Ok(applied) = next_cfg.apply_json(&patch_js, true) else {
                    continue;
                };
                if let Err(e) = next_cfg.validate() {
                    warn!("Rejected web config patch on main validation: {}", e);
                    continue;
                }
                *cfg = *next_cfg;
                if !cfg.currency.as_str().eq_ignore_ascii_case(prev_cur.as_str()) {
                    BTC_PRICE.set(0);
                }
                if cfg.resolved_coin(USING_BACKUP.get()) != prev_coin {
                    BTC_PRICE.set(0);
                    BLOCK_HEIGHT.set(0);
                    FAST_FEE_SAT.set(0);
                }
                if cfg.auto_qnh
                    && (!prev_auto_qnh
                        || (cfg.latitude - prev_lat).abs() > 1e-4
                        || (cfg.longitude - prev_lon).abs() > 1e-4)
                {
                    ENV_QNH_SYNC_REQ.store(true, Ordering::Release);
                }
                if !cfg.auto_brightness
                    && !(cfg.night_dim && last_night_frac > 0.0)
                    && (prev_auto || BRIGHTNESS_PCT.get() != cfg.brightness as u32)
                {
                    BRIGHTNESS_PCT.set(cfg.brightness as u32);
                    if screen_on && !display.is_sleeping() {
                        brightness_dirty = true;
                    }
                }
                if applied.any {
                    set_evt(EVT_CONFIG_DIRTY);
                } else {
                    CFG_GEN.inc();
                }
                if applied.wifi {
                    pending_wifi_reconnect = true;
                }
                if applied.ip {
                    pending_ip_reconfig = true;
                }
                if applied.pool {
                    POOL_RECONNECT.store(true, Ordering::Relaxed);
                }
                let eff_m = cfg.mining_enabled && !mine_window_paused;
                if MINING_ENABLED.swap(eff_m, Ordering::AcqRel) && !eff_m {
                    abort_hw_mining();
                }
                sync_snap_from_cfg(&mut snap, &cfg, USING_BACKUP.get(), mine_window_paused);
                last_cycle = now;
                info!(
                    "Applied web config patch (any={}, wifi={}, ip={}, pool={})",
                    applied.any, applied.wifi, applied.ip, applied.pool
                );
            }

            let boot_low = boot_btn.is_low();
            if boot_low && !boot_was_low {
                boot_down_at = Some(now);
                boot_cal_fired = false;
            } else if boot_low {
                if !boot_cal_fired
                    && !ota_busy
                    && ota_prev_pct == 255
                    && boot_down_at.is_some_and(|t| now.saturating_duration_since(t) >= Duration::from_secs(3))
                {
                    boot_cal_fired = true;
                    set_evt(EVT_TOUCH_CAL);
                }
            } else if boot_was_low
                && boot_down_at.take().is_some()
                && !boot_cal_fired
                && now.saturating_duration_since(last_btn_press) >= Duration::from_millis(200)
            {
                last_btn_press = now;
                if !screen_on
                    || display.is_sleeping()
                    || BRIGHTNESS_PCT.get() == 0
                    || snap.night_clock_active
                {
                    ensure_screen_awake(
                        &mut display,
                        &mut delay,
                        &mut bl_ch,
                        &mut cur_bl,
                        &cfg,
                        &mut snap,
                        &mut prev_snap,
                        &mut screen_on,
                        &mut last_activity,
                        &mut last_cycle,
                        &mut night_wake_until,
                        last_night_frac,
                        cal_step,
                        ota_prev_pct,
                        now,
                    );
                } else {
                    sleep_screen(&mut display, &mut delay, &mut bl_ch, &mut cur_bl, &mut screen_on);
                }
            }
            boot_was_low = boot_low;

            if cal_step > 0 {
                if now.saturating_duration_since(cal_started) >= Duration::from_secs(15) {
                    cal_step = 0;
                    cal_raw_cur = None;
                    redraw_active_ui(&mut display, &snap, &mut prev_snap, screen_on, cal_step, ota_prev_pct);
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
                            if dx.abs() > 400 && dy.abs() > 400 {
                                let x0 = (p_min.0 as i32 - dx * 20 / 280).clamp(0, 4095) as u16;
                                let x1 = (p_max.0 as i32 + dx * 20 / 280).clamp(0, 4095) as u16;
                                let y0 = (p_min.1 as i32 - dy * 20 / 200).clamp(0, 4095) as u16;
                                let y1 = (p_max.1 as i32 + dy * 20 / 200).clamp(0, 4095) as u16;
                                if x0.abs_diff(x1) >= 100 && y0.abs_diff(y1) >= 100 {
                                    cfg.touch_cal = [x0, x1, y0, y1];
                                    set_evt(EVT_CONFIG_DIRTY);
                                    info!(
                                        "Touch calibrated: x={}..{} y={}..{}",
                                        x0, x1, y0, y1
                                    );
                                } else {
                                    warn!("Touch calibration rejected (collapsed span)");
                                }
                            } else {
                                warn!("Touch calibration rejected (points too close)");
                            }
                            cal_step = 0;
                            redraw_active_ui(&mut display, &snap, &mut prev_snap, screen_on, cal_step, ota_prev_pct);
                        }
                    } else {
                        cal_raw_cur = Some(pt);
                    }
                }
            } else if ota_prev_pct != 255 {
                // Ignore touch input while OTA progress overlay is displayed
                touch_down_at = None;
                touch_long_fired = false;
            } else if let Some((tx, ty)) = touch.poll(cfg.touch_cal, cfg.flip_display) {
                touch_last_seen = now;
                touch_last_pos = (tx, ty);
                if touch_long_fired && touch_down_at.is_some() {
                    // Wait for finger lift after completed long-press (prevents immediate wake after long-press sleep)
                } else if !screen_on
                    || display.is_sleeping()
                    || BRIGHTNESS_PCT.get() == 0
                    || snap.night_clock_active
                {
                    last_activity = now;
                    ensure_screen_awake(
                        &mut display,
                        &mut delay,
                        &mut bl_ch,
                        &mut cur_bl,
                        &cfg,
                        &mut snap,
                        &mut prev_snap,
                        &mut screen_on,
                        &mut last_activity,
                        &mut last_cycle,
                        &mut night_wake_until,
                        last_night_frac,
                        cal_step,
                        ota_prev_pct,
                        now,
                    );
                    touch_down_at = Some(now);
                    touch_down_pos = (tx, ty);
                    touch_long_fired = true;
                } else if touch_down_at.is_none() {
                    last_activity = now;
                    if night_wake_until.is_some() {
                        night_wake_until = Some(now + Duration::from_secs(60));
                    }
                    touch_down_at = Some(now);
                    touch_down_pos = (tx, ty);
                    touch_long_fired = false;
                } else if !touch_long_fired
                    && touch_down_at.is_some_and(|t| now.saturating_duration_since(t) >= Duration::from_millis(750))
                {
                    touch_long_fired = true;
                    last_tap_info = None;
                    let (lx, ly) = touch_down_pos;
                    if snap.env.connected && snap.tab == ScreenTab::Env && ly >= 204 && (174..222).contains(&lx) {
                        snap.env_pinned = !snap.env_pinned;
                        persist_ui_view(&snap);
                        last_cycle = now;
                        redraw_active_ui(&mut display, &snap, &mut prev_snap, screen_on, cal_step, ota_prev_pct);
                    } else {
                        sleep_screen(&mut display, &mut delay, &mut bl_ch, &mut cur_bl, &mut screen_on);
                    }
                }
            } else if touch_down_at.is_some()
                && now.saturating_duration_since(touch_last_seen) >= Duration::from_millis(60)
            {
                let (tx, ty) = touch_down_pos;
                let (ex, ey) = touch_last_pos;
                let dx = ex - tx;
                let dy = ey - ty;
                touch_down_at = None;
                let was_long = touch_long_fired;
                touch_long_fired = false;
                if !was_long && screen_on {
                    let is_hswipe = dx.abs() >= 55 && dx.abs() > dy.abs() * 2;
                    let is_vswipe_br = tx >= 250 && dy.abs() >= 45 && dy.abs() > dx.abs() * 2;
                    if snap.show_qr || snap.show_hw_diag {
                        last_tap_info = None;
                        snap.show_qr = false;
                        snap.show_hw_diag = false;
                        redraw_active_ui(&mut display, &snap, &mut prev_snap, screen_on, cal_step, ota_prev_pct);
                    } else if is_hswipe && !snap.ap_mode {
                        last_tap_info = None;
                        last_cycle = now;
                        manual_nav = true;
                        if snap.tab == ScreenTab::Env && snap.env.connected {
                            snap.env_page = if dx < 0 {
                                snap.env_page.next()
                            } else {
                                snap.env_page.prev()
                            };
                        } else {
                            snap.tab = match (snap.tab, dx < 0, snap.env.connected) {
                                (ScreenTab::Dash, true, true) => ScreenTab::Env,
                                (ScreenTab::Dash, true, false) => ScreenTab::Bench,
                                (ScreenTab::Env, true, _) => ScreenTab::Bench,
                                (ScreenTab::Bench, true, _) => ScreenTab::Info,
                                (ScreenTab::Info, true, _) => ScreenTab::Dash,
                                (ScreenTab::Dash, false, _) => ScreenTab::Info,
                                (ScreenTab::Info, false, _) => ScreenTab::Bench,
                                (ScreenTab::Bench, false, true) => ScreenTab::Env,
                                (ScreenTab::Bench, false, false) => ScreenTab::Dash,
                                (ScreenTab::Env, false, _) => ScreenTab::Dash,
                            };
                        }
                        persist_ui_view(&snap);
                        redraw_active_ui(&mut display, &snap, &mut prev_snap, screen_on, cal_step, ota_prev_pct);
                    } else if is_vswipe_br {
                        last_tap_info = None;
                        cfg.auto_brightness = false;
                        let cur = BRIGHTNESS_PCT.get().clamp(1, 100) as i32;
                        let next = (if dy < 0 { cur + 15 } else { cur - 15 }).clamp(5, 100) as u8;
                        cfg.brightness = next;
                        BRIGHTNESS_PCT.set(next as u32);
                        brightness_dirty = true;
                        touch_save_at = Some(now + Duration::from_secs(2));
                    } else if ty >= 204 {
                        last_tap_info = None;
                        let new_tab = if snap.env.connected {
                            if tx < 174 {
                                ScreenTab::Dash
                            } else if tx < 222 {
                                ScreenTab::Env
                            } else if tx < 270 {
                                ScreenTab::Bench
                            } else {
                                ScreenTab::Info
                            }
                        } else if tx < 220 {
                            ScreenTab::Dash
                        } else if tx < 268 {
                            ScreenTab::Bench
                        } else {
                            ScreenTab::Info
                        };
                        last_cycle = now;
                        manual_nav = true;
                        if new_tab == ScreenTab::Env && snap.tab == ScreenTab::Env {
                            snap.env_page = snap.env_page.next();
                            persist_ui_view(&snap);
                            redraw_active_ui(&mut display, &snap, &mut prev_snap, screen_on, cal_step, ota_prev_pct);
                        } else if new_tab != snap.tab {
                            snap.tab = new_tab;
                            persist_ui_view(&snap);
                            redraw_active_ui(&mut display, &snap, &mut prev_snap, screen_on, cal_step, ota_prev_pct);
                        }
                    } else if snap.tab == ScreenTab::Dash
                        && !snap.ap_mode
                        && snap.env.connected
                        && tx >= 184
                        && (105..=122).contains(&ty)
                    {
                        last_tap_info = None;
                        snap.tab = ScreenTab::Env;
                        snap.env_page = EnvPage::Overview;
                        persist_ui_view(&snap);
                        last_cycle = now;
                        manual_nav = true;
                        redraw_active_ui(&mut display, &snap, &mut prev_snap, screen_on, cal_step, ota_prev_pct);
                    } else if snap.tab == ScreenTab::Dash
                        && !snap.ap_mode
                        && tx >= 184
                        && (36..=104).contains(&ty)
                    {
                        last_tap_info = None;
                        snap.spark_window = (snap.spark_window + 1) % 3;
                        persist_ui_view(&snap);
                        if snap.spark_window == 0 {
                            snap.history_khs = history_2m;
                        } else {
                            rate_hist.fill_spark_24(snap.spark_window, &mut snap.history_khs);
                        }
                        let _ = draw_update_diff(&mut display, &snap, prev_snap.as_deref(), None);
                        match prev_snap {
                            Some(ref mut p) => (**p).clone_from(&snap),
                            None => prev_snap = Some(snap.clone()),
                        }
                    } else if snap.tab == ScreenTab::Bench
                        && snap.has_backup_pool
                        && (150..=214).contains(&tx)
                        && (150..=186).contains(&ty)
                    {
                        last_tap_info = None;
                        let target = if snap.using_backup { 1u32 } else { 2u32 };
                        POOL_SWITCH_CMD.set(target);
                        POOL_RECONNECT.store(true, Ordering::Release);
                    } else if snap.tab == ScreenTab::Bench
                        && (216..=308).contains(&tx)
                        && (150..=186).contains(&ty)
                    {
                        last_tap_info = None;
                        if !mine_window_paused {
                            cfg.mining_enabled = !cfg.mining_enabled;
                            snap.mining_enabled = cfg.mining_enabled;
                            if MINING_ENABLED.swap(snap.mining_enabled, Ordering::AcqRel)
                                && !snap.mining_enabled
                            {
                                abort_hw_mining();
                            }
                            let _ = draw_update_diff(&mut display, &snap, prev_snap.as_deref(), None);
                            match prev_snap {
                                Some(ref mut p) => (**p).clone_from(&snap),
                                None => prev_snap = Some(snap.clone()),
                            }
                            touch_save_at = Some(now + Duration::from_secs(4));
                        }
                    } else if snap.tab == ScreenTab::Env && ty >= 32 {
                        last_tap_info = None;
                        snap.env_page = if tx < 160 {
                            snap.env_page.prev()
                        } else {
                            snap.env_page.next()
                        };
                        persist_ui_view(&snap);
                        last_cycle = now;
                        manual_nav = true;
                        redraw_active_ui(&mut display, &snap, &mut prev_snap, screen_on, cal_step, ota_prev_pct);
                    } else if snap.tab == ScreenTab::Info && ty < 32 {
                        last_tap_info = None;
                        snap.show_hw_diag = true;
                        redraw_active_ui(&mut display, &snap, &mut prev_snap, screen_on, cal_step, ota_prev_pct);
                    } else if snap.tab == ScreenTab::Info
                        && !snap.ap_mode
                        && snap.last_share_err.is_empty()
                        && (128..=156).contains(&ty)
                        && snap.ip_str.as_str() != "--"
                    {
                        last_tap_info = None;
                        snap.show_qr = true;
                        redraw_active_ui(&mut display, &snap, &mut prev_snap, screen_on, cal_step, ota_prev_pct);
                    } else if snap.tab == ScreenTab::Info && (164..=190).contains(&ty) {
                        last_tap_info = None;
                        if tx < 68 {
                            cfg.flip_display = !cfg.flip_display;
                            snap.flip_display = cfg.flip_display;
                            apply_panel_mode(&mut display, cfg.flip_display, cur_bgr);
                            redraw_active_ui(&mut display, &snap, &mut prev_snap, screen_on, cal_step, ota_prev_pct);
                        } else if tx < 132 {
                            cfg.night_dim = !cfg.night_dim;
                            snap.night_dim = cfg.night_dim;
                            let _ = draw_info_buttons(&mut display, &snap);
                        } else if tx < 194 {
                            preview.brightness = None;
                            cfg.auto_brightness = !cfg.auto_brightness;
                            snap.auto_brightness = cfg.auto_brightness;
                            if !cfg.auto_brightness && !(cfg.night_dim && last_night_frac > 0.0) {
                                BRIGHTNESS_PCT.set(cfg.brightness.clamp(1, 100) as u32);
                                brightness_dirty = true;
                            }
                            let _ = draw_info_buttons(&mut display, &snap);
                        } else {
                            preview.brightness = None;
                            let base_br = if cfg.auto_brightness { ldr_pct } else { cfg.brightness };
                            cfg.auto_brightness = false;
                            cfg.brightness = if tx < 252 {
                                base_br.saturating_sub(15).clamp(5, 100)
                            } else {
                                base_br.saturating_add(15).clamp(5, 100)
                            };
                            snap.auto_brightness = false;
                            snap.brightness = cfg.brightness;
                            if cfg.night_dim && last_night_frac > 0.05 {
                                night_wake_until = Some(now + Duration::from_secs(60));
                            }
                            BRIGHTNESS_PCT.set(cfg.brightness as u32);
                            brightness_dirty = true;
                            let _ = draw_info_buttons(&mut display, &snap);
                        }
                        touch_save_at = Some(now + Duration::from_secs(4));
                    } else {
                        let in_header = ty < 32;
                        if last_tap_info.is_some_and(|(t, h)| {
                            h == in_header && now.saturating_duration_since(t) <= Duration::from_millis(450)
                        }) {
                            last_tap_info = None;
                            if in_header {
                                set_evt(EVT_IDENTIFY);
                            } else {
                                snap.tab = match snap.tab {
                                    ScreenTab::Dash if snap.env.connected => ScreenTab::Env,
                                    ScreenTab::Dash => ScreenTab::Bench,
                                    ScreenTab::Env => ScreenTab::Bench,
                                    ScreenTab::Bench => ScreenTab::Info,
                                    ScreenTab::Info => ScreenTab::Dash,
                                };
                                persist_ui_view(&snap);
                                last_cycle = now;
                                manual_nav = true;
                                redraw_active_ui(&mut display, &snap, &mut prev_snap, screen_on, cal_step, ota_prev_pct);
                            }
                        } else {
                            last_tap_info = Some((now, in_header));
                        }
                    }
                }
            }
        }

        if share_flash_until.is_some_and(|u| now >= u) {
            share_flash_until = None;
        }
        if chime_until.is_some_and(|u| now >= u) {
            if chime_notes.1 < chime_notes.2 {
                let fstep = chime_notes.0[chime_notes.1 as usize];
                chime_notes.1 += 1;
                dac2_chime_start(fstep);
                chime_until = Some(now + Duration::from_millis(120));
            } else {
                chime_until = None;
                chime_notes = ([0; 3], 0, 0);
                dac2_chime_stop();
            }
        }
        if now.saturating_duration_since(last_rgb_tick) >= Duration::from_millis(40) {
            last_rgb_tick = now;
            let fast_fx = block_alert_until.is_some()
                || identify_until.is_some()
                || share_flash_until.is_some();
            // Use LEDC hardware duty fade at 2.5 Hz (400 ms) during steady/breathing status LED
            // (~10-30x fewer APB writes to Core 0/1 bus), switching to instant 25 Hz for flash/strobe.
            if fast_fx || now.saturating_duration_since(last_rgb_fade) >= Duration::from_millis(400) {
                if !fast_fx {
                    last_rgb_fade = now;
                }
                let (r_u8, g_u8, b_u8, bright_pct) = compute_rgb_target(
                    now,
                    &cfg,
                    &preview,
                    last_night_frac,
                    screen_on,
                    share_flash_until.is_some(),
                    &mut block_alert_until,
                    &mut identify_until,
                );
                let scale = |v: u8| -> u8 {
                    (((v as u32) * (bright_pct.min(100) as u32)) / 255).min(100) as u8
                };
                let duty = (100 - scale(r_u8), 100 - scale(g_u8), 100 - scale(b_u8));
                if duty != last_rgb_pwm {
                    let prev = last_rgb_pwm;
                    last_rgb_pwm = duty;
                    if fast_fx {
                        let _ = ch_r.set_duty(duty.0);
                        let _ = ch_g.set_duty(duty.1);
                        let _ = ch_b.set_duty(duty.2);
                    } else {
                        if duty.0 != prev.0
                            && (ch_r.is_duty_fade_running()
                                || ch_r.start_duty_fade(prev.0, duty.0, 380).is_err())
                        {
                            let _ = ch_r.set_duty(duty.0);
                        }
                        if duty.1 != prev.1
                            && (ch_g.is_duty_fade_running()
                                || ch_g.start_duty_fade(prev.1, duty.1, 380).is_err())
                        {
                            let _ = ch_g.set_duty(duty.1);
                        }
                        if duty.2 != prev.2
                            && (ch_b.is_duty_fade_running()
                                || ch_b.start_duty_fade(prev.2, duty.2, 380).is_err())
                        {
                            let _ = ch_b.set_duty(duty.2);
                        }
                    }
                }
            }
        }

        // On-screen OTA progress overlay
        let ota_pct = OTA_PROGRESS_PCT.load(Ordering::Acquire);
        if ota_pct != ota_prev_pct {
            let was_inactive = ota_prev_pct == 255;
            ota_prev_pct = ota_pct;
            if ota_pct <= 100 {
                cal_step = 0;
                cal_raw_cur = None;
                last_activity = now;
                let need_wake =
                    !screen_on || display.is_sleeping() || BRIGHTNESS_PCT.get() == 0;
                if need_wake {
                    screen_on = true;
                    if BRIGHTNESS_PCT.get() == 0 {
                        night_wake_until = Some(now + Duration::from_secs(60));
                        BRIGHTNESS_PCT.set(cfg.brightness.clamp(15, 25) as u32);
                    }
                    if display.is_sleeping() {
                        let _ = display.wake(&mut delay);
                    }
                }
                let _ = draw_ota_progress(&mut display, ota_pct as u8, snap.accent, was_inactive);
                if need_wake {
                    set_bl_duty(&bl_ch, &mut cur_bl, BRIGHTNESS_PCT.get().clamp(15, 100) as u8, 150);
                }
            } else if screen_on {
                if display.is_sleeping() {
                    let _ = display.wake(&mut delay);
                }
                redraw_active_ui(&mut display, &snap, &mut prev_snap, screen_on, cal_step, ota_prev_pct);
                set_bl_duty(&bl_ch, &mut cur_bl, BRIGHTNESS_PCT.get().clamp(1, 100) as u8, 150);
            }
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
            snap.shares_ok = SHARES_OK.get();
            snap.shares_rej = SHARES_REJ.get();
            snap.shares_stale = SHARES_STALE.get();
            snap.hw_false_hits = HW_FALSE_HITS.load(Ordering::Relaxed);
            if HW_TIER_DEMOTED.swap(false, Ordering::AcqRel) {
                let tier_now = active_hw_loop_tier();
                snap.hw_loop_name = hw_loop_tier_name(tier_now);
                warn!("HW SHA loop demoted to {} due to false hits", snap.hw_loop_name);
                record_incident(snap.uptime_secs, "hw_tier_demoted");
            }
            let hstats_ui = esp_alloc::HEAP.stats();
            snap.heap_free = hstats_ui.size.saturating_sub(hstats_ui.current_usage);
            snap.heap_min_free = hstats_ui.size.saturating_sub(hstats_ui.max_usage);
            snap.sd_present = cyd_miner_rs::sdlog::SD_PRESENT.load(Ordering::Relaxed);
            snap.sd_rows = cyd_miner_rs::sdlog::SD_ROWS_WRITTEN.load(Ordering::Relaxed);
            snap.sd_bytes = cyd_miner_rs::sdlog::SD_FILE_BYTES.load(Ordering::Relaxed);
            if snap.pool_connected {
                sess_pool_hashes = sess_pool_hashes.saturating_add(d_hw as u64 + d_sw as u64);
            }
            // Core 1 HW SHA stall watchdog: bounded park attempt; if Core 1 is wedged in HW SHA BUSY,
            // pulse DPORT CRYPTO_SHA_RST first so BUSY clears without deadlocking Core 0!
            if MINING_ENABLED.load(Ordering::Relaxed)
                && !safe_mode
                && !ota_busy
                && !FLASH_PAUSE.load(Ordering::Acquire)
                && CORE1_STARTED.load(Ordering::Acquire)
            {
                if d_hw == 0 {
                    hw_zero_secs = hw_zero_secs.saturating_add(1);
                    if hw_zero_secs >= 10 {
                        hw_zero_secs = 0;
                        let stalls = HW_STALLS.inc();
                        record_incident(snap.uptime_secs, "hw_stall");
                        warn!(
                            "Core 1 HW SHA stall #{} (10s @ 0 H/s); resetting SHA peripheral",
                            stalls
                        );
                        FLASH_PAUSE.store(true, Ordering::Release);
                        abort_hw_mining();
                        let mut parked = false;
                        for _ in 0..60 {
                            if CORE1_PAUSED.load(Ordering::Acquire) {
                                parked = true;
                                break;
                            }
                            abort_hw_mining();
                            Timer::after(Duration::from_millis(1)).await;
                        }
                        reset_sha_peripheral();
                        if !parked {
                            for _ in 0..60 {
                                if CORE1_PAUSED.load(Ordering::Acquire) {
                                    break;
                                }
                                abort_hw_mining();
                                Timer::after(Duration::from_millis(1)).await;
                            }
                        }
                        WORK_GEN.fetch_add(1, Ordering::Release);
                        FLASH_PAUSE.store(false, Ordering::Release);
                        for _ in 0..60 {
                            if !CORE1_PAUSED.load(Ordering::Acquire) {
                                break;
                            }
                            Timer::after(Duration::from_millis(1)).await;
                        }
                        let mut smsg: String<96> = String::new();
                        let _ = write!(
                            smsg,
                            "{} Core 1 HW SHA stall #{} recovered via peripheral reset",
                            snap.hostname, stalls
                        );
                        queue_alert("HW SHA Stall", &smsg);
                        queue_mqtt_event("hw_stall", &smsg);
                    }
                } else {
                    hw_zero_secs = 0;
                }
            } else {
                hw_zero_secs = 0;
            }
            // Prolonged pool disconnect alert (> 5 minutes while WiFi up & mining enabled)
            if snap.wifi_connected && MINING_ENABLED.load(Ordering::Relaxed) && !ap_mode {
                if snap.pool_connected {
                    pool_disc_secs = 0;
                    pool_disc_alerted = false;
                } else {
                    pool_disc_secs = pool_disc_secs.saturating_add(1);
                    if pool_disc_secs >= 300 && !pool_disc_alerted {
                        pool_disc_alerted = true;
                        let mut dmsg: String<96> = String::new();
                        let _ = write!(
                            dmsg,
                            "{} pool disconnected for >5m ({}:{})",
                            snap.hostname, snap.pool_host, snap.pool_port
                        );
                        queue_alert("Pool Disconnected", &dmsg);
                        queue_mqtt_event("pool_disconnected", &dmsg);
                    }
                }
            } else {
                pool_disc_secs = 0;
                pool_disc_alerted = false;
            }
            phase_tick = phase_tick.wrapping_add(1);
            if phase_tick.is_multiple_of(10) && !ota_busy {
                record_phase(PHASE_MINING, snap.uptime_secs);
            }
            // Poll internal TSENS every 5s (chip thermal mass is slow; avoids 1 Hz SARADC stall)
            if phase_tick.is_multiple_of(5)
                && let Some(raw_temp) = read_tsens_celsius()
            {
                temp_smooth = temp_smooth * 0.7 + (raw_temp + (cfg.temp_offset as f32)) * 0.3;
            }
            snap.temp_c = temp_smooth;
            snap.env = read_env();
            // CO2 & Mold environmental alerts (with hysteresis so alerts don't flap)
            let prev_co2_alert = co2_alert_active;
            co2_alert_active = if cfg.co2_alert_ppm >= 600
                && snap.env.connected
                && snap.env.has_co2_reading()
                && snap.env.co2_ppm > 0
            {
                if co2_alert_active {
                    snap.env.co2_ppm >= cfg.co2_alert_ppm.saturating_sub(100)
                } else {
                    snap.env.co2_ppm >= cfg.co2_alert_ppm
                }
            } else {
                false
            };
            snap.co2_alert_active = co2_alert_active;
            if co2_alert_active && !prev_co2_alert {
                let mut cmsg: String<96> = String::new();
                let _ = write!(
                    cmsg,
                    "{} high CO2: {} ppm (threshold {} ppm)",
                    snap.hostname, snap.env.co2_ppm, cfg.co2_alert_ppm
                );
                queue_alert("CO2 Alert", &cmsg);
                queue_mqtt_event("co2_alert", &cmsg);
                record_incident(snap.uptime_secs, "co2_alert");
                if cfg.dac_chime && !(cfg.night_dim && last_night_frac > 0.05) {
                    dac2_chime_start(8);
                    chime_notes = ([8, 6, 0], 1, 2);
                    chime_until = Some(now + Duration::from_millis(110));
                }
            }
            // USB 5V brownout / weak-PSU guard (INA219/INA226): 3 consecutive reads < 4.65V engages
            // auto-eco (pauses Core 0 SW mining + caps backlight <= 30%) until bus_v recovers >= 4.80V.
            if snap.env.connected && snap.env.has_power && snap.env.bus_v > 0.5 {
                let was_sag = PSU_SAG_ACTIVE.load(Ordering::Relaxed);
                if snap.env.bus_v < 4.65 {
                    psu_sag_streak = psu_sag_streak.saturating_add(1);
                    if !was_sag && psu_sag_streak >= 3 {
                        PSU_SAG_ACTIVE.store(true, Ordering::Relaxed);
                        let mut pmsg: String<96> = String::new();
                        let _ = write!(
                            pmsg,
                            "{} weak USB 5V PSU ({:.2}V < 4.65V): auto-eco active",
                            snap.hostname, snap.env.bus_v
                        );
                        warn!("{}", pmsg);
                        record_incident(snap.uptime_secs, "psu_sag");
                        queue_alert("Weak PSU Voltage", &pmsg);
                        queue_mqtt_event("psu_sag", &pmsg);
                        if BRIGHTNESS_PCT.get() > 30 {
                            BRIGHTNESS_PCT.set(30);
                            brightness_dirty = true;
                        }
                    }
                } else {
                    psu_sag_streak = 0;
                    if was_sag && snap.env.bus_v >= 4.80 {
                        PSU_SAG_ACTIVE.store(false, Ordering::Relaxed);
                        info!("USB PSU voltage recovered ({:.2}V)", snap.env.bus_v);
                    }
                }
            }
            let prev_mold_alert = mold_alert_active;
            mold_alert_active = if cfg.mold_alert
                && snap.env.connected
                && snap.env.sensor.has_humidity()
            {
                if mold_alert_active {
                    snap.env.humidity_pct >= 67.0
                } else {
                    cyd_miner_rs::env::comfort_desc(
                        snap.env.temp_c,
                        snap.env.humidity_pct,
                        snap.env.dew_point_c,
                    ) == "MOLD RISK"
                }
            } else {
                false
            };
            snap.mold_alert_active = mold_alert_active;
            if mold_alert_active && !prev_mold_alert {
                let mut mmsg: String<96> = String::new();
                let _ = write!(
                    mmsg,
                    "{} mold/condensation risk: {:.0}% RH (dew {:.1}C)",
                    snap.hostname, snap.env.humidity_pct, snap.env.dew_point_c
                );
                queue_alert("Mold Risk", &mmsg);
                queue_mqtt_event("mold_alert", &mmsg);
                record_incident(snap.uptime_secs, "mold_alert");
            }
            // If rtc_fast restored ScreenTab::Env on a sensorless board, fall back to Dash once boot probe finishes.
            if snap.tab == ScreenTab::Env
                && !snap.env.connected
                && cyd_miner_rs::env::ENV_PROBE_DONE.load(Ordering::Acquire)
                && !cyd_miner_rs::env::ENV_TASK_ACTIVE.load(Ordering::Acquire)
            {
                snap.tab = ScreenTab::Dash;
                persist_ui_view(&snap);
                redraw_active_ui(&mut display, &snap, &mut prev_snap, screen_on, cal_step, ota_prev_pct);
            }
            let boot_epoch = BOOT_EPOCH_SECS.get();
            let utc_now = if boot_epoch > 0 {
                boot_epoch.saturating_add(now.as_secs() as u32)
            } else {
                0
            };
            let local_secs_opt: Option<i64> = if utc_now > 0 {
                let off_s = local_offset_secs(utc_now, &cfg.timezone, cfg.tz_offset_mins);
                Some((utc_now as i64) + (off_s as i64))
            } else {
                None
            };
            last_night_frac = compute_night_frac(&cfg, utc_now, local_secs_opt, &mut solar_cache);
            let now_storm = snap.env.connected && snap.env.storm_alert;
            if now_storm && !prev_storm_alert {
                let mut smsg: String<96> = String::new();
                let _ = write!(
                    smsg,
                    "{} barometric storm drop: {:.1} hPa ({:+.1} hPa/3h)",
                    snap.hostname, snap.env.pressure_hpa, snap.env.pressure_delta_3h
                );
                queue_alert("Storm Drop Alert", &smsg);
                queue_mqtt_event("storm_alert", &smsg);
                if cfg.dac_chime && !(cfg.night_dim && last_night_frac > 0.05) {
                    dac2_chime_start(8);
                    chime_notes = ([8, 6, 0], 1, 2);
                    chime_until = Some(now + Duration::from_millis(110));
                }
            }
            prev_storm_alert = now_storm;
            let was_hot = THERMAL_THROTTLE.load(Ordering::Relaxed);
            chip_hot_active = if cfg.temp_limit == 0 {
                false
            } else if chip_hot_active {
                snap.temp_c >= (cfg.temp_limit as f32) - 3.0
            } else {
                snap.temp_c >= (cfg.temp_limit as f32)
            };
            let prev_env_hot = env_hot_active;
            env_hot_active = if cfg.env_temp_limit >= 15.0 && snap.env.connected {
                if env_hot_active {
                    snap.env.temp_c >= cfg.env_temp_limit - 1.5
                } else {
                    snap.env.temp_c >= cfg.env_temp_limit
                }
            } else {
                false
            };
            if env_hot_active != prev_env_hot {
                if env_hot_active {
                    warn!(
                        "Ambient governor throttling ({:.1}C >= {:.1}C)",
                        snap.env.temp_c, cfg.env_temp_limit
                    );
                } else {
                    info!("Ambient governor cleared ({:.1}C)", snap.env.temp_c);
                }
            }
            let now_hot = chip_hot_active || env_hot_active;
            if now_hot != was_hot {
                THERMAL_THROTTLE.store(now_hot, Ordering::Relaxed);
                if chip_hot_active {
                    warn!("Thermal guard active ({:.1}C >= {}C)", snap.temp_c, cfg.temp_limit);
                }
                if now_hot {
                    let mut tmsg: String<96> = String::new();
                    if snap.env.connected {
                        let _ = write!(
                            tmsg,
                            "{} throttling: CPU {:.1}C (lim {}C) Env {:.1}C",
                            snap.hostname, snap.temp_c, cfg.temp_limit, snap.env.temp_c
                        );
                    } else {
                        let _ = write!(
                            tmsg,
                            "{} throttling: CPU {:.1}C (lim {}C)",
                            snap.hostname, snap.temp_c, cfg.temp_limit
                        );
                    }
                    queue_alert("Thermal Throttle", &tmsg);
                    queue_mqtt_event("thermal_throttle", &tmsg);
                }
            }
            let was_hw_sleep = HW_THERMAL_SLEEP.load(Ordering::Relaxed);
            let chip_hw_sleep = cfg.temp_limit > 0
                && snap.temp_c >= (cfg.temp_limit as f32) + if was_hw_sleep { 2.0 } else { 5.0 };
            let hw_sleep = chip_hw_sleep || env_hot_active;
            if hw_sleep != was_hw_sleep {
                HW_THERMAL_SLEEP.store(hw_sleep, Ordering::Relaxed);
            }
            snap.thermal_throttle = now_hot;
            snap.pool_diff = POOL_DIFF.get();
            snap.pool_ping_ms = POOL_PING_MS.get();
            snap.using_backup = USING_BACKUP.get();
            if snap.using_backup && !cfg.backup_pool_host.is_empty() {
                snap.pool_host = cfg.backup_pool_host.clone();
                snap.pool_port = cfg.backup_pool_port;
            } else {
                snap.pool_host = cfg.pool_host.clone();
                snap.pool_port = cfg.pool_port;
            }
            snap.net_diff = NET_DIFF.get();
            critical_section::with(|cs| {
                snap.session_best = SESSION_BEST.borrow(cs).get();
                snap.best_diff = BEST_DIFF.borrow(cs).get();
            });
            snap.jobs_recv = JOBS_RECV.get();
            snap.btc_price = BTC_PRICE.get();
            snap.fast_fee_sat = FAST_FEE_SAT.get() as u16;
            snap.blocks_found = BLOCKS_FOUND.load(Ordering::Relaxed);
            snap.block_alert = block_alert_until.is_some();
            snap.currency = cfg.currency.clone();
            snap.coin = cfg.resolved_coin(snap.using_backup);
            snap.use_fahrenheit = cfg.use_fahrenheit;
            snap.env_auto_cycle = cfg.env_auto_cycle;
            snap.env_cycle_secs = cfg.env_cycle_secs;

            if let Some(local_secs) = local_secs_opt {
                let dt = local_datetime(local_secs);
                snap.clock_hhmm = Some((dt.4, dt.5));
                snap.clock_dt = Some(dt);
            } else {
                snap.clock_hhmm = None;
                snap.clock_dt = None;
            }
            // Scheduled mining / Time-of-Use window (auto-pauses/resumes without flash writes)
            let in_mine_win = if let Some(local_secs) = local_secs_opt
                && (0..1440).contains(&cfg.mine_start_mins)
                && (0..1440).contains(&cfg.mine_end_mins)
                && cfg.mine_start_mins != cfg.mine_end_mins
            {
                let local_mins = (local_secs.rem_euclid(86_400) as f32) / 60.0;
                fixed_night_fraction(local_mins, cfg.mine_start_mins, cfg.mine_end_mins, 0) >= 0.5
            } else {
                true
            };
            mine_window_paused = cfg.mining_enabled && !in_mine_win;
            let eff_mining = cfg.mining_enabled && in_mine_win;
            if MINING_ENABLED.swap(eff_mining, Ordering::AcqRel) && !eff_mining {
                abort_hw_mining();
            }
            snap.mining_enabled = eff_mining;
            snap.mine_window_paused = mine_window_paused;
            snap.env_temp_offset = if !eff_mining && cfg.env_idle_offset.abs() > 0.001 {
                cfg.env_idle_offset
            } else {
                cfg.env_temp_offset
            };

            // Persist new jackpot block immediately, new all-time best (<=300s), and periodic stats (<=3600s)
            let cur_best = snap.best_diff;
            let stats_changed = snap.shares_ok != cfg.shares_ok_total
                || snap.shares_rej != cfg.shares_rej_total
                || snap.shares_stale != cfg.shares_stale_total;
            let mut flush_stats = false;
            if snap.blocks_found > cfg.blocks_found {
                cfg.blocks_found = snap.blocks_found;
                let mut bmsg: String<96> = String::new();
                let _ = write!(
                    bmsg,
                    "{} found a block! (diff {:.2})",
                    snap.hostname, snap.best_diff
                );
                queue_alert("BLOCK FOUND!", &bmsg);
                queue_mqtt_event("block_found", &bmsg);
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
                set_evt(EVT_CONFIG_DIRTY);
            }

            // Screen timeout check
            if screen_on
                && cfg.screen_timeout_mins > 0
                && now.saturating_duration_since(last_activity).as_secs()
                    >= (cfg.screen_timeout_mins as u64) * 60
            {
                sleep_screen(&mut display, &mut delay, &mut bl_ch, &mut cur_bl, &mut screen_on);
            }

            snap.ip_str.clear();
            if let Some(v4) = stack.config_v4() {
                let _ = write!(snap.ip_str, "{}", v4.address.address());
            } else {
                let _ = snap.ip_str.push_str("--");
            }

            let rates = rate_hist.push(snap.total_khs, snap.temp_c);
            let ok_work = OK_WORK_DIFF.get();
            let pool_luck_pct = if ok_work > 0.0 && sess_pool_hashes > 0 {
                (((ok_work * 4_294_967_296.0) / (sess_pool_hashes as f64)) * 100.0)
                    .clamp(0.0, 9999.0) as u16
            } else {
                0
            };
            let tts_secs = if snap.total_khs > 0.0 && snap.pool_diff > 0.0 {
                let est = (snap.pool_diff * 4_294_967.296) / (snap.total_khs as f64);
                est.clamp(0.0, u32::MAX as f64) as u32
            } else {
                0
            };
            snap.wifi_rssi = WIFI_RSSI.get();
            snap.failover_retry_s = if snap.using_backup {
                FAILOVER_RETRY_S.get()
            } else {
                0
            };
            LAST_SHARE_ERR.with(|e| snap.last_share_err.clone_from(e));
            FAILOVER_REASON.with(|r| snap.failover_reason.clone_from(r));

            publish_telemetry(
                &snap,
                &cfg,
                &preview,
                screen_on,
                ap_mode,
                reset_reason,
                &last_crash,
                &mac_id,
                rates,
                pool_luck_pct,
                tts_secs,
                mine_window_paused,
            );

            if now.saturating_duration_since(last_rate_log).as_secs() >= 5 {
                last_rate_log = now;
                if snap.env.connected {
                    info!(
                        "Rate: {:.1} KH/s (HW {:.1} + SW {:.1}) | CPU={:.1}C | Env={:.2}C {:.1}% {:.2}hPa Gas={:.1}k IAQ={} | Shares={}/{}/{}",
                        snap.total_khs,
                        snap.hw_khs,
                        snap.sw_khs,
                        snap.temp_c,
                        snap.env.temp_c,
                        snap.env.humidity_pct,
                        snap.env.pressure_hpa,
                        snap.env.gas_kohm,
                        snap.env.iaq_score,
                        snap.shares_ok,
                        snap.shares_rej,
                        snap.shares_stale
                    );
                } else {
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
            }

            // Optional screen auto-cycle (Dash -> Env 1..5 -> Dash, or Env 1..5 continuously when mining is paused)
            let mut cycled_full = false;
            if cfg.env_auto_cycle
                && !snap.env_pinned
                && !snap.night_clock_active
                && snap.env.connected
                && screen_on
                && !display.is_sleeping()
                && !ap_mode
                && cal_step == 0
                && ota_prev_pct == 255
                && matches!(snap.tab, ScreenTab::Dash | ScreenTab::Env)
            {
                let base_s = (cfg.env_cycle_secs.clamp(3, 300)) as u64;
                let wait_s = if manual_nav {
                    base_s.saturating_mul(2)
                } else {
                    base_s
                };
                if now.saturating_duration_since(last_cycle).as_secs() >= wait_s {
                    last_cycle = now;
                    manual_nav = false;
                    match (snap.tab, snap.env_page) {
                        (ScreenTab::Dash, _) => {
                            snap.tab = ScreenTab::Env;
                            snap.env_page = EnvPage::Overview;
                        }
                        (ScreenTab::Env, EnvPage::Clock) => {
                            if eff_mining {
                                snap.tab = ScreenTab::Dash;
                            } else {
                                snap.env_page = EnvPage::Overview;
                            }
                        }
                        (ScreenTab::Env, page) => {
                            snap.env_page = page.next();
                        }
                        _ => {}
                    }
                    persist_ui_view(&snap);
                    cycled_full = true;
                }
            }

            let disp_period_ms: u64 = if !snap.night_clock_active
                && snap.tab == ScreenTab::Env
                && snap.env_page == EnvPage::Clock
            {
                1000
            } else {
                2000
            };
            if ota_prev_pct == 255
                && cal_step == 0
                && (cycled_full || now.saturating_duration_since(last_disp).as_millis() >= disp_period_ms)
            {
                last_disp = now;
                if now.saturating_duration_since(last_hist).as_millis() >= 2000 {
                    last_hist = now;
                    history_2m.rotate_left(1);
                    history_2m[23] = snap.total_khs as u16;
                    if snap.spark_window == 0 {
                        snap.history_khs = history_2m;
                    } else {
                        rate_hist.fill_spark_24(snap.spark_window, &mut snap.history_khs);
                    }
                }
                let night_frac = last_night_frac;
                snap.night_dimming = night_frac > 0.05;

                if screen_on {
                    let ldr_active =
                        cfg.auto_brightness && preview.brightness.is_none() && !(snap.env.connected && snap.env.has_lux);
                    let ldr_period_s = if ldr_active { 2 } else { 10 };
                    if now.saturating_duration_since(last_ldr_poll).as_secs() >= ldr_period_s {
                        last_ldr_poll = now;
                        for _ in 0..8 {
                            if let Ok(raw) = adc1.read_oneshot(&mut ldr_pin) {
                                LDR_RAW.set(raw as u32);
                                if ldr_active {
                                    ldr_smooth = (ldr_smooth * 3 + raw as u32) / 4;
                                    ldr_pct = if ldr_smooth >= 2500 {
                                        8
                                    } else {
                                        (75 - ((ldr_smooth * 67) / 2500)) as u8
                                    };
                                }
                                break;
                            }
                            delay.delay_micros(20);
                        }
                    }
                    let day_pct = preview.brightness.unwrap_or_else(|| {
                        if cfg.auto_brightness {
                            if snap.env.connected && snap.env.has_lux {
                                // Smooth BH1750 lux-to-brightness curve (0 lx -> 8%, 600+ lx -> 80%).
                                (8.0 + (snap.env.lux.clamp(0.0, 600.0) * 72.0 / 600.0)) as u8
                            } else {
                                ldr_pct
                            }
                        } else {
                            cfg.brightness.clamp(1, 100)
                        }
                    });
                    let mut target_pct = ((day_pct as f32) * (1.0 - night_frac)
                        + (cfg.night_brightness.min(100) as f32) * night_frac
                        + 0.5) as u8;
                    if night_wake_until.is_some_and(|u| now < u) {
                        target_pct = target_pct.max(cfg.brightness.clamp(1, 25));
                    } else {
                        night_wake_until = None;
                    }
                    let nc_active = cfg.night_dim
                        && cfg.night_clock
                        && !ap_mode
                        && night_frac >= 0.95
                        && !night_wake_until.is_some_and(|u| now < u);
                    snap.night_clock_active = nc_active;
                    if snap.thermal_throttle {
                        target_pct = target_pct.min(15);
                    }
                    let min_pct =
                        if cfg.night_dim && night_frac >= 0.99 && cfg.night_brightness == 0 && !cfg.night_clock {
                            0
                        } else {
                            1
                        };
                    let target_pct = target_pct.clamp(min_pct, 100);
                    snap.brightness = target_pct;
                    snap.auto_brightness = cfg.auto_brightness && preview.brightness.is_none();
                    if target_pct == 0 {
                        if BRIGHTNESS_PCT.replace(0) != 0 {
                            set_bl_duty(&bl_ch, &mut cur_bl, 0, 0);
                        }
                        if !display.is_sleeping() {
                            let _ = display.sleep(&mut delay);
                        }
                    } else {
                        let eh = read_env_history_if_needed(&snap);
                        if let Some(ref h) = eh {
                            snap.env_spark_sig = ((h.spark_count as u16) << 8) | (h.spark_idx as u16);
                        }
                        if display.is_sleeping() {
                            let _ = display.wake(&mut delay);
                            let _ = draw_full(&mut display, &snap, eh.as_ref());
                        } else if cycled_full {
                            let _ = draw_full(&mut display, &snap, eh.as_ref());
                        } else {
                            let _ = draw_update_diff(&mut display, &snap, prev_snap.as_deref(), eh.as_ref());
                        }
                        if BRIGHTNESS_PCT.replace(target_pct as u32) != target_pct as u32 {
                            set_bl_duty(&bl_ch, &mut cur_bl, target_pct, 300);
                        }
                        match prev_snap {
                            Some(ref mut p) => (**p).clone_from(&snap),
                            None => prev_snap = Some(snap.clone()),
                        }
                    }
                }
            }
        }

        embassy_futures::yield_now().await;
    }
}
