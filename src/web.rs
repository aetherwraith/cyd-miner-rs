//! Lightweight `no_std` async HTTP/1.1 server for `cyd-miner-rs`.
//!
//! Provides:
//! - `GET /`            Dark-mode single-page dashboard & settings UI
//! - `GET /probe`       Lightweight fleet discovery JSON
//! - `GET /api/status`  Full live telemetry JSON
//! - `GET /api/config`  Masked config JSON
//! - `POST /api/config` Live config update + flash persistence
//! - `POST /api/identify` 10s RGB LED strobe + screen wake

use alloc::boxed::Box;
use crate::config::{
    MinerConfig, json_val_bool, json_val_f32, json_val_num, json_val_str, json_val_u16_4,
    set_str_bounded,
};
use crate::write_json_str;
use core::cell::RefCell;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use critical_section::Mutex as CsMutex;
use embassy_net::Stack;
use embassy_net::tcp::TcpSocket;
use embassy_time::{Duration, Instant, Timer};
use embedded_io_async::Write as AsyncWrite;
use heapless::String;

#[derive(Clone, Copy)]
struct LanPeer {
    ip: [u8; 4],
    host: [u8; 24],
    host_len: u8,
    last_seen_s: u32,
}

impl LanPeer {
    const fn empty() -> Self {
        Self {
            ip: [0; 4],
            host: [0; 24],
            host_len: 0,
            last_seen_s: 0,
        }
    }
}

static LAN_PEERS: CsMutex<RefCell<[LanPeer; 16]>> =
    CsMutex::new(RefCell::new([LanPeer::empty(); 16]));

/// Record a passively observed LAN miner peer from UDP port `33339` traffic.
pub fn record_lan_peer(ip: [u8; 4], hostname: &str, now_s: u32) {
    if ip == [0, 0, 0, 0] {
        return;
    }
    let mut hb = [0u8; 24];
    let h_safe: String<24> = crate::hstr(hostname.trim_ascii());
    let hlen = h_safe.len();
    hb[..hlen].copy_from_slice(h_safe.as_bytes());
    let ts = now_s.max(1);
    critical_section::with(|cs| {
        let mut arr = LAN_PEERS.borrow(cs).borrow_mut();
        let mut target = None;
        let mut oldest_idx = 0usize;
        let mut oldest_ts = u32::MAX;
        for (i, p) in arr.iter().enumerate() {
            if p.ip == ip {
                target = Some(i);
                break;
            }
            if p.last_seen_s == 0 && target.is_none() {
                target = Some(i);
            }
            if p.last_seen_s < oldest_ts {
                oldest_ts = p.last_seen_s;
                oldest_idx = i;
            }
        }
        let idx = target.unwrap_or(oldest_idx);
        arr[idx].ip = ip;
        if hlen > 0 || arr[idx].host_len == 0 {
            arr[idx].host = hb;
            arr[idx].host_len = hlen as u8;
        }
        arr[idx].last_seen_s = ts;
    });
}

/// Format active LAN peers observed in the last 600s as a JSON array.
pub fn format_lan_peers_json(now_s: u32, out: &mut dyn Write) {
    let snap = critical_section::with(|cs| *LAN_PEERS.borrow(cs).borrow());
    let _ = out.write_char('[');
    let mut first = true;
    for p in &snap {
        if p.last_seen_s == 0 {
            continue;
        }
        let age = now_s.saturating_sub(p.last_seen_s);
        if age > 600 {
            continue;
        }
        if !first {
            let _ = out.write_char(',');
        }
        first = false;
        let host = core::str::from_utf8(&p.host[..(p.host_len as usize).min(24)]).unwrap_or("");
        let _ = write!(
            out,
            "{{\"ip\":\"{}.{}.{}.{}\",\"hostname\":",
            p.ip[0], p.ip[1], p.ip[2], p.ip[3]
        );
        let _ = write_json_str(out, host);
        let _ = write!(out, ",\"age_s\":{}}}", age);
    }
    let _ = out.write_char(']');
}

#[derive(Clone, Default)]
pub struct WebTelemetry {
    pub hostname: String<24>,
    pub worker: String<24>,
    pub ip_str: String<16>,
    pub pool_host: String<64>,
    pub pool_port: u16,
    pub wifi_connected: bool,
    pub pool_connected: bool,
    pub using_backup: bool,
    pub total_khs: f32,
    pub hw_khs: f32,
    pub sw_khs: f32,
    pub shares_ok: u32,
    pub shares_rej: u32,
    pub shares_stale: u32,
    pub session_best: f64,
    pub best_diff: f64,
    pub pool_diff: f64,
    pub pool_ping_ms: u32,
    pub jobs_recv: u32,
    pub uptime_secs: u32,
    pub brightness: u8,
    pub screen_on: bool,
    pub block_height: u32,
    pub fast_fee_sat: u16,
    pub btc_price: u32,
    pub has_dual_ota: bool,
    pub ota_slot: &'static str,
    pub accent_rgb: u32,
    pub currency: String<8>,
    pub coin: &'static str,
    pub net_diff: f64,
    pub blocks_found: u32,
    pub night_dimming: bool,
    pub flip_display: bool,
    pub invert_colors: bool,
    pub temp_c: f32,
    pub thermal_throttle: bool,
    pub heap_free: u32,
    pub heap_min_free: u32,
    pub wifi_rssi: i8,
    pub rate_1m_khs: f32,
    pub rate_15m_khs: f32,
    pub rate_1h_khs: f32,
    pub tts_secs: u32,
    pub last_share_err: String<64>,
    pub failover_reason: String<32>,
    pub failover_retry_s: u32,
    pub safe_mode: bool,
    pub ap_mode: bool,
    pub reset_reason: &'static str,
    pub auth_enabled: bool,
    pub night_dim_cfg: bool,
    pub hw_false_hits: u32,
    pub pool_luck_pct: u16,
    pub env: crate::env::EnvSnapshot,
    pub mac_id: String<12>,
    pub use_fahrenheit: bool,
    pub mining_enabled: bool,
    pub auto_brightness: bool,
    pub last_crash: String<48>,
    pub hw_stalls: u32,
    pub pool_reconnects: u32,
    pub wifi_reconnects: u32,
    pub last_job_age_s: u32,
    pub alt_slot: &'static str,
    pub alt_version: String<32>,
    pub alt_date: String<16>,
    pub alt_valid: bool,
    pub hmac_required: bool,
    pub ldr_raw: u16,
    pub hw_loop_tier: u8,
    pub hw_loop_name: &'static str,
    pub mine_window_paused: bool,
}

#[derive(Clone, Copy, Default)]
pub struct NotableShare {
    pub uptime_s: u32,
    pub diff: f64,
    pub accepted: bool,
}

#[derive(Clone)]
pub struct HistorySnapshot {
    pub rate_1m: [u16; 60],
    pub temp_1m: [u8; 60],
    pub count: u8,
    pub notable: [NotableShare; 8],
    pub notable_len: u8,
}

impl Default for HistorySnapshot {
    fn default() -> Self {
        Self {
            rate_1m: [0; 60],
            temp_1m: [0; 60],
            count: 0,
            notable: [NotableShare::default(); 8],
            notable_len: 0,
        }
    }
}

#[derive(Default)]
pub struct ConfigPatch {
    pub ssid: Option<String<32>>,
    pub wifi_pw: Option<String<64>>,
    pub pool_host: Option<String<64>>,
    pub pool_port: Option<u16>,
    pub wallet: Option<String<96>>,
    pub worker: Option<String<24>>,
    pub stratum_user: Option<String<128>>,
    pub pool_pw: Option<String<32>>,
    pub pool_suggest_diff: Option<u32>,
    pub pool_extranonce_sub: Option<bool>,
    pub backup_pool_host: Option<String<64>>,
    pub backup_pool_port: Option<u16>,
    pub backup_wallet: Option<String<96>>,
    pub backup_worker: Option<String<24>>,
    pub fallback_stratum_user: Option<String<128>>,
    pub backup_pool_pw: Option<String<32>>,
    pub backup_suggest_diff: Option<u32>,
    pub backup_extranonce_sub: Option<bool>,
    pub tz_offset_mins: Option<i16>,
    pub screen_timeout_mins: Option<u8>,
    pub led_enabled: Option<bool>,
    pub mqtt_host: Option<String<64>>,
    pub mqtt_port: Option<u16>,
    pub mqtt_topic: Option<String<40>>,
    pub currency: Option<String<8>>,
    pub accent_rgb: Option<u32>,
    pub accent: Option<String<12>>,
    pub auto_brightness: Option<bool>,
    pub brightness: Option<u8>,
    pub coin: Option<String<8>>,
    pub flip_display: Option<bool>,
    pub invert_colors: Option<bool>,
    pub timezone: Option<String<48>>,
    pub night_dim: Option<bool>,
    pub night_brightness: Option<u8>,
    pub night_fade_mins: Option<u8>,
    pub latitude: Option<f32>,
    pub longitude: Option<f32>,
    pub city: Option<String<24>>,
    pub hostname: Option<String<24>>,
    pub mqtt_enabled: Option<bool>,
    pub mqtt_user: Option<String<32>>,
    pub mqtt_pass: Option<String<64>>,
    pub led_mode: Option<String<12>>,
    pub led_color: Option<u32>,
    pub led_brightness: Option<u8>,
    pub led_screen_off: Option<bool>,
    pub temp_limit: Option<u8>,
    pub touch_cal: Option<[u16; 4]>,
    pub temp_offset: Option<i8>,
    pub static_ip: Option<String<16>>,
    pub static_gw: Option<String<16>>,
    pub static_mask: Option<String<16>>,
    pub static_dns: Option<String<16>>,
    pub auth_enabled: Option<bool>,
    pub auth_pass: Option<String<32>>,
    pub env_temp_offset: Option<f32>,
    pub env_idle_offset: Option<f32>,
    pub env_temp_limit: Option<f32>,
    pub qnh_hpa: Option<f32>,
    pub auto_qnh: Option<bool>,
    pub use_fahrenheit: Option<bool>,
    pub mining_enabled: Option<bool>,
    pub env_auto_cycle: Option<bool>,
    pub env_cycle_secs: Option<u16>,
    pub chain_api_url: Option<String<96>>,
    pub alert_url: Option<String<160>>,
    pub night_start_mins: Option<i16>,
    pub night_end_mins: Option<i16>,
    pub ota_require_sha256: Option<bool>,
    pub mine_start_mins: Option<i16>,
    pub mine_end_mins: Option<i16>,
    pub ntp_host: Option<String<48>>,
    pub ota_hmac_key: Option<String<32>>,
    pub dac_chime: Option<bool>,
    pub local_only_chain: Option<bool>,
    pub night_clock: Option<bool>,
    pub st7789: Option<bool>,
    pub ina_shunt_mohm: Option<u16>,
}

impl ConfigPatch {
    /// Parse JSON directly into a heap-allocated `Box<ConfigPatch>` without `serde` or stack bloat.
    pub fn from_json(body: &str) -> Result<Box<Self>, &'static str> {
        let mut p: Box<Self> = Box::default();
        crate::walk_json_object(body, |key, raw| {
            if raw == "null" {
                return Ok(());
            }
            match key {
                "ssid" => p.ssid = Some(json_val_str(raw, true)?),
                "wifi_pw" => p.wifi_pw = Some(json_val_str(raw, true)?),
                "pool_host" | "stratumURL" => p.pool_host = Some(json_val_str(raw, true)?),
                "pool_port" | "stratumPort" => p.pool_port = Some(json_val_num(raw)?),
                "wallet" => p.wallet = Some(json_val_str(raw, true)?),
                "worker" => p.worker = Some(json_val_str(raw, true)?),
                "stratumUser" | "stratum_user" => {
                    p.stratum_user = Some(json_val_str(raw, true)?)
                }
                "pool_pw" | "stratumPassword" => p.pool_pw = Some(json_val_str(raw, true)?),
                "pool_suggest_diff" | "stratumSuggestedDifficulty" => {
                    p.pool_suggest_diff = Some(json_val_num(raw)?)
                }
                "pool_extranonce_sub" | "stratumExtranonceSubscribe" => {
                    p.pool_extranonce_sub = Some(json_val_bool(raw)?)
                }
                "backup_pool_host" | "fallbackStratumURL" => {
                    p.backup_pool_host = Some(json_val_str(raw, true)?)
                }
                "backup_pool_port" | "fallbackStratumPort" => {
                    p.backup_pool_port = Some(json_val_num(raw)?)
                }
                "backup_wallet" => p.backup_wallet = Some(json_val_str(raw, true)?),
                "backup_worker" => p.backup_worker = Some(json_val_str(raw, true)?),
                "fallbackStratumUser" | "fallback_stratum_user" => {
                    p.fallback_stratum_user = Some(json_val_str(raw, true)?)
                }
                "backup_pool_pw" | "fallbackStratumPassword" => {
                    p.backup_pool_pw = Some(json_val_str(raw, true)?)
                }
                "backup_suggest_diff" | "fallbackStratumSuggestedDifficulty" => {
                    p.backup_suggest_diff = Some(json_val_num(raw)?)
                }
                "backup_extranonce_sub" | "fallbackStratumExtranonceSubscribe" => {
                    p.backup_extranonce_sub = Some(json_val_bool(raw)?)
                }
                "tz_offset_mins" => p.tz_offset_mins = Some(json_val_num(raw)?),
                "screen_timeout_mins" => p.screen_timeout_mins = Some(json_val_num(raw)?),
                "led_enabled" => p.led_enabled = Some(json_val_bool(raw)?),
                "mqtt_host" => p.mqtt_host = Some(json_val_str(raw, true)?),
                "mqtt_port" => p.mqtt_port = Some(json_val_num(raw)?),
                "mqtt_topic" => p.mqtt_topic = Some(json_val_str(raw, true)?),
                "currency" => p.currency = Some(json_val_str(raw, true)?),
                "accent_rgb" => p.accent_rgb = Some(json_val_num(raw)?),
                "accent" => p.accent = Some(json_val_str(raw, true)?),
                "auto_brightness" => p.auto_brightness = Some(json_val_bool(raw)?),
                "brightness" => p.brightness = Some(json_val_num(raw)?),
                "coin" => p.coin = Some(json_val_str(raw, true)?),
                "flip_display" | "flipDisplay" => p.flip_display = Some(json_val_bool(raw)?),
                "invert_colors" | "invertColors" => {
                    p.invert_colors = Some(json_val_bool(raw)?)
                }
                "timezone" => p.timezone = Some(json_val_str(raw, true)?),
                "night_dim" | "nightDim" => p.night_dim = Some(json_val_bool(raw)?),
                "night_brightness" | "nightBrightness" => {
                    p.night_brightness = Some(json_val_num(raw)?)
                }
                "night_fade_mins" | "nightFade" => p.night_fade_mins = Some(json_val_num(raw)?),
                "latitude" => p.latitude = Some(json_val_f32(raw)?),
                "longitude" => p.longitude = Some(json_val_f32(raw)?),
                "city" => p.city = Some(json_val_str(raw, true)?),
                "hostname" => p.hostname = Some(json_val_str(raw, true)?),
                "mqtt_enabled" | "mqttEnabled" => p.mqtt_enabled = Some(json_val_bool(raw)?),
                "mqtt_user" | "mqttUser" => p.mqtt_user = Some(json_val_str(raw, true)?),
                "mqtt_pass" | "mqttPass" => p.mqtt_pass = Some(json_val_str(raw, true)?),
                "led_mode" | "ledMode" => p.led_mode = Some(json_val_str(raw, true)?),
                "led_color" | "ledColor" => {
                    p.led_color = if raw.starts_with('"') {
                        let s: String<12> = json_val_str(raw, true)?;
                        Some(crate::parse_hex_rgb(&s).ok_or("invalid led_color hex")?)
                    } else {
                        Some(json_val_num(raw)?)
                    };
                }
                "led_brightness" | "ledBrightness" => {
                    p.led_brightness = Some(json_val_num(raw)?)
                }
                "led_screen_off" | "ledScreenOff" => {
                    p.led_screen_off = Some(json_val_bool(raw)?)
                }
                "temp_limit" | "tempLimit" => p.temp_limit = Some(json_val_num(raw)?),
                "touch_cal" => p.touch_cal = Some(json_val_u16_4(raw)?),
                "temp_offset" | "tempOffset" => p.temp_offset = Some(json_val_num(raw)?),
                "static_ip" => p.static_ip = Some(json_val_str(raw, true)?),
                "static_gw" => p.static_gw = Some(json_val_str(raw, true)?),
                "static_mask" => p.static_mask = Some(json_val_str(raw, true)?),
                "static_dns" => p.static_dns = Some(json_val_str(raw, true)?),
                "auth_enabled" => p.auth_enabled = Some(json_val_bool(raw)?),
                "auth_pass" => p.auth_pass = Some(json_val_str(raw, true)?),
                "env_temp_offset" | "temp_offset_c" => p.env_temp_offset = Some(json_val_f32(raw)?),
                "env_idle_offset" => p.env_idle_offset = Some(json_val_f32(raw)?),
                "env_temp_limit" => p.env_temp_limit = Some(json_val_f32(raw)?),
                "qnh_hpa" | "sealevel_hpa" => p.qnh_hpa = Some(json_val_f32(raw)?),
                "auto_qnh" => p.auto_qnh = Some(json_val_bool(raw)?),
                "use_fahrenheit" => p.use_fahrenheit = Some(json_val_bool(raw)?),
                "mining_enabled" => p.mining_enabled = Some(json_val_bool(raw)?),
                "env_auto_cycle" | "auto_cycle" => p.env_auto_cycle = Some(json_val_bool(raw)?),
                "env_cycle_secs" | "cycle_sec" => p.env_cycle_secs = Some(json_val_num(raw)?),
                "chain_api_url" | "chainApiUrl" => {
                    p.chain_api_url = Some(json_val_str(raw, true)?)
                }
                "alert_url" | "alertUrl" => p.alert_url = Some(json_val_str(raw, true)?),
                "night_start_mins" => p.night_start_mins = Some(json_val_num(raw)?),
                "night_end_mins" => p.night_end_mins = Some(json_val_num(raw)?),
                "night_start" | "nightStart" => {
                    let s: String<8> = json_val_str(raw, true)?;
                    p.night_start_mins = if s.trim().is_empty() {
                        Some(-1)
                    } else {
                        Some(crate::time::parse_hhmm_mins(&s).ok_or("invalid night_start HH:MM")?)
                    };
                }
                "night_end" | "nightEnd" => {
                    let s: String<8> = json_val_str(raw, true)?;
                    p.night_end_mins = if s.trim().is_empty() {
                        Some(-1)
                    } else {
                        Some(crate::time::parse_hhmm_mins(&s).ok_or("invalid night_end HH:MM")?)
                    };
                }
                "ota_require_sha256" | "otaRequireSha256" => {
                    p.ota_require_sha256 = Some(json_val_bool(raw)?)
                }
                "mine_start_mins" => p.mine_start_mins = Some(json_val_num(raw)?),
                "mine_end_mins" => p.mine_end_mins = Some(json_val_num(raw)?),
                "mine_start" | "mineStart" => {
                    let s: String<8> = json_val_str(raw, true)?;
                    p.mine_start_mins = if s.trim().is_empty() {
                        Some(-1)
                    } else {
                        Some(crate::time::parse_hhmm_mins(&s).ok_or("invalid mine_start HH:MM")?)
                    };
                }
                "mine_end" | "mineEnd" => {
                    let s: String<8> = json_val_str(raw, true)?;
                    p.mine_end_mins = if s.trim().is_empty() {
                        Some(-1)
                    } else {
                        Some(crate::time::parse_hhmm_mins(&s).ok_or("invalid mine_end HH:MM")?)
                    };
                }
                "ntp_host" | "ntpHost" => p.ntp_host = Some(json_val_str(raw, true)?),
                "ota_hmac_key" | "otaHmacKey" => p.ota_hmac_key = Some(json_val_str(raw, true)?),
                "dac_chime" | "dacChime" => p.dac_chime = Some(json_val_bool(raw)?),
                "local_only_chain" | "localOnlyChain" => {
                    p.local_only_chain = Some(json_val_bool(raw)?)
                }
                "night_clock" | "nightClock" => p.night_clock = Some(json_val_bool(raw)?),
                "st7789" | "st7789Display" => p.st7789 = Some(json_val_bool(raw)?),
                "ina_shunt_mohm" | "inaShuntMohm" => {
                    p.ina_shunt_mohm = Some(json_val_num::<u16>(raw)?.clamp(1, 5000))
                }
                _ => {}
            }
            Ok(())
        })?;
        Ok(p)
    }
}

#[derive(Clone, Copy, Default)]
pub struct PatchApplied {
    pub any: bool,
    pub wifi: bool,
    pub ip: bool,
    pub pool: bool,
}

pub enum WebAction {
    UpdateConfig(Box<ConfigPatch>),
    Preview(PreviewPatch),
    SetScreen(bool),
    Identify,
    CalibrateTouch,
    SyncQnh,
    ResetEnvExtremes,
    ResetStats,
    TestAlert,
    Reboot,
    FactoryReset,
}

static SSE_ACTIVE: AtomicU32 = AtomicU32::new(0);
static LAST_HTTP_SECS: AtomicU32 = AtomicU32::new(0);
static POOL_TEST_BUSY: AtomicBool = AtomicBool::new(false);
const MAX_SSE_CLIENTS: u32 = 3;

struct PoolTestGuard;
impl Drop for PoolTestGuard {
    fn drop(&mut self) {
        POOL_TEST_BUSY.store(false, Ordering::Release);
    }
}

use crate::SliceWriter;

pub fn last_http_activity_secs() -> u32 {
    LAST_HTTP_SECS.load(Ordering::Relaxed)
}

struct SseGuard;
impl Drop for SseGuard {
    fn drop(&mut self) {
        SSE_ACTIVE.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Default)]
pub struct PreviewPatch {
    pub brightness: Option<u8>,
    pub accent_rgb: Option<u32>,
    pub led_color: Option<u32>,
    pub led_brightness: Option<u8>,
    pub led_mode: Option<String<12>>,
}

fn parse_preview_patch(body: &str) -> Option<PreviewPatch> {
    if !body.trim_start().starts_with('{') {
        return None;
    }
    Some(PreviewPatch {
        brightness: crate::json_u32(body, &["brightness"]).map(|v| v.min(100) as u8),
        accent_rgb: crate::json_u32(body, &["accent_rgb"])
            .or_else(|| crate::json_str(body, &["accent"]).and_then(crate::parse_hex_rgb)),
        led_color: crate::json_u32(body, &["led_color", "ledColor"]).or_else(|| {
            crate::json_str(body, &["led_color", "ledColor"]).and_then(crate::parse_hex_rgb)
        }),
        led_brightness: crate::json_u32(body, &["led_brightness", "ledBrightness"])
            .map(|v| v.min(100) as u8),
        led_mode: crate::json_str(body, &["led_mode", "ledMode"]).map(crate::hstr),
    })
}

const INDEX_HTML_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/index.html.gz"));
const UPDATE_HTML_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/update.html.gz"));
const CITIES_JSON_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/cities.json.gz"));
const INDEX_ETAG: &str = env!("INDEX_ETAG");
const UPDATE_ETAG: &str = env!("UPDATE_ETAG");
const CITIES_ETAG: &str = env!("CITIES_ETAG");

fn append_identity_prefix(t: &WebTelemetry, out: &mut dyn Write) {
    let _ = out.write_str(concat!(
        "{\"version\":\"",
        env!("CARGO_PKG_VERSION"),
        "-rs\",\"boardModel\":\"ESP32-2432S028R\",\"hostname\":"
    ));
    let _ = write_json_str(out, &t.hostname);
}

pub fn format_probe_json(t: &WebTelemetry, out: &mut dyn Write) {
    append_identity_prefix(t, out);
    let _ = out.write_str(",\"ip\":");
    let _ = write_json_str(out, &t.ip_str);
    let _ = write!(
        out,
        ",\"rate_khs\":{:.1},\"shares_ok\":{},\"shares_rej\":{},\"best_diff\":{:.3},\"pool_connected\":{},\"uptime_s\":{},\"temp_c\":{:.1},\"wifi_rssi\":{},\"safe_mode\":{},\"auth_enabled\":{},\"hasDualOta\":{},\"ota_slot\":",
        t.total_khs,
        t.shares_ok,
        t.shares_rej,
        t.best_diff,
        t.pool_connected,
        t.uptime_secs,
        t.temp_c,
        t.wifi_rssi,
        t.safe_mode,
        t.auth_enabled,
        t.has_dual_ota
    );
    let _ = write_json_str(out, t.ota_slot);
    let _ = out.write_str(",\"coin\":");
    let _ = write_json_str(out, t.coin);
    let _ = out.write_str(",\"reset_reason\":");
    let _ = write_json_str(out, t.reset_reason);
    let _ = write!(
        out,
        ",\"mining_enabled\":{},\"has_env\":{}",
        t.mining_enabled, t.env.connected
    );
    if t.env.connected {
        let _ = write!(
            out,
            ",\"env_sensor\":\"{}\",\"env_temp_c\":{:.2}",
            t.env.sensor.as_str(),
            t.env.temp_c
        );
    }
    let _ = out.write_char('}');
}

pub fn format_status_json(t: &WebTelemetry, out: &mut dyn Write) {
    append_status_json(t, out);
}

fn append_status_json(t: &WebTelemetry, out: &mut dyn Write) {
    append_identity_prefix(t, out);
    let _ = out.write_str(",\"worker\":");
    let _ = write_json_str(out, &t.worker);
    let _ = out.write_str(",\"ip\":");
    let _ = write_json_str(out, &t.ip_str);
    let _ = write!(
        out,
        ",\"uptime_s\":{},\"rate_khs\":{:.1},\"rate_1m_khs\":{:.1},\"rate_15m_khs\":{:.1},\"rate_1h_khs\":{:.1},\"hw_khs\":{:.1},\"sw_khs\":{:.1},\"shares_ok\":{},\"shares_rej\":{},\"shares_stale\":{},\"session_best\":{:.3},\"best_diff\":{:.3},\"pool_diff\":{:.1},\"net_diff\":{:.0},\"blocks_found\":{},\"pool_ping_ms\":{},\"tts_secs\":{},\"jobs\":{},\"temp_c\":{:.1},\"thermal_throttle\":{},\"heap_free\":{},\"heap_min_free\":{},\"wifi_rssi\":{},\"failover_retry_s\":{},\"last_share_err\":",
        t.uptime_secs,
        t.total_khs,
        t.rate_1m_khs,
        t.rate_15m_khs,
        t.rate_1h_khs,
        t.hw_khs,
        t.sw_khs,
        t.shares_ok,
        t.shares_rej,
        t.shares_stale,
        t.session_best,
        t.best_diff,
        t.pool_diff,
        t.net_diff,
        t.blocks_found,
        t.pool_ping_ms,
        t.tts_secs,
        t.jobs_recv,
        t.temp_c,
        t.thermal_throttle,
        t.heap_free,
        t.heap_min_free,
        t.wifi_rssi,
        t.failover_retry_s
    );
    let _ = write_json_str(out, &t.last_share_err);
    let _ = out.write_str(",\"failover_reason\":");
    let _ = write_json_str(out, &t.failover_reason);
    let _ = out.write_str(",\"pool_host\":");
    let _ = write_json_str(out, &t.pool_host);
    let _ = write!(
        out,
        ",\"pool_port\":{},\"using_backup\":{},\"wifi_connected\":{},\"pool_connected\":{},\"brightness\":{},\"screen_on\":{},\"night_dimming\":{},\"flip_display\":{},\"invert_colors\":{},\"safe_mode\":{},\"auth_enabled\":{},\"hasDualOta\":{},\"ota_slot\":",
        t.pool_port,
        t.using_backup,
        t.wifi_connected,
        t.pool_connected,
        t.brightness,
        t.screen_on,
        t.night_dimming,
        t.flip_display,
        t.invert_colors,
        t.safe_mode,
        t.auth_enabled,
        t.has_dual_ota
    );
    let _ = write_json_str(out, t.ota_slot);
    let _ = out.write_str(",\"reset_reason\":");
    let _ = write_json_str(out, t.reset_reason);
    let _ = write!(
        out,
        ",\"block_height\":{},\"fast_fee_sat\":{},\"btc_price\":{},\"hw_false_hits\":{},\"pool_luck_pct\":{},\"currency\":",
        t.block_height, t.fast_fee_sat, t.btc_price, t.hw_false_hits, t.pool_luck_pct
    );
    let _ = write_json_str(out, &t.currency);
    let _ = out.write_str(",\"coin\":");
    let _ = write_json_str(out, t.coin);
    let _ = write!(
        out,
        ",\"accent\":\"#{:06x}\",\"mining_enabled\":{},\"mine_window_paused\":{},\"use_fahrenheit\":{},\"hw_stalls\":{},\"pool_reconnects\":{},\"wifi_reconnects\":{},\"last_job_age_s\":{},\"last_crash\":",
        t.accent_rgb & 0x00FF_FFFF,
        t.mining_enabled,
        t.mine_window_paused,
        t.use_fahrenheit,
        t.hw_stalls,
        t.pool_reconnects,
        t.wifi_reconnects,
        t.last_job_age_s
    );
    let _ = write_json_str(out, &t.last_crash);
    if t.env.connected {
        let _ = out.write_str(",\"env\":");
        crate::env::write_env_json(out, &t.env);
    }
    if t.env.has_power {
        let eff = if t.env.power_w > 0.05 {
            t.rate_1m_khs / t.env.power_w
        } else {
            0.0
        };
        let chip = if t.env.power_is_226 { "INA226" } else { "INA219" };
        let _ = write!(
            out,
            ",\"pwr\":{{\"connected\":true,\"chip\":\"{}\",\"v\":{:.2},\"ma\":{:.1},\"w\":{:.2},\"eff\":{:.1}}}",
            chip, t.env.bus_v, t.env.current_ma, t.env.power_w, eff
        );
    }
    let _ = out.write_char('}');
}

pub fn format_history_json(h: &HistorySnapshot, uptime_s: u32, out: &mut dyn Write) {
    let cnt = (h.count as usize).min(60);
    let _ = write!(out, "{{\"uptime_s\":{},\"rate_1m\":[", uptime_s);
    for (i, &r) in h.rate_1m.iter().take(cnt).enumerate() {
        if i > 0 {
            let _ = out.write_char(',');
        }
        let _ = write!(out, "{}", r);
    }
    let _ = out.write_str("],\"temp_1m\":[");
    for (i, &t) in h.temp_1m.iter().take(cnt).enumerate() {
        if i > 0 {
            let _ = out.write_char(',');
        }
        let _ = write!(out, "{}", t);
    }
    let _ = out.write_str("],\"shares\":[");
    let ncnt = (h.notable_len as usize).min(h.notable.len());
    for (i, sh) in h.notable.iter().take(ncnt).enumerate() {
        if i > 0 {
            let _ = out.write_char(',');
        }
        let _ = write!(
            out,
            "{{\"up\":{},\"diff\":{:.3},\"ok\":{}}}",
            sh.uptime_s, sh.diff, sh.accepted
        );
    }
    let _ = out.write_str("]}");
}

pub fn format_config_json(cfg: &MinerConfig, out: &mut dyn Write) {
    let _ = cfg.write_json(true, out);
}

#[allow(clippy::too_many_arguments)]
fn apply_pool_patch(
    host: &mut String<64>,
    port: &mut u16,
    wallet: &mut String<96>,
    worker: &mut String<24>,
    pw: &mut String<32>,
    suggest_diff: &mut u32,
    extranonce_sub: &mut bool,
    p_host: &Option<String<64>>,
    p_port: Option<u16>,
    p_combined: &Option<String<128>>,
    p_wallet: &Option<String<96>>,
    p_worker: &Option<String<24>>,
    p_pw: &Option<String<32>>,
    p_suggest_diff: Option<u32>,
    p_extranonce_sub: Option<bool>,
) -> bool {
    let mut changed = false;
    if let Some(v) = p_host {
        changed |= set_str_bounded(host, v.trim());
    }
    if let Some(v) = p_port
        && *port != v
    {
        *port = v;
        changed = true;
    }
    if let Some(v) = p_combined {
        changed |= crate::config::split_user_worker(wallet, worker, v);
    }
    if let Some(v) = p_wallet {
        changed |= set_str_bounded(wallet, v);
    }
    if let Some(v) = p_worker {
        changed |= set_str_bounded(worker, v);
    }
    if let Some(v) = p_pw
        && v.as_str() != "********"
    {
        changed |= set_str_bounded(pw, v);
    }
    if let Some(v) = p_suggest_diff {
        if *suggest_diff != v {
            *suggest_diff = v;
            changed = true;
        }
    }
    if let Some(v) = p_extranonce_sub {
        if *extranonce_sub != v {
            *extranonce_sub = v;
            changed = true;
        }
    }
    changed
}

pub fn validate_config_patch(patch: &ConfigPatch, cur: &MinerConfig) -> Result<(), &'static str> {
    for (port, label) in [
        (patch.pool_port, "pool_port must be 1..=65535"),
        (patch.backup_pool_port, "backup_pool_port must be 1..=65535"),
        (patch.mqtt_port, "mqtt_port must be 1..=65535"),
    ] {
        if port == Some(0) {
            return Err(label);
        }
    }

    let next_auth = patch.auth_enabled.unwrap_or(cur.auth_enabled);
    if next_auth {
        let next_pass = match patch.auth_pass.as_deref() {
            Some("********") | None => cur.auth_pass.as_str(),
            Some(p) => p,
        };
        if next_pass.trim().is_empty() {
            return Err("auth_enabled requires a non-empty auth_pass");
        }
    }

    for (val, is_mask) in [
        (&patch.static_ip, false),
        (&patch.static_gw, false),
        (&patch.static_dns, false),
        (&patch.static_mask, true),
    ] {
        if let Some(v) = val {
            let t = v.trim();
            if !t.is_empty() {
                if is_mask {
                    if crate::mask_to_prefix(t).is_none() {
                        return Err("invalid static_mask (use e.g. 255.255.255.0 or /24)");
                    }
                } else if !crate::is_valid_ipv4(t) {
                    return Err("invalid static IPv4 address");
                }
            }
        }
    }

    let eff_ip = patch.static_ip.as_deref().unwrap_or(cur.static_ip.as_str()).trim();
    let eff_gw = patch.static_gw.as_deref().unwrap_or(cur.static_gw.as_str()).trim();
    let eff_mk = patch.static_mask.as_deref().unwrap_or(cur.static_mask.as_str()).trim();
    let eff_dns = patch.static_dns.as_deref().unwrap_or(cur.static_dns.as_str()).trim();
    if !eff_dns.is_empty() && (eff_dns == "0.0.0.0" || eff_dns.starts_with("127.")) {
        return Err("invalid static_dns address");
    }
    if let Some(ref pw) = patch.wifi_pw
        && pw.as_str() != "********"
        && !crate::config::is_valid_wifi_pw(pw)
    {
        return Err("wifi_pw must be empty (open) or 8..=64 chars");
    }
    if !eff_ip.is_empty() {
        if eff_ip == "0.0.0.0" || eff_ip.starts_with("127.") {
            return Err("invalid static_ip host address");
        }
        if eff_gw.is_empty() || eff_gw == "0.0.0.0" || eff_gw.starts_with("127.") {
            return Err("static_gw required when static_ip is set");
        }
        if eff_mk.is_empty()
            || crate::mask_to_prefix(eff_mk).is_none_or(|p| p == 0 || p > 30)
        {
            return Err("static_mask must be /1../30 when static_ip is set");
        }
    }
    if let Some(ref u) = patch.chain_api_url {
        let t = u.trim();
        if !t.is_empty() && !crate::https::parse_http_url(t).is_ok_and(|p| !p.is_tls) {
            return Err("chain_api_url must be a valid http:// URL or empty");
        }
    }
    if let Some(ref u) = patch.alert_url {
        let t = u.trim();
        if !t.is_empty() && crate::https::parse_http_url(t).is_err() {
            return Err("alert_url must be a valid http:// or https:// URL");
        }
    }
    let eff_ns = patch.night_start_mins.unwrap_or(cur.night_start_mins);
    let eff_ne = patch.night_end_mins.unwrap_or(cur.night_end_mins);
    let ns_set = (0..1440).contains(&eff_ns);
    let ne_set = (0..1440).contains(&eff_ne);
    if ns_set != ne_set {
        return Err("set both night_start and night_end (or clear both for solar)");
    }
    if ns_set && eff_ns == eff_ne {
        return Err("night_start and night_end must differ");
    }
    let eff_ms = patch.mine_start_mins.unwrap_or(cur.mine_start_mins);
    let eff_me = patch.mine_end_mins.unwrap_or(cur.mine_end_mins);
    let ms_set = (0..1440).contains(&eff_ms);
    let me_set = (0..1440).contains(&eff_me);
    if ms_set != me_set {
        return Err("set both mine_start and mine_end (or clear both for 24/7)");
    }
    if ms_set && eff_ms == eff_me {
        return Err("mine_start and mine_end must differ");
    }
    if let Some(ref h) = patch.ntp_host {
        let t = h.trim();
        if !t.is_empty() && t.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
            return Err("invalid ntp_host (must be printable ASCII hostname/IP)");
        }
    }
    Ok(())
}

fn patch_changes_network(patch: &ConfigPatch, cur: &MinerConfig) -> bool {
    let ip_diff = |opt: &Option<String<16>>, cur_s: &str| {
        opt.as_ref().is_some_and(|v| v.trim() != cur_s)
    };
    patch.ssid.as_ref().is_some_and(|v| v.as_str() != cur.ssid.as_str())
        || patch
            .wifi_pw
            .as_ref()
            .is_some_and(|v| v.as_str() != "********" && v.as_str() != cur.wifi_pw.as_str())
        || ip_diff(&patch.static_ip, cur.static_ip.as_str())
        || ip_diff(&patch.static_gw, cur.static_gw.as_str())
        || ip_diff(&patch.static_mask, cur.static_mask.as_str())
        || ip_diff(&patch.static_dns, cur.static_dns.as_str())
}

/// Apply `patch` to `cfg`, returning granular change flags (`any` prevents no-op flash writes).
pub fn apply_config_patch(cfg: &mut MinerConfig, patch: &ConfigPatch) -> PatchApplied {
    let mut res = PatchApplied::default();
    let set_u8 = |dst: &mut u8, val: u8, any: &mut bool| {
        if *dst != val {
            *dst = val;
            *any = true;
        }
    };
    let set_bool = |dst: &mut bool, val: bool, any: &mut bool| {
        if *dst != val {
            *dst = val;
            *any = true;
        }
    };

    if let Some(ref v) = patch.ssid
        && set_str_bounded(&mut cfg.ssid, v)
    {
        res.wifi = true;
        res.any = true;
    }
    if let Some(ref v) = patch.wifi_pw
        && v.as_str() != "********"
        && set_str_bounded(&mut cfg.wifi_pw, v)
    {
        res.wifi = true;
        res.any = true;
    }
    res.pool |= apply_pool_patch(
        &mut cfg.pool_host,
        &mut cfg.pool_port,
        &mut cfg.wallet,
        &mut cfg.worker,
        &mut cfg.pool_pw,
        &mut cfg.pool_suggest_diff,
        &mut cfg.pool_extranonce_sub,
        &patch.pool_host,
        patch.pool_port,
        &patch.stratum_user,
        &patch.wallet,
        &patch.worker,
        &patch.pool_pw,
        patch.pool_suggest_diff,
        patch.pool_extranonce_sub,
    );
    res.pool |= apply_pool_patch(
        &mut cfg.backup_pool_host,
        &mut cfg.backup_pool_port,
        &mut cfg.backup_wallet,
        &mut cfg.backup_worker,
        &mut cfg.backup_pool_pw,
        &mut cfg.backup_suggest_diff,
        &mut cfg.backup_extranonce_sub,
        &patch.backup_pool_host,
        patch.backup_pool_port,
        &patch.fallback_stratum_user,
        &patch.backup_wallet,
        &patch.backup_worker,
        &patch.backup_pool_pw,
        patch.backup_suggest_diff,
        patch.backup_extranonce_sub,
    );
    res.any |= res.pool;

    if let Some(v) = patch.tz_offset_mins {
        let clamped = v.clamp(-720, 840);
        if cfg.tz_offset_mins != clamped {
            cfg.tz_offset_mins = clamped;
            res.any = true;
        }
    }
    if let Some(v) = patch.screen_timeout_mins {
        set_u8(&mut cfg.screen_timeout_mins, v, &mut res.any);
    }
    if let Some(v) = patch.led_enabled {
        set_bool(&mut cfg.led_enabled, v, &mut res.any);
        if patch.led_mode.is_none() {
            if !v && cfg.led_mode.as_str() != "off" {
                res.any |= cfg.set_led_mode("off");
            } else if v && cfg.led_mode.as_str() == "off" {
                res.any |= cfg.set_led_mode("status");
            }
        }
    }
    if let Some(ref v) = patch.mqtt_host {
        res.any |= set_str_bounded(&mut cfg.mqtt_host, v.trim());
    }
    if let Some(v) = patch.mqtt_port
        && cfg.mqtt_port != v
    {
        cfg.mqtt_port = v;
        res.any = true;
    }
    if let Some(ref v) = patch.mqtt_topic {
        let clean = MinerConfig::sanitize_mqtt_topic(v);
        res.any |= set_str_bounded(&mut cfg.mqtt_topic, &clean);
    }
    if let Some(ref v) = patch.currency {
        let prev = cfg.currency.clone();
        if cfg.set_currency(v) && cfg.currency != prev {
            res.any = true;
        }
    }
    if let Some(v) = patch.accent_rgb {
        let c = v & 0x00FF_FFFF;
        if cfg.accent_rgb != c {
            cfg.accent_rgb = c;
            res.any = true;
        }
    } else if let Some(ref s) = patch.accent {
        res.any |= cfg.set_accent_hex(s);
    }
    if let Some(v) = patch.auto_brightness {
        set_bool(&mut cfg.auto_brightness, v, &mut res.any);
    }
    if let Some(v) = patch.brightness {
        set_u8(&mut cfg.brightness, v.clamp(1, 100), &mut res.any);
    }
    if let Some(ref v) = patch.coin {
        let prev = cfg.coin.clone();
        if cfg.set_coin(v) && cfg.coin != prev {
            res.any = true;
        }
    }
    if let Some(v) = patch.flip_display {
        set_bool(&mut cfg.flip_display, v, &mut res.any);
    }
    if let Some(v) = patch.invert_colors {
        set_bool(&mut cfg.invert_colors, v, &mut res.any);
    }
    if let Some(ref c) = patch.city
        && cfg.set_city(c, patch.tz_offset_mins.is_none())
    {
        res.any = true;
    }
    if let Some(ref v) = patch.timezone {
        res.any |= cfg.set_tz(v, patch.tz_offset_mins.is_none());
    }
    if patch.night_dim.is_some() || patch.night_brightness.is_some() || patch.night_fade_mins.is_some() {
        res.any |= cfg.set_night(
            patch.night_dim.unwrap_or(cfg.night_dim),
            patch.night_brightness,
            patch.night_fade_mins,
        );
    }
    if let Some(v) = patch.latitude
        && v.is_finite()
    {
        let c = v.clamp(-90.0, 90.0);
        if cfg.latitude != c {
            cfg.latitude = c;
            res.any = true;
        }
    }
    if let Some(v) = patch.longitude
        && v.is_finite()
    {
        let c = v.clamp(-180.0, 180.0);
        if cfg.longitude != c {
            cfg.longitude = c;
            res.any = true;
        }
    }
    if let Some(ref v) = patch.hostname {
        let clean = MinerConfig::sanitize_hostname(v);
        res.any |= set_str_bounded(&mut cfg.hostname, &clean);
    }
    if let Some(v) = patch.mqtt_enabled {
        set_bool(&mut cfg.mqtt_enabled, v, &mut res.any);
    }
    if let Some(ref v) = patch.mqtt_user {
        res.any |= set_str_bounded(&mut cfg.mqtt_user, v);
    }
    if let Some(ref v) = patch.mqtt_pass
        && v.as_str() != "********"
    {
        res.any |= set_str_bounded(&mut cfg.mqtt_pass, v);
    }
    if let Some(ref v) = patch.led_mode {
        let prev = cfg.led_mode.clone();
        let prev_en = cfg.led_enabled;
        if cfg.set_led_mode(v) && (cfg.led_mode != prev || cfg.led_enabled != prev_en) {
            res.any = true;
        }
    }
    if let Some(v) = patch.led_color {
        let c = v & 0x00FF_FFFF;
        if cfg.led_color != c {
            cfg.led_color = c;
            res.any = true;
        }
    }
    if let Some(v) = patch.led_brightness {
        set_u8(&mut cfg.led_brightness, v.clamp(1, 100), &mut res.any);
    }
    if let Some(v) = patch.led_screen_off {
        set_bool(&mut cfg.led_screen_off, v, &mut res.any);
    }
    if let Some(v) = patch.temp_limit {
        res.any |= cfg.set_temp_limit(v);
    }
    if let Some(cal) = patch.touch_cal
        && cal[0].abs_diff(cal[1]) >= 100
        && cal[2].abs_diff(cal[3]) >= 100
        && cal.iter().all(|&v| v <= 4095)
        && cfg.touch_cal != cal
    {
        cfg.touch_cal = cal;
        res.any = true;
    }
    if let Some(v) = patch.temp_offset {
        res.any |= cfg.set_temp_offset(v);
    }
    if let Some(ref v) = patch.static_ip
        && set_str_bounded(&mut cfg.static_ip, v.trim())
    {
        res.ip = true;
        res.any = true;
    }
    if let Some(ref v) = patch.static_gw
        && set_str_bounded(&mut cfg.static_gw, v.trim())
    {
        res.ip = true;
        res.any = true;
    }
    if let Some(ref v) = patch.static_mask
        && set_str_bounded(&mut cfg.static_mask, v.trim())
    {
        res.ip = true;
        res.any = true;
    }
    if let Some(ref v) = patch.static_dns
        && set_str_bounded(&mut cfg.static_dns, v.trim())
    {
        res.ip = true;
        res.any = true;
    }
    if let Some(v) = patch.auth_enabled {
        set_bool(&mut cfg.auth_enabled, v, &mut res.any);
    }
    if let Some(ref v) = patch.auth_pass
        && v.as_str() != "********"
    {
        res.any |= set_str_bounded(&mut cfg.auth_pass, v.trim());
    }
    if let Some(v) = patch.env_temp_offset
        && v.is_finite()
    {
        let c = v.clamp(-20.0, 20.0);
        if (cfg.env_temp_offset - c).abs() > 0.001 {
            cfg.env_temp_offset = c;
            res.any = true;
        }
    }
    if let Some(v) = patch.env_idle_offset
        && v.is_finite()
    {
        let c = v.clamp(-20.0, 20.0);
        if (cfg.env_idle_offset - c).abs() > 0.001 {
            cfg.env_idle_offset = c;
            res.any = true;
        }
    }
    if let Some(v) = patch.env_temp_limit
        && v.is_finite()
    {
        let c = if v < 15.0 { 0.0 } else { v.clamp(15.0, 50.0) };
        if (cfg.env_temp_limit - c).abs() > 0.05 {
            cfg.env_temp_limit = c;
            res.any = true;
        }
    }
    if let Some(v) = patch.qnh_hpa
        && v.is_finite()
    {
        let c = v.clamp(850.0, 1100.0);
        if (cfg.qnh_hpa - c).abs() > 0.005 {
            cfg.qnh_hpa = c;
            res.any = true;
        }
    }
    if let Some(v) = patch.auto_qnh {
        set_bool(&mut cfg.auto_qnh, v, &mut res.any);
    }
    if let Some(v) = patch.use_fahrenheit {
        set_bool(&mut cfg.use_fahrenheit, v, &mut res.any);
    }
    if let Some(v) = patch.mining_enabled {
        set_bool(&mut cfg.mining_enabled, v, &mut res.any);
    }
    if let Some(v) = patch.env_auto_cycle {
        set_bool(&mut cfg.env_auto_cycle, v, &mut res.any);
    }
    if let Some(v) = patch.env_cycle_secs {
        let c = v.clamp(3, 300);
        if cfg.env_cycle_secs != c {
            cfg.env_cycle_secs = c;
            res.any = true;
        }
    }
    if let Some(ref v) = patch.chain_api_url {
        res.any |= set_str_bounded(&mut cfg.chain_api_url, v.trim().trim_end_matches('/'));
    }
    if let Some(ref v) = patch.alert_url {
        res.any |= set_str_bounded(&mut cfg.alert_url, v.trim());
    }
    if let Some(v) = patch.night_start_mins {
        let c = if (0..1440).contains(&v) { v } else { -1 };
        if cfg.night_start_mins != c {
            cfg.night_start_mins = c;
            res.any = true;
        }
    }
    if let Some(v) = patch.night_end_mins {
        let c = if (0..1440).contains(&v) { v } else { -1 };
        if cfg.night_end_mins != c {
            cfg.night_end_mins = c;
            res.any = true;
        }
    }
    if let Some(v) = patch.ota_require_sha256 {
        set_bool(&mut cfg.ota_require_sha256, v, &mut res.any);
    }
    if let Some(v) = patch.mine_start_mins {
        let c = if (0..1440).contains(&v) { v } else { -1 };
        if cfg.mine_start_mins != c {
            cfg.mine_start_mins = c;
            res.any = true;
        }
    }
    if let Some(v) = patch.mine_end_mins {
        let c = if (0..1440).contains(&v) { v } else { -1 };
        if cfg.mine_end_mins != c {
            cfg.mine_end_mins = c;
            res.any = true;
        }
    }
    if let Some(ref v) = patch.ntp_host {
        res.any |= set_str_bounded(&mut cfg.ntp_host, v.trim());
    }
    if let Some(ref v) = patch.ota_hmac_key
        && v.as_str() != "********"
    {
        res.any |= set_str_bounded(&mut cfg.ota_hmac_key, v.trim());
    }
    if let Some(v) = patch.dac_chime {
        set_bool(&mut cfg.dac_chime, v, &mut res.any);
    }
    if let Some(v) = patch.local_only_chain {
        set_bool(&mut cfg.local_only_chain, v, &mut res.any);
    }
    if let Some(v) = patch.night_clock {
        set_bool(&mut cfg.night_clock, v, &mut res.any);
    }
    if let Some(v) = patch.st7789 {
        set_bool(&mut cfg.st7789, v, &mut res.any);
    }
    if let Some(v) = patch.ina_shunt_mohm {
        let clamped = v.clamp(1, 5000);
        if cfg.ina_shunt_mohm != clamped {
            cfg.ina_shunt_mohm = clamped;
            res.any = true;
        }
    }

    res
}

fn prepare_config_patch<C: Fn() -> MinerConfig>(
    req_buf: &[u8],
    body_start: usize,
    total: usize,
    cl_opt: Option<usize>,
    get_cfg: &C,
) -> Result<(Box<ConfigPatch>, bool), (bool, &'static str)> {
    let body = extract_body_or_err(req_buf, body_start, total, cl_opt)?;
    let patch = ConfigPatch::from_json(body).map_err(|e| (false, e))?;
    let cur_cfg = get_cfg();
    if let Err(msg) = validate_config_patch(&patch, &cur_cfg) {
        return Err((false, msg));
    }
    let net_chg = patch_changes_network(&patch, &cur_cfg);
    Ok((patch, net_chg))
}

fn extract_body_or_err(
    req_buf: &[u8],
    body_start: usize,
    total: usize,
    cl_opt: Option<usize>,
) -> Result<&str, (bool, &'static str)> {
    extract_req_body(req_buf, body_start, total, cl_opt).map_err(|trunc| {
        if trunc {
            (true, "body truncated or oversized")
        } else {
            (false, "missing body")
        }
    })
}

fn extract_req_body(
    req_buf: &[u8],
    body_start: usize,
    total: usize,
    cl_opt: Option<usize>,
) -> Result<&str, bool> {
    if body_start > total {
        return Err(false);
    }
    let body_end = match cl_opt {
        Some(cl) => {
            let end = body_start.saturating_add(cl);
            if total < end {
                return Err(true); // Truncated / 413
            }
            end
        }
        None => total,
    };
    core::str::from_utf8(&req_buf[body_start..body_end]).map_err(|_| false)
}

fn format_metrics_prom(t: &WebTelemetry, out: &mut dyn Write) {
    let _ = write!(
        out,
        "# TYPE cyd_hashrate_khs gauge\ncyd_hashrate_khs {:.1}\ncyd_hashrate_1m_khs {:.1}\ncyd_hashrate_15m_khs {:.1}\ncyd_hashrate_1h_khs {:.1}\n\
         # TYPE cyd_shares_total counter\ncyd_shares_total{{result=\"accepted\"}} {}\ncyd_shares_total{{result=\"rejected\"}} {}\ncyd_shares_total{{result=\"stale\"}} {}\n\
         # TYPE cyd_best_diff gauge\ncyd_best_diff {:.3}\ncyd_pool_diff {:.1}\ncyd_pool_ping_ms {}\ncyd_tts_seconds {}\ncyd_pool_luck_pct {}\n\
         # TYPE cyd_temp_celsius gauge\ncyd_temp_celsius {:.1}\ncyd_thermal_throttle {}\ncyd_hw_false_hits {}\ncyd_hw_stalls {}\ncyd_mining_enabled {}\n\
         # TYPE cyd_heap_free_bytes gauge\ncyd_heap_free_bytes {}\ncyd_heap_min_free_bytes {}\n\
         # TYPE cyd_wifi_rssi_dbm gauge\ncyd_wifi_rssi_dbm {}\ncyd_pool_connected {}\ncyd_pool_reconnects {}\ncyd_wifi_reconnects {}\ncyd_last_job_age_s {}\n\
         # TYPE cyd_blocks_found counter\ncyd_blocks_found {}\ncyd_uptime_seconds {}\n",
        t.total_khs,
        t.rate_1m_khs,
        t.rate_15m_khs,
        t.rate_1h_khs,
        t.shares_ok,
        t.shares_rej,
        t.shares_stale,
        t.best_diff,
        t.pool_diff,
        t.pool_ping_ms,
        t.tts_secs,
        t.pool_luck_pct,
        t.temp_c,
        u8::from(t.thermal_throttle),
        t.hw_false_hits,
        t.hw_stalls,
        u8::from(t.mining_enabled),
        t.heap_free,
        t.heap_min_free,
        t.wifi_rssi,
        u8::from(t.pool_connected),
        t.pool_reconnects,
        t.wifi_reconnects,
        t.last_job_age_s,
        t.blocks_found,
        t.uptime_secs
    );
    if t.env.connected {
        if t.env.sensor.has_temp() {
            let _ = write!(
                out,
                "# TYPE cyd_env_temp_c gauge\ncyd_env_temp_c {:.2}\n",
                t.env.temp_c
            );
        }
        if t.env.sensor.has_pressure() {
            let _ = write!(
                out,
                "# TYPE cyd_env_pressure_hpa gauge\ncyd_env_pressure_hpa {:.2}\n\
                 # TYPE cyd_env_pressure_delta_3h_hpa gauge\ncyd_env_pressure_delta_3h_hpa {:.2}\n\
                 # TYPE cyd_env_qnh_hpa gauge\ncyd_env_qnh_hpa {:.2}\n\
                 # TYPE cyd_env_altitude_m gauge\ncyd_env_altitude_m {:.1}\n",
                t.env.pressure_hpa,
                t.env.pressure_delta_3h,
                t.env.qnh_hpa,
                t.env.altitude_m
            );
        }
        if t.env.sensor.has_humidity() {
            let _ = write!(
                out,
                "# TYPE cyd_env_humidity_pct gauge\ncyd_env_humidity_pct {:.1}\n\
                 # TYPE cyd_env_abs_humidity_gm3 gauge\ncyd_env_abs_humidity_gm3 {:.1}\n\
                 # TYPE cyd_env_dew_point_c gauge\ncyd_env_dew_point_c {:.1}\n",
                t.env.humidity_pct, t.env.abs_humidity_gm3, t.env.dew_point_c
            );
        }
        if t.env.sensor.has_gas() {
            let _ = write!(
                out,
                "# TYPE cyd_env_gas_kohm gauge\ncyd_env_gas_kohm {:.1}\n\
                 # TYPE cyd_env_iaq gauge\ncyd_env_iaq {}\n",
                t.env.gas_kohm, t.env.iaq_score
            );
        }
        if t.env.sensor.has_co2() {
            let _ = write!(
                out,
                "# TYPE cyd_env_co2_ppm gauge\ncyd_env_co2_ppm {}\n",
                t.env.co2_ppm
            );
        }
        if t.env.has_lux {
            let _ = write!(
                out,
                "# TYPE cyd_env_lux gauge\ncyd_env_lux {:.1}\n",
                t.env.lux
            );
        }
        if t.env.has_power {
            let eff = if t.env.power_w > 0.05 {
                t.rate_1m_khs / t.env.power_w
            } else {
                0.0
            };
            let _ = write!(
                out,
                "# TYPE cyd_power_volts gauge\ncyd_power_volts {:.2}\n\
                 # TYPE cyd_power_milliamps gauge\ncyd_power_milliamps {:.1}\n\
                 # TYPE cyd_power_watts gauge\ncyd_power_watts {:.2}\n\
                 # TYPE cyd_efficiency_khs_per_watt gauge\ncyd_efficiency_khs_per_watt {:.1}\n",
                t.env.bus_v, t.env.current_ma, t.env.power_w, eff
            );
        }
    }
}

#[inline(never)]
fn build_env_buf<F: Fn() -> WebTelemetry>(get_tel: &F, buf: &mut [u8]) -> usize {
    let tel = get_tel();
    let mut f = SliceWriter::new(buf);
    crate::env::write_env_json(&mut f, &tel.env);
    f.len
}

#[inline(never)]
fn build_env_history_buf<E: Fn() -> crate::env::EnvHistory>(get_eh: &E, buf: &mut [u8]) -> usize {
    let eh = get_eh();
    let mut f = SliceWriter::new(buf);
    crate::env::write_env_history_json(&mut f, &eh);
    f.len
}

/// Wotcha `ambient_manager.js`-compatible `/api/sensor` & `/api/temp` JSON (only served when a sensor is attached).
#[inline(never)]
fn build_ambient_sensor_buf<F: Fn() -> WebTelemetry>(get_tel: &F, buf: &mut [u8]) -> Option<usize> {
    let tel = get_tel();
    if !tel.env.connected {
        return None;
    }
    let e = &tel.env;
    let mut f = SliceWriter::new(buf);
    let _ = f.write_str("{\"device_id\":");
    let _ = write_json_str(&mut f, &tel.mac_id);
    let _ = f.write_str(",\"name\":");
    let _ = write_json_str(&mut f, &tel.hostname);
    let _ = write!(
        f,
        ",\"location\":\"Mining Rig Area\",\"sensor_type\":\"{}\",\"connected\":true,\"temp_c\":{:.2},\"pressure_hpa\":{:.2},\"altitude_m\":{:.1},\"qnh_hpa\":{:.2},\"qnh_synced\":{}",
        e.sensor.as_str(),
        e.temp_c,
        e.pressure_hpa,
        e.altitude_m,
        e.qnh_hpa,
        e.qnh_synced
    );
    if e.sensor.has_humidity() {
        let _ = write!(
            f,
            ",\"humidity\":{:.1},\"dew_point_c\":{:.1}",
            e.humidity_pct, e.dew_point_c
        );
    }
    if e.sensor.has_gas() {
        let _ = write!(
            f,
            ",\"gas_kohm\":{:.1},\"iaq\":{}",
            e.gas_kohm, e.iaq_score
        );
    }
    let _ = f.write_char('}');
    Some(f.len)
}

#[inline(never)]
fn build_diag_buf<F: Fn() -> WebTelemetry>(
    get_tel: &F,
    i2c_addrs: &([u8; 16], u8),
    buf: &mut [u8],
) -> usize {
    let tel = get_tel();
    let mut f = SliceWriter::new(buf);
    let _ = write!(
        f,
        "{{\"hw_loop_tier\":{},\"hw_loop_name\":",
        tel.hw_loop_tier
    );
    let _ = write_json_str(&mut f, tel.hw_loop_name);
    let _ = write!(
        f,
        ",\"hw_false_hits\":{},\"hw_stalls\":{},\"ldr_raw\":{},\"heap_free\":{},\"heap_min_free\":{},\"uptime_s\":{},\"reset_reason\":",
        tel.hw_false_hits,
        tel.hw_stalls,
        tel.ldr_raw,
        tel.heap_free,
        tel.heap_min_free,
        tel.uptime_secs
    );
    let _ = write_json_str(&mut f, tel.reset_reason);
    let _ = f.write_str(",\"last_crash\":");
    let _ = write_json_str(&mut f, &tel.last_crash);
    let _ = write!(
        f,
        ",\"sd_present\":{},\"sd_rows\":{},\"sd_bytes\":{},\"env_sensor\":\"{}\",\"env_addr\":{},\"env_sda\":{},\"env_scl\":{},\"i2c_addrs\":[",
        crate::sdlog::SD_PRESENT.load(Ordering::Relaxed),
        crate::sdlog::SD_ROWS_WRITTEN.load(Ordering::Relaxed),
        crate::sdlog::SD_FILE_BYTES.load(Ordering::Relaxed),
        tel.env.sensor.as_str(),
        tel.env.i2c_addr,
        tel.env.sda_pin,
        tel.env.scl_pin
    );
    let n_addrs = (i2c_addrs.1 as usize).min(i2c_addrs.0.len());
    for (i, &addr) in i2c_addrs.0.iter().take(n_addrs).enumerate() {
        if i > 0 {
            let _ = f.write_char(',');
        }
        let _ = write!(f, "\"0x{:02x}\"", addr);
    }
    let _ = f.write_str("]}");
    f.len
}

#[inline(never)]
fn build_probe_buf<F: Fn() -> WebTelemetry>(get_tel: &F, buf: &mut [u8]) -> usize {
    let tel = get_tel();
    let mut f = SliceWriter::new(buf);
    format_probe_json(&tel, &mut f);
    f.len
}

#[inline(never)]
fn build_status_buf<F: Fn() -> WebTelemetry>(get_tel: &F, buf: &mut [u8]) -> Option<usize> {
    let tel = get_tel();
    let mut f = SliceWriter::new(buf);
    format_status_json(&tel, &mut f);
    (!f.overflowed).then_some(f.len)
}

#[inline(never)]
fn build_config_buf<C: Fn() -> MinerConfig>(get_cfg: &C, buf: &mut [u8]) -> Option<usize> {
    let cfg = get_cfg();
    let mut f = SliceWriter::new(buf);
    format_config_json(&cfg, &mut f);
    (!f.overflowed).then_some(f.len)
}

#[inline(never)]
fn build_metrics_buf<F: Fn() -> WebTelemetry>(get_tel: &F, buf: &mut [u8]) -> Option<usize> {
    let tel = get_tel();
    let mut f = SliceWriter::new(buf);
    format_metrics_prom(&tel, &mut f);
    (!f.overflowed).then_some(f.len)
}

#[inline(never)]
fn build_history_buf<M: Fn() -> HistorySnapshot>(get_hist: &M, buf: &mut [u8]) -> Option<usize> {
    let h = get_hist();
    let mut f = SliceWriter::new(buf);
    format_history_json(&h, Instant::now().as_secs() as u32, &mut f);
    (!f.overflowed).then_some(f.len)
}

#[inline(never)]
fn copy_str_buf<S: Fn() -> String<512>>(get_s: &S, buf: &mut [u8]) -> usize {
    let s = get_s();
    let mut f = SliceWriter::new(buf);
    let _ = f.write_str(s.as_str());
    f.len
}

struct PoolProbeRes {
    latency_ms: u64,
    stratum_ok: bool,
    auth_ok: bool,
    got_auth_reply: bool,
    en2_size: u8,
}

/// Parse a single newline-delimited Stratum probe reply line for `id == 1` (subscribe) or `id == 2` (authorize).
fn apply_probe_reply_line(line: &str, res: &mut PoolProbeRes) {
    let l = line.trim_ascii();
    if l.is_empty() || !l.starts_with('{') {
        return;
    }
    let Some(id) = crate::json_u32(l, &["id"]) else {
        return;
    };
    if id == 1 {
        let mut ok = false;
        let mut en2 = 0u8;
        let _ = crate::walk_json_object(l, |k, raw| {
            if k == "result" && raw != "null" && raw != "false" {
                ok = true;
                if let Some(inner) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
                    && let Some((_, last)) = inner.rsplit_once(',')
                    && let Ok(sz) = last.trim_ascii().parse::<u8>()
                {
                    en2 = sz;
                }
            }
            Ok(())
        });
        if ok {
            res.stratum_ok = true;
            if en2 > 0 {
                res.en2_size = en2;
            }
        }
    } else if id == 2 {
        res.got_auth_reply = true;
        res.auth_ok = crate::json_bool(l, &["result"]).unwrap_or(false);
    }
}

struct PoolTestReq {
    host: String<64>,
    port: u16,
    user: String<128>,
    pass: String<32>,
}

#[inline(never)]
fn parse_pool_test_body<C: Fn() -> MinerConfig>(
    req_buf: &[u8],
    body_start: usize,
    total: usize,
    cl_opt: Option<usize>,
    get_cfg: &C,
) -> Result<Box<PoolTestReq>, (bool, &'static str)> {
    let body = extract_body_or_err(req_buf, body_start, total, cl_opt)?;
    let h_raw = crate::json_str(body, &["host"]).ok_or((false, "invalid json"))?;
    let mut h_bytes = [0u8; 64];
    let h_len = crate::unescape_json_bytes(h_raw, &mut h_bytes, true)
        .map_err(|_| (false, "valid host and port required"))?;
    let h = core::str::from_utf8(&h_bytes[..h_len])
        .map_err(|_| (false, "valid host and port required"))?
        .trim_ascii();
    let p = crate::json_u32(body, &["port"]).unwrap_or(0);
    let mut host: String<64> = String::new();
    if p == 0 || p > 65535 || h.is_empty() || host.push_str(h).is_err() {
        return Err((false, "valid host and port required"));
    }
    let mut user: String<128> = String::new();
    if let Some(u_raw) = crate::json_str(body, &["user", "wallet"]) {
        let mut ub = [0u8; 128];
        if let Ok(n) = crate::unescape_json_bytes(u_raw, &mut ub, false)
            && let Ok(us) = core::str::from_utf8(&ub[..n])
        {
            let _ = user.push_str(us.trim_ascii());
        }
    }
    let mut pass: String<32> = String::new();
    if let Some(pw_raw) = crate::json_str(body, &["pass", "password"]) {
        let mut pb = [0u8; 32];
        if let Ok(n) = crate::unescape_json_bytes(pw_raw, &mut pb, false)
            && let Ok(ps) = core::str::from_utf8(&pb[..n])
        {
            let _ = pass.push_str(ps.trim_ascii());
        }
    }
    // If UI sent blank password (because GET /api/config masks passwords), inherit matching saved pool password.
    if pass.is_empty() || pass.as_str() == "********" {
        pass.clear();
        let cfg = get_cfg();
        if cfg.pool_host.as_str().eq_ignore_ascii_case(host.as_str()) && !cfg.pool_pw.is_empty() {
            let _ = pass.push_str(&cfg.pool_pw);
        } else if cfg.backup_pool_host.as_str().eq_ignore_ascii_case(host.as_str())
            && !cfg.backup_pool_pw.is_empty()
        {
            let _ = pass.push_str(&cfg.backup_pool_pw);
        }
    }
    Ok(Box::new(PoolTestReq {
        host,
        port: p as u16,
        user,
        pass,
    }))
}

/// Heap-boxed end-to-end pool TCP/TLS + Stratum (`mining.subscribe` + optional `mining.authorize`) probe
/// so its socket/line buffers never bloat 4× `http_task` `.bss`.
#[inline(never)]
async fn probe_pool_stratum(
    stack: Stack<'static>,
    req: Box<PoolTestReq>,
) -> Result<PoolProbeRes, &'static str> {
    let (dial_host, use_tls) = crate::stratum::parse_stratum_host(req.host.as_str());
    let ip = crate::resolve_host(stack, dial_host)
        .await
        .ok_or("dns failed")?;
    // Acquire TLS_GATE BEFORE connecting TCP when TLS is requested so a queued handshake
    // cannot expire the 4s TCP socket timeout while waiting for the gate.
    let _tls_gate = if use_tls {
        Some(crate::TLS_GATE.lock().await)
    } else {
        None
    };
    let mut trx = [0u8; 512];
    let mut ttx = [0u8; 256];
    let mut tsock = TcpSocket::new(stack, &mut trx, &mut ttx);
    tsock.set_timeout(Some(Duration::from_secs(if use_tls { 8 } else { 4 })));
    let t0 = Instant::now();
    if !matches!(
        embassy_time::with_timeout(Duration::from_secs(4), tsock.connect((ip, req.port))).await,
        Ok(Ok(()))
    ) {
        return Err("connect failed");
    }
    let latency_ms = t0.elapsed().as_millis();
    let mut res = PoolProbeRes {
        latency_ms,
        stratum_ok: false,
        auth_ok: false,
        got_auth_reply: false,
        en2_size: 0,
    };

    async fn exchange_probe<S: embedded_io_async::Read + embedded_io_async::Write>(
        io: &mut S,
        req: &PoolTestReq,
        res: &mut PoolProbeRes,
    ) {
        let want_auth = !req.user.is_empty();
        let mut tx_msg: String<384> = String::new();
        let tx_ok = embassy_time::with_timeout(Duration::from_secs(3), async {
            crate::stratum::format_subscribe(1, &mut tx_msg);
            io.write_all(tx_msg.as_bytes()).await?;
            if want_auth {
                let pw = if req.pass.is_empty() { "x" } else { req.pass.as_str() };
                crate::stratum::format_authorize(2, req.user.as_str(), pw, &mut tx_msg);
                if tx_msg.ends_with('\n') {
                    io.write_all(tx_msg.as_bytes()).await?;
                }
            }
            io.flush().await
        })
        .await
        .is_ok();

        if tx_ok {
            let mut rx_chunk = [0u8; 256];
            let mut line_buf = [0u8; 512];
            let mut line_len = 0usize;
            let mut discarding = false;
            let deadline = Instant::now() + Duration::from_millis(2800);
            'read: while Instant::now() < deadline {
                let rem = deadline.saturating_duration_since(Instant::now());
                match embassy_time::with_timeout(rem, io.read(&mut rx_chunk)).await {
                    Ok(Ok(n)) if n > 0 => {
                        for &b in &rx_chunk[..n] {
                            if b == b'\n' {
                                if !discarding
                                    && line_len > 0
                                    && let Ok(s) = core::str::from_utf8(&line_buf[..line_len])
                                {
                                    apply_probe_reply_line(s, res);
                                    if res.stratum_ok && (!want_auth || res.got_auth_reply) {
                                        break 'read;
                                    }
                                }
                                line_len = 0;
                                discarding = false;
                            } else if !discarding {
                                if line_len < line_buf.len() {
                                    line_buf[line_len] = b;
                                    line_len += 1;
                                } else {
                                    discarding = true;
                                }
                            }
                        }
                    }
                    _ => break,
                }
            }
        }
    }

    if use_tls {
        let _tls_act = crate::TlsActiveGuard::enter();
        let (mut tls_rx, mut tls_tx) = crate::https::alloc_tls_bufs().ok_or("low heap for tls")?;
        let mut tls = crate::https::open_tls(tsock, dial_host, &mut tls_rx, &mut tls_tx, 6)
            .await
            .map_err(|_| "tls handshake failed")?;
        exchange_probe(&mut tls, &req, &mut res).await;
    } else {
        exchange_probe(&mut tsock, &req, &mut res).await;
        tsock.abort();
    }
    Ok(res)
}

/// Allow browser cross-origin mutating requests only from RFC-1918 / link-local / localhost / `.local` / `.lan` origins.
pub fn is_allowed_lan_origin(origin: &str) -> bool {
    let o = origin.trim_ascii();
    let Some(rest) = crate::strip_prefix_ascii_case(o, "http://")
        .or_else(|| crate::strip_prefix_ascii_case(o, "https://"))
    else {
        return false;
    };
    let host_port = rest.split('/').next().unwrap_or("");
    let host = if let Some(b) = host_port.strip_prefix('[') {
        b.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    if host.is_empty() || host.bytes().any(|b| b <= 0x20 || b == b'\\') {
        return false;
    }
    if host.eq_ignore_ascii_case("localhost")
        || host == "127.0.0.1"
        || host == "::1"
        || !host.contains('.')
    {
        return true;
    }
    if [".local", ".lan", ".home", ".internal"]
        .iter()
        .any(|suf| host.len() > suf.len() && host[host.len() - suf.len()..].eq_ignore_ascii_case(suf))
    {
        return true;
    }
    let mut oct = [0u8; 4];
    let mut parts = host.split('.');
    for slot in &mut oct {
        let Some(p) = parts.next() else { return false };
        let Ok(v) = p.parse::<u8>() else { return false };
        *slot = v;
    }
    if parts.next().is_some() {
        return false;
    }
    oct[0] == 10
        || (oct[0] == 192 && oct[1] == 168)
        || (oct[0] == 172 && (16..=31).contains(&oct[1]))
        || (oct[0] == 169 && oct[1] == 254)
}

pub fn etag_matches(hdr_bytes: &[u8], etag: &str) -> bool {
    let Some(inm) = crate::find_http_header(hdr_bytes, "if-none-match") else {
        return false;
    };
    inm.split(',').any(|tok| {
        let t = tok.trim();
        let norm = t.strip_prefix("W/").or_else(|| t.strip_prefix("w/")).unwrap_or(t);
        norm == "*" || norm == etag
    })
}

#[allow(clippy::too_many_arguments)]
async fn serve_gzip_cached(
    sock: &mut TcpSocket<'_>,
    hdr_bytes: &[u8],
    is_head: bool,
    content_type: &str,
    etag: &str,
    body: &[u8],
) {
    if etag_matches(hdr_bytes, etag) {
        write_http_response_inner(
            sock,
            "304 Not Modified",
            content_type,
            false,
            true,
            Some(etag),
            "",
            b"",
            true,
        )
        .await;
    } else {
        write_http_response_inner(
            sock,
            "200 OK",
            content_type,
            true,
            true,
            Some(etag),
            "",
            body,
            is_head,
        )
        .await;
    }
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
async fn write_http_response_inner(
    sock: &mut TcpSocket<'_>,
    status: &str,
    content_type: &str,
    gzip: bool,
    cacheable: bool,
    etag: Option<&str>,
    extra_hdr: &str,
    body: &[u8],
    head_only: bool,
) {
    let no_body_status = status.starts_with("204 ") || status.starts_with("304 ");
    {
        let mut hdr: String<320> = String::new();
        let enc = if gzip {
            "Content-Encoding: gzip\r\nVary: Accept-Encoding\r\n"
        } else {
            ""
        };
        let cc = if cacheable {
            "Cache-Control: public, max-age=300\r\n"
        } else {
            ""
        };
        let _ = write!(
            hdr,
            "HTTP/1.1 {}\r\nContent-Type: {}\r\n{}{}{}",
            status, content_type, enc, cc, extra_hdr
        );
        if let Some(et) = etag {
            let _ = write!(hdr, "ETag: {}\r\n", et);
        }
        if !no_body_status {
            let _ = write!(hdr, "Content-Length: {}\r\n", body.len());
        }
        let _ = hdr.push_str("Access-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n");
        let _ = sock.write_all(hdr.as_bytes()).await;
    }
    if !head_only && !no_body_status && !body.is_empty() {
        let _ = sock.write_all(body).await;
    }
    let _ = sock.flush().await;
}

async fn write_http_response(
    sock: &mut TcpSocket<'_>,
    status: &str,
    content_type: &str,
    body: &[u8],
) {
    write_http_response_inner(sock, status, content_type, false, false, None, "", body, false).await;
}

async fn write_http_response_maybe_head(
    sock: &mut TcpSocket<'_>,
    status: &str,
    content_type: &str,
    body: &[u8],
    is_head: bool,
) {
    write_http_response_inner(sock, status, content_type, false, false, None, "", body, is_head)
        .await;
}

async fn reply_json_err(
    sock: &mut TcpSocket<'_>,
    is_413: bool,
    msg: &str,
    with_ok_false: bool,
    io_buf: &mut [u8],
) {
    let n = {
        let mut f = SliceWriter::new(io_buf);
        let _ = f.write_str(if with_ok_false {
            "{\"ok\":false,\"error\":"
        } else {
            "{\"error\":"
        });
        let _ = write_json_str(&mut f, msg);
        let _ = f.write_char('}');
        f.len
    };
    let status = if is_413 {
        "413 Payload Too Large"
    } else {
        "400 Bad Request"
    };
    write_http_response(sock, status, "application/json", &io_buf[..n]).await;
}

fn parse_sha256_hex(hex: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    let clean = hex.trim().trim_start_matches("0x").trim_start_matches("0X");
    if clean.len() != 64 {
        return None;
    }
    crate::stratum::hex_to_bytes(clean, &mut out)
        .ok()
        .filter(|&n| n == 32)
        .map(|_| out)
}

async fn write_auth_required(sock: &mut TcpSocket<'_>, is_head: bool) {
    write_http_response_inner(
        sock,
        "401 Unauthorized",
        "application/json",
        false,
        false,
        None,
        "WWW-Authenticate: Bearer realm=\"cyd-miner-rs\"\r\n",
        b"{\"error\":\"auth required\"}",
        is_head,
    )
    .await;
}

async fn send_redirect_captive(sock: &mut TcpSocket<'_>) {
    let _ = sock
        .write_all(
            b"HTTP/1.1 302 Found\r\nLocation: http://192.168.4.1/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
    let _ = sock.flush().await;
}

async fn send_100_continue(sock: &mut TcpSocket<'_>) {
    let _ = sock.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await;
    let _ = sock.flush().await;
}

async fn finish_ota_reply<G: FnMut(WebAction) -> bool>(
    sock: &mut TcpSocket<'_>,
    res: Result<usize, &'static str>,
    io_buf: &mut [u8],
    on_action: &mut G,
) {
    match res {
        Ok(written) => {
            let n = {
                let mut f = SliceWriter::new(io_buf);
                let _ = write!(f, "{{\"ok\":true,\"written\":{}}}", written);
                f.len
            };
            write_http_response(sock, "200 OK", "application/json", &io_buf[..n]).await;
            sock.close();
            Timer::after(Duration::from_millis(300)).await;
            on_action(WebAction::Reboot);
        }
        Err(msg) => {
            let n = {
                let mut f = SliceWriter::new(io_buf);
                let _ = f.write_str("{\"ok\":false,\"error\":");
                let _ = write_json_str(&mut f, msg);
                let _ = f.write_char('}');
                f.len
            };
            let is_client_err = msg.starts_with("invalid ")
                || msg.starts_with("firmware ")
                || msg.starts_with("esp32 ")
                || msg.starts_with("missing ")
                || msg.starts_with("image ")
                || msg.starts_with("multipart ")
                || msg.starts_with("malformed ")
                || msg.starts_with("empty ")
                || msg.starts_with("sha256 ");
            let status = if is_client_err {
                "400 Bad Request"
            } else {
                "500 Internal Server Error"
            };
            write_http_response(sock, status, "application/json", &io_buf[..n]).await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run_http_server<F, C, K, M, E, S, W, B, G, H, U, R>(
    stack: Stack<'static>,
    get_tel: F,
    get_cfg: C,
    get_cfg_gen: K,
    get_hist: M,
    get_env_hist: E,
    get_scan: S,
    mut do_scan: W,
    get_ota_progress: B,
    mut on_action: G,
    mut on_ota: H,
    mut on_ota_url: U,
    mut on_ota_rollback: R,
) -> !
where
    F: Fn() -> WebTelemetry,
    C: Fn() -> MinerConfig,
    K: Fn() -> u32,
    M: Fn() -> HistorySnapshot,
    E: Fn() -> crate::env::EnvHistory,
    S: Fn() -> String<512>,
    W: AsyncFnMut(),
    B: Fn() -> Option<u8>,
    G: FnMut(WebAction) -> bool,
    H: AsyncFnMut(
        &mut TcpSocket<'_>,
        &[u8],
        usize,
        Option<&str>,
        Option<[u8; 32]>,
        Option<[u8; 32]>,
    ) -> Result<usize, &'static str>,
    U: AsyncFnMut(&str, Option<[u8; 32]>, Option<[u8; 32]>) -> Result<usize, &'static str>,
    R: AsyncFnMut() -> Result<&'static str, &'static str>,
{
    let mut rx_buf = [0u8; 1024];
    let mut tx_buf = [0u8; 1024];
    // Single shared request/response buffer (fits worst-case MinerConfig JSON with safety headroom).
    let mut io_buf = [0u8; 2688];

    loop {
        if !stack.is_link_up() {
            Timer::after(Duration::from_millis(500)).await;
            continue;
        }
        stack.wait_config_up().await;

        let mut sock = TcpSocket::new(stack, &mut rx_buf, &mut tx_buf);
        sock.set_timeout(Some(Duration::from_secs(5)));

        match embassy_time::with_timeout(Duration::from_secs(30), sock.accept(80)).await {
            Ok(Ok(())) => {}
            _ => {
                Timer::after(Duration::from_millis(50)).await;
                continue;
            }
        }

        // Phase 1: Read until HTTP headers complete (`\r\n\r\n`).
        let mut total = 0usize;
        let mut hdr_end_pos = None;
        while total < io_buf.len() {
            match embassy_time::with_timeout(
                Duration::from_millis(1000),
                sock.read(&mut io_buf[total..]),
            )
            .await
            {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => {
                    total += n;
                    if let Some(pos) = crate::find_http_header_end(&io_buf[..total]) {
                        hdr_end_pos = Some(pos);
                        break;
                    }
                }
            }
        }

        let mut sock_aborted = false;
        if total > 0 {
            let Some(hdr_end) = hdr_end_pos else {
                write_http_response(
                    &mut sock,
                    "400 Bad Request",
                    "application/json",
                    b"{\"error\":\"incomplete or oversized headers\"}",
                )
                .await;
                sock.close();
                Timer::after(Duration::from_millis(2)).await;
                continue;
            };
            LAST_HTTP_SECS.store(Instant::now().as_secs() as u32, Ordering::Relaxed);
            let (method_buf, path_buf, query_scan) = {
                let req_str = core::str::from_utf8(&io_buf[..hdr_end]).unwrap_or("");
                let first_line = req_str.lines().next().unwrap_or("");
                let mut parts = first_line.split_ascii_whitespace();
                let m = parts.next().unwrap_or("");
                let target = parts.next().unwrap_or("/");
                let (p, q) = target.split_once('?').unwrap_or((target, ""));
                (crate::hstr::<8>(m), crate::hstr::<64>(p), q.contains("scan=1"))
            };
            let method = method_buf.as_str();
            let path = path_buf.as_str();
            let is_head = method == "HEAD";
            let cl_opt = match crate::parse_content_length(&io_buf[..hdr_end]) {
                Ok(opt) => opt,
                Err(()) => {
                    reply_json_err(&mut sock, false, "invalid content-length", false, &mut io_buf)
                        .await;
                    sock.close();
                    Timer::after(Duration::from_millis(2)).await;
                    continue;
                }
            };
            let cl_hdr = cl_opt.unwrap_or(0);
            let ap_mode_now = get_tel().ap_mode;
            let origin_blocked = method == "POST"
                && crate::find_http_header(&io_buf[..hdr_end], "origin")
                    .is_some_and(|o| !is_allowed_lan_origin(o));
            let cors_allow_origin = crate::find_http_header(&io_buf[..hdr_end], "origin")
                .is_none_or(is_allowed_lan_origin);

            // Phase 2: Gate cross-origin CSRF & auth BEFORE sending `100 Continue` or reading body.
            let protected = (method == "POST"
                && !matches!(
                    path,
                    "/generate_204"
                        | "/hotspot-detect.html"
                        | "/ncsi.txt"
                        | "/connecttest.txt"
                        | "/fwlink"
                ))
                || (matches!(method, "GET" | "HEAD")
                    && (matches!(path, "/api/config" | "/api/logs" | "/api/sd/csv")
                        || (path == "/api/diag" && query_scan)));
            if protected {
                let (auth_required, auth_ok) = {
                    let c = get_cfg();
                    match c.active_auth_pass() {
                        Some(p) => (true, crate::check_http_auth(&io_buf[..hdr_end], p)),
                        None => (false, true),
                    }
                };
                if origin_blocked && !auth_required {
                    write_http_response(
                        &mut sock,
                        "403 Forbidden",
                        "application/json",
                        b"{\"error\":\"cross-origin post forbidden\"}",
                    )
                    .await;
                    sock.close();
                    Timer::after(Duration::from_millis(2)).await;
                    continue;
                }
                if !auth_ok {
                    Timer::after(Duration::from_millis(250)).await;
                    write_auth_required(&mut sock, is_head).await;
                    sock.close();
                    Timer::after(Duration::from_millis(2)).await;
                    continue;
                }
            }

            let expects_100 = crate::find_http_header(&io_buf[..hdr_end], "expect")
                .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"));
            let host_is_ap = crate::find_http_header(&io_buf[..hdr_end], "host")
                .is_none_or(|h| h.is_empty() || h.starts_with("192.168.4.1"));
            let mut body_start = hdr_end;

            if (method, path) == ("POST", "/update") {
                if cl_hdr < 1024 {
                    reply_json_err(&mut sock, false, "invalid content-length", true, &mut io_buf)
                        .await;
                    sock.close();
                    continue;
                }
                if get_ota_progress().is_some() {
                    write_http_response(
                        &mut sock,
                        "409 Conflict",
                        "application/json",
                        b"{\"ok\":false,\"error\":\"ota already in progress\"}",
                    )
                    .await;
                    sock.close();
                    continue;
                }
                let (req_sha, req_hmac) = {
                    let c = get_cfg();
                    (c.ota_require_sha256, c.active_ota_hmac_key().is_some())
                };
                if let Some(hdr_sha) =
                    crate::find_http_header(&io_buf[..hdr_end], "x-firmware-sha256")
                {
                    if parse_sha256_hex(hdr_sha).is_none() {
                        reply_json_err(
                            &mut sock,
                            false,
                            "invalid x-firmware-sha256 header",
                            true,
                            &mut io_buf,
                        )
                        .await;
                        sock.close();
                        continue;
                    }
                } else if req_sha {
                    reply_json_err(
                        &mut sock,
                        false,
                        "sha256 required by config",
                        true,
                        &mut io_buf,
                    )
                    .await;
                    sock.close();
                    continue;
                }
                if let Some(hdr_sig) =
                    crate::find_http_header(&io_buf[..hdr_end], "x-firmware-sig")
                {
                    if parse_sha256_hex(hdr_sig).is_none() {
                        reply_json_err(
                            &mut sock,
                            false,
                            "invalid x-firmware-sig header",
                            true,
                            &mut io_buf,
                        )
                        .await;
                        sock.close();
                        continue;
                    }
                } else if req_hmac {
                    reply_json_err(
                        &mut sock,
                        false,
                        "firmware hmac signature required",
                        true,
                        &mut io_buf,
                    )
                    .await;
                    sock.close();
                    continue;
                }
                if expects_100 {
                    send_100_continue(&mut sock).await;
                }
            } else if method == "POST" && cl_hdr > 0 {
                if cl_hdr > io_buf.len() {
                    reply_json_err(
                        &mut sock,
                        true,
                        "body truncated or oversized",
                        path != "/api/config",
                        &mut io_buf,
                    )
                    .await;
                    sock.close();
                    continue;
                }
                // Compact already-parsed headers out of `io_buf` so JSON POST bodies get all 2560 B.
                let tail = total.saturating_sub(hdr_end);
                if tail > 0 {
                    io_buf.copy_within(hdr_end..total, 0);
                }
                total = tail;
                body_start = 0;
                if expects_100 && total < cl_hdr {
                    send_100_continue(&mut sock).await;
                }
                while total < cl_hdr {
                    match embassy_time::with_timeout(
                        Duration::from_millis(1000),
                        sock.read(&mut io_buf[total..cl_hdr]),
                    )
                    .await
                    {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                        Ok(Ok(n)) => total += n,
                    }
                }
            }

            let eff_method = if is_head { "GET" } else { method };
            match (eff_method, path) {
                ("GET", "/") => {
                    if ap_mode_now && !host_is_ap {
                        send_redirect_captive(&mut sock).await;
                    } else {
                        serve_gzip_cached(
                            &mut sock,
                            &io_buf[..hdr_end],
                            is_head,
                            "text/html; charset=utf-8",
                            INDEX_ETAG,
                            INDEX_HTML_GZ,
                        )
                        .await;
                    }
                }
                ("GET", "/probe") => {
                    let n = build_probe_buf(&get_tel, &mut io_buf);
                    write_http_response_maybe_head(
                        &mut sock,
                        "200 OK",
                        "application/json",
                        &io_buf[..n],
                        is_head,
                    )
                    .await;
                }
                ("GET", "/api/status") => {
                    if let Some(n) = build_status_buf(&get_tel, &mut io_buf) {
                        write_http_response_maybe_head(
                            &mut sock,
                            "200 OK",
                            "application/json",
                            &io_buf[..n],
                            is_head,
                        )
                        .await;
                    } else {
                        write_http_response(
                            &mut sock,
                            "500 Internal Server Error",
                            "application/json",
                            b"{\"error\":\"status overflow\"}",
                        )
                        .await;
                    }
                }
                ("GET", "/api/env") => {
                    let n = build_env_buf(&get_tel, &mut io_buf);
                    write_http_response_maybe_head(
                        &mut sock,
                        "200 OK",
                        "application/json",
                        &io_buf[..n],
                        is_head,
                    )
                    .await;
                }
                ("GET", "/api/env/history") => {
                    if !get_tel().env.connected {
                        write_http_response_maybe_head(
                            &mut sock,
                            "404 Not Found",
                            "application/json",
                            b"{\"error\":\"no env sensor\"}",
                            is_head,
                        )
                        .await;
                    } else {
                        let n = build_env_history_buf(&get_env_hist, &mut io_buf);
                        write_http_response_maybe_head(
                            &mut sock,
                            "200 OK",
                            "application/json",
                            &io_buf[..n],
                            is_head,
                        )
                        .await;
                    }
                }
                ("GET", "/api/sensor") | ("GET", "/api/temp") => {
                    if let Some(n) = build_ambient_sensor_buf(&get_tel, &mut io_buf) {
                        write_http_response_maybe_head(
                            &mut sock,
                            "200 OK",
                            "application/json",
                            &io_buf[..n],
                            is_head,
                        )
                        .await;
                    } else {
                        write_http_response_maybe_head(
                            &mut sock,
                            "404 Not Found",
                            "application/json",
                            b"{\"error\":\"no env sensor\"}",
                            is_head,
                        )
                        .await;
                    }
                }
                ("POST", "/api/env/qnh") => {
                    if !get_tel().env.connected {
                        write_http_response(
                            &mut sock,
                            "404 Not Found",
                            "application/json",
                            b"{\"error\":\"no env sensor\"}",
                        )
                        .await;
                    } else {
                        let _ = on_action(WebAction::SyncQnh);
                        write_http_response(&mut sock, "200 OK", "application/json", b"{\"ok\":true}")
                            .await;
                    }
                }
                ("POST", "/api/env/reset_extremes") => {
                    if !get_tel().env.connected {
                        write_http_response(
                            &mut sock,
                            "404 Not Found",
                            "application/json",
                            b"{\"error\":\"no env sensor\"}",
                        )
                        .await;
                    } else {
                        let _ = on_action(WebAction::ResetEnvExtremes);
                        write_http_response(&mut sock, "200 OK", "application/json", b"{\"ok\":true}")
                            .await;
                    }
                }
                ("GET", "/api/config") => {
                    if let Some(n) = build_config_buf(&get_cfg, &mut io_buf) {
                        write_http_response_maybe_head(
                            &mut sock,
                            "200 OK",
                            "application/json",
                            &io_buf[..n],
                            is_head,
                        )
                        .await;
                    } else {
                        write_http_response(
                            &mut sock,
                            "500 Internal Server Error",
                            "application/json",
                            b"{\"error\":\"config overflow\"}",
                        )
                        .await;
                    }
                }
                ("GET", "/metrics") => {
                    if let Some(n) = build_metrics_buf(&get_tel, &mut io_buf) {
                        write_http_response_maybe_head(
                            &mut sock,
                            "200 OK",
                            "text/plain; version=0.0.4; charset=utf-8",
                            &io_buf[..n],
                            is_head,
                        )
                        .await;
                    } else {
                        write_http_response(
                            &mut sock,
                            "500 Internal Server Error",
                            "text/plain",
                            b"metrics overflow",
                        )
                        .await;
                    }
                }
                ("GET", "/api/history") => {
                    if let Some(n) = build_history_buf(&get_hist, &mut io_buf) {
                        write_http_response_maybe_head(
                            &mut sock,
                            "200 OK",
                            "application/json",
                            &io_buf[..n],
                            is_head,
                        )
                        .await;
                    } else {
                        write_http_response(
                            &mut sock,
                            "500 Internal Server Error",
                            "application/json",
                            b"{\"error\":\"history overflow\"}",
                        )
                        .await;
                    }
                }
                ("GET", "/api/captive") => {
                    let body: &[u8] = if ap_mode_now {
                        b"{\"captive\":true,\"user-portal-url\":\"http://192.168.4.1/\"}"
                    } else {
                        b"{\"captive\":false}"
                    };
                    write_http_response_maybe_head(
                        &mut sock,
                        "200 OK",
                        "application/captive+json",
                        body,
                        is_head,
                    )
                    .await;
                }
                ("GET", "/api/logs") => {
                    let n = {
                        let mut f = SliceWriter::new(&mut io_buf);
                        crate::logs::read_logs(&mut f);
                        f.len
                    };
                    write_http_response_maybe_head(
                        &mut sock,
                        "200 OK",
                        "text/plain; charset=utf-8",
                        &io_buf[..n],
                        is_head,
                    )
                    .await;
                }
                ("GET", "/api/sd/csv") => {
                    if !crate::sdlog::SD_PRESENT.load(Ordering::Acquire) {
                        write_http_response_maybe_head(
                            &mut sock,
                            "404 Not Found",
                            "application/json",
                            b"{\"error\":\"no microSD card\"}",
                            is_head,
                        )
                        .await;
                    } else if let Ok(_sd_guard) = crate::sdlog::SD_OP_LOCK.try_lock() {
                        if let Some(sz) = crate::sdlog::sd_csv_stat().await {
                            let mut hdr: String<320> = String::new();
                            let _ = write!(
                                hdr,
                                "HTTP/1.1 200 OK\r\nContent-Type: text/csv; charset=utf-8\r\nContent-Disposition: attachment; filename=\"cydlog.csv\"\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n",
                                sz
                            );
                            if sock.write_all(hdr.as_bytes()).await.is_ok() && !is_head {
                                let mut off = 0u32;
                                while off < sz {
                                    let Some(n) =
                                        crate::sdlog::sd_csv_read_chunk(off, &mut io_buf[..512])
                                            .await
                                    else {
                                        break;
                                    };
                                    if n == 0 {
                                        break;
                                    }
                                    let take = n.min((sz - off) as usize);
                                    if sock.write_all(&io_buf[..take]).await.is_err() {
                                        break;
                                    }
                                    off = off.saturating_add(take as u32);
                                }
                            }
                            let _ = sock.flush().await;
                        } else {
                            write_http_response_maybe_head(
                                &mut sock,
                                "503 Service Unavailable",
                                "application/json",
                                b"{\"error\":\"sd read timeout\"}",
                                is_head,
                            )
                            .await;
                        }
                    } else {
                        write_http_response_maybe_head(
                            &mut sock,
                            "503 Service Unavailable",
                            "application/json",
                            b"{\"error\":\"sd busy\"}",
                            is_head,
                        )
                        .await;
                    }
                }
                ("POST", "/api/sd/clear") => {
                    if !crate::sdlog::SD_PRESENT.load(Ordering::Acquire) {
                        write_http_response(
                            &mut sock,
                            "404 Not Found",
                            "application/json",
                            b"{\"error\":\"no microSD card\"}",
                        )
                        .await;
                    } else if let Ok(_sd_guard) = crate::sdlog::SD_OP_LOCK.try_lock() {
                        if crate::sdlog::sd_csv_clear().await {
                            write_http_response(
                                &mut sock,
                                "200 OK",
                                "application/json",
                                b"{\"ok\":true}",
                            )
                            .await;
                        } else {
                            write_http_response(
                                &mut sock,
                                "500 Internal Server Error",
                                "application/json",
                                b"{\"error\":\"sd clear failed\"}",
                            )
                            .await;
                        }
                    } else {
                        write_http_response(
                            &mut sock,
                            "503 Service Unavailable",
                            "application/json",
                            b"{\"error\":\"sd busy\"}",
                        )
                        .await;
                    }
                }
                ("GET", "/api/cities") => {
                    serve_gzip_cached(
                        &mut sock,
                        &io_buf[..hdr_end],
                        is_head,
                        "application/json",
                        CITIES_ETAG,
                        CITIES_JSON_GZ,
                    )
                    .await;
                }
                ("POST", "/api/config") => {
                    match prepare_config_patch(&io_buf, body_start, total, cl_opt, &get_cfg) {
                        Ok((patch, net_chg)) => {
                            let gen0 = get_cfg_gen();
                            if !on_action(WebAction::UpdateConfig(patch)) {
                                write_http_response(
                                    &mut sock,
                                    "503 Service Unavailable",
                                    "application/json",
                                    b"{\"error\":\"config queue busy\"}",
                                )
                                .await;
                            } else {
                                if !net_chg {
                                    for _ in 0..80 {
                                        if get_cfg_gen() != gen0 {
                                            break;
                                        }
                                        Timer::after(Duration::from_millis(5)).await;
                                    }
                                }
                                write_http_response(
                                    &mut sock,
                                    "200 OK",
                                    "application/json",
                                    b"{\"ok\":true}",
                                )
                                .await;
                            }
                        }
                        Err((is_413, msg)) => {
                            reply_json_err(&mut sock, is_413, msg, false, &mut io_buf).await;
                        }
                    }
                }
                ("GET", "/update") => {
                    serve_gzip_cached(
                        &mut sock,
                        &io_buf[..hdr_end],
                        is_head,
                        "text/html; charset=utf-8",
                        UPDATE_ETAG,
                        UPDATE_HTML_GZ,
                    )
                    .await;
                }
                ("GET", "/api/system/update") => {
                    let n = {
                        let tel = get_tel();
                        let ota_pct = get_ota_progress();
                        let mut f = SliceWriter::new(&mut io_buf);
                        let _ = write!(
                            f,
                            concat!(
                                "{{\"boardModel\":\"ESP32-2432S028R\",\"hasDualOta\":{},\"authEnabled\":{},\"hmacRequired\":{},\"otaActive\":{},\"otaProgressPct\":{},\"version\":\"",
                                env!("CARGO_PKG_VERSION"),
                                "-rs\",\"slot\":\"{}\",\"altSlot\":\"{}\",\"altValid\":{},\"altVersion\":"
                            ),
                            tel.has_dual_ota,
                            tel.auth_enabled,
                            tel.hmac_required,
                            ota_pct.is_some(),
                            ota_pct.unwrap_or(0),
                            tel.ota_slot,
                            tel.alt_slot,
                            tel.alt_valid
                        );
                        let _ = write_json_str(&mut f, &tel.alt_version);
                        let _ = f.write_str(",\"altDate\":");
                        let _ = write_json_str(&mut f, &tel.alt_date);
                        let _ = f.write_char('}');
                        f.len
                    };
                    write_http_response_maybe_head(
                        &mut sock,
                        "200 OK",
                        "application/json",
                        &io_buf[..n],
                        is_head,
                    )
                    .await;
                }
                ("GET", "/api/diag") => {
                    let addrs = if query_scan && !is_head && get_ota_progress().is_none() {
                        Box::pin(crate::env::run_i2c_diag_scan()).await
                    } else {
                        crate::env::read_i2c_scan_addrs()
                    };
                    let n = build_diag_buf(&get_tel, &addrs, &mut io_buf);
                    write_http_response_maybe_head(
                        &mut sock,
                        "200 OK",
                        "application/json",
                        &io_buf[..n],
                        is_head,
                    )
                    .await;
                }
                ("POST", "/api/diag/i2c_scan") => {
                    let addrs = if get_ota_progress().is_none() {
                        Box::pin(crate::env::run_i2c_diag_scan()).await
                    } else {
                        crate::env::read_i2c_scan_addrs()
                    };
                    let n = build_diag_buf(&get_tel, &addrs, &mut io_buf);
                    write_http_response(&mut sock, "200 OK", "application/json", &io_buf[..n]).await;
                }
                ("GET", "/api/peers") => {
                    let n = {
                        let mut f = SliceWriter::new(&mut io_buf);
                        format_lan_peers_json(Instant::now().as_secs() as u32, &mut f);
                        f.len
                    };
                    write_http_response_maybe_head(
                        &mut sock,
                        "200 OK",
                        "application/json",
                        &io_buf[..n],
                        is_head,
                    )
                    .await;
                }
                ("POST", "/api/alert/test") => {
                    if ap_mode_now {
                        reply_json_err(
                            &mut sock,
                            false,
                            "alerts unavailable in AP mode",
                            true,
                            &mut io_buf,
                        )
                        .await;
                    } else if get_cfg().alert_url.is_empty() {
                        reply_json_err(
                            &mut sock,
                            false,
                            "alert_url not configured",
                            true,
                            &mut io_buf,
                        )
                        .await;
                    } else if on_action(WebAction::TestAlert) {
                        write_http_response(
                            &mut sock,
                            "200 OK",
                            "application/json",
                            b"{\"ok\":true}",
                        )
                        .await;
                    } else {
                        write_http_response(
                            &mut sock,
                            "503 Service Unavailable",
                            "application/json",
                            b"{\"ok\":false,\"error\":\"alert queue full\"}",
                        )
                        .await;
                    }
                }
                ("POST", "/update") => {
                    let mut b_buf: String<128> = String::new();
                    let mut bad_boundary = false;
                    if let Some(b) = parse_boundary(&io_buf[..hdr_end])
                        && b_buf.push_str(b).is_err()
                    {
                        bad_boundary = true;
                    }
                    if bad_boundary {
                        reply_json_err(
                            &mut sock,
                            false,
                            "multipart boundary too long",
                            true,
                            &mut io_buf,
                        )
                        .await;
                    } else {
                        let b_opt = if b_buf.is_empty() { None } else { Some(b_buf.as_str()) };
                        let sha_opt =
                            crate::find_http_header(&io_buf[..hdr_end], "x-firmware-sha256")
                                .and_then(parse_sha256_hex);
                        let sig_opt =
                            crate::find_http_header(&io_buf[..hdr_end], "x-firmware-sig")
                                .and_then(parse_sha256_hex);
                        let res = on_ota(
                            &mut sock,
                            &io_buf[hdr_end..total],
                            cl_hdr,
                            b_opt,
                            sha_opt,
                            sig_opt,
                        )
                        .await;
                        finish_ota_reply(&mut sock, res, &mut io_buf, &mut on_action).await;
                    }
                }
                ("POST", "/api/ota_url") => {
                    if get_ota_progress().is_some() {
                        write_http_response(
                            &mut sock,
                            "409 Conflict",
                            "application/json",
                            b"{\"ok\":false,\"error\":\"ota already in progress\"}",
                        )
                        .await;
                        sock.close();
                        continue;
                    }
                    // Heap-allocate unescaped URL on demand so `String<768>` never sits in 4× http_task `.bss`.
                    let parse_res: Result<
                        (alloc::string::String, Option<[u8; 32]>, Option<[u8; 32]>),
                        (bool, &'static str),
                    > = extract_body_or_err(&io_buf, body_start, total, cl_opt).and_then(|body| {
                        let u_raw = crate::json_str(body, &["url"])
                            .ok_or((false, "invalid json: missing url"))?;
                        let mut url_bytes = [0u8; 768];
                        let u_len = crate::unescape_json_bytes(u_raw, &mut url_bytes, true)
                            .map_err(|_| (false, "ota url invalid or too long"))?;
                        let url_str = core::str::from_utf8(&url_bytes[..u_len])
                            .map_err(|_| (false, "invalid utf-8 url"))?;
                        let sha_opt = match crate::json_str(body, &["sha256"]) {
                            Some(sh) if !sh.trim_ascii().is_empty() => {
                                Some(parse_sha256_hex(sh).ok_or((false, "invalid sha256 hex"))?)
                            }
                            _ => None,
                        };
                        let sig_opt = match crate::json_str(body, &["sig", "hmac"]) {
                            Some(sg) if !sg.trim_ascii().is_empty() => {
                                Some(parse_sha256_hex(sg).ok_or((false, "invalid sig hex"))?)
                            }
                            _ => None,
                        };
                        Ok((alloc::string::String::from(url_str), sha_opt, sig_opt))
                    });
                    match parse_res {
                        Ok((url_s, sha_opt, sig_opt)) => {
                            let (req_sha, req_hmac) = {
                                let c = get_cfg();
                                (c.ota_require_sha256, c.active_ota_hmac_key().is_some())
                            };
                            if sha_opt.is_none() && req_sha {
                                reply_json_err(
                                    &mut sock,
                                    false,
                                    "sha256 required by config",
                                    true,
                                    &mut io_buf,
                                )
                                .await;
                            } else if sig_opt.is_none() && req_hmac {
                                reply_json_err(
                                    &mut sock,
                                    false,
                                    "firmware hmac signature required",
                                    true,
                                    &mut io_buf,
                                )
                                .await;
                            } else {
                                let res = on_ota_url(url_s.as_str(), sha_opt, sig_opt).await;
                                drop(url_s);
                                finish_ota_reply(&mut sock, res, &mut io_buf, &mut on_action).await;
                            }
                        }
                        Err((is_413, msg)) => {
                            reply_json_err(&mut sock, is_413, msg, true, &mut io_buf).await;
                        }
                    }
                }
                ("POST", "/api/ota/rollback") => {
                    if get_ota_progress().is_some() {
                        write_http_response(
                            &mut sock,
                            "409 Conflict",
                            "application/json",
                            b"{\"ok\":false,\"error\":\"ota already in progress\"}",
                        )
                        .await;
                    } else {
                        match on_ota_rollback().await {
                            Ok(slot) => {
                                let n = {
                                    let mut f = SliceWriter::new(&mut io_buf);
                                    let _ = write!(
                                        f,
                                        "{{\"ok\":true,\"slot\":\"{}\",\"rebooting\":true}}",
                                        slot
                                    );
                                    f.len
                                };
                                write_http_response(
                                    &mut sock,
                                    "200 OK",
                                    "application/json",
                                    &io_buf[..n],
                                )
                                .await;
                                sock.close();
                                Timer::after(Duration::from_millis(300)).await;
                                let _ = on_action(WebAction::Reboot);
                            }
                            Err(msg) => {
                                reply_json_err(&mut sock, false, msg, true, &mut io_buf).await;
                            }
                        }
                    }
                }
                ("POST", "/api/stats/reset") => {
                    let _ = on_action(WebAction::ResetStats);
                    write_http_response(&mut sock, "200 OK", "application/json", b"{\"ok\":true}")
                        .await;
                }
                ("POST", "/api/touch/calibrate") => {
                    let _ = on_action(WebAction::CalibrateTouch);
                    write_http_response(&mut sock, "200 OK", "application/json", b"{\"ok\":true}")
                        .await;
                }
                ("POST", "/api/pools/test") => {
                    match parse_pool_test_body(&io_buf, body_start, total, cl_opt, &get_cfg) {
                        Ok(req) => {
                            if POOL_TEST_BUSY.swap(true, Ordering::AcqRel) {
                                write_http_response(
                                    &mut sock,
                                    "429 Too Many Requests",
                                    "application/json",
                                    b"{\"ok\":false,\"error\":\"pool test busy\"}",
                                )
                                .await;
                            } else {
                                let _pt_guard = PoolTestGuard;
                                let probe_res = Box::pin(probe_pool_stratum(stack, req)).await;
                                let n = {
                                    let mut f = SliceWriter::new(&mut io_buf);
                                    match probe_res {
                                        Ok(pr) => {
                                            let _ = write!(
                                                f,
                                                "{{\"ok\":true,\"latency_ms\":{},\"stratum_ok\":{},\"auth_ok\":{},\"en2_size\":{}}}",
                                                pr.latency_ms,
                                                pr.stratum_ok,
                                                pr.auth_ok,
                                                pr.en2_size
                                            );
                                        }
                                        Err(e) => {
                                            let _ = write!(f, "{{\"ok\":false,\"error\":\"{}\"}}", e);
                                        }
                                    }
                                    f.len
                                };
                                write_http_response(
                                    &mut sock,
                                    "200 OK",
                                    "application/json",
                                    &io_buf[..n],
                                )
                                .await;
                            }
                        }
                        Err((is_413, msg)) => {
                            reply_json_err(&mut sock, is_413, msg, true, &mut io_buf).await;
                        }
                    }
                }
                ("GET", "/api/wifi/scan") => {
                    let n = copy_str_buf(&get_scan, &mut io_buf);
                    write_http_response_maybe_head(
                        &mut sock,
                        "200 OK",
                        "application/json",
                        &io_buf[..n],
                        is_head,
                    )
                    .await;
                }
                ("POST", "/api/wifi/scan") => {
                    do_scan().await;
                    let n = copy_str_buf(&get_scan, &mut io_buf);
                    write_http_response(&mut sock, "200 OK", "application/json", &io_buf[..n]).await;
                }
                ("POST", "/api/identify") => {
                    let _ = on_action(WebAction::Identify);
                    write_http_response(
                        &mut sock,
                        "200 OK",
                        "application/json",
                        b"{\"ok\":true,\"identifying\":true}",
                    )
                    .await;
                }
                ("POST", "/api/preview") => match extract_body_or_err(&io_buf, body_start, total, cl_opt) {
                    Ok(body) => {
                        if let Some(p) = parse_preview_patch(body) {
                            let _ = on_action(WebAction::Preview(p));
                            write_http_response(
                                &mut sock,
                                "200 OK",
                                "application/json",
                                b"{\"ok\":true}",
                            )
                            .await;
                        } else {
                            reply_json_err(&mut sock, false, "invalid json", true, &mut io_buf)
                                .await;
                        }
                    }
                    Err((is_413, msg)) => {
                        reply_json_err(&mut sock, is_413, msg, true, &mut io_buf).await;
                    }
                },
                ("POST", "/api/screen") => match extract_body_or_err(&io_buf, body_start, total, cl_opt) {
                    Ok(body) => {
                        let next =
                            crate::json_bool(body, &["on"]).unwrap_or_else(|| !get_tel().screen_on);
                        let _ = on_action(WebAction::SetScreen(next));
                        let n = {
                            let mut f = SliceWriter::new(&mut io_buf);
                            let _ = write!(f, "{{\"ok\":true,\"screen_on\":{}}}", next);
                            f.len
                        };
                        write_http_response(&mut sock, "200 OK", "application/json", &io_buf[..n])
                            .await;
                    }
                    Err((is_413, msg)) => {
                        reply_json_err(&mut sock, is_413, msg, true, &mut io_buf).await;
                    }
                },
                ("GET", "/events") if is_head => {
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n")
                        .await;
                    let _ = sock.flush().await;
                }
                ("GET", "/events") => {
                    let claimed = SSE_ACTIVE
                        .try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                            (c < MAX_SSE_CLIENTS).then_some(c + 1)
                        })
                        .is_ok();
                    if !claimed {
                        write_http_response_inner(
                            &mut sock,
                            "503 Service Unavailable",
                            "text/plain",
                            false,
                            false,
                            None,
                            "Retry-After: 5\r\n",
                            b"too many sse clients",
                            false,
                        )
                        .await;
                    } else {
                        let _guard = SseGuard;
                        sock.set_timeout(Some(Duration::from_secs(8)));
                        let hdr_ok = matches!(
                            embassy_time::with_timeout(Duration::from_secs(5), async {
                                sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\nAccess-Control-Allow-Origin: *\r\n\r\n").await?;
                                sock.flush().await
                            })
                            .await,
                            Ok(Ok(()))
                        );
                        let mut clean_close = false;
                        if hdr_ok {
                            let (mut prev_ok, mut prev_blk) = {
                                let t = get_tel();
                                (t.shares_ok, t.blocks_found)
                            };
                            let mut sse_rx = [0u8; 64];
                            'sse: loop {
                                // Single telemetry snapshot -> single SSE frame write + flush.
                                // Sync baselines downward on /api/stats/reset so share/block alerts keep firing.
                                let (n, overflowed, next_ok, next_blk) = {
                                    let tel = get_tel();
                                    if tel.shares_ok < prev_ok {
                                        prev_ok = tel.shares_ok;
                                    }
                                    if tel.blocks_found < prev_blk {
                                        prev_blk = tel.blocks_found;
                                    }
                                    let mut f = SliceWriter::new(&mut io_buf);
                                    if tel.shares_ok > prev_ok {
                                        let _ = write!(
                                            f,
                                            "event: share\ndata: {{\"shares_ok\":{},\"session_best\":{:.3}}}\n\n",
                                            tel.shares_ok, tel.session_best
                                        );
                                    }
                                    if tel.blocks_found > prev_blk {
                                        let _ = write!(
                                            f,
                                            "event: block\ndata: {{\"blocks_found\":{}}}\n\n",
                                            tel.blocks_found
                                        );
                                    }
                                    let _ = f.write_str("event: state\ndata: ");
                                    append_status_json(&tel, &mut f);
                                    let _ = f.write_str("\n\n");
                                    (f.len, f.overflowed, tel.shares_ok, tel.blocks_found)
                                };
                                let sent = if overflowed {
                                    true
                                } else {
                                    let ok = matches!(
                                        embassy_time::with_timeout(Duration::from_secs(5), async {
                                            sock.write_all(&io_buf[..n]).await?;
                                            sock.flush().await
                                        })
                                        .await,
                                        Ok(Ok(()))
                                    );
                                    if ok {
                                        prev_ok = next_ok;
                                        prev_blk = next_blk;
                                    }
                                    ok
                                };
                                if !sent
                                    || sock.state() != embassy_net::tcp::State::Established
                                    || !stack.is_link_up()
                                {
                                    break;
                                }
                                let deadline = Instant::now() + Duration::from_secs(2);
                                loop {
                                    let rem = deadline.saturating_duration_since(Instant::now());
                                    if rem.as_ticks() == 0 {
                                        break;
                                    }
                                    match embassy_futures::select::select(
                                        Timer::after(rem),
                                        sock.read(&mut sse_rx),
                                    )
                                    .await
                                    {
                                        embassy_futures::select::Either::First(()) => break,
                                        embassy_futures::select::Either::Second(Ok(0))
                                        | embassy_futures::select::Either::Second(Err(_)) => {
                                            clean_close = true;
                                            break 'sse;
                                        }
                                        embassy_futures::select::Either::Second(Ok(_)) => {}
                                    }
                                }
                                if sock.state() != embassy_net::tcp::State::Established
                                    || !stack.is_link_up()
                                {
                                    break;
                                }
                            }
                        }
                        if !clean_close {
                            sock.abort();
                            sock_aborted = true;
                        }
                    }
                }
                ("POST", p @ ("/api/reboot" | "/api/reset")) => {
                    let is_reset = p == "/api/reset";
                    let body: &[u8] = if is_reset {
                        b"{\"ok\":true,\"resetting\":true}"
                    } else {
                        b"{\"ok\":true,\"rebooting\":true}"
                    };
                    write_http_response(&mut sock, "200 OK", "application/json", body).await;
                    sock.close();
                    Timer::after(Duration::from_millis(250)).await;
                    let _ = on_action(if is_reset {
                        WebAction::FactoryReset
                    } else {
                        WebAction::Reboot
                    });
                }
                ("GET", "/generate_204")
                | ("GET", "/hotspot-detect.html")
                | ("GET", "/ncsi.txt")
                | ("GET", "/connecttest.txt")
                | ("GET", "/fwlink")
                | ("GET", "/canonical.html")
                | ("GET", "/success.txt") => {
                    send_redirect_captive(&mut sock).await;
                }
                ("GET", _) if ap_mode_now && !path.starts_with("/api/") && !host_is_ap => {
                    send_redirect_captive(&mut sock).await;
                }
                ("OPTIONS", _) => {
                    let resp: &[u8] = if cors_allow_origin {
                        b"HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, HEAD, OPTIONS\r\nAccess-Control-Allow-Headers: Authorization, Content-Type, X-Api-Key, X-Firmware-Sha256, X-Firmware-Sig\r\nAccess-Control-Max-Age: 600\r\nConnection: close\r\n\r\n"
                    } else {
                        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    };
                    let _ = sock.write_all(resp).await;
                    let _ = sock.flush().await;
                }
                _ => {
                    write_http_response_maybe_head(
                        &mut sock,
                        "404 Not Found",
                        "application/json",
                        b"{\"error\":\"not found\"}",
                        is_head,
                    )
                    .await;
                }
            }
        }

        if !sock_aborted {
            sock.close();
        }
        Timer::after(Duration::from_millis(2)).await;
    }
}

fn parse_boundary(hdr_bytes: &[u8]) -> Option<&str> {
    let ct = crate::find_http_header(hdr_bytes, "content-type")?;
    let idx = ct
        .as_bytes()
        .windows(9)
        .position(|w| w.eq_ignore_ascii_case(b"boundary="))?;
    let raw_b = ct[idx + 9..].split(';').next().unwrap_or("");
    let b = raw_b.trim().trim_matches('"');
    if b.is_empty() { None } else { Some(b) }
}
