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
use crate::config::MinerConfig;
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
    pub night_clock_cfg: bool,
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

pub enum WebAction {
    UpdateConfig(Box<str>),
    Preview(PreviewPatch),
    SetScreen(bool),
    Identify,
    CalibrateTouch,
    SyncQnh,
    ResetEnvExtremes,
    ResetStats,
    SwitchPool(u8),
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

struct SdStreamGuard;
impl SdStreamGuard {
    fn enter() -> Self {
        crate::sdlog::SD_STREAM_ACTIVE.store(true, Ordering::Release);
        Self
    }
}
impl Drop for SdStreamGuard {
    fn drop(&mut self) {
        crate::sdlog::SD_STREAM_ACTIVE.store(false, Ordering::Release);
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
    if !body.trim_ascii_start().starts_with('{') {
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

fn prepare_config_patch<C: Fn() -> MinerConfig>(
    req_buf: &[u8],
    body_start: usize,
    total: usize,
    cl_opt: Option<usize>,
    get_cfg: &C,
) -> Result<(Box<str>, bool), (bool, &'static str)> {
    let body = extract_body_or_err(req_buf, body_start, total, cl_opt)?;
    let mut tmp = get_cfg();
    let applied = tmp.apply_json(body, true).map_err(|e| (false, e))?;
    tmp.validate().map_err(|e| (false, e))?;
    Ok((Box::<str>::from(body), applied.wifi || applied.ip))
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
        if t.env.has_co2_reading() {
            let _ = write!(
                out,
                "# TYPE cyd_env_co2_ppm gauge\ncyd_env_co2_ppm {}\n",
                t.env.co2_ppm
            );
        }
        if t.env.has_tvoc {
            let _ = write!(
                out,
                "# TYPE cyd_env_tvoc_ppb gauge\ncyd_env_tvoc_ppb {}\n",
                t.env.tvoc_ppb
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
    let _ = f.write_str("],\"incidents\":");
    crate::logs::write_incidents_json(&mut f);
    let _ = f.write_char('}');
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
    let ip = embassy_time::with_timeout(
        Duration::from_secs(5),
        crate::resolve_host(stack, dial_host),
    )
    .await
    .ok()
    .flatten()
    .ok_or("dns failed")?;
    // Non-blocking TLS_GATE try_lock so an HTTP worker never stalls behind a slow OTA/chain poll.
    let _tls_gate = if use_tls {
        Some(crate::TLS_GATE.try_lock().map_err(|_| "tls busy")?)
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
        let tx_ok = matches!(
            embassy_time::with_timeout(Duration::from_secs(3), async {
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
            .await,
            Ok(Ok(()))
        );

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
        let t = tok.trim_ascii();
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
    cors_origin: Option<&str>,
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
            cors_origin,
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
            cors_origin,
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
    cors_origin: Option<&str>,
) {
    let no_body_status = status.starts_with("204 ") || status.starts_with("304 ");
    {
        let mut hdr: String<448> = String::new();
        let enc = if gzip {
            "Content-Encoding: gzip\r\nVary: Accept-Encoding, Origin\r\n"
        } else {
            "Vary: Origin\r\n"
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
        if let Some(orig) = cors_origin {
            let _ = write!(hdr, "Access-Control-Allow-Origin: {}\r\n", orig);
        }
        let _ = hdr.push_str("Connection: close\r\n\r\n");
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
    cors_origin: Option<&str>,
) {
    write_http_response_inner(
        sock,
        status,
        content_type,
        false,
        false,
        None,
        "",
        body,
        false,
        cors_origin,
    )
    .await;
}

async fn write_http_response_maybe_head(
    sock: &mut TcpSocket<'_>,
    status: &str,
    content_type: &str,
    body: &[u8],
    is_head: bool,
    cors_origin: Option<&str>,
) {
    write_http_response_inner(
        sock,
        status,
        content_type,
        false,
        false,
        None,
        "",
        body,
        is_head,
        cors_origin,
    )
    .await;
}

async fn reply_json_err(
    sock: &mut TcpSocket<'_>,
    is_413: bool,
    msg: &str,
    with_ok_false: bool,
    io_buf: &mut [u8],
    cors_origin: Option<&str>,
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
    write_http_response(sock, status, "application/json", &io_buf[..n], cors_origin).await;
}

use crate::ota::parse_sha256_hex;

async fn write_auth_required(sock: &mut TcpSocket<'_>, is_head: bool, cors_origin: Option<&str>) {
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
        cors_origin,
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
    cors_origin: Option<&str>,
) {
    match res {
        Ok(written) => {
            let n = {
                let mut f = SliceWriter::new(io_buf);
                let _ = write!(f, "{{\"ok\":true,\"written\":{}}}", written);
                f.len
            };
            write_http_response(sock, "200 OK", "application/json", &io_buf[..n], cors_origin).await;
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
            write_http_response(sock, status, "application/json", &io_buf[..n], cors_origin).await;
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
    U: FnMut(String<256>, Option<String<64>>, Option<String<64>>) -> Result<(), &'static str>,
    R: AsyncFnMut() -> Result<&'static str, &'static str>,
{
    let mut rx_buf = [0u8; 1024];
    let mut tx_buf = [0u8; 1024];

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

        // Lazy per-connection 3200 B buffer: saves 10.75 KB permanent .bss across 4x http_task
        // AND fits full unmasked POST /api/config JSON (~2.8 KB) without 413!
        let Some(mut io_buf) = crate::https::try_alloc_vec(3200, 0u8) else {
            write_http_response(
                &mut sock,
                "503 Service Unavailable",
                "application/json",
                b"{\"error\":\"low heap\"}",
                None,
            )
            .await;
            sock.close();
            Timer::after(Duration::from_millis(20)).await;
            continue;
        };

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
                    None,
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
            let origin_hdr: Option<String<96>> = crate::find_http_header(&io_buf[..hdr_end], "origin")
                .map(|o| crate::hstr(o.trim_ascii()));
            let origin_allowed = origin_hdr
                .as_deref()
                .is_none_or(is_allowed_lan_origin);
            let cors_origin: Option<&str> = origin_hdr
                .as_deref()
                .filter(|o| is_allowed_lan_origin(o));
            let origin_blocked = method == "POST" && !origin_allowed;

            let cl_opt = match crate::parse_content_length(&io_buf[..hdr_end]) {
                Ok(opt) => opt,
                Err(()) => {
                    reply_json_err(
                        &mut sock,
                        false,
                        "invalid content-length",
                        false,
                        &mut io_buf,
                        cors_origin,
                    )
                    .await;
                    sock.close();
                    Timer::after(Duration::from_millis(2)).await;
                    continue;
                }
            };
            let cl_hdr = cl_opt.unwrap_or(0);
            let ap_mode_now = get_tel().ap_mode;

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
                        cors_origin,
                    )
                    .await;
                    sock.close();
                    Timer::after(Duration::from_millis(2)).await;
                    continue;
                }
                if !auth_ok {
                    Timer::after(Duration::from_millis(250)).await;
                    write_auth_required(&mut sock, is_head, cors_origin).await;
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
                    reply_json_err(
                        &mut sock,
                        false,
                        "invalid content-length",
                        true,
                        &mut io_buf,
                        cors_origin,
                    )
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
                        cors_origin,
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
                            cors_origin,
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
                        cors_origin,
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
                            cors_origin,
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
                        cors_origin,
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
                        cors_origin,
                    )
                    .await;
                    sock.close();
                    continue;
                }
                // Compact already-parsed headers out of `io_buf` so JSON POST bodies get full 3200 B.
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
                            cors_origin,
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
                        cors_origin,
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
                            cors_origin,
                        )
                        .await;
                    } else {
                        write_http_response(
                            &mut sock,
                            "500 Internal Server Error",
                            "application/json",
                            b"{\"error\":\"status overflow\"}",
                            cors_origin,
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
                        cors_origin,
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
                            cors_origin,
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
                            cors_origin,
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
                            cors_origin,
                        )
                        .await;
                    } else {
                        write_http_response_maybe_head(
                            &mut sock,
                            "404 Not Found",
                            "application/json",
                            b"{\"error\":\"no env sensor\"}",
                            is_head,
                            cors_origin,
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
                            cors_origin,
                        )
                        .await;
                    } else {
                        let _ = on_action(WebAction::SyncQnh);
                        write_http_response(
                            &mut sock,
                            "200 OK",
                            "application/json",
                            b"{\"ok\":true}",
                            cors_origin,
                        )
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
                            cors_origin,
                        )
                        .await;
                    } else {
                        let _ = on_action(WebAction::ResetEnvExtremes);
                        write_http_response(
                            &mut sock,
                            "200 OK",
                            "application/json",
                            b"{\"ok\":true}",
                            cors_origin,
                        )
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
                            cors_origin,
                        )
                        .await;
                    } else {
                        write_http_response(
                            &mut sock,
                            "500 Internal Server Error",
                            "application/json",
                            b"{\"error\":\"config overflow\"}",
                            cors_origin,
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
                            cors_origin,
                        )
                        .await;
                    } else {
                        write_http_response(
                            &mut sock,
                            "500 Internal Server Error",
                            "text/plain",
                            b"metrics overflow",
                            cors_origin,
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
                            cors_origin,
                        )
                        .await;
                    } else {
                        write_http_response(
                            &mut sock,
                            "500 Internal Server Error",
                            "application/json",
                            b"{\"error\":\"history overflow\"}",
                            cors_origin,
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
                        cors_origin,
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
                        cors_origin,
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
                            cors_origin,
                        )
                        .await;
                    } else if let Ok(_sd_guard) = crate::sdlog::SD_OP_LOCK.try_lock() {
                        let _stream_guard = SdStreamGuard::enter();
                        match crate::sdlog::sd_csv_stat().await {
                            Ok(sz) => {
                                let hdr_ok = {
                                    let mut hdr: String<384> = String::new();
                                    let _ = write!(
                                        hdr,
                                        "HTTP/1.1 200 OK\r\nContent-Type: text/csv; charset=utf-8\r\nContent-Disposition: attachment; filename=\"cydlog.csv\"\r\nCache-Control: no-store\r\nContent-Length: {}\r\nVary: Origin\r\n",
                                        sz
                                    );
                                    if let Some(orig) = cors_origin {
                                        let _ = write!(hdr, "Access-Control-Allow-Origin: {}\r\n", orig);
                                    }
                                    let _ = hdr.push_str("Connection: close\r\n\r\n");
                                    matches!(
                                        embassy_time::with_timeout(
                                            Duration::from_secs(3),
                                            sock.write_all(hdr.as_bytes()),
                                        )
                                        .await,
                                        Ok(Ok(()))
                                    )
                                };
                                if hdr_ok && !is_head {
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
                                        if !matches!(
                                            embassy_time::with_timeout(
                                                Duration::from_secs(3),
                                                sock.write_all(&io_buf[..take]),
                                            )
                                            .await,
                                            Ok(Ok(()))
                                        ) {
                                            break;
                                        }
                                        off = off.saturating_add(take as u32);
                                    }
                                }
                                let _ = sock.flush().await;
                            }
                            Err(msg) => {
                                let n = {
                                    let mut f = SliceWriter::new(&mut io_buf);
                                    let _ = f.write_str("{\"error\":");
                                    let _ = write_json_str(&mut f, msg);
                                    let _ = f.write_char('}');
                                    f.len
                                };
                                write_http_response_maybe_head(
                                    &mut sock,
                                    "503 Service Unavailable",
                                    "application/json",
                                    &io_buf[..n],
                                    is_head,
                                    cors_origin,
                                )
                                .await;
                            }
                        }
                    } else {
                        write_http_response_maybe_head(
                            &mut sock,
                            "503 Service Unavailable",
                            "application/json",
                            b"{\"error\":\"sd busy\"}",
                            is_head,
                            cors_origin,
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
                            cors_origin,
                        )
                        .await;
                    } else if let Ok(_sd_guard) = crate::sdlog::SD_OP_LOCK.try_lock() {
                        match crate::sdlog::sd_csv_clear().await {
                            Ok(()) => {
                                write_http_response(
                                    &mut sock,
                                    "200 OK",
                                    "application/json",
                                    b"{\"ok\":true}",
                                    cors_origin,
                                )
                                .await;
                            }
                            Err(msg) => {
                                let n = {
                                    let mut f = SliceWriter::new(&mut io_buf);
                                    let _ = f.write_str("{\"error\":");
                                    let _ = write_json_str(&mut f, msg);
                                    let _ = f.write_char('}');
                                    f.len
                                };
                                write_http_response(
                                    &mut sock,
                                    "503 Service Unavailable",
                                    "application/json",
                                    &io_buf[..n],
                                    cors_origin,
                                )
                                .await;
                            }
                        }
                    } else {
                        write_http_response(
                            &mut sock,
                            "503 Service Unavailable",
                            "application/json",
                            b"{\"error\":\"sd busy\"}",
                            cors_origin,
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
                        cors_origin,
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
                                    cors_origin,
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
                                    cors_origin,
                                )
                                .await;
                            }
                        }
                        Err((is_413, msg)) => {
                            reply_json_err(&mut sock, is_413, msg, false, &mut io_buf, cors_origin)
                                .await;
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
                        cors_origin,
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
                        cors_origin,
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
                        cors_origin,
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
                    write_http_response(
                        &mut sock,
                        "200 OK",
                        "application/json",
                        &io_buf[..n],
                        cors_origin,
                    )
                    .await;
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
                        cors_origin,
                    )
                    .await;
                }
                ("POST", "/api/pool/switch") => {
                    match extract_body_or_err(&io_buf, body_start, total, cl_opt) {
                        Ok(body) => {
                            let target_s = crate::json_str(body, &["target", "pool"]).unwrap_or("");
                            if target_s.eq_ignore_ascii_case("primary") {
                                let _ = on_action(WebAction::SwitchPool(1));
                                write_http_response(
                                    &mut sock,
                                    "200 OK",
                                    "application/json",
                                    b"{\"ok\":true,\"target\":\"primary\"}",
                                    cors_origin,
                                )
                                .await;
                            } else if target_s.eq_ignore_ascii_case("backup") {
                                if get_cfg().backup_pool_host.trim_ascii().is_empty() {
                                    reply_json_err(
                                        &mut sock,
                                        false,
                                        "no backup pool configured",
                                        true,
                                        &mut io_buf,
                                        cors_origin,
                                    )
                                    .await;
                                } else {
                                    let _ = on_action(WebAction::SwitchPool(2));
                                    write_http_response(
                                        &mut sock,
                                        "200 OK",
                                        "application/json",
                                        b"{\"ok\":true,\"target\":\"backup\"}",
                                        cors_origin,
                                    )
                                    .await;
                                }
                            } else {
                                reply_json_err(
                                    &mut sock,
                                    false,
                                    "target must be primary or backup",
                                    true,
                                    &mut io_buf,
                                    cors_origin,
                                )
                                .await;
                            }
                        }
                        Err((is_413, msg)) => {
                            reply_json_err(&mut sock, is_413, msg, true, &mut io_buf, cors_origin)
                                .await;
                        }
                    }
                }
                ("POST", "/api/alert/test") => {
                    if ap_mode_now {
                        reply_json_err(
                            &mut sock,
                            false,
                            "alerts unavailable in AP mode",
                            true,
                            &mut io_buf,
                            cors_origin,
                        )
                        .await;
                    } else if get_cfg().alert_url.is_empty() {
                        reply_json_err(
                            &mut sock,
                            false,
                            "alert_url not configured",
                            true,
                            &mut io_buf,
                            cors_origin,
                        )
                        .await;
                    } else if on_action(WebAction::TestAlert) {
                        write_http_response(
                            &mut sock,
                            "200 OK",
                            "application/json",
                            b"{\"ok\":true}",
                            cors_origin,
                        )
                        .await;
                    } else {
                        write_http_response(
                            &mut sock,
                            "503 Service Unavailable",
                            "application/json",
                            b"{\"ok\":false,\"error\":\"alert queue full\"}",
                            cors_origin,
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
                            cors_origin,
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
                        finish_ota_reply(
                            &mut sock,
                            res,
                            &mut io_buf,
                            &mut on_action,
                            cors_origin,
                        )
                        .await;
                    }
                }
                ("POST", "/api/ota_url") => {
                    if get_ota_progress().is_some() {
                        write_http_response(
                            &mut sock,
                            "409 Conflict",
                            "application/json",
                            b"{\"ok\":false,\"error\":\"ota already in progress\"}",
                            cors_origin,
                        )
                        .await;
                        sock.close();
                        continue;
                    }
                    type OtaUrlParseRes = Result<
                        (String<256>, Option<String<64>>, Option<String<64>>),
                        (bool, &'static str),
                    >;
                    let parse_res: OtaUrlParseRes = extract_body_or_err(&io_buf, body_start, total, cl_opt).and_then(|body| {
                        let u_raw = crate::json_str(body, &["url"])
                            .ok_or((false, "invalid json: missing url"))?;
                        let mut url_bytes = [0u8; 256];
                        let u_len = crate::unescape_json_bytes(u_raw, &mut url_bytes, true)
                            .map_err(|_| (false, "ota url invalid or too long"))?;
                        let url_str = core::str::from_utf8(&url_bytes[..u_len])
                            .map_err(|_| (false, "invalid utf-8 url"))?
                            .trim_ascii();
                        if !crate::is_valid_http_url(url_str, true) {
                            return Err((false, "url must start with http:// or https://"));
                        }
                        let mut url_s: String<256> = String::new();
                        if url_s.push_str(url_str).is_err() {
                            return Err((false, "ota url too long"));
                        }
                        let sha_opt = match crate::json_str(body, &["sha256"]) {
                            Some(sh) if !sh.trim_ascii().is_empty() => {
                                let clean = sh.trim_ascii();
                                parse_sha256_hex(clean).ok_or((false, "invalid sha256 hex"))?;
                                Some(crate::hstr::<64>(clean))
                            }
                            _ => None,
                        };
                        let sig_opt = match crate::json_str(body, &["sig", "hmac"]) {
                            Some(sg) if !sg.trim_ascii().is_empty() => {
                                let clean = sg.trim_ascii();
                                parse_sha256_hex(clean).ok_or((false, "invalid sig hex"))?;
                                Some(crate::hstr::<64>(clean))
                            }
                            _ => None,
                        };
                        Ok((url_s, sha_opt, sig_opt))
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
                                    cors_origin,
                                )
                                .await;
                            } else if sig_opt.is_none() && req_hmac {
                                reply_json_err(
                                    &mut sock,
                                    false,
                                    "firmware hmac signature required",
                                    true,
                                    &mut io_buf,
                                    cors_origin,
                                )
                                .await;
                            } else {
                                match on_ota_url(url_s, sha_opt, sig_opt) {
                                    Ok(()) => {
                                        write_http_response(
                                            &mut sock,
                                            "202 Accepted",
                                            "application/json",
                                            b"{\"ok\":true,\"queued\":true}",
                                            cors_origin,
                                        )
                                        .await;
                                    }
                                    Err(msg) => {
                                        write_http_response(
                                            &mut sock,
                                            "409 Conflict",
                                            "application/json",
                                            b"{\"ok\":false,\"error\":\"ota already in progress\"}",
                                            cors_origin,
                                        )
                                        .await;
                                        let _ = msg;
                                    }
                                }
                            }
                        }
                        Err((is_413, msg)) => {
                            reply_json_err(&mut sock, is_413, msg, true, &mut io_buf, cors_origin)
                                .await;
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
                            cors_origin,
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
                                    cors_origin,
                                )
                                .await;
                                sock.close();
                                Timer::after(Duration::from_millis(300)).await;
                                let _ = on_action(WebAction::Reboot);
                            }
                            Err(msg) => {
                                reply_json_err(&mut sock, false, msg, true, &mut io_buf, cors_origin)
                                    .await;
                            }
                        }
                    }
                }
                ("POST", "/api/stats/reset") => {
                    let _ = on_action(WebAction::ResetStats);
                    write_http_response(
                        &mut sock,
                        "200 OK",
                        "application/json",
                        b"{\"ok\":true}",
                        cors_origin,
                    )
                    .await;
                }
                ("POST", "/api/touch/calibrate") => {
                    let _ = on_action(WebAction::CalibrateTouch);
                    write_http_response(
                        &mut sock,
                        "200 OK",
                        "application/json",
                        b"{\"ok\":true}",
                        cors_origin,
                    )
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
                                    cors_origin,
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
                                    cors_origin,
                                )
                                .await;
                            }
                        }
                        Err((is_413, msg)) => {
                            reply_json_err(&mut sock, is_413, msg, true, &mut io_buf, cors_origin)
                                .await;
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
                        cors_origin,
                    )
                    .await;
                }
                ("POST", "/api/wifi/scan") => {
                    do_scan().await;
                    let n = copy_str_buf(&get_scan, &mut io_buf);
                    write_http_response(
                        &mut sock,
                        "200 OK",
                        "application/json",
                        &io_buf[..n],
                        cors_origin,
                    )
                    .await;
                }
                ("POST", "/api/identify") => {
                    let _ = on_action(WebAction::Identify);
                    write_http_response(
                        &mut sock,
                        "200 OK",
                        "application/json",
                        b"{\"ok\":true,\"identifying\":true}",
                        cors_origin,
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
                                cors_origin,
                            )
                            .await;
                        } else {
                            reply_json_err(
                                &mut sock,
                                false,
                                "invalid json",
                                true,
                                &mut io_buf,
                                cors_origin,
                            )
                            .await;
                        }
                    }
                    Err((is_413, msg)) => {
                        reply_json_err(&mut sock, is_413, msg, true, &mut io_buf, cors_origin)
                            .await;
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
                        write_http_response(
                            &mut sock,
                            "200 OK",
                            "application/json",
                            &io_buf[..n],
                            cors_origin,
                        )
                        .await;
                    }
                    Err((is_413, msg)) => {
                        reply_json_err(&mut sock, is_413, msg, true, &mut io_buf, cors_origin)
                            .await;
                    }
                },
                ("GET", "/events") if is_head => {
                    let mut hdr: String<256> = String::new();
                    let _ = hdr.push_str("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nVary: Origin\r\n");
                    if let Some(orig) = cors_origin {
                        let _ = write!(hdr, "Access-Control-Allow-Origin: {}\r\n", orig);
                    }
                    let _ = hdr.push_str("Connection: close\r\n\r\n");
                    let _ = sock.write_all(hdr.as_bytes()).await;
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
                            cors_origin,
                        )
                        .await;
                    } else {
                        let _guard = SseGuard;
                        sock.set_timeout(Some(Duration::from_secs(8)));
                        let hdr_ok = {
                            let mut hdr: String<256> = String::new();
                            let _ = hdr.push_str("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\nVary: Origin\r\n");
                            if let Some(orig) = cors_origin {
                                let _ = write!(hdr, "Access-Control-Allow-Origin: {}\r\n", orig);
                            }
                            let _ = hdr.push_str("\r\n");
                            matches!(
                                embassy_time::with_timeout(Duration::from_secs(5), async {
                                    sock.write_all(hdr.as_bytes()).await?;
                                    sock.flush().await
                                })
                                .await,
                                Ok(Ok(()))
                            )
                        };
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
                                    // Never latch permanently if an oversized combined frame overflows
                                    prev_ok = next_ok;
                                    prev_blk = next_blk;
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
                    write_http_response(&mut sock, "200 OK", "application/json", body, cors_origin)
                        .await;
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
                    if origin_allowed {
                        let mut hdr: String<384> = String::new();
                        let _ = hdr.push_str("HTTP/1.1 204 No Content\r\nVary: Origin\r\n");
                        if let Some(orig) = cors_origin {
                            let _ = write!(hdr, "Access-Control-Allow-Origin: {}\r\n", orig);
                        }
                        let _ = hdr.push_str("Access-Control-Allow-Methods: GET, POST, HEAD, OPTIONS\r\nAccess-Control-Allow-Headers: Authorization, Content-Type, X-Api-Key, X-Firmware-Sha256, X-Firmware-Sig\r\nAccess-Control-Max-Age: 600\r\nConnection: close\r\n\r\n");
                        let _ = sock.write_all(hdr.as_bytes()).await;
                    } else {
                        let _ = sock
                            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                    let _ = sock.flush().await;
                }
                _ => {
                    write_http_response_maybe_head(
                        &mut sock,
                        "404 Not Found",
                        "application/json",
                        b"{\"error\":\"not found\"}",
                        is_head,
                        cors_origin,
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
    let b = raw_b.trim_ascii().trim_matches('"');
    if b.is_empty() { None } else { Some(b) }
}
