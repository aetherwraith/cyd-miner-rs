//! Lightweight `no_std` async HTTP/1.1 server for `cyd-miner-rs`.
//!
//! Provides:
//! - `GET /`            Dark-mode single-page dashboard & settings UI
//! - `GET /probe`       Lightweight fleet discovery JSON
//! - `GET /api/status`  Full live telemetry JSON
//! - `GET /api/config`  Masked config JSON
//! - `POST /api/config` Live config update + flash persistence
//! - `POST /api/identify` 10s RGB LED strobe + screen wake

extern crate alloc;

use alloc::boxed::Box;
use crate::config::MinerConfig;
use crate::write_json_str;
use core::fmt::Write;
use core::sync::atomic::{AtomicU32, Ordering};
use embassy_net::Stack;
use embassy_net::tcp::TcpSocket;
use embassy_time::{Duration, Instant, Timer};
use embedded_io_async::Write as AsyncWrite;
use heapless::String;
use serde::Deserialize;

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

#[derive(Deserialize, Default)]
pub struct ConfigPatch {
    pub ssid: Option<String<32>>,
    pub wifi_pw: Option<String<64>>,
    #[serde(alias = "stratumURL")]
    pub pool_host: Option<String<64>>,
    #[serde(alias = "stratumPort")]
    pub pool_port: Option<u16>,
    pub wallet: Option<String<96>>,
    pub worker: Option<String<24>>,
    #[serde(rename = "stratumUser")]
    pub stratum_user: Option<String<128>>,
    #[serde(alias = "stratumPassword")]
    pub pool_pw: Option<String<32>>,
    #[serde(alias = "stratumSuggestedDifficulty")]
    pub pool_suggest_diff: Option<u32>,
    #[serde(alias = "stratumExtranonceSubscribe")]
    pub pool_extranonce_sub: Option<bool>,
    #[serde(alias = "fallbackStratumURL")]
    pub backup_pool_host: Option<String<64>>,
    #[serde(alias = "fallbackStratumPort")]
    pub backup_pool_port: Option<u16>,
    pub backup_wallet: Option<String<96>>,
    pub backup_worker: Option<String<24>>,
    #[serde(rename = "fallbackStratumUser")]
    pub fallback_stratum_user: Option<String<128>>,
    #[serde(alias = "fallbackStratumPassword")]
    pub backup_pool_pw: Option<String<32>>,
    #[serde(alias = "fallbackStratumSuggestedDifficulty")]
    pub backup_suggest_diff: Option<u32>,
    #[serde(alias = "fallbackStratumExtranonceSubscribe")]
    pub backup_extranonce_sub: Option<bool>,
    pub tz_offset_mins: Option<i16>,
    pub screen_timeout_mins: Option<u8>,
    pub led_enabled: Option<bool>,
    pub mqtt_host: Option<String<64>>,
    pub mqtt_port: Option<u16>,
    pub mqtt_topic: Option<String<40>>,
    pub currency: Option<String<8>>,
    pub accent_rgb: Option<u32>,
    pub auto_brightness: Option<bool>,
    pub brightness: Option<u8>,
    pub coin: Option<String<8>>,
    #[serde(alias = "flipDisplay")]
    pub flip_display: Option<bool>,
    #[serde(alias = "invertColors")]
    pub invert_colors: Option<bool>,
    pub timezone: Option<String<48>>,
    #[serde(alias = "nightDim")]
    pub night_dim: Option<bool>,
    #[serde(alias = "nightBrightness")]
    pub night_brightness: Option<u8>,
    #[serde(alias = "nightFade")]
    pub night_fade_mins: Option<u8>,
    pub latitude: Option<f32>,
    pub longitude: Option<f32>,
    pub city: Option<String<24>>,
    pub hostname: Option<String<24>>,
    #[serde(alias = "mqttEnabled")]
    pub mqtt_enabled: Option<bool>,
    #[serde(alias = "mqttUser")]
    pub mqtt_user: Option<String<32>>,
    #[serde(alias = "mqttPass")]
    pub mqtt_pass: Option<String<64>>,
    #[serde(alias = "ledMode")]
    pub led_mode: Option<String<12>>,
    #[serde(alias = "ledColor")]
    pub led_color: Option<u32>,
    #[serde(alias = "ledBrightness")]
    pub led_brightness: Option<u8>,
    #[serde(alias = "ledScreenOff")]
    pub led_screen_off: Option<bool>,
    #[serde(alias = "tempLimit")]
    pub temp_limit: Option<u8>,
    pub touch_cal: Option<[u16; 4]>,
    #[serde(alias = "tempOffset")]
    pub temp_offset: Option<i8>,
    pub static_ip: Option<String<16>>,
    pub static_gw: Option<String<16>>,
    pub static_mask: Option<String<16>>,
    pub static_dns: Option<String<16>>,
    pub auth_enabled: Option<bool>,
    pub auth_pass: Option<String<32>>,
}

pub enum WebAction {
    UpdateConfig(Box<ConfigPatch>),
    Preview(PreviewPatch),
    SetScreen(bool),
    Identify,
    CalibrateTouch,
    Reboot,
    FactoryReset,
}

static SSE_ACTIVE: AtomicU32 = AtomicU32::new(0);
static LAST_HTTP_SECS: AtomicU32 = AtomicU32::new(0);
const MAX_SSE_CLIENTS: u32 = 1;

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
    let mut p = PreviewPatch::default();
    p.brightness = crate::json_u32(body, &["brightness"]).map(|v| v.min(100) as u8);
    p.accent_rgb = crate::json_u32(body, &["accent_rgb"]);
    p.led_color = crate::json_u32(body, &["led_color", "ledColor"]);
    p.led_brightness =
        crate::json_u32(body, &["led_brightness", "ledBrightness"]).map(|v| v.min(100) as u8);
    if let Some(m) = crate::json_str(body, &["led_mode", "ledMode"]) {
        p.led_mode = Some(crate::hstr(m));
    }
    Some(p)
}

const INDEX_HTML_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/index.html.gz"));
const UPDATE_HTML_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/update.html.gz"));
const CITIES_JSON_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/cities.json.gz"));

fn set_str<const N: usize>(dst: &mut String<N>, val: &str) -> bool {
    if dst.as_str() == val || val.len() > dst.capacity() {
        return false;
    }
    dst.clear();
    let _ = dst.push_str(val);
    true
}

pub fn format_probe_json<const N: usize>(t: &WebTelemetry, out: &mut String<N>) {
    out.clear();
    let _ = out.push_str(concat!(
        "{\"version\":\"",
        env!("CARGO_PKG_VERSION"),
        "-rs\",\"boardModel\":\"ESP32-2432S028R\",\"hostname\":"
    ));
    write_json_str(out, &t.hostname);
    let _ = out.push_str(",\"ip\":");
    write_json_str(out, &t.ip_str);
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
    write_json_str(out, t.ota_slot);
    let _ = out.push_str(",\"coin\":");
    write_json_str(out, t.coin);
    let _ = out.push_str(",\"reset_reason\":");
    write_json_str(out, t.reset_reason);
    let _ = out.push('}');
}

pub fn format_status_json<const N: usize>(t: &WebTelemetry, out: &mut String<N>) {
    out.clear();
    append_status_json(t, out);
}

fn append_status_json<const N: usize>(t: &WebTelemetry, out: &mut String<N>) {
    let _ = out.push_str(concat!(
        "{\"version\":\"",
        env!("CARGO_PKG_VERSION"),
        "-rs\",\"boardModel\":\"ESP32-2432S028R\",\"hostname\":"
    ));
    write_json_str(out, &t.hostname);
    let _ = out.push_str(",\"worker\":");
    write_json_str(out, &t.worker);
    let _ = out.push_str(",\"ip\":");
    write_json_str(out, &t.ip_str);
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
    write_json_str(out, &t.last_share_err);
    let _ = out.push_str(",\"failover_reason\":");
    write_json_str(out, &t.failover_reason);
    let _ = out.push_str(",\"pool_host\":");
    write_json_str(out, &t.pool_host);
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
    write_json_str(out, t.ota_slot);
    let _ = out.push_str(",\"reset_reason\":");
    write_json_str(out, t.reset_reason);
    let _ = write!(
        out,
        ",\"block_height\":{},\"fast_fee_sat\":{},\"btc_price\":{},\"hw_false_hits\":{},\"pool_luck_pct\":{},\"currency\":",
        t.block_height, t.fast_fee_sat, t.btc_price, t.hw_false_hits, t.pool_luck_pct
    );
    write_json_str(out, &t.currency);
    let _ = out.push_str(",\"coin\":");
    write_json_str(out, t.coin);
    let _ = write!(out, ",\"accent\":\"#{:06x}\"}}", t.accent_rgb & 0x00FF_FFFF);
}

pub fn format_history_json<const N: usize>(h: &HistorySnapshot, out: &mut String<N>) {
    out.clear();
    let cnt = (h.count as usize).min(60);
    let _ = out.push_str("{\"rate_1m\":[");
    for i in 0..cnt {
        if i > 0 {
            let _ = out.push(',');
        }
        let _ = write!(out, "{}", h.rate_1m[i]);
    }
    let _ = out.push_str("],\"temp_1m\":[");
    for i in 0..cnt {
        if i > 0 {
            let _ = out.push(',');
        }
        let _ = write!(out, "{}", h.temp_1m[i]);
    }
    let _ = out.push_str("],\"shares\":[");
    let ncnt = (h.notable_len as usize).min(h.notable.len());
    for i in 0..ncnt {
        if i > 0 {
            let _ = out.push(',');
        }
        let sh = &h.notable[i];
        let _ = write!(
            out,
            "{{\"up\":{},\"diff\":{:.3},\"ok\":{}}}",
            sh.uptime_s, sh.diff, sh.accepted
        );
    }
    let _ = out.push_str("]}");
}

pub fn format_config_json<const N: usize>(cfg: &MinerConfig, out: &mut String<N>) {
    out.clear();
    let _ = cfg.write_json(true, out);
}

fn apply_user_split(wallet: &mut String<96>, worker: &mut String<24>, full_user: &str) -> bool {
    if let Some((u, w)) = full_user.rsplit_once('.') {
        if w.len() <= worker.capacity() && u.len() <= wallet.capacity() {
            let c1 = set_str(wallet, u);
            let c2 = set_str(worker, w);
            return c1 || c2;
        }
    }
    let c1 = set_str(wallet, full_user);
    let c2 = if !full_user.contains('.') && !worker.is_empty() {
        worker.clear();
        true
    } else {
        false
    };
    c1 || c2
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
        changed |= set_str(host, v.trim());
    }
    if let Some(v) = p_port {
        if *port != v {
            *port = v;
            changed = true;
        }
    }
    if let Some(v) = p_combined {
        changed |= apply_user_split(wallet, worker, v);
    }
    if let Some(v) = p_wallet {
        changed |= set_str(wallet, v);
    }
    if let Some(v) = p_worker {
        changed |= set_str(worker, v);
    }
    if let Some(v) = p_pw {
        if v.as_str() != "********" {
            changed |= set_str(pw, v);
        }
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

/// Apply `patch` to `cfg`. Returns `(wifi_l2_changed, ip_cfg_changed, pool_changed)`.
pub fn apply_config_patch(cfg: &mut MinerConfig, patch: &ConfigPatch) -> (bool, bool, bool) {
    let mut wifi_changed = false;
    let mut ip_changed = false;
    let mut pool_changed = false;

    if let Some(ref v) = patch.ssid {
        if set_str(&mut cfg.ssid, v) {
            wifi_changed = true;
        }
    }
    if let Some(ref v) = patch.wifi_pw {
        if v.as_str() != "********" && set_str(&mut cfg.wifi_pw, v) {
            wifi_changed = true;
        }
    }
    pool_changed |= apply_pool_patch(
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
    pool_changed |= apply_pool_patch(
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
    if let Some(v) = patch.tz_offset_mins {
        cfg.tz_offset_mins = v.clamp(-720, 840);
    }
    if let Some(v) = patch.screen_timeout_mins {
        cfg.screen_timeout_mins = v;
    }
    if let Some(v) = patch.led_enabled {
        cfg.led_enabled = v;
    }
    if let Some(ref v) = patch.mqtt_host {
        set_str(&mut cfg.mqtt_host, v.trim());
    }
    if let Some(v) = patch.mqtt_port {
        cfg.mqtt_port = v;
    }
    if let Some(ref v) = patch.mqtt_topic {
        let clean = MinerConfig::sanitize_mqtt_topic(v);
        set_str(&mut cfg.mqtt_topic, &clean);
    }
    if let Some(ref v) = patch.currency {
        cfg.set_currency(v);
    }
    if let Some(v) = patch.accent_rgb {
        cfg.accent_rgb = v & 0x00FF_FFFF;
    }
    if let Some(v) = patch.auto_brightness {
        cfg.auto_brightness = v;
    }
    if let Some(v) = patch.brightness {
        cfg.brightness = v.clamp(1, 100);
    }
    if let Some(ref v) = patch.coin {
        cfg.set_coin(v);
    }
    if let Some(v) = patch.flip_display {
        cfg.flip_display = v;
    }
    if let Some(v) = patch.invert_colors {
        cfg.invert_colors = v;
    }
    if let Some(ref c) = patch.city {
        cfg.set_city(c, patch.tz_offset_mins.is_none());
    }
    if let Some(ref v) = patch.timezone {
        set_str(&mut cfg.timezone, v);
        if (v.eq_ignore_ascii_case("UTC") || v.eq_ignore_ascii_case("UTC0"))
            && patch.tz_offset_mins.is_none()
        {
            cfg.tz_offset_mins = 0;
        }
    }
    if let Some(v) = patch.night_dim {
        cfg.night_dim = v;
    }
    if let Some(v) = patch.night_brightness {
        cfg.night_brightness = v.min(100);
    }
    if let Some(v) = patch.night_fade_mins {
        cfg.night_fade_mins = v.min(120);
    }
    if let Some(v) = patch.latitude {
        if v.is_finite() {
            cfg.latitude = v.clamp(-90.0, 90.0);
        }
    }
    if let Some(v) = patch.longitude {
        if v.is_finite() {
            cfg.longitude = v.clamp(-180.0, 180.0);
        }
    }
    if let Some(ref v) = patch.hostname {
        let clean = MinerConfig::sanitize_hostname(v);
        set_str(&mut cfg.hostname, &clean);
    }
    if let Some(v) = patch.mqtt_enabled {
        cfg.mqtt_enabled = v;
    }
    if let Some(ref v) = patch.mqtt_user {
        set_str(&mut cfg.mqtt_user, v);
    }
    if let Some(ref v) = patch.mqtt_pass {
        if v.as_str() != "********" {
            set_str(&mut cfg.mqtt_pass, v);
        }
    }
    if let Some(ref v) = patch.led_mode {
        cfg.set_led_mode(v);
    }
    if let Some(v) = patch.led_color {
        cfg.led_color = v & 0x00FF_FFFF;
    }
    if let Some(v) = patch.led_brightness {
        cfg.led_brightness = v.clamp(1, 100);
    }
    if let Some(v) = patch.led_screen_off {
        cfg.led_screen_off = v;
    }
    if let Some(v) = patch.temp_limit {
        cfg.temp_limit = v.min(95);
    }
    if let Some(cal) = patch.touch_cal {
        if cal[1] > cal[0] && cal[3] > cal[2] && cal[1] <= 4095 && cal[3] <= 4095 {
            cfg.touch_cal = cal;
        }
    }
    if let Some(v) = patch.temp_offset {
        cfg.temp_offset = v.clamp(-30, 30);
    }
    if let Some(ref v) = patch.static_ip {
        ip_changed |= set_str(&mut cfg.static_ip, v.trim());
    }
    if let Some(ref v) = patch.static_gw {
        ip_changed |= set_str(&mut cfg.static_gw, v.trim());
    }
    if let Some(ref v) = patch.static_mask {
        ip_changed |= set_str(&mut cfg.static_mask, v.trim());
    }
    if let Some(ref v) = patch.static_dns {
        ip_changed |= set_str(&mut cfg.static_dns, v.trim());
    }
    if let Some(v) = patch.auth_enabled {
        cfg.auth_enabled = v;
    }
    if let Some(ref v) = patch.auth_pass {
        if v.as_str() != "********" {
            set_str(&mut cfg.auth_pass, v.trim());
        }
    }

    (wifi_changed, ip_changed, pool_changed)
}

fn prepare_config_patch<C: Fn() -> MinerConfig>(
    req_buf: &[u8],
    total: usize,
    cl_hdr: usize,
    get_cfg: &C,
) -> Result<(Box<ConfigPatch>, bool), (bool, &'static str)> {
    let body = extract_req_body(req_buf, total, cl_hdr).map_err(|trunc| {
        if trunc {
            (true, "body truncated or oversized")
        } else {
            (false, "missing body")
        }
    })?;
    let mut unesc = [0u8; 160];
    let (patch, _) = serde_json_core::from_str_escaped::<ConfigPatch>(body, &mut unesc)
        .map_err(|_| (false, "invalid or oversized json"))?;
    let cur_cfg = get_cfg();
    if let Err(msg) = validate_config_patch(&patch, &cur_cfg) {
        return Err((false, msg));
    }
    let net_chg = patch_changes_network(&patch, &cur_cfg);
    Ok((Box::new(patch), net_chg))
}

fn extract_req_body<'a>(req_buf: &'a [u8], total: usize, cl_hdr: usize) -> Result<&'a str, bool> {
    let Some(hdr_end) = crate::find_http_header_end(&req_buf[..total]) else {
        return Err(false);
    };
    if cl_hdr > 0 && total < hdr_end.saturating_add(cl_hdr) {
        return Err(true); // Truncated / 413
    }
    let body_end = if cl_hdr > 0 {
        hdr_end + cl_hdr
    } else {
        total
    };
    core::str::from_utf8(&req_buf[hdr_end..body_end]).map_err(|_| false)
}

fn format_metrics_prom<const N: usize>(t: &WebTelemetry, out: &mut String<N>) {
    out.clear();
    let _ = write!(
        out,
        "# TYPE cyd_hashrate_khs gauge\ncyd_hashrate_khs {:.1}\ncyd_hashrate_1m_khs {:.1}\ncyd_hashrate_15m_khs {:.1}\ncyd_hashrate_1h_khs {:.1}\n\
         # TYPE cyd_shares_total counter\ncyd_shares_total{{result=\"accepted\"}} {}\ncyd_shares_total{{result=\"rejected\"}} {}\ncyd_shares_total{{result=\"stale\"}} {}\n\
         # TYPE cyd_best_diff gauge\ncyd_best_diff {:.3}\ncyd_pool_diff {:.1}\ncyd_pool_ping_ms {}\ncyd_tts_seconds {}\ncyd_pool_luck_pct {}\n\
         # TYPE cyd_temp_celsius gauge\ncyd_temp_celsius {:.1}\ncyd_thermal_throttle {}\ncyd_hw_false_hits {}\n\
         # TYPE cyd_heap_free_bytes gauge\ncyd_heap_free_bytes {}\ncyd_heap_min_free_bytes {}\n\
         # TYPE cyd_wifi_rssi_dbm gauge\ncyd_wifi_rssi_dbm {}\ncyd_pool_connected {}\n\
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
        t.heap_free,
        t.heap_min_free,
        t.wifi_rssi,
        u8::from(t.pool_connected),
        t.blocks_found,
        t.uptime_secs
    );
}

#[inline(never)]
fn build_probe_buf<F: Fn() -> WebTelemetry, const N: usize>(get_tel: &F, out: &mut String<N>) {
    let tel = get_tel();
    format_probe_json(&tel, out);
}

#[inline(never)]
fn build_status_buf<F: Fn() -> WebTelemetry, const N: usize>(get_tel: &F, out: &mut String<N>) {
    let tel = get_tel();
    format_status_json(&tel, out);
}

#[inline(never)]
fn build_config_buf<C: Fn() -> MinerConfig, const N: usize>(get_cfg: &C, out: &mut String<N>) {
    let cfg = get_cfg();
    format_config_json(&cfg, out);
}

#[inline(never)]
fn build_metrics_buf<F: Fn() -> WebTelemetry, const N: usize>(get_tel: &F, out: &mut String<N>) {
    let tel = get_tel();
    format_metrics_prom(&tel, out);
}

#[inline(never)]
fn build_history_buf<M: Fn() -> HistorySnapshot, const N: usize>(
    get_hist: &M,
    out: &mut String<N>,
) {
    let h = get_hist();
    format_history_json(&h, out);
}

#[inline(never)]
fn copy_str_buf<S: Fn() -> String<512>, const N: usize>(get_s: &S, out: &mut String<N>) {
    out.clear();
    let _ = out.push_str(get_s().as_str());
}

async fn write_http_response_inner(
    sock: &mut TcpSocket<'_>,
    status: &str,
    content_type: &str,
    gzip: bool,
    cacheable: bool,
    extra_hdr: &str,
    body: &[u8],
) {
    let mut hdr: String<320> = String::new();
    let enc = if gzip { "Content-Encoding: gzip\r\n" } else { "" };
    let cc = if cacheable {
        "Cache-Control: public, max-age=300\r\n"
    } else {
        ""
    };
    let _ = write!(
        hdr,
        "HTTP/1.1 {}\r\nContent-Type: {}\r\n{}{}{}Content-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n",
        status,
        content_type,
        enc,
        cc,
        extra_hdr,
        body.len()
    );
    let _ = sock.write_all(hdr.as_bytes()).await;
    let _ = sock.write_all(body).await;
    let _ = sock.flush().await;
}

async fn write_http_response(
    sock: &mut TcpSocket<'_>,
    status: &str,
    content_type: &str,
    body: &[u8],
) {
    write_http_response_inner(sock, status, content_type, false, false, "", body).await;
}

async fn reply_json_err<const N: usize>(
    sock: &mut TcpSocket<'_>,
    is_413: bool,
    msg: &str,
    with_ok_false: bool,
    json_buf: &mut String<N>,
) {
    json_buf.clear();
    let _ = json_buf.push_str(if with_ok_false {
        "{\"ok\":false,\"error\":"
    } else {
        "{\"error\":"
    });
    write_json_str(json_buf, msg);
    let _ = json_buf.push('}');
    let status = if is_413 {
        "413 Payload Too Large"
    } else {
        "400 Bad Request"
    };
    write_http_response(sock, status, "application/json", json_buf.as_bytes()).await;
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

async fn write_auth_required(sock: &mut TcpSocket<'_>) {
    write_http_response_inner(
        sock,
        "401 Unauthorized",
        "application/json",
        false,
        false,
        "WWW-Authenticate: Bearer realm=\"cyd-miner-rs\"\r\n",
        b"{\"error\":\"auth required\"}",
    )
    .await;
}

async fn finish_ota_reply<G: FnMut(WebAction) -> bool, const N: usize>(
    sock: &mut TcpSocket<'_>,
    res: Result<usize, &'static str>,
    json_buf: &mut String<N>,
    on_action: &mut G,
) {
    json_buf.clear();
    match res {
        Ok(written) => {
            let _ = write!(json_buf, "{{\"ok\":true,\"written\":{}}}", written);
            write_http_response(sock, "200 OK", "application/json", json_buf.as_bytes()).await;
            sock.close();
            Timer::after(Duration::from_millis(300)).await;
            on_action(WebAction::Reboot);
        }
        Err(msg) => {
            let _ = json_buf.push_str("{\"ok\":false,\"error\":");
            write_json_str(json_buf, msg);
            let _ = json_buf.push('}');
            write_http_response(
                sock,
                "500 Internal Server Error",
                "application/json",
                json_buf.as_bytes(),
            )
            .await;
        }
    }
}

pub async fn run_http_server<F, C, K, M, S, W, B, G, H, U>(
    stack: Stack<'static>,
    get_tel: F,
    get_cfg: C,
    get_cfg_gen: K,
    get_hist: M,
    get_scan: S,
    mut do_scan: W,
    is_ota_busy: B,
    mut on_action: G,
    mut on_ota: H,
    mut on_ota_url: U,
) -> !
where
    F: Fn() -> WebTelemetry,
    C: Fn() -> MinerConfig,
    K: Fn() -> u32,
    M: Fn() -> HistorySnapshot,
    S: Fn() -> String<512>,
    W: AsyncFnMut() -> String<512>,
    B: Fn() -> bool,
    G: FnMut(WebAction) -> bool,
    H: AsyncFnMut(&mut TcpSocket<'_>, &[u8], usize, Option<&str>, Option<[u8; 32]>) -> Result<usize, &'static str>,
    U: AsyncFnMut(&str, Option<[u8; 32]>) -> Result<usize, &'static str>,
{
    let mut rx_buf = [0u8; 1536];
    let mut tx_buf = [0u8; 1024];
    let mut req_buf = [0u8; 2560];
    let mut json_buf: String<2304> = String::new();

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
        while total < req_buf.len() {
            match embassy_time::with_timeout(
                Duration::from_millis(1000),
                sock.read(&mut req_buf[total..]),
            )
            .await
            {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => {
                    total += n;
                    if let Some(pos) = crate::find_http_header_end(&req_buf[..total]) {
                        hdr_end_pos = Some(pos);
                        break;
                    }
                }
            }
        }

        if total > 0 {
            LAST_HTTP_SECS.store(Instant::now().as_secs() as u32, Ordering::Relaxed);
            let hdr_end = hdr_end_pos.unwrap_or(total);
            let (method_buf, path_buf) = {
                let req_str = core::str::from_utf8(&req_buf[..hdr_end]).unwrap_or("");
                let first_line = req_str.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let m = parts.next().unwrap_or("");
                let p = parts.next().unwrap_or("/").split('?').next().unwrap_or("/");
                (crate::hstr::<8>(m), crate::hstr::<64>(p))
            };
            let method = method_buf.as_str();
            let path = path_buf.as_str();
            let cl_hdr = crate::parse_content_length(&req_buf[..hdr_end]);
            let ap_mode_now = get_tel().ap_mode;

            // Phase 2: Gate auth BEFORE sending `100 Continue` or reading body.
            let protected = (method == "POST"
                && !matches!(
                    path,
                    "/generate_204"
                        | "/hotspot-detect.html"
                        | "/ncsi.txt"
                        | "/connecttest.txt"
                        | "/fwlink"
                ))
                || (method == "GET" && matches!(path, "/api/config" | "/api/logs"));
            if protected {
                let auth_ok = {
                    let c = get_cfg();
                    match c.active_auth_pass() {
                        Some(p) => crate::check_http_auth(&req_buf[..hdr_end], p),
                        None => true,
                    }
                };
                if !auth_ok {
                    Timer::after(Duration::from_millis(250)).await;
                    write_auth_required(&mut sock).await;
                    sock.close();
                    Timer::after(Duration::from_millis(2)).await;
                    continue;
                }
            }

            let expects_100 = crate::find_http_header(&req_buf[..hdr_end], "expect")
                .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"));

            if (method, path) == ("POST", "/update") {
                if hdr_end_pos.is_none() {
                    write_http_response(&mut sock, "400 Bad Request", "application/json", b"{\"error\":\"missing headers\"}").await;
                    sock.close();
                    continue;
                }
                if cl_hdr < 1024 {
                    write_http_response(&mut sock, "400 Bad Request", "application/json", b"{\"ok\":false,\"error\":\"invalid content-length\"}").await;
                    sock.close();
                    continue;
                }
                if is_ota_busy() {
                    write_http_response(&mut sock, "409 Conflict", "application/json", b"{\"ok\":false,\"error\":\"ota already in progress\"}").await;
                    sock.close();
                    continue;
                }
                if expects_100 {
                    let _ = sock.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await;
                    let _ = sock.flush().await;
                }
            } else if method == "POST" && cl_hdr > 0 {
                if hdr_end.saturating_add(cl_hdr) > req_buf.len() {
                    reply_json_err(&mut sock, true, "body truncated or oversized", path != "/api/config", &mut json_buf).await;
                    sock.close();
                    continue;
                }
                if expects_100 && total < hdr_end + cl_hdr {
                    let _ = sock.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await;
                    let _ = sock.flush().await;
                }
                while total < hdr_end + cl_hdr {
                    match embassy_time::with_timeout(
                        Duration::from_millis(1000),
                        sock.read(&mut req_buf[total..hdr_end + cl_hdr]),
                    )
                    .await
                    {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                        Ok(Ok(n)) => total += n,
                    }
                }
            }

            let host_hdr = crate::find_http_header(&req_buf[..hdr_end], "host").unwrap_or("");
            match (method, path) {
                ("GET", "/") => {
                    if ap_mode_now && !host_hdr.is_empty() && !host_hdr.starts_with("192.168.4.1") {
                        let _ = sock
                            .write_all(b"HTTP/1.1 302 Found\r\nLocation: http://192.168.4.1/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        let _ = sock.flush().await;
                    } else {
                        write_http_response_inner(
                            &mut sock,
                            "200 OK",
                            "text/html; charset=utf-8",
                            true,
                            true,
                            "",
                            INDEX_HTML_GZ,
                        )
                        .await;
                    }
                }
                ("GET", "/probe") => {
                    build_probe_buf(&get_tel, &mut json_buf);
                    write_http_response(&mut sock, "200 OK", "application/json", json_buf.as_bytes()).await;
                }
                ("GET", "/api/status") | ("GET", "/status") => {
                    build_status_buf(&get_tel, &mut json_buf);
                    write_http_response(&mut sock, "200 OK", "application/json", json_buf.as_bytes()).await;
                }
                ("GET", "/api/config") => {
                    build_config_buf(&get_cfg, &mut json_buf);
                    write_http_response(&mut sock, "200 OK", "application/json", json_buf.as_bytes()).await;
                }
                ("GET", "/metrics") => {
                    build_metrics_buf(&get_tel, &mut json_buf);
                    write_http_response(&mut sock, "200 OK", "text/plain; version=0.0.4; charset=utf-8", json_buf.as_bytes()).await;
                }
                ("GET", "/api/history") => {
                    build_history_buf(&get_hist, &mut json_buf);
                    write_http_response(&mut sock, "200 OK", "application/json", json_buf.as_bytes()).await;
                }
                ("GET", "/api/captive") => {
                    write_http_response(
                        &mut sock,
                        "200 OK",
                        "application/captive+json",
                        b"{\"captive\":true,\"user-portal-url\":\"http://192.168.4.1/\"}",
                    )
                    .await;
                }
                ("GET", "/api/logs") => {
                    crate::logs::read_logs(&mut json_buf);
                    write_http_response(&mut sock, "200 OK", "text/plain; charset=utf-8", json_buf.as_bytes()).await;
                }
                ("GET", "/api/cities") => {
                    write_http_response_inner(&mut sock, "200 OK", "application/json", true, true, "", CITIES_JSON_GZ).await;
                }
                ("POST", "/api/config") => {
                    match prepare_config_patch(&req_buf, total, cl_hdr, &get_cfg) {
                        Ok((patch, net_chg)) => {
                            if net_chg {
                                write_http_response(&mut sock, "200 OK", "application/json", b"{\"ok\":true}").await;
                                sock.close();
                                Timer::after(Duration::from_millis(45)).await;
                                let _ = on_action(WebAction::UpdateConfig(patch));
                            } else {
                                let gen0 = get_cfg_gen();
                                if !on_action(WebAction::UpdateConfig(patch)) {
                                    write_http_response(&mut sock, "503 Service Unavailable", "application/json", b"{\"error\":\"config queue busy\"}").await;
                                } else {
                                    for _ in 0..80 {
                                        if get_cfg_gen() != gen0 {
                                            break;
                                        }
                                        Timer::after(Duration::from_millis(5)).await;
                                    }
                                    write_http_response(&mut sock, "200 OK", "application/json", b"{\"ok\":true}").await;
                                }
                            }
                        }
                        Err((is_413, msg)) => {
                            reply_json_err(&mut sock, is_413, msg, false, &mut json_buf).await;
                        }
                    }
                }
                ("GET", "/update") => {
                    write_http_response_inner(&mut sock, "200 OK", "text/html; charset=utf-8", true, true, "", UPDATE_HTML_GZ).await;
                }
                ("GET", "/api/system/update") => {
                    {
                        let tel = get_tel();
                        json_buf.clear();
                        let _ = write!(
                            json_buf,
                            concat!(
                                "{{\"boardModel\":\"ESP32-2432S028R\",\"hasDualOta\":{},\"authEnabled\":{},\"version\":\"",
                                env!("CARGO_PKG_VERSION"),
                                "-rs\",\"slot\":\"{}\"}}"
                            ),
                            tel.has_dual_ota, tel.auth_enabled, tel.ota_slot
                        );
                    }
                    write_http_response(&mut sock, "200 OK", "application/json", json_buf.as_bytes()).await;
                }
                ("POST", "/update") => {
                    let mut b_buf: String<128> = String::new();
                    if let Some(b) = parse_boundary(&req_buf[..hdr_end]) {
                        let _ = b_buf.push_str(b);
                    }
                    let b_opt = if b_buf.is_empty() { None } else { Some(b_buf.as_str()) };
                    let sha_opt = crate::find_http_header(&req_buf[..hdr_end], "x-firmware-sha256")
                        .and_then(parse_sha256_hex);
                    let res = on_ota(&mut sock, &req_buf[hdr_end..total], cl_hdr, b_opt, sha_opt).await;
                    finish_ota_reply(&mut sock, res, &mut json_buf, &mut on_action).await;
                }
                ("POST", "/api/ota_url") => {
                    let mut url_s: String<768> = String::new();
                    let mut sha_s: String<72> = String::new();
                    let parse_res = extract_req_body(&req_buf, total, cl_hdr).map_err(|t| {
                        (t, if t { "body truncated or oversized" } else { "missing body" })
                    }).and_then(|body| {
                        let u = crate::json_str(body, &["url"]).ok_or((false, "invalid json: missing url"))?;
                        if url_s.push_str(u).is_err() {
                            return Err((false, "ota url too long"));
                        }
                        if let Some(sh) = crate::json_str(body, &["sha256"]) {
                            let _ = sha_s.push_str(sh);
                        }
                        Ok(())
                    });
                    match parse_res {
                        Ok(()) => {
                            let sha_opt = if sha_s.is_empty() { None } else { parse_sha256_hex(sha_s.as_str()) };
                            let res = on_ota_url(url_s.as_str(), sha_opt).await;
                            finish_ota_reply(&mut sock, res, &mut json_buf, &mut on_action).await;
                        }
                        Err((is_413, msg)) => {
                            reply_json_err(&mut sock, is_413, msg, true, &mut json_buf).await;
                        }
                    }
                }
                ("POST", "/api/touch/calibrate") => {
                    let _ = on_action(WebAction::CalibrateTouch);
                    write_http_response(&mut sock, "200 OK", "application/json", b"{\"ok\":true}").await;
                }
                ("POST", "/api/pools/test") => {
                    let mut host_s: String<64> = String::new();
                    let mut port_v = 0u16;
                    let parse_res = extract_req_body(&req_buf, total, cl_hdr).map_err(|t| {
                        (t, if t { "body truncated or oversized" } else { "missing body" })
                    }).and_then(|body| {
                        let h = crate::json_str(body, &["host"]).ok_or((false, "invalid json"))?;
                        let p = crate::json_u32(body, &["port"]).unwrap_or(0);
                        if p == 0 || p > 65535 || h.trim().is_empty() || host_s.push_str(h.trim()).is_err() {
                            return Err((false, "valid host and port required"));
                        }
                        port_v = p as u16;
                        Ok(())
                    });
                    match parse_res {
                        Ok(()) => {
                            let ip_opt = crate::resolve_host(stack, host_s.as_str()).await;
                            json_buf.clear();
                            if let Some(ip) = ip_opt {
                                let mut trx = [0u8; 64];
                                let mut ttx = [0u8; 64];
                                let mut tsock = TcpSocket::new(stack, &mut trx, &mut ttx);
                                tsock.set_timeout(Some(Duration::from_secs(4)));
                                let t0 = Instant::now();
                                if tsock.connect((ip, port_v)).await.is_ok() {
                                    let ms = t0.elapsed().as_millis();
                                    tsock.abort();
                                    let _ = write!(json_buf, "{{\"ok\":true,\"latency_ms\":{}}}", ms);
                                } else {
                                    let _ = json_buf.push_str("{\"ok\":false,\"error\":\"connect failed\"}");
                                }
                            } else {
                                let _ = json_buf.push_str("{\"ok\":false,\"error\":\"dns failed\"}");
                            }
                            write_http_response(&mut sock, "200 OK", "application/json", json_buf.as_bytes()).await;
                        }
                        Err((is_413, msg)) => {
                            reply_json_err(&mut sock, is_413, msg, true, &mut json_buf).await;
                        }
                    }
                }
                ("GET", "/api/wifi/scan") => {
                    copy_str_buf(&get_scan, &mut json_buf);
                    write_http_response(&mut sock, "200 OK", "application/json", json_buf.as_bytes()).await;
                }
                ("POST", "/api/wifi/scan") => {
                    let scan = do_scan().await;
                    json_buf.clear();
                    let _ = json_buf.push_str(scan.as_str());
                    drop(scan);
                    write_http_response(&mut sock, "200 OK", "application/json", json_buf.as_bytes()).await;
                }
                ("POST", "/api/identify") => {
                    let _ = on_action(WebAction::Identify);
                    write_http_response(&mut sock, "200 OK", "application/json", b"{\"ok\":true,\"identifying\":true}").await;
                }
                ("POST", "/api/preview") => {
                    match extract_req_body(&req_buf, total, cl_hdr) {
                        Ok(body) => {
                            if let Some(p) = parse_preview_patch(body) {
                                let _ = on_action(WebAction::Preview(p));
                                write_http_response(&mut sock, "200 OK", "application/json", b"{\"ok\":true}").await;
                            } else {
                                reply_json_err(&mut sock, false, "invalid json", true, &mut json_buf).await;
                            }
                        }
                        Err(t) => reply_json_err(&mut sock, t, if t { "body truncated" } else { "missing body" }, true, &mut json_buf).await,
                    }
                }
                ("POST", "/api/screen") => {
                    match extract_req_body(&req_buf, total, cl_hdr) {
                        Ok(body) => {
                            let next = crate::json_bool(body, &["on"]).unwrap_or_else(|| !get_tel().screen_on);
                            let _ = on_action(WebAction::SetScreen(next));
                            json_buf.clear();
                            let _ = write!(json_buf, "{{\"ok\":true,\"screen_on\":{}}}", next);
                            write_http_response(&mut sock, "200 OK", "application/json", json_buf.as_bytes()).await;
                        }
                        Err(t) => reply_json_err(&mut sock, t, if t { "body truncated" } else { "missing body" }, true, &mut json_buf).await,
                    }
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
                            "Retry-After: 5\r\n",
                            b"too many sse clients",
                        )
                        .await;
                    } else {
                        let _guard = SseGuard;
                        sock.set_timeout(Some(Duration::from_secs(15)));
                        if sock
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\nAccess-Control-Allow-Origin: *\r\n\r\n")
                            .await
                            .is_ok()
                        {
                            let (mut prev_ok, mut prev_blk) = {
                                let t = get_tel();
                                (t.shares_ok, t.blocks_found)
                            };
                            let mut sse_rx = [0u8; 64];
                            'sse: loop {
                                let ev_share = {
                                    let tel = get_tel();
                                    let share = (tel.shares_ok > prev_ok).then(|| {
                                        prev_ok = tel.shares_ok;
                                        json_buf.clear();
                                        let _ = write!(
                                            json_buf,
                                            "event: share\ndata: {{\"shares_ok\":{},\"session_best\":{:.3}}}\n\n",
                                            tel.shares_ok, tel.session_best
                                        );
                                    });
                                    share.is_some()
                                };
                                if ev_share && sock.write_all(json_buf.as_bytes()).await.is_err() {
                                    break;
                                }
                                let ev_blk = {
                                    let tel = get_tel();
                                    let blk = (tel.blocks_found > prev_blk).then(|| {
                                        prev_blk = tel.blocks_found;
                                        json_buf.clear();
                                        let _ = write!(
                                            json_buf,
                                            "event: block\ndata: {{\"blocks_found\":{}}}\n\n",
                                            tel.blocks_found
                                        );
                                    });
                                    blk.is_some()
                                };
                                if ev_blk && sock.write_all(json_buf.as_bytes()).await.is_err() {
                                    break;
                                }
                                {
                                    let tel = get_tel();
                                    json_buf.clear();
                                    let _ = json_buf.push_str("event: state\ndata: ");
                                    append_status_json(&tel, &mut json_buf);
                                    let _ = json_buf.push_str("\n\n");
                                }
                                if sock.write_all(json_buf.as_bytes()).await.is_err()
                                    || sock.flush().await.is_err()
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
                                        | embassy_futures::select::Either::Second(Err(_)) => break 'sse,
                                        embassy_futures::select::Either::Second(Ok(_)) => {}
                                    }
                                }
                                if !stack.is_link_up() {
                                    break;
                                }
                            }
                        }
                    }
                }
                ("POST", "/api/reboot") => {
                    write_http_response(&mut sock, "200 OK", "application/json", b"{\"ok\":true,\"rebooting\":true}").await;
                    sock.close();
                    Timer::after(Duration::from_millis(250)).await;
                    let _ = on_action(WebAction::Reboot);
                }
                ("POST", "/api/reset") => {
                    write_http_response(&mut sock, "200 OK", "application/json", b"{\"ok\":true,\"resetting\":true}").await;
                    sock.close();
                    Timer::after(Duration::from_millis(250)).await;
                    let _ = on_action(WebAction::FactoryReset);
                }
                ("GET", "/generate_204")
                | ("GET", "/hotspot-detect.html")
                | ("GET", "/ncsi.txt")
                | ("GET", "/connecttest.txt")
                | ("GET", "/fwlink")
                | ("GET", "/canonical.html")
                | ("GET", "/success.txt") => {
                    let _ = sock
                        .write_all(b"HTTP/1.1 302 Found\r\nLocation: http://192.168.4.1/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                    let _ = sock.flush().await;
                }
                ("GET", _) if ap_mode_now && !path.starts_with("/api/") && !host_hdr.starts_with("192.168.4.1") => {
                    let _ = sock
                        .write_all(b"HTTP/1.1 302 Found\r\nLocation: http://192.168.4.1/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                    let _ = sock.flush().await;
                }
                ("OPTIONS", _) => {
                    write_http_response(&mut sock, "204 No Content", "text/plain", b"").await;
                }
                _ => {
                    write_http_response(&mut sock, "404 Not Found", "application/json", b"{\"error\":\"not found\"}").await;
                }
            }
        }

        sock.close();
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
