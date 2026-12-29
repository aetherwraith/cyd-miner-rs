//! Persistent flash configuration for `cyd-miner-rs`.
//!
//! Stores a CRC32-verified JSON blob in a dedicated flash sector at `0x3F0000`
//! (near the end of the 4 MB flash), avoiding SPIFFS overhead.

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicU8, AtomicU32, Ordering};
use esp_hal::Blocking;
use esp_hal::flash::Flash;
use heapless::String;

pub const CONFIG_FLASH_OFFSET: u32 = 0x3F_0000;
pub const CONFIG_FLASH_OFFSET_B: u32 = 0x3F_1000;
/// Full 64 KB `config` partition (`0x3F0000..0x400000`) rotated across 16 × 4 KB sectors (8× flash endurance).
const CONFIG_RING_SLOTS: u8 = 16;
const MAGIC_V1: [u8; 4] = *b"CYDR";
const MAGIC_V2: [u8; 4] = *b"CYD2";
const MAGIC_V3: [u8; 4] = *b"CYD3"; // Header (ver+len+seq) included in CRC32 alongside JSON payload
const SCHEMA_VERSION: u16 = 1;
const SECTOR_SIZE: usize = 4096;
const CONFIG_BUF_WORDS: usize = 1024; // Full 4096 B flash sector (4080 B JSON payload capacity)
const CONFIG_BUF_BYTES: usize = CONFIG_BUF_WORDS * 4;

static ACTIVE_SLOT: AtomicU8 = AtomicU8::new(0);
static NEXT_SEQ: AtomicU32 = AtomicU32::new(1);

/// Monotonic ping-pong config flash write counter (lifetime wear indicator for `/api/diag`).
pub fn config_flash_seq() -> u32 {
    NEXT_SEQ.load(Ordering::Relaxed)
}

const DEFAULT_ACCENT_RGB: u32 = 0x0000_F2FE; // Wotcha electric cyan (#00F2FE)

pub fn default_touch_cal() -> [u16; 4] {
    [300, 3800, 300, 3800]
}

#[derive(Clone)]
pub struct PoolParams {
    pub host: String<64>,
    pub port: u16,
    pub user: String<128>,
    pub pass: String<32>,
    pub suggest_diff: u32,
    pub extranonce_sub: bool,
}

#[derive(Clone)]
pub struct MinerConfig {
    pub ssid: String<32>,
    pub wifi_pw: String<64>,
    pub pool_host: String<64>,
    pub pool_port: u16,
    pub wallet: String<96>,
    pub worker: String<24>,
    pub pool_pw: String<32>,
    pub brightness: u8,
    pub backup_pool_host: String<64>,
    pub backup_pool_port: u16,
    pub backup_wallet: String<96>,
    pub tz_offset_mins: i16,
    pub screen_timeout_mins: u8,
    pub led_enabled: bool,
    pub mqtt_host: String<64>,
    pub mqtt_port: u16,
    pub mqtt_topic: String<40>,
    pub currency: String<8>,
    pub accent_rgb: u32,
    pub auto_brightness: bool,
    pub pool_suggest_diff: u32,
    pub pool_extranonce_sub: bool,
    pub backup_worker: String<24>,
    pub backup_pool_pw: String<32>,
    pub backup_suggest_diff: u32,
    pub backup_extranonce_sub: bool,
    pub coin: String<8>,
    pub flip_display: bool,
    pub invert_colors: bool,
    pub timezone: String<48>,
    pub night_dim: bool,
    pub night_brightness: u8,
    pub night_fade_mins: u8,
    pub latitude: f32,
    pub longitude: f32,
    pub blocks_found: u32,
    pub best_diff: f64,
    pub hostname: String<24>,
    pub mqtt_enabled: bool,
    pub mqtt_user: String<32>,
    pub mqtt_pass: String<64>,
    pub led_mode: String<12>,
    pub led_color: u32,
    pub led_brightness: u8,
    pub led_screen_off: bool,
    pub temp_limit: u8,
    pub shares_ok_total: u32,
    pub shares_rej_total: u32,
    pub shares_stale_total: u32,
    pub touch_cal: [u16; 4],
    pub temp_offset: i8,
    pub static_ip: String<16>,
    pub static_gw: String<16>,
    pub static_mask: String<16>,
    pub static_dns: String<16>,
    pub auth_enabled: bool,
    pub auth_pass: String<32>,
    pub env_temp_offset: f32,
    pub env_idle_offset: f32,
    pub env_temp_limit: f32,
    pub qnh_hpa: f32,
    pub auto_qnh: bool,
    pub use_fahrenheit: bool,
    pub mining_enabled: bool,
    pub env_auto_cycle: bool,
    pub env_cycle_secs: u16,
    pub chain_api_url: String<96>,
    pub alert_url: String<160>,
    pub night_start_mins: i16,
    pub night_end_mins: i16,
    pub ota_require_sha256: bool,
    pub mine_start_mins: i16,
    pub mine_end_mins: i16,
    pub ntp_host: String<48>,
    pub ota_hmac_key: String<32>,
    pub dac_chime: bool,
    pub local_only_chain: bool,
    pub night_clock: bool,
    pub st7789: bool,
    pub ina_shunt_mohm: u16,
    pub bgr_display: bool,
    pub clock_12h: bool,
    pub night_clock_color: u8,
    pub co2_alert_ppm: u16,
    pub mold_alert: bool,
    pub tls_pin: String<64>,
    pub mqtt_tls_pin: String<64>,
    pub eco_mode: bool,
}

#[derive(Clone, Copy, Default)]
pub struct PatchApplied {
    pub any: bool,
    pub wifi: bool,
    pub ip: bool,
    pub pool: bool,
}

impl Default for MinerConfig {
    fn default() -> Self {
        Self {
            ssid: String::new(),
            wifi_pw: String::new(),
            pool_host: crate::hstr("public-pool.io"),
            pool_port: 21496,
            wallet: String::new(),
            worker: crate::hstr("cyd-rs"),
            pool_pw: crate::hstr("x"),
            brightness: 25,
            backup_pool_host: String::new(),
            backup_pool_port: 3333,
            backup_wallet: String::new(),
            tz_offset_mins: 0,
            screen_timeout_mins: 0,
            led_enabled: true,
            mqtt_host: String::new(),
            mqtt_port: 1883,
            mqtt_topic: String::new(),
            currency: crate::hstr("gbp"),
            accent_rgb: DEFAULT_ACCENT_RGB,
            auto_brightness: true,
            pool_suggest_diff: 0,
            pool_extranonce_sub: false,
            backup_worker: String::new(),
            backup_pool_pw: crate::hstr("x"),
            backup_suggest_diff: 0,
            backup_extranonce_sub: false,
            coin: crate::hstr("auto"),
            flip_display: false,
            invert_colors: false,
            timezone: crate::hstr("UTC0"),
            night_dim: false,
            night_brightness: 8,
            night_fade_mins: 30,
            latitude: 51.5074,
            longitude: -0.1278,
            blocks_found: 0,
            best_diff: 0.0,
            hostname: String::new(),
            mqtt_enabled: true,
            mqtt_user: String::new(),
            mqtt_pass: String::new(),
            led_mode: crate::hstr("status"),
            led_color: DEFAULT_ACCENT_RGB,
            led_brightness: 40,
            led_screen_off: false,
            temp_limit: 85,
            shares_ok_total: 0,
            shares_rej_total: 0,
            shares_stale_total: 0,
            touch_cal: default_touch_cal(),
            temp_offset: 0,
            static_ip: String::new(),
            static_gw: String::new(),
            static_mask: String::new(),
            static_dns: String::new(),
            auth_enabled: false,
            auth_pass: String::new(),
            env_temp_offset: 0.0,
            env_idle_offset: 0.0,
            env_temp_limit: 0.0,
            qnh_hpa: 1013.25,
            auto_qnh: true,
            use_fahrenheit: false,
            mining_enabled: true,
            env_auto_cycle: false,
            env_cycle_secs: 10,
            chain_api_url: String::new(),
            alert_url: String::new(),
            night_start_mins: -1,
            night_end_mins: -1,
            ota_require_sha256: false,
            mine_start_mins: -1,
            mine_end_mins: -1,
            ntp_host: String::new(),
            ota_hmac_key: String::new(),
            dac_chime: false,
            local_only_chain: false,
            night_clock: false,
            st7789: false,
            ina_shunt_mohm: 100,
            bgr_display: false,
            clock_12h: false,
            night_clock_color: 0,
            co2_alert_ppm: 0,
            mold_alert: false,
            tls_pin: String::new(),
            mqtt_tls_pin: String::new(),
            eco_mode: false,
        }
    }
}

/// Assign `val` into bounded `heapless::String` `dst` if it fits and differs; returns `true` if changed.
pub fn set_str_bounded<const N: usize>(dst: &mut String<N>, val: &str) -> bool {
    if dst.as_str() == val || val.len() > dst.capacity() {
        return false;
    }
    dst.clear();
    let _ = dst.push_str(val);
    true
}

/// Split combined `wallet.worker` Stratum identity into bounded `wallet` and `worker` fields.
pub fn split_user_worker(wallet: &mut String<96>, worker: &mut String<24>, full_user: &str) -> bool {
    if let Some((u, w)) = full_user.rsplit_once('.')
        && u.len() <= wallet.capacity()
    {
        let c1 = set_str_bounded(wallet, u);
        let truncated_w = crate::hstr::<24>(w);
        let c2 = set_str_bounded(worker, &truncated_w);
        return c1 || c2;
    }
    if full_user.len() > wallet.capacity() {
        return false;
    }
    let c1 = set_str_bounded(wallet, full_user);
    let c2 = if !full_user.contains('.') && !worker.is_empty() {
        worker.clear();
        true
    } else {
        false
    };
    c1 || c2
}

fn format_stratum_user(wallet: &str, worker: &str) -> String<128> {
    let mut user: String<128> = String::new();
    let base = if !worker.is_empty() {
        wallet.rsplit_once('.').map(|(a, _)| a).unwrap_or(wallet)
    } else {
        wallet
    };
    let _ = user.push_str(base);
    if !worker.is_empty() {
        if !user.is_empty() {
            let _ = user.push('.');
        }
        let _ = user.push_str(worker);
    }
    user
}

impl MinerConfig {
    /// Sanitized device hostname used for mDNS, HTTP status, and MQTT (falls back to `worker` or `"cyd-rs"`).
    pub fn resolved_hostname(&self) -> String<24> {
        if !self.hostname.is_empty() {
            return self.hostname.clone();
        }
        let clean = Self::sanitize_hostname(&self.worker);
        if clean.is_empty() {
            crate::hstr("cyd-rs")
        } else {
            clean
        }
    }

    /// Detect `"btc"` vs `"bch"` from explicit `coin` setting or active pool host / CashAddr wallet.
    pub fn resolved_coin(&self, use_backup: bool) -> &'static str {
        if self.coin.as_str().eq_ignore_ascii_case("btc") {
            return "btc";
        }
        if self.coin.as_str().eq_ignore_ascii_case("bch") {
            return "bch";
        }
        let p = self.pool_params(use_backup);
        let h = p.host.as_str();
        // Match domain token or explicit bitcoincash label (not substrings like workbench)
        if h.split(['.', '-', '_'])
            .any(|tok| tok.eq_ignore_ascii_case("bch") || tok.eq_ignore_ascii_case("bitcoincash"))
        {
            return "bch";
        }
        let u = p.user.as_str().split('.').next().unwrap_or("");
        if (u.len() >= 12 && u.as_bytes()[..12].eq_ignore_ascii_case(b"bitcoincash:"))
            || ((u.starts_with(['q', 'p', 'Q', 'P'])) && u.len() >= 40)
        {
            return "bch";
        }
        "btc"
    }

    /// Resolve active pool parameters (Primary or symmetric Backup) in AxeForge/Bitaxe style.
    pub fn pool_params(&self, use_backup: bool) -> PoolParams {
        if use_backup && !self.backup_pool_host.is_empty() {
            let user = if self.backup_wallet.is_empty() {
                let w = if self.backup_worker.is_empty() {
                    self.worker.as_str()
                } else {
                    self.backup_worker.as_str()
                };
                format_stratum_user(&self.wallet, w)
            } else {
                format_stratum_user(&self.backup_wallet, &self.backup_worker)
            };
            let pass = if self.backup_pool_pw.is_empty() {
                crate::hstr("x")
            } else {
                self.backup_pool_pw.clone()
            };
            PoolParams {
                host: self.backup_pool_host.clone(),
                port: self.backup_pool_port,
                user,
                pass,
                suggest_diff: self.backup_suggest_diff,
                extranonce_sub: self.backup_extranonce_sub,
            }
        } else {
            let pass = if self.pool_pw.is_empty() {
                crate::hstr("x")
            } else {
                self.pool_pw.clone()
            };
            PoolParams {
                host: self.pool_host.clone(),
                port: self.pool_port,
                user: format_stratum_user(&self.wallet, &self.worker),
                pass,
                suggest_diff: self.pool_suggest_diff,
                extranonce_sub: self.pool_extranonce_sub,
            }
        }
    }

    pub fn active_flash_offset() -> u32 {
        let slot = ACTIVE_SLOT.load(Ordering::Relaxed) % CONFIG_RING_SLOTS;
        CONFIG_FLASH_OFFSET + (slot as u32) * (SECTOR_SIZE as u32)
    }

    /// Optional Web/API password when `auth_enabled` is true and a non-empty password is set.
    pub fn active_auth_pass(&self) -> Option<&str> {
        (self.auth_enabled && !self.auth_pass.is_empty()).then_some(self.auth_pass.as_str())
    }

    /// Sanitize an mDNS/MQTT-safe hostname (ASCII alphanumeric + `-` / `_`, max 24 chars).
    pub fn sanitize_hostname(raw: &str) -> String<24> {
        let mut out: String<24> = String::new();
        for ch in raw.trim_ascii().chars() {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                let _ = out.push(ch);
            }
        }
        out
    }

    /// Sanitize an MQTT topic prefix (no wildcards `+`/`#` or whitespace).
    pub fn sanitize_mqtt_topic(raw: &str) -> String<40> {
        let mut out: String<40> = String::new();
        for ch in raw.trim_ascii().chars() {
            if !matches!(ch, '+' | '#' | ' ' | '\t' | '\r' | '\n') {
                let _ = out.push(ch);
            }
        }
        out
    }

    fn set_enum_str<const N: usize>(dst: &mut String<N>, v: &str, allowed: &[&str]) -> bool {
        let t = v.trim_ascii();
        if let Some(&canon) = allowed.iter().find(|&&a| t.eq_ignore_ascii_case(a)) {
            dst.clear();
            let _ = dst.push_str(canon);
            true
        } else {
            false
        }
    }

    pub fn set_led_mode(&mut self, v: &str) -> bool {
        if Self::set_enum_str(&mut self.led_mode, v, &["off", "status", "steady"]) {
            self.led_enabled = self.led_mode.as_str() != "off";
            true
        } else {
            false
        }
    }

    pub fn set_city(&mut self, city: &str, reset_offset: bool) -> bool {
        if let Some((_, lat, lon, tz)) = crate::time::lookup_city(city) {
            let mut changed =
                (self.latitude - lat).abs() > 1e-5 || (self.longitude - lon).abs() > 1e-5;
            self.latitude = lat;
            self.longitude = lon;
            changed |= set_str_bounded(&mut self.timezone, tz);
            if reset_offset && self.tz_offset_mins != 0 {
                self.tz_offset_mins = 0;
                changed = true;
            }
            changed
        } else {
            false
        }
    }

    pub fn set_coin(&mut self, v: &str) -> bool {
        Self::set_enum_str(&mut self.coin, v, &["auto", "btc", "bch"])
    }

    pub fn set_currency(&mut self, v: &str) -> bool {
        Self::set_enum_str(&mut self.currency, v, &["gbp", "usd", "eur"])
    }

    pub fn set_tz(&mut self, v: &str, reset_offset: bool) -> bool {
        let t = v.trim_ascii();
        if let Ok(hrs) = t.parse::<i16>() {
            let mins = hrs.clamp(-12, 14) * 60;
            let c1 = self.tz_offset_mins != mins;
            self.tz_offset_mins = mins;
            let c2 = set_str_bounded(&mut self.timezone, "UTC0");
            return c1 || c2;
        }
        if t.len() > self.timezone.capacity() {
            return false;
        }
        let mut changed = set_str_bounded(&mut self.timezone, t);
        if reset_offset
            && (t.eq_ignore_ascii_case("UTC") || t.eq_ignore_ascii_case("UTC0"))
            && self.tz_offset_mins != 0
        {
            self.tz_offset_mins = 0;
            changed = true;
        }
        changed
    }

    pub fn set_night(&mut self, enabled: bool, br: Option<u8>, fade: Option<u8>) -> bool {
        let mut changed = self.night_dim != enabled;
        self.night_dim = enabled;
        if let Some(b) = br {
            let v = b.min(100);
            changed |= self.night_brightness != v;
            self.night_brightness = v;
        }
        if let Some(f) = fade {
            let v = f.min(120);
            changed |= self.night_fade_mins != v;
            self.night_fade_mins = v;
        }
        changed
    }

    pub fn set_temp_limit(&mut self, v: u8) -> bool {
        let c = v.min(95);
        let changed = self.temp_limit != c;
        self.temp_limit = c;
        changed
    }

    pub fn set_temp_offset(&mut self, v: i8) -> bool {
        let c = v.clamp(-30, 30);
        let changed = self.temp_offset != c;
        self.temp_offset = c;
        changed
    }

    pub fn set_accent_hex(&mut self, s: &str) -> bool {
        if let Some(rgb) = crate::parse_hex_rgb(s) {
            let changed = self.accent_rgb != rgb;
            self.accent_rgb = rgb;
            return changed;
        }
        false
    }

    pub fn sync_stats(&mut self, best_diff: f64, ok: u32, rej: u32, stale: u32) {
        self.best_diff = self.best_diff.max(best_diff);
        self.shares_ok_total = ok;
        self.shares_rej_total = rej;
        self.shares_stale_total = stale;
    }

    /// Decode a `MinerConfig` JSON object saved in flash without `serde`.
    pub fn from_json(body: &str) -> Result<Self, &'static str> {
        let mut cfg = Self::default();
        let _ = cfg.apply_json(body, false)?;
        Ok(cfg)
    }

    /// Apply a JSON config object onto `self` (shared by both flash load with `from_web = false`
    /// and `POST /api/config` with `from_web = true`), returning granular change flags.
    pub fn apply_json(&mut self, body: &str, from_web: bool) -> Result<PatchApplied, &'static str> {
        let mut res = PatchApplied::default();
        let mut best_diff_milli: u32 = 0;
        let mut saw_led_mode = false;
        let mut led_en_patch: Option<bool> = None;
        let strict = from_web;
        let mut sbuf = [0u8; 160];

        crate::walk_json_object(body, |key, raw| {
            if raw == "null" {
                return Ok(());
            }
            match key {
                "ssid" => {
                    let v = unescape_json_into(raw, &mut sbuf, 32, strict)?;
                    if set_str_bounded(&mut self.ssid, v) {
                        res.wifi = true;
                        res.any = true;
                    }
                }
                "wifi_pw" => {
                    let v = unescape_json_into(raw, &mut sbuf, 64, strict)?;
                    if (!from_web || v != "********") && set_str_bounded(&mut self.wifi_pw, v) {
                        res.wifi = true;
                        res.any = true;
                    }
                }
                "pool_host" | "stratumURL" => {
                    let v = unescape_json_into(raw, &mut sbuf, 64, strict)?.trim_ascii();
                    if set_str_bounded(&mut self.pool_host, v) {
                        res.pool = true;
                        res.any = true;
                    }
                }
                "pool_port" | "stratumPort" => {
                    let v = parse_i64_json(raw, 0, 65535)? as u16;
                    if self.pool_port != v {
                        self.pool_port = v;
                        res.pool = true;
                        res.any = true;
                    }
                }
                "wallet" => {
                    let v = unescape_json_into(raw, &mut sbuf, 96, strict)?;
                    if set_str_bounded(&mut self.wallet, v) {
                        res.pool = true;
                        res.any = true;
                    }
                }
                "worker" => {
                    let v = unescape_json_into(raw, &mut sbuf, 24, strict)?;
                    if set_str_bounded(&mut self.worker, v) {
                        res.pool = true;
                        res.any = true;
                    }
                }
                "stratumUser" | "stratum_user" => {
                    let v = unescape_json_into(raw, &mut sbuf, 128, strict)?;
                    if split_user_worker(&mut self.wallet, &mut self.worker, v) {
                        res.pool = true;
                        res.any = true;
                    }
                }
                "pool_pw" | "stratumPassword" => {
                    let v = unescape_json_into(raw, &mut sbuf, 32, strict)?;
                    if (!from_web || v != "********") && set_str_bounded(&mut self.pool_pw, v) {
                        res.pool = true;
                        res.any = true;
                    }
                }
                "pool_suggest_diff" | "stratumSuggestedDifficulty" => {
                    let v = parse_i64_json(raw, 0, u32::MAX as i64)? as u32;
                    if self.pool_suggest_diff != v {
                        self.pool_suggest_diff = v;
                        res.pool = true;
                        res.any = true;
                    }
                }
                "pool_extranonce_sub" | "stratumExtranonceSubscribe" => {
                    let v = json_val_bool(raw)?;
                    if self.pool_extranonce_sub != v {
                        self.pool_extranonce_sub = v;
                        res.pool = true;
                        res.any = true;
                    }
                }
                "backup_pool_host" | "fallbackStratumURL" => {
                    let v = unescape_json_into(raw, &mut sbuf, 64, strict)?.trim_ascii();
                    if set_str_bounded(&mut self.backup_pool_host, v) {
                        res.pool = true;
                        res.any = true;
                    }
                }
                "backup_pool_port" | "fallbackStratumPort" => {
                    let v = parse_i64_json(raw, 0, 65535)? as u16;
                    if self.backup_pool_port != v {
                        self.backup_pool_port = v;
                        res.pool = true;
                        res.any = true;
                    }
                }
                "backup_wallet" => {
                    let v = unescape_json_into(raw, &mut sbuf, 96, strict)?;
                    if set_str_bounded(&mut self.backup_wallet, v) {
                        res.pool = true;
                        res.any = true;
                    }
                }
                "backup_worker" => {
                    let v = unescape_json_into(raw, &mut sbuf, 24, strict)?;
                    if set_str_bounded(&mut self.backup_worker, v) {
                        res.pool = true;
                        res.any = true;
                    }
                }
                "fallbackStratumUser" | "fallback_stratum_user" => {
                    let v = unescape_json_into(raw, &mut sbuf, 128, strict)?;
                    if split_user_worker(&mut self.backup_wallet, &mut self.backup_worker, v) {
                        res.pool = true;
                        res.any = true;
                    }
                }
                "backup_pool_pw" | "fallbackStratumPassword" => {
                    let v = unescape_json_into(raw, &mut sbuf, 32, strict)?;
                    if (!from_web || v != "********")
                        && set_str_bounded(&mut self.backup_pool_pw, v)
                    {
                        res.pool = true;
                        res.any = true;
                    }
                }
                "backup_suggest_diff" | "fallbackStratumSuggestedDifficulty" => {
                    let v = parse_i64_json(raw, 0, u32::MAX as i64)? as u32;
                    if self.backup_suggest_diff != v {
                        self.backup_suggest_diff = v;
                        res.pool = true;
                        res.any = true;
                    }
                }
                "backup_extranonce_sub" | "fallbackStratumExtranonceSubscribe" => {
                    let v = json_val_bool(raw)?;
                    if self.backup_extranonce_sub != v {
                        self.backup_extranonce_sub = v;
                        res.pool = true;
                        res.any = true;
                    }
                }
                "brightness" => {
                    let v = (parse_i64_json(raw, 0, 255)? as u8).clamp(1, 100);
                    if self.brightness != v {
                        self.brightness = v;
                        res.any = true;
                    }
                }
                "tz_offset_mins" => {
                    let v = (parse_i64_json(raw, -32768, 32767)? as i16).clamp(-720, 840);
                    if self.tz_offset_mins != v {
                        self.tz_offset_mins = v;
                        res.any = true;
                    }
                }
                "screen_timeout_mins" => {
                    let v = parse_i64_json(raw, 0, 255)? as u8;
                    if self.screen_timeout_mins != v {
                        self.screen_timeout_mins = v;
                        res.any = true;
                    }
                }
                "led_enabled" => {
                    led_en_patch = Some(json_val_bool(raw)?);
                }
                "mqtt_host" => {
                    let v = unescape_json_into(raw, &mut sbuf, 64, strict)?.trim_ascii();
                    res.any |= set_str_bounded(&mut self.mqtt_host, v);
                }
                "mqtt_port" => {
                    let v = parse_i64_json(raw, 0, 65535)? as u16;
                    if self.mqtt_port != v {
                        self.mqtt_port = v;
                        res.any = true;
                    }
                }
                "mqtt_topic" => {
                    let v = unescape_json_into(raw, &mut sbuf, 40, strict)?;
                    let clean = Self::sanitize_mqtt_topic(v);
                    res.any |= set_str_bounded(&mut self.mqtt_topic, &clean);
                }
                "currency" => {
                    let v = unescape_json_into(raw, &mut sbuf, 8, strict)?;
                    let prev = self.currency.clone();
                    if !self.set_currency(v) {
                        if strict {
                            return Err("invalid currency (gbp/usd/eur)");
                        }
                    } else if self.currency != prev {
                        res.any = true;
                    }
                }
                "accent_rgb" => {
                    let v = (parse_i64_json(raw, 0, u32::MAX as i64)? as u32) & 0x00FF_FFFF;
                    if self.accent_rgb != v {
                        self.accent_rgb = v;
                        res.any = true;
                    }
                }
                "accent" => {
                    let v = unescape_json_into(raw, &mut sbuf, 12, strict)?;
                    if crate::parse_hex_rgb(v).is_none() && strict {
                        return Err("invalid accent hex");
                    }
                    res.any |= self.set_accent_hex(v);
                }
                "auto_brightness" => {
                    let v = json_val_bool(raw)?;
                    if self.auto_brightness != v {
                        self.auto_brightness = v;
                        res.any = true;
                    }
                }
                "coin" => {
                    let v = unescape_json_into(raw, &mut sbuf, 8, strict)?;
                    let prev = self.coin.clone();
                    if !self.set_coin(v) {
                        if strict {
                            return Err("invalid coin (auto/btc/bch)");
                        }
                    } else if self.coin != prev {
                        res.any = true;
                    }
                }
                "flip_display" | "flipDisplay" => {
                    let v = json_val_bool(raw)?;
                    if self.flip_display != v {
                        self.flip_display = v;
                        res.any = true;
                    }
                }
                "invert_colors" | "invertColors" => {
                    let v = json_val_bool(raw)?;
                    if self.invert_colors != v {
                        self.invert_colors = v;
                        res.any = true;
                    }
                }
                "timezone" => {
                    let v = unescape_json_into(raw, &mut sbuf, 48, strict)?;
                    let reset_off = v.trim_ascii().eq_ignore_ascii_case("UTC");
                    res.any |= self.set_tz(v, reset_off);
                }
                "night_dim" | "nightDim" => {
                    let v = json_val_bool(raw)?;
                    if self.night_dim != v {
                        self.night_dim = v;
                        res.any = true;
                    }
                }
                "night_brightness" | "nightBrightness" => {
                    let v = (parse_i64_json(raw, 0, 255)? as u8).min(100);
                    if self.night_brightness != v {
                        self.night_brightness = v;
                        res.any = true;
                    }
                }
                "night_fade_mins" | "nightFade" => {
                    let v = (parse_i64_json(raw, 0, 255)? as u8).min(120);
                    if self.night_fade_mins != v {
                        self.night_fade_mins = v;
                        res.any = true;
                    }
                }
                "latitude" => {
                    let v = json_val_f32(raw)?.clamp(-90.0, 90.0);
                    if (self.latitude - v).abs() > 1e-5 {
                        self.latitude = v;
                        res.any = true;
                    }
                }
                "longitude" => {
                    let v = json_val_f32(raw)?.clamp(-180.0, 180.0);
                    if (self.longitude - v).abs() > 1e-5 {
                        self.longitude = v;
                        res.any = true;
                    }
                }
                "city" => {
                    let v = unescape_json_into(raw, &mut sbuf, 24, strict)?;
                    if !v.trim_ascii().is_empty() {
                        if crate::time::lookup_city(v).is_none() && strict {
                            return Err("unknown city preset");
                        }
                        res.any |= self.set_city(v, true);
                    }
                }
                "hostname" => {
                    let v = unescape_json_into(raw, &mut sbuf, 24, strict)?;
                    let clean = Self::sanitize_hostname(v);
                    res.any |= set_str_bounded(&mut self.hostname, &clean);
                }
                "mqtt_enabled" | "mqttEnabled" => {
                    let v = json_val_bool(raw)?;
                    if self.mqtt_enabled != v {
                        self.mqtt_enabled = v;
                        res.any = true;
                    }
                }
                "mqtt_user" | "mqttUser" => {
                    let v = unescape_json_into(raw, &mut sbuf, 32, strict)?;
                    res.any |= set_str_bounded(&mut self.mqtt_user, v);
                }
                "mqtt_pass" | "mqttPass" => {
                    let v = unescape_json_into(raw, &mut sbuf, 64, strict)?;
                    if !from_web || v != "********" {
                        res.any |= set_str_bounded(&mut self.mqtt_pass, v);
                    }
                }
                "led_mode" | "ledMode" => {
                    let v = unescape_json_into(raw, &mut sbuf, 12, strict)?;
                    let prev = self.led_mode.clone();
                    saw_led_mode = true;
                    if !self.set_led_mode(v) {
                        if strict {
                            return Err("invalid led_mode (off/status/steady)");
                        }
                    } else if self.led_mode != prev {
                        res.any = true;
                    }
                }
                "led_color" | "ledColor" => {
                    let v = if raw.starts_with('"') {
                        let s = unescape_json_into(raw, &mut sbuf, 12, strict)?;
                        crate::parse_hex_rgb(s).ok_or("invalid led_color hex")?
                    } else {
                        (parse_i64_json(raw, 0, u32::MAX as i64)? as u32) & 0x00FF_FFFF
                    };
                    if self.led_color != v {
                        self.led_color = v;
                        res.any = true;
                    }
                }
                "led_brightness" | "ledBrightness" => {
                    let v = (parse_i64_json(raw, 0, 255)? as u8).clamp(1, 100);
                    if self.led_brightness != v {
                        self.led_brightness = v;
                        res.any = true;
                    }
                }
                "led_screen_off" | "ledScreenOff" => {
                    let v = json_val_bool(raw)?;
                    if self.led_screen_off != v {
                        self.led_screen_off = v;
                        res.any = true;
                    }
                }
                "temp_limit" | "tempLimit" => {
                    let v = parse_i64_json(raw, 0, 255)? as u8;
                    res.any |= self.set_temp_limit(v);
                }
                "temp_offset" | "tempOffset" => {
                    let v = parse_i64_json(raw, -128, 127)? as i8;
                    res.any |= self.set_temp_offset(v);
                }
                "touch_cal" => {
                    let v = json_val_u16_4(raw)?;
                    if v[0].abs_diff(v[1]) >= 100
                        && v[2].abs_diff(v[3]) >= 100
                        && self.touch_cal != v
                    {
                        self.touch_cal = v;
                        res.any = true;
                    }
                }
                "static_ip" => {
                    let v = unescape_json_into(raw, &mut sbuf, 16, strict)?.trim_ascii();
                    if set_str_bounded(&mut self.static_ip, v) {
                        res.ip = true;
                        res.any = true;
                    }
                }
                "static_gw" => {
                    let v = unescape_json_into(raw, &mut sbuf, 16, strict)?.trim_ascii();
                    if set_str_bounded(&mut self.static_gw, v) {
                        res.ip = true;
                        res.any = true;
                    }
                }
                "static_mask" => {
                    let v = unescape_json_into(raw, &mut sbuf, 16, strict)?.trim_ascii();
                    if set_str_bounded(&mut self.static_mask, v) {
                        res.ip = true;
                        res.any = true;
                    }
                }
                "static_dns" => {
                    let v = unescape_json_into(raw, &mut sbuf, 16, strict)?.trim_ascii();
                    if set_str_bounded(&mut self.static_dns, v) {
                        res.ip = true;
                        res.any = true;
                    }
                }
                "auth_enabled" => {
                    let v = json_val_bool(raw)?;
                    if self.auth_enabled != v {
                        self.auth_enabled = v;
                        res.any = true;
                    }
                }
                "auth_pass" => {
                    let v = unescape_json_into(raw, &mut sbuf, 32, strict)?.trim_ascii();
                    if !from_web || v != "********" {
                        res.any |= set_str_bounded(&mut self.auth_pass, v);
                    }
                }
                "env_temp_offset" | "temp_offset_c" => {
                    let v = json_val_f32(raw)?.clamp(-20.0, 20.0);
                    if (self.env_temp_offset - v).abs() > 1e-4 {
                        self.env_temp_offset = v;
                        res.any = true;
                    }
                }
                "env_idle_offset" => {
                    let v = json_val_f32(raw)?.clamp(-20.0, 20.0);
                    if (self.env_idle_offset - v).abs() > 1e-4 {
                        self.env_idle_offset = v;
                        res.any = true;
                    }
                }
                "env_temp_limit" => {
                    let v = json_val_f32(raw)?;
                    let c = if v < 15.0 { 0.0 } else { v.clamp(15.0, 50.0) };
                    if (self.env_temp_limit - c).abs() > 1e-4 {
                        self.env_temp_limit = c;
                        res.any = true;
                    }
                }
                "qnh_hpa" | "sealevel_hpa" => {
                    let v = json_val_f32(raw)?.clamp(850.0, 1100.0);
                    if (self.qnh_hpa - v).abs() > 1e-4 {
                        self.qnh_hpa = v;
                        res.any = true;
                    }
                }
                "auto_qnh" => {
                    let v = json_val_bool(raw)?;
                    if self.auto_qnh != v {
                        self.auto_qnh = v;
                        res.any = true;
                    }
                }
                "use_fahrenheit" => {
                    let v = json_val_bool(raw)?;
                    if self.use_fahrenheit != v {
                        self.use_fahrenheit = v;
                        res.any = true;
                    }
                }
                "mining_enabled" => {
                    let v = json_val_bool(raw)?;
                    if self.mining_enabled != v {
                        self.mining_enabled = v;
                        res.any = true;
                    }
                }
                "env_auto_cycle" | "auto_cycle" => {
                    let v = json_val_bool(raw)?;
                    if self.env_auto_cycle != v {
                        self.env_auto_cycle = v;
                        res.any = true;
                    }
                }
                "env_cycle_secs" | "cycle_sec" => {
                    let v = (parse_i64_json(raw, 0, 65535)? as u16).clamp(3, 300);
                    if self.env_cycle_secs != v {
                        self.env_cycle_secs = v;
                        res.any = true;
                    }
                }
                "chain_api_url" | "chainApiUrl" => {
                    let v = unescape_json_into(raw, &mut sbuf, 96, strict)?
                        .trim_ascii()
                        .trim_end_matches('/');
                    res.any |= set_str_bounded(&mut self.chain_api_url, v);
                }
                "alert_url" | "alertUrl" => {
                    let v = unescape_json_into(raw, &mut sbuf, 160, strict)?.trim_ascii();
                    res.any |= set_str_bounded(&mut self.alert_url, v);
                }
                "night_start_mins" => {
                    let v = parse_i64_json(raw, -32768, 32767)? as i16;
                    let c = if (0..1440).contains(&v) { v } else { -1 };
                    if self.night_start_mins != c {
                        self.night_start_mins = c;
                        res.any = true;
                    }
                }
                "night_end_mins" => {
                    let v = parse_i64_json(raw, -32768, 32767)? as i16;
                    let c = if (0..1440).contains(&v) { v } else { -1 };
                    if self.night_end_mins != c {
                        self.night_end_mins = c;
                        res.any = true;
                    }
                }
                "night_start" | "nightStart" => {
                    let s = unescape_json_into(raw, &mut sbuf, 8, strict)?;
                    let c = if s.trim_ascii().is_empty() {
                        -1
                    } else {
                        crate::time::parse_hhmm_mins(s).ok_or("invalid night_start HH:MM")?
                    };
                    if self.night_start_mins != c {
                        self.night_start_mins = c;
                        res.any = true;
                    }
                }
                "night_end" | "nightEnd" => {
                    let s = unescape_json_into(raw, &mut sbuf, 8, strict)?;
                    let c = if s.trim_ascii().is_empty() {
                        -1
                    } else {
                        crate::time::parse_hhmm_mins(s).ok_or("invalid night_end HH:MM")?
                    };
                    if self.night_end_mins != c {
                        self.night_end_mins = c;
                        res.any = true;
                    }
                }
                "ota_require_sha256" | "otaRequireSha256" => {
                    let v = json_val_bool(raw)?;
                    if self.ota_require_sha256 != v {
                        self.ota_require_sha256 = v;
                        res.any = true;
                    }
                }
                "mine_start_mins" => {
                    let v = parse_i64_json(raw, -32768, 32767)? as i16;
                    let c = if (0..1440).contains(&v) { v } else { -1 };
                    if self.mine_start_mins != c {
                        self.mine_start_mins = c;
                        res.any = true;
                    }
                }
                "mine_end_mins" => {
                    let v = parse_i64_json(raw, -32768, 32767)? as i16;
                    let c = if (0..1440).contains(&v) { v } else { -1 };
                    if self.mine_end_mins != c {
                        self.mine_end_mins = c;
                        res.any = true;
                    }
                }
                "mine_start" | "mineStart" => {
                    let s = unescape_json_into(raw, &mut sbuf, 8, strict)?;
                    let c = if s.trim_ascii().is_empty() {
                        -1
                    } else {
                        crate::time::parse_hhmm_mins(s).ok_or("invalid mine_start HH:MM")?
                    };
                    if self.mine_start_mins != c {
                        self.mine_start_mins = c;
                        res.any = true;
                    }
                }
                "mine_end" | "mineEnd" => {
                    let s = unescape_json_into(raw, &mut sbuf, 8, strict)?;
                    let c = if s.trim_ascii().is_empty() {
                        -1
                    } else {
                        crate::time::parse_hhmm_mins(s).ok_or("invalid mine_end HH:MM")?
                    };
                    if self.mine_end_mins != c {
                        self.mine_end_mins = c;
                        res.any = true;
                    }
                }
                "ntp_host" | "ntpHost" => {
                    let v = unescape_json_into(raw, &mut sbuf, 48, strict)?.trim_ascii();
                    res.any |= set_str_bounded(&mut self.ntp_host, v);
                }
                "ota_hmac_key" | "otaHmacKey" => {
                    let v = unescape_json_into(raw, &mut sbuf, 32, strict)?.trim_ascii();
                    if !from_web || v != "********" {
                        res.any |= set_str_bounded(&mut self.ota_hmac_key, v);
                    }
                }
                "tls_pin" | "tlsPin" => {
                    let v = unescape_json_into(raw, &mut sbuf, 66, strict)?.trim_ascii();
                    let clean = v
                        .strip_prefix("0x")
                        .or_else(|| v.strip_prefix("0X"))
                        .unwrap_or(v);
                    if !clean.is_empty() && crate::stratum::hex_to_bytes(clean, &mut [0u8; 32]) != Ok(32)
                    {
                        if strict {
                            return Err("tls_pin must be empty or 64 hex chars (SHA-256)");
                        }
                    } else if set_str_bounded(&mut self.tls_pin, clean) {
                        res.pool = true;
                        res.any = true;
                    }
                }
                "mqtt_tls_pin" | "mqttTlsPin" => {
                    let v = unescape_json_into(raw, &mut sbuf, 66, strict)?.trim_ascii();
                    let clean = v
                        .strip_prefix("0x")
                        .or_else(|| v.strip_prefix("0X"))
                        .unwrap_or(v);
                    if !clean.is_empty() && crate::stratum::hex_to_bytes(clean, &mut [0u8; 32]) != Ok(32)
                    {
                        if strict {
                            return Err("mqtt_tls_pin must be empty or 64 hex chars (SHA-256)");
                        }
                    } else if set_str_bounded(&mut self.mqtt_tls_pin, clean) {
                        res.any = true;
                    }
                }
                "eco_mode" | "ecoMode" => {
                    let v = json_val_bool(raw)?;
                    if self.eco_mode != v {
                        self.eco_mode = v;
                        res.any = true;
                    }
                }
                "dac_chime" | "dacChime" => {
                    let v = json_val_bool(raw)?;
                    if self.dac_chime != v {
                        self.dac_chime = v;
                        res.any = true;
                    }
                }
                "local_only_chain" | "localOnlyChain" => {
                    let v = json_val_bool(raw)?;
                    if self.local_only_chain != v {
                        self.local_only_chain = v;
                        res.any = true;
                    }
                }
                "night_clock" | "nightClock" => {
                    let v = json_val_bool(raw)?;
                    if self.night_clock != v {
                        self.night_clock = v;
                        res.any = true;
                    }
                }
                "st7789" | "st7789Display" => {
                    let v = json_val_bool(raw)?;
                    if self.st7789 != v {
                        self.st7789 = v;
                        res.any = true;
                    }
                }
                "bgr_display" | "bgrDisplay" => {
                    let v = json_val_bool(raw)?;
                    if self.bgr_display != v {
                        self.bgr_display = v;
                        res.any = true;
                    }
                }
                "ina_shunt_mohm" | "inaShuntMohm" => {
                    let v = (parse_i64_json(raw, 0, 65535)? as u16).clamp(1, 5000);
                    if self.ina_shunt_mohm != v {
                        self.ina_shunt_mohm = v;
                        res.any = true;
                    }
                }
                "clock_12h" | "clock12h" => {
                    let v = json_val_bool(raw)?;
                    if self.clock_12h != v {
                        self.clock_12h = v;
                        res.any = true;
                    }
                }
                "night_clock_color" | "nightClockColor" => {
                    let v = (parse_i64_json(raw, 0, 255)? as u8).min(3);
                    if self.night_clock_color != v {
                        self.night_clock_color = v;
                        res.any = true;
                    }
                }
                "co2_alert_ppm" | "co2AlertPpm" => {
                    let v = parse_i64_json(raw, 0, 65535)? as u16;
                    let c = if v < 600 { 0 } else { v.min(5000) };
                    if self.co2_alert_ppm != c {
                        self.co2_alert_ppm = c;
                        res.any = true;
                    }
                }
                "mold_alert" | "moldAlert" => {
                    let v = json_val_bool(raw)?;
                    if self.mold_alert != v {
                        self.mold_alert = v;
                        res.any = true;
                    }
                }
                // Flash-only persistent stats (ignored when `from_web = true`)
                "best_diff_milli" if !from_web => {
                    best_diff_milli = parse_i64_json(raw, 0, u32::MAX as i64)? as u32;
                }
                "blocks_found" if !from_web => {
                    self.blocks_found = parse_i64_json(raw, 0, u32::MAX as i64)? as u32;
                }
                "best_diff" if !from_web => self.best_diff = json_val_f64(raw)?,
                "shares_ok_total" if !from_web => {
                    self.shares_ok_total = parse_i64_json(raw, 0, u32::MAX as i64)? as u32;
                }
                "shares_rej_total" if !from_web => {
                    self.shares_rej_total = parse_i64_json(raw, 0, u32::MAX as i64)? as u32;
                }
                "shares_stale_total" if !from_web => {
                    self.shares_stale_total = parse_i64_json(raw, 0, u32::MAX as i64)? as u32;
                }
                _ => {}
            }
            Ok(())
        })?;

        // Apply `led_enabled` mode sync only if `led_mode` was not explicitly supplied in the same JSON object.
        if let Some(v) = led_en_patch
            && !saw_led_mode
            && self.led_enabled != v
        {
            self.led_enabled = v;
            if !v {
                let _ = self.set_led_mode("off");
            } else if self.led_mode.as_str() == "off" {
                let _ = self.set_led_mode("status");
            }
            res.any = true;
        }

        if !from_web && self.best_diff == 0.0 && best_diff_milli > 0 {
            self.best_diff = (best_diff_milli as f64) / 1000.0;
        }
        Ok(res)
    }

    /// Validate all cross-field configuration invariants (called before accepting `POST /api/config`).
    pub fn validate(&self) -> Result<(), &'static str> {
        let ph = self.pool_host.trim_ascii();
        if ph.is_empty() || ph.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
            return Err("pool_host must be non-empty printable ASCII");
        }
        let bph = self.backup_pool_host.trim_ascii();
        if !bph.is_empty() && bph.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
            return Err("backup_pool_host must be printable ASCII");
        }
        let mh = self.mqtt_host.trim_ascii();
        if !mh.is_empty() && mh.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
            return Err("mqtt_host must be printable ASCII");
        }
        let tp = self.tls_pin.trim_ascii();
        if !tp.is_empty() && crate::stratum::hex_to_bytes(tp, &mut [0u8; 32]) != Ok(32) {
            return Err("tls_pin must be empty or 64 hex chars (SHA-256)");
        }
        let mtp = self.mqtt_tls_pin.trim_ascii();
        if !mtp.is_empty() && crate::stratum::hex_to_bytes(mtp, &mut [0u8; 32]) != Ok(32) {
            return Err("mqtt_tls_pin must be empty or 64 hex chars (SHA-256)");
        }
        if self.pool_port == 0 {
            return Err("pool_port must be 1..=65535");
        }
        if !bph.is_empty() && self.backup_pool_port == 0 {
            return Err("backup_pool_port must be 1..=65535");
        }
        if !mh.is_empty() && self.mqtt_port == 0 {
            return Err("mqtt_port must be 1..=65535");
        }
        if !crate::time::is_valid_tz(self.timezone.as_str()) {
            return Err("invalid POSIX timezone string");
        }
        if self.auth_enabled && self.auth_pass.trim_ascii().is_empty() {
            return Err("auth_enabled requires a non-empty auth_pass");
        }
        if !is_valid_wifi_pw(&self.wifi_pw) {
            return Err("wifi_pw must be empty (open) or 8..=64 chars");
        }
        for (val, is_mask) in [
            (self.static_ip.as_str(), false),
            (self.static_gw.as_str(), false),
            (self.static_dns.as_str(), false),
            (self.static_mask.as_str(), true),
        ] {
            let t = val.trim_ascii();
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
        let eff_ip = self.static_ip.trim_ascii();
        let eff_gw = self.static_gw.trim_ascii();
        let eff_mk = self.static_mask.trim_ascii();
        let eff_dns = self.static_dns.trim_ascii();
        if !eff_dns.is_empty() && (eff_dns == "0.0.0.0" || eff_dns.starts_with("127.")) {
            return Err("invalid static_dns address");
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
        let cu = self.chain_api_url.trim_ascii();
        if !cu.is_empty() && !crate::is_valid_http_url(cu, false) {
            return Err("chain_api_url must be a valid http:// URL or empty");
        }
        let au = self.alert_url.trim_ascii();
        if !au.is_empty() && !crate::is_valid_http_url(au, true) {
            return Err("alert_url must be a valid http:// or https:// URL");
        }
        let ns_set = (0..1440).contains(&self.night_start_mins);
        let ne_set = (0..1440).contains(&self.night_end_mins);
        if ns_set != ne_set {
            return Err("set both night_start and night_end (or clear both for solar)");
        }
        if ns_set && self.night_start_mins == self.night_end_mins {
            return Err("night_start and night_end must differ");
        }
        let ms_set = (0..1440).contains(&self.mine_start_mins);
        let me_set = (0..1440).contains(&self.mine_end_mins);
        if ms_set != me_set {
            return Err("set both mine_start and mine_end (or clear both for 24/7)");
        }
        if ms_set && self.mine_start_mins == self.mine_end_mins {
            return Err("mine_start and mine_end must differ");
        }
        let nh = self.ntp_host.trim_ascii();
        if !nh.is_empty() && nh.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
            return Err("invalid ntp_host (must be printable ASCII hostname/IP)");
        }
        Ok(())
    }

    /// Serialize config as JSON either for `/api/config` (`masked_web = true`) or NVS flash (`false`).
    pub fn write_json(&self, masked_web: bool, out: &mut dyn Write) -> fmt::Result {
        fn w_str(out: &mut dyn Write, first: bool, k: &str, v: &str) -> fmt::Result {
            write!(out, "{}\"{}\":\"", if first { "" } else { "," }, k)?;
            crate::write_json_escaped(out, v)?;
            out.write_char('"')
        }
        fn mask_or(masked_web: bool, s: &str) -> &str {
            if masked_web && !s.is_empty() { "********" } else { s }
        }
        let lat = if self.latitude.is_finite() { self.latitude } else { 51.5074 };
        let lon = if self.longitude.is_finite() { self.longitude } else { -0.1278 };

        out.write_char('{')?;
        w_str(out, true, "ssid", &self.ssid)?;
        w_str(out, false, "wifi_pw", mask_or(masked_web, &self.wifi_pw))?;
        w_str(out, false, "pool_host", &self.pool_host)?;
        write!(out, ",\"pool_port\":{}", self.pool_port)?;
        w_str(out, false, "wallet", &self.wallet)?;
        w_str(out, false, "worker", &self.worker)?;
        w_str(out, false, "pool_pw", mask_or(masked_web, &self.pool_pw))?;
        write!(
            out,
            ",\"pool_suggest_diff\":{},\"pool_extranonce_sub\":{}",
            self.pool_suggest_diff, self.pool_extranonce_sub
        )?;
        w_str(out, false, "backup_pool_host", &self.backup_pool_host)?;
        write!(out, ",\"backup_pool_port\":{}", self.backup_pool_port)?;
        w_str(out, false, "backup_wallet", &self.backup_wallet)?;
        w_str(out, false, "backup_worker", &self.backup_worker)?;
        w_str(out, false, "backup_pool_pw", mask_or(masked_web, &self.backup_pool_pw))?;
        write!(
            out,
            ",\"backup_suggest_diff\":{},\"backup_extranonce_sub\":{},\"tz_offset_mins\":{},\"screen_timeout_mins\":{},\"brightness\":{},\"led_enabled\":{},\"auto_brightness\":{}",
            self.backup_suggest_diff,
            self.backup_extranonce_sub,
            self.tz_offset_mins,
            self.screen_timeout_mins,
            self.brightness,
            self.led_enabled,
            self.auto_brightness
        )?;
        if masked_web {
            write!(
                out,
                ",\"accent\":\"#{:06x}\",\"led_color\":\"#{:06x}\"",
                self.accent_rgb & 0x00FF_FFFF,
                self.led_color & 0x00FF_FFFF
            )?;
        } else {
            write!(
                out,
                ",\"accent_rgb\":{},\"led_color\":{}",
                self.accent_rgb & 0x00FF_FFFF,
                self.led_color & 0x00FF_FFFF
            )?;
        }
        w_str(out, false, "mqtt_host", &self.mqtt_host)?;
        write!(out, ",\"mqtt_port\":{}", self.mqtt_port)?;
        w_str(out, false, "mqtt_topic", &self.mqtt_topic)?;
        w_str(out, false, "currency", &self.currency)?;
        w_str(out, false, "coin", &self.coin)?;
        write!(
            out,
            ",\"flip_display\":{},\"invert_colors\":{}",
            self.flip_display, self.invert_colors
        )?;
        w_str(out, false, "timezone", &self.timezone)?;
        write!(
            out,
            ",\"night_dim\":{},\"night_brightness\":{},\"night_fade_mins\":{},\"latitude\":{:.5},\"longitude\":{:.5},\"blocks_found\":{}",
            self.night_dim,
            self.night_brightness,
            self.night_fade_mins,
            lat,
            lon,
            self.blocks_found
        )?;
        w_str(out, false, "hostname", &self.hostname)?;
        write!(out, ",\"mqtt_enabled\":{}", self.mqtt_enabled)?;
        w_str(out, false, "mqtt_user", &self.mqtt_user)?;
        w_str(out, false, "mqtt_pass", mask_or(masked_web, &self.mqtt_pass))?;
        w_str(out, false, "led_mode", &self.led_mode)?;
        write!(
            out,
            ",\"led_brightness\":{},\"led_screen_off\":{},\"temp_limit\":{},\"temp_offset\":{},\"touch_cal\":[{},{},{},{}]",
            self.led_brightness,
            self.led_screen_off,
            self.temp_limit,
            self.temp_offset,
            self.touch_cal[0],
            self.touch_cal[1],
            self.touch_cal[2],
            self.touch_cal[3]
        )?;
        w_str(out, false, "static_ip", &self.static_ip)?;
        w_str(out, false, "static_gw", &self.static_gw)?;
        w_str(out, false, "static_mask", &self.static_mask)?;
        w_str(out, false, "static_dns", &self.static_dns)?;
        write!(out, ",\"auth_enabled\":{}", self.auth_enabled)?;
        w_str(out, false, "auth_pass", mask_or(masked_web, &self.auth_pass))?;
        let env_off = if self.env_temp_offset.is_finite() {
            self.env_temp_offset.clamp(-20.0, 20.0)
        } else {
            0.0
        };
        let env_idle_off = if self.env_idle_offset.is_finite() {
            self.env_idle_offset.clamp(-20.0, 20.0)
        } else {
            0.0
        };
        let env_tlim = if self.env_temp_limit.is_finite() && self.env_temp_limit >= 15.0 {
            self.env_temp_limit.clamp(15.0, 50.0)
        } else {
            0.0
        };
        let qnh = if self.qnh_hpa.is_finite() && (850.0..=1100.0).contains(&self.qnh_hpa) {
            self.qnh_hpa
        } else {
            1013.25
        };
        write!(
            out,
            ",\"env_temp_offset\":{:.2},\"env_idle_offset\":{:.2},\"env_temp_limit\":{:.1},\"qnh_hpa\":{:.2},\"auto_qnh\":{},\"use_fahrenheit\":{},\"mining_enabled\":{},\"env_auto_cycle\":{},\"env_cycle_secs\":{},\"night_start_mins\":{},\"night_end_mins\":{},\"ota_require_sha256\":{},\"mine_start_mins\":{},\"mine_end_mins\":{},\"dac_chime\":{},\"local_only_chain\":{},\"night_clock\":{},\"st7789\":{},\"bgr_display\":{},\"ina_shunt_mohm\":{},\"clock_12h\":{},\"night_clock_color\":{},\"co2_alert_ppm\":{},\"mold_alert\":{}",
            env_off,
            env_idle_off,
            env_tlim,
            qnh,
            self.auto_qnh,
            self.use_fahrenheit,
            self.mining_enabled,
            self.env_auto_cycle,
            self.env_cycle_secs.clamp(3, 300),
            self.night_start_mins,
            self.night_end_mins,
            self.ota_require_sha256,
            self.mine_start_mins,
            self.mine_end_mins,
            self.dac_chime,
            self.local_only_chain,
            self.night_clock,
            self.st7789,
            self.bgr_display,
            self.ina_shunt_mohm.clamp(1, 5000),
            self.clock_12h,
            self.night_clock_color.min(3),
            self.co2_alert_ppm,
            self.mold_alert
        )?;
        w_str(out, false, "chain_api_url", &self.chain_api_url)?;
        w_str(out, false, "alert_url", &self.alert_url)?;
        w_str(out, false, "ntp_host", &self.ntp_host)?;
        w_str(out, false, "ota_hmac_key", mask_or(masked_web, &self.ota_hmac_key))?;
        w_str(out, false, "tls_pin", &self.tls_pin)?;
        w_str(out, false, "mqtt_tls_pin", &self.mqtt_tls_pin)?;
        write!(out, ",\"eco_mode\":{}", self.eco_mode)?;
        if !masked_web {
            let bd = if self.best_diff.is_finite()
                && self.best_diff >= 0.0
                && self.best_diff < 1e24
            {
                self.best_diff
            } else {
                0.0
            };
            write!(
                out,
                ",\"best_diff\":{:.6},\"shares_ok_total\":{},\"shares_rej_total\":{},\"shares_stale_total\":{}",
                bd, self.shares_ok_total, self.shares_rej_total, self.shares_stale_total
            )?;
        }
        out.write_char('}')
    }

    /// Active OTA HMAC-SHA256 key (`None` if disabled/empty).
    pub fn active_ota_hmac_key(&self) -> Option<&str> {
        let k = self.ota_hmac_key.trim_ascii();
        if k.is_empty() { None } else { Some(k) }
    }

    /// Active optional SHA-256 TLS leaf-certificate/SPKI pin for Stratum pools (`None` if empty).
    pub fn active_tls_pin(&self) -> Option<[u8; 32]> {
        Self::parse_pin_hex(self.tls_pin.as_str())
    }

    /// Active optional SHA-256 TLS leaf-certificate/SPKI pin for `mqtts://` (`None` if empty).
    pub fn active_mqtt_tls_pin(&self) -> Option<[u8; 32]> {
        Self::parse_pin_hex(self.mqtt_tls_pin.as_str())
    }

    fn parse_pin_hex(raw: &str) -> Option<[u8; 32]> {
        let p = raw.trim_ascii();
        if p.is_empty() {
            return None;
        }
        let mut out = [0u8; 32];
        crate::stratum::hex_to_bytes(p, &mut out)
            .ok()
            .filter(|&n| n == 32)
            .map(|_| out)
    }
}

pub(crate) fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    crc
}

pub(crate) fn crc32(data: &[u8]) -> u32 {
    !crc32_update(0xFFFF_FFFF, data)
}

/// Equivalent to ESP32 ROM `esp_rom_crc32_le(init, data, len)` (`~crc32_update(~init, data)`).
pub(crate) fn esp_rom_crc32_le(init: u32, data: &[u8]) -> u32 {
    !crc32_update(!init, data)
}

/// Non-generic JSON string unescaper into a shared caller buffer (avoids 11× `json_val_str<N>` codegen).
fn unescape_json_into<'a>(
    raw: &str,
    buf: &'a mut [u8],
    max_len: usize,
    strict_len: bool,
) -> Result<&'a str, &'static str> {
    let inner = raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or("expected json string")?;
    let cap = max_len.min(buf.len());
    let len = crate::unescape_json_bytes(inner, &mut buf[..cap], strict_len)?;
    core::str::from_utf8(&buf[..len]).map_err(|_| "invalid utf-8")
}

/// Non-generic integer parser with inclusive range check (avoids 5× `json_val_num<T>` codegen).
fn parse_i64_json(raw: &str, min: i64, max: i64) -> Result<i64, &'static str> {
    let b = raw.as_bytes();
    if b.is_empty() {
        return Err("expected json number");
    }
    let (neg, digits) = if b[0] == b'-' {
        (true, &b[1..])
    } else {
        (false, b)
    };
    if digits.is_empty() {
        return Err("expected json number");
    }
    let mut v: i64 = 0;
    for &c in digits {
        if !c.is_ascii_digit() {
            return Err("expected json number");
        }
        v = v
            .checked_mul(10)
            .and_then(|x| x.checked_add((c - b'0') as i64))
            .ok_or("integer overflow")?;
    }
    if neg {
        v = -v;
    }
    if v < min || v > max {
        return Err("integer out of range");
    }
    Ok(v)
}

pub(crate) fn json_val_bool(raw: &str) -> Result<bool, &'static str> {
    match raw {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err("expected json boolean"),
    }
}

pub(crate) fn json_val_f32(raw: &str) -> Result<f32, &'static str> {
    let v = crate::parse_f64_ascii(raw).ok_or("expected float")? as f32;
    v.is_finite().then_some(v).ok_or("non-finite float")
}

pub(crate) fn json_val_f64(raw: &str) -> Result<f64, &'static str> {
    crate::parse_f64_ascii(raw).ok_or("expected float")
}

pub(crate) fn json_val_u16_4(raw: &str) -> Result<[u16; 4], &'static str> {
    let inner = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or("expected 4-element array")?;
    let mut out = [0u16; 4];
    let mut count = 0usize;
    for part in inner.split(',') {
        if count >= 4 {
            return Err("expected 4-element array");
        }
        out[count] = parse_i64_json(part.trim_ascii(), 0, 65535)? as u16;
        count += 1;
    }
    if count == 4 {
        Ok(out)
    } else {
        Err("expected 4-element array")
    }
}

/// Fast 12-byte slot header probe returning `(seq, hdr_len, payload_len, crc_covers_hdr)`.
fn read_slot_header(flash: &mut Flash<'_, Blocking>, offset: u32) -> Option<(u32, usize, usize, bool)> {
    let mut w = [0u32; 3];
    if flash.read(offset, &mut w).is_err() {
        return None;
    }
    let mut hdr = [0u8; 12];
    for (dst, &val) in hdr.as_chunks_mut::<4>().0.iter_mut().zip(w.iter()) {
        *dst = val.to_le_bytes();
    }
    let (seq, hdr_len, crc_hdr) = if hdr[0..4] == MAGIC_V3 {
        (u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]), 12usize, true)
    } else if hdr[0..4] == MAGIC_V2 {
        (u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]), 12usize, false)
    } else if hdr[0..4] == MAGIC_V1 {
        (1u32, 8usize, false)
    } else {
        return None;
    };
    let ver = u16::from_le_bytes([hdr[4], hdr[5]]);
    let len = u16::from_le_bytes([hdr[6], hdr[7]]) as usize;
    let total_bytes = hdr_len + len + 4;
    if ver != SCHEMA_VERSION || len == 0 || total_bytes > CONFIG_BUF_BYTES {
        return None;
    }
    Some((seq, hdr_len, len, crc_hdr))
}

/// Read and verify header + CRC32 + UTF-8 payload of a config flash slot into `words`.
fn read_verified_slot<'a>(
    flash: &mut Flash<'_, Blocking>,
    offset: u32,
    words: &'a mut [u32; CONFIG_BUF_WORDS],
) -> Option<(u32, &'a str)> {
    let (seq, hdr_len, len, crc_hdr) = read_slot_header(flash, offset)?;
    let total_bytes = hdr_len + len + 4;
    let total_words = total_bytes.div_ceil(4);
    if flash.read(offset, &mut words[..total_words]).is_err() {
        return None;
    }
    let buf = unsafe { core::slice::from_raw_parts(words.as_ptr() as *const u8, total_bytes) };
    let payload = &buf[hdr_len..hdr_len + len];
    let crc_slice = if crc_hdr { &buf[4..hdr_len + len] } else { payload };
    let stored_crc = u32::from_le_bytes([
        buf[hdr_len + len],
        buf[hdr_len + len + 1],
        buf[hdr_len + len + 2],
        buf[hdr_len + len + 3],
    ]);
    if crc32(crc_slice) != stored_crc {
        return None;
    }
    let s = core::str::from_utf8(payload).ok()?;
    Some((seq, s))
}

/// Validate WPA2 passphrase length: empty (open AP) or 8..=64 bytes (64 hex PMK / 8..=63 ASCII).
pub fn is_valid_wifi_pw(pw: &str) -> bool {
    pw.is_empty() || (8..=64).contains(&pw.len())
}

#[inline(never)]
pub fn load_config(flash: &mut Flash<'_, Blocking>) -> MinerConfig {
    {
        // Peek 12-byte headers across all 16 wear-leveled config slots (0x3F0000..0x400000),
        // then verify valid candidates newest-first (wrapping-safe seq order).
        let mut cands: [(u8, u32); CONFIG_RING_SLOTS as usize] = [(0, 0); CONFIG_RING_SLOTS as usize];
        let mut n_cands = 0usize;
        for slot in 0..CONFIG_RING_SLOTS {
            let off = CONFIG_FLASH_OFFSET + (slot as u32) * (SECTOR_SIZE as u32);
            if let Some((seq, _, _, _)) = read_slot_header(flash, off) {
                cands[n_cands] = (slot, seq);
                n_cands += 1;
            }
        }
        // Insertion sort newest-first (n_cands <= 16).
        for i in 1..n_cands {
            let key = cands[i];
            let mut j = i;
            while j > 0 && (key.1.wrapping_sub(cands[j - 1].1) as i32) > 0 {
                cands[j] = cands[j - 1];
                j -= 1;
            }
            cands[j] = key;
        }
        let mut words = [0u32; CONFIG_BUF_WORDS];
        for &(slot, _) in &cands[..n_cands] {
            let off = CONFIG_FLASH_OFFSET + (slot as u32) * (SECTOR_SIZE as u32);
            if let Some((seq, s)) = read_verified_slot(flash, off, &mut words)
                && let Ok(cfg) = MinerConfig::from_json(s)
            {
                ACTIVE_SLOT.store(slot, Ordering::Relaxed);
                NEXT_SEQ.store(seq.wrapping_add(1), Ordering::Relaxed);
                return cfg;
            }
        }
    }
    if let Some(cfg) = crate::migrate::try_migrate_legacy(flash) {
        ACTIVE_SLOT.store(CONFIG_RING_SLOTS - 1, Ordering::Relaxed);
        NEXT_SEQ.store(1, Ordering::Relaxed);
        let _ = save_config(flash, &cfg);
        return cfg;
    }
    ACTIVE_SLOT.store(CONFIG_RING_SLOTS - 1, Ordering::Relaxed);
    NEXT_SEQ.store(1, Ordering::Relaxed);
    MinerConfig::default()
}

#[inline(never)]
#[allow(clippy::result_unit_err)]
pub fn save_config(flash: &mut Flash<'_, Blocking>, cfg: &MinerConfig) -> Result<(), ()> {
    let next_slot = (ACTIVE_SLOT.load(Ordering::Relaxed).wrapping_add(1)) % CONFIG_RING_SLOTS;
    let offset = CONFIG_FLASH_OFFSET + (next_slot as u32) * (SECTOR_SIZE as u32);
    let seq = NEXT_SEQ.fetch_add(1, Ordering::AcqRel);
    let mut words = [0xFFFF_FFFFu32; CONFIG_BUF_WORDS];
    let write_bytes;
    {
        let buf = unsafe {
            core::slice::from_raw_parts_mut(words.as_mut_ptr() as *mut u8, CONFIG_BUF_BYTES)
        };
        buf[0..4].copy_from_slice(&MAGIC_V3);
        buf[4..6].copy_from_slice(&SCHEMA_VERSION.to_le_bytes());
        buf[8..12].copy_from_slice(&seq.to_le_bytes());

        let len = {
            let mut sw = crate::SliceWriter::new(&mut buf[12..CONFIG_BUF_BYTES - 4]);
            cfg.write_json(false, &mut sw).map_err(|_| ())?;
            sw.len
        };
        buf[6..8].copy_from_slice(&(len as u16).to_le_bytes());
        // CRC32 covers schema version + len + seq + JSON payload (detects header corruption too).
        let sum = crc32(&buf[4..12 + len]);
        buf[12 + len..16 + len].copy_from_slice(&sum.to_le_bytes());
        write_bytes = (16 + len).next_multiple_of(4);
    }
    unsafe { flash.erase(offset, offset + SECTOR_SIZE as u32) }.map_err(|_| ())?;
    unsafe { flash.write(offset, &words[..write_bytes / 4]) }.map_err(|_| ())?;
    ACTIVE_SLOT.store(next_slot, Ordering::Relaxed);
    Ok(())
}

/// Erase all 16 config ring sectors and write `cfg` into Slot 0 (`factory_reset`).
#[allow(clippy::result_unit_err)]
pub fn wipe_and_save_config(flash: &mut Flash<'_, Blocking>, cfg: &MinerConfig) -> Result<(), ()> {
    for slot in 1..CONFIG_RING_SLOTS {
        let off = CONFIG_FLASH_OFFSET + (slot as u32) * (SECTOR_SIZE as u32);
        let _ = unsafe { flash.erase(off, off + SECTOR_SIZE as u32) };
    }
    ACTIVE_SLOT.store(CONFIG_RING_SLOTS - 1, Ordering::Relaxed);
    NEXT_SEQ.store(1, Ordering::Relaxed);
    save_config(flash, cfg)
}
