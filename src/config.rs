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
const MAGIC_V1: [u8; 4] = *b"CYDR";
const MAGIC_V2: [u8; 4] = *b"CYD2";
const SCHEMA_VERSION: u16 = 1;
const SECTOR_SIZE: usize = 4096;
const CONFIG_BUF_WORDS: usize = 896; // 3584 B stack buffer (covers worst-case serialized MinerConfig with headroom)
const CONFIG_BUF_BYTES: usize = CONFIG_BUF_WORDS * 4;

static ACTIVE_SLOT: AtomicU8 = AtomicU8::new(0);
static NEXT_SEQ: AtomicU32 = AtomicU32::new(1);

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
        if ACTIVE_SLOT.load(Ordering::Relaxed) == 0 {
            CONFIG_FLASH_OFFSET
        } else {
            CONFIG_FLASH_OFFSET_B
        }
    }

    /// Optional Web/API password when `auth_enabled` is true and a non-empty password is set.
    pub fn active_auth_pass(&self) -> Option<&str> {
        (self.auth_enabled && !self.auth_pass.is_empty()).then_some(self.auth_pass.as_str())
    }

    /// Sanitize an mDNS/MQTT-safe hostname (ASCII alphanumeric + `-` / `_`, max 24 chars).
    pub fn sanitize_hostname(raw: &str) -> String<24> {
        let mut out: String<24> = String::new();
        for ch in raw.trim().chars() {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                let _ = out.push(ch);
            }
        }
        out
    }

    /// Sanitize an MQTT topic prefix (no wildcards `+`/`#` or whitespace).
    pub fn sanitize_mqtt_topic(raw: &str) -> String<40> {
        let mut out: String<40> = String::new();
        for ch in raw.trim().chars() {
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
        let t = v.trim();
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
        let mut best_diff_milli: u32 = 0;

        crate::walk_json_object(body, |key, raw| {
            if raw == "null" {
                return Ok(());
            }
            match key {
                "ssid" => cfg.ssid = json_val_str(raw, false)?,
                "wifi_pw" => cfg.wifi_pw = json_val_str(raw, false)?,
                "pool_host" => cfg.pool_host = json_val_str(raw, false)?,
                "pool_port" => cfg.pool_port = json_val_num(raw)?,
                "wallet" => cfg.wallet = json_val_str(raw, false)?,
                "worker" => cfg.worker = json_val_str(raw, false)?,
                "pool_pw" => cfg.pool_pw = json_val_str(raw, false)?,
                "best_diff_milli" => best_diff_milli = json_val_num(raw)?,
                "brightness" => cfg.brightness = json_val_num(raw)?,
                "backup_pool_host" => cfg.backup_pool_host = json_val_str(raw, false)?,
                "backup_pool_port" => cfg.backup_pool_port = json_val_num(raw)?,
                "backup_wallet" => cfg.backup_wallet = json_val_str(raw, false)?,
                "tz_offset_mins" => cfg.tz_offset_mins = json_val_num(raw)?,
                "screen_timeout_mins" => cfg.screen_timeout_mins = json_val_num(raw)?,
                "led_enabled" => cfg.led_enabled = json_val_bool(raw)?,
                "mqtt_host" => cfg.mqtt_host = json_val_str(raw, false)?,
                "mqtt_port" => cfg.mqtt_port = json_val_num(raw)?,
                "mqtt_topic" => cfg.mqtt_topic = json_val_str(raw, false)?,
                "currency" => cfg.currency = json_val_str(raw, false)?,
                "accent_rgb" => cfg.accent_rgb = json_val_num(raw)?,
                "auto_brightness" => cfg.auto_brightness = json_val_bool(raw)?,
                "pool_suggest_diff" => cfg.pool_suggest_diff = json_val_num(raw)?,
                "pool_extranonce_sub" => cfg.pool_extranonce_sub = json_val_bool(raw)?,
                "backup_worker" => cfg.backup_worker = json_val_str(raw, false)?,
                "backup_pool_pw" => cfg.backup_pool_pw = json_val_str(raw, false)?,
                "backup_suggest_diff" => cfg.backup_suggest_diff = json_val_num(raw)?,
                "backup_extranonce_sub" => cfg.backup_extranonce_sub = json_val_bool(raw)?,
                "coin" => cfg.coin = json_val_str(raw, false)?,
                "flip_display" => cfg.flip_display = json_val_bool(raw)?,
                "invert_colors" => cfg.invert_colors = json_val_bool(raw)?,
                "timezone" => cfg.timezone = json_val_str(raw, false)?,
                "night_dim" => cfg.night_dim = json_val_bool(raw)?,
                "night_brightness" => cfg.night_brightness = json_val_num(raw)?,
                "night_fade_mins" => cfg.night_fade_mins = json_val_num(raw)?,
                "latitude" => cfg.latitude = json_val_f32(raw)?,
                "longitude" => cfg.longitude = json_val_f32(raw)?,
                "blocks_found" => cfg.blocks_found = json_val_num(raw)?,
                "best_diff" => cfg.best_diff = json_val_f64(raw)?,
                "hostname" => cfg.hostname = json_val_str(raw, false)?,
                "mqtt_enabled" => cfg.mqtt_enabled = json_val_bool(raw)?,
                "mqtt_user" => cfg.mqtt_user = json_val_str(raw, false)?,
                "mqtt_pass" => cfg.mqtt_pass = json_val_str(raw, false)?,
                "led_mode" => cfg.led_mode = json_val_str(raw, false)?,
                "led_color" => cfg.led_color = json_val_num(raw)?,
                "led_brightness" => cfg.led_brightness = json_val_num(raw)?,
                "led_screen_off" => cfg.led_screen_off = json_val_bool(raw)?,
                "temp_limit" => cfg.temp_limit = json_val_num(raw)?,
                "shares_ok_total" => cfg.shares_ok_total = json_val_num(raw)?,
                "shares_rej_total" => cfg.shares_rej_total = json_val_num(raw)?,
                "shares_stale_total" => cfg.shares_stale_total = json_val_num(raw)?,
                "touch_cal" => cfg.touch_cal = json_val_u16_4(raw)?,
                "temp_offset" => cfg.temp_offset = json_val_num(raw)?,
                "static_ip" => cfg.static_ip = json_val_str(raw, false)?,
                "static_gw" => cfg.static_gw = json_val_str(raw, false)?,
                "static_mask" => cfg.static_mask = json_val_str(raw, false)?,
                "static_dns" => cfg.static_dns = json_val_str(raw, false)?,
                "auth_enabled" => cfg.auth_enabled = json_val_bool(raw)?,
                "auth_pass" => cfg.auth_pass = json_val_str(raw, false)?,
                "env_temp_offset" => cfg.env_temp_offset = json_val_f32(raw)?.clamp(-20.0, 20.0),
                "env_idle_offset" => cfg.env_idle_offset = json_val_f32(raw)?.clamp(-20.0, 20.0),
                "env_temp_limit" => {
                    let v = json_val_f32(raw)?;
                    cfg.env_temp_limit = if v < 15.0 { 0.0 } else { v.clamp(15.0, 50.0) };
                }
                "qnh_hpa" | "sealevel_hpa" => cfg.qnh_hpa = json_val_f32(raw)?.clamp(850.0, 1100.0),
                "auto_qnh" => cfg.auto_qnh = json_val_bool(raw)?,
                "use_fahrenheit" => cfg.use_fahrenheit = json_val_bool(raw)?,
                "mining_enabled" => cfg.mining_enabled = json_val_bool(raw)?,
                "env_auto_cycle" => cfg.env_auto_cycle = json_val_bool(raw)?,
                "env_cycle_secs" => {
                    cfg.env_cycle_secs = json_val_num::<u16>(raw)?.clamp(3, 300);
                }
                "chain_api_url" => cfg.chain_api_url = json_val_str(raw, false)?,
                "alert_url" => cfg.alert_url = json_val_str(raw, false)?,
                "night_start_mins" => {
                    let v: i16 = json_val_num(raw)?;
                    cfg.night_start_mins = if (0..1440).contains(&v) { v } else { -1 };
                }
                "night_end_mins" => {
                    let v: i16 = json_val_num(raw)?;
                    cfg.night_end_mins = if (0..1440).contains(&v) { v } else { -1 };
                }
                "ota_require_sha256" => cfg.ota_require_sha256 = json_val_bool(raw)?,
                "mine_start_mins" => {
                    let v: i16 = json_val_num(raw)?;
                    cfg.mine_start_mins = if (0..1440).contains(&v) { v } else { -1 };
                }
                "mine_end_mins" => {
                    let v: i16 = json_val_num(raw)?;
                    cfg.mine_end_mins = if (0..1440).contains(&v) { v } else { -1 };
                }
                "ntp_host" => cfg.ntp_host = json_val_str(raw, false)?,
                "ota_hmac_key" => cfg.ota_hmac_key = json_val_str(raw, false)?,
                "dac_chime" => cfg.dac_chime = json_val_bool(raw)?,
                "local_only_chain" => cfg.local_only_chain = json_val_bool(raw)?,
                "night_clock" => cfg.night_clock = json_val_bool(raw)?,
                "st7789" => cfg.st7789 = json_val_bool(raw)?,
                "ina_shunt_mohm" => cfg.ina_shunt_mohm = json_val_num::<u16>(raw)?.clamp(1, 5000),
                _ => {}
            }
            Ok(())
        })?;

        if cfg.best_diff == 0.0 && best_diff_milli > 0 {
            cfg.best_diff = (best_diff_milli as f64) / 1000.0;
        }
        Ok(cfg)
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
            ",\"env_temp_offset\":{:.2},\"env_idle_offset\":{:.2},\"env_temp_limit\":{:.1},\"qnh_hpa\":{:.2},\"auto_qnh\":{},\"use_fahrenheit\":{},\"mining_enabled\":{},\"env_auto_cycle\":{},\"env_cycle_secs\":{},\"night_start_mins\":{},\"night_end_mins\":{},\"ota_require_sha256\":{},\"mine_start_mins\":{},\"mine_end_mins\":{},\"dac_chime\":{},\"local_only_chain\":{},\"night_clock\":{},\"st7789\":{},\"ina_shunt_mohm\":{}",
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
            self.ina_shunt_mohm.clamp(1, 5000)
        )?;
        w_str(out, false, "chain_api_url", &self.chain_api_url)?;
        w_str(out, false, "alert_url", &self.alert_url)?;
        w_str(out, false, "ntp_host", &self.ntp_host)?;
        w_str(out, false, "ota_hmac_key", mask_or(masked_web, &self.ota_hmac_key))?;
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

pub(crate) fn json_val_str<const N: usize>(
    raw: &str,
    strict_len: bool,
) -> Result<String<N>, &'static str> {
    let inner = raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or("expected json string")?;
    let mut buf = [0u8; N];
    let len = crate::unescape_json_bytes(inner, &mut buf, strict_len)?;
    let s = core::str::from_utf8(&buf[..len]).map_err(|_| "invalid utf-8")?;
    let mut out = String::new();
    let _ = out.push_str(s);
    Ok(out)
}

pub(crate) fn json_val_bool(raw: &str) -> Result<bool, &'static str> {
    match raw {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err("expected json boolean"),
    }
}

pub(crate) fn json_val_num<T: core::str::FromStr>(raw: &str) -> Result<T, &'static str> {
    raw.parse::<T>().map_err(|_| "expected json number")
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
        out[count] = part
            .trim()
            .parse::<u16>()
            .map_err(|_| "invalid u16 element")?;
        count += 1;
    }
    if count == 4 {
        Ok(out)
    } else {
        Err("expected 4-element array")
    }
}

/// Read and verify header + CRC32 + UTF-8 payload of a config flash slot into `words`.
fn read_verified_slot<'a>(
    flash: &mut Flash<'_, Blocking>,
    offset: u32,
    words: &'a mut [u32; CONFIG_BUF_WORDS],
) -> Option<(u32, &'a str)> {
    if flash.read(offset, &mut words[..3]).is_err() {
        return None;
    }
    let mut hdr = [0u8; 12];
    for (dst, &w) in hdr.as_chunks_mut::<4>().0.iter_mut().zip(words[..3].iter()) {
        *dst = w.to_le_bytes();
    }
    let (seq, hdr_len) = if hdr[0..4] == MAGIC_V2 {
        (u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]), 12usize)
    } else if hdr[0..4] == MAGIC_V1 {
        (1u32, 8usize)
    } else {
        return None;
    };
    let ver = u16::from_le_bytes([hdr[4], hdr[5]]);
    let len = u16::from_le_bytes([hdr[6], hdr[7]]) as usize;
    let total_bytes = hdr_len + len + 4;
    if ver != SCHEMA_VERSION || len == 0 || total_bytes > CONFIG_BUF_BYTES {
        return None;
    }
    let total_words = total_bytes.div_ceil(4);
    if flash.read(offset, &mut words[..total_words]).is_err() {
        return None;
    }
    let buf = unsafe { core::slice::from_raw_parts(words.as_ptr() as *const u8, total_bytes) };
    let payload = &buf[hdr_len..hdr_len + len];
    let stored_crc = u32::from_le_bytes([
        buf[hdr_len + len],
        buf[hdr_len + len + 1],
        buf[hdr_len + len + 2],
        buf[hdr_len + len + 3],
    ]);
    if crc32(payload) != stored_crc {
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
        let mut words = [0u32; CONFIG_BUF_WORDS];
        let seq_a = read_verified_slot(flash, CONFIG_FLASH_OFFSET, &mut words).map(|(s, _)| s);
        let mut tried_b = false;
        let b_wins =
            if let Some((sb, s_b)) = read_verified_slot(flash, CONFIG_FLASH_OFFSET_B, &mut words) {
                let prefer_b = seq_a.is_none_or(|sa| (sb.wrapping_sub(sa) as i32) >= 0);
                if prefer_b {
                    tried_b = true;
                    if let Ok(cfg) = MinerConfig::from_json(s_b) {
                        ACTIVE_SLOT.store(1, Ordering::Relaxed);
                        NEXT_SEQ.store(sb.wrapping_add(1), Ordering::Relaxed);
                        return cfg;
                    }
                }
                true
            } else {
                false
            };
        if seq_a.is_some()
            && let Some((sa, s_a)) = read_verified_slot(flash, CONFIG_FLASH_OFFSET, &mut words)
            && let Ok(cfg) = MinerConfig::from_json(s_a)
        {
            ACTIVE_SLOT.store(0, Ordering::Relaxed);
            NEXT_SEQ.store(sa.wrapping_add(1), Ordering::Relaxed);
            return cfg;
        }
        if b_wins
            && !tried_b
            && let Some((sb, s_b)) = read_verified_slot(flash, CONFIG_FLASH_OFFSET_B, &mut words)
            && let Ok(cfg) = MinerConfig::from_json(s_b)
        {
            ACTIVE_SLOT.store(1, Ordering::Relaxed);
            NEXT_SEQ.store(sb.wrapping_add(1), Ordering::Relaxed);
            return cfg;
        }
    }
    if let Some(cfg) = crate::migrate::try_migrate_legacy(flash) {
        ACTIVE_SLOT.store(1, Ordering::Relaxed);
        NEXT_SEQ.store(1, Ordering::Relaxed);
        let _ = save_config(flash, &cfg);
        return cfg;
    }
    ACTIVE_SLOT.store(0, Ordering::Relaxed);
    NEXT_SEQ.store(1, Ordering::Relaxed);
    MinerConfig::default()
}

#[allow(clippy::result_unit_err)]
pub fn save_config(flash: &mut Flash<'_, Blocking>, cfg: &MinerConfig) -> Result<(), ()> {
    let next_slot = 1 - ACTIVE_SLOT.load(Ordering::Relaxed);
    let offset = if next_slot == 0 {
        CONFIG_FLASH_OFFSET
    } else {
        CONFIG_FLASH_OFFSET_B
    };
    let seq = NEXT_SEQ.fetch_add(1, Ordering::AcqRel);
    let mut words = [0xFFFF_FFFFu32; CONFIG_BUF_WORDS];
    let write_bytes;
    {
        let buf = unsafe {
            core::slice::from_raw_parts_mut(words.as_mut_ptr() as *mut u8, CONFIG_BUF_BYTES)
        };
        buf[0..4].copy_from_slice(&MAGIC_V2);
        buf[4..6].copy_from_slice(&SCHEMA_VERSION.to_le_bytes());
        buf[8..12].copy_from_slice(&seq.to_le_bytes());

        let len = {
            let mut sw = crate::SliceWriter::new(&mut buf[12..CONFIG_BUF_BYTES - 4]);
            cfg.write_json(false, &mut sw).map_err(|_| ())?;
            sw.len
        };
        buf[6..8].copy_from_slice(&(len as u16).to_le_bytes());
        let sum = crc32(&buf[12..12 + len]);
        buf[12 + len..16 + len].copy_from_slice(&sum.to_le_bytes());
        write_bytes = (16 + len).next_multiple_of(4);
    }
    unsafe { flash.erase(offset, offset + SECTOR_SIZE as u32) }.map_err(|_| ())?;
    unsafe { flash.write(offset, &words[..write_bytes / 4]) }.map_err(|_| ())?;
    ACTIVE_SLOT.store(next_slot, Ordering::Relaxed);
    Ok(())
}

/// Erase both alternating flash config sectors and write `cfg` into Slot 0 (`factory_reset`).
#[allow(clippy::result_unit_err)]
pub fn wipe_and_save_config(flash: &mut Flash<'_, Blocking>, cfg: &MinerConfig) -> Result<(), ()> {
    unsafe {
        flash
            .erase(CONFIG_FLASH_OFFSET_B, CONFIG_FLASH_OFFSET_B + SECTOR_SIZE as u32)
            .map_err(|_| ())?;
    }
    ACTIVE_SLOT.store(1, Ordering::Relaxed);
    NEXT_SEQ.store(1, Ordering::Relaxed);
    save_config(flash, cfg)
}
