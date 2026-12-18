//! Persistent flash configuration for `cyd-miner-rs`.
//!
//! Stores a CRC32-verified JSON blob in a dedicated flash sector at `0x3F0000`
//! (near the end of the 4 MB flash), avoiding SPIFFS overhead.

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicU8, AtomicU32, Ordering};
use esp_hal::Blocking;
use esp_hal::flash::Flash;
use heapless::String;
use serde::Deserialize;

pub const CONFIG_FLASH_OFFSET: u32 = 0x3F_0000;
pub const CONFIG_FLASH_OFFSET_B: u32 = 0x3F_1000;
const MAGIC_V1: [u8; 4] = *b"CYDR";
const MAGIC_V2: [u8; 4] = *b"CYD2";
const SCHEMA_VERSION: u16 = 1;
const SECTOR_SIZE: usize = 4096;

static ACTIVE_SLOT: AtomicU8 = AtomicU8::new(0);
static NEXT_SEQ: AtomicU32 = AtomicU32::new(1);

fn default_brightness() -> u8 {
    25
}

fn default_backup_port() -> u16 {
    3333
}

fn default_led_enabled() -> bool {
    true
}

fn default_mqtt_port() -> u16 {
    1883
}

fn default_currency() -> String<8> {
    let mut s = String::new();
    let _ = s.push_str("gbp");
    s
}

fn default_accent_rgb() -> u32 {
    0x0000_F2FE // Wotcha electric cyan (#00F2FE)
}

fn default_auto_brightness() -> bool {
    true
}

fn default_pool_pw() -> String<32> {
    let mut s = String::new();
    let _ = s.push_str("x");
    s
}

fn default_coin() -> String<8> {
    let mut s = String::new();
    let _ = s.push_str("auto");
    s
}

fn default_timezone() -> String<48> {
    let mut s = String::new();
    let _ = s.push_str("UTC0");
    s
}

fn default_night_brightness() -> u8 {
    8
}

fn default_night_fade_mins() -> u8 {
    30
}

fn default_latitude() -> f32 {
    51.5074
}

fn default_longitude() -> f32 {
    -0.1278
}

fn default_led_mode() -> String<12> {
    let mut s = String::new();
    let _ = s.push_str("status");
    s
}

fn default_led_brightness() -> u8 {
    40
}

fn default_temp_limit() -> u8 {
    85
}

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

#[derive(Clone, Deserialize)]
pub struct MinerConfig {
    pub ssid: String<32>,
    pub wifi_pw: String<64>,
    pub pool_host: String<64>,
    pub pool_port: u16,
    pub wallet: String<96>,
    pub worker: String<24>,
    pub pool_pw: String<32>,
    #[serde(default, skip_serializing)]
    pub best_diff_milli: u32,
    #[serde(default = "default_brightness")]
    pub brightness: u8,
    #[serde(default)]
    pub backup_pool_host: String<64>,
    #[serde(default = "default_backup_port")]
    pub backup_pool_port: u16,
    #[serde(default)]
    pub backup_wallet: String<96>,
    #[serde(default)]
    pub tz_offset_mins: i16,
    #[serde(default)]
    pub screen_timeout_mins: u8,
    #[serde(default = "default_led_enabled")]
    pub led_enabled: bool,
    #[serde(default)]
    pub mqtt_host: String<64>,
    #[serde(default = "default_mqtt_port")]
    pub mqtt_port: u16,
    #[serde(default)]
    pub mqtt_topic: String<40>,
    #[serde(default = "default_currency")]
    pub currency: String<8>,
    #[serde(default = "default_accent_rgb")]
    pub accent_rgb: u32,
    #[serde(default = "default_auto_brightness")]
    pub auto_brightness: bool,
    #[serde(default)]
    pub pool_suggest_diff: u32,
    #[serde(default)]
    pub pool_extranonce_sub: bool,
    #[serde(default)]
    pub backup_worker: String<24>,
    #[serde(default = "default_pool_pw")]
    pub backup_pool_pw: String<32>,
    #[serde(default)]
    pub backup_suggest_diff: u32,
    #[serde(default)]
    pub backup_extranonce_sub: bool,
    #[serde(default = "default_coin")]
    pub coin: String<8>,
    #[serde(default)]
    pub flip_display: bool,
    #[serde(default)]
    pub invert_colors: bool,
    #[serde(default = "default_timezone")]
    pub timezone: String<48>,
    #[serde(default)]
    pub night_dim: bool,
    #[serde(default = "default_night_brightness")]
    pub night_brightness: u8,
    #[serde(default = "default_night_fade_mins")]
    pub night_fade_mins: u8,
    #[serde(default = "default_latitude")]
    pub latitude: f32,
    #[serde(default = "default_longitude")]
    pub longitude: f32,
    #[serde(default)]
    pub blocks_found: u32,
    #[serde(default)]
    pub best_diff: f64,
    #[serde(default)]
    pub hostname: String<24>,
    #[serde(default = "default_led_enabled")]
    pub mqtt_enabled: bool,
    #[serde(default)]
    pub mqtt_user: String<32>,
    #[serde(default)]
    pub mqtt_pass: String<64>,
    #[serde(default = "default_led_mode")]
    pub led_mode: String<12>,
    #[serde(default = "default_accent_rgb")]
    pub led_color: u32,
    #[serde(default = "default_led_brightness")]
    pub led_brightness: u8,
    #[serde(default)]
    pub led_screen_off: bool,
    #[serde(default = "default_temp_limit")]
    pub temp_limit: u8,
    #[serde(default)]
    pub shares_ok_total: u32,
    #[serde(default)]
    pub shares_rej_total: u32,
    #[serde(default)]
    pub shares_stale_total: u32,
    #[serde(default = "default_touch_cal")]
    pub touch_cal: [u16; 4],
    #[serde(default)]
    pub temp_offset: i8,
    #[serde(default)]
    pub static_ip: String<16>,
    #[serde(default)]
    pub static_gw: String<16>,
    #[serde(default)]
    pub static_mask: String<16>,
    #[serde(default)]
    pub static_dns: String<16>,
    #[serde(default)]
    pub auth_enabled: bool,
    #[serde(default)]
    pub auth_pass: String<32>,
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
            pool_pw: default_pool_pw(),
            best_diff_milli: 0,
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
            currency: default_currency(),
            accent_rgb: default_accent_rgb(),
            auto_brightness: true,
            pool_suggest_diff: 0,
            pool_extranonce_sub: false,
            backup_worker: String::new(),
            backup_pool_pw: default_pool_pw(),
            backup_suggest_diff: 0,
            backup_extranonce_sub: false,
            coin: default_coin(),
            flip_display: false,
            invert_colors: false,
            timezone: default_timezone(),
            night_dim: false,
            night_brightness: default_night_brightness(),
            night_fade_mins: default_night_fade_mins(),
            latitude: default_latitude(),
            longitude: default_longitude(),
            blocks_found: 0,
            best_diff: 0.0,
            hostname: String::new(),
            mqtt_enabled: true,
            mqtt_user: String::new(),
            mqtt_pass: String::new(),
            led_mode: default_led_mode(),
            led_color: default_accent_rgb(),
            led_brightness: default_led_brightness(),
            led_screen_off: false,
            temp_limit: default_temp_limit(),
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
        }
    }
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
    /// Device hostname used for mDNS, HTTP status, and MQTT (falls back to `worker`).
    pub fn resolved_hostname(&self) -> &str {
        if self.hostname.is_empty() {
            if self.worker.is_empty() {
                "cyd-rs"
            } else {
                self.worker.as_str()
            }
        } else {
            self.hostname.as_str()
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
                default_pool_pw()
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
                default_pool_pw()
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

    /// Blank WiFi + cleared stats config used by `POST /api/reset` to enter AP setup mode.
    pub fn factory_blank() -> Self {
        Self::default()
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

    pub fn set_led_mode(&mut self, v: &str) -> bool {
        let t = v.trim();
        if t.eq_ignore_ascii_case("off")
            || t.eq_ignore_ascii_case("status")
            || t.eq_ignore_ascii_case("steady")
        {
            self.led_mode.clear();
            for ch in t.chars() {
                let _ = self.led_mode.push(ch.to_ascii_lowercase());
            }
            self.led_enabled = !t.eq_ignore_ascii_case("off");
            true
        } else {
            false
        }
    }

    pub fn set_city(&mut self, city: &str, reset_offset: bool) -> bool {
        if let Some((_, lat, lon, tz)) = crate::time::lookup_city(city) {
            self.latitude = lat;
            self.longitude = lon;
            self.timezone = crate::hstr(tz);
            if reset_offset {
                self.tz_offset_mins = 0;
            }
            true
        } else {
            false
        }
    }

    pub fn set_coin(&mut self, v: &str) -> bool {
        let t = v.trim();
        if t.eq_ignore_ascii_case("auto")
            || t.eq_ignore_ascii_case("btc")
            || t.eq_ignore_ascii_case("bch")
        {
            self.coin.clear();
            for ch in t.chars().take(4) {
                let _ = self.coin.push(ch.to_ascii_lowercase());
            }
            true
        } else {
            false
        }
    }

    pub fn set_currency(&mut self, v: &str) -> bool {
        let t = v.trim();
        if t.eq_ignore_ascii_case("gbp")
            || t.eq_ignore_ascii_case("usd")
            || t.eq_ignore_ascii_case("eur")
        {
            self.currency.clear();
            for ch in t.chars().take(4) {
                let _ = self.currency.push(ch.to_ascii_lowercase());
            }
            true
        } else {
            false
        }
    }

    pub fn sync_stats(&mut self, best_diff: f64, ok: u32, rej: u32, stale: u32) {
        self.best_diff = self.best_diff.max(best_diff);
        self.best_diff_milli = (self.best_diff * 1000.0).min(u32::MAX as f64) as u32;
        self.shares_ok_total = ok;
        self.shares_rej_total = rej;
        self.shares_stale_total = stale;
    }

    /// Serialize config as JSON either for `/api/config` (`masked_web = true`) or NVS flash (`false`).
    pub fn write_json<W: Write>(&self, masked_web: bool, out: &mut W) -> fmt::Result {
        fn w_str<W: Write>(out: &mut W, first: bool, k: &str, v: &str) -> fmt::Result {
            write!(out, "{}\"{}\":\"", if first { "" } else { "," }, k)?;
            crate::write_json_escaped(out, v);
            out.write_char('"')
        }
        fn mask_or<'a>(masked_web: bool, s: &'a str) -> &'a str {
            if masked_web { "********" } else { s }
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
        if !masked_web {
            let bd = if self.best_diff.is_finite() && self.best_diff >= 0.0 {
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
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn read_config_slot(flash: &mut Flash<'_, Blocking>, offset: u32) -> Option<(u32, MinerConfig)> {
    let mut words = [0u32; SECTOR_SIZE / 4];
    if flash.read(offset, &mut words).is_err() {
        return None;
    }
    let buf = unsafe { core::slice::from_raw_parts(words.as_ptr() as *const u8, SECTOR_SIZE) };
    let (seq, hdr_len) = if buf[0..4] == MAGIC_V2 {
        (u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]), 12usize)
    } else if buf[0..4] == MAGIC_V1 {
        (1u32, 8usize)
    } else {
        return None;
    };
    let ver = u16::from_le_bytes([buf[4], buf[5]]);
    let len = u16::from_le_bytes([buf[6], buf[7]]) as usize;
    if ver != SCHEMA_VERSION || len == 0 || hdr_len + len + 4 > SECTOR_SIZE {
        return None;
    }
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
    let mut unesc = [0u8; 160];
    let mut cfg = serde_json_core::from_slice_escaped::<MinerConfig>(payload, &mut unesc)
        .map(|(cfg, _)| cfg)
        .ok()?;
    if cfg.best_diff == 0.0 && cfg.best_diff_milli > 0 {
        cfg.best_diff = (cfg.best_diff_milli as f64) / 1000.0;
    }
    Some((seq, cfg))
}

pub fn load_config(flash: &mut Flash<'_, Blocking>) -> MinerConfig {
    let slot_a = read_config_slot(flash, CONFIG_FLASH_OFFSET);
    let slot_b = read_config_slot(flash, CONFIG_FLASH_OFFSET_B);
    match (slot_a, slot_b) {
        (Some((sa, ca)), Some((sb, cb))) => {
            if (sb.wrapping_sub(sa) as i32) >= 0 {
                ACTIVE_SLOT.store(1, Ordering::Relaxed);
                NEXT_SEQ.store(sb.wrapping_add(1), Ordering::Relaxed);
                cb
            } else {
                ACTIVE_SLOT.store(0, Ordering::Relaxed);
                NEXT_SEQ.store(sa.wrapping_add(1), Ordering::Relaxed);
                ca
            }
        }
        (Some((sa, ca)), None) => {
            ACTIVE_SLOT.store(0, Ordering::Relaxed);
            NEXT_SEQ.store(sa.wrapping_add(1), Ordering::Relaxed);
            ca
        }
        (None, Some((sb, cb))) => {
            ACTIVE_SLOT.store(1, Ordering::Relaxed);
            NEXT_SEQ.store(sb.wrapping_add(1), Ordering::Relaxed);
            cb
        }
        (None, None) => {
            ACTIVE_SLOT.store(0, Ordering::Relaxed);
            NEXT_SEQ.store(1, Ordering::Relaxed);
            MinerConfig::default()
        }
    }
}

struct SliceWrite<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl fmt::Write for SliceWrite<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let b = s.as_bytes();
        if self.pos + b.len() > self.buf.len() {
            return Err(fmt::Error);
        }
        self.buf[self.pos..self.pos + b.len()].copy_from_slice(b);
        self.pos += b.len();
        Ok(())
    }
}

pub fn save_config(flash: &mut Flash<'_, Blocking>, cfg: &MinerConfig) -> Result<(), ()> {
    let next_slot = 1 - ACTIVE_SLOT.load(Ordering::Relaxed);
    let offset = if next_slot == 0 {
        CONFIG_FLASH_OFFSET
    } else {
        CONFIG_FLASH_OFFSET_B
    };
    let seq = NEXT_SEQ.fetch_add(1, Ordering::AcqRel);
    let mut words = [0xFFFF_FFFFu32; SECTOR_SIZE / 4];
    let write_bytes;
    {
        let buf = unsafe {
            core::slice::from_raw_parts_mut(words.as_mut_ptr() as *mut u8, SECTOR_SIZE)
        };
        buf[0..4].copy_from_slice(&MAGIC_V2);
        buf[4..6].copy_from_slice(&SCHEMA_VERSION.to_le_bytes());
        buf[8..12].copy_from_slice(&seq.to_le_bytes());

        let len = {
            let mut sw = SliceWrite {
                buf: &mut buf[12..SECTOR_SIZE - 4],
                pos: 0,
            };
            cfg.write_json(false, &mut sw).map_err(|_| ())?;
            sw.pos
        };
        buf[6..8].copy_from_slice(&(len as u16).to_le_bytes());
        let sum = crc32(&buf[12..12 + len]);
        buf[12 + len..16 + len].copy_from_slice(&sum.to_le_bytes());
        write_bytes = (16 + len).next_multiple_of(4);
    }
    unsafe { flash.erase(offset, offset + 4096) }.map_err(|_| ())?;
    unsafe { flash.write(offset, &words[..write_bytes / 4]) }.map_err(|_| ())?;
    ACTIVE_SLOT.store(next_slot, Ordering::Relaxed);
    Ok(())
}
