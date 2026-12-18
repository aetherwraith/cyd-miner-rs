//! Persistent flash configuration for `cyd-miner-rs`.
//!
//! Stores a CRC32-verified JSON blob in a dedicated flash sector at `0x3F0000`
//! (near the end of the 4 MB flash), avoiding SPIFFS overhead.

use esp_hal::Blocking;
use esp_hal::flash::Flash;
use heapless::String;
use serde::{Deserialize, Serialize};

pub const CONFIG_FLASH_OFFSET: u32 = 0x3F_0000;
const MAGIC: [u8; 4] = *b"CYDR";
const SCHEMA_VERSION: u16 = 1;
const SECTOR_SIZE: usize = 2560;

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

#[derive(Clone)]
pub struct PoolParams {
    pub host: String<64>,
    pub port: u16,
    pub user: String<128>,
    pub pass: String<32>,
    pub suggest_diff: u32,
    pub extranonce_sub: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct MinerConfig {
    pub ssid: String<32>,
    pub wifi_pw: String<64>,
    pub pool_host: String<64>,
    pub pool_port: u16,
    pub wallet: String<96>,
    pub worker: String<24>,
    pub pool_pw: String<32>,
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
}

impl Default for MinerConfig {
    fn default() -> Self {
        let mut ssid = String::new();
        let _ = ssid.push_str("bedrock");
        let mut pool_host = String::new();
        let _ = pool_host.push_str("bch.nexuspool.io");
        let mut wallet = String::new();
        let _ = wallet.push_str("qp97c55nspk0jgd6swf5h06lrygshflsvg6seeay6m");
        let mut worker = String::new();
        let _ = worker.push_str("nm2");
        let mut pool_pw = String::new();
        let _ = pool_pw.push_str("x");

        Self {
            ssid,
            wifi_pw: String::new(),
            pool_host,
            pool_port: 3351,
            wallet,
            worker,
            pool_pw,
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
        }
    }
}

fn format_stratum_user(wallet: &str, worker: &str) -> String<128> {
    let mut user: String<128> = String::new();
    let _ = user.push_str(wallet);
    if !worker.is_empty() && !wallet.contains('.') {
        if !user.is_empty() {
            let _ = user.push('.');
        }
        let _ = user.push_str(worker);
    }
    user
}

impl MinerConfig {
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
        let mut cfg = Self::default();
        cfg.ssid.clear();
        cfg.wifi_pw.clear();
        cfg.best_diff_milli = 0;
        cfg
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

pub fn load_config(flash: &mut Flash<'_, Blocking>) -> MinerConfig {
    let mut words = [0u32; SECTOR_SIZE / 4];
    if flash.read(CONFIG_FLASH_OFFSET, &mut words).is_err() {
        return MinerConfig::default();
    }
    let buf = unsafe { core::slice::from_raw_parts(words.as_ptr() as *const u8, SECTOR_SIZE) };
    if buf[0..4] != MAGIC {
        return MinerConfig::default();
    }
    let ver = u16::from_le_bytes([buf[4], buf[5]]);
    let len = u16::from_le_bytes([buf[6], buf[7]]) as usize;
    if ver != SCHEMA_VERSION || len == 0 || 8 + len + 4 > SECTOR_SIZE {
        return MinerConfig::default();
    }
    let payload = &buf[8..8 + len];
    let stored_crc = u32::from_le_bytes([
        buf[8 + len],
        buf[9 + len],
        buf[10 + len],
        buf[11 + len],
    ]);
    if crc32(payload) != stored_crc {
        return MinerConfig::default();
    }
    let mut unesc = [0u8; 160];
    let mut cfg = serde_json_core::from_slice_escaped::<MinerConfig>(payload, &mut unesc)
        .map(|(cfg, _)| cfg)
        .unwrap_or_default();
    if cfg.best_diff == 0.0 && cfg.best_diff_milli > 0 {
        cfg.best_diff = (cfg.best_diff_milli as f64) / 1000.0;
    }
    cfg
}

pub fn save_config(flash: &mut Flash<'_, Blocking>, cfg: &MinerConfig) -> Result<(), ()> {
    let mut words = [0xFFFF_FFFFu32; SECTOR_SIZE / 4];
    let write_bytes;
    {
        let buf = unsafe {
            core::slice::from_raw_parts_mut(words.as_mut_ptr() as *mut u8, SECTOR_SIZE)
        };
        buf[0..4].copy_from_slice(&MAGIC);
        buf[4..6].copy_from_slice(&SCHEMA_VERSION.to_le_bytes());

        let len = serde_json_core::to_slice(cfg, &mut buf[8..SECTOR_SIZE - 4]).map_err(|_| ())?;
        buf[6..8].copy_from_slice(&(len as u16).to_le_bytes());
        let sum = crc32(&buf[8..8 + len]);
        buf[8 + len..12 + len].copy_from_slice(&sum.to_le_bytes());
        write_bytes = (12 + len).next_multiple_of(4);
    }
    unsafe { flash.erase(CONFIG_FLASH_OFFSET, CONFIG_FLASH_OFFSET + 4096) }.map_err(|_| ())?;
    unsafe { flash.write(CONFIG_FLASH_OFFSET, &words[..write_bytes / 4]) }.map_err(|_| ())
}
