//! Automatic one-time migration from legacy C++ `NerdMiner-Modded` flash data.
//!
//! When `cyd-miner-rs` is OTA-flashed onto a device previously running `NerdMiner-Modded`,
//! neither native `CYDR`/`CYD2` sector (`0x3F0000` / `0x3F1000`) is initialized yet.
//! This module reads `/config.json` (or `/config.json.tmp` after a mid-save power cut)
//! from the legacy SPIFFS partition and scans the ESP-IDF NVS `"state"` namespace for
//! persisted mining lifetime stats (`statA`/`statB` blobs or legacy individual keys),
//! setting `accent_rgb = led_color` when non-zero so UI highlights match on first boot.

use crate::config::{
    CONFIG_FLASH_OFFSET, MinerConfig, crc32, crc32_update, esp_rom_crc32_le, split_user_worker,
};
use esp_hal::Blocking;
use esp_hal::flash::Flash;
use heapless::String;
use log::info;

const PARTITION_TABLE_OFF: u32 = 0x00_8000;
const PARTITION_TABLE_BYTES: usize = 0xC00;
const DEFAULT_LEGACY_SPIFFS_OFF: u32 = 0x3D_0000;
const DEFAULT_LEGACY_SPIFFS_LEN: u32 = 0x02_0000;
const DEFAULT_NVS_OFF: u32 = 0x00_9000;
const DEFAULT_NVS_LEN: u32 = 0x00_5000;

const SPIFFS_BLOCK_SIZE: usize = 4096;
const SPIFFS_PAGE_SIZE: usize = 256;
const SPIFFS_PAGES_PER_BLOCK: usize = SPIFFS_BLOCK_SIZE / SPIFFS_PAGE_SIZE;
const SPIFFS_LUT_PAGES: usize = 1;
const SPIFFS_DATA_PAYLOAD: usize = SPIFFS_PAGE_SIZE - 5;
const SPIFFS_IX_HDR_TABLE_OFF: usize = 49;
const SPIFFS_TYPE_FILE: u8 = 1;
const MAX_LEGACY_JSON_LEN: usize = 3072;

const NVS_PAGE_SIZE: usize = 4096;
const NVS_ENTRIES_PER_PAGE: usize = 126;
const NVS_HEADER_SIZE: usize = 32;
const NVS_ENTRIES_OFFSET: usize = 64;
const NVS_MAX_PAGES: usize = 16;

const NVS_PAGE_STATE_ACTIVE: u32 = 0xFFFF_FFFE;
const NVS_PAGE_STATE_FULL: u32 = 0xFFFF_FFFC;
const NVS_PAGE_STATE_FREEING: u32 = 0xFFFF_FFF8;

const NVS_TYPE_U8: u8 = 0x01;
const NVS_TYPE_U16: u8 = 0x02;
const NVS_TYPE_U32: u8 = 0x04;
const NVS_TYPE_U64: u8 = 0x08;
const NVS_TYPE_STR: u8 = 0x21;
const NVS_TYPE_BLOB: u8 = 0x41;
const NVS_TYPE_BLOB_DATA: u8 = 0x42;

const STATS_MAGIC_V1: u32 = 0x5352_4D4E; // "NMRS"
const STATS_MAGIC_V2: u32 = 0x3252_4D4E; // "NMR2"

/// Word-aligned flash read abstraction so SPIFFS and NVS scanners are host-testable.
pub trait FlashRead {
    fn read_words(&mut self, offset: u32, out: &mut [u32]) -> bool;
}

impl FlashRead for Flash<'_, Blocking> {
    fn read_words(&mut self, offset: u32, out: &mut [u32]) -> bool {
        self.read(offset, out).is_ok()
    }
}

/// Lifetime mining statistics recovered from ESP-IDF NVS `"state"`.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct MigratedStats {
    pub seq: u32,
    pub best_diff: f64,
    pub shares_ok: u32,
    pub blocks_found: u32,
    pub shares_rej: u32,
}

#[inline]
fn u16_le(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

#[inline]
fn u32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

#[inline]
fn u64_le(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// Extract NUL-terminated ASCII C-string from a fixed buffer slice.
fn cstr_bytes(raw: &[u8]) -> &[u8] {
    let len = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    &raw[..len]
}

fn is_valid_spiffs_ix_hdr(page: &[u8]) -> Option<(u16, usize)> {
    let obj_id = u16_le(&page[0..2]);
    let span_ix = u16_le(&page[2..4]);
    let flags = page[4];
    // Must be finalized object index header (bit 0x8000 set, non-zero base id, not deleted/ixdele).
    if (obj_id & 0x8000) == 0 || (obj_id & 0x7FFF) == 0 || obj_id == 0xFFFF || span_ix != 0 {
        return None;
    }
    // USED=0x01 (0), FINAL=0x02 (0), INDEX=0x04 (0), IXDELE=0x40 (1), DELET=0x80 (1).
    if (flags & 0xC7) != 0xC0 || page[12] != SPIFFS_TYPE_FILE {
        return None;
    }
    let size = u32_le(&page[8..12]) as usize;
    if size == 0 || size > MAX_LEGACY_JSON_LEN {
        return None;
    }
    Some((obj_id & 0x7FFF, size))
}

fn read_spiffs_file_from_hdr<F: FlashRead>(
    flash: &mut F,
    part_off: u32,
    total_pages: usize,
    hdr: &[u8; SPIFFS_PAGE_SIZE],
    base_id: u16,
    total_size: usize,
    out: &mut [u8; MAX_LEGACY_JSON_LEN],
) -> Option<usize> {
    let max_slots = (SPIFFS_PAGE_SIZE - SPIFFS_IX_HDR_TABLE_OFF) / 2;
    let needed_pages = total_size.div_ceil(SPIFFS_DATA_PAYLOAD);
    if needed_pages > max_slots {
        return None;
    }
    let mut words = [0u32; SPIFFS_PAGE_SIZE / 4];
    let mut written = 0usize;
    for k in 0..needed_pages {
        let slot_off = SPIFFS_IX_HDR_TABLE_OFF + k * 2;
        let data_page_ix = u16_le(&hdr[slot_off..slot_off + 2]) as usize;
        if data_page_ix >= total_pages {
            return None;
        }
        let addr = part_off + (data_page_ix as u32) * (SPIFFS_PAGE_SIZE as u32);
        if !flash.read_words(addr, &mut words) {
            return None;
        }
        let page = words_as_bytes(&words);
        let dp_obj = u16_le(&page[0..2]);
        let dp_span = u16_le(&page[2..4]) as usize;
        let dp_flags = page[4];
        // Data page: obj_id matches base_id (without IX flag), USED=0, INDEX=1, DELET=1.
        if dp_obj != base_id || dp_span != k || (dp_flags & 0x85) != 0x84 {
            return None;
        }
        let take = (total_size - written).min(SPIFFS_DATA_PAYLOAD);
        out[written..written + take].copy_from_slice(&page[5..5 + take]);
        written += take;
    }
    core::str::from_utf8(&out[..written]).ok().map(|_| written)
}

/// Read `/config.json` (or `/config.json.tmp` fallback) from a legacy SPIFFS partition.
#[inline(never)]
pub fn read_spiffs_config_json<'a, F: FlashRead>(
    flash: &mut F,
    part_off: u32,
    part_len: u32,
    out: &'a mut [u8; MAX_LEGACY_JSON_LEN],
) -> Option<&'a str> {
    if part_len < SPIFFS_BLOCK_SIZE as u32 {
        return None;
    }
    let total_blocks = (part_len as usize) / SPIFFS_BLOCK_SIZE;
    let total_pages = total_blocks * SPIFFS_PAGES_PER_BLOCK;

    let mut words = [0u32; SPIFFS_PAGE_SIZE / 4];
    let mut tmp_hdr: Option<([u8; SPIFFS_PAGE_SIZE], u16, usize)> = None;

    for blk in 0..total_blocks {
        for p in SPIFFS_LUT_PAGES..SPIFFS_PAGES_PER_BLOCK {
            let page_ix = blk * SPIFFS_PAGES_PER_BLOCK + p;
            let addr = part_off + (page_ix as u32) * (SPIFFS_PAGE_SIZE as u32);
            if !flash.read_words(addr, &mut words) {
                continue;
            }
            let page = words_as_bytes(&words);
            let Some((base_id, size)) = is_valid_spiffs_ix_hdr(page) else {
                continue;
            };
            let name = cstr_bytes(&page[13..45]);
            if name == b"/config.json" {
                let mut hdr = [0u8; SPIFFS_PAGE_SIZE];
                hdr.copy_from_slice(page);
                if let Some(len) =
                    read_spiffs_file_from_hdr(flash, part_off, total_pages, &hdr, base_id, size, out)
                {
                    return core::str::from_utf8(&out[..len]).ok();
                }
            } else if name == b"/config.json.tmp" && tmp_hdr.is_none() {
                let mut hdr = [0u8; SPIFFS_PAGE_SIZE];
                hdr.copy_from_slice(page);
                tmp_hdr = Some((hdr, base_id, size));
            }
        }
    }

    if let Some((hdr, base_id, size)) = tmp_hdr
        && let Some(len) =
            read_spiffs_file_from_hdr(flash, part_off, total_pages, &hdr, base_id, size, out)
    {
        return core::str::from_utf8(&out[..len]).ok();
    }
    None
}

fn unescape_to_str<'a>(raw: &str, buf: &'a mut [u8], max_len: usize) -> &'a str {
    let cap = max_len.min(buf.len());
    if let Ok(len) = crate::unescape_json_bytes(raw, &mut buf[..cap], false)
        && let Ok(s) = core::str::from_utf8(&buf[..len])
    {
        return s;
    }
    ""
}

fn unescape_json_str<const N: usize>(raw: &str) -> String<N> {
    let mut buf = [0u8; 128];
    crate::hstr(unescape_to_str(raw, &mut buf, N))
}

fn is_masked_secret(s: &str) -> bool {
    s == "********" || s == "***"
}

fn json_bool_flex(body: &str, keys: &[&str]) -> Option<bool> {
    if let Some(b) = crate::json_bool(body, keys) {
        return Some(b);
    }
    if let Some(s) = crate::json_str(body, keys)
        && let Some(b) = crate::parse_bool_flag(s.trim_ascii())
    {
        return Some(b);
    }
    crate::json_i32(body, keys).map(|n| n != 0)
}

fn strip_scheme_and_port<'a>(mut raw: &'a str, schemes: &[&str], strip_path: bool) -> (&'a str, Option<u16>) {
    raw = raw.trim_ascii();
    for &scheme in schemes {
        if let Some(rest) = crate::strip_prefix_ascii_case(raw, scheme) {
            raw = rest;
            break;
        }
    }
    if strip_path && let Some((host_port, _)) = raw.split_once('/') {
        raw = host_port;
    }
    if let Some((host, port_s)) = raw.rsplit_once(':')
        && !host.contains(':')
        && let Ok(port) = port_s.parse::<u16>()
        && port > 0
    {
        return (host, Some(port));
    }
    (raw, None)
}

fn parse_named_rgb(s: &str) -> Option<u32> {
    if let Some(rgb) = crate::parse_hex_rgb(s) {
        return Some(rgb);
    }
    const NAMED: &[(&str, u32)] = &[
        ("red", 0xFF_0000),
        ("green", 0x00_FF00),
        ("blue", 0x00_00FF),
        ("yellow", 0xFF_FF00),
        ("cyan", 0x00_FFFF),
        ("magenta", 0xFF_00FF),
        ("pink", 0xFF_00FF),
        ("purple", 0x80_00FF),
        ("orange", 0xFF_8000),
        ("white", 0xFF_FFFF),
        ("off", 0x00_0000),
        ("black", 0x00_0000),
    ];
    let t = s.trim_ascii();
    NAMED
        .iter()
        .find(|&&(k, _)| t.eq_ignore_ascii_case(k))
        .map(|&(_, v)| v)
}

fn scale_255_to_pct(raw: i32, min_pct: u8) -> u8 {
    let clamped = raw.clamp(0, 255) as u32;
    let pct = ((clamped * 100) + 127) / 255;
    (pct as u8).clamp(min_pct, 100)
}

/// Convert legacy `NerdMiner-Modded` `/config.json` into `(MinerConfig, save_stats_to_nvs)`.
/// Returns `None` if `body` is not a recognized NerdMiner config object.
pub fn parse_legacy_config_json(body: &str) -> Option<(MinerConfig, bool)> {
    if !body.trim_ascii_start().starts_with('{') {
        return None;
    }

    // Require at least one signature NerdMiner config key to guard against unrelated files.
    let has_sig = crate::json_str(
        body,
        &["poolString", "PoolUrl", "btcString", "BtcWallet", "SSID", "ssid", "gmtZone"],
    )
    .is_some();
    if !has_sig {
        return None;
    }

    let mut cfg = MinerConfig::default();

    if let Some(raw_ssid) = crate::json_str(body, &["SSID", "ssid", "wifiSSID", "wifissid", "wifi_ssid"]) {
        // Preserve leading/trailing spaces in valid Wi-Fi SSIDs.
        let s: String<32> = unescape_json_str(raw_ssid);
        let t = s.trim_ascii();
        if !t.is_empty() && t != "NerdMinerAP" && t != "HanSoloAP" {
            cfg.ssid = s;
        }
    }
    if let Some(raw_pw) = crate::json_str(
        body,
        &["WifiPW", "wifiPW", "wifipw", "wifiPass", "wifipass", "wifiPassword", "wifi_pass"],
    ) {
        let s: String<64> = unescape_json_str(raw_pw);
        if !s.is_empty() && !is_masked_secret(&s) {
            cfg.wifi_pw = s;
        }
    }

    if let Some(raw_pool) = crate::json_str(body, &["poolString", "PoolUrl", "pool", "poolUrl", "poolurl"]) {
        let unesc: String<96> = unescape_json_str(raw_pool);
        let (host, embedded_port) = strip_scheme_and_port(&unesc, &["stratum+tcp://", "stratum://", "tcp://"], false);
        if !host.is_empty() {
            cfg.pool_host = crate::hstr(host);
        }
        if let Some(p) = embedded_port {
            cfg.pool_port = p;
        }
    }
    if let Some(port) = crate::json_i32(body, &["portNumber", "PoolPort", "port", "poolPort", "poolport"])
        && (1..=65535).contains(&port)
    {
        cfg.pool_port = port as u16;
    }
    if let Some(raw_pw) = crate::json_str(body, &["poolPassword", "PoolPassword", "poolPass", "poolpass"]) {
        let s: String<32> = unescape_json_str(raw_pw);
        if !s.is_empty() && !is_masked_secret(&s) {
            cfg.pool_pw = s;
        }
    }

    if let Some(raw_wallet) = crate::json_str(body, &["btcString", "BtcWallet", "wallet", "btcWallet", "btcwallet"]) {
        let s: String<128> = unescape_json_str(raw_wallet.trim_ascii());
        if !s.is_empty() {
            split_user_worker(&mut cfg.wallet, &mut cfg.worker, &s);
        }
    }

    if let Some(raw_bpool) = crate::json_str(body, &["backupPoolString", "backupPool", "backuppool", "bpool"]) {
        let unesc: String<96> = unescape_json_str(raw_bpool);
        let (host, embedded_port) = strip_scheme_and_port(&unesc, &["stratum+tcp://", "stratum://", "tcp://"], false);
        cfg.backup_pool_host = crate::hstr(host);
        if let Some(p) = embedded_port {
            cfg.backup_pool_port = p;
        }
    }
    if let Some(port) = crate::json_i32(body, &["backupPortNumber", "backupPort", "backupport", "bport"])
        && (1..=65535).contains(&port)
    {
        cfg.backup_pool_port = port as u16;
    }
    if let Some(raw_bpw) = crate::json_str(
        body,
        &["backupPoolPassword", "backuppoolpassword", "backupPass", "backuppass", "bpass"],
    ) {
        let s: String<32> = unescape_json_str(raw_bpw);
        if !s.is_empty() && !is_masked_secret(&s) {
            cfg.backup_pool_pw = s;
        }
    }

    if let Some(raw_wpw) = crate::json_str(body, &["webPassword", "webPass", "webpass", "WebPassword"]) {
        let s: String<32> = unescape_json_str(raw_wpw);
        let t = s.trim_ascii();
        if !t.is_empty() && !is_masked_secret(t) && t != "MineYourCoins" {
            cfg.auth_pass = crate::hstr(t);
            cfg.auth_enabled = true;
        }
    }

    if let Some(raw_hn) = crate::json_str(body, &["hostname", "Hostname", "hostName", "host"]) {
        let s: String<32> = unescape_json_str(raw_hn);
        let clean = MinerConfig::sanitize_hostname(&s);
        if !clean.is_empty() {
            cfg.hostname = clean;
        }
    }

    if let Some(v) = json_bool_flex(body, &["mqttEnabled", "mqttenabled", "mqtt"]) {
        cfg.mqtt_enabled = v;
    }
    if let Some(raw_mqh) = crate::json_str(body, &["mqttHost", "mqtthost", "mqhost"]) {
        let unesc: String<96> = unescape_json_str(raw_mqh);
        let (host, embedded_port) = strip_scheme_and_port(&unesc, &["mqtt://", "tcp://"], true);
        cfg.mqtt_host = crate::hstr(host);
        if let Some(p) = embedded_port {
            cfg.mqtt_port = p;
        }
    }
    if let Some(port) = crate::json_i32(body, &["mqttPort", "mqttport", "mqport"])
        && (1..=65535).contains(&port)
    {
        cfg.mqtt_port = port as u16;
    }
    if let Some(raw_mqu) = crate::json_str(body, &["mqttUser", "mqttuser", "mquser"]) {
        cfg.mqtt_user = unescape_json_str(raw_mqu);
    }
    if let Some(raw_mqp) = crate::json_str(body, &["mqttPass", "mqttpass", "mqpass", "mqttPassword"]) {
        let s: String<64> = unescape_json_str(raw_mqp);
        if !is_masked_secret(&s) {
            cfg.mqtt_pass = s;
        }
    }
    if let Some(raw_mqt) = crate::json_str(body, &["mqttTopic", "mqtttopic", "mqtopic"]) {
        let s: String<64> = unescape_json_str(raw_mqt);
        cfg.mqtt_topic = MinerConfig::sanitize_mqtt_topic(&s);
    }

    // Apply city preset first so explicit gmtZone/timezone/lat/lon keys override it cleanly.
    if let Some(city) = crate::json_str(body, &["city", "City"]) {
        cfg.set_city(city.trim_ascii(), false);
    }

    if let Some(raw_tz) = crate::json_str(body, &["gmtZone", "Timezone", "timezone", "tz", "posix"]) {
        let tz: String<48> = unescape_json_str(raw_tz.trim_ascii());
        if let Ok(hrs) = tz.as_str().parse::<i32>()
            && (-12..=14).contains(&hrs)
        {
            cfg.timezone = crate::hstr("UTC0");
            cfg.tz_offset_mins = (hrs * 60) as i16;
        } else if !tz.is_empty() {
            cfg.timezone = tz;
            cfg.tz_offset_mins = 0;
        }
    } else if let Some(hrs) = crate::json_i32(body, &["gmtZone", "timezone", "tz"])
        && (-12..=14).contains(&hrs)
    {
        cfg.timezone = crate::hstr("UTC0");
        cfg.tz_offset_mins = (hrs * 60) as i16;
    }

    if let Some(cur) = crate::json_str(body, &["currency", "Currency", "cur"]) {
        cfg.set_currency(cur);
    }
    if let Some(coin) = crate::json_str(body, &["coin"]) {
        cfg.set_coin(coin);
    }
    if let Some(v) = json_bool_flex(body, &["invertColors", "invert", "invertcolors"]) {
        cfg.invert_colors = v;
    }
    if let Some(v) = json_bool_flex(body, &["flipDisplay", "flip", "flipdisplay"]) {
        cfg.flip_display = v;
    }
    if let Some(v) = json_bool_flex(
        body,
        &["autoBrightness", "autobrightness", "autobright", "auto_brightness"],
    ) {
        cfg.auto_brightness = v;
    }
    if let Some(v) = crate::json_i32(body, &["Brightness", "brightness", "bright"]) {
        cfg.brightness = scale_255_to_pct(v, 1);
    }
    if let Some(sec) = crate::json_i32(body, &["screenOffTimeout", "screen_off_timeout", "screenOff"])
        && sec >= 0
    {
        cfg.screen_timeout_mins = ((sec + 59) / 60).clamp(0, u8::MAX as i32) as u8;
    }
    if let Some(mins) = crate::json_i32(body, &["screenTimeout", "ScreenTimeout", "timeout", "screenoff"])
        && mins >= 0
    {
        cfg.screen_timeout_mins = mins.clamp(0, u8::MAX as i32) as u8;
    }
    if let Some(v) = json_bool_flex(body, &["nightDim", "nightdim"]) {
        cfg.night_dim = v;
    }
    if let Some(v) = crate::json_i32(
        body,
        &["nightBrightness", "NightBrightness", "nightbright", "nightbrightness"],
    ) {
        cfg.night_brightness = if v <= 0 { 0 } else { scale_255_to_pct(v, 1) };
    }
    if let Some(v) = crate::json_i32(body, &["nightFade", "NightFade", "nightfade"]) {
        cfg.night_fade_mins = v.clamp(0, 120) as u8;
    }

    if let Some(lat) = crate::json_f32(body, &["latitude", "lat"]) {
        cfg.latitude = lat.clamp(-90.0, 90.0);
    }
    if let Some(lon) = crate::json_f32(body, &["longitude", "lon"]) {
        cfg.longitude = lon.clamp(-180.0, 180.0);
    }
    if let Some(tl) = crate::json_i32(body, &["tempLimit", "templimit", "temp_limit"]) {
        cfg.temp_limit = tl.clamp(0, 95) as u8;
    }

    if let Some(mode_s) = crate::json_str(body, &["ledMode", "ledmode", "ledModeName", "mode"]) {
        let t = mode_s.trim_ascii();
        if t == "0" {
            cfg.set_led_mode("off");
        } else if t == "1" || t.eq_ignore_ascii_case("blink") {
            cfg.set_led_mode("status");
        } else if t == "2" || t.eq_ignore_ascii_case("on") || t.eq_ignore_ascii_case("solid") {
            cfg.set_led_mode("steady");
        } else {
            cfg.set_led_mode(t);
        }
    } else if let Some(mode_n) = crate::json_i32(body, &["ledMode", "ledmode", "mode"]) {
        match mode_n {
            0 => {
                cfg.set_led_mode("off");
            }
            1 => {
                cfg.set_led_mode("status");
            }
            2 => {
                cfg.set_led_mode("steady");
            }
            _ => {}
        }
    }

    let parsed_color = crate::json_str(body, &["ledColor", "ledColorHex", "ledcolorhex", "ledcolor", "color"])
        .and_then(|s| parse_named_rgb(s).or_else(|| s.trim_ascii().parse::<u32>().ok().map(|v| v & 0x00FF_FFFF)))
        .or_else(|| {
            crate::json_u32(body, &["ledColor", "ledcolor", "color"]).map(|v| v & 0x00FF_FFFF)
        });
    if let Some(rgb) = parsed_color {
        cfg.led_color = rgb;
        if rgb != 0 {
            // Match UI accent highlight to the miner's existing LED color on first boot.
            cfg.accent_rgb = rgb;
        }
    }

    if let Some(v) = crate::json_i32(body, &["ledBrightness", "ledbright", "ledbrightness", "led_brightness"]) {
        cfg.led_brightness = scale_255_to_pct(v, 1);
    }
    if let Some(v) = json_bool_flex(body, &["ledScreenOff", "ledscreen", "ledscreenoff", "led_screen_off"]) {
        cfg.led_screen_off = v;
    }

    let save_stats = json_bool_flex(
        body,
        &["saveStatsToNVS", "SaveStats", "savestats", "saveStats", "stats"],
    )
    .unwrap_or(true);

    Some((cfg, save_stats))
}

#[derive(Clone, Copy)]
struct ChunkAccum {
    ver_bit: u8,
    next_idx: u8,
    total_len: u8,
    buf: [u8; 68],
}

impl ChunkAccum {
    const fn new() -> Self {
        Self {
            ver_bit: 0,
            next_idx: 0,
            total_len: 0,
            buf: [0u8; 68],
        }
    }

    fn feed(&mut self, chunk_index: u8, payload: &[u8]) -> Option<&[u8]> {
        let idx = chunk_index & 0x7F;
        let ver_bit = chunk_index & 0x80;
        if idx == 0 {
            if payload.is_empty() || payload.len() > self.buf.len() {
                self.next_idx = 0;
                self.total_len = 0;
                return None;
            }
            self.ver_bit = ver_bit;
            self.next_idx = 1;
            self.total_len = payload.len() as u8;
            self.buf[..payload.len()].copy_from_slice(payload);
            Some(&self.buf[..payload.len()])
        } else if idx == self.next_idx
            && ver_bit == self.ver_bit
            && (self.total_len as usize) + payload.len() <= self.buf.len()
        {
            let start = self.total_len as usize;
            let end = start + payload.len();
            self.buf[start..end].copy_from_slice(payload);
            self.total_len = end as u8;
            self.next_idx = idx.saturating_add(1);
            Some(&self.buf[..end])
        } else {
            None
        }
    }
}

#[derive(Default)]
struct LegacyNvsAccum {
    has_crc: bool,
    crc: u32,
    best_diff: f64,
    mhashes: u32,
    shares: u32,
    valids: u32,
    templates: u32,
    uptime: u64,
}

impl LegacyNvsAccum {
    fn verify_and_extract(&self) -> Option<MigratedStats> {
        if !self.has_crc || !self.best_diff.is_finite() || self.best_diff < 0.0 {
            return None;
        }
        let mut acc = 0xFFFF_FFFFu32;
        acc = crc32_update(acc, &self.best_diff.to_le_bytes());
        acc = crc32_update(acc, &self.mhashes.to_le_bytes());
        acc = crc32_update(acc, &self.shares.to_le_bytes());
        acc = crc32_update(acc, &self.valids.to_le_bytes());
        acc = crc32_update(acc, &self.templates.to_le_bytes());
        acc = crc32_update(acc, &self.uptime.to_le_bytes());
        if !acc != self.crc {
            return None;
        }
        Some(MigratedStats {
            seq: 0,
            best_diff: self.best_diff,
            shares_ok: self.shares,
            blocks_found: self.valids,
            shares_rej: 0,
        })
    }
}

fn decode_stats_record(bytes: &[u8]) -> Option<MigratedStats> {
    if bytes.len() == 56 && u32_le(&bytes[0..4]) == STATS_MAGIC_V2 {
        if crc32(&bytes[..48]) != u32_le(&bytes[48..52]) {
            return None;
        }
        let best_diff = f64::from_le_bytes(bytes[8..16].try_into().ok()?);
        if !best_diff.is_finite() || best_diff < 0.0 {
            return None;
        }
        return Some(MigratedStats {
            seq: u32_le(&bytes[4..8]),
            best_diff,
            shares_ok: u32_le(&bytes[20..24]),
            blocks_found: u32_le(&bytes[24..28]),
            shares_rej: u32_le(&bytes[32..36]),
        });
    }
    if bytes.len() == 48 && u32_le(&bytes[0..4]) == STATS_MAGIC_V1 {
        if crc32(&bytes[..40]) != u32_le(&bytes[40..44]) {
            return None;
        }
        let best_diff = f64::from_le_bytes(bytes[8..16].try_into().ok()?);
        if !best_diff.is_finite() || best_diff < 0.0 {
            return None;
        }
        return Some(MigratedStats {
            seq: u32_le(&bytes[4..8]),
            best_diff,
            shares_ok: u32_le(&bytes[20..24]),
            blocks_found: u32_le(&bytes[24..28]),
            shares_rej: 0,
        });
    }
    None
}

fn nvs_item_crc_valid(item: &[u8]) -> bool {
    let mut acc = 0u32;
    acc = crc32_update(acc, &item[0..4]);
    acc = crc32_update(acc, &item[8..24]);
    acc = crc32_update(acc, &item[24..32]);
    !acc == u32_le(&item[4..8])
}

fn nvs_page_valid_seq(page: &[u8]) -> Option<u32> {
    let state = u32_le(&page[0..4]);
    if state != NVS_PAGE_STATE_ACTIVE
        && state != NVS_PAGE_STATE_FULL
        && state != NVS_PAGE_STATE_FREEING
    {
        return None;
    }
    let ver = page[8];
    if ver != 0xFE && ver != 0xFF {
        return None;
    }
    if esp_rom_crc32_le(0xFFFF_FFFF, &page[4..28]) != u32_le(&page[28..32]) {
        return None;
    }
    Some(u32_le(&page[4..8]))
}

fn update_newer_stat(best: &mut Option<MigratedStats>, cand: MigratedStats) {
    let replace = match best {
        Some(cur) => (cand.seq.wrapping_sub(cur.seq) as i32) > 0,
        None => true,
    };
    if replace {
        *best = Some(cand);
    }
}

fn feed_stat_chunk(
    acc: &mut ChunkAccum,
    chunk_index: u8,
    payload: &[u8],
    best: &mut Option<MigratedStats>,
) {
    if let Some(assembled) = acc.feed(chunk_index, payload)
        && (assembled.len() == 48 || assembled.len() == 56)
        && let Some(st) = decode_stats_record(assembled)
    {
        update_newer_stat(best, st);
    }
}

#[inline]
fn words_as_bytes(words: &[u32]) -> &[u8] {
    unsafe { core::slice::from_raw_parts(words.as_ptr().cast::<u8>(), words.len() * 4) }
}

fn walk_nvs_written_items(page: &[u8], mut on_item: impl FnMut(&[u8], usize)) {
    let mut slot = 0usize;
    while slot < NVS_ENTRIES_PER_PAGE {
        let st = (page[NVS_HEADER_SIZE + (slot >> 2)] >> ((slot & 3) * 2)) & 0x03;
        if st != 2 {
            slot += 1;
            continue;
        }
        let off = NVS_ENTRIES_OFFSET + slot * 32;
        let item = &page[off..off + 32];
        if !nvs_item_crc_valid(item) {
            slot += 1;
            continue;
        }
        let span = item[2].max(1) as usize;
        if slot + span > NVS_ENTRIES_PER_PAGE {
            slot += 1;
            continue;
        }
        on_item(item, off);
        slot += span;
    }
}

/// Scan ESP-IDF NVS partition for `NerdMiner-Modded` stats in namespace `"state"`.
#[inline(never)]
pub fn scan_nvs_stats<F: FlashRead>(
    flash: &mut F,
    nvs_off: u32,
    nvs_len: u32,
) -> Option<MigratedStats> {
    let total_pages = ((nvs_len as usize) / NVS_PAGE_SIZE).min(NVS_MAX_PAGES);
    if total_pages == 0 {
        return None;
    }

    let mut words = [0u32; NVS_PAGE_SIZE / 4];

    // Pass 1: collect valid pages AND resolve `"state"` namespace ID in a single read per page.
    let mut pages: [(u32, u8); NVS_MAX_PAGES] = [(0, 0); NVS_MAX_PAGES];
    let mut valid_count = 0usize;
    let mut state_ns: Option<u8> = None;
    for p_idx in 0..total_pages {
        let addr = nvs_off + (p_idx as u32) * (NVS_PAGE_SIZE as u32);
        if !flash.read_words(addr, &mut words) {
            continue;
        }
        let page = words_as_bytes(&words);
        let Some(seq) = nvs_page_valid_seq(page) else {
            continue;
        };
        pages[valid_count] = (seq, p_idx as u8);
        valid_count += 1;
        walk_nvs_written_items(page, |item, _| {
            if item[0] == 0
                && item[1] == NVS_TYPE_U8
                && item[2] == 1
                && cstr_bytes(&item[8..24]) == b"state"
            {
                state_ns = Some(item[24]);
            }
        });
    }
    let target_ns = state_ns?;
    if valid_count == 0 {
        return None;
    }
    pages[..valid_count].sort_unstable_by_key(|&(seq, _)| seq);

    let mut best_slot: Option<MigratedStats> = None;
    let mut chunk_a = ChunkAccum::new();
    let mut chunk_b = ChunkAccum::new();
    let mut legacy = LegacyNvsAccum::default();

    // Pass 2: walk `"state"` entries in sequence order.
    for &(_, p_idx) in &pages[..valid_count] {
        let addr = nvs_off + (p_idx as u32) * (NVS_PAGE_SIZE as u32);
        if !flash.read_words(addr, &mut words) {
            continue;
        }
        let page = words_as_bytes(&words);
        walk_nvs_written_items(page, |item, off| {
            if item[0] != target_ns {
                return;
            }
            let dtype = item[1];
            let span = item[2].max(1) as usize;
            let chunk_idx = item[3];
            let key = cstr_bytes(&item[8..24]);

            if (dtype == NVS_TYPE_BLOB || dtype == NVS_TYPE_BLOB_DATA) && span > 1 {
                let data_size = u16_le(&item[24..26]) as usize;
                let data_crc = u32_le(&item[28..32]);
                let avail = (span - 1) * 32;
                if data_size > 0 && data_size <= avail {
                    let p_start = off + 32;
                    let payload = &page[p_start..p_start + data_size];
                    if esp_rom_crc32_le(0xFFFF_FFFF, payload) == data_crc {
                        // ESP-IDF NVS v1 (0x41) sets chunk_idx = 0xFF (CHUNK_ANY); normalize to chunk 0.
                        let eff_chunk = if dtype == NVS_TYPE_BLOB { 0 } else { chunk_idx };
                        if key == b"statA" {
                            feed_stat_chunk(&mut chunk_a, eff_chunk, payload, &mut best_slot);
                        } else if key == b"statB" {
                            feed_stat_chunk(&mut chunk_b, eff_chunk, payload, &mut best_slot);
                        } else if key == b"best_diff"
                            && data_size == 8
                            && let Ok(raw) = payload.try_into()
                        {
                            legacy.best_diff = f64::from_le_bytes(raw);
                        }
                    }
                }
            } else if dtype == NVS_TYPE_U32 {
                let v = u32_le(&item[24..28]);
                match key {
                    b"crc32" => {
                        legacy.has_crc = true;
                        legacy.crc = v;
                    }
                    b"Mhashes" => legacy.mhashes = v,
                    b"shares" => legacy.shares = v,
                    b"valids" => legacy.valids = v,
                    b"templates" => legacy.templates = v,
                    _ => {}
                }
            } else if dtype == NVS_TYPE_U64 && key == b"upTime" {
                legacy.uptime = u64_le(&item[24..32]);
            }
        });
    }

    best_slot.or_else(|| legacy.verify_and_extract())
}

#[inline(never)]
fn find_legacy_partitions<F: FlashRead>(flash: &mut F) -> ((u32, u32), (u32, u32)) {
    let mut spiffs: Option<(u32, u32)> = None;
    let mut nvs: Option<(u32, u32)> = None;
    let mut pt_words = [0u32; PARTITION_TABLE_BYTES / 4];
    if !flash.read_words(PARTITION_TABLE_OFF, &mut pt_words) {
        return (
            (DEFAULT_LEGACY_SPIFFS_OFF, DEFAULT_LEGACY_SPIFFS_LEN),
            (DEFAULT_NVS_OFF, DEFAULT_NVS_LEN),
        );
    }
    let pt_bytes = unsafe {
        core::slice::from_raw_parts(pt_words.as_ptr().cast::<u8>(), PARTITION_TABLE_BYTES)
    };
    for entry in pt_bytes.as_chunks::<32>().0 {
        if entry[0] != 0xAA || entry[1] != 0x50 {
            break;
        }
        let ptype = entry[2];
        let subtype = entry[3];
        let off = u32_le(&entry[4..8]);
        let len = u32_le(&entry[8..12]);
        let label = cstr_bytes(&entry[12..28]);
        // Type 0x01 = Data; SubType 0x82 = SPIFFS (< 0x3F0000 ignores `cyd-miner-rs` config), 0x02 = NVS.
        if ptype == 0x01 {
            if subtype == 0x82
                && off < CONFIG_FLASH_OFFSET
                && len >= SPIFFS_BLOCK_SIZE as u32
                && spiffs.is_none()
            {
                spiffs = Some((off, len));
            } else if subtype == 0x02
                && len >= NVS_PAGE_SIZE as u32
                && (nvs.is_none() || label == b"nvs")
            {
                nvs = Some((off, len));
            }
        }
    }
    (
        spiffs.unwrap_or((DEFAULT_LEGACY_SPIFFS_OFF, DEFAULT_LEGACY_SPIFFS_LEN)),
        nvs.unwrap_or((DEFAULT_NVS_OFF, DEFAULT_NVS_LEN)),
    )
}

/// Scan ESP-IDF NVS for `nvs.net80211` Wi-Fi credentials (`sta.ssid`/`sta.pswd`) and/or
/// legacy `AltiTemp` Preferences (`altitemp` namespace), populating a `MinerConfig`.
#[inline(never)]
pub fn scan_nvs_altitemp_and_wifi<F: FlashRead>(
    flash: &mut F,
    nvs_off: u32,
    nvs_len: u32,
) -> Option<MinerConfig> {
    let total_pages = ((nvs_len as usize) / NVS_PAGE_SIZE).min(NVS_MAX_PAGES);
    if total_pages == 0 {
        return None;
    }

    let mut words = [0u32; NVS_PAGE_SIZE / 4];
    let mut pages: [(u32, u8); NVS_MAX_PAGES] = [(0, 0); NVS_MAX_PAGES];
    let mut valid_count = 0usize;
    let mut wifi_ns: Option<u8> = None;
    let mut alti_ns: Option<u8> = None;

    for p_idx in 0..total_pages {
        let addr = nvs_off + (p_idx as u32) * (NVS_PAGE_SIZE as u32);
        if !flash.read_words(addr, &mut words) {
            continue;
        }
        let page = words_as_bytes(&words);
        let Some(seq) = nvs_page_valid_seq(page) else {
            continue;
        };
        pages[valid_count] = (seq, p_idx as u8);
        valid_count += 1;
        walk_nvs_written_items(page, |item, _| {
            if item[0] == 0 && item[1] == NVS_TYPE_U8 && item[2] == 1 {
                let ns_name = cstr_bytes(&item[8..24]);
                if ns_name == b"nvs.net80211" {
                    wifi_ns = Some(item[24]);
                } else if ns_name == b"altitemp" {
                    alti_ns = Some(item[24]);
                }
            }
        });
    }
    if valid_count == 0 || (wifi_ns.is_none() && alti_ns.is_none()) {
        return None;
    }
    pages[..valid_count].sort_unstable_by_key(|&(seq, _)| seq);

    let mut cfg = MinerConfig::default();
    let mut net_ssid: String<32> = String::new();
    let mut net_pw: String<64> = String::new();
    let mut alti_ssid: String<32> = String::new();
    let mut alti_pw: String<64> = String::new();
    let mut ssid_chunks = ChunkAccum::new();
    let mut pswd_chunks = ChunkAccum::new();
    let mut qnh_lat: Option<f32> = None;
    let mut qnh_lon: Option<f32> = None;
    let mut found_any = false;

    for &(_, p_idx) in &pages[..valid_count] {
        let addr = nvs_off + (p_idx as u32) * (NVS_PAGE_SIZE as u32);
        if !flash.read_words(addr, &mut words) {
            continue;
        }
        let page = words_as_bytes(&words);
        walk_nvs_written_items(page, |item, off| {
            let ns = item[0];
            if Some(ns) != wifi_ns && Some(ns) != alti_ns {
                return;
            }
            let dtype = item[1];
            let span = item[2].max(1) as usize;
            let chunk_idx = item[3];
            let key = cstr_bytes(&item[8..24]);

            // Extract validated variable-length payload for STR/BLOB/BLOB_DATA
            let var_payload = if matches!(dtype, NVS_TYPE_STR | NVS_TYPE_BLOB | NVS_TYPE_BLOB_DATA)
                && span > 1
            {
                let data_size = u16_le(&item[24..26]) as usize;
                let data_crc = u32_le(&item[28..32]);
                let avail = (span - 1) * 32;
                if data_size > 0 && data_size <= avail && off + 32 + data_size <= NVS_PAGE_SIZE {
                    let payload = &page[off + 32..off + 32 + data_size];
                    (esp_rom_crc32_le(0xFFFF_FFFF, payload) == data_crc).then_some(payload)
                } else {
                    None
                }
            } else {
                None
            };

            if Some(ns) == wifi_ns {
                if let Some(payload) = var_payload {
                    let eff_chunk = if dtype == NVS_TYPE_BLOB_DATA { chunk_idx } else { 0 };
                    if key == b"sta.ssid" {
                        if let Some(buf) = ssid_chunks.feed(eff_chunk, payload)
                            && buf.len() >= 4
                        {
                            let slen = (u32_le(&buf[0..4]) as usize).min(32);
                            if slen > 0
                                && 4 + slen <= buf.len()
                                && let Ok(s) = core::str::from_utf8(&buf[4..4 + slen])
                                && !s.trim_ascii().is_empty()
                            {
                                net_ssid = crate::hstr(s);
                                found_any = true;
                            }
                        }
                    } else if key == b"sta.pswd"
                        && let Some(buf) = pswd_chunks.feed(eff_chunk, payload)
                        && let Ok(s) = core::str::from_utf8(cstr_bytes(buf))
                    {
                        net_pw = crate::hstr(s);
                    }
                }
            } else if Some(ns) == alti_ns {
                if let Some(payload) = var_payload {
                    if dtype == NVS_TYPE_STR {
                        if let Ok(s) = core::str::from_utf8(cstr_bytes(payload)) {
                            match key {
                                b"wifi_ssid" if !s.trim_ascii().is_empty() => {
                                    alti_ssid = crate::hstr(s);
                                    found_any = true;
                                }
                                b"wifi_pass" => alti_pw = crate::hstr(s),
                                b"name" if !s.trim_ascii().is_empty() => {
                                    let clean = MinerConfig::sanitize_hostname(s);
                                    if !clean.is_empty() {
                                        cfg.hostname = clean.clone();
                                        cfg.worker = clean;
                                        found_any = true;
                                    }
                                }
                                b"tz" if !s.trim_ascii().is_empty() => {
                                    cfg.set_tz(s, true);
                                    found_any = true;
                                }
                                b"mqtt_host" => {
                                    let (host, embedded_port) =
                                        strip_scheme_and_port(s, &["mqtt://", "tcp://"], true);
                                    cfg.mqtt_host = crate::hstr(host);
                                    if let Some(p) = embedded_port {
                                        cfg.mqtt_port = p;
                                    }
                                }
                                b"mqtt_user" => cfg.mqtt_user = crate::hstr(s),
                                b"mqtt_pass" => cfg.mqtt_pass = crate::hstr(s),
                                _ => {}
                            }
                        }
                    } else if payload.len() == 4
                        && let Ok(raw) = payload.try_into()
                    {
                        let v = f32::from_le_bytes(raw);
                        if v.is_finite() {
                            match key {
                                b"t_offset" if (-20.0..=20.0).contains(&v) => cfg.env_temp_offset = v,
                                b"sealevel" if (850.0..=1100.0).contains(&v) => cfg.qnh_hpa = v,
                                b"qnh_lat" if (-90.0..=90.0).contains(&v) => qnh_lat = Some(v),
                                b"qnh_lon" if (-180.0..=180.0).contains(&v) => qnh_lon = Some(v),
                                _ => {}
                            }
                        }
                    }
                } else if dtype == NVS_TYPE_U8 {
                    let v = item[24];
                    match key {
                        b"invert" => cfg.invert_colors = v != 0,
                        b"use_f" => cfg.use_fahrenheit = v != 0,
                        b"rotation" => cfg.flip_display = v == 3,
                        b"auto_bl" => cfg.auto_brightness = v != 0,
                        b"man_bl" => cfg.brightness = scale_255_to_pct(v as i32, 1),
                        b"auto_qnh" => cfg.auto_qnh = v != 0,
                        b"auto_cycle" => cfg.env_auto_cycle = v != 0,
                        b"mqtt_en" => cfg.mqtt_enabled = v != 0,
                        _ => {}
                    }
                } else if dtype == NVS_TYPE_U16 {
                    let v = u16_le(&item[24..26]);
                    match key {
                        b"mqtt_port" if v > 0 => cfg.mqtt_port = v,
                        b"cycle_sec" if (3..=300).contains(&v) => cfg.env_cycle_secs = v,
                        _ => {}
                    }
                }
            }
        });
    }

    if let (Some(lat), Some(lon)) = (qnh_lat, qnh_lon)
        && !(lat == 0.0 && lon == 0.0)
    {
        cfg.latitude = lat;
        cfg.longitude = lon;
    }

    if !alti_ssid.is_empty() {
        cfg.ssid = alti_ssid;
        cfg.wifi_pw = alti_pw;
    } else if !net_ssid.is_empty() {
        cfg.ssid = net_ssid;
        cfg.wifi_pw = net_pw;
    }

    if !found_any || cfg.ssid.is_empty() {
        return None;
    }
    Some(cfg)
}

/// Detect and migrate `NerdMiner-Modded` SPIFFS `/config.json` and NVS `"state"` stats,
/// or fall back to ESP-IDF NVS `nvs.net80211` / `AltiTemp` Preferences on first boot.
pub fn try_migrate_legacy_from<F: FlashRead>(flash: &mut F) -> Option<MinerConfig> {
    let ((spiffs_off, spiffs_len), (nvs_off, nvs_len)) = find_legacy_partitions(flash);
    // Scope 3 KB SPIFFS buffer before 4 KB NVS scan to save 3,072 B peak boot stack.
    let spiffs_res = {
        let mut json_buf = [0u8; MAX_LEGACY_JSON_LEN];
        read_spiffs_config_json(flash, spiffs_off, spiffs_len, &mut json_buf)
            .and_then(parse_legacy_config_json)
    };

    if let Some((mut cfg, save_stats)) = spiffs_res {
        if save_stats && let Some(stats) = scan_nvs_stats(flash, nvs_off, nvs_len) {
            cfg.sync_stats(stats.best_diff, stats.shares_ok, stats.shares_rej, 0);
            cfg.blocks_found = stats.blocks_found;
        }
        if cfg.ssid.is_empty()
            && let Some(nvs_cfg) = scan_nvs_altitemp_and_wifi(flash, nvs_off, nvs_len)
        {
            cfg.ssid = nvs_cfg.ssid;
            cfg.wifi_pw = nvs_cfg.wifi_pw;
        }
        info!(
            "Migrated legacy NerdMiner config from SPIFFS@{:#x}: ssid='{}' worker='{}' accent=#{:06x} best_diff={:.4} shares={} blocks={}",
            spiffs_off,
            cfg.ssid,
            cfg.worker,
            cfg.accent_rgb & 0x00FF_FFFF,
            cfg.best_diff,
            cfg.shares_ok_total,
            cfg.blocks_found,
        );
        return Some(cfg);
    }

    if let Some(cfg) = scan_nvs_altitemp_and_wifi(flash, nvs_off, nvs_len) {
        info!(
            "Migrated WiFi/AltiTemp config from NVS@{:#x}: ssid='{}' host='{}' tz='{}' qnh={:.1} auto_qnh={}",
            nvs_off, cfg.ssid, cfg.hostname, cfg.timezone, cfg.qnh_hpa, cfg.auto_qnh
        );
        return Some(cfg);
    }
    None
}

/// Convenience wrapper for hardware `Flash` boot path.
#[inline(never)]
pub fn try_migrate_legacy(flash: &mut Flash<'_, Blocking>) -> Option<MinerConfig> {
    try_migrate_legacy_from(flash)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MemFlash<'a>(&'a [u8]);

    impl FlashRead for MemFlash<'_> {
        fn read_words(&mut self, offset: u32, out: &mut [u32]) -> bool {
            let start = offset as usize;
            let end = start + out.len() * 4;
            if end > self.0.len() {
                return false;
            }
            for (i, w) in out.iter_mut().enumerate() {
                let s = start + i * 4;
                *w = u32::from_le_bytes([self.0[s], self.0[s + 1], self.0[s + 2], self.0[s + 3]]);
            }
            true
        }
    }

    fn spiffs_write_page(flash: &mut [u8], page_ix: usize, hdr: [u8; 5], body: &[u8]) {
        let base = page_ix * SPIFFS_PAGE_SIZE;
        flash[base..base + 5].copy_from_slice(&hdr);
        flash[base + 5..base + 5 + body.len()].copy_from_slice(body);
    }

    fn spiffs_write_file(
        flash: &mut [u8],
        hdr_page_ix: usize,
        obj_id_base: u16,
        deleted: bool,
        name: &[u8],
        data: &[u8],
        data_page_ixs: &[usize],
    ) {
        let mut flags = 0xFF ^ 0x01 ^ 0x02 ^ 0x04; // USED=0, FINAL=0, INDEX=0, IXDELE=1, DELET=1
        if deleted {
            flags ^= 0xC0;
        }
        let mut ix_body = [0xFFu8; SPIFFS_DATA_PAYLOAD];
        ix_body[3..7].copy_from_slice(&(data.len() as u32).to_le_bytes());
        ix_body[7] = SPIFFS_TYPE_FILE;
        let name_slot = &mut ix_body[8..40];
        name_slot.fill(0);
        name_slot[..name.len()].copy_from_slice(name);
        for (k, &dp_ix) in data_page_ixs.iter().enumerate() {
            let off = (SPIFFS_IX_HDR_TABLE_OFF - 5) + k * 2;
            ix_body[off..off + 2].copy_from_slice(&(dp_ix as u16).to_le_bytes());
            let start = k * SPIFFS_DATA_PAYLOAD;
            let end = (start + SPIFFS_DATA_PAYLOAD).min(data.len());
            let mut dp_hdr = [0u8; 5];
            dp_hdr[0..2].copy_from_slice(&obj_id_base.to_le_bytes());
            dp_hdr[2..4].copy_from_slice(&(k as u16).to_le_bytes());
            dp_hdr[4] = if deleted { 0xFF ^ 0x81 } else { 0xFF ^ 0x01 ^ 0x02 };
            spiffs_write_page(flash, dp_ix, dp_hdr, &data[start..end]);
        }
        let mut hdr = [0u8; 5];
        hdr[0..2].copy_from_slice(&(obj_id_base | 0x8000).to_le_bytes());
        hdr[2..4].copy_from_slice(&0u16.to_le_bytes());
        hdr[4] = flags;
        spiffs_write_page(flash, hdr_page_ix, hdr, &ix_body);
    }

    fn nvs_finalize_page(page: &mut [u8], state: u32, seq: u32) {
        page[0..4].copy_from_slice(&state.to_le_bytes());
        page[4..8].copy_from_slice(&seq.to_le_bytes());
        page[8] = 0xFE;
        let crc = esp_rom_crc32_le(0xFFFF_FFFF, &page[4..28]);
        page[28..32].copy_from_slice(&crc.to_le_bytes());
    }

    fn nvs_mark_written(page: &mut [u8], slot: usize, span: usize) {
        for s in slot..slot + span {
            let byte_ix = NVS_HEADER_SIZE + (s >> 2);
            let shift = (s & 3) * 2;
            page[byte_ix] &= !(0x03 << shift);
            page[byte_ix] |= 0x02 << shift;
        }
    }

    fn nvs_write_item(page: &mut [u8], slot: usize, span: usize, mut item: [u8; 32], extra: &[u8]) {
        item[2] = span as u8;
        let mut acc = 0u32;
        acc = crc32_update(acc, &item[0..4]);
        acc = crc32_update(acc, &item[8..24]);
        acc = crc32_update(acc, &item[24..32]);
        item[4..8].copy_from_slice(&(!acc).to_le_bytes());
        let off = NVS_ENTRIES_OFFSET + slot * 32;
        page[off..off + 32].copy_from_slice(&item);
        if !extra.is_empty() {
            page[off + 32..off + 32 + extra.len()].copy_from_slice(extra);
        }
        nvs_mark_written(page, slot, span);
    }

    fn make_key16(k: &str) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[..k.len()].copy_from_slice(k.as_bytes());
        out
    }

    fn build_stats_v2(seq: u32, best_diff: f64, shares: u32, valids: u32, rej: u32) -> [u8; 56] {
        let mut b = [0u8; 56];
        b[0..4].copy_from_slice(&STATS_MAGIC_V2.to_le_bytes());
        b[4..8].copy_from_slice(&seq.to_le_bytes());
        b[8..16].copy_from_slice(&best_diff.to_le_bytes());
        b[20..24].copy_from_slice(&shares.to_le_bytes());
        b[24..28].copy_from_slice(&valids.to_le_bytes());
        b[32..36].copy_from_slice(&rej.to_le_bytes());
        let crc = crc32(&b[..48]);
        b[48..52].copy_from_slice(&crc.to_le_bytes());
        b
    }

    #[test]
    fn test_spiffs_multipage_and_deleted_skip() {
        let mut raw = [0xFFu8; SPIFFS_BLOCK_SIZE * 2];
        let old_json = br#"{"poolString":"old.pool.io","btcString":"old.w"}"#;
        // Deleted `/config.json` in block 0 (page 2 + data page 3).
        spiffs_write_file(&mut raw, 2, 1, true, b"/config.json", old_json, &[3]);

        // Active multi-page `/config.json` (> 502 bytes) in block 1 across 3 non-sequential data pages.
        let active_json = concat!(
            r#"{"SSID":"Home\"Net","WifiPW":"sec\\ret","poolString":"stratum+tcp://solo.ckpool.org:3333","#,
            r#""portNumber":4333,"poolPassword":"pw","btcString":"bc1qtestaddr.rig2","backupPoolString":"public-pool.io","#,
            r#""backupPortNumber":21496,"hostname":"miner-rig2","mqttEnabled":true,"mqttHost":"mqtt://192.168.1.5:1884","#,
            r#""mqttUser":"ha","mqttPass":"mqpw","mqttTopic":"nerdminer/rig2","gmtZone":"Europe/London","currency":"usd","#,
            r#""Brightness":250,"autoBrightness":false,"screenTimeout":15,"nightDim":true,"nightBrightness":40,"nightFade":45,"#,
            r#""latitude":54.5973,"longitude":-5.9301,"invertColors":true,"flipDisplay":true,"#,
            r#""ledMode":2,"ledColor":16734003,"ledBrightness":255,"ledScreenOff":true,"tempLimit":78,"saveStatsToNVS":true}"#
        );
        assert!(active_json.len() > 502);
        spiffs_write_file(
            &mut raw,
            SPIFFS_PAGES_PER_BLOCK + 2,
            2,
            false,
            b"/config.json",
            active_json.as_bytes(),
            &[
                SPIFFS_PAGES_PER_BLOCK + 5,
                SPIFFS_PAGES_PER_BLOCK + 3,
                SPIFFS_PAGES_PER_BLOCK + 4,
            ],
        );

        let mut mem = MemFlash(&raw);
        let mut buf = [0u8; MAX_LEGACY_JSON_LEN];
        let read_s = read_spiffs_config_json(&mut mem, 0, (SPIFFS_BLOCK_SIZE * 2) as u32, &mut buf)
            .expect("read spiffs");
        assert_eq!(read_s, active_json);

        let (cfg, save_stats) = parse_legacy_config_json(read_s).expect("parse legacy config");
        assert!(save_stats);
        assert_eq!(cfg.ssid.as_str(), "Home\"Net");
        assert_eq!(cfg.wifi_pw.as_str(), "sec\\ret");
        assert_eq!(cfg.pool_host.as_str(), "solo.ckpool.org");
        assert_eq!(cfg.pool_port, 4333);
        assert_eq!(cfg.wallet.as_str(), "bc1qtestaddr");
        assert_eq!(cfg.worker.as_str(), "rig2");
        assert_eq!(cfg.timezone.as_str(), "Europe/London");
        assert_eq!(cfg.currency.as_str(), "usd");
        assert_eq!(cfg.brightness, 98);
        assert!(cfg.night_dim);
        assert_eq!(cfg.night_brightness, 16);
        assert_eq!(cfg.led_mode.as_str(), "steady");
        assert_eq!(cfg.led_color, 16_734_003);
        assert_eq!(cfg.accent_rgb, 16_734_003);
        assert_eq!(cfg.led_brightness, 100);
        assert!(cfg.led_screen_off);
        assert_eq!(cfg.temp_limit, 78);
        assert_eq!(cfg.hostname.as_str(), "miner-rig2");
        assert_eq!(cfg.mqtt_host.as_str(), "192.168.1.5");
        assert_eq!(cfg.mqtt_port, 1884);
        assert_eq!(cfg.mqtt_topic.as_str(), "nerdminer/rig2");
        assert!(!cfg.auto_brightness);
        assert_eq!(cfg.screen_timeout_mins, 15);
        assert_eq!(cfg.night_fade_mins, 45);
        assert!(cfg.invert_colors);
        assert!(cfg.flip_display);
        assert!((cfg.latitude - 54.5973).abs() < 0.001);
        assert!((cfg.longitude + 5.9301).abs() < 0.001);
    }

    #[test]
    fn test_spiffs_tmp_fallback_and_black_led_keeps_default_accent() {
        let mut raw = [0xFFu8; SPIFFS_BLOCK_SIZE];
        let tmp_json = br##"{"SSID":"Lab","btcString":"1AddrNoDot","ledColor":"#000000","webPassword":"MineYourCoins"}"##;
        spiffs_write_file(&mut raw, 2, 7, false, b"/config.json.tmp", tmp_json, &[3]);
        let mut mem = MemFlash(&raw);
        let mut buf = [0u8; MAX_LEGACY_JSON_LEN];
        let s = read_spiffs_config_json(&mut mem, 0, SPIFFS_BLOCK_SIZE as u32, &mut buf).expect("tmp fallback");
        let (cfg, _) = parse_legacy_config_json(s).expect("parse tmp");
        assert_eq!(cfg.ssid.as_str(), "Lab");
        assert_eq!(cfg.wallet.as_str(), "1AddrNoDot");
        assert_eq!(cfg.worker.as_str(), "");
        assert_eq!(cfg.led_color, 0);
        assert_eq!(cfg.accent_rgb, 0x0000_F2FE);
        assert!(!cfg.auth_enabled);
    }

    #[test]
    fn test_nvs_unordered_pages_ab_and_split_chunk() {
        let mut raw = [0xFFu8; NVS_PAGE_SIZE * 3];
        let stat_a = build_stats_v2(41, 12.34, 100, 1, 2);
        let stat_b = build_stats_v2(42, 99.75, 250, 2, 5);

        // Physical page 0 has HIGHER seq=2: second chunk of split statB.
        let mut p0 = [0xFFu8; NVS_PAGE_SIZE];
        nvs_finalize_page(&mut p0, NVS_PAGE_STATE_ACTIVE, 2);
        let mut b1_item = [0xFFu8; 32];
        b1_item[0] = 3; // namespace "state"
        b1_item[1] = NVS_TYPE_BLOB_DATA;
        b1_item[3] = 0x81; // ver 0x80, chunk 1
        b1_item[8..24].copy_from_slice(&make_key16("statB"));
        b1_item[24..26].copy_from_slice(&(24u16).to_le_bytes());
        b1_item[26..28].copy_from_slice(&0xFFFFu16.to_le_bytes());
        b1_item[28..32].copy_from_slice(&esp_rom_crc32_le(0xFFFF_FFFF, &stat_b[32..56]).to_le_bytes());
        nvs_write_item(&mut p0, 0, 2, b1_item, &stat_b[32..56]);
        raw[..NVS_PAGE_SIZE].copy_from_slice(&p0);

        // Physical page 1 has seq=1: namespace "state"=3, statA (single chunk), and first chunk of statB.
        let mut p1 = [0xFFu8; NVS_PAGE_SIZE];
        nvs_finalize_page(&mut p1, NVS_PAGE_STATE_FULL, 1);
        let mut ns_item = [0xFFu8; 32];
        ns_item[0] = 0;
        ns_item[1] = NVS_TYPE_U8;
        ns_item[3] = 0xFF;
        ns_item[8..24].copy_from_slice(&make_key16("state"));
        ns_item[24] = 3;
        nvs_write_item(&mut p1, 0, 1, ns_item, &[]);

        let mut a_item = [0xFFu8; 32];
        a_item[0] = 3;
        a_item[1] = NVS_TYPE_BLOB_DATA;
        a_item[3] = 0x00;
        a_item[8..24].copy_from_slice(&make_key16("statA"));
        a_item[24..26].copy_from_slice(&(56u16).to_le_bytes());
        a_item[26..28].copy_from_slice(&0xFFFFu16.to_le_bytes());
        a_item[28..32].copy_from_slice(&esp_rom_crc32_le(0xFFFF_FFFF, &stat_a).to_le_bytes());
        nvs_write_item(&mut p1, 1, 3, a_item, &stat_a);

        let mut b0_item = [0xFFu8; 32];
        b0_item[0] = 3;
        b0_item[1] = NVS_TYPE_BLOB_DATA;
        b0_item[3] = 0x80; // ver 0x80, chunk 0
        b0_item[8..24].copy_from_slice(&make_key16("statB"));
        b0_item[24..26].copy_from_slice(&(32u16).to_le_bytes());
        b0_item[26..28].copy_from_slice(&0xFFFFu16.to_le_bytes());
        b0_item[28..32].copy_from_slice(&esp_rom_crc32_le(0xFFFF_FFFF, &stat_b[..32]).to_le_bytes());
        nvs_write_item(&mut p1, 4, 2, b0_item, &stat_b[..32]);
        raw[NVS_PAGE_SIZE..NVS_PAGE_SIZE * 2].copy_from_slice(&p1);

        let mut mem = MemFlash(&raw);
        let st = scan_nvs_stats(&mut mem, 0, (NVS_PAGE_SIZE * 3) as u32).expect("scan nvs");
        assert_eq!(st.seq, 42);
        assert_eq!(st.best_diff, 99.75);
        assert_eq!(st.shares_ok, 250);
        assert_eq!(st.blocks_found, 2);
        assert_eq!(st.shares_rej, 5);
    }

    #[test]
    fn test_nvs_legacy_keys_fallback() {
        let mut raw = [0xFFu8; NVS_PAGE_SIZE];
        let best_diff = 4.25f64;
        let mhashes = 1234u32;
        let shares = 77u32;
        let valids = 1u32;
        let templates = 900u32;
        let uptime = 3600u64;

        let mut acc = 0xFFFF_FFFFu32;
        acc = crc32_update(acc, &best_diff.to_le_bytes());
        acc = crc32_update(acc, &mhashes.to_le_bytes());
        acc = crc32_update(acc, &shares.to_le_bytes());
        acc = crc32_update(acc, &valids.to_le_bytes());
        acc = crc32_update(acc, &templates.to_le_bytes());
        acc = crc32_update(acc, &uptime.to_le_bytes());
        let leg_crc = !acc;

        let mut p0 = [0xFFu8; NVS_PAGE_SIZE];
        nvs_finalize_page(&mut p0, NVS_PAGE_STATE_ACTIVE, 0);

        let mut ns_item = [0xFFu8; 32];
        ns_item[0] = 0;
        ns_item[1] = NVS_TYPE_U8;
        ns_item[3] = 0xFF;
        ns_item[8..24].copy_from_slice(&make_key16("state"));
        ns_item[24] = 2;
        nvs_write_item(&mut p0, 0, 1, ns_item, &[]);

        let bd_bytes = best_diff.to_le_bytes();
        let mut bd_item = [0xFFu8; 32];
        bd_item[0] = 2;
        bd_item[1] = NVS_TYPE_BLOB;
        bd_item[3] = 0xFF;
        bd_item[8..24].copy_from_slice(&make_key16("best_diff"));
        bd_item[24..26].copy_from_slice(&(8u16).to_le_bytes());
        bd_item[26..28].copy_from_slice(&0xFFFFu16.to_le_bytes());
        bd_item[28..32].copy_from_slice(&esp_rom_crc32_le(0xFFFF_FFFF, &bd_bytes).to_le_bytes());
        nvs_write_item(&mut p0, 1, 2, bd_item, &bd_bytes);

        let u32_entries = [
            ("crc32", leg_crc),
            ("Mhashes", mhashes),
            ("shares", shares),
            ("valids", valids),
            ("templates", templates),
        ];
        for (idx, (k, v)) in u32_entries.iter().enumerate() {
            let mut it = [0xFFu8; 32];
            it[0] = 2;
            it[1] = NVS_TYPE_U32;
            it[3] = 0xFF;
            it[8..24].copy_from_slice(&make_key16(k));
            it[24..28].copy_from_slice(&v.to_le_bytes());
            nvs_write_item(&mut p0, 3 + idx, 1, it, &[]);
        }

        let mut up_it = [0xFFu8; 32];
        up_it[0] = 2;
        up_it[1] = NVS_TYPE_U64;
        up_it[3] = 0xFF;
        up_it[8..24].copy_from_slice(&make_key16("upTime"));
        up_it[24..32].copy_from_slice(&uptime.to_le_bytes());
        nvs_write_item(&mut p0, 8, 1, up_it, &[]);

        raw[..NVS_PAGE_SIZE].copy_from_slice(&p0);
        let mut mem = MemFlash(&raw);
        let st = scan_nvs_stats(&mut mem, 0, NVS_PAGE_SIZE as u32).expect("legacy stats");
        assert_eq!(st.best_diff, 4.25);
        assert_eq!(st.shares_ok, 77);
        assert_eq!(st.blocks_found, 1);
    }

    #[test]
    fn test_nvs_altitemp_and_split_wifi_pswd() {
        let mut raw = [0xFFu8; NVS_PAGE_SIZE * 2];

        // Page 0 (seq=1): namespaces nvs.net80211=2, altitemp=3 + chunk 0 of split sta.ssid & sta.pswd + altitemp keys
        let mut p0 = [0xFFu8; NVS_PAGE_SIZE];
        nvs_finalize_page(&mut p0, NVS_PAGE_STATE_FULL, 1);

        let mut ns_wifi = [0xFFu8; 32];
        ns_wifi[0] = 0;
        ns_wifi[1] = NVS_TYPE_U8;
        ns_wifi[3] = 0xFF;
        ns_wifi[8..24].copy_from_slice(&make_key16("nvs.net80211"));
        ns_wifi[24] = 2;
        nvs_write_item(&mut p0, 0, 1, ns_wifi, &[]);

        let mut ns_alti = [0xFFu8; 32];
        ns_alti[0] = 0;
        ns_alti[1] = NVS_TYPE_U8;
        ns_alti[3] = 0xFF;
        ns_alti[8..24].copy_from_slice(&make_key16("altitemp"));
        ns_alti[24] = 3;
        nvs_write_item(&mut p0, 1, 1, ns_alti, &[]);

        // Build 36-byte sta.ssid blob ("SplitNetWiFi") split across 16 + 20 bytes
        let mut ssid_blob = [0u8; 36];
        let ssid_s = b"SplitNetWiFi";
        ssid_blob[0..4].copy_from_slice(&(ssid_s.len() as u32).to_le_bytes());
        ssid_blob[4..4 + ssid_s.len()].copy_from_slice(ssid_s);

        let mut s0 = [0xFFu8; 32];
        s0[0] = 2;
        s0[1] = NVS_TYPE_BLOB_DATA;
        s0[3] = 0x80; // ver 0x80, chunk 0
        s0[8..24].copy_from_slice(&make_key16("sta.ssid"));
        s0[24..26].copy_from_slice(&(16u16).to_le_bytes());
        s0[28..32].copy_from_slice(&esp_rom_crc32_le(0xFFFF_FFFF, &ssid_blob[..16]).to_le_bytes());
        nvs_write_item(&mut p0, 2, 2, s0, &ssid_blob[..16]);

        // Build 65-byte sta.pswd blob (40-char password split across 32 + 33 bytes)
        let mut pswd_blob = [0u8; 65];
        let pw_s = b"0123456789abcdef0123456789ABCDEFlongpass";
        pswd_blob[..pw_s.len()].copy_from_slice(pw_s);

        let mut pw0 = [0xFFu8; 32];
        pw0[0] = 2;
        pw0[1] = NVS_TYPE_BLOB_DATA;
        pw0[3] = 0x00; // ver 0x00, chunk 0
        pw0[8..24].copy_from_slice(&make_key16("sta.pswd"));
        pw0[24..26].copy_from_slice(&(32u16).to_le_bytes());
        pw0[28..32].copy_from_slice(&esp_rom_crc32_le(0xFFFF_FFFF, &pswd_blob[..32]).to_le_bytes());
        nvs_write_item(&mut p0, 4, 2, pw0, &pswd_blob[..32]);

        // AltiTemp keys: name, mqtt_host (with scheme+port), qnh_lat=51.48, qnh_lon=0.0 (Greenwich!)
        let name_b = b"BobSensor\0";
        let mut nm = [0xFFu8; 32];
        nm[0] = 3;
        nm[1] = NVS_TYPE_STR;
        nm[3] = 0xFF;
        nm[8..24].copy_from_slice(&make_key16("name"));
        nm[24..26].copy_from_slice(&(name_b.len() as u16).to_le_bytes());
        nm[28..32].copy_from_slice(&esp_rom_crc32_le(0xFFFF_FFFF, name_b).to_le_bytes());
        nvs_write_item(&mut p0, 6, 2, nm, name_b);

        let mq_b = b"mqtt://192.168.4.5:1884\0";
        let mut mq = [0xFFu8; 32];
        mq[0] = 3;
        mq[1] = NVS_TYPE_STR;
        mq[3] = 0xFF;
        mq[8..24].copy_from_slice(&make_key16("mqtt_host"));
        mq[24..26].copy_from_slice(&(mq_b.len() as u16).to_le_bytes());
        mq[28..32].copy_from_slice(&esp_rom_crc32_le(0xFFFF_FFFF, mq_b).to_le_bytes());
        nvs_write_item(&mut p0, 8, 2, mq, mq_b);

        let lat_b = 51.48f32.to_le_bytes();
        let mut lat_it = [0xFFu8; 32];
        lat_it[0] = 3;
        lat_it[1] = NVS_TYPE_BLOB;
        lat_it[3] = 0xFF;
        lat_it[8..24].copy_from_slice(&make_key16("qnh_lat"));
        lat_it[24..26].copy_from_slice(&(4u16).to_le_bytes());
        lat_it[28..32].copy_from_slice(&esp_rom_crc32_le(0xFFFF_FFFF, &lat_b).to_le_bytes());
        nvs_write_item(&mut p0, 10, 2, lat_it, &lat_b);

        let lon_b = 0.0f32.to_le_bytes();
        let mut lon_it = [0xFFu8; 32];
        lon_it[0] = 3;
        lon_it[1] = NVS_TYPE_BLOB;
        lon_it[3] = 0xFF;
        lon_it[8..24].copy_from_slice(&make_key16("qnh_lon"));
        lon_it[24..26].copy_from_slice(&(4u16).to_le_bytes());
        lon_it[28..32].copy_from_slice(&esp_rom_crc32_le(0xFFFF_FFFF, &lon_b).to_le_bytes());
        nvs_write_item(&mut p0, 12, 2, lon_it, &lon_b);

        raw[..NVS_PAGE_SIZE].copy_from_slice(&p0);

        // Page 1 (seq=2): chunk 1 of split sta.ssid and sta.pswd
        let mut p1 = [0xFFu8; NVS_PAGE_SIZE];
        nvs_finalize_page(&mut p1, NVS_PAGE_STATE_ACTIVE, 2);

        let mut s1 = [0xFFu8; 32];
        s1[0] = 2;
        s1[1] = NVS_TYPE_BLOB_DATA;
        s1[3] = 0x81; // ver 0x80, chunk 1
        s1[8..24].copy_from_slice(&make_key16("sta.ssid"));
        s1[24..26].copy_from_slice(&(20u16).to_le_bytes());
        s1[28..32].copy_from_slice(&esp_rom_crc32_le(0xFFFF_FFFF, &ssid_blob[16..36]).to_le_bytes());
        nvs_write_item(&mut p1, 0, 2, s1, &ssid_blob[16..36]);

        let mut pw1 = [0xFFu8; 32];
        pw1[0] = 2;
        pw1[1] = NVS_TYPE_BLOB_DATA;
        pw1[3] = 0x01; // ver 0x00, chunk 1
        pw1[8..24].copy_from_slice(&make_key16("sta.pswd"));
        pw1[24..26].copy_from_slice(&(33u16).to_le_bytes());
        pw1[28..32].copy_from_slice(&esp_rom_crc32_le(0xFFFF_FFFF, &pswd_blob[32..65]).to_le_bytes());
        nvs_write_item(&mut p1, 2, 3, pw1, &pswd_blob[32..65]);

        raw[NVS_PAGE_SIZE..NVS_PAGE_SIZE * 2].copy_from_slice(&p1);

        let mut mem = MemFlash(&raw);
        let cfg = scan_nvs_altitemp_and_wifi(&mut mem, 0, (NVS_PAGE_SIZE * 2) as u32)
            .expect("scan split wifi + altitemp");
        assert_eq!(cfg.ssid.as_str(), "SplitNetWiFi");
        assert_eq!(cfg.wifi_pw.as_str(), "0123456789abcdef0123456789ABCDEFlongpass");
        assert_eq!(cfg.hostname.as_str(), "BobSensor");
        assert_eq!(cfg.mqtt_host.as_str(), "192.168.4.5");
        assert_eq!(cfg.mqtt_port, 1884);
        assert!((cfg.latitude - 51.48).abs() < 0.001);
        assert_eq!(cfg.longitude, 0.0);
    }

    #[test]
    fn test_nvs_corrupted_crc_slot_does_not_abort_page() {
        let mut p0 = [0xFFu8; NVS_PAGE_SIZE];
        nvs_finalize_page(&mut p0, NVS_PAGE_STATE_ACTIVE, 1);

        // Slot 0: deliberately corrupted CRC with bogus span=200 (would previously break loop!)
        let off0 = NVS_ENTRIES_OFFSET;
        p0[off0] = 0;
        p0[off0 + 1] = NVS_TYPE_U8;
        p0[off0 + 2] = 200; // bogus huge span
        p0[off0 + 4..off0 + 8].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        nvs_mark_written(&mut p0, 0, 1);

        // Slot 1: valid namespace "state" = 5
        let mut ns_item = [0xFFu8; 32];
        ns_item[0] = 0;
        ns_item[1] = NVS_TYPE_U8;
        ns_item[3] = 0xFF;
        ns_item[8..24].copy_from_slice(&make_key16("state"));
        ns_item[24] = 5;
        nvs_write_item(&mut p0, 1, 1, ns_item, &[]);

        // Slot 2: valid statA record
        let st = build_stats_v2(7, 15.5, 12, 0, 1);
        let mut a_item = [0xFFu8; 32];
        a_item[0] = 5;
        a_item[1] = NVS_TYPE_BLOB_DATA;
        a_item[3] = 0x00;
        a_item[8..24].copy_from_slice(&make_key16("statA"));
        a_item[24..26].copy_from_slice(&(56u16).to_le_bytes());
        a_item[28..32].copy_from_slice(&esp_rom_crc32_le(0xFFFF_FFFF, &st).to_le_bytes());
        nvs_write_item(&mut p0, 2, 3, a_item, &st);

        let mut mem = MemFlash(&p0);
        let got = scan_nvs_stats(&mut mem, 0, NVS_PAGE_SIZE as u32)
            .expect("should recover valid items after corrupt slot");
        assert_eq!(got.seq, 7);
        assert_eq!(got.shares_ok, 12);
    }
}
