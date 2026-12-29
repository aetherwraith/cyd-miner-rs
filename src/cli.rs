//! Serial UART CLI handler (`115200` baud) decoupled from `main.rs` globals.

use crate::config::MinerConfig;
use crate::parse_bool_flag;

pub struct CliStatus {
    pub wifi_connected: bool,
    pub pool_connected: bool,
    pub shares_ok: u32,
    pub shares_rej: u32,
    pub best_diff: f64,
    pub reset_reason: &'static str,
    pub hw_loop_tier: u8,
    pub hw_loop_name: &'static str,
    pub hw_false_hits: u32,
    pub hw_stalls: u32,
    pub heap_free: u32,
    pub heap_min_free: u32,
    pub touch_chip: &'static str,
    pub env: crate::env::EnvSnapshot,
}

#[derive(Default)]
pub struct CliEffects {
    pub config_dirty: bool,
    pub wifi_reconnect: bool,
    pub pool_reconnect: bool,
    pub pool_switch: Option<u8>,
    pub clear_price: bool,
    pub brightness_pct: Option<u8>,
    pub touch_cal: bool,
    pub qnh_sync: bool,
    pub env_reset: bool,
    pub test_alert: bool,
    pub ota_rollback: bool,
    pub reboot: bool,
}

#[inline(never)]
fn say(s: &str) {
    esp_println::println!("{}", s);
}

#[inline(never)]
fn say_fmt(args: core::fmt::Arguments<'_>) {
    esp_println::println!("{}", args);
}

#[inline(never)]
fn print_logs() {
    let mut wrote = false;
    let mut last_nl = false;
    crate::logs::read_logs_chunked(|s| {
        if !s.is_empty() {
            wrote = true;
            last_nl = s.ends_with('\n');
            esp_println::print!("{}", s);
        }
    });
    if !wrote {
        say("(no buffered logs)");
    } else if !last_nl {
        say("");
    }
}

const HELP_TEXT: &str = concat!(
    "Commands (quote args containing spaces):\n",
    "  status | show | diag | logs | env [qnh|reset] | pool <primary|backup> | ota rollback | alert test | save | calibrate | reboot\n",
    "  set wifi <ssid> <password> | set static <ip> <gw> <mask> [dns] | set static off\n",
    "  set mining <on|off> | set minewindow <HH:MM> <HH:MM> | set minewindow off\n",
    "  set qnh <hpa|auto> | set envoffset <-20..20> | set envidleoffset <-20..20> | set envlimit <0|15..50>\n",
    "  set co2alert <0|600..5000> | set moldalert <on|off> | set unit <c|f> | set cycle <on|off> [secs] | set chime <on|off>\n",
    "  set pool <host> <port> <wallet> [worker]\n",
    "  set backup <host> <port> [user] [pw] [sdiff] | set backup off\n",
    "  set hostname <name> | set currency <gbp|usd|eur> | set coin <auto|btc|bch>\n",
    "  set brightness <1-100> | set auto <on|off> | set accent <rrggbb> | set st7789 <on|off> | set bgr <on|off>\n",
    "  set flip <on|off> | set invert <on|off> | set clock12h <on|off> | set timeout <mins> | set inashunt <mohm>\n",
    "  set tz <IANA|POSIX|hours> | set city <name> | set ntp <host|off>\n",
    "  set night <on|off> [br] [fade_m] | set nightclock <on|off> | set nccolor <amber|red|cyan|green>\n",
    "  set nightwindow <HH:MM> <HH:MM> | set nightwindow off\n",
    "  set led <off|status|steady> [br] | set templimit <0-95> | set tempoffset <-30..30>\n",
    "  set mqtt <host> <port> [topic] | set mqtt off | set auth <pass|on|off>\n",
    "  set chainurl <http://host[:port]|off> | set localchain <on|off> | set alerturl <url|off>\n",
    "  set otasha <on|off> | set otahmac <key|off> | set tlspin <64hex|off> | set mqtt_tlspin <64hex|off> | set eco <on|off>"
);

fn is_printable_ascii_host(s: &str) -> bool {
    !s.is_empty() && !s.bytes().any(|b| b <= 0x20 || b >= 0x7F)
}

fn mask_url_secret(url: &str, out: &mut heapless::String<64>) {
    if url.is_empty() {
        return;
    }
    if let Some(pos) = url.find("://") {
        let rest = &url[pos + 3..];
        let host_end = rest.find('/').map(|i| pos + 3 + i).unwrap_or(url.len());
        let _ = out.push_str(&url[..host_end.min(56)]);
        if host_end < url.len() {
            let _ = out.push_str("/***");
        }
    } else {
        let _ = out.push_str("***");
    }
}

#[inline(never)]
fn print_diag(st: &CliStatus) {
    use core::sync::atomic::Ordering;
    say_fmt(format_args!(
        "HW: tier={}({}) false_hits={} stalls={} touch={} flash_seq={}",
        st.hw_loop_tier,
        st.hw_loop_name,
        st.hw_false_hits,
        st.hw_stalls,
        st.touch_chip,
        crate::config::config_flash_seq()
    ));
    say_fmt(format_args!(
        "Heap: free={}B min_free={}B | Reset: {}",
        st.heap_free, st.heap_min_free, st.reset_reason
    ));
    let (addrs, n_addrs) = crate::env::read_i2c_scan_addrs();
    let mut addr_s: heapless::String<96> = heapless::String::new();
    for (i, &a) in addrs.iter().take((n_addrs as usize).min(addrs.len())).enumerate() {
        if i > 0 {
            let _ = addr_s.push(',');
        }
        let _ = core::fmt::write(&mut addr_s, format_args!("0x{:02X}", a));
    }
    say_fmt(format_args!(
        "I2C: {}kHz sensor={} addr=0x{:02X} bus=[{}] | SD: present={} rows={} bytes={}",
        crate::env::ENV_I2C_KHZ.load(Ordering::Relaxed),
        st.env.sensor.as_str(),
        st.env.i2c_addr,
        if addr_s.is_empty() { "none" } else { addr_s.as_str() },
        crate::sdlog::SD_PRESENT.load(Ordering::Relaxed),
        crate::sdlog::SD_ROWS_WRITTEN.load(Ordering::Relaxed),
        crate::sdlog::SD_FILE_BYTES.load(Ordering::Relaxed)
    ));
    let mut inc_s: heapless::String<768> = heapless::String::new();
    crate::logs::write_incidents_json(&mut inc_s);
    say_fmt(format_args!("Incidents: {}", inc_s));
}

fn parse_set_window(
    first: Option<&str>,
    second: Option<&str>,
    start: &mut i16,
    end: &mut i16,
    is_night: bool,
) -> bool {
    let usage = if is_night {
        "ERR: usage: set nightwindow <HH:MM> <HH:MM> | off"
    } else {
        "ERR: usage: set minewindow <HH:MM> <HH:MM> | off"
    };
    match first {
        Some(v) if v.eq_ignore_ascii_case("off") || (is_night && v.eq_ignore_ascii_case("solar")) => {
            *start = -1;
            *end = -1;
            say(if is_night {
                "OK: night window set to solar sunrise/sunset"
            } else {
                "OK: mining schedule disabled (24/7)"
            });
            true
        }
        Some(s) => {
            if let (Some(st), Some(en)) = (
                crate::time::parse_hhmm_mins(s),
                second.and_then(crate::time::parse_hhmm_mins),
            ) {
                if st == en {
                    say("ERR: start and end times must differ");
                    false
                } else {
                    *start = st;
                    *end = en;
                    say_fmt(format_args!(
                        "OK: {} window {:02}:{:02}..{:02}:{:02}",
                        if is_night { "fixed night" } else { "mining" },
                        st / 60,
                        st % 60,
                        en / 60,
                        en % 60
                    ));
                    true
                }
            } else {
                say(usage);
                false
            }
        }
        None => {
            say(usage);
            false
        }
    }
}

pub fn handle_cli_line(line: &str, cfg: &mut MinerConfig, st: &CliStatus) -> CliEffects {
    let mut fx = CliEffects::default();
    let Some((cmd, mut rest)) = crate::next_cli_arg(line) else {
        return fx;
    };
    let mut next_arg = || -> Option<&str> {
        let (tok, r) = crate::next_cli_arg(rest)?;
        rest = r;
        Some(tok)
    };
    match cmd {
        "help" | "?" => say(HELP_TEXT),
        "env" => {
            let e = &st.env;
            match next_arg() {
                Some("qnh") => {
                    fx.qnh_sync = true;
                    say("OK: QNH sync requested");
                }
                Some("reset") => {
                    fx.env_reset = true;
                    say("OK: daily extremes reset requested");
                }
                _ if e.connected => {
                    if e.has_power {
                        say_fmt(format_args!(
                            "Power={} addr=0x{:02X} Bus={:.2}V(min={:.2}V) Cur={:.1}mA Power={:.2}W Daily={:.1}mWh Shunt={}mOhm",
                            if e.power_is_226 { "INA226" } else { "INA219" },
                            e.power_addr,
                            e.bus_v,
                            e.min_bus_v,
                            e.current_ma,
                            e.power_w,
                            e.daily_mwh,
                            cfg.ina_shunt_mohm
                        ));
                    }
                    if e.sensor.has_temp() || e.has_lux || e.has_co2_reading() || !e.has_power {
                        let mut line: heapless::String<320> = heapless::String::new();
                        let _ = core::fmt::write(
                            &mut line,
                            format_args!(
                                "Sensor={} addr=0x{:02X} {}kHz SDA=GPIO{} SCL=GPIO{}",
                                e.sensor.as_str(),
                                e.i2c_addr,
                                e.bus_khz,
                                e.sda_pin,
                                e.scl_pin
                            ),
                        );
                        if e.sensor.has_temp() {
                            let _ = core::fmt::write(
                                &mut line,
                                format_args!(" Temp={:.2}C(raw={:.2}C)", e.temp_c, e.raw_temp_c),
                            );
                        }
                        if e.sensor.has_humidity() {
                            let _ = core::fmt::write(
                                &mut line,
                                format_args!(" Hum={:.1}% Dew={:.1}C", e.humidity_pct, e.dew_point_c),
                            );
                        }
                        if e.sensor.has_pressure() {
                            let _ = core::fmt::write(
                                &mut line,
                                format_args!(
                                    " Press={:.2}hPa Alt={:.1}m QNH={:.2}hPa(sync={}) 3h={:+.2}hPa",
                                    e.pressure_hpa, e.altitude_m, e.qnh_hpa, e.qnh_synced, e.pressure_delta_3h
                                ),
                            );
                        }
                        if e.sensor.has_gas() {
                            let _ = core::fmt::write(
                                &mut line,
                                format_args!(
                                    " Gas={:.1}kOhm IAQ={}({})",
                                    e.gas_kohm,
                                    e.iaq_score,
                                    crate::env::iaq_rating_desc(e.gas_kohm, e.iaq_score)
                                ),
                            );
                        }
                        if e.has_co2_reading() {
                            let _ = core::fmt::write(
                                &mut line,
                                format_args!(
                                    " CO2={}ppm({})",
                                    e.co2_ppm,
                                    crate::env::co2_rating_desc(e.co2_ppm)
                                ),
                            );
                        }
                        if e.has_tvoc {
                            let _ = core::fmt::write(
                                &mut line,
                                format_args!(" TVOC={}ppb IAQ={}", e.tvoc_ppb, e.iaq_score),
                            );
                        }
                        if e.has_lux {
                            let _ = core::fmt::write(&mut line, format_args!(" Lux={:.1}lx", e.lux));
                        }
                        let _ = core::fmt::write(&mut line, format_args!(" Mining={}", cfg.mining_enabled));
                        say(line.as_str());
                    }
                }
                _ => say("Env sensor: not detected"),
            }
        }
        "show" => {
            say_fmt(format_args!(
                "Host={} Coin={} Currency={} SSID='{}' StaticIP='{}' GW='{}' Mask='{}' DNS='{}'",
                cfg.resolved_hostname(),
                cfg.coin,
                cfg.currency,
                cfg.ssid,
                cfg.static_ip,
                cfg.static_gw,
                cfg.static_mask,
                cfg.static_dns
            ));
            say_fmt(format_args!(
                "Pool={}:{} Wallet={} Worker={} SDiff={} Backup={}:{} BackupW={}",
                cfg.pool_host,
                cfg.pool_port,
                cfg.wallet,
                cfg.worker,
                cfg.pool_suggest_diff,
                cfg.backup_pool_host,
                cfg.backup_pool_port,
                cfg.backup_wallet
            ));
            let mut win_s: heapless::String<16> = heapless::String::new();
            if (0..1440).contains(&cfg.night_start_mins)
                && (0..1440).contains(&cfg.night_end_mins)
                && cfg.night_start_mins != cfg.night_end_mins
            {
                let _ = core::fmt::write(
                    &mut win_s,
                    format_args!(
                        "{:02}:{:02}..{:02}:{:02}",
                        cfg.night_start_mins / 60,
                        cfg.night_start_mins % 60,
                        cfg.night_end_mins / 60,
                        cfg.night_end_mins % 60
                    ),
                );
            } else {
                let _ = win_s.push_str("solar");
            }
            say_fmt(format_args!(
                "Display: br={}% auto={} accent=#{:06x} flip={} invert={} st7789={} bgr={} 12h={} timeout={}m night={} (br={}% fade={}m clk={} col={} win={}) shunt={}mOhm",
                cfg.brightness,
                cfg.auto_brightness,
                cfg.accent_rgb & 0x00FF_FFFF,
                cfg.flip_display,
                cfg.invert_colors,
                cfg.st7789,
                cfg.bgr_display,
                cfg.clock_12h,
                cfg.screen_timeout_mins,
                cfg.night_dim,
                cfg.night_brightness,
                cfg.night_fade_mins,
                cfg.night_clock,
                cfg.night_clock_color,
                win_s,
                cfg.ina_shunt_mohm
            ));
            say_fmt(format_args!(
                "LED: mode={} color=#{:06x} br={}% scrOff={} | Temp: lim={}C off={}C | TZ={} ({:.4},{:.4})",
                cfg.led_mode,
                cfg.led_color & 0x00FF_FFFF,
                cfg.led_brightness,
                cfg.led_screen_off,
                cfg.temp_limit,
                cfg.temp_offset,
                cfg.timezone,
                cfg.latitude,
                cfg.longitude
            ));
            let mut alert_masked: heapless::String<64> = heapless::String::new();
            mask_url_secret(&cfg.alert_url, &mut alert_masked);
            say_fmt(format_args!(
                "MQTT: en={} {}:{} topic='{}' | ChainURL='{}' LocalOnly={} NTP='{}' AlertURL='{}'",
                cfg.mqtt_enabled,
                cfg.mqtt_host,
                cfg.mqtt_port,
                cfg.mqtt_topic,
                cfg.chain_api_url,
                cfg.local_only_chain,
                cfg.ntp_host,
                alert_masked
            ));
            let mut mw_s: heapless::String<16> = heapless::String::new();
            if (0..1440).contains(&cfg.mine_start_mins)
                && (0..1440).contains(&cfg.mine_end_mins)
                && cfg.mine_start_mins != cfg.mine_end_mins
            {
                let _ = core::fmt::write(
                    &mut mw_s,
                    format_args!(
                        "{:02}:{:02}..{:02}:{:02}",
                        cfg.mine_start_mins / 60,
                        cfg.mine_start_mins % 60,
                        cfg.mine_end_mins / 60,
                        cfg.mine_end_mins % 60
                    ),
                );
            } else {
                let _ = mw_s.push_str("24/7");
            }
            say_fmt(format_args!(
                "Sec/HW: OtaSha={} OtaHmac={} TlsPin={} Auth={} Chime={} MineWin={}",
                cfg.ota_require_sha256,
                cfg.active_ota_hmac_key().is_some(),
                cfg.active_tls_pin().is_some(),
                cfg.active_auth_pass().is_some(),
                cfg.dac_chime,
                mw_s
            ));
            say_fmt(format_args!(
                "Env: mining={} off={:.2}C idle={:.2}C lim={:.1}C co2Alert={} moldAlert={} QNH={:.2}(auto={}) unit={} cycle={}({}s)",
                cfg.mining_enabled,
                cfg.env_temp_offset,
                cfg.env_idle_offset,
                cfg.env_temp_limit,
                cfg.co2_alert_ppm,
                cfg.mold_alert,
                cfg.qnh_hpa,
                cfg.auto_qnh,
                if cfg.use_fahrenheit { "F" } else { "C" },
                cfg.env_auto_cycle,
                cfg.env_cycle_secs
            ));
        }
        "diag" => print_diag(st),
        "logs" => print_logs(),
        "status" => {
            let dot = if cfg.worker.is_empty() { "" } else { "." };
            say_fmt(format_args!(
                "SSID='{}' pw_set={} Pool={}:{} Worker={}{}{} WiFi={} Stratum={} Shares={}/{} Best={:.3} Auth={} Reset={}",
                cfg.ssid,
                !cfg.wifi_pw.is_empty(),
                cfg.pool_host,
                cfg.pool_port,
                cfg.wallet,
                dot,
                cfg.worker,
                st.wifi_connected,
                st.pool_connected,
                st.shares_ok,
                st.shares_rej,
                st.best_diff,
                cfg.active_auth_pass().is_some(),
                st.reset_reason
            ));
        }
        "set" => match next_arg() {
            Some(
                flag @ ("mining"
                | "auto"
                | "flip"
                | "invert"
                | "otasha"
                | "chime"
                | "localchain"
                | "nightclock"
                | "st7789"
                | "bgr"
                | "clock12h"
                | "moldalert"),
            ) => match next_arg().and_then(parse_bool_flag) {
                Some(on) => {
                    match flag {
                        "mining" => cfg.mining_enabled = on,
                        "auto" => cfg.auto_brightness = on,
                        "flip" => cfg.flip_display = on,
                        "invert" => cfg.invert_colors = on,
                        "otasha" => cfg.ota_require_sha256 = on,
                        "chime" => cfg.dac_chime = on,
                        "localchain" => cfg.local_only_chain = on,
                        "nightclock" => cfg.night_clock = on,
                        "st7789" => cfg.st7789 = on,
                        "bgr" => cfg.bgr_display = on,
                        "clock12h" => cfg.clock_12h = on,
                        _ => cfg.mold_alert = on,
                    }
                    fx.config_dirty = true;
                    let note = if flag == "st7789" {
                        " (reboot to apply)"
                    } else {
                        ""
                    };
                    say_fmt(format_args!("OK: {}={}{}", flag, on, note));
                }
                None => say_fmt(format_args!("ERR: usage: set {} <on|off>", flag)),
            },
            Some("co2alert") => match next_arg().and_then(|s| s.parse::<u16>().ok()) {
                Some(ppm) if ppm == 0 || (600..=5000).contains(&ppm) => {
                    cfg.co2_alert_ppm = ppm;
                    fx.config_dirty = true;
                    say_fmt(format_args!("OK: co2_alert_ppm={}", ppm));
                }
                _ => say("ERR: usage: set co2alert <0|600..5000>"),
            },
            Some("nccolor") => match next_arg() {
                Some(v) => {
                    let c = if v.eq_ignore_ascii_case("amber") || v == "0" {
                        Some(0u8)
                    } else if v.eq_ignore_ascii_case("red") || v == "1" {
                        Some(1u8)
                    } else if v.eq_ignore_ascii_case("cyan") || v == "2" {
                        Some(2u8)
                    } else if v.eq_ignore_ascii_case("green") || v == "3" {
                        Some(3u8)
                    } else {
                        None
                    };
                    if let Some(col) = c {
                        cfg.night_clock_color = col;
                        fx.config_dirty = true;
                        say_fmt(format_args!("OK: night_clock_color={}", col));
                    } else {
                        say("ERR: usage: set nccolor <amber|red|cyan|green>");
                    }
                }
                None => say("ERR: usage: set nccolor <amber|red|cyan|green>"),
            },
            Some("qnh") => match next_arg() {
                Some(v) if v.eq_ignore_ascii_case("auto") => {
                    cfg.auto_qnh = true;
                    fx.config_dirty = true;
                    fx.qnh_sync = true;
                    say("OK: auto_qnh=true (syncing)");
                }
                Some(v) => match crate::parse_f64_ascii(v).map(|x| x as f32) {
                    Some(hpa) if hpa.is_finite() && (850.0..=1100.0).contains(&hpa) => {
                        cfg.qnh_hpa = hpa;
                        cfg.auto_qnh = false;
                        fx.config_dirty = true;
                        say_fmt(format_args!("OK: qnh_hpa={:.2} (manual)", hpa));
                    }
                    _ => say("ERR: qnh must be 850..1100 or 'auto'"),
                },
                None => say("ERR: usage: set qnh <hpa|auto>"),
            },
            Some("envoffset") => match next_arg().and_then(crate::parse_f64_ascii).map(|x| x as f32) {
                Some(off) if off.is_finite() && (-20.0..=20.0).contains(&off) => {
                    cfg.env_temp_offset = off;
                    fx.config_dirty = true;
                    say_fmt(format_args!("OK: env_temp_offset={:.2}C", off));
                }
                _ => say("ERR: usage: set envoffset <-20..20>"),
            },
            Some("envidleoffset") => match next_arg().and_then(crate::parse_f64_ascii).map(|x| x as f32) {
                Some(off) if off.is_finite() && (-20.0..=20.0).contains(&off) => {
                    cfg.env_idle_offset = off;
                    fx.config_dirty = true;
                    say_fmt(format_args!("OK: env_idle_offset={:.2}C", off));
                }
                _ => say("ERR: usage: set envidleoffset <-20..20>"),
            },
            Some("envlimit") => match next_arg().and_then(crate::parse_f64_ascii).map(|x| x as f32) {
                Some(lim) if lim.is_finite() && (lim == 0.0 || (15.0..=50.0).contains(&lim)) => {
                    cfg.env_temp_limit = lim;
                    fx.config_dirty = true;
                    say_fmt(format_args!("OK: env_temp_limit={:.1}C", lim));
                }
                _ => say("ERR: usage: set envlimit <0|15..50>"),
            },
            Some("unit") => match next_arg() {
                Some(u) if u.eq_ignore_ascii_case("f") || u.eq_ignore_ascii_case("fahrenheit") => {
                    cfg.use_fahrenheit = true;
                    fx.config_dirty = true;
                    say("OK: unit=F");
                }
                Some(u) if u.eq_ignore_ascii_case("c") || u.eq_ignore_ascii_case("celsius") => {
                    cfg.use_fahrenheit = false;
                    fx.config_dirty = true;
                    say("OK: unit=C");
                }
                _ => say("ERR: usage: set unit <c|f>"),
            },
            Some("cycle") => match next_arg().and_then(parse_bool_flag) {
                Some(en) => {
                    if let Some(arg) = next_arg() {
                        match arg.parse::<u16>() {
                            Ok(s) if (3..=300).contains(&s) => cfg.env_cycle_secs = s,
                            _ => {
                                say("ERR: cycle interval must be 3..300 secs");
                                return fx;
                            }
                        }
                    }
                    cfg.env_auto_cycle = en;
                    fx.config_dirty = true;
                    say_fmt(format_args!(
                        "OK: env_auto_cycle={} interval={}s",
                        cfg.env_auto_cycle, cfg.env_cycle_secs
                    ));
                }
                None => say("ERR: usage: set cycle <on|off> [3-300]"),
            },
            Some("wifi") => {
                if let (Some(ssid), Some(pw)) = (next_arg(), next_arg()) {
                    if ssid.len() > cfg.ssid.capacity() || pw.len() > cfg.wifi_pw.capacity() {
                        say("ERR: ssid/password exceeds max length (32/64)");
                    } else if !crate::config::is_valid_wifi_pw(pw) {
                        say("ERR: WiFi password must be empty (open) or 8-64 chars");
                    } else {
                        cfg.ssid = crate::hstr(ssid);
                        cfg.wifi_pw = crate::hstr(pw);
                        fx.config_dirty = true;
                        fx.wifi_reconnect = true;
                        say("OK: WiFi updated (saving & reconnecting)");
                    }
                } else {
                    say("ERR: usage: set wifi <ssid> <password>");
                }
            }
            Some("pool") => {
                if let (Some(host_raw), Some(port_s), Some(wallet)) =
                    (next_arg(), next_arg(), next_arg())
                {
                    let host = host_raw.trim_ascii();
                    let worker_opt = next_arg();
                    let bad_user = worker_opt.is_none()
                        && wallet
                            .rsplit_once('.')
                            .map_or(wallet.len() > cfg.wallet.capacity(), |(w, wk)| {
                                w.len() > cfg.wallet.capacity() || wk.len() > cfg.worker.capacity()
                            });
                    if !is_printable_ascii_host(host) {
                        say("ERR: pool host must be non-empty printable ASCII");
                    } else if host.len() > cfg.pool_host.capacity()
                        || (worker_opt.is_some() && wallet.len() > cfg.wallet.capacity())
                        || bad_user
                        || worker_opt.is_some_and(|w| w.len() > cfg.worker.capacity())
                    {
                        say("ERR: pool argument exceeds maximum length");
                    } else if let Some(port) = port_s.parse::<u16>().ok().filter(|&p| p > 0) {
                        cfg.pool_host = crate::hstr(host);
                        cfg.pool_port = port;
                        if let Some(worker) = worker_opt {
                            cfg.wallet = crate::hstr(wallet);
                            cfg.worker = crate::hstr(worker);
                        } else {
                            crate::config::split_user_worker(
                                &mut cfg.wallet,
                                &mut cfg.worker,
                                wallet,
                            );
                        }
                        fx.config_dirty = true;
                        fx.pool_reconnect = true;
                        say("OK: Pool updated (saving & reconnecting)");
                    } else {
                        say("ERR: invalid port");
                    }
                } else {
                    say("ERR: usage: set pool <host> <port> <wallet[.worker]> [worker]");
                }
            }
            Some("static") => match next_arg() {
                Some(first) if first.eq_ignore_ascii_case("off") => {
                    cfg.static_ip.clear();
                    cfg.static_gw.clear();
                    cfg.static_mask.clear();
                    cfg.static_dns.clear();
                    fx.config_dirty = true;
                    fx.wifi_reconnect = true;
                    say("OK: DHCP enabled (static IPv4 cleared; reboot/reconnect)");
                }
                Some(ip_raw) => {
                    if let (Some(gw_raw), Some(mask_raw)) = (next_arg(), next_arg()) {
                        let ip = ip_raw.trim_ascii();
                        let gw = gw_raw.trim_ascii();
                        let mask = mask_raw.trim_ascii();
                        let dns = next_arg().unwrap_or("").trim_ascii();
                        let host_ok = |s: &str| {
                            crate::is_valid_ipv4(s) && s != "0.0.0.0" && !s.starts_with("127.")
                        };
                        let ok = host_ok(ip)
                            && host_ok(gw)
                            && crate::mask_to_prefix(mask).is_some_and(|p| p > 0 && p <= 30)
                            && (dns.is_empty() || host_ok(dns));
                        if ok {
                            cfg.static_ip = crate::hstr(ip);
                            cfg.static_gw = crate::hstr(gw);
                            cfg.static_mask = crate::hstr(mask);
                            cfg.static_dns = crate::hstr(dns);
                            fx.config_dirty = true;
                            fx.wifi_reconnect = true;
                            say_fmt(format_args!(
                                "OK: static IPv4={} gw={} mask={} dns={}",
                                cfg.static_ip, cfg.static_gw, cfg.static_mask, cfg.static_dns
                            ));
                        } else {
                            say("ERR: invalid IPv4 address in static config");
                        }
                    } else {
                        say("ERR: usage: set static <ip> <gw> <mask> [dns] | set static off");
                    }
                }
                None => say("ERR: usage: set static <ip> <gw> <mask> [dns] | set static off"),
            },
            Some("backup") => {
                let Some(first) = next_arg() else {
                    say("ERR: usage: set backup <host> <port> [user] [pw] [sdiff] | set backup off");
                    return fx;
                };
                if first.eq_ignore_ascii_case("off") {
                    cfg.backup_pool_host.clear();
                    fx.config_dirty = true;
                    fx.pool_reconnect = true;
                    say("OK: Backup pool disabled");
                } else if let Some(port_s) = next_arg() {
                    let host = first.trim_ascii();
                    let user_opt = next_arg();
                    let pw_opt = next_arg();
                    let sd_opt = next_arg();
                    let bad_user = user_opt.is_some_and(|u| {
                        u.rsplit_once('.')
                            .map_or(u.len() > cfg.backup_wallet.capacity(), |(w, wk)| {
                                w.len() > cfg.backup_wallet.capacity()
                                    || wk.len() > cfg.backup_worker.capacity()
                            })
                    });
                    let parsed_sd = match sd_opt {
                        None => Ok(None),
                        Some(s) => s.parse::<u32>().map(Some).map_err(|_| ()),
                    };
                    if !is_printable_ascii_host(host) {
                        say("ERR: backup pool host must be non-empty printable ASCII");
                    } else if host.len() > cfg.backup_pool_host.capacity()
                        || bad_user
                        || pw_opt.is_some_and(|p| p.len() > cfg.backup_pool_pw.capacity())
                    {
                        say("ERR: backup pool argument exceeds maximum length");
                    } else if parsed_sd.is_err() {
                        say("ERR: invalid backup suggest_diff");
                    } else if let Some(port) = port_s.parse::<u16>().ok().filter(|&p| p > 0) {
                        let host_changed = cfg.backup_pool_host.as_str() != host;
                        cfg.backup_pool_host = crate::hstr(host);
                        cfg.backup_pool_port = port;
                        if let Some(u) = user_opt {
                            crate::config::split_user_worker(
                                &mut cfg.backup_wallet,
                                &mut cfg.backup_worker,
                                u,
                            );
                        }
                        if let Some(pw) = pw_opt {
                            cfg.backup_pool_pw = crate::hstr(pw);
                        } else if host_changed {
                            // Never leak prior backup pool's password to a different host.
                            cfg.backup_pool_pw = crate::hstr("x");
                        }
                        if let Ok(Some(sd)) = parsed_sd {
                            cfg.backup_suggest_diff = sd;
                        }
                        fx.config_dirty = true;
                        fx.pool_reconnect = true;
                        say_fmt(format_args!("OK: Backup pool {}:{}", cfg.backup_pool_host, port));
                    } else {
                        say("ERR: invalid port");
                    }
                } else {
                    say("ERR: usage: set backup <host> <port> [user] [pw] [sdiff] | set backup off");
                }
            }
            Some("brightness") => {
                if let Some(clamped) = next_arg()
                    .and_then(|s| s.parse::<u8>().ok())
                    .map(|p| p.clamp(1, 100))
                {
                    cfg.brightness = clamped;
                    cfg.auto_brightness = false;
                    fx.brightness_pct = Some(clamped);
                    fx.config_dirty = true;
                    say_fmt(format_args!("OK: Brightness set to {}% (auto=off)", clamped));
                } else {
                    say("ERR: usage: set brightness <1-100>");
                }
            }
            Some("tz") => {
                if let Some(v) = next_arg() {
                    if v.len() <= cfg.timezone.capacity() && crate::time::is_valid_tz(v) {
                        cfg.set_tz(v, true);
                        fx.config_dirty = true;
                        say_fmt(format_args!(
                            "OK: timezone={} offset={}m",
                            cfg.timezone, cfg.tz_offset_mins
                        ));
                    } else {
                        say("ERR: invalid timezone (use IANA, POSIX TZ, or hours -12..14)");
                    }
                } else {
                    say("ERR: usage: set tz <IANA|POSIX|hours>");
                }
            }
            Some("timeout") => {
                if let Some(mins) = next_arg().and_then(|s| s.parse::<u8>().ok()) {
                    cfg.screen_timeout_mins = mins;
                    fx.config_dirty = true;
                    say_fmt(format_args!("OK: Screen timeout {} min(s)", mins));
                } else {
                    say("ERR: usage: set timeout <mins>");
                }
            }
            Some("led") => {
                if let Some(v) = next_arg() {
                    let br_arg = next_arg();
                    let br_parsed = match br_arg {
                        None => Ok(None),
                        Some(s) => s.parse::<u8>().map(Some).map_err(|_| ()),
                    };
                    let ok = if br_parsed.is_err() {
                        false
                    } else if cfg.set_led_mode(v) {
                        true
                    } else if let Some(on) = parse_bool_flag(v) {
                        cfg.set_led_mode(if on { "status" } else { "off" });
                        true
                    } else {
                        false
                    };
                    if ok {
                        if let Ok(Some(br)) = br_parsed {
                            cfg.led_brightness = br.clamp(1, 100);
                        }
                        fx.config_dirty = true;
                        say_fmt(format_args!(
                            "OK: LED mode={} br={}%",
                            cfg.led_mode, cfg.led_brightness
                        ));
                    } else {
                        say("ERR: usage: set led <off|status|steady> [brightness]");
                    }
                } else {
                    say("ERR: usage: set led <off|status|steady> [brightness]");
                }
            }
            Some("hostname") => {
                if let Some(h) = next_arg() {
                    cfg.hostname = MinerConfig::sanitize_hostname(h);
                    fx.config_dirty = true;
                    say_fmt(format_args!("OK: hostname={}", cfg.resolved_hostname()));
                } else {
                    say("ERR: usage: set hostname <name>");
                }
            }
            Some("templimit") => {
                if let Some(tl) = next_arg().and_then(|s| s.parse::<u8>().ok()) {
                    cfg.set_temp_limit(tl);
                    fx.config_dirty = true;
                    say_fmt(format_args!("OK: temp_limit={}C", cfg.temp_limit));
                } else {
                    say("ERR: usage: set templimit <0-95>");
                }
            }
            Some("tempoffset") => {
                if let Some(off) = next_arg().and_then(|s| s.parse::<i8>().ok()) {
                    cfg.set_temp_offset(off);
                    fx.config_dirty = true;
                    say_fmt(format_args!("OK: temp_offset={}C", cfg.temp_offset));
                } else {
                    say("ERR: usage: set tempoffset <-30..30>");
                }
            }
            Some("mqtt") => match next_arg() {
                Some(first) if first.eq_ignore_ascii_case("off") => {
                    cfg.mqtt_enabled = false;
                    fx.config_dirty = true;
                    say("OK: MQTT disabled");
                }
                Some(host_raw) => {
                    let host = host_raw.trim_ascii();
                    if !is_printable_ascii_host(host) {
                        say("ERR: mqtt host must be non-empty printable ASCII");
                    } else if let Some(port) = next_arg()
                        .and_then(|p| p.parse::<u16>().ok())
                        .filter(|&p| p > 0)
                    {
                        if host.len() > cfg.mqtt_host.capacity() {
                            say("ERR: mqtt_host exceeds max length (64)");
                        } else {
                            cfg.mqtt_enabled = true;
                            cfg.mqtt_host = crate::hstr(host);
                            cfg.mqtt_port = port;
                            if let Some(t) = next_arg() {
                                cfg.mqtt_topic = MinerConfig::sanitize_mqtt_topic(t);
                            }
                            fx.config_dirty = true;
                            say_fmt(format_args!("OK: MQTT {}:{}", cfg.mqtt_host, port));
                        }
                    } else {
                        say("ERR: usage: set mqtt <host> <port> [topic] | set mqtt off");
                    }
                }
                None => say("ERR: usage: set mqtt <host> <port> [topic] | set mqtt off"),
            },
            Some("currency") => {
                if let Some(c) = next_arg() {
                    let prev = cfg.currency.clone();
                    if cfg.set_currency(c) {
                        if cfg.currency != prev {
                            fx.clear_price = true;
                        }
                        fx.config_dirty = true;
                        say_fmt(format_args!("OK: Currency {}", cfg.currency));
                    } else {
                        say("ERR: currency must be gbp, usd, or eur");
                    }
                } else {
                    say("ERR: usage: set currency <gbp|usd|eur>");
                }
            }
            Some("accent") => {
                if let Some(rgb) = next_arg().and_then(crate::parse_hex_rgb) {
                    cfg.accent_rgb = rgb;
                    fx.config_dirty = true;
                    say_fmt(format_args!("OK: Accent #{:06x}", cfg.accent_rgb));
                } else {
                    say("ERR: usage: set accent <#rrggbb>");
                }
            }
            Some("coin") => {
                if let Some(v) = next_arg() {
                    if cfg.set_coin(v) {
                        fx.clear_price = true;
                        fx.config_dirty = true;
                        say_fmt(format_args!("OK: coin={}", cfg.coin));
                    } else {
                        say("ERR: coin must be auto, btc, or bch");
                    }
                } else {
                    say("ERR: usage: set coin <auto|btc|bch>");
                }
            }
            Some("night") => {
                if let Some(on) = next_arg().and_then(parse_bool_flag) {
                    let br = match next_arg() {
                        None => Ok(None),
                        Some(s) => s.parse::<u8>().map(Some).map_err(|_| ()),
                    };
                    let fm = match next_arg() {
                        None => Ok(None),
                        Some(s) => s.parse::<u8>().map(Some).map_err(|_| ()),
                    };
                    if let (Ok(br), Ok(fm)) = (br, fm) {
                        cfg.set_night(on, br, fm);
                        fx.config_dirty = true;
                        say_fmt(format_args!(
                            "OK: night_dim={} br={}% fade={}m",
                            cfg.night_dim, cfg.night_brightness, cfg.night_fade_mins
                        ));
                    } else {
                        say("ERR: usage: set night <on|off> [brightness] [fade_mins]");
                    }
                } else {
                    say("ERR: usage: set night <on|off> [brightness] [fade_mins]");
                }
            }
            Some("city") => {
                let q = rest.trim_ascii().trim_matches('"');
                if !q.is_empty() {
                    if crate::time::lookup_city(q).is_some() {
                        if cfg.set_city(q, true) {
                            fx.config_dirty = true;
                            fx.qnh_sync = cfg.auto_qnh;
                        }
                        say_fmt(format_args!(
                            "OK: city ({:.4}, {:.4}, {})",
                            cfg.latitude, cfg.longitude, cfg.timezone
                        ));
                    } else {
                        say("ERR: unknown city");
                    }
                } else {
                    say("ERR: usage: set city <name>");
                }
            }
            Some("nightwindow") => {
                let a = next_arg();
                let b = next_arg();
                if parse_set_window(a, b, &mut cfg.night_start_mins, &mut cfg.night_end_mins, true) {
                    fx.config_dirty = true;
                }
            }
            Some("chainurl") => match next_arg() {
                Some(v) if v.eq_ignore_ascii_case("off") => {
                    cfg.chain_api_url.clear();
                    fx.config_dirty = true;
                    say("OK: chain_api_url cleared (using public HTTPS)");
                }
                Some(url) => {
                    let t = url.trim_ascii().trim_end_matches('/');
                    if t.len() <= cfg.chain_api_url.capacity()
                        && crate::is_valid_http_url(t, false)
                    {
                        cfg.chain_api_url = crate::hstr(t);
                        fx.config_dirty = true;
                        say_fmt(format_args!("OK: chain_api_url={}", cfg.chain_api_url));
                    } else {
                        say("ERR: usage: set chainurl <http://host[:port]|off>");
                    }
                }
                None => say("ERR: usage: set chainurl <http://host[:port]|off>"),
            },
            Some("alerturl") => match next_arg() {
                Some(v) if v.eq_ignore_ascii_case("off") => {
                    cfg.alert_url.clear();
                    fx.config_dirty = true;
                    say("OK: webhook alerts disabled");
                }
                Some(url) => {
                    let t = url.trim_ascii();
                    if t.len() <= cfg.alert_url.capacity()
                        && crate::is_valid_http_url(t, true)
                    {
                        cfg.alert_url = crate::hstr(t);
                        fx.config_dirty = true;
                        say_fmt(format_args!("OK: alert_url={}", cfg.alert_url));
                    } else {
                        say("ERR: usage: set alerturl <http(s)://...|off>");
                    }
                }
                None => say("ERR: usage: set alerturl <http(s)://...|off>"),
            },
            Some("otahmac") => match next_arg() {
                Some(v) if v.eq_ignore_ascii_case("off") => {
                    cfg.ota_hmac_key.clear();
                    fx.config_dirty = true;
                    say("OK: OTA HMAC signature requirement disabled");
                }
                Some(k) => {
                    let t = k.trim_ascii();
                    if t.is_empty() || t.len() > cfg.ota_hmac_key.capacity() {
                        say("ERR: otahmac key must be 1..=32 chars");
                    } else {
                        cfg.ota_hmac_key = crate::hstr(t);
                        fx.config_dirty = true;
                        say("OK: OTA HMAC-SHA256 key configured");
                    }
                }
                None => say("ERR: usage: set otahmac <key|off>"),
            },
            Some("minewindow") => {
                let a = next_arg();
                let b = next_arg();
                if parse_set_window(a, b, &mut cfg.mine_start_mins, &mut cfg.mine_end_mins, false) {
                    fx.config_dirty = true;
                }
            }
            Some("ntp") => match next_arg() {
                Some(v) if v.eq_ignore_ascii_case("off") => {
                    cfg.ntp_host.clear();
                    fx.config_dirty = true;
                    say("OK: ntp_host cleared (using public pool)");
                }
                Some(h) => {
                    let t = h.trim_ascii();
                    if t.is_empty()
                        || t.len() > cfg.ntp_host.capacity()
                        || t.bytes().any(|b| b <= 0x20 || b >= 0x7F)
                    {
                        say("ERR: invalid ntp host (1..=48 printable ASCII chars)");
                    } else {
                        cfg.ntp_host = crate::hstr(t);
                        fx.config_dirty = true;
                        say_fmt(format_args!("OK: ntp_host={}", cfg.ntp_host));
                    }
                }
                None => say("ERR: usage: set ntp <host|off>"),
            },
            Some("inashunt") => match next_arg().and_then(|s| s.parse::<u16>().ok()) {
                Some(v) if (1..=5000).contains(&v) => {
                    cfg.ina_shunt_mohm = v;
                    fx.config_dirty = true;
                    say_fmt(format_args!("OK: ina_shunt_mohm={}", v));
                }
                _ => say("ERR: usage: set inashunt <1..5000>"),
            },
            Some("tlspin") => match next_arg() {
                Some(v) if v.eq_ignore_ascii_case("off") => {
                    cfg.tls_pin.clear();
                    fx.config_dirty = true;
                    fx.pool_reconnect = true;
                    say("OK: Pool TLS certificate pinning disabled");
                }
                Some(h) => {
                    let clean = h.trim_ascii();
                    let stripped = clean
                        .strip_prefix("0x")
                        .or_else(|| clean.strip_prefix("0X"))
                        .unwrap_or(clean);
                    if crate::ota::parse_sha256_hex(clean).is_some() && stripped.len() == 64 {
                        cfg.tls_pin = crate::hstr(stripped);
                        fx.config_dirty = true;
                        fx.pool_reconnect = true;
                        say("OK: Pool TLS SHA-256 certificate/SPKI pin configured");
                    } else {
                        say("ERR: usage: set tlspin <64-hex-sha256|off>");
                    }
                }
                None => say("ERR: usage: set tlspin <64-hex-sha256|off>"),
            },
            Some("mqtt_tlspin") => match next_arg() {
                Some(v) if v.eq_ignore_ascii_case("off") => {
                    cfg.mqtt_tls_pin.clear();
                    fx.config_dirty = true;
                    say("OK: MQTT TLS certificate pinning disabled");
                }
                Some(h) => {
                    let clean = h.trim_ascii();
                    let stripped = clean
                        .strip_prefix("0x")
                        .or_else(|| clean.strip_prefix("0X"))
                        .unwrap_or(clean);
                    if crate::ota::parse_sha256_hex(clean).is_some() && stripped.len() == 64 {
                        cfg.mqtt_tls_pin = crate::hstr(stripped);
                        fx.config_dirty = true;
                        say("OK: MQTT TLS SHA-256 certificate/SPKI pin configured");
                    } else {
                        say("ERR: usage: set mqtt_tlspin <64-hex-sha256|off>");
                    }
                }
                None => say("ERR: usage: set mqtt_tlspin <64-hex-sha256|off>"),
            },
            Some("eco") => match next_arg().and_then(parse_bool_flag) {
                Some(on) => {
                    cfg.eco_mode = on;
                    fx.config_dirty = true;
                    say_fmt(format_args!(
                        "OK: eco_mode={} (HW-only mining + Wi-Fi modem sleep)",
                        on
                    ));
                }
                None => say("ERR: usage: set eco <on|off>"),
            },
            Some("auth") => {
                if let Some(v) = next_arg() {
                    match parse_bool_flag(v) {
                        Some(false) => {
                            cfg.auth_enabled = false;
                            cfg.auth_pass.clear();
                            fx.config_dirty = true;
                            say("OK: Optional web/OTA auth disabled");
                        }
                        Some(true) => {
                            if cfg.auth_pass.trim_ascii().is_empty() {
                                say("ERR: set a password first: set auth <password>");
                            } else {
                                cfg.auth_enabled = true;
                                fx.config_dirty = true;
                                say("OK: Optional web/OTA auth enabled");
                            }
                        }
                        None => {
                            let pw = v.trim_ascii();
                            if pw.is_empty() || pw.len() > cfg.auth_pass.capacity() {
                                say("ERR: auth password must be 1..=32 chars");
                            } else {
                                cfg.auth_enabled = true;
                                cfg.auth_pass = crate::hstr(pw);
                                fx.config_dirty = true;
                                say("OK: Optional web/OTA auth enabled");
                            }
                        }
                    }
                } else {
                    say("ERR: usage: set auth <password|on|off>");
                }
            }
            _ => say("ERR: unknown set target (try 'help')"),
        },
        "ota" => match next_arg() {
            Some("rollback") => {
                fx.ota_rollback = true;
                say("OK: OTA rollback requested");
            }
            _ => say("ERR: usage: ota rollback"),
        },
        "pool" => match next_arg() {
            Some(v) if v.eq_ignore_ascii_case("primary") => {
                fx.pool_switch = Some(1);
                say("OK: switching to primary pool");
            }
            Some(v) if v.eq_ignore_ascii_case("backup") => {
                if cfg.backup_pool_host.trim_ascii().is_empty() {
                    say("ERR: no backup pool configured");
                } else {
                    fx.pool_switch = Some(2);
                    say("OK: switching to backup pool");
                }
            }
            _ => say("ERR: usage: pool <primary|backup>"),
        },
        "alert" => match next_arg() {
            Some("test") => {
                if cfg.alert_url.is_empty() {
                    say("ERR: set alerturl first");
                } else {
                    fx.test_alert = true;
                    say("OK: test webhook alert queued");
                }
            }
            _ => say("ERR: usage: alert test"),
        },
        "calibrate" => {
            fx.touch_cal = true;
            say("OK: tap touch targets on CYD screen");
        }
        "save" => {
            fx.config_dirty = true;
            say("OK: queued flash save");
        }
        "reboot" => {
            say("Rebooting...");
            fx.reboot = true;
        }
        _ => say_fmt(format_args!("ERR: unknown command '{}' (try 'help')", cmd)),
    }
    fx
}
