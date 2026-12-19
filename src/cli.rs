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
    pub env: crate::env::EnvSnapshot,
}

#[derive(Default)]
pub struct CliEffects {
    pub config_dirty: bool,
    pub wifi_reconnect: bool,
    pub pool_reconnect: bool,
    pub clear_price: bool,
    pub brightness_pct: Option<u8>,
    pub touch_cal: bool,
    pub qnh_sync: bool,
    pub env_reset: bool,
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

const HELP_TEXT: &str = concat!(
    "Commands (quote args containing spaces):\n",
    "  status | env [qnh|reset] | save | calibrate | reboot\n",
    "  set wifi <ssid> <password>\n",
    "  set mining <on|off> | set qnh <hpa|auto> | set envoffset <-20..20> | set envidleoffset <-20..20> | set envlimit <0|15..50>\n",
    "  set unit <c|f> | set cycle <on|off> [secs]\n",
    "  set pool <host> <port> <wallet> [worker]\n",
    "  set backup <host> <port> [user] [pw] [sdiff]\n",
    "  set hostname <name> | set currency <gbp|usd|eur> | set coin <auto|btc|bch>\n",
    "  set brightness <1-100> | set auto <on|off> | set accent <rrggbb>\n",
    "  set flip <on|off> | set invert <on|off> | set timeout <mins>\n",
    "  set tz <IANA|POSIX|hours> | set city <name>\n",
    "  set night <on|off> [br] [fade_m] | set led <off|status|steady> [br]\n",
    "  set templimit <0-95> | set tempoffset <-30..30>\n",
    "  set mqtt <host> <port> [topic] | set auth <pass|on|off>"
);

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
                    if e.sensor.has_humidity_gas() {
                        say_fmt(format_args!(
                            "Sensor={} addr=0x{:02X} SDA=GPIO{} SCL=GPIO{} Temp={:.2}C (raw={:.2}C) Hum={:.1}% Press={:.2}hPa Alt={:.1}m QNH={:.2}hPa(sync={}) Gas={:.1}kOhm IAQ={}({}) Dew={:.1}C 3h={:+.2}hPa Mining={}",
                            e.sensor.as_str(),
                            e.i2c_addr,
                            e.sda_pin,
                            e.scl_pin,
                            e.temp_c,
                            e.raw_temp_c,
                            e.humidity_pct,
                            e.pressure_hpa,
                            e.altitude_m,
                            e.qnh_hpa,
                            e.qnh_synced,
                            e.gas_kohm,
                            e.iaq_score,
                            crate::env::iaq_rating_desc(e.gas_kohm, e.iaq_score),
                            e.dew_point_c,
                            e.pressure_delta_3h,
                            cfg.mining_enabled
                        ));
                    } else {
                        say_fmt(format_args!(
                            "Sensor={} addr=0x{:02X} SDA=GPIO{} SCL=GPIO{} Temp={:.2}C (raw={:.2}C) Press={:.2}hPa Alt={:.1}m QNH={:.2}hPa(sync={}) 3h={:+.2}hPa Mining={}",
                            e.sensor.as_str(),
                            e.i2c_addr,
                            e.sda_pin,
                            e.scl_pin,
                            e.temp_c,
                            e.raw_temp_c,
                            e.pressure_hpa,
                            e.altitude_m,
                            e.qnh_hpa,
                            e.qnh_synced,
                            e.pressure_delta_3h,
                            cfg.mining_enabled
                        ));
                    }
                }
                _ => say("Env sensor: not detected"),
            }
        }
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
            Some("mining") => match next_arg().and_then(parse_bool_flag) {
                Some(en) => {
                    cfg.mining_enabled = en;
                    fx.config_dirty = true;
                    say_fmt(format_args!("OK: mining_enabled={}", en));
                }
                None => say("ERR: usage: set mining <on|off>"),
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
                if let (Some(host), Some(port_s), Some(wallet)) =
                    (next_arg(), next_arg(), next_arg())
                {
                    let worker_opt = next_arg();
                    if host.len() > cfg.pool_host.capacity()
                        || wallet.len() > cfg.wallet.capacity()
                        || worker_opt.is_some_and(|w| w.len() > cfg.worker.capacity())
                    {
                        say("ERR: pool argument exceeds maximum length");
                    } else if let Some(port) = port_s.parse::<u16>().ok().filter(|&p| p > 0) {
                        cfg.pool_host = crate::hstr(host);
                        cfg.pool_port = port;
                        cfg.wallet = crate::hstr(wallet);
                        if let Some(worker) = worker_opt {
                            cfg.worker = crate::hstr(worker);
                        }
                        fx.config_dirty = true;
                        fx.pool_reconnect = true;
                        say("OK: Pool updated (saving & reconnecting)");
                    } else {
                        say("ERR: invalid port");
                    }
                } else {
                    say("ERR: usage: set pool <host> <port> <wallet> [worker]");
                }
            }
            Some("backup") => {
                if let (Some(host), Some(port_s)) = (next_arg(), next_arg()) {
                    let user_opt = next_arg();
                    let pw_opt = next_arg();
                    let sd_opt = next_arg();
                    let bad_user = user_opt.is_some_and(|u| {
                        u.rsplit_once('.')
                            .map_or(u.len() > cfg.backup_wallet.capacity(), |(w, _)| {
                                w.len() > cfg.backup_wallet.capacity()
                            })
                    });
                    let parsed_sd = match sd_opt {
                        None => Ok(None),
                        Some(s) => s.parse::<u32>().map(Some).map_err(|_| ()),
                    };
                    if host.len() > cfg.backup_pool_host.capacity()
                        || bad_user
                        || pw_opt.is_some_and(|p| p.len() > cfg.backup_pool_pw.capacity())
                    {
                        say("ERR: backup pool argument exceeds maximum length");
                    } else if parsed_sd.is_err() {
                        say("ERR: invalid backup suggest_diff");
                    } else if let Some(port) = port_s.parse::<u16>().ok().filter(|&p| p > 0) {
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
                    say("ERR: usage: set backup <host> <port> [user] [pw] [sdiff]");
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
                    if v.len() <= cfg.timezone.capacity() {
                        cfg.set_tz(v, true);
                        fx.config_dirty = true;
                        say_fmt(format_args!(
                            "OK: timezone={} offset={}m",
                            cfg.timezone, cfg.tz_offset_mins
                        ));
                    } else {
                        say("ERR: timezone too long");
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
            Some("mqtt") => {
                if let (Some(host), Some(port)) = (
                    next_arg(),
                    next_arg().and_then(|p| p.parse::<u16>().ok()).filter(|&p| p > 0),
                ) {
                    if host.len() > cfg.mqtt_host.capacity() {
                        say("ERR: mqtt_host exceeds max length (64)");
                    } else {
                        cfg.mqtt_host = crate::hstr(host);
                        cfg.mqtt_port = port;
                        if let Some(t) = next_arg() {
                            cfg.mqtt_topic = MinerConfig::sanitize_mqtt_topic(t);
                        }
                        fx.config_dirty = true;
                        say_fmt(format_args!("OK: MQTT {}:{}", cfg.mqtt_host, port));
                    }
                } else {
                    say("ERR: usage: set mqtt <host> <port> [topic]");
                }
            }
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
            Some(flag @ ("auto" | "flip" | "invert")) => {
                if let Some(on) = next_arg().and_then(parse_bool_flag) {
                    match flag {
                        "auto" => cfg.auto_brightness = on,
                        "flip" => cfg.flip_display = on,
                        _ => cfg.invert_colors = on,
                    }
                    fx.config_dirty = true;
                    say_fmt(format_args!("OK: {}={}", flag, on));
                } else {
                    say_fmt(format_args!("ERR: usage: set {} <on|off>", flag));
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
                    if cfg.set_city(q, true) {
                        fx.config_dirty = true;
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
