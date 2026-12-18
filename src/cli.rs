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
}

#[derive(Default)]
pub struct CliEffects {
    pub config_dirty: bool,
    pub wifi_reconnect: bool,
    pub pool_reconnect: bool,
    pub clear_price: bool,
    pub brightness_pct: Option<u8>,
    pub touch_cal: bool,
    pub reboot: bool,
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
        "help" | "?" => {
            esp_println::println!("Commands (quote args containing spaces):");
            esp_println::println!("  status | save | calibrate | reboot");
            esp_println::println!("  set wifi <ssid> <password>");
            esp_println::println!("  set pool <host> <port> <wallet> [worker]");
            esp_println::println!("  set backup <host> <port> [wallet] [pw] [sdiff]");
            esp_println::println!("  set hostname <name> | set currency <gbp|usd|eur> | set coin <auto|btc|bch>");
            esp_println::println!("  set brightness <1-100> | set auto <on|off> | set accent <rrggbb>");
            esp_println::println!("  set flip <on|off> | set invert <on|off> | set timeout <mins>");
            esp_println::println!("  set tz <IANA|POSIX|hours> | set city <name>");
            esp_println::println!("  set night <on|off> [br] [fade_m] | set led <off|status|steady> [br]");
            esp_println::println!("  set templimit <0-95> | set tempoffset <-30..30>");
            esp_println::println!("  set mqtt <host> <port> [topic] | set auth <pass|off>");
        }
        "status" => {
            esp_println::println!(
                "SSID='{}' pw_set={} Pool={}:{} Worker={}.{} WiFi={} Stratum={} Shares={}/{} Best={:.3} Auth={} Reset={}",
                cfg.ssid,
                !cfg.wifi_pw.is_empty(),
                cfg.pool_host,
                cfg.pool_port,
                cfg.wallet,
                cfg.worker,
                st.wifi_connected,
                st.pool_connected,
                st.shares_ok,
                st.shares_rej,
                st.best_diff,
                cfg.active_auth_pass().is_some(),
                st.reset_reason
            );
        }
        "set" => match next_arg() {
            Some("wifi") => {
                if let (Some(ssid), Some(pw)) = (next_arg(), next_arg()) {
                    cfg.ssid = crate::hstr(ssid);
                    cfg.wifi_pw = crate::hstr(pw);
                    fx.config_dirty = true;
                    fx.wifi_reconnect = true;
                    esp_println::println!("OK: WiFi updated (saving & reconnecting)");
                } else {
                    esp_println::println!("ERR: usage: set wifi <ssid> <password>");
                }
            }
            Some("pool") => {
                if let (Some(host), Some(port_s), Some(wallet)) =
                    (next_arg(), next_arg(), next_arg())
                {
                    if let Some(port) = port_s.parse::<u16>().ok().filter(|&p| p > 0) {
                        cfg.pool_host = crate::hstr(host);
                        cfg.pool_port = port;
                        cfg.wallet = crate::hstr(wallet);
                        if let Some(worker) = next_arg() {
                            cfg.worker = crate::hstr(worker);
                        }
                        fx.config_dirty = true;
                        fx.pool_reconnect = true;
                        esp_println::println!("OK: Pool updated (saving & reconnecting)");
                    } else {
                        esp_println::println!("ERR: invalid port");
                    }
                } else {
                    esp_println::println!("ERR: usage: set pool <host> <port> <wallet> [worker]");
                }
            }
            Some("backup") => {
                if let (Some(host), Some(port_s)) = (next_arg(), next_arg()) {
                    if let Some(port) = port_s.parse::<u16>().ok().filter(|&p| p > 0) {
                        cfg.backup_pool_host = crate::hstr(host);
                        cfg.backup_pool_port = port;
                        if let Some(w) = next_arg() {
                            cfg.backup_wallet = crate::hstr(w);
                        }
                        if let Some(pw) = next_arg() {
                            cfg.backup_pool_pw = crate::hstr(pw);
                        }
                        if let Some(sd) = next_arg().and_then(|s| s.parse::<u32>().ok()) {
                            cfg.backup_suggest_diff = sd;
                        }
                        fx.config_dirty = true;
                        esp_println::println!("OK: Backup pool {}:{}", cfg.backup_pool_host, port);
                    } else {
                        esp_println::println!("ERR: invalid port");
                    }
                } else {
                    esp_println::println!("ERR: usage: set backup <host> <port> [user] [pw] [sdiff]");
                }
            }
            Some("brightness") => {
                if let Some(clamped) = next_arg().and_then(|s| s.parse::<u8>().ok()).map(|p| p.clamp(1, 100)) {
                    cfg.brightness = clamped;
                    cfg.auto_brightness = false;
                    fx.brightness_pct = Some(clamped);
                    fx.config_dirty = true;
                    esp_println::println!("OK: Brightness set to {}% (auto=off)", clamped);
                } else {
                    esp_println::println!("ERR: usage: set brightness <1-100>");
                }
            }
            Some("tz") => {
                if let Some(v) = next_arg() {
                    if let Ok(hrs) = v.parse::<i16>() {
                        cfg.tz_offset_mins = hrs.clamp(-12, 14) * 60;
                        cfg.timezone = crate::hstr("UTC0");
                        fx.config_dirty = true;
                        esp_println::println!("OK: Timezone UTC{:+}", hrs.clamp(-12, 14));
                    } else if v.len() <= cfg.timezone.capacity() {
                        cfg.timezone = crate::hstr(v);
                        if v.eq_ignore_ascii_case("UTC") || v.eq_ignore_ascii_case("UTC0") {
                            cfg.tz_offset_mins = 0;
                        }
                        fx.config_dirty = true;
                        esp_println::println!("OK: timezone={}", cfg.timezone);
                    } else {
                        esp_println::println!("ERR: timezone too long");
                    }
                } else {
                    esp_println::println!("ERR: usage: set tz <IANA|POSIX|hours>");
                }
            }
            Some("timeout") => {
                if let Some(mins) = next_arg().and_then(|s| s.parse::<u8>().ok()) {
                    cfg.screen_timeout_mins = mins;
                    fx.config_dirty = true;
                    esp_println::println!("OK: Screen timeout {} min(s)", mins);
                } else {
                    esp_println::println!("ERR: usage: set timeout <mins>");
                }
            }
            Some("led") => {
                if let Some(v) = next_arg() {
                    if !cfg.set_led_mode(v) {
                        let on = parse_bool_flag(v).unwrap_or(false);
                        cfg.led_enabled = on;
                        cfg.led_mode = crate::hstr(if on { "status" } else { "off" });
                    }
                    if let Some(br) = next_arg().and_then(|s| s.parse::<u8>().ok()) {
                        cfg.led_brightness = br.clamp(1, 100);
                    }
                    fx.config_dirty = true;
                    esp_println::println!("OK: LED mode={} br={}%", cfg.led_mode, cfg.led_brightness);
                } else {
                    esp_println::println!("ERR: usage: set led <off|status|steady> [brightness]");
                }
            }
            Some("hostname") => {
                if let Some(h) = next_arg() {
                    cfg.hostname = MinerConfig::sanitize_hostname(h);
                    fx.config_dirty = true;
                    esp_println::println!("OK: hostname={}", cfg.resolved_hostname());
                } else {
                    esp_println::println!("ERR: usage: set hostname <name>");
                }
            }
            Some("templimit") => {
                if let Some(tl) = next_arg().and_then(|s| s.parse::<u8>().ok()) {
                    cfg.temp_limit = tl.min(95);
                    fx.config_dirty = true;
                    esp_println::println!("OK: temp_limit={}C", cfg.temp_limit);
                } else {
                    esp_println::println!("ERR: usage: set templimit <0-95>");
                }
            }
            Some("tempoffset") => {
                if let Some(off) = next_arg().and_then(|s| s.parse::<i8>().ok()) {
                    cfg.temp_offset = off.clamp(-30, 30);
                    fx.config_dirty = true;
                    esp_println::println!("OK: temp_offset={}C", cfg.temp_offset);
                } else {
                    esp_println::println!("ERR: usage: set tempoffset <-30..30>");
                }
            }
            Some("mqtt") => {
                if let (Some(host), Some(port)) = (next_arg(), next_arg().and_then(|p| p.parse::<u16>().ok()).filter(|&p| p > 0)) {
                    cfg.mqtt_host = crate::hstr(host);
                    cfg.mqtt_port = port;
                    if let Some(t) = next_arg() {
                        cfg.mqtt_topic = MinerConfig::sanitize_mqtt_topic(t);
                    }
                    fx.config_dirty = true;
                    esp_println::println!("OK: MQTT {}:{}", cfg.mqtt_host, port);
                } else {
                    esp_println::println!("ERR: usage: set mqtt <host> <port> [topic]");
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
                        esp_println::println!("OK: Currency {}", cfg.currency);
                    } else {
                        esp_println::println!("ERR: currency must be gbp, usd, or eur");
                    }
                } else {
                    esp_println::println!("ERR: usage: set currency <gbp|usd|eur>");
                }
            }
            Some("accent") => {
                if let Some(rgb) = next_arg()
                    .and_then(|h| u32::from_str_radix(h.trim_start_matches('#'), 16).ok())
                {
                    cfg.accent_rgb = rgb & 0x00FF_FFFF;
                    fx.config_dirty = true;
                    esp_println::println!("OK: Accent #{:06x}", cfg.accent_rgb);
                } else {
                    esp_println::println!("ERR: usage: set accent <rrggbb>");
                }
            }
            Some("auto") => {
                if let Some(on) = next_arg().and_then(parse_bool_flag) {
                    cfg.auto_brightness = on;
                    fx.config_dirty = true;
                    esp_println::println!("OK: Auto backlight {}", if on { "ON" } else { "OFF" });
                } else {
                    esp_println::println!("ERR: usage: set auto <on|off>");
                }
            }
            Some("coin") => {
                if let Some(v) = next_arg() {
                    if cfg.set_coin(v) {
                        fx.clear_price = true;
                        fx.config_dirty = true;
                        esp_println::println!("OK: coin={}", cfg.coin);
                    } else {
                        esp_println::println!("ERR: coin must be auto, btc, or bch");
                    }
                } else {
                    esp_println::println!("ERR: usage: set coin <auto|btc|bch>");
                }
            }
            Some("flip") => {
                if let Some(on) = next_arg().and_then(parse_bool_flag) {
                    cfg.flip_display = on;
                    fx.config_dirty = true;
                    esp_println::println!("OK: flip_display={}", on);
                } else {
                    esp_println::println!("ERR: usage: set flip <on|off>");
                }
            }
            Some("invert") => {
                if let Some(on) = next_arg().and_then(parse_bool_flag) {
                    cfg.invert_colors = on;
                    fx.config_dirty = true;
                    esp_println::println!("OK: invert_colors={}", on);
                } else {
                    esp_println::println!("ERR: usage: set invert <on|off>");
                }
            }
            Some("night") => {
                if let Some(on) = next_arg().and_then(parse_bool_flag) {
                    cfg.night_dim = on;
                    if let Some(br) = next_arg().and_then(|s| s.parse::<u8>().ok()) {
                        cfg.night_brightness = br.min(100);
                    }
                    if let Some(fm) = next_arg().and_then(|s| s.parse::<u8>().ok()) {
                        cfg.night_fade_mins = fm.min(120);
                    }
                    fx.config_dirty = true;
                    esp_println::println!(
                        "OK: night_dim={} br={}% fade={}m",
                        cfg.night_dim, cfg.night_brightness, cfg.night_fade_mins
                    );
                } else {
                    esp_println::println!("ERR: usage: set night <on|off> [brightness] [fade_mins]");
                }
            }
            Some("city") => {
                let q = rest.trim().trim_matches('"');
                if !q.is_empty() {
                    if cfg.set_city(q, true) {
                        fx.config_dirty = true;
                        esp_println::println!(
                            "OK: city ({:.4}, {:.4}, {})",
                            cfg.latitude, cfg.longitude, cfg.timezone
                        );
                    } else {
                        esp_println::println!("ERR: unknown city");
                    }
                } else {
                    esp_println::println!("ERR: usage: set city <name>");
                }
            }
            Some("auth") => {
                if let Some(v) = next_arg() {
                    if parse_bool_flag(v) == Some(false) {
                        cfg.auth_enabled = false;
                        cfg.auth_pass.clear();
                        fx.config_dirty = true;
                        esp_println::println!("OK: Optional web/OTA auth disabled");
                    } else {
                        let pw = v.trim();
                        if pw.is_empty() {
                            esp_println::println!("ERR: auth password cannot be blank");
                        } else {
                            cfg.auth_enabled = true;
                            cfg.auth_pass = crate::hstr(pw);
                            fx.config_dirty = true;
                            esp_println::println!("OK: Optional web/OTA auth enabled");
                        }
                    }
                } else {
                    esp_println::println!("ERR: usage: set auth <password|off>");
                }
            }
            _ => esp_println::println!("ERR: unknown set target (try 'help')"),
        },
        "calibrate" => {
            fx.touch_cal = true;
            esp_println::println!("OK: tap touch targets on CYD screen");
        }
        "save" => {
            fx.config_dirty = true;
            esp_println::println!("OK: queued flash save");
        }
        "reboot" => {
            esp_println::println!("Rebooting...");
            fx.reboot = true;
        }
        _ => esp_println::println!("ERR: unknown command '{}' (try 'help')", cmd),
    }
    fx
}
