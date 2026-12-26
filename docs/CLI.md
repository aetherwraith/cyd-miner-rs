# USB Serial CLI Reference

Connect to the CYD over USB at **`115200` baud (`8N1`, no flow control)** — e.g.:

```bash
espflash monitor --chip esp32
# or
picocom -b 115200 /dev/ttyUSB0
```

Arguments containing spaces may be wrapped in double quotes (e.g. `set wifi "My WiFi" "my pass"`). Backspace is supported interactively. Configuration changes take effect immediately; run `save` to persist changes to flash (or `reboot` after network changes).

---

## General & Diagnostics

| Command | Description |
| --- | --- |
| `help` or `?` | Print command summary |
| `status` | Show Wi-Fi/pool connection state, shares, best diff, reset reason, and sensor summary |
| `show` | Dump current active configuration (secrets redacted) |
| `logs` | Stream the in-memory ring buffer of recent logs |
| `env` | Print detailed readings from the attached I²C environmental sensor(s) |
| `env qnh` | Trigger an immediate Open-Meteo QNH barometric sync |
| `env reset` | Reset daily min/max environmental extremes |
| `alert test` | Send a test alert to the configured `alert_url` webhook |
| `calibrate` | Launch interactive 2-point `XPT2046` touch calibration on screen |
| `save` | Write current configuration to ping-pong flash (`0x3F0000`/`0x3F1000`) |
| `reboot` | Publish MQTT/mDNS goodbye and cleanly reboot |

---

## Network & Pools

| Command | Description |
| --- | --- |
| `set wifi <ssid> <password>` | Set Wi-Fi SSID and WPA2 password (use `""` for open networks) |
| `set static <ip> <gw> <mask> [dns]` | Configure static IPv4 (`dns` defaults to `<gw>` if omitted) |
| `set static off` | Return to DHCP |
| `set hostname <name>` | Set device hostname (used for mDNS `<name>.local` and MQTT default topic) |
| `set pool <host> <port> <wallet> [worker]` | Configure primary Stratum pool (prefix host with `stratum+ssl://` for TLS) |
| `set backup <host> <port> [user] [pw] [sdiff]` | Configure fallback Stratum pool |
| `set backup off` | Disable fallback pool |
| `set coin <auto\|btc\|bch>` | Set coin mode (`auto` infers from pool host & wallet address) |
| `set currency <gbp\|usd\|eur>` | Set fiat display currency for spot price |
| `set ntp <host\|off>` | Set custom LAN/local NTP server (`off` uses default public NTP pool rotation) |
| `set chainurl <http://host[:port]\|off>` | Override `mempool.space`-compatible chain API URL |
| `set localchain <on\|off>` | Air-gapped LAN mode: skip all public HTTPS/NTP/Open-Meteo fallbacks |

---

## Mining & Schedules

| Command | Description |
| --- | --- |
| `set mining <on\|off>` | Enable or pause SHA-256 mining |
| `set minewindow <HH:MM> <HH:MM>` | Set daily Time-of-Use active mining window (supports midnight wrap, e.g. `23:00 07:00`) |
| `set minewindow off` | Mine 24/7 (disable scheduled window) |
| `set templimit <0-95>` | Set ESP32 CPU thermal throttle threshold in °C (`0` = disabled) |
| `set tempoffset <-30..30>` | Calibrate internal ESP32 TSENS offset in °C |

---

## Display, LED, Time & Audio

| Command | Description |
| --- | --- |
| `set brightness <1-100>` | Set manual backlight brightness % |
| `set auto <on\|off>` | Toggle automatic brightness (`BH1750` lux if present, otherwise onboard LDR) |
| `set accent <rrggbb>` | Set UI accent & synced LED colour in hex (e.g. `00d4ff`) |
| `set flip <on\|off>` | Rotate display and touch 180° |
| `set invert <on\|off>` | Toggle ILI9341/ST7789 colour inversion |
| `set st7789 <on\|off>` | Select ST7789 panel driver (40 MHz SPI2 for dual-USB CYDs; reboot to apply) |
| `set timeout <mins>` | Screen idle sleep timeout in minutes (`0` = always on) |
| `set tz <IANA\|POSIX\|hours>` | Set timezone (e.g. `Europe/London`, `GMT0BST,M3.5.0/1,M10.5.0`, or `-5`) |
| `set city <name>` | Apply a built-in city preset (sets lat/lon/timezone, e.g. `Belfast`, `London`, `New York`) |
| `set night <on\|off> [br] [fade_m]` | Toggle solar/fixed night dimming, optional night brightness (`0-100`), and fade minutes |
| `set nightclock <on\|off>` | Show ultra-dim amber minimalist Night Clock at 1% PWM during night dimming instead of turning screen off |
| `set nightwindow <HH:MM> <HH:MM>` | Use a fixed local-time night dimming window instead of solar sunset/sunrise |
| `set nightwindow off` | Return to solar sunset/sunrise night dimming |
| `set led <off\|status\|steady> [br]` | Configure RGB LED mode and optional brightness (`1-100`) |
| `set chime <on\|off>` | Toggle optional DAC2 (`GPIO26`) speaker chime on block found / `STORM DROP` |

---

## Environmental Sensor Settings

| Command | Description |
| --- | --- |
| `set qnh <hpa\|auto>` | Set manual QNH sea-level pressure (`900..1100`) or re-enable Open-Meteo `auto` sync |
| `set envoffset <-20..20>` | Ambient temperature calibration offset while mining (°C) |
| `set envidleoffset <-20..20>` | Ambient temperature calibration offset while mining is paused (°C) |
| `set envlimit <0\|15..50>` | Pause mining if room temperature exceeds limit (°C, `0` = disabled) |
| `set unit <c\|f>` | Switch environmental temperature display between °C and °F |
| `set cycle <on\|off> [secs]` | Toggle `[DASH]` ↔ `[ENV]` sub-page auto-cycle and dwell seconds |
| `set inashunt <1..5000>` | Set `INA219`/`INA226` shunt resistance in milliohms (default `100` mΩ) |

---

## MQTT, Alerts & Security

| Command | Description |
| --- | --- |
| `set mqtt <host> <port> [topic]` | Configure MQTT broker and optional base topic |
| `set mqtt off` | Disable MQTT client |
| `set alerturl <url\|off>` | Set `ntfy.sh` or Discord webhook URL (`off` disables webhooks) |
| `set auth <pass\|on\|off>` | Set local web API password or toggle `auth_enabled` |
| `set otasha <on\|off>` | Require `X-Firmware-Sha256` header on every OTA upload |
| `set otahmac <key\|off>` | Set `ota_hmac_key` to require `X-Firmware-Sig` (HMAC-SHA256) on every OTA (`off` disables) |
