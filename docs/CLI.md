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
| `show` | Dump current active configuration (secrets & webhook path redacted) |
| `diag` | Print HW SHA loop tier/false hits/stalls, heap free/min, `config_flash_seq`, touch chip, I²C speed/addresses, SD stats, and recent incidents |
| `logs` | Stream the in-memory ring buffer of recent logs |
| `env` | Print detailed readings from the attached I²C environmental sensor(s), including bus kHz and INA `min_bus_v` / `daily_mwh` |
| `env qnh` | Trigger an immediate Open-Meteo QNH barometric sync |
| `env reset` | Reset daily min/max environmental extremes |
| `pool primary\|backup` | Immediately switch active Stratum pool between primary and backup profiles |
| `ota rollback` | Validate the alternate OTA partition, switch boot slot, and reboot |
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
| `set bgr <on\|off>` | Swap RGB/BGR panel colour order (`ColorOrder::Bgr`, applies live without reboot) |
| `set clock12h <on\|off>` | Toggle `12h` (AM/PM) vs `24h` clock formatting across header, `[ENV]`, and Night Clock |
| `set nccolor <0-3>` | Select Night Clock colour tint (`0`=Amber, `1`=Red, `2`=Cyan, `3`=Green) |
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
| `set co2alert <0\|600..5000>` | Set CO₂/eCO₂ ventilation alert threshold in ppm (`0` = disabled) |
| `set moldalert <on\|off>` | Toggle high-humidity / mold-risk alerts (webhook, MQTT `/event`, DAC2 chime, `[ENV]` badge) |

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
| `set tlspin <64hex\|off>` | Pin TLS SHA-256 leaf/CA certificate DER digest for `stratum+ssl://` and `mqtts://` (`off` disables) |

---

## Headless Fleet CLI (`tools/fleet.py`)

For terminal fleet management without opening a browser, use the zero-dependency Python 3 script at [`tools/fleet.py`](../tools/fleet.py) (auto-detects your local LAN `/24` when `--subnet` is omitted, and supports `--json` on `status`, `diff`, and `diag`):

```bash
# Discover & print live status table (or --json) across your LAN /24
python3 tools/fleet.py status
python3 tools/fleet.py watch --interval 5

# Inspect hardware diagnostics (tier, heap, flash seq, I2C speed, SD, incidents) across the fleet
python3 tools/fleet.py diag

# Compare configuration differences against a reference IP (--exit-code returns 2 on drift)
python3 tools/fleet.py diff 192.168.4.60 --exit-code

# Sync selected config categories (pool,loc,disp,sec) from a reference IP
python3 tools/fleet.py sync 192.168.4.60 --cats pool,loc,disp

# Switch active pool profile across specific hosts (or whole subnet)
python3 tools/fleet.py pool backup --hosts 192.168.4.60

# Backup and restore all rig configs to/from a JSON file
python3 tools/fleet.py backup fleet_backup.json
python3 tools/fleet.py restore fleet_backup.json

# Pull microSD CYDLOG.CSV files from all nodes with cards (resumable HTTP Range)
python3 tools/fleet.py csv-pull ./sd_logs

# Rolling SHA-256 (and optional --hmac-key / --canary / --yes) OTA upgrade from local .bin or latest GitHub Release
python3 tools/fleet.py ota /tmp/cyd-v150.bin --canary --token "$CYD_TOKEN"
python3 tools/fleet.py github-ota --canary --yes
```
