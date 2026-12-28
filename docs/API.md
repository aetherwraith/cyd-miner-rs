# HTTP API, SSE, Prometheus, MQTT & LAN Protocols

All HTTP endpoints are served on **port `80`** with `HEAD` support. Cross-origin CORS headers echo validated private/LAN `Origin` headers (when `Origin` is present on LAN requests) or `Access-Control-Allow-Origin: *` for unauthenticated `GET`s without an origin leak. When optional web auth (`auth_enabled: true`) is active, protected endpoints accept:

- `Authorization: Bearer <password>`
- `Authorization: Basic <base64(user:password)>`
- `X-Api-Key: <password>`

*(Mutating `POST` endpoints, `GET /api/config`, `GET /api/logs`, `GET /api/sd/csv`, and `GET /api/diag?scan=1` require auth when `auth_enabled: true`, with global brute-force exponential backoff returning `429 Too Many Requests` + `Retry-After` after 5 consecutive failures; `/probe`, `/api/status`, `/api/env`, `/api/sensor`, `/metrics`, and static pages remain readable for fleet scanners and monitors.)*

---

## HTTP Endpoints

### Web UI & Discovery

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/` | No | Main Web Dashboard (gzipped, FNV-1a `ETag` / `304 Not Modified`) |
| `GET` | `/update` | No | Standalone OTA Upload / URL Pull / GitHub Release / Rollback page |
| `GET` | `/probe` | No | Lightweight identity JSON (`version`, `boardModel`, `hostname`, `ip`, `rate_khs`, `coin`, `mining_enabled`, `mine_window_paused`, `has_env`, etc.) for fleet scanners & Wotcha |
| `GET` | `/api/peers` | No | 16-slot passive LAN peer cache populated from UDP `33339` packets |
| `GET` | `/api/cities` | No | Pre-gzipped list of built-in City/Timezone/Lat/Lon presets |
| `GET` | `/api/captive` | No | RFC 8910 Captive Portal API JSON (`captive: true` in AP mode) |
| `GET` | `/generate_204` | No | Captive-portal probe helper |

### Telemetry, Diagnostics & Logs

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/api/status` | No | Full miner + environmental telemetry JSON (`rate_khs`, `rate_1m_khs`, `rate_15m_khs`, `rate_1h_khs`, `hw_khs`, `sw_khs`, shares, `best_diff`, `pool_diff`, `net_diff`, `blocks_found`, `heap_free`, `heap_min_free`, `temp_c`, `wifi_rssi`, `hw_false_hits`, `hw_stalls`, `ota_slot`, `env`, etc.) |
| `GET` | `/events` | No | Server-Sent Events stream pushing 2 s telemetry frames + share/block events |
| `GET` | `/api/history` | No | 1-hour rolling hashrate history (`2m`, `15m`, `1h` series) |
| `GET` | `/metrics` | No | Prometheus text exposition format (`cyd_hashrate_khs`, `cyd_shares_*`, `cyd_heap_*`, `cyd_temp_celsius`, `cyd_env_*`, `cyd_power_volts`, `cyd_power_min_volts`, `cyd_power_daily_mwh`, `cyd_efficiency_khs_per_watt`, etc.) |
| `GET` | `/api/diag` | Optional* | Hardware diagnostics: `hw_loop_tier`, `hw_loop_name`, `hw_false_hits`, `hw_stalls`, `ldr_raw`, `heap_free`, `heap_min_free`, `config_flash_seq`, `i2c_khz`, `touch_chip`, `ota_state`, `ota_error`, `last_crash`, `incidents` (8-slot fault ring with `up` & `tag`), `sd_present`, `sd_rows`, `sd_bytes`, `i2c_addrs`. Append `?scan=1` (*requires auth if enabled*) to trigger a fresh I²C scan |
| `POST` | `/api/diag/i2c_scan` | Yes | Trigger an on-demand `0x08..=0x77` I²C bus scan and return discovered addresses |
| `GET` | `/api/logs` | Yes | In-memory UTF-8-safe ring buffer of recent firmware logs |
| `GET` | `/api/sd/csv` | Yes | Stream `/CYDLOG.CSV` from an attached FAT32 microSD card in 512 B chunks (`text/csv`, supports resumable `Range: bytes=<off>-` -> `206 Partial Content` / `416`, `404` if no card, `503` if busy) |
| `POST` | `/api/sd/clear` | Yes | Truncate `/CYDLOG.CSV`, free extra FAT32 clusters, and re-write the CSV header |

### Environmental Sensor Endpoints

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/api/env` | No | Full environmental snapshot (`sensor`, `addr`, `sda`, `scl`, `temp_c`, `raw_temp_c`, `humidity`, `abs_hum_gm3`, `comfort`, `co2_ppm`, `co2_desc`, `has_tvoc`, `tvoc_ppb`, `has_lux`, `lux`, `pressure_hpa`, `altitude_m`, `qnh_hpa`, `qnh_synced`, `gas_kohm`, `voc_baseline_kohm`, `iaq`, `iaq_desc`, `dew_point_c`, `trend_3h`, `tendency`, `forecast`, `storm_alert`, daily min/max) |
| `GET` | `/api/env/history` | No | Chronological 48-slot (24-hour) temperature & barometric pressure arrays |
| `GET` | `/api/sensor` or `/api/temp` | No | Wotcha `ambient_manager.js`-compatible ambient sensor JSON (keyed by ESP32 MAC `device_id`) |
| `POST` | `/api/env/qnh` | Yes | Sync QNH from Open-Meteo (`{}`) or set manual QNH (`{"qnh_hpa": 1013.25}`) |
| `POST` | `/api/env/reset_extremes` | Yes | Reset daily min/max temperature, humidity, and pressure extremes |

### Configuration & Device Controls

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/api/config` | Yes | Current configuration JSON (passwords & `ota_hmac_key` masked as `"********"` when set); emits `ETag: "cfg-<gen>"` and supports `If-None-Match` -> `304 Not Modified` |
| `POST` | `/api/config` | Yes | Partial JSON patch update; persists immediately to ping-pong flash and applies live without rebooting (except Wi-Fi/static IP/ST7789 changes). Append `?dry_run=1` to validate a patch without saving or applying |
| `POST` | `/api/screen` | Yes | Turn screen on/off (`{"on": true|false}`) |
| `POST` | `/api/preview` | Yes | Live transient preview without flash write (`{"brightness": 50, "accent": "#00d4ff"}`) |
| `POST` | `/api/identify` | Yes | Trigger 10-second RGB LED strobe & on-screen locator banner |
| `POST` | `/api/pools/test` | Yes | Live Stratum probe (`{"host": "stratum+ssl://...", "port": 3333, "wallet": "...", "worker": "..."}`) returning `latency_ms`, `stratum_ok`, `auth_ok`, `en2_size` |
| `POST` | `/api/pool/switch` | Yes | Immediately switch active pool profile (`{"target": "primary" | "backup"}`; returns `400` if `"backup"` is requested with no backup pool configured) |
| `GET` / `POST` | `/api/wifi/scan` | POST: Yes | Return cached Wi-Fi scan results (`GET`) or trigger a fresh scan (`POST`) |
| `POST` | `/api/alert/test` | Yes | Send a test notification to the configured `alert_url` webhook (`ntfy.sh` / Discord) |
| `POST` | `/api/touch/calibrate` | Yes | Start interactive 2-point `XPT2046` touch calibration on the CYD screen |
| `POST` | `/api/stats/reset` | Yes | Non-destructively reset session/all-time share counts and best difficulty (keeps Wi-Fi/pool config) |
| `POST` | `/api/reboot` | Yes | Publish MQTT goodbye + mDNS `TTL=0` goodbye and cleanly reboot |
| `POST` | `/api/reset` | Yes | Factory reset (erases saved config & `rtc_fast` env backup) and reboot into Soft-AP |

### OTA Firmware Updates

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/api/system/update` | No | Dual-OTA status: `version`, `slot`, `altSlot`, `altValid`, `altVersion`, `altDate`, `otaActive`, `otaProgressPct`, `otaState` (`"idle"|"queued"|"active"|"rebooting"|"error"`), `otaError`, `authEnabled`, `hmacRequired`, `sha256Required` |
| `POST` | `/update` | Yes | Stream multipart or raw ESP32 `.bin` to inactive OTA slot. Supports `Expect: 100-continue`, optional `X-Firmware-Sha256: <64 hex>`, and `X-Firmware-Sig: <64 hex>` (HMAC-SHA256 using `ota_hmac_key`). Always verifies ESP-IDF header + appended 32-byte image SHA-256 before activating |
| `POST` | `/api/ota_url` | Yes | Async URL OTA pull (`{"url": "...", "sha256": "...", "sig": "..."}`): returns **`202 Accepted`** immediately so the HTTP slot stays free while `ota_url_worker_task` downloads with redirect handling (`301`/`302`/`307`/`308`), atomic sector-0-last writing, and resumable `Range` retries. Poll `GET /api/system/update` for `otaState` / `otaProgressPct` / `otaError` |
| `POST` | `/api/ota/rollback` | Yes | Verify the inactive OTA partition's ESP-IDF header, XOR checksum, and appended SHA-256, then switch boot slot and reboot |

---

## MQTT & Home Assistant Auto-Discovery

When `mqtt_host` is configured (default port `1883` for plain TCP, or prefix with `mqtts://` / `tls://` / `ssl://` and port `8883` for encrypted TLS; base topic default `cyd-miner/<hostname>`):

- **State topic**: `<topic>/state` (JSON published periodically with hashrate, shares, best diff, temp, RSSI, `using_backup`, screen/mining/brightness state, plus all active sensor readings including `pwr_min_v` & `pwr_mwh`).
- **Availability (LWT)**: `<topic>/status` (`online` / `offline`, with clean `offline` goodbye on reboot).
- **Instant Event Pulses**: `<topic>/event` (non-retained JSON on `block_found`, `storm_alert`, `pool_failover`, `thermal_throttle`, `hw_stall`).
- **Home Assistant Discovery**: Publishes `homeassistant/<component>/<id>/config` entities automatically on connect and whenever `homeassistant/status` sends `online` (including diagnostic entity categories, backup-pool `switch`, power `min_v`/`mwh` sensors, and `cu: "http://<ip>/"` device links).
- **Command topic**: `<topic>/cmd` accepts plain-text payloads (retained boot commands are ignored for safety):
  - `identify` — 10 s RGB strobe + locator
  - `screen_on` / `screen_off` — display power toggle
  - `mining:true` / `mining:false` — pause/resume mining
  - `night_clock:true` / `night_clock:false` — toggle Night Clock mode (also exposed as a Home Assistant `switch` entity)
  - `pool:primary` / `pool:backup` — switch active Stratum pool profile
  - `brightness:<1-100>` — set manual brightness
  - `reboot` — clean device reboot

---

## Outbound Webhooks (`alert_url`)

Configure `alert_url` with either an **`ntfy.sh`** topic URL (e.g. `https://ntfy.sh/my-miners`) or a **Discord webhook URL** (up to 160 chars).

- Events: `BLOCK FOUND!` (`ntfy.sh` `Priority: urgent`, `Tags: trophy`), `STORM DROP`, `CO2 ALERT` (`co2_alert_ppm`), `MOLD RISK` (`mold_alert`), `pool_failover`, `pool_disconnected` (`> 5 min`), `thermal_throttle`, `hw_stall`, and `POST /api/alert/test`.

---

## LAN Discovery (mDNS & UDP `33339`)

- **mDNS**: Advertises `<hostname>.local`, `_http._tcp.local`, `_nerdminer._tcp.local`, and `_services._dns-sd._udp.local` with `TXT` metadata (`ver`, `board`, `coin`, `worker`, `env`) and `TTL=0` goodbye packets on reboot.
- **UDP `33339` Broadcast**: Emits lightweight JSON heartbeats (`hb` every 60 s), share pulses (`share`), and block celebration relays (`block`). Other `cyd-miner-rs` nodes passively cache up to 16 LAN peers (`GET /api/peers`) to auto-populate the Fleet Monitor drawer with zero active scanning.
