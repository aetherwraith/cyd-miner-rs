# cyd-miner-rs Roadmap

A focused, progressive roadmap to bring **`cyd-miner-rs`** (`no_std` Rust on `ESP32-2432S028R`) up to feature parity with **`NerdMiner-Modded`**, while keeping the `~0.94 MH/s` sustained (`1.05 MH/s` peak) dual-core architecture and `no_std` memory safety.

---

## ✅ Completed (`v0.1.0`)

- **`no_std` Dual-Core Architecture:** `esp-hal 1.3.0` + `embassy` + `esp-radio 1.0.0-rc.0` + `embassy-net 0.9.1`.
- **High-Speed Mining Engine (`core::arch::global_asm!`):**
  - Core 1 dedicated to `cyd_hw_mine_v2` (`247`-cycle pipelined HW SHA, `~900–915 KH/s` live / `1.02 MH/s` pre-WiFi).
  - Core 0 running `nerd_sha256d_prefilter` (`~26–28 KH/s`) alongside WiFi, Stratum V1, CLI, and Display.
  - Boot-time Bitcoin Genesis Block self-test (`full`, `sw`, `hw`) and full `sha256d` verification on every candidate.
- **CYD Hardware & True-Black UI:**
  - `ILI9341` `320x240` landscape UI (`ColorInversion::Normal`, true `#000000` black background) with 2s differential updates and 24-bar hashrate sparkline.
  - `XPT2046` touch tab switching (`[DASH]`, `[BENCH]`, `[INFO]`).
  - `GPIO34` (`ADC1`) onboard LDR auto-backlight (`LEDC` PWM `8%–75%`).
- **Config, CLI & Stratum V1:**
  - CRC32-verified JSON config in flash (`0x3F0000`) with safe Core 1 IRAM parking during writes.
  - Non-blocking `115200` baud USB Serial CLI (`help`, `status`, `set wifi`, `set pool`, `set brightness`, `save`, `reboot`).
  - Zero-alloc Stratum V1 client (`subscribe`, `authorize`, `set_difficulty`, `notify`, `submit`).

---

## 🗺️ Upcoming Milestones

### `v0.2.0` — Core Mining Resilience, Time & Hardware Polish (Done ✅)
- [x] **Backup Pool Failover & Watchdog:** Primary -> backup pool fallback on disconnect/inactivity, plus Stratum share round-trip latency (`ping_ms`).
- [x] **All-Time Best Difficulty Persistence:** Track `session_best` vs `all_time_best` (persisted to flash on new records).
- [x] **NTP Clock & Timezone:** Lightweight UDP SNTP sync + POSIX/UTC offset for header clock and night-dimming windows.
- [x] **Screen Timeout & Touch-to-Wake:** Configurable idle timeout turning backlight PWM to `0%` (and skipping SPI draws while off), waking cleanly on touch or `BOOT` button (`GPIO0`).
- [x] **RGB LED Modes & Share Flash:** `GPIO4`/`17`/`16` status modes (breathing/solid/off) and brief emerald/gold flash on accepted shares.

### `v0.3.0` — Async Web Server, REST API & Fleet Interop (Done ✅)
- [x] **Embedded HTTP Server (`embassy-net` TCP):** Lightweight `no_std` async HTTP/1.1 server on port `80` (2 concurrent handlers).
- [x] **NerdMiner-Compatible Endpoints:**
  - `GET /probe` (lightweight identity/version/hashrate/boardModel JSON for fleet scanners & Wotcha)
  - `GET /api/status` (full telemetry JSON)
  - `GET` / `POST /api/config` (live settings update without reboot)
  - `POST /api/identify` (10s RGB strobe + screen locator)
- [x] **Web Dashboard (`/`):** Dark-mode live monitor + settings form, matching the `cyd-miner-rs` theme.

### `v0.4.0` — Discovery, Live Chain Data & MQTT (Done ✅)
- [x] **Zero-Touch mDNS (`mdns.rs`):** Advertises `<hostname>.local` and `_nerdminer._tcp.local` / `_http._tcp.local` on LAN.
- [x] **Live Chain Data (`chain.rs`, `embedded-tls`):** Periodic HTTPS fetch from `blockstream.info` for live block height (`block_height`) and recommended fee (`fast_fee_sat`) without touching Core 1 HW SHA.
- [x] **Two-Way MQTT & LAN Celebration (`mqtt.rs`, UDP `33339`):** Zero-alloc MQTT 3.1.1 client publishing `<topic>/state` + listening on `<topic>/cmd` (`identify`, `screen_on`, `screen_off`, `reboot`), plus UDP `33339` LAN share celebration pulses.

### `v0.5.0` — Dual-Partition OTA & Captive Portal (Done ✅)
- [x] **Dual-OTA Partition Layout:** `ota_0` / `ota_1` / `otadata` via `esp-bootloader-esp-idf` with boot validation & automatic rollback.
- [x] **`POST /update` Rolling OTA:** Compatible with `NerdMiner-Modded/tools/flash_provision_fleet.py --ota --rolling` for 1-by-1 fleet upgrades.
- [x] **AP Captive Portal Fallback:** Spin up a soft-AP (`cyd-miner-setup`) with DNS redirect + WiFi setup page when no WiFi credentials are saved.

---

## 🗺️ Single-Device Parity Roadmap (`ESP32-2432S028R`)

### `v0.6.0` — Live Price, Captive DNS & Web/OTA Polish (Done ✅)
- [x] **Live BTC Price & Fiat Currency (`chain.rs`):** Fetch BTC spot price over TLS (e.g. Coinbase / Mempool / CoinGecko fallback) with configurable fiat currency (`USD`, `GBP`, `EUR`) rendered in the CYD header and `/api/status`.
- [x] **Captive-Portal UDP DNS Redirect (`dns.rs`):** Lightweight UDP port `53` wildcard DNS responder during `cyd-miner-setup` AP mode so phones/laptops auto-open `http://192.168.4.1/`, plus `GET /api/wifi/scan` SSID list on the setup page.
- [x] **OTA `100 Continue` & Web Control Endpoints (`web.rs`):** Reply `HTTP/1.1 100 Continue` when `Expect: 100-continue` is present on `POST /update`, and add `POST /api/reboot` + `POST /api/reset` (clear saved config / all-time best).

### `v0.7.0` — Display Settings, Night Dimming & Live Monitor (Done ✅)
- [x] **Display & Brightness Settings (`ui.rs`, `config.rs`):** Persist `flipDisplay` (180° rotation + matching `XPT2046` touch calibration), `invertColors` (`Normal` / `Inverted`), and an `autoBrightness` toggle (`GPIO34` LDR vs manual `brightness`).
- [x] **Captive-Portal QR, Auto-AP Fallback & Dashboard QoL (`ui.rs`, `web.rs`, `main.rs`):** On-screen `WIFI:S:cyd-miner-setup` QR/setup view in AP mode, automatic STA-failure fallback to AP mode (or `BOOT`-hold on startup), manual brightness slider, `/api/screen` toggle, active OTA slot badge, and JSON config Export/Import.
- [x] **Live Mempool Fee, Solo Odds & Block-Found Celebration (`ui.rs`, `stratum.rs`):** Render already-fetched `fast_fee_sat` (`sat/vB`) + estimated solo odds in the UIs, and detect network-target hits (`nbits`) with persistent `blocks_found` + jackpot alert.
- [x] **Timezone DST, Solar Night-Dimming & Touch Gestures:** POSIX/IANA `timezone` with DST, `nightDim` / `nightBrightness` / `nightFade` / `latitude` / `longitude` schedule, and double-tap / long-press shortcuts.
- [x] **SSE Live Monitor Stream (`web.rs`):** Lightweight `/events` Server-Sent Events stream pushing 2s telemetry + share events to the browser dashboard without polling.
- [x] **Core 1 Nonce Progression & Hardening (`v0.7.1`):** Fixed Core 1 BE/LE nonce progression across chunks (full unique nonce space coverage), Stratum control-ID / auth-gating / 180s inactivity watchdog, OTA 2048B initial-body + per-sector flash parking, chunked HTTP decoding, unescaped `ConfigPatch`, and AP fallback STA auto-recovery.

### `v0.8.0` — Network, LED & Persistence Parity (Done ✅)
- [x] **Hostname, MQTT & Pool Protocol (`config.rs`, `mqtt.rs`, `mdns.rs`, `stratum.rs`):** Separate `hostname` (decoupled from `worker`), `mqttEnabled` / `mqttUser` / `mqttPass` + stream reassembly, Home Assistant MQTT auto-discovery payloads, Stratum `mining.ping` / `client.reconnect` / `mining.set_extranonce`, streaming coinbase SHA-256 (arbitrary coinbase size), and BIP-310 `version-rolling`. *(Symmetric AxeForge/Bitaxe Primary & Fallback pool config + `suggest_diff` + `extranonce.subscribe` + `/api/pools/test` already landed in `v0.6.1`.)*
- [x] **RGB LED Modes & Display Polish (`config.rs`, `ui.rs`, `main.rs`):** Full `ledMode` (`off` / `status` / `steady`), `ledColor` (`0xRRGGBB`), `ledBrightness`, `ledScreenOff` behaviour, debounced live brightness/accent UI preview, on-screen OTA progress bar, and pre-built City/Location presets (`GET /api/cities`, `Belfast`, etc.).
- [x] **Thermal Guard, Watchdog & Power-Safe Persistence:** `tempLimit` thermal auto-dim/throttle threshold, `esp_hal` hardware `Wdt` watchdog, ping-pong dual-sector config flash (`0x3F0000`/`0x3F1000`) for power-loss safety, `saveStatsToNVS` periodic persistence, and separate `shares_stale` counter.
- [x] **Deep Hardening & Optimisations (`v0.8.1`):** Instant `ctx.run` Core 1 abort (`~1µs` flash-park/job switch), OTA-safe `TIMG1` WDT/`SHARED_FLASH` lock isolation, non-blocking ESP32 TSENS (`tsens_clk_gated` + `force_xpd_sar`), `client.reconnect`/BIP-310/`set_extranonce`/190s TCP fixes, wait-free `CsMutex` share/config synchronization, daily `SolarCache`, differential sparkline updates, and `/api/cities` single-source preset serving.

### `v0.9.0` — Fleet Observability, DMA & Diagnostics (Done ✅)
- [x] **Stratum Inactivity Watchdog:** Track `last_rx` in `stratum_task` and trigger reconnect/backup failover after 180s of silence on half-open TCP drops.
- [x] **Share Rejection Reason & Live `[INFO]` Tab:** Parse `"error"` text on rejected shares (`last_share_err` in `/api/status`), surface backup failover reason + primary retry countdown, and show live `pool_ping_ms`, WiFi RSSI, acceptance `%`, and version on the CYD `[INFO]` tab.
- [x] **Prometheus `/metrics`, Heap Stats & `/api/logs`:** Lightweight Prometheus scrape endpoint, `esp_alloc::HEAP.stats()` free/min-free telemetry, rolling 1m/15m/1h hashrates + estimated time-to-share (`TTS`), and an in-memory log ring buffer for headless debugging.
- [x] **Hardware & OTA Extensions:** DMA SPI (`SpiDma`) for Core 0 display transfers, optional `X-Firmware-Sha256` OTA integrity verification + pull-based `/api/ota_url`, and 2-point `XPT2046` touch calibration persistence.

### `v0.10.0` — Autonomous Recovery, Dark-Room UX & Protocol Polish (Done ✅)
- [x] **Boot-Loop Safe-Mode Guard (`rtc_fast`):** Count rapid crash/WDT reboots (`<15s` uptime x3) and automatically enter minimal Soft-AP recovery mode so bad config or network targets can't brick headless nodes.
- [x] **Auto-Roll `en2` & Streaming `mining.notify`:** Auto-roll `extranonce2` when 32-bit nonce space exhausts (~78m) on quiet solo pools, and stream arbitrarily large `mining.notify` lines through a byte-state parser without a fixed `2560B` line buffer.
- [x] **Night-Mode RGB LED, `0%` Backlight & `tempOffset`:** Scale `ledBrightness` with solar `sun_night_fraction`, allow `nightBrightness = 0%`, and add configurable `tempOffset` (`i8`) to compensate per-chip TSENS self-heating.
- [x] **On-Demand STA WiFi Scan, Touch Quick-Actions, Static IPv4 & Chain Fallbacks:** Trigger `/api/wifi/scan` cleanly from STA mode, add `[FLIP]` / `[NIGHT]` / `[BRIGHT +/-]` touch controls on `[INFO]`, support optional static IPv4 (`ip`/`gateway`/`mask`/`dns`), and add `mempool.space`/`coingecko` fallbacks in `chain.rs`.

### `v0.11.0` — Hardening, Heap Headroom, Optional Auth & Polish (Done ✅)
- [x] **Optional Local Web & Control Auth:** Disabled by default (`auth_enabled = false`) so `/probe` and LAN fleet tools work friction-free; when enabled with a password, protect mutating `POST` endpoints (`/api/config`, `/api/reboot`, `/api/reset`, `/update`, `/api/ota_url`, `/api/screen`, `/api/identify`, `/api/touch/calibrate`, `/api/wifi/scan`, `/api/pools/test`, `/api/preview`) via `Bearer`/`Basic`/`X-Api-Key` auth and an in-dashboard token prompt.
- [x] **Heap, TLS & Static DRAM Headroom:** Serialize TLS fetches + Wi-Fi scans (`TLS_GATE`) to eliminate concurrent `17.4 KB + 23.5 KB` heap spikes, move OTA + TLS execution out of 3× `http_task` arenas via `Box::pin`, stream `chain.rs` HTTP headers without a `3072 B` buffer, shrink `StratumLineDecoder::line_buf` (`768 B`) & `APP_CORE_STACK` (`4096 B`), and fix `initial_body > 2048` OTA truncation.
- [x] **Protocol, Stratum & Hardware Polish:** Fix `StratumLineDecoder` key-order/quoted-`clean_jobs`/merkle-cap bugs + `ROLL_EN2_REQ` stale share wipe, add Core 1 BIP-310 in-IRAM version rolling, `ILI9341` `display.sleep`/`wake` on screen-off/0% dim, `XPT2046` DCLK pacing + 3-sample median filter, and OTA `301`/`302`/`307`/`308` redirect + chunked transfer support.
- [x] **Fleet Backup, Diagnostics & Simplifications:** Debounced touch flash saves, AP + STA `POST /api/wifi/scan` with explicit UI Scan button, static IPv4 validation + response ordering fix, `reset_reason` telemetry, richer `/probe` & MQTT commands/HA entities, `UTF-8`-safe log ring, shared `net_util`/flash-pause/config helpers, `cli.rs`/`hw.rs`/`touch.rs` extraction, and expanded host unit tests.

### `v0.12.0` — Deep Polish, Partitioned Mining, Zero-Waste Memory & Net/Auth Hardening (Done ✅)
- [x] **Auth, Static IPv4 & Config Race Fixes:** Fix `POST /api/config` 80ms follow-up race, reject `auth_enabled: true` with blank password, gate `GET /api/config` & `/api/logs` behind optional auth + 250ms `401` backoff, fix `cyd_tok` caching/XHR `401` retry, require full static IPv4 gateway/mask & non-zero ports, and handle `100 Continue` on `/api/config`.
- [x] **Zero-Waste Memory & Binary Size:** Eliminate `log_tmp`/`state_json` `2048 B` × 3 `.bss` arenas in `web.rs`, drop `mqtt.rs` `pkt_buf`/`dns.rs` `resp` duplicates, pre-gzip `/api/cities` in `build.rs`, shrink `SW_CHUNK` (`128`), `NET_RESOURCES` (`12`), & `ByteRing` stack/CS work, strip unused `"log"` features from `embassy-*`/`esp-radio`, and deduplicate `ota.rs`/`web.rs`/`ui.rs`/`main.rs`.
- [x] **OTA, Chain & Network Resilience:** Streaming header reader + `String<768>` S3/GitHub redirect URLs in `ota.rs`, unified `stream_ota` (`Plain`+`Chunked`, direct-to-`sector_buf`, `TLS_GATE` upload guard), larger `chain.rs` buffers + BCH fee fix + safe chunked bounds, and `mdns.rs`/`dns.rs` `Truncated` resilience + `QTYPE` filtering.
- [x] **Mining, Display, Touch & CLI Polish:** Arbitrary non-contiguous BIP-310 mask stepping, Core 0/Core 1 disjoint nonce partitioning + Core 1 thermal duty guard, `ROLL_EN2_REQ` clear on `Notify`, fix `!screen_on && 0%` night wake + OTA/preview sleeping-panel cases + `touch_save_at` reboot flush, `nop`-paced `XPT2046` + flipped cal fix, UI `info_dirty` completeness + per-line redraw, and CLI backspace/quoted args.

### `v0.13.0` — Audit Fixes, Massive `.bss`/Flash Recovery & Fleet/Health Extensions (Done ✅)
- [x] **Critical Audit Fixes:** Eliminate `mqtt.rs` boot-time `Instant` subtraction panic, enforce true byte-0 disjoint Core 0/Core 1 nonce partitioning (`+~13.5 KH/s`), bump `tls_rx` to `16640 B`, fix `600s` backup failover countdown + primary retry/reason clear, enforce `100 Continue` after auth/validation, unify host/`auth_pass` trimming + UTF-8 byte-safe `hstr`, fix sleeping-panel/night-wake races, harden `Stratum`/`chain.rs`/`ota.rs`/`mdns.rs`/`dns.rs`, and fix `hw` thermal duty sleep.
- [x] **Memory, `.bss`, Heap & Flash Savings:** Scope `web.rs` `MinerConfig`/`WebTelemetry`/`ConfigPatch` lifetimes + `Box::pin` OTA + `Box<ConfigPatch>` channel + slim `stratum_task`/`mqtt_task`/`chain.rs`/`mdns.rs` buffers (`~25–30 KB` `.bss` recovered into heap), share `MinerConfig` JSON formatter (dropping `ryu`, `~14 KB` flash/rodata saved), replace trivial JSON serde derives, minify web assets in `build.rs`, and reduce flash wear (`3600s` routine stats save).
- [x] **Diagnostics, Telemetry & Fleet Extensions:** Expose 1h `/api/history`, HW false-hit & brownout health telemetry, reject-storm failover + exponential backoff, OTA ESP32 chip/app-desc header pre-validation, RFC 8910 `/api/captive` JSON, HA `~` MQTT discovery (`switch`/`number`/`button`/`binary_sensor`), `BOOT` 3s-hold calibration trigger, plus zero-ESP32-overhead browser LAN Fleet scanner tab & 1-click GitHub Release OTA updater.

### `v0.14.0` — Environmental Sensor (BME688/BME680/BMP280), AltiTemp Parity & 1.01 MH/s Engine (Done ✅)
- [x] **1.01+ MH/s Sustained Dual-Core Engine:** SRAM0/SRAM1 bank isolation (`nerd_sha256d_prefilter` in SRAM0 Bank 0, `cyd_hw_mine_v2*` in SRAM0 Bank 1, `PlCtx` in SRAM1), IRAM midstate verifier, continuous inner HW loop with 3-tier self-test fallback, and per-hit `HW_HASHES` flush eliminating 1s display sawtooth.
- [x] **Auto-Detecting I2C Environmental Driver (`env.rs`):** Zero-overhead async `I2C0` driver on `GPIO22`/`GPIO27` (with automatic SDA/SCL swap fallback) supporting `BME688`, `BME680`, and `BMP280` with Bosch calibration, MOX VOC gas resistance + IAQ score, dew point, altitude, Open-Meteo QNH auto-sync (`TLS_GATE`-serialized), 3-hour pressure trend + weather forecast, daily min/max extremes with timestamps + local midnight reset, and 24-hour temperature/pressure sparkline history.
- [x] **CYD `[ENV]` Sub-Pages & Optional Auto-Cycle (`ui.rs`, `main.rs`):** Auto-shown 4th `[ENV]` tab with 5 sub-pages (`Overview`, `2× Temperature + 24h chart`, `Barometer + 970–1050 hPa scale + 24h chart`, `Daily Extremes with Lo/Hi timestamps`, `2× Big Clock & Date + Room/Mining strip`), left/right tap paging, and optional `Dash → Env 1..5 → Dash` auto-cycle (`env_auto_cycle` / `env_cycle_secs`).
- [x] **Wotcha, Web UI, API, MQTT HA & NVS Migration (`web.rs`, `mqtt.rs`, `migrate.rs`, `index.html`):** Auto-revealed Web UI Environment card + live `mining_enabled` toggle, `GET /api/env`, `GET /api/sensor` / `/api/temp` (Wotcha `ambient_manager.js` compatible with ESP32 MAC `device_id` while keeping `device_prober.js` miner identity intact), `POST /api/env/qnh`, `POST /api/env/reset_extremes`, Prometheus `cyd_env_*` gauges, 6 Home Assistant MQTT discovery entities, and ESP-IDF `nvs.net80211` + `altitemp` Preferences migration on first boot.

### Beyond `v0.14.0` — Future Ideas (Planned)
- **Browser-Orchestrated Fleet Rolling OTA & Bulk Config Sync:** Upgrade the zero-ESP32-overhead Fleet tab so a single browser click rolls out a new `.bin` (with SHA-256 verification) or syncs shared pool/accent/location settings sequentially across discovered LAN miners (`POST /api/ota_url` / `/api/config`), waiting for each unit's `/probe` recovery before advancing.
- **Security, LAN Self-Hosting & `POST /api/ota/rollback`:** Optional self-hosted HTTP `mempool.space` endpoint override (`chainApiUrl`) to skip external TLS when running a local Bitcoin/mempool instance, optional root CA pinning or mandatory SHA-256 enforcement for GitHub OTA pulls, and a one-click `POST /api/ota/rollback` endpoint + UI button to switch back to the alternate OTA slot without reflashing.
- **Interactive On-Device UI (`[AUTO]` Pill, Sparkline Scaling & Hero QR Card):** Tap the CYD sparkline card to cycle window scale (`2m` / `15m` / `1h`), replace the redundant `[INFO]` hint with an interactive `[AUTO]` brightness toggle pill (updating `auto_brightness` alongside `[FLIP]` / `[NIGHT]`), and render a compact `http://<ip>/` QR code on tap/setup so headless phones can open the dashboard in one scan.
- **Fleet Block-Found Relay & Stratum `/api/pools/test`:** Make the UDP `33339` celebration listener trigger on sibling fleet units when a pool share/block is accepted, and upgrade `/api/pools/test` to send a lightweight `mining.subscribe` + `mining.authorize` probe so TLS/DNS/credentials/extranonce health is verified end-to-end.
- **Brownout-Safe Staged Startup & OTA/TLS Hash Yield:** Stagger initial Wi-Fi TX + TLS + full-screen backlight bringup by ~300ms to smooth USB 5V current spikes on poor cables, and temporarily yield Core 0 SW mining during active `TLS_GATE` TLS handshakes/OTA downloads so streaming throughput stays snappy.
- **Core 1 Hashrate Stall Watchdog & `rtc_fast` Post-Mortem Crash Breadcrumb:** Detect silent Core 1 HW SHA stalls (`d_hw == 0` for 10s while not flash-paused) with automatic recovery/warning, and record the last panic/WDT breadcrumb (`file:line` or task phase) in `rtc_fast` memory surfaced via `/api/status` and `/api/logs` on next boot.
- **Non-Disruptive Primary Pool TCP Probe & RSSI-Adaptive Wi-Fi TX Power:** Probe primary pool TCP reachability during backup failover before tearing down an active backup mining session, and back off Wi-Fi TX power automatically when STA RSSI is strong (`> -60 dBm`) to cut heat and brownout risk.
- **Resumable URL OTA (`HTTP Range`):** Resume interrupted `/api/ota_url` downloads using `Range: bytes=<offset>-` (`206 Partial Content`) across transient Wi-Fi drops instead of restarting from byte `0`.
- **Home Assistant Birth Subscription & Entity Parity:** Subscribe to `homeassistant/status` (`online`) so HA auto-discovery entities re-register immediately after Home Assistant restarts, and expose `auto_brightness` switch and `pool_luck` sensor entities alongside existing HA controls.
- **Zero-ESP32-Overhead Web UI Enhancements:** One-click curated Solo Pool Presets dropdown (`Public Pool`, `CKPool`, `Braiins`, `BCH Solo`), client-side Bech32/Base58/CashAddr wallet checksum validation before saving, cached Fleet scanner inventory with per-node Identify/Reboot/Update buttons and CSV export, plus an optional browser Web Audio chime on SSE share/block events.
- **HTTP `ETag` Caching, `POST /api/stats/reset` & Connection Health Counters:** Serve static gzipped web assets with `ETag` / `304 Not Modified`, add a non-destructive `POST /api/stats/reset` endpoint (resetting counters/best diff without wiping Wi-Fi/pool config), and expose `last_job_age_s`, `pool_reconnects`, and `wifi_reconnects` in `/api/status` and `/metrics`.
- **Webhook Alerts & Fixed Local-Time Night Window:** Optional `alertUrl` webhook (`ntfy.sh` / Discord / Pushover) for block-found, thermal-throttle, and pool-failover alerts, plus fixed local-time night dimming (`nightStart` / `nightEnd`) as a fallback when latitude/longitude is unset.
- **Full DNS-SD Discovery & USB CLI Provisioning Parity:** Advertise `_services._dns-sd._udp.local` meta-discovery, rich mDNS `TXT` metadata (`ver`, `board`, `coin`, `worker`), and `TTL=0` goodbye packets on reboot, and expand the USB serial CLI with `show`, `logs`, `set static`, `set backup off`, and `set mqtt off`.
- **24-Hour Environmental History API & Browser Charts (`GET /api/env/history`):** Expose the existing 48-slot 24h temperature and barometric pressure ring buffers via a lightweight JSON endpoint and render interactive SVG sparklines in the Web UI Environment card (zero extra DRAM).
- **1-Click "Calibrate Room Temp" & Live Pause/Resume UI Controls:** Add an inline `"Calibrate to X°C"` helper in the Web UI (automatically computing `env_temp_offset = actual - raw`) and a quick Pause/Resume Mining toggle pill in the dashboard header.
- **`rtc_fast` Environmental Persistence Across Soft Reboots:** Preserve the 24h env ring buffer and daily min/max extremes (with CRC32) in `rtc_fast` memory across OTA/software resets so 24-hour trend charts and daily highs/lows survive firmware updates without extra flash wear.
- **Adaptive VOC Gas Baseline & Storm-Drop Alert:** Replace the fixed `5–300 kΩ` IAQ scale with a slow-adapting 24h personal room gas baseline (matching Bosch BSEC behavior) and surface a subtle pressure-drop storm indicator (`<= -3.0 hPa / 3h`) on the Barometer sub-page and Web UI.
- **Ambient-Temp Mining Governor & Dual Self-Heating Offset:** Automatically throttle or pause mining when an attached room sensor exceeds a configurable ambient ceiling (e.g. `> 28°C` in summer) and optionally apply separate `env_temp_offset` values when mining is active vs paused for internal-case sensor builds.
- **Compact `[DASH]` Room Pill & Tap-to-Pin Auto-Cycle:** Show a compact ambient temperature/humidity readout on `[DASH]` when an env sensor is attached, and allow long-tapping the `[ENV]` footer tab to pin/unpin the current sub-page during auto-cycle.
- **ESP32 Appended-SHA256 OTA Verification:** Automatically verify the standard 32-byte ESP-IDF appended image SHA-256 footer during `POST /update` and `/api/ota_url` even when the caller omits `X-Firmware-Sha256`.
