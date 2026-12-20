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

### `v0.15.0` — Environmental UX, `rtc_fast` Persistence & Deep Reliability (Done ✅)
- [x] **24-Hour Environmental History API & Browser Charts (`GET /api/env/history`):** Expose the 48-slot 24h temperature and barometric pressure ring buffers in chronological JSON and render inline SVG sparklines in the Web UI Environment card (zero extra DRAM).
- [x] **1-Click Room Temp Calibration, Quick Mining Toggle & Compact `[DASH]` Room Pill:** Inline `"Calibrate Temp"` helper (auto-computing `env_temp_offset = actual - raw`), clickable header status pill to pause/resume mining, compact `RM` ambient badge on `[DASH]`, and long-tap `[ENV]` footer tab to pin/unpin auto-cycle (`PIN` badge).
- [x] **`rtc_fast` Environmental Persistence & Adaptive VOC / Storm Alert:** CRC32-verified `rtc_fast` backup preserving 24h charts, daily highs/lows, and VOC baseline across OTA/software reboots; slow-adapting personal room VOC baseline (`voc_baseline_kohm`); rapid pressure-drop `STORM DROP` alert (`<= -3.0 hPa / 3h`); ambient-temp mining governor (`env_temp_limit` with 1.5°C hysteresis); and dual active/idle sensor offsets (`env_idle_offset`).
- [x] **Appended-SHA256 OTA Verification & One-Click Rollback (`POST /api/ota/rollback`):** Automatically verify ESP-IDF's 32-byte appended image SHA-256 footer on every upload/URL OTA before activating the partition, plus a validated alternate-slot rollback endpoint and UI button.
- [x] **Resilience, Watchdogs & Connection Health:** Non-disruptive 3s primary pool TCP reachability probe before leaving backup failover, Core 1 10s HW SHA stall watchdog (`hw_stalls`), `rtc_fast` post-mortem crash breadcrumb (`last_crash`), brownout-safe staged backlight bring-up, Core 0 active-TLS/OTA SW-mining yield (`TLS_ACTIVE`), non-destructive `POST /api/stats/reset`, and `pool_reconnects`/`wifi_reconnects`/`last_job_age_s` telemetry in `/api/status` & `/metrics`.

### `v1.0.0` — Fleet Orchestration, DNS-SD, Webhooks, Resumable OTA & UI Polish (Done ✅)
- [x] **Browser-Orchestrated Fleet Rolling OTA & Bulk Config Sync (`index.html`, `update.html`):** Upgraded the zero-ESP32-overhead Fleet tab with `localStorage`-cached discovery, per-node Open/ID/Reboot/OTA controls, CSV export, sequential shared-settings Bulk Config Sync, and 1-click sequential Fleet Rolling OTA (with pure-JS SHA-256 verification working over plain LAN HTTP and `/probe` recovery polling before advancing).
- [x] **Security, Webhooks & Self-Hosting (`chain.rs`, `config.rs`, `web.rs`):** Optional plain-HTTP local `mempool.space` endpoint override (`chain_api_url`, zero TLS RAM), mandatory OTA SHA-256 enforcement (`ota_require_sha256`), outbound `ntfy.sh` / Discord webhook alerts (`alert_url`) for block-found, pool failover, and thermal throttle events, plus compile-time FNV-1a `ETag` / `304 Not Modified` caching on `/`, `/update`, and `/api/cities`.
- [x] **Interactive On-Device UI (`ui.rs`, `main.rs`):** Tap the `[DASH]` sparkline to cycle window scale (`2m` / `15m` / `1h`), interactive `[AUTO]` brightness toggle pill on `[INFO]`, dynamic pure-Rust Version 2-L (`25×25`) `http://<ip>/` QR modal on IP tap, and fixed local-time night dimming window (`night_start_mins` / `night_end_mins` with midnight wrap + fade) as an alternative to solar dimming.
- [x] **Resumable URL OTA, End-to-End Stratum Probe & RSSI TX Backoff (`ota.rs`, `https.rs`, `web.rs`, `net_tasks.rs`):** Sector-checkpointed `Range: bytes=<offset>-` (`206 Partial Content`) resume on transient URL OTA drops (up to 3 retries), upgraded `POST /api/pools/test` sending live `mining.subscribe` + `mining.authorize` (`stratum_ok`, `auth_ok`, `en2_size`), UDP `33339` sibling block-found celebration relay, and hysteresis-guarded RSSI-adaptive Wi-Fi TX power backoff (`13 dBm` when RSSI `> -58 dBm`, `19.5 dBm` when `< -66 dBm`).
- [x] **Home Assistant Birth, Full DNS-SD mDNS & CLI Parity (`mqtt.rs`, `mdns.rs`, `cli.rs`):** Subscribed to `homeassistant/status` (`online`) for instant HA discovery re-publish after HA restarts, added `pool_luck` HA sensor, `_services._dns-sd._udp.local` meta-discovery, rich mDNS `TXT` metadata (`ver`, `board`, `coin`, `worker`, `env`), `TTL=0` mDNS goodbye packets on reboot, and expanded USB serial CLI (`show`, `logs`, `set static`, `set backup off`, `set mqtt off`, `set nightwindow`, `set chainurl`, `set alerturl`, `set otasha`).
- [x] **Zero-ESP32-Overhead Web UI Polish (`index.html`):** Curated Solo Pool Presets dropdown (`Public Pool`, `CKPool`, `Braiins`, `NexusPool BCH`, `CKPool BCH`, `Mining-Dutch`), client-side Bech32/Bech32m, CashAddr & Base58Check wallet checksum validation, and optional browser Web Audio chime on SSE share/block events.

### `v1.0.1` — Post-`v1.0.0` Deep Audit Hardening, Security & `.bss`/Stack Recovery (Done ✅)
- [x] **Critical Security & Protocol Fixes:** Enlarged `alert_url` to `String<160>` for full 121-char Discord webhooks, rejected CRLF/whitespace injection in `parse_http_url` & config validation, verified full ESP-IDF segment + appended SHA-256 on `POST /api/ota/rollback` (and invalidated sector 0 on aborted OTA), fixed `probe_pool_stratum` streaming line drain on large `mining.notify` pools + separate subscribe/authorize sends, and prevented `poll_chain_once` from holding 17.6 KB TLS buffers outside `TLS_GATE`.
- [x] **Networking, Wi-Fi, MQTT & mDNS Hardening:** Fixed `wifi_task` RSSI TX backoff spin-loop on error + `RSSI == 0` guard + 2-sample debounce/30s cooldown, fixed `update_wifi_scan` trailing comma on full buffer, dropped idle `sntp_task` socket during 6h sleep, fixed `mqtt.rs` retained `homeassistant/status` double-discovery & retained `"reboot"` boot-loop protection, fixed `udp_celebration_task` IP self-echo filtering, added RFC-compliant `HEAD` + bodyless `204`/`304` + `Vary: Accept-Encoding`, fixed OTA Range-resume retries across reconnect/DNS/TLS errors, and fixed `mdns.rs` rename goodbye + legacy unicast cache-flush bit.
- [x] **Core, UI, Logs, CLI & Fleet Web UI Hardening:** Fixed long-press-to-sleep immediate wake, gated touch during OTA progress overlay, fixed QR modal AP-mode/error-row guards + 12 px quiet zone, fixed `fill_spark_24` newest-bar drop & `"48s"` label, fixed `PlCtx::run` cross-core `AtomicU32` & Core 1 `best_top64` reset on `STATS_RESET_REQ`, fixed short-window fade discontinuity & `ByteRing` multi-byte UTF-8 wrap seam, fixed `fleetRollingOta` mDNS self-detection + weak-RSSI retry/continue + `fleetSyncCfg` safety guards, and recovered `.bss` + peak boot/CLI stack (`-3.5 KB` `load_config`, `-2 KB` CLI `print_logs`, boxed `prev_snap`/`SHARED_ENV_HIST`/`mdns_task`).

### Beyond `v1.0.1` — Future Ideas (Planned)
- **Live URL-OTA Progress & Alternate-Slot Metadata (`/api/system/update`):** Expose `ota_active`, `ota_progress_pct`, and the alternate slot's `esp_app_desc_t` version/build-date so `update.html` renders real live pull progress (instead of a static 25% bar) and previews `"Rollback to ota_0 (v1.0.0-rs)"` before flipping.
- **Webhook Test Endpoint (`POST /api/alert/test`) & Richer Alerts:** Add a 1-click `"Test Alert"` button in Web UI/CLI to verify Discord/ntfy delivery immediately, plus optional alerts for prolonged pool disconnect (`> 5m`) or Core 1 HW SHA stalls.
- **Resilient Fleet Monitor v2:** Add 10s live auto-refresh toggle, per-node pause/resume mining pill, skip-already-on-version toggle during Rolling OTA, and selective category checkboxes (Pool / Location / Display / Security) for Bulk Config Sync.
- **Touch UX & `rtc_fast` View Persistence:** Tap the `[DASH]` `RM` pill to jump straight to `[ENV]`, add an on-screen pause/resume mining pill on `[INFO]`/`[BENCH]`, and persist active `tab`/`env_page`/`spark_window` in `rtc_fast` across OTA/reboots.
- **Self-Healing HW SHA Peripheral Reset:** Pulse the ESP32 `DPORT_PERI_RST_EN` SHA reset bit inside the 10s Core 1 stall watchdog if `abort_hw_mining()` alone does not unstick a wedged SHA peripheral.
- **HA `configuration_url` & Air-Gapped LAN Mode:** Include `"cu": "http://<ip>/"` in Home Assistant MQTT discovery (direct Web UI link from HA), plus optional LAN NTP server (`ntp_host` / DHCP Option 42) and local-only price bypass when running on an isolated VLAN.
