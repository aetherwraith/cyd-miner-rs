# cyd-miner-rs

A high-performance, bare-metal `no_std` Rust Bitcoin / Bitcoin Cash solo miner and auto-detecting environmental monitor for the **ESP32-2432S028R / ESP32-2432S028C** ("Cheap Yellow Display" / CYD).

Built on `esp-hal 1.3.0`, `embassy`, `esp-radio`, and `embassy-net` with custom Xtensa assembly SHA-256d mining loops delivering **~1.01+ MH/s sustained** (~970 KH/s HW SHA on Core 1 + ~40 KH/s SW prefilter on Core 0) while running a live ILI9341 touch dashboard, async web UI, Stratum V1 (TCP & TLS), MQTT/Home Assistant discovery, Prometheus metrics, dual-slot OTA, and optional I²C environmental + microSD telemetry.

---

## Highlights

- **~1.01+ MH/s Dual-Core Mining Engine** — Core 1 runs a pipelined 247-cycle HW SHA-256 loop (`cyd_hw_mine_v2`) isolated in SRAM0 Bank 1 with 3-tier self-test fallback and a 10 s self-healing peripheral stall watchdog; Core 0 runs a disjoint-nonce SW SHA-256d prefilter in SRAM0 Bank 0 alongside networking and UI.
- **Full Stratum V1 + TLS + Cert Pinning + Failover** — Plain TCP and encrypted TLS (`stratum+ssl://`, `stratum+tls://`, `tls://`, `ssl://`) with optional SHA-256 leaf/CA certificate pinning (`tls_pin`), BIP-310 version rolling (`mining.configure` & `mining.set_version_mask`), `suggest_difficulty`, `extranonce.subscribe`, `client.reconnect`, streaming arbitrary-size `mining.notify`, automatic primary/backup failover with non-disruptive recovery probe, and Time-of-Use mining windows.
- **On-Device True-Black Touch UI (`ILI9341` / `ST7789` + Auto-Detected `XPT2046` / HW `I2C1` `CST820`)** — `[DASH]` (live rate, 2m/15m/1h tappable sparkline, fees/price or live power/efficiency, shares/best diff, compact ambient badge), `[BENCH]` (HW/SW split, `[MINING]`/`[PAUSED]`/`[SCHED]` toggle, tappable `[PRI]`/`[BKUP]` pool switch pill, power efficiency + brownout min-V & daily mWh), `[INFO]` (pool/Wi-Fi/RSSI/version, tap header for on-screen **Hardware Diagnostics** overlay, tap IP for QR code, `[FLIP]`/`[NIGHT]`/`[AUTO]`/`[BRIGHT +/-]`), optional ultra-dim **Night Clock** mode (4 selectable colour tints: Amber/Red/Cyan/Green + `12h`/`24h` clock), live `bgr_display` toggle + runtime `st7789` driver, LEDC hardware duty fade for smooth backlight/RGB breathing, and auto-shown `[ENV]` with 5 environmental sub-pages + CO₂/mold alert badges + optional auto-cycle.
- **Auto-Detecting I²C Environmental & Power Suite** — Plug any supported sensor into the CYD CN1/P3 I²C header (`GPIO22`/`GPIO27`, with automatic SDA/SCL swap detection and 400 kHz Fast-Mode for non-SCD4x sensors):
  - **Bosch `BME688` / `BME680`** (Temp, Humidity, Pressure, Altitude, VOC gas resistance & adaptive IAQ)
  - **Bosch `BME280` / `BMP280`** (Forced-mode Temp, Humidity on BME280, Pressure, Altitude, 3h trend & `STORM DROP` alert)
  - **Sensirion `SHT4x`, `SHT3x` & Aosong `AHT20`/`AHT21`** (Temp & Humidity, CRC-8 validated, dew point & mold-risk alerts)
  - **Sensirion `SCD4x`** (True CO₂ ppm + Temp & Humidity, configurable `co2_alert_ppm` alerts)
  - **ScioSense `ENS160`** (Standalone or companion eCO₂ ppm, TVOC ppb & AQI)
  - **ROHM `BH1750`** (Standalone or companion ambient Lux, automatically driving display auto-brightness)
  - **TI `INA219` / `INA226`** (Standalone or companion DC power monitor: live `V / mA / W`, brownout `min_bus_v`, `rtc_fast`-persisted `daily_mwh` energy counter, and `KH/s/W` efficiency with configurable shunt resistance)
  - Preserves 24-hour charts, daily min/max extremes, energy counters, and VOC baseline across OTA/software reboots in CRC32-verified `rtc_fast`.
- **Web Dashboard, Fleet Aggregator, CLI & Atomic Rolling OTA** — Gzipped ETag-cached Web UI (`/`) with floating toast bar, 1-hour dual Hashrate + Chip-Temp chart, collapsible settings, Server-Sent Events (`/events`), browser-orchestrated LAN Fleet Monitor (combined-fleet hashrate sparkline, total shares, best-diff leaderboard, offline/temp/reject/`SAFE-MODE`/pool alerts, Quick Pool Switch, opt-in multi-rig live SSE share ticker, per-node Config Diff inspector, bulk config sync, canary-first Rolling OTA, 1-click **GitHub Latest OTA**, and full-fleet JSON **Backup & Restore**), zero-dependency headless Python CLI (`tools/fleet.py` with auto-LAN discovery, `status`, `diff`, `sync`, `backup`, `restore`, `ota`, `github-ota`, resumable `csv-pull`, `diag`, `watch`), and atomic sector-0-last dual-slot OTA (`/update`, async `202 Accepted` `/api/ota_url` with `otaState`/`otaError` tracking) with ESP-IDF appended SHA-256 verification, optional `X-Firmware-Sha256` + `X-Firmware-Sig` (HMAC-SHA256), resumable URL pulls, client-side `.bin` pre-check & post-reboot rollback detection, and validated alternate-slot rollback.
- **Smart-Home, Observability & Air-Gapped LAN Support** — Home Assistant MQTT (`mqtt://` & TLS `mqtts://`) auto-discovery (`switch`, `number`, `button`, `sensor`, `binary_sensor`, birth re-publish, clean LWT goodbye), Prometheus `/metrics`, Wotcha `/probe` & `/api/sensor`, `ntfy.sh` / Discord webhooks, custom LAN NTP & local `mempool.space` (`local_only_chain`), optional microSD FAT32 `CYDLOG.CSV` logger (`SPI3`) with HTTP download/clear & 16 MiB rotation, and muted-by-default DAC2 speaker chime (`GPIO26`).
- **Seamless Legacy Migration** — On first boot after flashing over Arduino/C++ NerdMiner or AltiTemp firmware, automatically migrates Wi-Fi credentials, pool/wallet, and display/LED settings from ESP-IDF `nvs` (`nvs.net80211` / `altitemp`) and SPIFFS.

---

## Quick Start

### 1. Flash via OTA (Existing `cyd-miner-rs` or NerdMiner-Modded Device)

1. Download the latest `cyd-miner-rs-vX.Y.Z.bin` (and `.sha256`) from [GitHub Releases](https://github.com/aetherwraith/cyd-miner-rs/releases), or open `http://<miner-ip>/update` and click **Check GitHub Release**.
2. Upload via the web UI or `curl`:

```bash
SHA=$(awk '{print $1}' cyd-miner-rs-v1.5.0.bin.sha256)
curl -f -H "X-Firmware-Sha256: $SHA" \
  -F "update=@cyd-miner-rs-v1.5.0.bin" \
  "http://<miner-ip>/update"
```

Or manage an entire LAN fleet from the terminal using the zero-dependency Python 3 CLI (`tools/fleet.py`, auto-detects local LAN `/24` when `--subnet` is omitted):

```bash
python3 tools/fleet.py status
python3 tools/fleet.py diag
python3 tools/fleet.py ota cyd-miner-rs-v1.5.0.bin --canary
python3 tools/fleet.py csv-pull ./sd_logs
```

### 2. Build & Flash from Source (USB Serial)

Install the Xtensa ESP32 Rust toolchain (`espup`) and `espflash`:

```bash
cargo install espup espflash
espup install --targets esp32
source ~/export-esp.sh
```

Build and flash with the dual-OTA partition table ([partitions_ota.csv](partitions_ota.csv)):

```bash
cargo +esp build --release
espflash flash --chip esp32 --flash-size 4mb \
  --partition-table partitions_ota.csv \
  --monitor \
  target/xtensa-esp32-none-elf/release/cyd-miner-rs
```

Generate a standalone OTA `.bin` image + SHA-256:

```bash
espflash save-image --chip esp32 --flash-size 4mb \
  target/xtensa-esp32-none-elf/release/cyd-miner-rs \
  cyd-miner-rs.bin
sha256sum cyd-miner-rs.bin > cyd-miner-rs.bin.sha256
```

### 3. First-Boot Configuration

- If no Wi-Fi credentials are stored (or if you hold the **`BOOT` button (`GPIO0`)** at power-on), the CYD launches a captive-portal Soft-AP named **`cyd-miner-setup`** and displays a Wi-Fi QR code on screen.
- Connect from a phone or laptop and open `http://192.168.4.1/` to configure Wi-Fi, pool, wallet, timezone/city, display/LED, and optional sensors or MQTT.
- You can also configure everything over USB Serial at **`115200 8N1`** — see [docs/CLI.md](docs/CLI.md).

---

## Hardware Pinout Summary (`ESP32-2432S028R`)

| Subsystem | Pins | Notes |
| --- | --- | --- |
| **ILI9341 Display (`SPI2` DMA)** | `SCK=14`, `MOSI=13`, `MISO=12`, `CS=15`, `DC=2`, `BL=21` | `320×240` landscape, `LEDC` PWM backlight |
| **Touch (`XPT2046` / `CST820`)** | `25`, `32`, `33`, `36`, `39` | Auto-detected at boot: `CST820` capacitive I²C (`SDA=33, SCL=32, RST=25, INT=36`) or `XPT2046` resistive SPI (`CLK=25, MOSI=32, MISO=39, CS=33, IRQ=36`) |
| **Ambient LDR** | `GPIO34` (`ADC1_CH6`) | Onboard light sensor (auto-overridden by `BH1750` if present) |
| **RGB Status LED** | `R=4`, `G=16`, `B=17` | Active-low `LEDC` PWM |
| **I²C Environmental Bus (`I2C0`)** | `GPIO22`, `GPIO27` | Auto-detects SDA/SCL polarity; optional CN1/P3 sensor header |
| **microSD Card (`SPI3`)** | `CS=5`, `SCK=18`, `MISO=19`, `MOSI=23` | Optional FAT32 `CYDLOG.CSV` logger; 0 B overhead if absent |
| **Speaker Chime (`DAC2`)** | `GPIO26` | Optional muted-by-default cosine chime (never touches `GPIO25`) |
| **BOOT Button** | `GPIO0` | Short tap wakes screen; 3 s hold starts touch cal; hold at boot forces AP |

Full wiring, sensor addresses, flash layout, and mining architecture details are in [docs/HARDWARE.md](docs/HARDWARE.md).

---

## Testing & CI

Three host-native test suites run without ESP32 hardware (and execute automatically in [.github/workflows/ci.yml](.github/workflows/ci.yml) on every push/PR):

```bash
# 1. Web UI JS unit & VM/DOM behavioral tests
node --test tests/web_ui.test.mjs

# 2. Headless fleet CLI Python tests
python3 -m py_compile tools/fleet.py && python3 -m unittest discover -s tests -v

# 3. Rust host clippy + unit tests (config JSON/bounds, real logs.rs ring/incidents, apply_json, Stratum, NVS/SPIFFS, HMAC, TZ/solar, sensors)
cd host_tests
HOST="$(rustc -vV | awk '/^host:/{print $2}')"
cargo clippy --target "$HOST" --all-targets -- -D warnings
cargo test --target "$HOST"
```

Pushing a `v*` tag triggers CI to run all host tests + `cargo clippy -- -D warnings` on both host and ESP32 release targets, build the release ELF, verify `dec2flt == 0` and OTA image size `<= 1,966,080` bytes, export `cyd-miner-rs-vX.Y.Z.bin` + `.sha256`, and publish a GitHub Release automatically.

---

## Documentation

- [docs/HARDWARE.md](docs/HARDWARE.md) — Pinouts, supported I²C sensors, capacitive/resistive touch, microSD CSV format, flash partitions, touch gestures, and dual-core SRAM0 architecture
- [docs/API.md](docs/API.md) — HTTP REST endpoints, SSE `/events`, Prometheus `/metrics`, MQTT / Home Assistant entities, webhooks, and UDP `33339` LAN protocol
- [docs/CLI.md](docs/CLI.md) — USB Serial (`115200` baud) interactive command reference & `tools/fleet.py` headless Fleet CLI
- [ROADMAP.md](ROADMAP.md) — Version history and milestone log (`v0.1.0` → `v1.5.0`)
