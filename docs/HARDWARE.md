# Hardware, Sensors & Architecture (`ESP32-2432S028R` / `ESP32-2432S028C`)

`cyd-miner-rs` targets both the resistive **ESP32-2432S028R** (`XPT2046`) and capacitive **ESP32-2432S028C** (`CST820`) "Cheap Yellow Display" (CYD) boards with 4 MB SPI flash and an `ILI9341` or `ST7789` `320×240` TFT.

---

## Complete Pinout

| Peripheral | Signal | GPIO | Notes |
| --- | --- | --- | --- |
| **ILI9341 / ST7789 TFT (`SPI2` DMA)** | `SCK` | `GPIO14` | 40 MHz SPI DMA (`min_async_transfer_size(64)` CPU-FIFO for DCS cmds, 4B-aligned `di_buf`, `512 B` DMA staging); live `bgr_display` & runtime `st7789` |
| | `MOSI` | `GPIO13` | |
| | `MISO` | `GPIO12` | |
| | `CS` | `GPIO15` | |
| | `DC` | `GPIO2` | |
| | `BL` | `GPIO21` | `LEDC` PWM with HW duty fade (shared `Timer0` with RGB LED; staged brownout-safe ramp; `sleep`/`wake` at 0%) |
| **Touch (`XPT2046` / `CST820`)** | `CLK / RST` | `GPIO25` | Auto-detected at boot (`CST820` on hardware `I2C1` @ 400 kHz, chip ID `0xB4..=0xB7` at `0x15` vs `XPT2046`); DAC1 is never touched |
| | `MOSI / SCL` | `GPIO32` | `XPT2046` MOSI or `CST820` HW `I2C1` SCL |
| | `MISO` | `GPIO39` | Input-only (`XPT2046` MISO) |
| | `CS / SDA` | `GPIO33` | `XPT2046` CS or `CST820` HW `I2C1` SDA |
| | `IRQ / INT` | `GPIO36` | Input-only |
| **RGB LED (Active-Low)** | `Red` | `GPIO4` | `LEDC` PWM with HW duty fade (shares `Timer0` with backlight) |
| | `Green` | `GPIO16` | `LEDC` PWM |
| | `Blue` | `GPIO17` | `LEDC` PWM |
| **Onboard LDR** | `ADC` | `GPIO34` | `ADC1_CH6` (auto-overridden when `BH1750` is attached; 10 s idle sampling when auto-brightness is off) |
| **I²C Expansion (`I2C0`)** | `SDA / SCL` | `GPIO22` / `GPIO27` | CN1/P3 connectors; auto-probes `(27, 22)` and `(22, 27)`, probe-verified 400 kHz Fast-Mode upgrade with sticky 100 kHz fallback |
| **microSD Slot (`SPI3`)** | `CS` | `GPIO5` | Optional FAT32 `CYDLOG.CSV` logger (16 MHz SPI3, 32 B FIFO ready-wait, true 1-call 4-row FAT32 batching) |
| | `SCK` | `GPIO18` | |
| | `MISO` | `GPIO19` | |
| | `MOSI` | `GPIO23` | |
| **Audio Chime (`DAC2`)** | `OUT` | `GPIO26` | Muted by default (`dac_chime: false`); onboard CYD speaker amp |
| **User Button** | `BOOT` | `GPIO0` | Pull-up active-low |
| **USB Serial** | `TX / RX` | `GPIO1 / GPIO3` | `115200 8N1` CLI & log output |

---

## Supported I²C Environmental Sensors

Connect any supported 3.3 V I²C breakout to the CYD's `GPIO22` and `GPIO27` expansion header (CN1/P3). On boot, `env.rs` automatically scans both pin orientations (`SDA=27/SCL=22` and `SDA=22/SCL=27`) and configures the detected sensor(s). If no sensor is found, the `I2C0` task exits cleanly with zero ongoing CPU or DRAM cost.

| Sensor | I²C Address(es) | Measurements | Notes |
| --- | --- | --- | --- |
| **Bosch `BME688` / `BME680`** | `0x77`, `0x76` | Temp, Humidity, Pressure, Altitude, VOC Gas (`kΩ`), IAQ (`0–500`) | Adaptive personal room VOC baseline (`rtc_fast`-persisted), dew point, absolute humidity, 3h trend, `STORM DROP` alert |
| **Bosch `BME280`** | `0x76`, `0x77` (chip ID `0x60`) | Temp, Humidity, Pressure, Altitude | Forced-mode sampling (low self-heating), dew point, absolute humidity, comfort rating, 3h trend |
| **Bosch `BMP280`** | `0x76`, `0x77` (chip ID `0x58`) | Temp, Pressure, Altitude | Forced-mode sampling, 3h barometric trend & weather forecast |
| **Sensirion `SHT4x`** (`SHT40`/`41`/`45`) | `0x44`, `0x45` | Temp, Humidity | High-precision single-shot with Sensirion CRC-8 verification (`0x31`/`0xFF`), dew point & comfort rating |
| **Sensirion `SHT3x`** (`SHT30`/`31`/`35`) | `0x44`, `0x45` | Temp, Humidity | Single-shot high-repeatability (`0x2400`) with Sensirion CRC-8 verification, auto-distinguished from `SHT4x` |
| **Aosong `AHT20` / `AHT21`** | `0x38` | Temp, Humidity | Single-shot 20-bit temp & RH with CRC-8 verification (`0x31`/`0xFF`), dew point & comfort rating |
| **Sensirion `SCD4x`** (`SCD40`/`41`) | `0x62` | True CO₂ (`ppm`), Temp, Humidity | Periodic 5 s measurement (100 kHz I²C) with CRC-8 verification, `FRESH`/`GOOD`/`STUFFY`/`VENTILATE` ratings, and configurable `co2_alert_ppm` alerts |
| **ScioSense `ENS160`** | `0x52`, `0x53` | eCO₂ (`ppm`), TVOC (`ppb`), AQI (`1–5`) | Works **standalone** OR as a **companion** alongside any primary Temp/RH sensor (fed live Temp/RH compensation), integrates with `co2_alert_ppm` alerts |
| **ROHM `BH1750`** | `0x23`, `0x5C` | Ambient Light (`lux`) | Works **standalone** OR as a **companion** alongside any primary sensor above; drives smooth `8%..80%` lux auto-brightness when `auto_brightness` is enabled |
| **TI `INA219` / `INA226`** | `0x40`–`0x45` | Bus Voltage (`V`), Brownout `min_bus_v`, Current (`mA`), Power (`W`), `daily_mwh`, Efficiency (`KH/s/W`) | Works **standalone** OR as a **companion** (skips any `SHT4x`/`SHT3x`-claimed `0x44`/`0x45`); `min_bus_v` & `daily_mwh` persisted in `rtc_fast`; configurable `ina_shunt_mohm` (`1..5000 mΩ`, default `100 mΩ`) |

### Temperature Calibration & Self-Heating Compensation
- **Active offset (`env_temp_offset`)**: Applied when mining is active (use the Web UI **Calibrate Temp** helper to compute `actual - raw` in one click).
- **Idle offset (`env_idle_offset`)**: Applied when mining is paused (manually or during a Time-of-Use schedule pause), compensating for lower board heat.
- **Ambient thermal governor (`env_temp_limit`)**: Optional room temperature ceiling (`15–50 °C`, `0` = disabled) that automatically pauses mining with `1.5 °C` hysteresis.
- **QNH Sea-Level Pressure**: Auto-synced from Open-Meteo using your configured latitude/longitude (unless `local_only_chain` is enabled), or manually overridden via Web UI, `POST /api/env/qnh`, or CLI `set qnh <hpa>`.

---

## Optional microSD CSV Logger (`SPI3`)

Insert a **FAT32-formatted** SDHC/SDXC microSD card into the CYD slot before powering on.

- On boot, `sdlog.rs` probes `SPI3` (`CS=5`, `SCK=18`, `MISO=19`, `MOSI=23`) once. If no card is present, the task exits immediately with **0 B heap and 0% CPU overhead**.
- When a FAT32 card is detected, telemetry is appended to **`/CYDLOG.CSV`** every **60 seconds** with multi-cluster FAT32 allocation, FSInfo updates, power-loss tail-cluster recovery, and automatic 16 MiB cap/rotation:

```csv
uptime_s,utc_epoch,rate_khs,hw_khs,sw_khs,shares_ok,shares_rej,best_diff,temp_c,env_temp_c,env_hum,env_press_hpa,env_co2_ppm,env_lux,pwr_v,pwr_ma,pwr_w
```

- Card presence (`sd_present`), rows written (`sd_rows`), and file size (`sd_bytes`) are reported in `GET /api/diag`; download or truncate via `GET /api/sd/csv` and `POST /api/sd/clear` (or the Diagnostics drawer buttons).

---

## Flash Partition Layout (`4 MB`)

Defined in [partitions_ota.csv](../partitions_ota.csv):

| Name | Type | Offset | Size | Purpose |
| --- | --- | --- | --- | --- |
| `nvs` | `data/nvs` | `0x009000` | `20 KB` | Read-only legacy migration source (`nvs.net80211`, `altitemp`) |
| `otadata` | `data/ota` | `0x00E000` | `8 KB` | ESP-IDF dual-slot boot selection & automatic rollback state |
| `app0` | `app/ota_0` | `0x010000` | `1920 KB` | OTA firmware slot 0 |
| `app1` | `app/ota_1` | `0x1F0000` | `1920 KB` | OTA firmware slot 1 |
| `config` | `data/spiffs` | `0x3F0000` | `64 KB` | Ping-pong dual-sector CRC32 JSON config (`0x3F0000` / `0x3F1000`) |

- **Power-loss safety**: Config writes alternate between `0x3F0000` and `0x3F1000` with a monotonic sequence number and CRC32 footer. Core 1 is parked in IRAM (`~1 µs` via `abort_hw_mining`) for every flash erase/write.
- **Boot-loop safe mode**: 3 consecutive crashes or WDT resets with `< 15 s` uptime (tracked in `rtc_fast`) automatically boot into minimal `cyd-miner-setup` Soft-AP recovery mode.

---

## On-Device Touch & Button Controls

- **Bottom Tab Bar**: Tap `[DASH]`, `[BENCH]`, `[INFO]`, or `[ENV]` (auto-shown when an I²C sensor is detected).
- **`[DASH]`**:
  - Tap the **sparkline** to cycle window scale (`2m` / `15m` / `1h`).
  - Tap the compact **`RM` ambient pill** to jump straight to `[ENV]`.
- **`[BENCH]`**:
  - Tap the **`[MINING]` / `[PAUSED]` / `[SCHED]`** pill to toggle mining on/off.
  - Tap the **`[PRI]` / `[BKUP]`** pill (shown when a backup pool is configured) to switch active pool profile immediately.
- **`[INFO]`**:
  - Tap the **header bar** to toggle the on-screen **Hardware Diagnostics** overlay (HW loop tier, false hits, heap free/min, touch chip, I²C bus kHz/sensor, SD rows).
  - Tap the **IP address** to toggle a dynamic `http://<ip>/` QR code modal.
  - Tap **`[FLIP]`**, **`[NIGHT]`**, **`[AUTO]`**, or **`[BRIGHT -/+]`** for instant display control.
- **`[ENV]`**:
  - Tap left/right half of the body to page through the 5 sub-pages (`Overview`, `2× Temp + 24h chart`, `Barometer + 24h chart`, `Daily Extremes`, `Big Clock & Room Strip`).
  - Long-press the `[ENV]` footer tab to pin/unpin auto-cycle (`PIN` badge).
- **Double-tap / Long-press**: Long-press any non-button area to sleep the display; tap anywhere (or press `BOOT`) to wake.
- **`BOOT` Button (`GPIO0`)**:
  - Hold at power-on: force `cyd-miner-setup` Soft-AP mode.
  - Short press while running: wake screen.
  - Hold 3 seconds while running: start 2-point XPT2046 touch calibration.

---

## Dual-Core Mining Architecture

To sustain **~1.01+ MH/s** with zero bus contention or false hits:

- **SRAM0 Bank Isolation**: `nerd_sha256d_prefilter` (Core 0) is placed in **SRAM0 Bank 0**, while `cyd_hw_mine_v2*` (Core 1) lives in **SRAM0 Bank 1** (`PL_CTX` in SRAM1), avoiding Xtensa instruction-fetch stalls between cores.
- **Disjoint Nonce Space**: Core 0 and Core 1 partition the 32-bit nonce space cleanly by byte-0 parity so no hash is ever duplicated.
- **3-Tier Boot Self-Test**: Boot validates the Genesis Block against `fast (247c)` → `margin` → `wide` loops (requiring 2 consecutive passes) and runs full `sha256d` verification on every candidate before Stratum submission.
- **Self-Healing Stall Watchdog**: If Core 1 produces 0 hashes for 10 seconds while mining is active, Core 0 parks Core 1 (bounded 60 ms wait), pulses `DPORT_PERI_RST_EN` `crypto_sha_rst`, increments `hw_stalls`, and emits an optional webhook/MQTT alert.
