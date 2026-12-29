//! Pure-`no_std` async I2C environmental sensor driver (BME688 / BME680 / BME280 / BMP280 /
//! SHT4x / SHT3x / SCD4x / AHT20 / ENS160 / BH1750 / INA219 / INA226) on `GPIO22`/`GPIO27`
//! with automatic SDA/SCL swap fallback, 400 kHz Fast-Mode upgrade, Bosch datasheet calibration,
//! daily min/max extremes, 3-hour barometric trend + forecast, IAQ/VOC/CO2, dew point, altitude, and QNH sync.

use core::cell::RefCell;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use critical_section::Mutex as CsMutex;
use embassy_net::Stack;
use embassy_time::{Duration, Instant, Timer};
use esp_hal::delay::Delay;
use esp_hal::gpio::{AnyPin, DriveMode, Level, Output, OutputConfig, Pull};
use esp_hal::i2c::master::{Config as I2cConfig, I2c};
use esp_hal::peripherals::I2C0;
use esp_hal::time::Rate;
use heapless::String;
use log::{info, warn};

/// Detected environmental sensor type on the CYD I2C expansion bus (`GPIO22` / `GPIO27`).
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub enum SensorKind {
    #[default]
    None,
    Bme688,
    Bme680,
    Bme280,
    Bmp280,
    Sht4x,
    Sht3x,
    Scd4x,
    Aht20,
    Ens160,
    Bh1750,
    Ina219,
    Ina226,
}

impl SensorKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Bme688 => "BME688",
            Self::Bme680 => "BME680",
            Self::Bme280 => "BME280",
            Self::Bmp280 => "BMP280",
            Self::Sht4x => "SHT4x",
            Self::Sht3x => "SHT3x",
            Self::Scd4x => "SCD4x",
            Self::Aht20 => "AHT20",
            Self::Ens160 => "ENS160",
            Self::Bh1750 => "BH1750",
            Self::Ina219 => "INA219",
            Self::Ina226 => "INA226",
        }
    }

    pub const fn has_temp(self) -> bool {
        !matches!(
            self,
            Self::None | Self::Ens160 | Self::Bh1750 | Self::Ina219 | Self::Ina226
        )
    }

    pub const fn has_pressure(self) -> bool {
        matches!(self, Self::Bme688 | Self::Bme680 | Self::Bme280 | Self::Bmp280)
    }

    pub const fn has_humidity(self) -> bool {
        matches!(
            self,
            Self::Bme688
                | Self::Bme680
                | Self::Bme280
                | Self::Sht4x
                | Self::Sht3x
                | Self::Scd4x
                | Self::Aht20
        )
    }

    pub const fn has_gas(self) -> bool {
        matches!(self, Self::Bme688 | Self::Bme680)
    }

    pub const fn has_co2(self) -> bool {
        matches!(self, Self::Scd4x | Self::Ens160)
    }
}

/// Pure math decoder for Sensirion SHT3x (SHT30/31/35) raw 16-bit T/RH words -> `(temp_c, humidity_pct)`.
pub fn decode_sht3x(t_raw: u16, rh_raw: u16) -> (f32, f32) {
    let tc = -45.0 + 175.0 * (t_raw as f32) / 65535.0;
    let rh = (100.0 * (rh_raw as f32) / 65535.0).clamp(0.0, 100.0);
    (tc, rh)
}

/// Pure math decoder for ScioSense ENS160 `(aqi_1_to_5, tvoc_ppb, eco2_ppm)` -> `(iaq_0_to_100, tvoc_ppb, eco2_ppm)`.
pub const fn decode_ens160(aqi: u8, tvoc_ppb: u16, eco2_ppm: u16) -> (u8, u16, u16) {
    let score = match aqi & 0x07 {
        1 => 95,
        2 => 78,
        3 => 58,
        4 => 35,
        5 => 15,
        _ => 0,
    };
    (score, tvoc_ppb, eco2_ppm)
}

/// Companion or standalone INA219 / INA226 DC power monitor descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowerSensor {
    pub addr: u8,
    pub is_226: bool,
}

const INA219_CFG: u16 = 0x3DDF; // 32V bus, +/-320mV shunt, 12-bit 16-avg, continuous
const INA226_CFG: u16 = 0x4527; // 16-avg, 1.1ms bus+shunt conv, continuous

/// Pure math decoder for INA219 / INA226 bus voltage (V), current (mA), and power (W)
/// given raw big-endian register words and shunt resistance in milliohms (`shunt_mohm`, default 100).
pub fn decode_ina_power(is_226: bool, bus_raw: u16, shunt_raw: i16, shunt_mohm: u16) -> (f32, f32, f32) {
    let shunt_ohm = (shunt_mohm.clamp(1, 5000) as f32) / 1000.0;
    let (bus_v, shunt_mv) = if is_226 {
        ((bus_raw as f32) * 0.00125, (shunt_raw as f32) * 0.0025)
    } else {
        (((bus_raw >> 3) as f32) * 0.004, (shunt_raw as f32) * 0.01)
    };
    let current_ma = (shunt_mv / shunt_ohm).max(0.0);
    let power_w = (bus_v * current_ma) / 1000.0;
    (bus_v, current_ma, power_w)
}

async fn i2c_w_to(i2c: &mut I2c<'static, esp_hal::Async>, addr: u8, bytes: &[u8]) -> bool {
    matches!(
        embassy_time::with_timeout(Duration::from_millis(50), i2c.write_async(addr, bytes)).await,
        Ok(Ok(()))
    )
}

async fn i2c_r_to(i2c: &mut I2c<'static, esp_hal::Async>, addr: u8, out: &mut [u8]) -> bool {
    matches!(
        embassy_time::with_timeout(Duration::from_millis(50), i2c.read_async(addr, out)).await,
        Ok(Ok(()))
    )
}

async fn i2c_wr_to(
    i2c: &mut I2c<'static, esp_hal::Async>,
    addr: u8,
    tx: &[u8],
    rx: &mut [u8],
) -> bool {
    matches!(
        embassy_time::with_timeout(Duration::from_millis(50), i2c.write_read_async(addr, tx, rx))
            .await,
        Ok(Ok(()))
    )
}

/// Sensirion CRC-8 (`poly = 0x31`, `init = 0xFF`), shared by `SHT4x` and `SCD4x`.
pub fn sensirion_crc8(bytes: &[u8]) -> u8 {
    let mut crc = 0xFFu8;
    for &b in bytes {
        crc ^= b;
        for _ in 0..8 {
            crc = if (crc & 0x80) != 0 {
                (crc << 1) ^ 0x31
            } else {
                crc << 1
            };
        }
    }
    crc
}

/// Indoor CO2 level rating (`ppm`).
pub const fn co2_rating_desc(co2_ppm: u16) -> &'static str {
    if co2_ppm == 0 {
        "WARMING"
    } else if co2_ppm < 800 {
        "FRESH"
    } else if co2_ppm < 1200 {
        "GOOD"
    } else if co2_ppm < 1600 {
        "STUFFY"
    } else {
        "VENTILATE"
    }
}

/// Sentinel `(hour, minute)` indicating no valid NTP timestamp was recorded for an extreme.
pub const NO_HHMM: (u8, u8) = (0xFF, 0);

/// Active `I2C0` bus speed in kHz (`0` if no env sensor, `100` or `400`).
pub static ENV_I2C_KHZ: core::sync::atomic::AtomicU16 = core::sync::atomic::AtomicU16::new(0);
/// Set while an async `I2C0` transfer is in flight so `software_reset()` can wait for it to finish.
pub static ENV_I2C_BUSY: AtomicBool = AtomicBool::new(false);
/// True once boot-time I2C sensor detection has finished (guards standalone diag scans).
pub static ENV_PROBE_DONE: AtomicBool = AtomicBool::new(false);
/// True while `run_env_active_loop` owns `I2C0`; false after probe fails (mining-only boards).
pub static ENV_TASK_ACTIVE: AtomicBool = AtomicBool::new(false);
static I2C_DIAG_BUSY: AtomicBool = AtomicBool::new(false);
static I2C_SCAN_REQ: AtomicBool = AtomicBool::new(false);
static I2C_SCAN_DONE: AtomicU32 = AtomicU32::new(0);
static I2C_SCAN_CACHE: CsMutex<RefCell<([u8; 16], u8)>> = CsMutex::new(RefCell::new(([0; 16], 0)));

struct DiagScanGuard;
impl Drop for DiagScanGuard {
    fn drop(&mut self) {
        I2C_DIAG_BUSY.store(false, Ordering::Release);
    }
}

/// Return the last discovered I2C addresses (`0x08..=0x77`), up to 16 entries.
pub fn read_i2c_scan_addrs() -> ([u8; 16], u8) {
    critical_section::with(|cs| *I2C_SCAN_CACHE.borrow(cs).borrow())
}

fn store_i2c_scan_addrs(addrs: &[u8; 16], len: u8) {
    critical_section::with(|cs| {
        *I2C_SCAN_CACHE.borrow(cs).borrow_mut() = (*addrs, len);
    });
}

async fn scan_i2c_bus(i2c: &mut I2c<'static, esp_hal::Async>) -> ([u8; 16], u8) {
    let mut found = [0u8; 16];
    let mut len = 0u8;
    let mut rx = [0u8; 1];
    for addr in 0x08u8..=0x77u8 {
        let _busy = I2cBusyGuard::enter();
        if matches!(
            embassy_time::with_timeout(Duration::from_millis(25), i2c.read_async(addr, &mut rx)).await,
            Ok(Ok(()))
        ) && (len as usize) < found.len()
        {
            found[len as usize] = addr;
            len += 1;
        }
    }
    store_i2c_scan_addrs(&found, len);
    (found, len)
}

/// Trigger an on-demand I2C scan (`0x08..=0x77`). Delegates to `env_task` when active,
/// or performs a brief CAS-guarded standalone scan on `GPIO22`/`GPIO27` on mining-only boards.
pub async fn run_i2c_diag_scan() -> ([u8; 16], u8) {
    if !ENV_PROBE_DONE.load(Ordering::Acquire) {
        return read_i2c_scan_addrs();
    }
    if I2C_DIAG_BUSY
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return read_i2c_scan_addrs();
    }
    let _diag_guard = DiagScanGuard;
    if ENV_TASK_ACTIVE.load(Ordering::Acquire) {
        let prev = I2C_SCAN_DONE.load(Ordering::Acquire);
        I2C_SCAN_REQ.store(true, Ordering::Release);
        for _ in 0..40 {
            if I2C_SCAN_DONE.load(Ordering::Acquire) != prev {
                break;
            }
            Timer::after(Duration::from_millis(100)).await;
        }
        I2C_SCAN_REQ.store(false, Ordering::Release);
        read_i2c_scan_addrs()
    } else if !ENV_I2C_BUSY.load(Ordering::Acquire) {
        let cfg_i2c = I2cConfig::default().with_frequency(Rate::from_khz(100));
        let mut bus = I2c::new(unsafe { I2C0::steal() }, cfg_i2c)
            .expect("I2C0 diag scan")
            .with_sda(unsafe { esp_hal::peripherals::GPIO22::steal() })
            .with_scl(unsafe { esp_hal::peripherals::GPIO27::steal() })
            .into_async();
        let res = scan_i2c_bus(&mut bus).await;
        if res.1 == 0 {
            drop(bus);
            let mut bus2 = I2c::new(unsafe { I2C0::steal() }, cfg_i2c)
                .expect("I2C0 diag swap scan")
                .with_sda(unsafe { esp_hal::peripherals::GPIO27::steal() })
                .with_scl(unsafe { esp_hal::peripherals::GPIO22::steal() })
                .into_async();
            scan_i2c_bus(&mut bus2).await
        } else {
            res
        }
    } else {
        read_i2c_scan_addrs()
    }
}

struct I2cBusyGuard;
impl I2cBusyGuard {
    fn enter() -> Self {
        ENV_I2C_BUSY.store(true, Ordering::Release);
        Self
    }
}
impl Drop for I2cBusyGuard {
    fn drop(&mut self) {
        ENV_I2C_BUSY.store(false, Ordering::Release);
    }
}

/// Live environmental telemetry snapshot shared across CYD UI, HTTP/SSE, Prometheus, and MQTT HA.
#[derive(Clone, Copy)]
pub struct EnvSnapshot {
    pub connected: bool,
    pub sensor: SensorKind,
    pub i2c_addr: u8,
    pub sda_pin: u8,
    pub scl_pin: u8,
    pub raw_temp_c: f32,
    pub temp_c: f32,
    pub humidity_pct: f32,
    pub pressure_hpa: f32,
    pub altitude_m: f32,
    pub qnh_hpa: f32,
    pub gas_kohm: f32,
    pub voc_baseline_kohm: f32,
    pub iaq_score: u8,
    pub co2_ppm: u16,
    pub has_tvoc: bool,
    pub tvoc_ppb: u16,
    pub has_lux: bool,
    pub lux: f32,
    pub has_power: bool,
    pub power_is_226: bool,
    pub power_addr: u8,
    pub bus_v: f32,
    pub min_bus_v: f32,
    pub current_ma: f32,
    pub power_w: f32,
    pub daily_mwh: f32,
    pub bus_khz: u16,
    pub dew_point_c: f32,
    pub abs_humidity_gm3: f32,
    pub pressure_delta_3h: f32,
    pub storm_alert: bool,
    pub min_temp_c: f32,
    pub max_temp_c: f32,
    pub min_temp_hhmm: (u8, u8),
    pub max_temp_hhmm: (u8, u8),
    pub min_press_hpa: f32,
    pub max_press_hpa: f32,
    pub min_press_hhmm: (u8, u8),
    pub max_press_hhmm: (u8, u8),
    pub min_hum_pct: f32,
    pub max_hum_pct: f32,
    pub min_hum_hhmm: (u8, u8),
    pub max_hum_hhmm: (u8, u8),
    pub extremes_valid: bool,
    pub qnh_synced: bool,
    pub sample_count: u32,
}

impl EnvSnapshot {
    pub const fn new() -> Self {
        Self {
            connected: false,
            sensor: SensorKind::None,
            i2c_addr: 0,
            sda_pin: 22,
            scl_pin: 27,
            raw_temp_c: 0.0,
            temp_c: 0.0,
            humidity_pct: 0.0,
            pressure_hpa: 0.0,
            altitude_m: 0.0,
            qnh_hpa: 1013.25,
            gas_kohm: 0.0,
            voc_baseline_kohm: 0.0,
            iaq_score: 0,
            co2_ppm: 0,
            has_tvoc: false,
            tvoc_ppb: 0,
            has_lux: false,
            lux: 0.0,
            has_power: false,
            power_is_226: false,
            power_addr: 0,
            bus_v: 0.0,
            min_bus_v: 0.0,
            current_ma: 0.0,
            power_w: 0.0,
            daily_mwh: 0.0,
            bus_khz: 0,
            dew_point_c: 0.0,
            abs_humidity_gm3: 0.0,
            pressure_delta_3h: 0.0,
            storm_alert: false,
            min_temp_c: 999.0,
            max_temp_c: -999.0,
            min_temp_hhmm: NO_HHMM,
            max_temp_hhmm: NO_HHMM,
            min_press_hpa: 9999.0,
            max_press_hpa: 0.0,
            min_press_hhmm: NO_HHMM,
            max_press_hhmm: NO_HHMM,
            min_hum_pct: 100.0,
            max_hum_pct: 0.0,
            min_hum_hhmm: NO_HHMM,
            max_hum_hhmm: NO_HHMM,
            extremes_valid: false,
            qnh_synced: false,
            sample_count: 0,
        }
    }
    pub const fn has_co2_reading(&self) -> bool {
        self.sensor.has_co2() || self.has_tvoc
    }
}

impl Default for EnvSnapshot {
    fn default() -> Self {
        Self::new()
    }
}

/// 3-hour barometric pressure ring (36 × 5 min) + 24-hour temp/pressure sparkline rings (48 × 30 min).
#[derive(Clone, Copy)]
pub struct EnvHistory {
    pub press_5m: [u16; 36],  // hPa * 10 (e.g. 10132 = 1013.2 hPa)
    pub press_count: u8,
    pub press_idx: u8,
    pub temp_24h: [i16; 48],  // degC * 10 (e.g. 212 = 21.2 C)
    pub press_24h: [u16; 48], // hPa * 10
    pub spark_count: u8,
    pub spark_idx: u8,
}

impl EnvHistory {
    pub const fn new() -> Self {
        Self {
            press_5m: [0; 36],
            press_count: 0,
            press_idx: 0,
            temp_24h: [0; 48],
            press_24h: [0; 48],
            spark_count: 0,
            spark_idx: 0,
        }
    }
}

impl Default for EnvHistory {
    fn default() -> Self {
        Self::new()
    }
}

// --- Compact hardware-f32 transcendental helpers (no external libm crate) ---

#[inline]
fn ln_f32(x: f32) -> f32 {
    if !x.is_finite() || x <= 0.0 {
        return 0.0;
    }
    let bits = x.to_bits();
    let mut exp = ((bits >> 23) as i32) - 127;
    let mut m = f32::from_bits((bits & 0x007F_FFFF) | 0x3F80_0000);
    if m > core::f32::consts::SQRT_2 {
        m *= 0.5;
        exp += 1;
    }
    let u = (m - 1.0) / (m + 1.0);
    let u2 = u * u;
    let ln_m = 2.0 * u * (1.0 + u2 * (1.0 / 3.0 + u2 * (0.2 + u2 * (1.0 / 7.0 + u2 / 9.0))));
    (exp as f32) * core::f32::consts::LN_2 + ln_m
}

#[inline]
fn exp_f32(x: f32) -> f32 {
    if !x.is_finite() {
        return 1.0;
    }
    let x = x.clamp(-80.0, 80.0);
    let kf = x * core::f32::consts::LOG2_E;
    let k = if kf >= 0.0 { (kf + 0.5) as i32 } else { (kf - 0.5) as i32 };
    let r = x - (k as f32) * core::f32::consts::LN_2;
    let er = 1.0
        + r * (1.0
            + r * (0.5 + r * (1.0 / 6.0 + r * (1.0 / 24.0 + r * (1.0 / 120.0 + r / 720.0)))));
    let scale = f32::from_bits(((k + 127).clamp(1, 254) as u32) << 23);
    er * scale
}

#[inline]
pub fn calculate_altitude_m(pressure_hpa: f32, qnh_hpa: f32) -> f32 {
    if pressure_hpa <= 300.0 || qnh_hpa <= 800.0 {
        return 0.0;
    }
    let ratio = (pressure_hpa / qnh_hpa).clamp(0.1, 2.0);
    44_330.0 * (1.0 - exp_f32(0.1903 * ln_f32(ratio)))
}

#[inline]
pub fn calculate_dew_point(temp_c: f32, humidity_pct: f32) -> f32 {
    if humidity_pct <= 0.5 || humidity_pct > 100.0 {
        return 0.0;
    }
    const A: f32 = 17.27;
    const B: f32 = 237.7;
    let alpha = ((A * temp_c) / (B + temp_c)) + ln_f32(humidity_pct / 100.0);
    (B * alpha) / (A - alpha)
}

/// Absolute humidity in grams of water vapor per cubic meter (`g/m³`).
#[inline]
pub fn calculate_abs_humidity_gm3(temp_c: f32, humidity_pct: f32) -> f32 {
    if !temp_c.is_finite() || !humidity_pct.is_finite() || humidity_pct <= 0.0 {
        return 0.0;
    }
    let rh = humidity_pct.clamp(0.0, 100.0);
    let es = 6.112 * exp_f32((17.67 * temp_c) / (temp_c + 243.5));
    (es * rh * 2.1674) / (273.15 + temp_c)
}

/// Room comfort / condensation & mold risk classification.
pub const fn comfort_desc(temp_c: f32, humidity_pct: f32, dew_point_c: f32) -> &'static str {
    if humidity_pct >= 70.0 || (humidity_pct >= 65.0 && temp_c - dew_point_c < 3.0) {
        "MOLD RISK"
    } else if humidity_pct >= 60.0 {
        "HUMID"
    } else if humidity_pct <= 30.0 {
        "DRY"
    } else {
        "COMFY"
    }
}

pub fn air_quality_score_adaptive(gas_kohm: f32, voc_baseline_kohm: f32, humidity_pct: f32) -> u8 {
    if gas_kohm <= 0.1 {
        return 0;
    }
    let base = if voc_baseline_kohm >= 10.0 {
        voc_baseline_kohm
    } else {
        80.0
    };
    let ratio = (gas_kohm / base).clamp(0.05, 1.15);
    let gas_score = (ratio * 88.0 + 10.0).clamp(5.0, 100.0);
    let hum_score = if humidity_pct < 40.0 {
        100.0 - (40.0 - humidity_pct) * 1.5
    } else if humidity_pct > 60.0 {
        100.0 - (humidity_pct - 60.0) * 1.5
    } else {
        100.0
    }
    .clamp(0.0, 100.0);
    (gas_score * 0.75 + hum_score * 0.25 + 0.5).clamp(0.0, 100.0) as u8
}

pub const fn iaq_rating_desc(gas_kohm: f32, iaq_score: u8) -> &'static str {
    if gas_kohm <= 0.1 {
        "WARMING"
    } else if iaq_score >= 85 {
        "EXCELLENT"
    } else if iaq_score >= 70 {
        "GOOD"
    } else if iaq_score >= 50 {
        "MODERATE"
    } else if iaq_score >= 30 {
        "POOR"
    } else {
        "VERY POOR"
    }
}

pub const fn pressure_tendency_desc(delta_hpa: f32) -> &'static str {
    if delta_hpa >= 1.5 {
        "RISING FAST"
    } else if delta_hpa >= 0.5 {
        "RISING"
    } else if delta_hpa <= -1.5 {
        "FALLING FAST"
    } else if delta_hpa <= -0.5 {
        "FALLING"
    } else {
        "STEADY"
    }
}

pub const fn weather_forecast_desc(pressure_hpa: f32, delta_hpa: f32) -> &'static str {
    if pressure_hpa >= 1022.0 {
        if delta_hpa >= 0.5 {
            "VERY DRY / SUNNY"
        } else if delta_hpa <= -0.5 {
            "FAIR / DRY"
        } else {
            "SETTLED FAIR"
        }
    } else if pressure_hpa >= 1013.0 {
        if delta_hpa >= 0.5 {
            "IMPROVING"
        } else if delta_hpa <= -0.5 {
            "CHANGE / CLOUDS"
        } else {
            "FAIR / STABLE"
        }
    } else if pressure_hpa >= 1000.0 {
        if delta_hpa >= 0.5 {
            "CLEARING"
        } else if delta_hpa <= -0.5 {
            "RAIN / WINDY"
        } else {
            "UNSETTLED"
        }
    } else if delta_hpa <= -0.5 {
        "STORM WARNING"
    } else {
        "RAIN / LOW PRES"
    }
}

pub fn write_env_json(out: &mut dyn Write, e: &EnvSnapshot) {
    let comfort = if e.sensor.has_humidity() {
        comfort_desc(e.temp_c, e.humidity_pct, e.dew_point_c)
    } else {
        "N/A"
    };
    let co2_desc = if e.has_co2_reading() {
        co2_rating_desc(e.co2_ppm)
    } else {
        "N/A"
    };
    let iaq_desc = if e.sensor.has_gas() {
        iaq_rating_desc(e.gas_kohm, e.iaq_score)
    } else if e.has_tvoc {
        if e.iaq_score == 0 {
            "WARMING"
        } else {
            iaq_rating_desc(100.0, e.iaq_score)
        }
    } else {
        "N/A"
    };
    let _ = write!(
        out,
        "{{\"connected\":{},\"sensor\":\"{}\",\"addr\":{},\"sda\":{},\"scl\":{},\"temp_c\":{:.2},\"raw_temp_c\":{:.2},\"humidity\":{:.1},\"abs_hum_gm3\":{:.1},\"comfort\":\"{}\",\"co2_ppm\":{},\"co2_desc\":\"{}\",\"has_tvoc\":{},\"tvoc_ppb\":{},\"has_lux\":{},\"lux\":{:.1},\"has_power\":{},\"power_chip\":\"{}\",\"bus_v\":{:.2},\"current_ma\":{:.1},\"power_w\":{:.2},\"pressure_hpa\":{:.2},\"altitude_m\":{:.1},\"qnh_hpa\":{:.2},\"sealevel_hpa\":{:.2},\"qnh_synced\":{},\"gas_kohm\":{:.1},\"voc_baseline_kohm\":{:.1},\"iaq\":{},\"iaq_desc\":\"{}\",\"dew_point_c\":{:.1},\"trend_3h\":{:.2},\"tendency\":\"{}\",\"forecast\":\"{}\",\"storm_alert\":{},\"extremes\":{},\"min_temp_c\":{:.1},\"max_temp_c\":{:.1},\"min_press_hpa\":{:.1},\"max_press_hpa\":{:.1},\"min_hum\":{:.1},\"max_hum\":{:.1}}}",
        e.connected,
        e.sensor.as_str(),
        e.i2c_addr,
        e.sda_pin,
        e.scl_pin,
        e.temp_c,
        e.raw_temp_c,
        e.humidity_pct,
        e.abs_humidity_gm3,
        comfort,
        e.co2_ppm,
        co2_desc,
        e.has_tvoc,
        e.tvoc_ppb,
        e.has_lux,
        e.lux,
        e.has_power,
        if !e.has_power {
            "none"
        } else if e.power_is_226 {
            "INA226"
        } else {
            "INA219"
        },
        e.bus_v,
        e.current_ma,
        e.power_w,
        e.pressure_hpa,
        e.altitude_m,
        e.qnh_hpa,
        e.qnh_hpa,
        e.qnh_synced,
        e.gas_kohm,
        e.voc_baseline_kohm,
        e.iaq_score,
        iaq_desc,
        e.dew_point_c,
        e.pressure_delta_3h,
        pressure_tendency_desc(e.pressure_delta_3h),
        weather_forecast_desc(e.pressure_hpa, e.pressure_delta_3h),
        e.storm_alert,
        e.extremes_valid,
        if e.extremes_valid && e.sensor.has_temp() { e.min_temp_c } else { 0.0 },
        if e.extremes_valid && e.sensor.has_temp() { e.max_temp_c } else { 0.0 },
        if e.extremes_valid && e.sensor.has_pressure() && e.max_press_hpa >= e.min_press_hpa { e.min_press_hpa } else { 0.0 },
        if e.extremes_valid && e.sensor.has_pressure() && e.max_press_hpa >= e.min_press_hpa { e.max_press_hpa } else { 0.0 },
        if e.extremes_valid && e.sensor.has_humidity() { e.min_hum_pct } else { 0.0 },
        if e.extremes_valid && e.sensor.has_humidity() { e.max_hum_pct } else { 0.0 },
    );
}

/// Format 24-hour (48 × 30 min) temperature & barometric pressure history in chronological order.
pub fn write_env_history_json(out: &mut dyn Write, h: &EnvHistory) {
    let cnt = (h.spark_count as usize).min(48);
    let start = if cnt < 48 { 0 } else { (h.spark_idx as usize) % 48 };
    let _ = write!(out, "{{\"interval_mins\":30,\"count\":{},\"temp_c\":[", cnt);
    for i in 0..cnt {
        if i > 0 {
            let _ = out.write_char(',');
        }
        let v = h.temp_24h[(start + i) % 48] as f32 / 10.0;
        let _ = write!(out, "{:.1}", v);
    }
    let _ = out.write_str("],\"press_hpa\":[");
    for i in 0..cnt {
        if i > 0 {
            let _ = out.write_char(',');
        }
        let v = h.press_24h[(start + i) % 48] as f32 / 10.0;
        let _ = write!(out, "{:.1}", v);
    }
    let _ = out.write_str("]}");
}

// --- Bosch BME688 / BME680 exact calibration & compensation ---

#[derive(Clone, Copy, Default)]
struct Bme68xCalib {
    par_t1: u16,
    par_t2: i16,
    par_t3: i8,
    par_p1: u16,
    par_p2: i16,
    par_p3: i8,
    par_p4: i16,
    par_p5: i16,
    par_p6: i8,
    par_p7: i8,
    par_p8: i16,
    par_p9: i16,
    par_p10: u8,
    par_h1: u16,
    par_h2: u16,
    par_h3: i8,
    par_h4: i8,
    par_h5: i8,
    par_h6: u8,
    par_h7: i8,
    par_gh1: i8,
    par_gh2: i16,
    par_gh3: i8,
    res_heat_range: u8,
    res_heat_val: i8,
    range_sw_err: i8,
    t_fine: f32,
}

impl Bme68xCalib {
    fn from_bytes(c: &[u8; 42]) -> Self {
        let u16_le = |lo: usize, hi: usize| u16::from_le_bytes([c[lo], c[hi]]);
        let i16_le = |lo: usize, hi: usize| i16::from_le_bytes([c[lo], c[hi]]);
        Self {
            par_t1: u16_le(31, 32),
            par_t2: i16_le(0, 1),
            par_t3: c[2] as i8,
            par_p1: u16_le(4, 5),
            par_p2: i16_le(6, 7),
            par_p3: c[8] as i8,
            par_p4: i16_le(10, 11),
            par_p5: i16_le(12, 13),
            par_p6: c[15] as i8,
            par_p7: c[14] as i8,
            par_p8: i16_le(18, 19),
            par_p9: i16_le(20, 21),
            par_p10: c[22],
            par_h1: ((c[25] as u16) << 4) | ((c[24] & 0x0F) as u16),
            par_h2: ((c[23] as u16) << 4) | ((c[24] >> 4) as u16),
            par_h3: c[26] as i8,
            par_h4: c[27] as i8,
            par_h5: c[28] as i8,
            par_h6: c[29],
            par_h7: c[30] as i8,
            par_gh1: c[35] as i8,
            par_gh2: i16_le(33, 34),
            par_gh3: c[36] as i8,
            res_heat_range: (c[39] & 0x30) >> 4,
            res_heat_val: c[37] as i8,
            range_sw_err: ((c[41] & 0xF0) as i8) >> 4,
            t_fine: 0.0,
        }
    }

    fn calc_temp(&mut self, temp_adc: u32) -> f32 {
        let ta = temp_adc as f32;
        let t1 = self.par_t1 as f32;
        let var1 = ((ta / 16384.0) - (t1 / 1024.0)) * (self.par_t2 as f32);
        let d = (ta / 131072.0) - (t1 / 8192.0);
        let var2 = d * d * ((self.par_t3 as f32) * 16.0);
        self.t_fine = var1 + var2;
        self.t_fine / 5120.0
    }

    fn calc_pressure_hpa(&self, pres_adc: u32) -> f32 {
        let mut var1 = (self.t_fine / 2.0) - 64000.0;
        let mut var2 = var1 * var1 * ((self.par_p6 as f32) / 131072.0);
        var2 += var1 * (self.par_p5 as f32) * 2.0;
        var2 = (var2 / 4.0) + ((self.par_p4 as f32) * 65536.0);
        var1 = (((self.par_p3 as f32) * var1 * var1 / 16384.0) + ((self.par_p2 as f32) * var1))
            / 524288.0;
        var1 = (1.0 + (var1 / 32768.0)) * (self.par_p1 as f32);
        if (var1 as i32) == 0 {
            return 0.0;
        }
        let mut p = ((1048576.0 - (pres_adc as f32)) - (var2 / 4096.0)) * 6250.0 / var1;
        let v1 = (self.par_p9 as f32) * p * p / 2_147_483_648.0;
        let v2 = p * ((self.par_p8 as f32) / 32768.0);
        let p256 = p / 256.0;
        let v3 = p256 * p256 * p256 * ((self.par_p10 as f32) / 131072.0);
        p += (v1 + v2 + v3 + ((self.par_p7 as f32) * 128.0)) / 16.0;
        p / 100.0
    }

    fn calc_humidity(&self, hum_adc: u16) -> f32 {
        let tc = self.t_fine / 5120.0;
        let var1 = (hum_adc as f32) - ((self.par_h1 as f32) * 16.0 + ((self.par_h3 as f32) / 2.0) * tc);
        let var2 = var1
            * ((self.par_h2 as f32) / 262144.0)
            * (1.0
                + ((self.par_h4 as f32) / 16384.0) * tc
                + ((self.par_h5 as f32) / 1_048_576.0) * tc * tc);
        let var3 = (self.par_h6 as f32) / 16384.0;
        let var4 = (self.par_h7 as f32) / 2_097_152.0;
        (var2 + (var3 + var4 * tc) * var2 * var2).clamp(0.0, 100.0)
    }

    fn calc_gas_high_kohm(gas_adc: u16, gas_range: u8) -> f32 {
        let var1 = 262_144u32 >> (gas_range & 0x0F);
        let var2 = 4096i32 + ((gas_adc as i32) - 512) * 3;
        if var2 <= 0 {
            return 0.0;
        }
        (1000.0 * (var1 as f32)) / (var2 as f32)
    }

    fn calc_gas_low_kohm(&self, gas_adc: u16, gas_range: u8) -> f32 {
        const K1: [f32; 16] = [
            0.0, 0.0, 0.0, 0.0, 0.0, -1.0, 0.0, -0.8, 0.0, 0.0, -0.2, -0.5, 0.0, -1.0, 0.0, 0.0,
        ];
        const K2: [f32; 16] = [
            0.0, 0.0, 0.0, 0.0, 0.1, 0.7, 0.0, -0.8, -0.1, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0,
        ];
        let r = (gas_range & 0x0F) as usize;
        let var1 = 1340.0 + 5.0 * (self.range_sw_err as f32);
        let var2 = var1 * (1.0 + K1[r] / 100.0);
        let var3 = 1.0 + K2[r] / 100.0;
        let denom = var3 * 0.000_000_125 * ((1u32 << r) as f32) * ((((gas_adc as f32) - 512.0) / var2) + 1.0);
        if !denom.is_finite() || denom <= 1e-12 {
            0.0
        } else {
            ((1.0 / denom) / 1000.0).min(99_999.9)
        }
    }

    fn calc_res_heat(&self, target_temp_c: u16, amb_temp_c: f32) -> u8 {
        let t = (target_temp_c.min(400)) as f32;
        let var1 = (self.par_gh1 as f32) / 16.0 + 49.0;
        let var2 = ((self.par_gh2 as f32) / 32768.0) * 0.0005 + 0.00235;
        let var3 = (self.par_gh3 as f32) / 1024.0;
        let var4 = var1 * (1.0 + var2 * t);
        let var5 = var4 + var3 * amb_temp_c;
        let rh = 3.4
            * ((var5
                * (4.0 / (4.0 + (self.res_heat_range as f32)))
                * (1.0 / (1.0 + (self.res_heat_val as f32) * 0.002)))
                - 25.0);
        rh.clamp(0.0, 255.0) as u8
    }

    fn calc_gas_wait(mut dur_ms: u16) -> u8 {
        if dur_ms >= 0xFC0 {
            return 0xFF;
        }
        let mut factor = 0u8;
        while dur_ms > 0x3F {
            dur_ms /= 4;
            factor += 1;
        }
        (dur_ms as u8) + factor * 64
    }
}

// --- Bosch BME280 / BMP280 exact calibration & compensation ---

#[derive(Clone, Copy, Default)]
struct Bmp280Calib {
    t1: u16,
    t2: i16,
    t3: i16,
    p1: u16,
    p2: i16,
    p3: i16,
    p4: i16,
    p5: i16,
    p6: i16,
    p7: i16,
    p8: i16,
    p9: i16,
    t_fine: f32,
}

#[derive(Clone, Copy, Default)]
struct Bme280HumCalib {
    h1: u8,
    h2: i16,
    h3: u8,
    h4: i16,
    h5: i16,
    h6: i8,
}

impl Bme280HumCalib {
    /// Parse `dig_H1` (reg `0xA1`) and `dig_H2..dig_H6` (regs `0xE1..=0xE7`) per Bosch BST-BME280-DS002 Table 16.
    fn from_bytes(h1: u8, e: &[u8; 7]) -> Self {
        Self {
            h1,
            h2: i16::from_le_bytes([e[0], e[1]]),
            h3: e[2],
            h4: (((e[3] as i8) as i16) << 4) | ((e[4] & 0x0F) as i16),
            h5: (((e[5] as i8) as i16) << 4) | ((e[4] >> 4) as i16),
            h6: e[6] as i8,
        }
    }

    /// Bosch BST-BME280-DS002 §8.2 humidity compensation using `t_fine` from `Bmp280Calib::calc_temp`.
    fn calc_humidity(&self, adc_h: u16, t_fine: f32) -> f32 {
        let vh = t_fine - 76_800.0;
        let v = ((adc_h as f32) - ((self.h4 as f32) * 64.0 + (self.h5 as f32) / 16_384.0 * vh))
            * ((self.h2 as f32) / 65_536.0
                * (1.0
                    + (self.h6 as f32) / 67_108_864.0
                        * vh
                        * (1.0 + (self.h3 as f32) / 67_108_864.0 * vh)));
        let rh = v * (1.0 - (self.h1 as f32) * v / 524_288.0);
        if rh.is_finite() { rh.clamp(0.0, 100.0) } else { 0.0 }
    }
}

impl Bmp280Calib {
    fn from_bytes(b: &[u8; 24]) -> Self {
        let u16_le = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
        let i16_le = |i: usize| i16::from_le_bytes([b[i], b[i + 1]]);
        Self {
            t1: u16_le(0),
            t2: i16_le(2),
            t3: i16_le(4),
            p1: u16_le(6),
            p2: i16_le(8),
            p3: i16_le(10),
            p4: i16_le(12),
            p5: i16_le(14),
            p6: i16_le(16),
            p7: i16_le(18),
            p8: i16_le(20),
            p9: i16_le(22),
            t_fine: 0.0,
        }
    }

    fn calc_temp(&mut self, adc_t: i32) -> f32 {
        let var1 = ((adc_t as f32) / 16384.0 - (self.t1 as f32) / 1024.0) * (self.t2 as f32);
        let d = (adc_t as f32) / 131072.0 - (self.t1 as f32) / 8192.0;
        let var2 = d * d * (self.t3 as f32);
        self.t_fine = var1 + var2;
        self.t_fine / 5120.0
    }

    fn calc_pressure_hpa(&self, adc_p: i32) -> f32 {
        let mut var1 = self.t_fine / 2.0 - 64000.0;
        let mut var2 = var1 * var1 * (self.p6 as f32) / 32768.0;
        var2 += var1 * (self.p5 as f32) * 2.0;
        var2 = (var2 / 4.0) + ((self.p4 as f32) * 65536.0);
        var1 = ((self.p3 as f32) * var1 * var1 / 524288.0 + (self.p2 as f32) * var1) / 524288.0;
        var1 = (1.0 + var1 / 32768.0) * (self.p1 as f32);
        if var1 == 0.0 {
            return 0.0;
        }
        let mut p = 1_048_576.0 - (adc_p as f32);
        p = (p - (var2 / 4096.0)) * 6250.0 / var1;
        let v1 = (self.p9 as f32) * p * p / 2_147_483_648.0;
        let v2 = p * (self.p8 as f32) / 32768.0;
        p += (v1 + v2 + (self.p7 as f32)) / 16.0;
        p / 100.0
    }
}

enum ActiveSensor {
    Bme68x {
        addr: u8,
        kind: SensorKind,
        calib: Bme68xCalib,
    },
    Bmx280 {
        addr: u8,
        calib: Bmp280Calib,
        hum: Option<Bme280HumCalib>,
    },
    Scd4x {
        addr: u8,
        last_co2: u16,
        last_temp: f32,
        last_hum: f32,
        has_sample: bool,
    },
    Sht4x {
        addr: u8,
    },
    Sht3x {
        addr: u8,
    },
    Aht20 {
        addr: u8,
    },
    Ens160Only {
        addr: u8,
    },
    Bh1750Only {
        addr: u8,
    },
    InaOnly(PowerSensor),
}

impl ActiveSensor {
    fn kind_and_addr(&self) -> (SensorKind, u8) {
        match self {
            Self::Bme68x { addr, kind, .. } => (*kind, *addr),
            Self::Bmx280 { addr, hum, .. } => (
                if hum.is_some() { SensorKind::Bme280 } else { SensorKind::Bmp280 },
                *addr,
            ),
            Self::Scd4x { addr, .. } => (SensorKind::Scd4x, *addr),
            Self::Sht4x { addr } => (SensorKind::Sht4x, *addr),
            Self::Sht3x { addr } => (SensorKind::Sht3x, *addr),
            Self::Aht20 { addr } => (SensorKind::Aht20, *addr),
            Self::Ens160Only { addr } => (SensorKind::Ens160, *addr),
            Self::Bh1750Only { addr } => (SensorKind::Bh1750, *addr),
            Self::InaOnly(p) => (
                if p.is_226 { SensorKind::Ina226 } else { SensorKind::Ina219 },
                p.addr,
            ),
        }
    }
}

async fn probe_ens160(i2c: &mut I2c<'static, esp_hal::Async>) -> Option<u8> {
    for addr in [0x52u8, 0x53u8] {
        let mut pid = [0u8; 2];
        if i2c_wr_to(i2c, addr, &[0x00], &mut pid).await && u16::from_le_bytes(pid) == 0x0160 {
            let _ = i2c_w_to(i2c, addr, &[0x10, 0x02]).await; // OPMODE = Standard (2)
            return Some(addr);
        }
    }
    None
}

async fn read_ens160_sample(
    i2c: &mut I2c<'static, esp_hal::Async>,
    addr: u8,
    comp_trh: Option<(f32, f32)>,
) -> Option<(u8, u16, u16)> {
    if let Some((tc, rh)) = comp_trh {
        let t_in = (((tc + 273.15).clamp(220.0, 360.0)) * 64.0) as u16;
        let rh_in = (rh.clamp(0.0, 100.0) * 512.0) as u16;
        let tb = t_in.to_le_bytes();
        let rb = rh_in.to_le_bytes();
        let _busy = I2cBusyGuard::enter();
        let _ = i2c_w_to(i2c, addr, &[0x13, tb[0], tb[1], rb[0], rb[1]]).await;
    }
    let mut d = [0u8; 6];
    let ok = {
        let _busy = I2cBusyGuard::enter();
        i2c_wr_to(i2c, addr, &[0x20], &mut d).await
    };
    if !ok {
        return None;
    }
    // `DEVICE_STATUS` (0x20) bits [3:2]: 0=Normal, 1=WarmUp (3m), 2=InitialStartUp (1h), 3=Invalid.
    let validity = (d[0] >> 2) & 0x03;
    if validity == 3 {
        return None;
    }
    if validity == 1 || validity == 2 {
        return Some((0, 0, 0));
    }
    let tvoc = u16::from_le_bytes([d[2], d[3]]);
    let eco2 = u16::from_le_bytes([d[4], d[5]]);
    Some(decode_ens160(d[1], tvoc, eco2))
}

async fn probe_bh1750(i2c: &mut I2c<'static, esp_hal::Async>) -> Option<u8> {
    for addr in [0x23u8, 0x5Cu8] {
        // Power On (0x01) + Continuous H-Res Mode (0x10, 1 lx resolution, 120 ms integration)
        if i2c_w_to(i2c, addr, &[0x01]).await && i2c_w_to(i2c, addr, &[0x10]).await {
            return Some(addr);
        }
    }
    None
}

async fn probe_power_sensor(
    i2c: &mut I2c<'static, esp_hal::Async>,
    skip_addr: Option<u8>,
) -> Option<PowerSensor> {
    for addr in 0x40u8..=0x45u8 {
        if skip_addr == Some(addr) {
            continue;
        }
        // Check INA226 first (unambiguous TI Manufacturer ID 0x5449 at 0xFE & Die ID 0x226x at 0xFF)
        let mut mid = [0u8; 2];
        let mut did = [0u8; 2];
        if i2c_wr_to(i2c, addr, &[0xFE], &mut mid).await
            && i2c_wr_to(i2c, addr, &[0xFF], &mut did).await
            && u16::from_be_bytes(mid) == 0x5449
            && (u16::from_be_bytes(did) & 0xFFF0) == 0x2260
        {
            let cb = INA226_CFG.to_be_bytes();
            let _ = i2c_w_to(i2c, addr, &[0x00, cb[0], cb[1]]).await;
            return Some(PowerSensor { addr, is_226: true });
        }
        // Check INA219: config reg 0x00 POR default is 0x399F (or our INA219_CFG after soft-reset)
        let mut cfg = [0u8; 2];
        let mut bus = [0u8; 2];
        if i2c_wr_to(i2c, addr, &[0x00], &mut cfg).await
            && i2c_wr_to(i2c, addr, &[0x02], &mut bus).await
        {
            let cv = u16::from_be_bytes(cfg);
            let bv = u16::from_be_bytes(bus);
            if (cv == 0x399F || cv == INA219_CFG) && bv != 0xFFFF {
                if cv != INA219_CFG {
                    let cb = INA219_CFG.to_be_bytes();
                    let _ = i2c_w_to(i2c, addr, &[0x00, cb[0], cb[1]]).await;
                }
                return Some(PowerSensor { addr, is_226: false });
            }
        }
    }
    None
}

async fn read_power_sample(
    i2c: &mut I2c<'static, esp_hal::Async>,
    p: PowerSensor,
    shunt_mohm: u16,
) -> Option<(f32, f32, f32)> {
    let mut bbuf = [0u8; 2];
    let mut sbuf = [0u8; 2];
    let ok = {
        let _busy = I2cBusyGuard::enter();
        i2c_wr_to(i2c, p.addr, &[0x02], &mut bbuf).await
            && i2c_wr_to(i2c, p.addr, &[0x01], &mut sbuf).await
    };
    if !ok {
        return None;
    }
    let bus_raw = u16::from_be_bytes(bbuf);
    let shunt_raw = i16::from_be_bytes(sbuf);
    Some(decode_ina_power(p.is_226, bus_raw, shunt_raw, shunt_mohm))
}

struct ProbeResult {
    sensor: ActiveSensor,
    lux_addr: Option<u8>,
    ens_addr: Option<u8>,
    power_dev: Option<PowerSensor>,
}

async fn probe_bus(i2c: &mut I2c<'static, esp_hal::Async>) -> Option<ProbeResult> {
    let lux_addr = probe_bh1750(i2c).await;
    let ens_addr = probe_ens160(i2c).await;
    let mut primary: Option<ActiveSensor> = None;
    let mut sht_claimed: Option<u8> = None;

    for addr in [0x76u8, 0x77u8] {
        let mut id = [0u8; 1];
        if !i2c_wr_to(i2c, addr, &[0xD0], &mut id).await {
            continue;
        }
        match id[0] {
            0x61 => {
                let _ = i2c_w_to(i2c, addr, &[0xE0, 0xB6]).await;
                Timer::after(Duration::from_millis(10)).await;
                let mut var = [0u8; 1];
                let _ = i2c_wr_to(i2c, addr, &[0xF0], &mut var).await;
                let kind = if var[0] == 0x01 {
                    SensorKind::Bme688
                } else {
                    SensorKind::Bme680
                };
                let mut coeff = [0u8; 42];
                if !i2c_wr_to(i2c, addr, &[0x8A], &mut coeff[0..23]).await
                    || !i2c_wr_to(i2c, addr, &[0xE1], &mut coeff[23..37]).await
                    || !i2c_wr_to(i2c, addr, &[0x00], &mut coeff[37..42]).await
                {
                    continue;
                }
                let calib = Bme68xCalib::from_bytes(&coeff);
                let rh = calib.calc_res_heat(320, 25.0);
                let gw = Bme68xCalib::calc_gas_wait(150);
                let run_gas = if kind == SensorKind::Bme688 { 0x20 } else { 0x10 };
                if !i2c_w_to(i2c, addr, &[0x72, 0x02]).await
                    || !i2c_w_to(i2c, addr, &[0x75, 0x08]).await
                    || !i2c_w_to(i2c, addr, &[0x5A, rh]).await
                    || !i2c_w_to(i2c, addr, &[0x64, gw]).await
                    || !i2c_w_to(i2c, addr, &[0x70, 0x00]).await
                    || !i2c_w_to(i2c, addr, &[0x71, run_gas]).await
                {
                    continue;
                }
                primary = Some(ActiveSensor::Bme68x { addr, kind, calib });
                break;
            }
            0x60 | 0x58 => {
                let is_bme = id[0] == 0x60;
                let _ = i2c_w_to(i2c, addr, &[0xE0, 0xB6]).await;
                Timer::after(Duration::from_millis(10)).await;
                let mut raw = [0u8; 24];
                if !i2c_wr_to(i2c, addr, &[0x88], &mut raw).await {
                    continue;
                }
                let calib = Bmp280Calib::from_bytes(&raw);
                let hum = if is_bme {
                    let mut h1 = [0u8; 1];
                    let mut h26 = [0u8; 7];
                    if !i2c_wr_to(i2c, addr, &[0xA1], &mut h1).await
                        || !i2c_wr_to(i2c, addr, &[0xE1], &mut h26).await
                    {
                        continue;
                    }
                    if !i2c_w_to(i2c, addr, &[0xF2, 0x02]).await {
                        continue;
                    }
                    Some(Bme280HumCalib::from_bytes(h1[0], &h26))
                } else {
                    None
                };
                if !i2c_w_to(i2c, addr, &[0xF5, 0x04 << 2]).await
                    || !i2c_w_to(i2c, addr, &[0xF4, (0x02 << 5) | (0x05 << 2)]).await
                {
                    continue;
                }
                primary = Some(ActiveSensor::Bmx280 { addr, calib, hum });
                break;
            }
            _ => {}
        }
    }
    // Probe Sensirion SCD40 / SCD41 (CO2 + T + RH) at 0x62
    if primary.is_none() && i2c_w_to(i2c, 0x62, &[0xE4, 0xB8]).await {
        Timer::after(Duration::from_millis(2)).await;
        let mut rdy = [0u8; 3];
        if i2c_r_to(i2c, 0x62, &mut rdy).await && sensirion_crc8(&rdy[0..2]) == rdy[2] {
            let _ = i2c_w_to(i2c, 0x62, &[0x21, 0xB1]).await;
            primary = Some(ActiveSensor::Scd4x {
                addr: 0x62,
                last_co2: 0,
                last_temp: 20.0,
                last_hum: 50.0,
                has_sample: false,
            });
        }
    }
    // Probe Sensirion SHT40 / SHT41 / SHT45 (T + RH) at 0x44 / 0x45 BEFORE INA219/226 (shared addresses!)
    if primary.is_none() {
        for addr in [0x44u8, 0x45u8] {
            if i2c_w_to(i2c, addr, &[0x89]).await {
                Timer::after(Duration::from_millis(2)).await;
                let mut ser = [0u8; 6];
                if i2c_r_to(i2c, addr, &mut ser).await
                    && sensirion_crc8(&ser[0..2]) == ser[2]
                    && sensirion_crc8(&ser[3..5]) == ser[5]
                {
                    sht_claimed = Some(addr);
                    primary = Some(ActiveSensor::Sht4x { addr });
                    break;
                }
            }
        }
    }
    // Probe Sensirion SHT30 / SHT31 / SHT35 (T + RH) at 0x44 / 0x45 BEFORE INA219/226
    if primary.is_none() {
        for addr in [0x44u8, 0x45u8] {
            if i2c_w_to(i2c, addr, &[0x24, 0x00]).await {
                Timer::after(Duration::from_millis(18)).await;
                let mut sb = [0u8; 6];
                if i2c_r_to(i2c, addr, &mut sb).await
                    && sensirion_crc8(&sb[0..2]) == sb[2]
                    && sensirion_crc8(&sb[3..5]) == sb[5]
                {
                    sht_claimed = Some(addr);
                    primary = Some(ActiveSensor::Sht3x { addr });
                    break;
                }
            }
        }
    }
    // Probe Aosong AHT20 / AHT21 (T + RH) at 0x38 with CRC-8 verification
    if primary.is_none() {
        let mut st = [0u8; 1];
        if i2c_wr_to(i2c, 0x38, &[0x71], &mut st).await {
            if (st[0] & 0x08) == 0 {
                let _ = i2c_w_to(i2c, 0x38, &[0xBE, 0x08, 0x00]).await;
                Timer::after(Duration::from_millis(12)).await;
            }
            if i2c_w_to(i2c, 0x38, &[0xAC, 0x33, 0x00]).await {
                Timer::after(Duration::from_millis(85)).await;
                let mut ab = [0u8; 7];
                if i2c_r_to(i2c, 0x38, &mut ab).await
                    && (ab[0] & 0x80) == 0
                    && sensirion_crc8(&ab[0..6]) == ab[6]
                {
                    primary = Some(ActiveSensor::Aht20 { addr: 0x38 });
                }
            }
        }
    }

    let power_dev = probe_power_sensor(i2c, sht_claimed).await;
    if let Some(sensor) = primary {
        return Some(ProbeResult {
            sensor,
            lux_addr,
            ens_addr,
            power_dev,
        });
    }
    if let Some(ea) = ens_addr {
        return Some(ProbeResult {
            sensor: ActiveSensor::Ens160Only { addr: ea },
            lux_addr,
            ens_addr: Some(ea),
            power_dev,
        });
    }
    if let Some(la) = lux_addr {
        return Some(ProbeResult {
            sensor: ActiveSensor::Bh1750Only { addr: la },
            lux_addr: Some(la),
            ens_addr: None,
            power_dev,
        });
    }
    if let Some(pw) = power_dev {
        return Some(ProbeResult {
            sensor: ActiveSensor::InaOnly(pw),
            lux_addr: None,
            ens_addr: None,
            power_dev: Some(pw),
        });
    }
    None
}

pub use crate::net_util::parse_open_meteo_qnh;

/// Fetch local Mean Sea-Level pressure (QNH, hPa) from Open-Meteo over plain HTTP (zero TLS RAM).
pub async fn fetch_qnh_hpa(stack: Stack<'static>, lat: f32, lon: f32) -> Option<f32> {
    if !stack.is_link_up() || stack.config_v4().is_none() || (lat == 0.0 && lon == 0.0) {
        return None;
    }
    let mut path: String<128> = String::new();
    let _ = write!(
        path,
        "/v1/forecast?latitude={:.4}&longitude={:.4}&current=pressure_msl",
        lat, lon
    );
    let mut resp = crate::https::try_alloc_vec(1024, 0u8)?;
    let mut out: Option<f32> = None;
    crate::https::http_get_many(
        stack,
        "api.open-meteo.com",
        80,
        "api.open-meteo.com",
        &[path.as_str()],
        &mut resp,
        &mut |_, body| {
            out = parse_open_meteo_qnh(body);
        },
    )
    .await;
    out
}

/// Pulse 9 open-drain SCL clocks + STOP on `(sda, scl)` to release any I2C slave left holding
/// SDA low across an ESP32 software reset mid-transaction.
fn recover_i2c_bus(sda_pin: AnyPin<'static>, scl_pin: AnyPin<'static>) {
    let od = OutputConfig::default()
        .with_drive_mode(DriveMode::OpenDrain)
        .with_pull(Pull::Up);
    let mut sda = Output::new(sda_pin, Level::High, od);
    let mut scl = Output::new(scl_pin, Level::High, od);
    let d = Delay::new();
    d.delay_micros(10);
    for _ in 0..9 {
        scl.set_low();
        d.delay_micros(10);
        scl.set_high();
        d.delay_micros(10);
    }
    // STOP condition: SDA low -> SCL high -> SDA high
    scl.set_low();
    d.delay_micros(5);
    sda.set_low();
    d.delay_micros(10);
    scl.set_high();
    d.delay_micros(10);
    sda.set_high();
    d.delay_micros(10);
}

async fn detect_i2c_sensor(
    cfg_i2c: I2cConfig,
    attempts: u8,
    allow_fast: bool,
) -> Option<(I2c<'static, esp_hal::Async>, ProbeResult, u8, u8, u16)> {
    async fn try_upgrade_fast(
        bus: &mut I2c<'static, esp_hal::Async>,
        cfg_100k: I2cConfig,
        sensor: &ActiveSensor,
        allow_fast: bool,
    ) -> u16 {
        if !allow_fast || matches!(sensor, ActiveSensor::Scd4x { .. }) {
            return 100;
        }
        let fast = I2cConfig::default().with_frequency(Rate::from_khz(400));
        if bus.apply_config(&fast).is_err() {
            return 100;
        }
        // Verify 1 real I2C transaction at 400 kHz so weak pull-ups / long wires safely stay on 100 kHz.
        let (_, addr) = sensor.kind_and_addr();
        let ok = match sensor {
            // SHT4x & SHT3x NACK bare reads without a preceding command; use non-destructive status/serial writes.
            ActiveSensor::Sht4x { .. } => i2c_w_to(bus, addr, &[0x89]).await,
            ActiveSensor::Sht3x { .. } => i2c_w_to(bus, addr, &[0xF3, 0x2D]).await,
            _ => {
                let mut rx = [0u8; 1];
                i2c_r_to(bus, addr, &mut rx).await
            }
        };
        if ok {
            400
        } else {
            let _ = bus.apply_config(&cfg_100k);
            warn!("Env I2C: 400 kHz probe failed for 0x{:02X}; staying at 100 kHz", addr);
            100
        }
    }
    for attempt in 0..attempts {
        if attempt > 0 {
            Timer::after(Duration::from_millis(120)).await;
        }
        // Recover and probe primary pinout (SDA=22, SCL=27) first without rattling swapped pins beforehand.
        recover_i2c_bus(
            AnyPin::from(unsafe { esp_hal::peripherals::GPIO22::steal() }),
            AnyPin::from(unsafe { esp_hal::peripherals::GPIO27::steal() }),
        );
        Timer::after(Duration::from_millis(5)).await;
        {
            let _busy = I2cBusyGuard::enter();
            let mut bus = I2c::new(unsafe { I2C0::steal() }, cfg_i2c)
                .expect("I2C0 init")
                .with_sda(unsafe { esp_hal::peripherals::GPIO22::steal() })
                .with_scl(unsafe { esp_hal::peripherals::GPIO27::steal() })
                .into_async();
            if let Some(pr) = probe_bus(&mut bus).await {
                let khz = try_upgrade_fast(&mut bus, cfg_i2c, &pr.sensor, allow_fast).await;
                return Some((bus, pr, 22u8, 27u8, khz));
            }
        }

        // Only if primary pinout fails, recover and probe swapped pinout (SDA=27, SCL=22).
        recover_i2c_bus(
            AnyPin::from(unsafe { esp_hal::peripherals::GPIO27::steal() }),
            AnyPin::from(unsafe { esp_hal::peripherals::GPIO22::steal() }),
        );
        Timer::after(Duration::from_millis(5)).await;
        {
            let _busy = I2cBusyGuard::enter();
            let mut bus2 = I2c::new(unsafe { I2C0::steal() }, cfg_i2c)
                .expect("I2C0 swap init")
                .with_sda(unsafe { esp_hal::peripherals::GPIO27::steal() })
                .with_scl(unsafe { esp_hal::peripherals::GPIO22::steal() })
                .into_async();
            if let Some(pr) = probe_bus(&mut bus2).await {
                let khz = try_upgrade_fast(&mut bus2, cfg_i2c, &pr.sensor, allow_fast).await;
                return Some((bus2, pr, 27u8, 22u8, khz));
            }
        }
    }
    None
}

fn reset_snap_extremes(snap: &mut EnvSnapshot) {
    snap.extremes_valid = false;
    snap.min_temp_c = 999.0;
    snap.max_temp_c = -999.0;
    snap.min_temp_hhmm = NO_HHMM;
    snap.max_temp_hhmm = NO_HHMM;
    snap.min_press_hpa = 9999.0;
    snap.max_press_hpa = 0.0;
    snap.min_press_hhmm = NO_HHMM;
    snap.max_press_hhmm = NO_HHMM;
    snap.min_hum_pct = 100.0;
    snap.max_hum_pct = 0.0;
    snap.min_hum_hhmm = NO_HHMM;
    snap.max_hum_hhmm = NO_HHMM;
    snap.min_bus_v = 0.0;
    snap.daily_mwh = 0.0;
}

/// Async environmental sensor task on `I2C0` (`GPIO22` / `GPIO27` with automatic SDA/SCL swap).
/// Returns immediately if no BME688/BME680/BME280/BMP280 is attached (zero idle RAM/CPU on plain miners).
#[allow(clippy::too_many_arguments)]
pub async fn run_env_sensor_task<C, T, P, F, Q, R>(
    i2c0: I2C0<'static>,
    pin_a: AnyPin<'static>,
    pin_b: AnyPin<'static>,
    stack: Stack<'static>,
    get_cfg: C,
    get_local_day_hhmm: T,
    is_paused: P,
    take_qnh_req: Q,
    take_reset_ext: R,
    on_update: F,
) where
    C: Fn() -> (f32, f32, bool, f32, f32, bool, u16), // (env_temp_offset, qnh_hpa, auto_qnh, lat, lon, local_only, ina_shunt_mohm)
    T: Fn() -> Option<(i32, u8, u8)>,      // (local_day_index, hh, mm)
    P: Fn() -> bool,                       // pause I2C during OTA / reboot
    Q: Fn() -> bool,
    R: Fn() -> bool,
    F: FnMut(EnvSnapshot, EnvHistory),
{
    let cfg_i2c = I2cConfig::default().with_frequency(Rate::from_khz(100));
    let _ = (i2c0, pin_a, pin_b);

    let Some((i2c, pr, sda_pin, scl_pin, bus_khz)) =
        alloc::boxed::Box::pin(detect_i2c_sensor(cfg_i2c, 3, true)).await
    else {
        ENV_PROBE_DONE.store(true, Ordering::Release);
        info!("Env sensor: none detected on GPIO22/27 (mining-only mode)");
        return;
    };
    ENV_I2C_KHZ.store(bus_khz, Ordering::Release);
    ENV_TASK_ACTIVE.store(true, Ordering::Release);
    ENV_PROBE_DONE.store(true, Ordering::Release);

    // Heap-box active loop so sensor-less miners pay ~0 B static `.bss` for EnvSnapshot/EnvHistory/QNH.
    alloc::boxed::Box::pin(run_env_active_loop(
        cfg_i2c,
        i2c,
        pr,
        sda_pin,
        scl_pin,
        bus_khz,
        stack,
        get_cfg,
        get_local_day_hhmm,
        is_paused,
        take_qnh_req,
        take_reset_ext,
        on_update,
    ))
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn run_env_active_loop<C, T, P, F, Q, R>(
    cfg_i2c: I2cConfig,
    i2c_init: I2c<'static, esp_hal::Async>,
    pr_init: ProbeResult,
    sda_pin: u8,
    scl_pin: u8,
    mut bus_khz: u16,
    stack: Stack<'static>,
    get_cfg: C,
    get_local_day_hhmm: T,
    is_paused: P,
    take_qnh_req: Q,
    take_reset_ext: R,
    mut on_update: F,
) where
    C: Fn() -> (f32, f32, bool, f32, f32, bool, u16),
    T: Fn() -> Option<(i32, u8, u8)>,
    P: Fn() -> bool,
    Q: Fn() -> bool,
    R: Fn() -> bool,
    F: FnMut(EnvSnapshot, EnvHistory),
{
    let mut lux_addr = pr_init.lux_addr;
    let mut ens_addr = pr_init.ens_addr;
    let mut power_dev = pr_init.power_dev;
    let mut fast_ok = bus_khz >= 400;
    let mut active: Option<(I2c<'static, esp_hal::Async>, ActiveSensor)> =
        Some((i2c_init, pr_init.sensor));
    let (kind, addr) = active.as_ref().unwrap().1.kind_and_addr();
    info!(
        "Env sensor detected: {} at 0x{:02X} ({}kHz, SDA=GPIO{}, SCL=GPIO{}, lux=0x{:02X}, ens=0x{:02X}, pwr={})",
        kind.as_str(),
        addr,
        bus_khz,
        sda_pin,
        scl_pin,
        lux_addr.unwrap_or(0),
        ens_addr.unwrap_or(0),
        power_dev.map_or("none", |p| if p.is_226 { "INA226" } else { "INA219" })
    );
    let record_addrs = |primary_a: u8, la: Option<u8>, ea: Option<u8>, pw: Option<PowerSensor>| {
        let mut addrs = [0u8; 16];
        let mut n = 0usize;
        let mut push_u = |a: u8| {
            if a != 0 && !addrs[..n].contains(&a) && n < addrs.len() {
                addrs[n] = a;
                n += 1;
            }
        };
        push_u(primary_a);
        if let Some(a) = la {
            push_u(a);
        }
        if let Some(a) = ea {
            push_u(a);
        }
        if let Some(p) = pw {
            push_u(p.addr);
        }
        store_i2c_scan_addrs(&addrs, n as u8);
    };
    record_addrs(addr, lux_addr, ens_addr, power_dev);

    let mut snap = EnvSnapshot {
        connected: true,
        sensor: kind,
        i2c_addr: addr,
        sda_pin,
        scl_pin,
        has_tvoc: ens_addr.is_some(),
        has_lux: lux_addr.is_some(),
        has_power: power_dev.is_some(),
        power_is_226: power_dev.is_some_and(|p| p.is_226),
        power_addr: power_dev.map_or(0, |p| p.addr),
        bus_khz,
        ..EnvSnapshot::default()
    };
    let mut hist = EnvHistory::default();
    let mut last_local_day: Option<i32> = None;
    let mut voc_baseline: f32 = 0.0;
    if let Some(bk) = crate::hw::load_rtc_env() {
        hist.press_5m = bk.press_5m;
        hist.press_count = bk.press_count.min(36);
        hist.press_idx = bk.press_idx % 36;
        hist.temp_24h = bk.temp_24h;
        hist.press_24h = bk.press_24h;
        hist.spark_count = bk.spark_count.min(48);
        hist.spark_idx = bk.spark_idx % 48;
        if bk.voc_baseline_kohm.is_finite() && (5.0..=2000.0).contains(&bk.voc_baseline_kohm) {
            voc_baseline = bk.voc_baseline_kohm;
        }
        if bk.min_bus_v.is_finite() && bk.min_bus_v > 0.5 && bk.min_bus_v < 36.0 {
            snap.min_bus_v = bk.min_bus_v;
        }
        if bk.daily_mwh.is_finite() && bk.daily_mwh >= 0.0 && bk.daily_mwh < 1e7 {
            snap.daily_mwh = bk.daily_mwh;
        }
        if bk.extremes_valid != 0 {
            snap.extremes_valid = true;
            snap.min_temp_c = bk.min_temp_c;
            snap.max_temp_c = bk.max_temp_c;
            snap.min_temp_hhmm = (bk.min_temp_hhmm[0], bk.min_temp_hhmm[1]);
            snap.max_temp_hhmm = (bk.max_temp_hhmm[0], bk.max_temp_hhmm[1]);
            snap.min_press_hpa = bk.min_press_hpa;
            snap.max_press_hpa = bk.max_press_hpa;
            snap.min_press_hhmm = (bk.min_press_hhmm[0], bk.min_press_hhmm[1]);
            snap.max_press_hhmm = (bk.max_press_hhmm[0], bk.max_press_hhmm[1]);
            snap.min_hum_pct = bk.min_hum_pct;
            snap.max_hum_pct = bk.max_hum_pct;
            snap.min_hum_hhmm = (bk.min_hum_hhmm[0], bk.min_hum_hhmm[1]);
            snap.max_hum_hhmm = (bk.max_hum_hhmm[0], bk.max_hum_hhmm[1]);
        }
        if bk.day >= 0 {
            last_local_day = Some(bk.day);
        }
        info!(
            "Env restored from rtc_fast: {} spark pts, {} 5m pts, voc_base={:.1}k",
            hist.spark_count, hist.press_count, voc_baseline
        );
    }
    let save_rtc = |s: &EnvSnapshot, h: &EnvHistory, day_opt: Option<i32>, voc_base: f32| {
        let bk = crate::hw::RtcEnvBackup {
            day: day_opt.unwrap_or(-1),
            extremes_valid: u8::from(s.extremes_valid),
            press_count: h.press_count,
            press_idx: h.press_idx,
            spark_count: h.spark_count,
            spark_idx: h.spark_idx,
            min_temp_hhmm: [s.min_temp_hhmm.0, s.min_temp_hhmm.1],
            max_temp_hhmm: [s.max_temp_hhmm.0, s.max_temp_hhmm.1],
            min_press_hhmm: [s.min_press_hhmm.0, s.min_press_hhmm.1],
            max_press_hhmm: [s.max_press_hhmm.0, s.max_press_hhmm.1],
            min_hum_hhmm: [s.min_hum_hhmm.0, s.min_hum_hhmm.1],
            max_hum_hhmm: [s.max_hum_hhmm.0, s.max_hum_hhmm.1],
            _pad: [0; 3],
            min_temp_c: s.min_temp_c,
            max_temp_c: s.max_temp_c,
            min_press_hpa: s.min_press_hpa,
            max_press_hpa: s.max_press_hpa,
            min_hum_pct: s.min_hum_pct,
            max_hum_pct: s.max_hum_pct,
            voc_baseline_kohm: voc_base,
            min_bus_v: s.min_bus_v,
            daily_mwh: s.daily_mwh,
            press_5m: h.press_5m,
            temp_24h: h.temp_24h,
            press_24h: h.press_24h,
        };
        crate::hw::save_rtc_env(&bk);
    };
    let mut last_rtc_save = Instant::now();
    let mut last_pwr_sample: Option<Instant> = None;
    let mut last_press_sample = Instant::now();
    let mut last_spark_sample = Instant::now();
    let mut last_qnh_attempt: Option<Instant> = None;
    let mut qnh_retry_secs: u64 = 30;
    let mut live_qnh: Option<f32> = None;
    let mut manual_qnh_active = false;
    let mut prev_auto_qnh = true;
    let mut prev_cfg_qnh = 1013.25f32;
    let mut last_heater_amb_c: f32 = 25.0;
    let mut consec_err: u8 = 0;
    let mut lux_err: u8 = 0;
    let mut ens_err: u8 = 0;
    let mut pwr_err: u8 = 0;
    let mut paused_saved = false;

    loop {
        if is_paused() {
            if !paused_saved && snap.sample_count > 0 {
                save_rtc(&snap, &hist, last_local_day, voc_baseline);
                paused_saved = true;
            }
            Timer::after(Duration::from_millis(100)).await;
            continue;
        }
        paused_saved = false;

        // Runtime disconnect / re-probe path (if sensor was lost mid-run)
        if active.is_none() {
            if let Some((new_i2c, pr, new_sda, new_scl, new_khz)) =
                detect_i2c_sensor(cfg_i2c, 1, fast_ok).await
            {
                bus_khz = new_khz;
                ENV_I2C_KHZ.store(bus_khz, Ordering::Release);
                let (nk, na) = pr.sensor.kind_and_addr();
                info!(
                    "Env sensor reconnected: {} at 0x{:02X} ({}kHz, SDA=GPIO{}, SCL=GPIO{}, lux=0x{:02X}, ens=0x{:02X}, pwr={})",
                    nk.as_str(),
                    na,
                    bus_khz,
                    new_sda,
                    new_scl,
                    pr.lux_addr.unwrap_or(0),
                    pr.ens_addr.unwrap_or(0),
                    pr.power_dev.map_or("none", |p| if p.is_226 { "INA226" } else { "INA219" })
                );
                record_addrs(na, pr.lux_addr, pr.ens_addr, pr.power_dev);
                lux_addr = pr.lux_addr;
                ens_addr = pr.ens_addr;
                power_dev = pr.power_dev;
                lux_err = 0;
                ens_err = 0;
                pwr_err = 0;
                snap.connected = true;
                snap.sensor = nk;
                snap.i2c_addr = na;
                snap.sda_pin = new_sda;
                snap.scl_pin = new_scl;
                snap.bus_khz = bus_khz;
                snap.has_tvoc = pr.ens_addr.is_some();
                snap.has_lux = pr.lux_addr.is_some();
                snap.has_power = pr.power_dev.is_some();
                snap.power_is_226 = pr.power_dev.is_some_and(|p| p.is_226);
                snap.power_addr = pr.power_dev.map_or(0, |p| p.addr);
                last_heater_amb_c = 25.0;
                consec_err = 0;
                active = Some((new_i2c, pr.sensor));
            } else {
                if I2C_SCAN_REQ.swap(false, Ordering::AcqRel) {
                    store_i2c_scan_addrs(&[0; 16], 0);
                    I2C_SCAN_DONE.fetch_add(1, Ordering::Release);
                }
                Timer::after(Duration::from_secs(15)).await;
                continue;
            }
        }

        let (temp_off, cfg_qnh, auto_qnh, lat, lon, local_only, ina_shunt_mohm) = get_cfg();
        if (!auto_qnh && prev_auto_qnh) || (cfg_qnh - prev_cfg_qnh).abs() > 0.01 {
            manual_qnh_active = false;
        }
        prev_auto_qnh = auto_qnh;
        prev_cfg_qnh = cfg_qnh;

        if I2C_SCAN_REQ.swap(false, Ordering::AcqRel)
            && !is_paused()
            && let Some((ref mut i2c, _)) = active
        {
            let _ = scan_i2c_bus(i2c).await;
            I2C_SCAN_DONE.fetch_add(1, Ordering::Release);
        }

        // Optional Open-Meteo QNH sync (after first sample so telemetry appears immediately; skipped in local_only mode)
        let manual_qnh = take_qnh_req();
        let net_ready = stack.is_link_up() && stack.config_v4().is_some();
        let has_coords = lat != 0.0 || lon != 0.0;
        let qnh_due = !local_only
            && (manual_qnh
                || (snap.sample_count > 0
                    && auto_qnh
                    && has_coords
                    && net_ready
                    && last_qnh_attempt
                        .is_none_or(|t| t.elapsed() >= Duration::from_secs(qnh_retry_secs))));
        if qnh_due && net_ready && !is_paused() {
            last_qnh_attempt = Some(Instant::now());
            if let Some(p_msl) = alloc::boxed::Box::pin(fetch_qnh_hpa(stack, lat, lon)).await {
                live_qnh = Some(p_msl);
                if manual_qnh {
                    manual_qnh_active = true;
                }
                qnh_retry_secs = 1800;
                info!("Env QNH synced (Open-Meteo): {:.2} hPa", p_msl);
            } else {
                qnh_retry_secs = 30;
                if manual_qnh {
                    warn!("Env QNH sync failed");
                }
            }
        }

        // Compute effective QNH *after* any fresh sync so manual & auto syncs take effect immediately.
        let use_live = (auto_qnh || manual_qnh_active) && live_qnh.is_some();
        let qnh = if use_live {
            live_qnh.unwrap()
        } else if (850.0..=1100.0).contains(&cfg_qnh) {
            cfg_qnh
        } else {
            1013.25
        };

        if take_reset_ext() {
            reset_snap_extremes(&mut snap);
            save_rtc(&snap, &hist, last_local_day, voc_baseline);
        }

        if is_paused() {
            continue;
        }

        // Non-blocking sensor sample (2 s cadence): (raw_t, pres, hum, gas_kohm, co2_ppm)
        let mut lux_sample: Option<f32> = None;
        let mut ens_sample: Option<(u8, u16, u16)> = None;
        let mut pwr_sample: Option<(f32, f32, f32)> = None;
        let mut warming_up = false;
        let reading: Option<(f32, f32, f32, f32, u16)> = if let Some((i2c, sensor)) = active.as_mut() {
            if let Some(la) = lux_addr
                && !matches!(sensor, ActiveSensor::Bh1750Only { .. })
            {
                let mut lbuf = [0u8; 2];
                let ok = {
                    let _busy = I2cBusyGuard::enter();
                    i2c_r_to(i2c, la, &mut lbuf).await
                };
                if ok {
                    lux_err = 0;
                    lux_sample = Some((u16::from_be_bytes(lbuf) as f32) / 1.2);
                } else {
                    lux_err = lux_err.saturating_add(1);
                    if lux_err >= 5 {
                        snap.has_lux = false;
                    }
                }
            }
            if let Some(ea) = ens_addr
                && !matches!(sensor, ActiveSensor::Ens160Only { .. })
            {
                let comp = (snap.sample_count > 0 && snap.sensor.has_temp() && snap.sensor.has_humidity())
                    .then_some((snap.temp_c, snap.humidity_pct));
                if let Some(es) = read_ens160_sample(i2c, ea, comp).await {
                    ens_err = 0;
                    ens_sample = Some(es);
                } else {
                    ens_err = ens_err.saturating_add(1);
                    if ens_err >= 5 {
                        snap.has_tvoc = false;
                    }
                }
            }
            if let Some(pw) = power_dev
                && !matches!(sensor, ActiveSensor::InaOnly(_))
            {
                if let Some(ps) = read_power_sample(i2c, pw, ina_shunt_mohm).await {
                    pwr_err = 0;
                    pwr_sample = Some(ps);
                } else {
                    pwr_err = pwr_err.saturating_add(1);
                    if pwr_err >= 5 {
                        snap.has_power = false;
                    }
                }
            }
            match sensor {
                ActiveSensor::Bme68x { addr, kind, calib } => {
                    let ctrl_meas = (4u8 << 5) | (3u8 << 2) | 0x01;
                    let trig_ok = {
                        let _busy = I2cBusyGuard::enter();
                        i2c_w_to(i2c, *addr, &[0x74, ctrl_meas]).await
                    };
                    if trig_ok {
                        Timer::after(Duration::from_millis(190)).await;
                        let mut buf = [0u8; 17];
                        let mut ready = false;
                        for poll in 0..5u8 {
                            if is_paused() {
                                break;
                            }
                            if poll > 0 {
                                Timer::after(Duration::from_millis(15)).await;
                            }
                            let ok = {
                                let _busy = I2cBusyGuard::enter();
                                i2c_wr_to(i2c, *addr, &[0x1D], &mut buf).await
                            };
                            if ok && (buf[0] & 0x80) != 0 {
                                ready = true;
                                break;
                            }
                        }
                        if ready {
                            let adc_p = ((buf[2] as u32) << 12) | ((buf[3] as u32) << 4) | ((buf[4] as u32) >> 4);
                            let adc_t = ((buf[5] as u32) << 12) | ((buf[6] as u32) << 4) | ((buf[7] as u32) >> 4);
                            let adc_h = ((buf[8] as u16) << 8) | (buf[9] as u16);
                            let raw_t = calib.calc_temp(adc_t);
                            let pres = calib.calc_pressure_hpa(adc_p);
                            let hum = calib.calc_humidity(adc_h);
                            if raw_t.is_finite()
                                && (-40.0..=85.0).contains(&raw_t)
                                && (raw_t - last_heater_amb_c).abs() >= 2.0
                                && !is_paused()
                            {
                                let rh = calib.calc_res_heat(320, raw_t);
                                let _busy = I2cBusyGuard::enter();
                                if i2c_w_to(i2c, *addr, &[0x5A, rh]).await {
                                    last_heater_amb_c = raw_t;
                                }
                            }
                            let gas_kohm = if *kind == SensorKind::Bme688 {
                                let valid = (buf[16] & 0x30) == 0x30;
                                if valid {
                                    let g_adc = ((buf[15] as u16) << 2) | ((buf[16] as u16) >> 6);
                                    Bme68xCalib::calc_gas_high_kohm(g_adc, buf[16] & 0x0F)
                                } else {
                                    snap.gas_kohm
                                }
                            } else {
                                let valid = (buf[14] & 0x30) == 0x30;
                                if valid {
                                    let g_adc = ((buf[13] as u16) << 2) | ((buf[14] as u16) >> 6);
                                    calib.calc_gas_low_kohm(g_adc, buf[14] & 0x0F)
                                } else {
                                    snap.gas_kohm
                                }
                            };
                            Some((raw_t, pres, hum, gas_kohm, 0))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
                ActiveSensor::Bmx280 { addr, calib, hum } => {
                    let trig_ok = {
                        let _busy = I2cBusyGuard::enter();
                        i2c_w_to(i2c, *addr, &[0xF4, (0x02 << 5) | (0x05 << 2) | 0x01]).await
                    };
                    if trig_ok {
                        Timer::after(Duration::from_millis(50)).await;
                        let mut ready = false;
                        for poll in 0..6u8 {
                            if is_paused() {
                                break;
                            }
                            if poll > 0 {
                                Timer::after(Duration::from_millis(10)).await;
                            }
                            let mut st = [0u8; 1];
                            let ok = {
                                let _busy = I2cBusyGuard::enter();
                                i2c_wr_to(i2c, *addr, &[0xF3], &mut st).await
                            };
                            if ok && (st[0] & 0x08) == 0 {
                                ready = true;
                                break;
                            }
                        }
                        if ready && !is_paused() {
                            let mut buf = [0u8; 8];
                            let n = if hum.is_some() { 8 } else { 6 };
                            let ok = {
                                let _busy = I2cBusyGuard::enter();
                                i2c_wr_to(i2c, *addr, &[0xF7], &mut buf[..n]).await
                            };
                            if ok {
                                let adc_p = (((buf[0] as u32) << 12) | ((buf[1] as u32) << 4) | ((buf[2] as u32) >> 4)) as i32;
                                let adc_t = (((buf[3] as u32) << 12) | ((buf[4] as u32) << 4) | ((buf[5] as u32) >> 4)) as i32;
                                let adc_h = if hum.is_some() {
                                    ((buf[6] as u16) << 8) | (buf[7] as u16)
                                } else {
                                    0
                                };
                                if adc_t == 0x80000
                                    || adc_p == 0x80000
                                    || (hum.is_some() && adc_h == 0x8000)
                                {
                                    None
                                } else {
                                    let raw_t = calib.calc_temp(adc_t);
                                    let pres = calib.calc_pressure_hpa(adc_p);
                                    let rh = if let Some(hc) = hum {
                                        hc.calc_humidity(adc_h, calib.t_fine)
                                    } else {
                                        0.0
                                    };
                                    Some((raw_t, pres, rh, 0.0, 0))
                                }
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
                ActiveSensor::Scd4x {
                    addr,
                    last_co2,
                    last_temp,
                    last_hum,
                    has_sample,
                } => {
                    let rdy_ok = {
                        let _busy = I2cBusyGuard::enter();
                        i2c_w_to(i2c, *addr, &[0xE4, 0xB8]).await
                    };
                    if rdy_ok {
                        Timer::after(Duration::from_millis(2)).await;
                        let mut rb = [0u8; 3];
                        let got_rdy = {
                            let _busy = I2cBusyGuard::enter();
                            i2c_r_to(i2c, *addr, &mut rb).await
                        };
                        if got_rdy && sensirion_crc8(&rb[0..2]) == rb[2] {
                            let ready = (u16::from_be_bytes([rb[0], rb[1]]) & 0x07FF) != 0;
                            if ready {
                                let w_ok = {
                                    let _busy = I2cBusyGuard::enter();
                                    i2c_w_to(i2c, *addr, &[0xEC, 0x05]).await
                                };
                                if w_ok {
                                    Timer::after(Duration::from_millis(2)).await;
                                    let mut mb = [0u8; 9];
                                    let rd_ok = {
                                        let _busy = I2cBusyGuard::enter();
                                        i2c_r_to(i2c, *addr, &mut mb).await
                                    };
                                    if rd_ok
                                        && sensirion_crc8(&mb[0..2]) == mb[2]
                                        && sensirion_crc8(&mb[3..5]) == mb[5]
                                        && sensirion_crc8(&mb[6..8]) == mb[8]
                                    {
                                        *last_co2 = u16::from_be_bytes([mb[0], mb[1]]);
                                        let rt = u16::from_be_bytes([mb[3], mb[4]]) as f32;
                                        let rh = u16::from_be_bytes([mb[6], mb[7]]) as f32;
                                        *last_temp = -45.0 + 175.0 * rt / 65535.0;
                                        *last_hum = (100.0 * rh / 65535.0).clamp(0.0, 100.0);
                                        *has_sample = true;
                                    }
                                }
                            }
                            if *has_sample {
                                Some((*last_temp, 0.0, *last_hum, 0.0, *last_co2))
                            } else {
                                warming_up = true;
                                None
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
                ActiveSensor::Sht4x { addr } => {
                    let w_ok = {
                        let _busy = I2cBusyGuard::enter();
                        i2c_w_to(i2c, *addr, &[0xFD]).await
                    };
                    if w_ok {
                        Timer::after(Duration::from_millis(12)).await;
                        let mut sb = [0u8; 6];
                        let rd_ok = {
                            let _busy = I2cBusyGuard::enter();
                            i2c_r_to(i2c, *addr, &mut sb).await
                        };
                        if rd_ok
                            && sensirion_crc8(&sb[0..2]) == sb[2]
                            && sensirion_crc8(&sb[3..5]) == sb[5]
                        {
                            let rt = u16::from_be_bytes([sb[0], sb[1]]) as f32;
                            let rh = u16::from_be_bytes([sb[3], sb[4]]) as f32;
                            let tc = -45.0 + 175.0 * rt / 65535.0;
                            let h = (-6.0 + 125.0 * rh / 65535.0).clamp(0.0, 100.0);
                            Some((tc, 0.0, h, 0.0, 0))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
                ActiveSensor::Sht3x { addr } => {
                    let w_ok = {
                        let _busy = I2cBusyGuard::enter();
                        i2c_w_to(i2c, *addr, &[0x24, 0x00]).await
                    };
                    if w_ok {
                        Timer::after(Duration::from_millis(18)).await;
                        let mut sb = [0u8; 6];
                        let rd_ok = {
                            let _busy = I2cBusyGuard::enter();
                            i2c_r_to(i2c, *addr, &mut sb).await
                        };
                        if rd_ok
                            && sensirion_crc8(&sb[0..2]) == sb[2]
                            && sensirion_crc8(&sb[3..5]) == sb[5]
                        {
                            let (tc, h) = decode_sht3x(
                                u16::from_be_bytes([sb[0], sb[1]]),
                                u16::from_be_bytes([sb[3], sb[4]]),
                            );
                            Some((tc, 0.0, h, 0.0, 0))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
                ActiveSensor::Aht20 { addr } => {
                    let w_ok = {
                        let _busy = I2cBusyGuard::enter();
                        i2c_w_to(i2c, *addr, &[0xAC, 0x33, 0x00]).await
                    };
                    if w_ok {
                        Timer::after(Duration::from_millis(85)).await;
                        let mut ab = [0u8; 7];
                        let mut ok = false;
                        for poll in 0..3u8 {
                            if poll > 0 {
                                Timer::after(Duration::from_millis(10)).await;
                            }
                            let rd = {
                                let _busy = I2cBusyGuard::enter();
                                i2c_r_to(i2c, *addr, &mut ab).await
                            };
                            if rd && (ab[0] & 0x80) == 0 && sensirion_crc8(&ab[0..6]) == ab[6] {
                                ok = true;
                                break;
                            }
                        }
                        if ok {
                            let raw_h = ((ab[1] as u32) << 12)
                                | ((ab[2] as u32) << 4)
                                | ((ab[3] as u32) >> 4);
                            let raw_t = (((ab[3] & 0x0F) as u32) << 16)
                                | ((ab[4] as u32) << 8)
                                | (ab[5] as u32);
                            let h = ((raw_h as f32) * 100.0 / 1_048_576.0).clamp(0.0, 100.0);
                            let tc = (raw_t as f32) * 200.0 / 1_048_576.0 - 50.0;
                            Some((tc, 0.0, h, 0.0, 0))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
                ActiveSensor::Ens160Only { addr } => {
                    if let Some(es) = read_ens160_sample(i2c, *addr, None).await {
                        ens_sample = Some(es);
                        Some((0.0, 0.0, 0.0, 0.0, es.2))
                    } else {
                        None
                    }
                }
                ActiveSensor::Bh1750Only { addr } => {
                    let mut lb = [0u8; 2];
                    let ok = {
                        let _busy = I2cBusyGuard::enter();
                        i2c_r_to(i2c, *addr, &mut lb).await
                    };
                    if ok {
                        lux_sample = Some((u16::from_be_bytes(lb) as f32) / 1.2);
                        Some((0.0, 0.0, 0.0, 0.0, 0))
                    } else {
                        None
                    }
                }
                ActiveSensor::InaOnly(pw) => {
                    if let Some(ps) = read_power_sample(i2c, *pw, ina_shunt_mohm).await {
                        pwr_sample = Some(ps);
                        Some((0.0, 0.0, 0.0, 0.0, 0))
                    } else {
                        None
                    }
                }
            }
        } else {
            None
        };

        let reading_valid = if let Some((raw_t, pres, hum, _, _)) = reading {
            let t_ok = !snap.sensor.has_temp() || (raw_t.is_finite() && (-45.0..=105.0).contains(&raw_t));
            let p_ok = !snap.sensor.has_pressure() || (pres.is_finite() && (300.0..=1200.0).contains(&pres));
            let h_ok = !snap.sensor.has_humidity() || hum.is_finite();
            t_ok && p_ok && h_ok
        } else {
            false
        };
        if reading_valid
            && let Some((raw_t, pres, hum, gas_kohm, co2_ppm)) = reading
        {
            consec_err = 0;
            let tc = if snap.sensor.has_temp() {
                raw_t + temp_off
            } else {
                0.0
            };
            let hhmm = if let Some((day, hh, mm)) = get_local_day_hhmm() {
                if last_local_day.is_some_and(|prev| prev != day) {
                    reset_snap_extremes(&mut snap);
                }
                last_local_day = Some(day);
                (hh, mm)
            } else {
                NO_HHMM
            };

            snap.connected = true;
            snap.raw_temp_c = raw_t;
            snap.temp_c = tc;
            snap.pressure_hpa = pres;
            snap.qnh_hpa = qnh;
            snap.qnh_synced = use_live;
            snap.altitude_m = if snap.sensor.has_pressure() {
                calculate_altitude_m(pres, qnh)
            } else {
                0.0
            };
            snap.humidity_pct = hum;
            snap.co2_ppm = co2_ppm;
            if let Some((es_iaq, tvoc, eco2)) = ens_sample {
                snap.has_tvoc = true;
                snap.tvoc_ppb = tvoc;
                if snap.co2_ppm == 0 {
                    snap.co2_ppm = eco2;
                }
                if !snap.sensor.has_gas() {
                    snap.iaq_score = es_iaq;
                }
            }
            if let Some(lx) = lux_sample {
                snap.has_lux = true;
                snap.lux = lx;
            }
            if let Some((bv, cma, pw)) = pwr_sample {
                snap.has_power = true;
                snap.bus_v = bv;
                if bv > 0.5 && (snap.min_bus_v <= 0.5 || bv < snap.min_bus_v) {
                    snap.min_bus_v = bv;
                }
                snap.current_ma = cma;
                snap.power_w = pw;
                let now_p = Instant::now();
                if let Some(prev_p) = last_pwr_sample {
                    let dt_ms =
                        now_p.saturating_duration_since(prev_p).as_millis().min(60_000) as f32;
                    if pw.is_finite() && pw > 0.0 {
                        snap.daily_mwh += pw * (dt_ms / 3600.0);
                    }
                }
                last_pwr_sample = Some(now_p);
            }
            let gas_kohm = if gas_kohm.is_finite() && gas_kohm >= 0.0 {
                gas_kohm.min(99_999.9)
            } else {
                snap.gas_kohm
            };
            snap.gas_kohm = gas_kohm;
            if snap.sensor.has_gas() && gas_kohm > 1.0 {
                if voc_baseline < 5.0 {
                    voc_baseline = gas_kohm.max(25.0);
                } else if gas_kohm > voc_baseline {
                    voc_baseline = (voc_baseline * 0.98 + gas_kohm * 0.02).min(2000.0);
                } else {
                    voc_baseline = (voc_baseline * 0.99995).max(15.0);
                }
            }
            snap.voc_baseline_kohm = voc_baseline;
            if snap.sensor.has_gas() {
                snap.iaq_score = air_quality_score_adaptive(gas_kohm, voc_baseline, hum);
            } else if !snap.has_tvoc {
                snap.iaq_score = 0;
            }
            snap.dew_point_c = if snap.sensor.has_humidity() {
                calculate_dew_point(tc, hum)
            } else {
                0.0
            };
            snap.abs_humidity_gm3 = if snap.sensor.has_humidity() {
                calculate_abs_humidity_gm3(tc, hum)
            } else {
                0.0
            };
            snap.sample_count = snap.sample_count.wrapping_add(1);

            let mut rtc_dirty = false;
            if snap.sensor.has_temp() {
                if !snap.extremes_valid || tc < snap.min_temp_c {
                    snap.min_temp_c = tc;
                    snap.min_temp_hhmm = hhmm;
                    rtc_dirty = true;
                }
                if !snap.extremes_valid || tc > snap.max_temp_c {
                    snap.max_temp_c = tc;
                    snap.max_temp_hhmm = hhmm;
                    rtc_dirty = true;
                }
            }
            if snap.sensor.has_pressure() {
                if !snap.extremes_valid || pres < snap.min_press_hpa {
                    snap.min_press_hpa = pres;
                    snap.min_press_hhmm = hhmm;
                    rtc_dirty = true;
                }
                if !snap.extremes_valid || pres > snap.max_press_hpa {
                    snap.max_press_hpa = pres;
                    snap.max_press_hhmm = hhmm;
                    rtc_dirty = true;
                }
            }
            if snap.sensor.has_humidity() {
                if !snap.extremes_valid || hum < snap.min_hum_pct {
                    snap.min_hum_pct = hum;
                    snap.min_hum_hhmm = hhmm;
                    rtc_dirty = true;
                }
                if !snap.extremes_valid || hum > snap.max_hum_pct {
                    snap.max_hum_pct = hum;
                    snap.max_hum_hhmm = hhmm;
                    rtc_dirty = true;
                }
            }
            if snap.sensor.has_temp() || snap.sensor.has_pressure() || snap.sensor.has_humidity() {
                snap.extremes_valid = true;
            }

            // Record 5-minute pressure trend samples (36 × 5m = 3h window)
            let p10 = (pres * 10.0 + 0.5).clamp(0.0, 65535.0) as u16;
            let t10 = (tc * 10.0 + if tc >= 0.0 { 0.5 } else { -0.5 }).clamp(-500.0, 1200.0) as i16;
            if snap.sensor.has_pressure() {
                if hist.press_count == 0 {
                    hist.press_5m.fill(p10);
                    hist.press_count = 1;
                    hist.press_idx = 1;
                    last_press_sample = Instant::now();
                    rtc_dirty = true;
                } else if last_press_sample.elapsed() >= Duration::from_secs(300) {
                    last_press_sample = Instant::now();
                    let idx = (hist.press_idx as usize) % 36;
                    hist.press_5m[idx] = p10;
                    hist.press_idx = ((idx + 1) % 36) as u8;
                    if hist.press_count < 36 {
                        hist.press_count += 1;
                    }
                    rtc_dirty = true;
                }
            }
            // Record 30-minute sparkline samples (48 × 30m = 24h window).
            // Capability-adaptive: when no barometer is attached, reuse `press_24h` (0 extra RAM!)
            // for CO2 ppm (SCD4x/ENS160) or Power mW (INA219/INA226).
            let aux24: u16 = if snap.sensor.has_pressure() {
                p10
            } else if snap.has_co2_reading() {
                snap.co2_ppm
            } else if snap.has_power {
                (snap.power_w * 1000.0 + 0.5).clamp(0.0, 65535.0) as u16
            } else {
                0
            };
            if snap.sensor.has_temp() || snap.sensor.has_pressure() || snap.has_co2_reading() || snap.has_power {
                if hist.spark_count == 0 {
                    hist.temp_24h[0] = t10;
                    hist.press_24h[0] = aux24;
                    hist.spark_count = 1;
                    hist.spark_idx = 1;
                    last_spark_sample = Instant::now();
                    rtc_dirty = true;
                } else if last_spark_sample.elapsed() >= Duration::from_secs(1800) {
                    last_spark_sample = Instant::now();
                    let idx = (hist.spark_idx as usize) % 48;
                    hist.temp_24h[idx] = t10;
                    hist.press_24h[idx] = aux24;
                    hist.spark_idx = ((idx + 1) % 48) as u8;
                    if hist.spark_count < 48 {
                        hist.spark_count += 1;
                    }
                    rtc_dirty = true;
                }
            }
            if snap.sensor.has_pressure() {
                let oldest_p = if hist.press_count < 36 {
                    hist.press_5m[0] as f32 / 10.0
                } else {
                    hist.press_5m[(hist.press_idx as usize) % 36] as f32 / 10.0
                };
                snap.pressure_delta_3h = pres - oldest_p;
                snap.storm_alert = hist.press_count >= 2 && snap.pressure_delta_3h <= -3.0;
            } else {
                snap.pressure_delta_3h = 0.0;
                snap.storm_alert = false;
            }
            if rtc_dirty || last_rtc_save.elapsed() >= Duration::from_secs(60) {
                last_rtc_save = Instant::now();
                save_rtc(&snap, &hist, last_local_day, voc_baseline);
            }

            on_update(snap, hist);
        } else if !is_paused() && !warming_up {
            consec_err = consec_err.saturating_add(1);
            if consec_err >= 5 {
                if bus_khz >= 400 {
                    // Sticky 100 kHz downgrade if a 400 kHz bus experienced repeated read errors.
                    fast_ok = false;
                }
                warn!("Env sensor read failed 5x; recovering I2C bus...");
                active = None; // drops I2c so detect_i2c_sensor can run bus recovery next iteration
                if snap.connected {
                    snap.connected = false;
                    on_update(snap, hist);
                }
                continue;
            }
        }

        Timer::after(Duration::from_millis(1800)).await;
    }
}
