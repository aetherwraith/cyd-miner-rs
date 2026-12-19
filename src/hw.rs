//! Low-level ESP32 hardware helpers: TSENS thermal ADC, reset-reason telemetry, and `rtc_fast` boot guard.

use core::fmt::Write;
use esp_hal::delay::Delay;
use esp_hal::rtc_cntl::SocResetReason;
use esp_hal::rtc_cntl::reset_reason;
use esp_hal::system::Cpu;
use heapless::String;

/// 12-character lowercase hex base MAC address (matches AltiTemp `device_id` / Wotcha `sensorId`).
pub fn device_mac_id() -> String<12> {
    let mut out: String<12> = String::new();
    for b in esp_hal::efuse::base_mac_address().as_bytes() {
        let _ = write!(out, "{:02x}", b);
    }
    out
}

const FORCE_AP_TOKEN: u32 = 0xCAFE_A901;
const BOOT_LOOP_TOKEN: u32 = 0xDEAD_C4D0;

#[esp_hal::ram(unstable(rtc_fast, persistent))]
static mut FORCE_AP_MAGIC: u32 = 0;

#[esp_hal::ram(unstable(rtc_fast, persistent))]
static mut BOOT_LOOP_MAGIC: u32 = 0;

#[esp_hal::ram(unstable(rtc_fast, persistent))]
static mut BOOT_LOOP_COUNT: u32 = 0;

pub fn take_force_ap() -> bool {
    unsafe {
        let p = &raw mut FORCE_AP_MAGIC;
        let v = core::ptr::read_volatile(p);
        core::ptr::write_volatile(p, 0);
        v == FORCE_AP_TOKEN
    }
}

pub fn set_force_ap() {
    unsafe {
        core::ptr::write_volatile(&raw mut FORCE_AP_MAGIC, FORCE_AP_TOKEN);
    }
}

pub fn record_boot_attempt() -> u32 {
    unsafe {
        let pm = &raw mut BOOT_LOOP_MAGIC;
        let pc = &raw mut BOOT_LOOP_COUNT;
        if core::ptr::read_volatile(pm) == BOOT_LOOP_TOKEN {
            let next = core::ptr::read_volatile(pc).saturating_add(1);
            core::ptr::write_volatile(pc, next);
            next
        } else {
            core::ptr::write_volatile(pm, BOOT_LOOP_TOKEN);
            core::ptr::write_volatile(pc, 1);
            1
        }
    }
}

pub fn clear_boot_loop_guard() {
    unsafe {
        core::ptr::write_volatile(&raw mut BOOT_LOOP_MAGIC, 0);
        core::ptr::write_volatile(&raw mut BOOT_LOOP_COUNT, 0);
    }
}

/// Human-readable reset cause of CPU0 for diagnostics and Safe-Mode triage.
pub fn reset_reason_str() -> &'static str {
    match reset_reason(Cpu::ProCpu) {
        Some(SocResetReason::ChipPowerOn) => "power_on",
        Some(SocResetReason::CoreSw | SocResetReason::Cpu0Sw) => "sw_reset",
        Some(SocResetReason::CoreMwdt0 | SocResetReason::CoreMwdt1 | SocResetReason::CpuMwdt0) => {
            "timg_wdt"
        }
        Some(SocResetReason::CoreRtcWdt | SocResetReason::Cpu0RtcWdt | SocResetReason::SysRtcWdt) => {
            "rtc_wdt"
        }
        Some(SocResetReason::SysBrownOut) => "brownout",
        Some(SocResetReason::CoreDeepSleep) => "deep_sleep",
        Some(SocResetReason::CoreSdio) => "sdio",
        Some(SocResetReason::Cpu1Cpu0) => "cpu1_cpu0",
        None => "unknown",
    }
}

/// Perform a tightly-timed (~155 µs) ESP32 internal TSENS reading in degrees Celsius.
///
/// Restores `tsens_power_up` / `tsens_power_up_force` to their prior state so we neither
/// leave TSENS unnecessarily powered before Wi-Fi starts nor disrupt `libphy` TSENS tracking.
pub fn read_tsens_celsius() -> Option<f32> {
    let sens = esp_hal::peripherals::SENS::regs();
    let delay = Delay::new();

    let prev = critical_section::with(|_| {
        let prev = sens.sar_tsens_ctrl().read();
        sens.sar_tsens_ctrl().modify(|_, w| unsafe {
            w.tsens_clk_div().bits(2);
            w.tsens_clk_gated().set_bit();
            w.tsens_power_up_force().set_bit();
            w.tsens_power_up().clear_bit();
            w.tsens_dump_out().clear_bit()
        });
        sens.sar_tsens_ctrl()
            .modify(|_, w| w.tsens_power_up().set_bit());
        prev
    });

    delay.delay_micros(150);

    // If Wi-Fi PHY calibration preempted TSENS mid-sample, back off untouched without clobbering libphy.
    let preempted = critical_section::with(|_| {
        if sens.sar_tsens_ctrl().read().tsens_power_up_force().bit_is_clear() {
            true
        } else {
            sens.sar_tsens_ctrl()
                .modify(|_, w| w.tsens_dump_out().set_bit());
            false
        }
    });
    if preempted {
        return None;
    }

    // Manual `tsens_dump_out` latches `tsens_out` directly within ~5 µs without asserting `tsens_rdy_out`.
    delay.delay_micros(5);

    let raw = critical_section::with(|_| {
        if sens.sar_tsens_ctrl().read().tsens_power_up_force().bit_is_clear() {
            return None;
        }
        let raw = sens.sar_slave_addr3().read().tsens_out().bits();
        sens.sar_tsens_ctrl().modify(|_, w| unsafe {
            w.tsens_clk_div().bits(prev.tsens_clk_div().bits());
            w.tsens_clk_gated().bit(prev.tsens_clk_gated().bit_is_set());
            w.tsens_dump_out().clear_bit();
            w.tsens_power_up().bit(prev.tsens_power_up().bit_is_set());
            w.tsens_power_up_force().bit(prev.tsens_power_up_force().bit_is_set())
        });
        Some(raw)
    })?;

    if raw > 0 && raw < 255 {
        Some(((raw as f32) - 32.0) / 1.8)
    } else {
        None
    }
}
