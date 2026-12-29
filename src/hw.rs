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

// --- `rtc_fast` post-mortem crash breadcrumb (zero SRAM2 DRAM cost) ---

pub const PHASE_BOOT: u8 = 1;
pub const PHASE_WIFI: u8 = 2;
pub const PHASE_MINING: u8 = 3;
pub const PHASE_OTA: u8 = 4;
pub const PHASE_FLASH_SAVE: u8 = 5;
pub const PHASE_REBOOT: u8 = 6;

const CRUMB_MAGIC: u32 = 0xC4D0_B4EA;

#[esp_hal::ram(unstable(rtc_fast, persistent))]
static mut CRASH_CRUMB: [u32; 4] = [0; 4];

fn phase_name(p: u8) -> &'static str {
    match p {
        PHASE_BOOT => "boot",
        PHASE_WIFI => "wifi",
        PHASE_MINING => "mining",
        PHASE_OTA => "ota",
        PHASE_FLASH_SAVE => "flash_save",
        PHASE_REBOOT => "reboot",
        _ => "unknown",
    }
}

/// Record the current firmware phase & uptime in `rtc_fast` for post-mortem diagnostics.
pub fn record_phase(phase: u8, uptime_secs: u32) {
    let p = phase as u32;
    let crc = CRUMB_MAGIC ^ p.rotate_left(7) ^ uptime_secs.rotate_right(3);
    unsafe {
        let base = (&raw mut CRASH_CRUMB).cast::<u32>();
        core::ptr::write_volatile(base, 0);
        core::ptr::write_volatile(base.add(1), p);
        core::ptr::write_volatile(base.add(2), uptime_secs);
        core::ptr::write_volatile(base.add(3), crc);
        core::ptr::write_volatile(base, CRUMB_MAGIC);
    }
}

/// Inspect the previous session's `rtc_fast` breadcrumb on boot.
/// Returns a concise summary (e.g. `"timg_wdt@mining(up=1240s)"`) only after an unexpected reset.
pub fn take_prev_crash_summary(reason: &str) -> String<48> {
    let mut out: String<48> = String::new();
    let (magic, phase, up, crc) = unsafe {
        let base = (&raw const CRASH_CRUMB).cast::<u32>();
        (
            core::ptr::read_volatile(base),
            core::ptr::read_volatile(base.add(1)),
            core::ptr::read_volatile(base.add(2)),
            core::ptr::read_volatile(base.add(3)),
        )
    };
    let expected = CRUMB_MAGIC ^ phase.rotate_left(7) ^ up.rotate_right(3);
    let unexpected_reason = matches!(reason, "timg_wdt" | "rtc_wdt" | "brownout" | "cpu1_cpu0");
    if magic == CRUMB_MAGIC && crc == expected {
        let ph = phase as u8;
        if unexpected_reason || (reason == "sw_reset" && ph != PHASE_REBOOT) {
            let _ = write!(out, "{}@{}(up={}s)", reason, phase_name(ph), up);
        }
    } else if unexpected_reason {
        let _ = write!(out, "{}", reason);
    }
    record_phase(PHASE_BOOT, 0);
    out
}

// --- `rtc_fast` Environmental history & daily extremes backup (survives OTA & sw_reset) ---

const RTC_ENV_MAGIC: u32 = 0xE47B_0151;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RtcEnvBackup {
    pub day: i32,
    pub extremes_valid: u8,
    pub press_count: u8,
    pub press_idx: u8,
    pub spark_count: u8,
    pub spark_idx: u8,
    pub min_temp_hhmm: [u8; 2],
    pub max_temp_hhmm: [u8; 2],
    pub min_press_hhmm: [u8; 2],
    pub max_press_hhmm: [u8; 2],
    pub min_hum_hhmm: [u8; 2],
    pub max_hum_hhmm: [u8; 2],
    pub _pad: [u8; 3],
    pub min_temp_c: f32,
    pub max_temp_c: f32,
    pub min_press_hpa: f32,
    pub max_press_hpa: f32,
    pub min_hum_pct: f32,
    pub max_hum_pct: f32,
    pub voc_baseline_kohm: f32,
    pub min_bus_v: f32,
    pub daily_mwh: f32,
    pub press_5m: [u16; 36],
    pub temp_24h: [i16; 48],
    pub press_24h: [u16; 48],
}

const _: () = assert!(core::mem::size_of::<RtcEnvBackup>() == 324);
const RTC_ENV_DATA_WORDS: usize = core::mem::size_of::<RtcEnvBackup>().div_ceil(4);
const RTC_ENV_SLOT_WORDS: usize = 2 + RTC_ENV_DATA_WORDS;

#[esp_hal::ram(unstable(rtc_fast, persistent))]
static mut RTC_ENV_WORDS: [u32; RTC_ENV_SLOT_WORDS] = [0; RTC_ENV_SLOT_WORDS];

fn rtc_env_crc(b: &RtcEnvBackup) -> u32 {
    let bytes = unsafe {
        core::slice::from_raw_parts(
            (b as *const RtcEnvBackup).cast::<u8>(),
            core::mem::size_of::<RtcEnvBackup>(),
        )
    };
    crate::config::crc32(bytes)
}

/// Persist environmental 24h charts, daily extremes, and VOC baseline in `rtc_fast` RAM
/// using word-by-word 32-bit bus writes (safe on ESP32 `RTC_FAST_MEM`, minimal stack).
pub fn save_rtc_env(b: &RtcEnvBackup) {
    let crc = rtc_env_crc(b);
    let src = (b as *const RtcEnvBackup).cast::<u32>();
    unsafe {
        let base = (&raw mut RTC_ENV_WORDS).cast::<u32>();
        core::ptr::write_volatile(base, 0);
        core::ptr::write_volatile(base.add(1), crc);
        for i in 0..RTC_ENV_DATA_WORDS {
            core::ptr::write_volatile(base.add(2 + i), core::ptr::read_unaligned(src.add(i)));
        }
        core::ptr::write_volatile(base, RTC_ENV_MAGIC);
    }
}

/// Clear `rtc_fast` environmental backup (called on factory reset so old history does not survive wipe).
pub fn clear_rtc_env() {
    unsafe {
        let base = (&raw mut RTC_ENV_WORDS).cast::<u32>();
        core::ptr::write_volatile(base, 0);
    }
}

// --- `rtc_fast` UI view persistence across OTA & software resets ---

const RTC_VIEW_MAGIC: u32 = 0x5649_5701;

#[esp_hal::ram(unstable(rtc_fast, persistent))]
static mut RTC_VIEW_WORDS: [u32; 2] = [0; 2];

/// Persist active UI view `(tab, env_page, spark_window, env_pinned)` in `rtc_fast` RAM.
pub fn save_rtc_view(tab: u8, env_page: u8, spark_window: u8, env_pinned: bool) {
    let packed = (tab as u32)
        | ((env_page as u32) << 8)
        | ((spark_window as u32) << 16)
        | ((u32::from(env_pinned)) << 24);
    unsafe {
        let base = (&raw mut RTC_VIEW_WORDS).cast::<u32>();
        core::ptr::write_volatile(base, 0);
        core::ptr::write_volatile(base.add(1), packed);
        core::ptr::write_volatile(base, RTC_VIEW_MAGIC ^ packed.rotate_left(13));
    }
}

/// Restore active UI view `(tab, env_page, spark_window, env_pinned)` if valid.
pub fn load_rtc_view() -> Option<(u8, u8, u8, bool)> {
    unsafe {
        let base = (&raw const RTC_VIEW_WORDS).cast::<u32>();
        let tag = core::ptr::read_volatile(base);
        let packed = core::ptr::read_volatile(base.add(1));
        if tag != (RTC_VIEW_MAGIC ^ packed.rotate_left(13)) {
            return None;
        }
        Some((
            (packed & 0xFF) as u8,
            ((packed >> 8) & 0xFF) as u8,
            ((packed >> 16) & 0xFF) as u8,
            ((packed >> 24) & 1) != 0,
        ))
    }
}

pub fn clear_rtc_view() {
    unsafe {
        let base = (&raw mut RTC_VIEW_WORDS).cast::<u32>();
        core::ptr::write_volatile(base, 0);
    }
}

/// Self-healing hardware reset of the classic ESP32 SHA peripheral (`DPORT_PERI_RST_EN` bit 1).
/// Wrapped in a critical section because `DPORT_PERI_RST_EN` is shared with AES/RSA.
pub fn reset_sha_peripheral() {
    critical_section::with(|_| unsafe {
        let dport = &*esp_hal::peripherals::DPORT::PTR;
        dport.peri_clk_en().modify(|_, w| w.crypto_sha_clk_en().set_bit());
        dport.peri_rst_en().modify(|_, w| w.crypto_sha_rst().set_bit());
        for _ in 0..64 {
            core::arch::asm!("nop");
        }
        dport.peri_rst_en().modify(|_, w| w.crypto_sha_rst().clear_bit());
        for _ in 0..32 {
            core::arch::asm!("nop");
        }
    });
}

/// Start a soft hardware cosine-wave chime on CYD onboard speaker DAC2 (`GPIO26`) without touching
/// DAC1 (`GPIO25`, which is XPT2046 Touch CLK). `fstep`: ~130 Hz per step (e.g. 6 ≈ 780 Hz, 9 ≈ 1170 Hz).
pub fn dac2_chime_start(fstep: u16) {
    critical_section::with(|_| unsafe {
        let rtcio = &*esp_hal::peripherals::RTC_IO::PTR;
        let sens = &*esp_hal::peripherals::SENS::PTR;
        // Clear SAR1_DAC_XPD_FSM so ADC1 (LDR) reads never re-power DAC2 after stop (ESP-IDF dac_ll.h).
        sens.sar_meas_ctrl2()
            .modify(|_, w| w.sar1_dac_xpd_fsm().bits(0));
        rtcio.enable_w1tc().write(|w| w.bits(1 << (7 + 14))); // RTC GPIO7 = GPIO26
        rtcio.pad_dac(1).modify(|_, w| {
            w.mux_sel()
                .set_bit()
                .fun_sel()
                .bits(0)
                .fun_ie()
                .clear_bit()
                .rue()
                .clear_bit()
                .rde()
                .clear_bit()
                .xpd_dac()
                .set_bit()
                .dac_xpd_force()
                .set_bit()
        });
        sens.sar_dac_ctrl1().modify(|_, w| {
            w.dac_dig_force()
                .clear_bit()
                .sw_tone_en()
                .set_bit()
                .sw_fstep()
                .bits(fstep)
        });
        sens.sar_dac_ctrl2().modify(|_, w| {
            w.dac_cw_en1()
                .clear_bit()
                .dac_cw_en2()
                .set_bit()
                .dac_scale2()
                .bits(2) // 1/4 amplitude (gentle speaker chime)
                .dac_inv2()
                .bits(2) // unsigned offset cosine
                .dac_dc2()
                .bits(0)
        });
    });
}

/// Power down CYD speaker DAC2 (`GPIO26`) cleanly (zero quiescent current/hiss or ADC1 click).
pub fn dac2_chime_stop() {
    critical_section::with(|_| unsafe {
        let rtcio = &*esp_hal::peripherals::RTC_IO::PTR;
        let sens = &*esp_hal::peripherals::SENS::PTR;
        sens.sar_meas_ctrl2()
            .modify(|_, w| w.sar1_dac_xpd_fsm().bits(0));
        sens.sar_dac_ctrl2().modify(|_, w| w.dac_cw_en2().clear_bit());
        sens.sar_dac_ctrl1().modify(|_, w| w.sw_tone_en().clear_bit());
        rtcio.pad_dac(1).modify(|_, w| {
            w.xpd_dac()
                .clear_bit()
                .dac_xpd_force()
                .clear_bit()
                .mux_sel()
                .clear_bit()
                .rue()
                .clear_bit()
                .rde()
                .set_bit() // Pull GPIO26 low while idle so SC8002B speaker amp doesn't pick up SPI/Wi-Fi buzz
        });
    });
}

/// Restore `rtc_fast` environmental history/extremes if magic + CRC32 match (survives OTA/sw_reset).
pub fn load_rtc_env() -> Option<RtcEnvBackup> {
    unsafe {
        let base = (&raw const RTC_ENV_WORDS).cast::<u32>();
        if core::ptr::read_volatile(base) != RTC_ENV_MAGIC {
            return None;
        }
        let stored_crc = core::ptr::read_volatile(base.add(1));
        let mut data = core::mem::MaybeUninit::<RtcEnvBackup>::zeroed();
        let dst = data.as_mut_ptr().cast::<u32>();
        for i in 0..RTC_ENV_DATA_WORDS {
            core::ptr::write_unaligned(dst.add(i), core::ptr::read_volatile(base.add(2 + i)));
        }
        let data = data.assume_init();
        if rtc_env_crc(&data) == stored_crc {
            Some(data)
        } else {
            None
        }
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
