//! Unified CYD touchscreen driver with automatic boot-time detection:
//! - `CST820` / `CST816` capacitive touch (`ESP32-2432S028C`) over hardware `I2C1` @ 400 kHz (`0x15`)
//!   on `SDA=GPIO33, SCL=GPIO32, RST=GPIO25, INT=GPIO36` (with `DisAutoSleep` + direct `0x02` polling).
//! - `XPT2046` resistive touch (`ESP32-2432S028R`) over paced bit-banged SPI (`<= 2 MHz`) on
//!   `CLK=GPIO25, CS=GPIO33, MOSI=GPIO32, MISO=GPIO39, IRQ=GPIO36` with 3-sample median filter.

use esp_hal::Blocking;
use esp_hal::delay::Delay;
use esp_hal::gpio::{AnyPin, Flex, Input, InputConfig, Level, Output, OutputConfig};
use esp_hal::i2c::master::{Config as I2cConfig, I2c, SoftwareTimeout};
use esp_hal::peripherals::I2C1;
use esp_hal::time::{Duration as HalDuration, Rate};

#[inline(always)]
fn pace_half_clock() {
    // ~240 MHz CPU: ~18 NOP cycles keeps XPT2046 DCLK ~1.8 MHz (within 2.0-2.5 MHz spec, ~3.3x faster).
    for _ in 0..18 {
        unsafe { core::arch::asm!("nop", options(nomem, nostack, preserves_flags)) };
    }
}

#[inline(always)]
fn median3(mut a: i32, mut b: i32, mut c: i32) -> i32 {
    if a > b {
        core::mem::swap(&mut a, &mut b);
    }
    if b > c {
        core::mem::swap(&mut b, &mut c);
    }
    if a > b {
        core::mem::swap(&mut a, &mut b);
    }
    b
}

pub struct TouchXpt2046<'d> {
    clk: Output<'d>,
    cs: Flex<'d>,
    mosi: Flex<'d>,
    miso: Input<'d>,
    irq: Input<'d>,
}

impl<'d> TouchXpt2046<'d> {
    fn transfer_byte(&mut self, out: u8) -> u8 {
        let mut inp = 0u8;
        for bit in (0..8).rev() {
            if (out >> bit) & 1 != 0 {
                self.mosi.set_high();
            } else {
                self.mosi.set_low();
            }
            pace_half_clock();
            self.clk.set_high();
            pace_half_clock();
            inp = (inp << 1) | u8::from(self.miso.is_high());
            self.clk.set_low();
        }
        inp
    }

    fn read_channel(&mut self, cmd: u8) -> u16 {
        self.transfer_byte(cmd);
        pace_half_clock();
        let hi = self.transfer_byte(0x00) as u16;
        let lo = self.transfer_byte(0x00) as u16;
        (((hi & 0x7F) << 8) | lo) >> 3
    }

    fn sample_inner(&mut self, power_down: bool) -> Option<(u16, u16)> {
        let z1 = self.read_channel(0xB1);
        if z1 < 100 {
            return None;
        }
        let x_raw = self.read_channel(0xD1);
        // Fold PD0=0 (`0x90`) into the final sample to re-enable PENIRQ without an extra dummy transfer.
        let y_raw = self.read_channel(if power_down { 0x90 } else { 0x91 });
        if x_raw == 0 || x_raw >= 4095 || y_raw == 0 || y_raw >= 4095 {
            return None;
        }
        Some((x_raw, y_raw))
    }

    pub fn poll_raw(&mut self) -> Option<(u16, u16)> {
        if self.irq.is_high() {
            return None;
        }
        self.cs.set_low();
        let res = (|| {
            let s0 = self.sample_inner(false)?;
            let s1 = self.sample_inner(false)?;
            let s2 = self.sample_inner(true)?;
            Some((
                median3(s0.0 as i32, s1.0 as i32, s2.0 as i32) as u16,
                median3(s0.1 as i32, s1.1 as i32, s2.1 as i32) as u16,
            ))
        })();
        if res.is_none() {
            // Early-return path skipped `0x90`; re-enable PENIRQ cleanly.
            let _ = self.read_channel(0x80);
        }
        self.cs.set_high();
        res
    }

    pub fn poll(&mut self, cal: [u16; 4], flip: bool) -> Option<(i32, i32)> {
        let (x_raw, y_raw) = self.poll_raw()?;
        let x_span = cal[1] as i32 - cal[0] as i32;
        let y_span = cal[3] as i32 - cal[2] as i32;
        let x_span = if x_span.abs() < 100 {
            if x_span < 0 { -100 } else { 100 }
        } else {
            x_span
        };
        let y_span = if y_span.abs() < 100 {
            if y_span < 0 { -100 } else { 100 }
        } else {
            y_span
        };
        let x = ((x_raw as i32 - cal[0] as i32) * 320 / x_span).clamp(0, 319);
        let y = ((y_raw as i32 - cal[2] as i32) * 240 / y_span).clamp(0, 239);
        Some(if flip { (319 - x, 239 - y) } else { (x, y) })
    }
}

pub struct TouchCst820<'d> {
    _rst: Output<'d>,
    i2c: I2c<'d, Blocking>,
    _miso: Input<'d>,
    _irq: Input<'d>,
    chip_id: u8,
}

impl<'d> TouchCst820<'d> {
    const ADDR: u8 = 0x15;

    pub fn chip_id(&self) -> u8 {
        self.chip_id
    }

    /// Poll `0x02..0x06` directly over hardware `I2C1` (400 kHz, ~150 us) instead of gating on the
    /// ~1 ms `TP_INT` pulse, so 25 Hz polling catches 100% of taps and 750 ms long-presses cleanly.
    pub fn poll(&mut self, flip: bool) -> Option<(i32, i32)> {
        let mut buf = [0u8; 5];
        if self.i2c.write_read(Self::ADDR, &[0x02], &mut buf).is_err() {
            return None;
        }
        let points = buf[0] & 0x0F;
        let event = buf[1] >> 6; // 0=Down, 1=LiftUp, 2=Contact
        if points == 0 || event == 1 {
            return None;
        }
        // Native CST820 portrait coordinates: px in 0..239, py in 0..319.
        // Map to CYD landscape 320x240 matching `disp_rotation(flip)`.
        let px = ((((buf[1] & 0x0F) as i32) << 8) | (buf[2] as i32)).clamp(0, 239);
        let py = ((((buf[3] & 0x0F) as i32) << 8) | (buf[4] as i32)).clamp(0, 319);
        let x = py.clamp(0, 319);
        let y = (239 - px).clamp(0, 239);
        Some(if flip { (319 - x, 239 - y) } else { (x, y) })
    }
}

pub enum CydTouch<'d> {
    Xpt2046(TouchXpt2046<'d>),
    Cst820(TouchCst820<'d>),
}

impl<'d> CydTouch<'d> {
    /// Auto-detect `CST820` (`ESP32-2432S028C` over hardware `I2C1` @ 400 kHz) vs `XPT2046`
    /// (`ESP32-2432S028R` over bit-banged SPI) on the shared CYD touch pins.
    pub fn detect(
        mut i2c1: I2C1<'d>,
        clk_rst: AnyPin<'d>,
        mut cs_sda: AnyPin<'d>,
        mut mosi_scl: AnyPin<'d>,
        miso_pin: AnyPin<'d>,
        irq_pin: AnyPin<'d>,
    ) -> Self {
        let mut rst = Output::new(clk_rst, Level::High, OutputConfig::default());
        let miso = Input::new(miso_pin, InputConfig::default());
        let irq = Input::new(irq_pin, InputConfig::default());

        // Reset pulse for CST820 (>=50 ms post-reset settle per CST816/CST820 spec).
        let delay = Delay::new();
        rst.set_low();
        delay.delay_millis(5);
        rst.set_high();
        delay.delay_millis(55);

        let i2c_cfg = I2cConfig::default()
            .with_frequency(Rate::from_khz(400))
            .with_software_timeout(SoftwareTimeout::Transaction(HalDuration::from_millis(10)));

        // Single I2C1 init (no drop/re-init SDA/SCL glitch) with 1 wakeup retry for sleepy CST820 dies.
        let mut i2c_opt = I2c::new(i2c1.reborrow(), i2c_cfg)
            .ok()
            .map(|b| b.with_sda(cs_sda.reborrow()).with_scl(mosi_scl.reborrow()));
        let mut detected_cid = None;
        if let Some(ref mut probe) = i2c_opt {
            let mut cid = [0u8; 1];
            for attempt in 0..2 {
                if attempt > 0 {
                    delay.delay_millis(15);
                }
                if probe
                    .write_read(TouchCst820::ADDR, &[0xA7], &mut cid)
                    .is_ok()
                    && matches!(cid[0], 0xB4..=0xB7)
                {
                    let _ = probe.write(TouchCst820::ADDR, &[0xFE, 0x01]);
                    let _ = probe.write(TouchCst820::ADDR, &[0xFA, 0x70]);
                    detected_cid = Some(cid[0]);
                    break;
                }
            }
        }
        drop(i2c_opt);

        if let Some(chip_id) = detected_cid
            && let Ok(i2c) = I2c::new(i2c1, i2c_cfg)
        {
            let i2c = i2c.with_sda(cs_sda).with_scl(mosi_scl);
            return Self::Cst820(TouchCst820 {
                _rst: rst,
                i2c,
                _miso: miso,
                _irq: irq,
                chip_id,
            });
        }

        // Fall back cleanly to XPT2046 resistive SPI (push-pull CS/MOSI/CLK).
        let pp_cfg = OutputConfig::default();
        rst.set_low();
        let mut cs = Flex::new(cs_sda);
        cs.set_high();
        cs.apply_output_config(&pp_cfg);
        cs.set_output_enable(true);
        let mut mosi = Flex::new(mosi_scl);
        mosi.set_low();
        mosi.apply_output_config(&pp_cfg);
        mosi.set_output_enable(true);
        Self::Xpt2046(TouchXpt2046 {
            clk: rst,
            cs,
            mosi,
            miso,
            irq,
        })
    }

    pub const fn is_capacitive(&self) -> bool {
        matches!(self, Self::Cst820(_))
    }

    pub const fn driver_name(&self) -> &'static str {
        match self {
            Self::Cst820(_) => "CST820",
            Self::Xpt2046(_) => "XPT2046",
        }
    }

    pub fn poll_raw(&mut self) -> Option<(u16, u16)> {
        match self {
            Self::Xpt2046(t) => t.poll_raw(),
            Self::Cst820(_) => None,
        }
    }

    pub fn poll(&mut self, cal: [u16; 4], flip: bool) -> Option<(i32, i32)> {
        match self {
            Self::Xpt2046(t) => t.poll(cal, flip),
            Self::Cst820(t) => t.poll(flip),
        }
    }
}
