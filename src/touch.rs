//! Unified CYD touchscreen driver with automatic boot-time detection:
//! - `CST820` / `CST816` capacitive touch (`ESP32-2432S028C`) over bit-banged I2C (`0x15`) on
//!   `SDA=GPIO33, SCL=GPIO32, RST=GPIO25, INT=GPIO36`.
//! - `XPT2046` resistive touch (`ESP32-2432S028R`) over paced bit-banged SPI (`<= 2 MHz`) on
//!   `CLK=GPIO25, CS=GPIO33, MOSI=GPIO32, MISO=GPIO39, IRQ=GPIO36` with 3-sample median filter.

use esp_hal::delay::Delay;
use esp_hal::gpio::{AnyPin, DriveMode, Flex, Input, InputConfig, Level, Output, OutputConfig, Pull};

#[inline(always)]
fn pace_half_clock() {
    // ~240 MHz CPU: ~60 NOP cycles keeps XPT2046 DCLK <= 2 MHz under -Os.
    for _ in 0..60 {
        unsafe { core::arch::asm!("nop", options(nomem, nostack, preserves_flags)) };
    }
}

#[inline(always)]
fn i2c_delay() {
    // ~2.5 us quarter-period (~100 kHz bit-banged I2C for CST820).
    for _ in 0..150 {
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

    fn sample_inner(&mut self) -> Option<(u16, u16)> {
        let z1 = self.read_channel(0xB1);
        if z1 < 100 {
            return None;
        }
        let x_raw = self.read_channel(0xD1);
        let y_raw = self.read_channel(0x91);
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
            let s0 = self.sample_inner()?;
            let s1 = self.sample_inner()?;
            let s2 = self.sample_inner()?;
            Some((
                median3(s0.0 as i32, s1.0 as i32, s2.0 as i32) as u16,
                median3(s0.1 as i32, s1.1 as i32, s2.1 as i32) as u16,
            ))
        })();
        let _ = self.read_channel(0x80);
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
    sda: Flex<'d>,
    scl: Flex<'d>,
    _miso: Input<'d>,
    irq: Input<'d>,
    chip_id: u8,
}

impl<'d> TouchCst820<'d> {
    const ADDR: u8 = 0x15;

    fn i2c_start(sda: &mut Flex<'d>, scl: &mut Flex<'d>) {
        sda.set_high();
        scl.set_high();
        i2c_delay();
        sda.set_low();
        i2c_delay();
        scl.set_low();
        i2c_delay();
    }

    fn i2c_stop(sda: &mut Flex<'d>, scl: &mut Flex<'d>) {
        sda.set_low();
        i2c_delay();
        scl.set_high();
        i2c_delay();
        sda.set_high();
        i2c_delay();
    }

    fn i2c_write_byte(sda: &mut Flex<'d>, scl: &mut Flex<'d>, byte: u8) -> bool {
        for bit in (0..8).rev() {
            if (byte >> bit) & 1 != 0 {
                sda.set_high();
            } else {
                sda.set_low();
            }
            i2c_delay();
            scl.set_high();
            i2c_delay();
            scl.set_low();
            i2c_delay();
        }
        sda.set_high(); // release SDA for ACK
        i2c_delay();
        scl.set_high();
        i2c_delay();
        let ack = sda.is_low();
        scl.set_low();
        i2c_delay();
        ack
    }

    fn i2c_read_byte(sda: &mut Flex<'d>, scl: &mut Flex<'d>, send_ack: bool) -> u8 {
        sda.set_high();
        let mut val = 0u8;
        for _ in 0..8 {
            i2c_delay();
            scl.set_high();
            i2c_delay();
            val = (val << 1) | u8::from(sda.is_high());
            scl.set_low();
        }
        if send_ack {
            sda.set_low();
        } else {
            sda.set_high();
        }
        i2c_delay();
        scl.set_high();
        i2c_delay();
        scl.set_low();
        sda.set_high();
        i2c_delay();
        val
    }

    fn read_regs(sda: &mut Flex<'d>, scl: &mut Flex<'d>, reg: u8, out: &mut [u8]) -> bool {
        Self::i2c_start(sda, scl);
        if !Self::i2c_write_byte(sda, scl, Self::ADDR << 1)
            || !Self::i2c_write_byte(sda, scl, reg)
        {
            Self::i2c_stop(sda, scl);
            return false;
        }
        Self::i2c_start(sda, scl);
        if !Self::i2c_write_byte(sda, scl, (Self::ADDR << 1) | 1) {
            Self::i2c_stop(sda, scl);
            return false;
        }
        let last = out.len().saturating_sub(1);
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = Self::i2c_read_byte(sda, scl, i < last);
        }
        Self::i2c_stop(sda, scl);
        true
    }

    pub fn chip_id(&self) -> u8 {
        self.chip_id
    }

    pub fn poll(&mut self, flip: bool) -> Option<(i32, i32)> {
        if self.irq.is_high() {
            return None;
        }
        let mut buf = [0u8; 5];
        if !Self::read_regs(&mut self.sda, &mut self.scl, 0x02, &mut buf) {
            return None;
        }
        let points = buf[0] & 0x0F;
        if points == 0 {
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
    /// Auto-detect `CST820` (`ESP32-2432S028C`) vs `XPT2046` (`ESP32-2432S028R`) on the shared CYD touch pins.
    pub fn detect(
        clk_rst: AnyPin<'d>,
        cs_sda: AnyPin<'d>,
        mosi_scl: AnyPin<'d>,
        miso_pin: AnyPin<'d>,
        irq_pin: AnyPin<'d>,
    ) -> Self {
        let mut rst = Output::new(clk_rst, Level::High, OutputConfig::default());
        let od_cfg = OutputConfig::default()
            .with_drive_mode(DriveMode::OpenDrain)
            .with_pull(Pull::Up);
        let mut sda = Flex::new(cs_sda);
        sda.set_high();
        sda.apply_output_config(&od_cfg);
        sda.set_output_enable(true);
        sda.set_input_enable(true);

        let mut scl = Flex::new(mosi_scl);
        scl.set_high();
        scl.apply_output_config(&od_cfg);
        scl.set_output_enable(true);
        scl.set_input_enable(true);

        let miso = Input::new(miso_pin, InputConfig::default());
        let irq = Input::new(irq_pin, InputConfig::default());

        // Reset pulse for CST820 (harmless for XPT2046 since CS/SDA stays high).
        let delay = Delay::new();
        rst.set_low();
        delay.delay_millis(5);
        rst.set_high();
        delay.delay_millis(40);

        let mut cid = [0u8; 1];
        if TouchCst820::read_regs(&mut sda, &mut scl, 0xA7, &mut cid)
            && matches!(cid[0], 0xB4..=0xB7)
        {
            return Self::Cst820(TouchCst820 {
                _rst: rst,
                sda,
                scl,
                _miso: miso,
                irq,
                chip_id: cid[0],
            });
        }

        // Fall back cleanly to XPT2046 resistive SPI (push-pull CS/MOSI/CLK).
        let pp_cfg = OutputConfig::default();
        rst.set_low();
        sda.set_high();
        sda.apply_output_config(&pp_cfg);
        sda.set_output_enable(true);
        scl.set_low();
        scl.apply_output_config(&pp_cfg);
        scl.set_output_enable(true);
        Self::Xpt2046(TouchXpt2046 {
            clk: rst,
            cs: sda,
            mosi: scl,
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
