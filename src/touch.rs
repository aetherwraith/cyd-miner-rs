//! `XPT2046` resistive touchscreen driver with DCLK pacing (`<= 2 MHz`) and 3-sample median filter.

use esp_hal::gpio::{Input, Output};

pub struct TouchXpt2046<'d> {
    pub clk: Output<'d>,
    pub cs: Output<'d>,
    pub mosi: Output<'d>,
    pub miso: Input<'d>,
    pub irq: Input<'d>,
}

#[inline(always)]
fn pace_half_clock() {
    // ~240 MHz CPU: ~60 NOP cycles keeps DCLK <= 2 MHz per XPT2046 datasheet under -Os.
    for _ in 0..60 {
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
