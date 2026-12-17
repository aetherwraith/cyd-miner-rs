#![no_std]
#![no_main]
#![deny(
    clippy::mem_forget,
    reason = "mem::forget is generally not safe to do with esp_hal types, especially those \
    holding buffers for the duration of a data transfer."
)]
#![deny(clippy::large_stack_frames)]

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use cyd_miner_rs::sha256_miner::{
    PreparedHeader, hash_to_difficulty, mine_chunk_hw, mine_chunk_sw, sha256d,
};
use cyd_miner_rs::ui::{ScreenTab, UiSnapshot, draw_full, draw_update};
use embassy_executor::Spawner;
use embassy_time::{Duration, Instant, Timer};
use embedded_hal_bus::spi::ExclusiveDevice;
use esp_backtrace as _;
use esp_hal::clock::CpuClock;
use esp_hal::delay::Delay;
use esp_hal::gpio::{Input, InputConfig, Level, Output, OutputConfig, Pull};
use esp_hal::sha::Sha;
use esp_hal::spi::Mode;
use esp_hal::spi::master::{Config as SpiConfig, Spi};
use esp_hal::system::{CpuControl, Stack};
use esp_hal::time::Rate;
use esp_hal::timer::timg::TimerGroup;
use log::info;
use mipidsi::Builder;
use mipidsi::interface::SpiInterface;
use mipidsi::models::ILI9341Rgb565;
use mipidsi::options::{ColorInversion, ColorOrder, Orientation, Rotation};

extern crate alloc;

esp_bootloader_esp_idf::esp_app_desc!();

/// Bitcoin Genesis Block header (80 bytes, nonce = 2083236893 = 0x7c2bac1d).
fn genesis_header() -> [u8; 80] {
    let mut h = [0u8; 80];
    // version = 1 (LE)
    h[0..4].copy_from_slice(&1u32.to_le_bytes());
    // prev_block = 0
    // merkle_root (internal byte order, reversed from 4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b)
    let merkle: [u8; 32] = [
        0x3b, 0xa3, 0xed, 0xfd, 0x7a, 0x7b, 0x12, 0xb2,
        0x7a, 0xc7, 0x2c, 0x3e, 0x67, 0x76, 0x8f, 0x61,
        0x7f, 0xc8, 0x1b, 0xc3, 0x88, 0x8a, 0x51, 0x32,
        0x3a, 0x9f, 0xb8, 0xaa, 0x4b, 0x1e, 0x5e, 0x4a,
    ];
    h[36..68].copy_from_slice(&merkle);
    // ntime = 1231006505 (0x495fab29)
    h[68..72].copy_from_slice(&1231006505u32.to_le_bytes());
    // nbits = 0x1d00ffff
    h[72..76].copy_from_slice(&0x1d00_ffffu32.to_le_bytes());
    // nonce = 2083236893
    h[76..80].copy_from_slice(&2083236893u32.to_le_bytes());
    h
}

fn verify_genesis(sha: &mut Sha<'_>) -> bool {
    let hdr = genesis_header();
    let full = sha256d(&hdr);
    // Genesis hash ends in 0x00, 0x00, 0x00, 0x00, 0x19... in LE (bytes 27..32 == 0)
    let full_ok = full[28..32] == [0, 0, 0, 0];

    let prep = PreparedHeader::from_header(&hdr);
    let sw_hit = mine_chunk_sw(&prep, 2083236890, 10);
    let sw_ok = matches!(sw_hit, Some((2083236893, _)));

    let hw_hit = mine_chunk_hw(sha, &hdr, 2083236890, 10);
    let hw_ok = matches!(hw_hit, Some((2083236893, _)));

    info!(
        "Genesis self-test: full={} sw={} hw={}",
        full_ok, sw_ok, hw_ok
    );
    full_ok && sw_ok && hw_ok
}

// Shared atomic counters between Core 1 (SW miner) and Core 0 (HW + UI)
static SW_HASHES: AtomicU32 = AtomicU32::new(0);
static HW_HASHES: AtomicU32 = AtomicU32::new(0);
static CORE1_RUNNING: AtomicBool = AtomicBool::new(false);
static BEST_DIFF_MILLI: AtomicU32 = AtomicU32::new(0);

static mut APP_CORE_STACK: Stack<8192> = Stack::new();

fn update_best_diff(hash: &[u8; 32]) {
    let diff = hash_to_difficulty(hash);
    let milli = (diff * 1000.0).min(u32::MAX as f64) as u32;
    let mut prev = BEST_DIFF_MILLI.load(Ordering::Relaxed);
    while milli > prev {
        match BEST_DIFF_MILLI.compare_exchange_weak(
            prev,
            milli,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(cur) => prev = cur,
        }
    }
}

/// Read XPT2046 touch controller via bit-banged SPI (CYD uses separate pins:
/// CLK=25, CS=33, MOSI=32, MISO=39, IRQ=36). Returns `Some((x_px, y_px))` in 320x240 space.
struct TouchXpt2046<'d> {
    clk: Output<'d>,
    cs: Output<'d>,
    mosi: Output<'d>,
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
            self.clk.set_high();
            inp = (inp << 1) | u8::from(self.miso.is_high());
            self.clk.set_low();
        }
        inp
    }

    fn read_channel(&mut self, cmd: u8) -> u16 {
        self.transfer_byte(cmd);
        let hi = self.transfer_byte(0x00) as u16;
        let lo = self.transfer_byte(0x00) as u16;
        ((hi << 8) | lo) >> 3
    }

    fn poll(&mut self) -> Option<(i32, i32)> {
        if self.irq.is_high() {
            return None;
        }
        self.cs.set_low();
        let z1 = self.read_channel(0xB1);
        let x_raw = self.read_channel(0xD1);
        let y_raw = self.read_channel(0x91);
        let _ = self.read_channel(0x80); // power down IRQ enable
        self.cs.set_high();

        if z1 < 100 || x_raw == 0 || y_raw >= 4095 {
            return None;
        }
        // Standard CYD landscape calibration
        let x = ((x_raw as i32 - 300) * 320 / 3500).clamp(0, 319);
        let y = ((y_raw as i32 - 300) * 240 / 3500).clamp(0, 239);
        Some((x, y))
    }
}

#[allow(
    clippy::large_stack_frames,
    reason = "display buffer and initialization live in main"
)]
#[esp_rtos::main]
async fn main(_spawner: Spawner) -> ! {
    esp_println::println!("CYD-MINER-RS: early boot");
    esp_println::logger::init_logger(log::LevelFilter::Info);

    let config = esp_hal::Config::default().with_cpu_clock(CpuClock::max());
    let peripherals = esp_hal::init(config);

    esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: 98768);
    esp_println::println!("CYD-MINER-RS: heap ok");

    let timg0 = TimerGroup::new(peripherals.TIMG0);
    esp_rtos::start(timg0.timer0);

    info!("cyd-miner-rs booting on ESP32-2432S028R...");

    // Active-low RGB LED (R=4, G=17, B=16)
    let mut led_r = Output::new(peripherals.GPIO4, Level::High, OutputConfig::default());
    let mut led_g = Output::new(peripherals.GPIO17, Level::High, OutputConfig::default());
    let mut led_b = Output::new(peripherals.GPIO16, Level::High, OutputConfig::default());
    // Boot glow: Rust orange (R on, G off/dim)
    led_r.set_low();

    // Backlight GPIO 21 ON
    let _bl = Output::new(peripherals.GPIO21, Level::High, OutputConfig::default());

    // Display SPI2: SCLK=14, MOSI=13, MISO=12, CS=15, DC=2
    let spi = Spi::new(
        peripherals.SPI2,
        SpiConfig::default()
            .with_frequency(Rate::from_mhz(40))
            .with_mode(Mode::_0),
    )
    .expect("SPI2 init")
    .with_sck(peripherals.GPIO14)
    .with_mosi(peripherals.GPIO13)
    .with_miso(peripherals.GPIO12);

    let cs = Output::new(peripherals.GPIO15, Level::High, OutputConfig::default());
    let dc = Output::new(peripherals.GPIO2, Level::Low, OutputConfig::default());
    let spi_dev = ExclusiveDevice::new_no_delay(spi, cs).expect("SPI device");

    let mut di_buf = [0u8; 512];
    let di = SpiInterface::new(spi_dev, dc, &mut di_buf);
    let mut delay = Delay::new();
    let mut display = Builder::new(ILI9341Rgb565, di)
        .orientation(Orientation::new().rotate(Rotation::Deg90))
        .color_order(ColorOrder::Bgr)
        .invert_colors(ColorInversion::Inverted)
        .display_size(240, 320)
        .init(&mut delay)
        .expect("ILI9341 init");

    let mut touch = TouchXpt2046 {
        clk: Output::new(peripherals.GPIO25, Level::Low, OutputConfig::default()),
        cs: Output::new(peripherals.GPIO33, Level::High, OutputConfig::default()),
        mosi: Output::new(peripherals.GPIO32, Level::Low, OutputConfig::default()),
        miso: Input::new(peripherals.GPIO39, InputConfig::default()),
        irq: Input::new(peripherals.GPIO36, InputConfig::default().with_pull(Pull::Up)),
    };
    let _boot_btn = Input::new(peripherals.GPIO0, InputConfig::default().with_pull(Pull::Up));

    // Pure-Rust HW SHA peripheral
    let mut sha = Sha::new(peripherals.SHA);
    let genesis_ok = verify_genesis(&mut sha);
    if genesis_ok {
        led_r.set_high();
        led_g.set_low();
        led_b.set_high();
    }

    let hdr = genesis_header();

    // Launch Core 1 pure-Rust SW miner
    let mut cpu_ctrl = CpuControl::new(peripherals.CPU_CTRL);
    let _app_core = cpu_ctrl
        .start_app_core(
            unsafe { &mut *core::ptr::addr_of_mut!(APP_CORE_STACK) },
            move || {
                CORE1_RUNNING.store(true, Ordering::Relaxed);
                let prep = PreparedHeader::from_header(&hdr);
                let mut nonce = 0u32;
                const CHUNK: u32 = 4096;
                loop {
                    if let Some((_n, hash)) = mine_chunk_sw(&prep, nonce, CHUNK) {
                        update_best_diff(&hash);
                    }
                    SW_HASHES.fetch_add(CHUNK, Ordering::Relaxed);
                    nonce = nonce.wrapping_add(CHUNK);
                }
            },
        )
        .expect("start Core 1");

    let mut snap = UiSnapshot::default();
    snap.genesis_ok = genesis_ok;
    let _ = draw_full(&mut display, &snap);

    let mut hw_nonce = 0x8000_0000u32;
    let mut last_tick = Instant::now();
    let mut last_sw = 0u32;
    let mut last_hw = 0u32;
    let start_time = Instant::now();
    let mut last_touch = Instant::now();

    loop {
        // Mine one HW SHA chunk on Core 0, then yield to Embassy / UI / touch
        const HW_CHUNK: u32 = 16384;
        if let Some((_n, hash)) = mine_chunk_hw(&mut sha, &hdr, hw_nonce, HW_CHUNK) {
            update_best_diff(&hash);
        }
        hw_nonce = hw_nonce.wrapping_add(HW_CHUNK);
        let cur_hw = HW_HASHES.fetch_add(HW_CHUNK, Ordering::Relaxed).wrapping_add(HW_CHUNK);

        // Poll touch with 250ms debounce
        if last_touch.elapsed() >= Duration::from_millis(250) {
            if let Some((tx, ty)) = touch.poll() {
                last_touch = Instant::now();
                if ty >= 204 {
                    let new_tab = if tx < 220 {
                        ScreenTab::Dash
                    } else if tx < 268 {
                        ScreenTab::Bench
                    } else {
                        ScreenTab::Info
                    };
                    if new_tab != snap.tab {
                        snap.tab = new_tab;
                        let _ = draw_full(&mut display, &snap);
                    }
                }
            }
        }

        // Every 1 second update stats + UI
        let elapsed_ms = last_tick.elapsed().as_millis();
        if elapsed_ms >= 1000 {
            let cur_sw = SW_HASHES.load(Ordering::Relaxed);
            let d_sw = cur_sw.wrapping_sub(last_sw);
            let d_hw = cur_hw.wrapping_sub(last_hw);
            last_sw = cur_sw;
            last_hw = cur_hw;
            last_tick = Instant::now();

            let dt = (elapsed_ms as f32) / 1000.0;
            snap.hw_khs = (d_hw as f32) / 1000.0 / dt;
            snap.sw_khs = (d_sw as f32) / 1000.0 / dt;
            snap.total_khs = snap.hw_khs + snap.sw_khs;
            snap.uptime_secs = start_time.elapsed().as_secs() as u32;
            snap.best_diff = (BEST_DIFF_MILLI.load(Ordering::Relaxed) as f64) / 1000.0;
            snap.history_khs.rotate_left(1);
            snap.history_khs[23] = snap.total_khs as u16;

            info!(
                "Pure-Rust Rate: {:.1} KH/s (HW {:.1} + SW {:.1}) | best_diff={:.2}",
                snap.total_khs, snap.hw_khs, snap.sw_khs, snap.best_diff
            );

            let _ = draw_update(&mut display, &snap);
        }

        Timer::after(Duration::from_millis(1)).await;
    }
}
