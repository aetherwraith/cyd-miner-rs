//! Unique 320x240 "Oxidized Telemetry" dashboard UI for `cyd-miner-rs`.
//!
//! Designed specifically for the ESP32-2432S028R (CYD) ILI9341 landscape panel.

use core::fmt::Write;
use embedded_graphics::{
    mono_font::{
        ascii::{FONT_10X20, FONT_6X10, FONT_7X13_BOLD, FONT_9X15_BOLD},
        MonoTextStyle,
    },
    pixelcolor::Rgb565,
    prelude::*,
    primitives::{PrimitiveStyle, Rectangle, RoundedRectangle},
    text::{Alignment, Baseline, Text},
};
use heapless::String;

// --- True-Black Dark Mode Palette ---
pub const BG: Rgb565 = Rgb565::BLACK; // #000000 true black
pub const CARD_BG: Rgb565 = Rgb565::new(1, 2, 3); // #080818 ultra-dark surface
pub const CARD_BORDER: Rgb565 = Rgb565::new(3, 7, 11); // #181C2C subtle border
pub const RUST_ORANGE: Rgb565 = Rgb565::new(30, 19, 0); // #F74C00
pub const CYAN: Rgb565 = Rgb565::new(7, 47, 31); // #38BDF8
pub const EMERALD: Rgb565 = Rgb565::new(2, 46, 16); // #10B981
pub const AMBER: Rgb565 = Rgb565::new(30, 39, 1); // #F59E0B
pub const TEXT_PRIMARY: Rgb565 = Rgb565::new(28, 57, 29); // #E2E8F0
pub const TEXT_MUTED: Rgb565 = Rgb565::new(11, 24, 15); // #586078

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ScreenTab {
    Dash,
    Bench,
    Info,
}

#[derive(Clone)]
pub struct UiSnapshot {
    pub worker: String<24>,
    pub pool_host: String<40>,
    pub pool_port: u16,
    pub wifi_connected: bool,
    pub pool_connected: bool,
    pub total_khs: f32,
    pub hw_khs: f32,
    pub sw_khs: f32,
    pub shares_ok: u32,
    pub shares_rej: u32,
    pub session_best: f64,
    pub best_diff: f64,
    pub pool_diff: f64,
    pub pool_ping_ms: u32,
    pub using_backup: bool,
    pub jobs_recv: u32,
    pub ip_str: String<16>,
    pub clock_hhmm: Option<(u8, u8)>,
    pub uptime_secs: u32,
    pub genesis_ok: bool,
    pub history_khs: [u16; 24],
    pub tab: ScreenTab,
}

impl Default for UiSnapshot {
    fn default() -> Self {
        let mut worker = String::new();
        let _ = worker.push_str("cyd-rs");
        let mut pool_host = String::new();
        let _ = pool_host.push_str("offline (bench mode)");
        let mut ip_str = String::new();
        let _ = ip_str.push_str("--");
        Self {
            worker,
            pool_host,
            pool_port: 3351,
            wifi_connected: false,
            pool_connected: false,
            total_khs: 0.0,
            hw_khs: 0.0,
            sw_khs: 0.0,
            shares_ok: 0,
            shares_rej: 0,
            session_best: 0.0,
            best_diff: 0.0,
            pool_diff: 0.0,
            pool_ping_ms: 0,
            using_backup: false,
            jobs_recv: 0,
            ip_str,
            clock_hhmm: None,
            uptime_secs: 0,
            genesis_ok: false,
            history_khs: [0; 24],
            tab: ScreenTab::Dash,
        }
    }
}

/// Draw the full 320x240 frame (used on boot and tab switch).
pub fn draw_full<D: DrawTarget<Color = Rgb565>>(disp: &mut D, snap: &UiSnapshot) -> Result<(), D::Error> {
    disp.clear(BG)?;
    draw_header(disp, snap)?;
    match snap.tab {
        ScreenTab::Dash => draw_dash(disp, snap)?,
        ScreenTab::Bench => draw_bench(disp, snap)?,
        ScreenTab::Info => draw_info(disp, snap)?,
    }
    draw_footer(disp, snap)?;
    Ok(())
}

/// Refresh only the dynamic values without redrawing static card frames/borders/footer.
pub fn draw_update<D: DrawTarget<Color = Rgb565>>(disp: &mut D, snap: &UiSnapshot) -> Result<(), D::Error> {
    // 1. Header status pill + uptime (clear only right half of header: x=190..316, y=4..24)
    Rectangle::new(Point::new(190, 4), Size::new(126, 20))
        .into_styled(PrimitiveStyle::with_fill(CARD_BG))
        .draw(disp)?;

    let (status_txt, status_col) = if snap.pool_connected {
        if snap.using_backup {
            ("BKUP", AMBER)
        } else {
            ("POOL", EMERALD)
        }
    } else if snap.wifi_connected {
        ("WIFI", CYAN)
    } else {
        ("BENCH", AMBER)
    };
    Text::with_alignment(
        status_txt,
        Point::new(238, 17),
        MonoTextStyle::new(&FONT_6X10, status_col),
        Alignment::Right,
    )
    .draw(disp)?;

    let mut up: String<12> = String::new();
    if let Some((hh, mm)) = snap.clock_hhmm {
        let _ = write!(up, "{:02}:{:02}", hh, mm);
    } else {
        let h = snap.uptime_secs / 3600;
        let m = (snap.uptime_secs % 3600) / 60;
        let s = snap.uptime_secs % 60;
        if h > 0 {
            let _ = write!(up, "{:02}:{:02}:{:02}", h, m, s);
        } else {
            let _ = write!(up, "{:02}:{:02}", m, s);
        }
    }
    Text::with_alignment(
        up.as_str(),
        Point::new(312, 18),
        MonoTextStyle::new(&FONT_7X13_BOLD, TEXT_MUTED),
        Alignment::Right,
    )
    .draw(disp)?;

    match snap.tab {
        ScreenTab::Dash => {
            // Hero numbers area (x=12..188, y=56..106)
            Rectangle::new(Point::new(12, 56), Size::new(176, 52))
                .into_styled(PrimitiveStyle::with_fill(CARD_BG))
                .draw(disp)?;

            let mut hr_str: String<18> = String::new();
            if snap.total_khs >= 1000.0 {
                let _ = write!(hr_str, "{:.2} MH/s", snap.total_khs / 1000.0);
            } else {
                let _ = write!(hr_str, "{:.1} KH/s", snap.total_khs);
            }
            Text::with_baseline(
                hr_str.as_str(),
                Point::new(14, 58),
                MonoTextStyle::new(&FONT_10X20, RUST_ORANGE),
                Baseline::Top,
            )
            .draw(disp)?;

            let mut split_str: String<32> = String::new();
            let _ = write!(split_str, "HW {:.1}  SW {:.1} KH/s", snap.hw_khs, snap.sw_khs);
            Text::new(
                split_str.as_str(),
                Point::new(14, 98),
                MonoTextStyle::new(&FONT_6X10, CYAN),
            )
            .draw(disp)?;

            // Sparkline box (x=190..312, y=48..106)
            Rectangle::new(Point::new(190, 48), Size::new(122, 58))
                .into_styled(PrimitiveStyle::with_fill(CARD_BG))
                .draw(disp)?;
            let max_val = snap.history_khs.iter().copied().max().unwrap_or(1).max(1);
            for (idx, &val) in snap.history_khs.iter().enumerate() {
                let bar_h = ((val as u32 * 52) / max_val as u32).max(2) as u32;
                let bx = 192 + (idx as i32) * 5;
                let by = 104 - (bar_h as i32);
                let col = if idx == 23 { RUST_ORANGE } else { CYAN };
                Rectangle::new(Point::new(bx, by), Size::new(3, bar_h))
                    .into_styled(PrimitiveStyle::with_fill(col))
                    .draw(disp)?;
            }

            // Card 1, 2, 3 dynamic values (Shares, Best Diff, Jobs / IP)
            let lbl_style = MonoTextStyle::new(&FONT_6X10, TEXT_MUTED);
            let val_style = MonoTextStyle::new(&FONT_9X15_BOLD, TEXT_PRIMARY);

            Rectangle::new(Point::new(12, 150), Size::new(86, 38))
                .into_styled(PrimitiveStyle::with_fill(CARD_BG))
                .draw(disp)?;
            let mut sh: String<14> = String::new();
            let _ = write!(sh, "{}/{}", snap.shares_ok, snap.shares_rej);
            Text::new(sh.as_str(), Point::new(14, 164), val_style).draw(disp)?;
            let mut pd: String<18> = String::new();
            if snap.pool_ping_ms > 0 {
                let _ = write!(pd, "d{:.0} {}ms", snap.pool_diff, snap.pool_ping_ms);
            } else {
                let _ = write!(pd, "diff {:.0}", snap.pool_diff);
            }
            Text::new(pd.as_str(), Point::new(14, 184), lbl_style).draw(disp)?;

            Rectangle::new(Point::new(117, 150), Size::new(88, 38))
                .into_styled(PrimitiveStyle::with_fill(CARD_BG))
                .draw(disp)?;
            let mut bd: String<14> = String::new();
            let show_best = if snap.session_best > 0.0 {
                snap.session_best
            } else {
                snap.best_diff
            };
            if show_best >= 1000.0 {
                let _ = write!(bd, "{:.2}K", show_best / 1000.0);
            } else {
                let _ = write!(bd, "{:.2}", show_best);
            }
            Text::new(bd.as_str(), Point::new(119, 164), val_style).draw(disp)?;
            let mut ab: String<16> = String::new();
            if snap.best_diff >= 1000.0 {
                let _ = write!(ab, "all {:.1}K", snap.best_diff / 1000.0);
            } else {
                let _ = write!(ab, "all {:.2}", snap.best_diff);
            }
            Text::new(ab.as_str(), Point::new(119, 184), lbl_style).draw(disp)?;

            Rectangle::new(Point::new(222, 150), Size::new(88, 38))
                .into_styled(PrimitiveStyle::with_fill(CARD_BG))
                .draw(disp)?;
            let mut jb: String<14> = String::new();
            let _ = write!(jb, "#{}", snap.jobs_recv);
            Text::new(jb.as_str(), Point::new(224, 164), val_style).draw(disp)?;
            Text::new(snap.ip_str.as_str(), Point::new(224, 184), lbl_style).draw(disp)?;
        }
        ScreenTab::Bench => draw_bench(disp, snap)?,
        ScreenTab::Info => {}
    }
    Ok(())
}

fn draw_header<D: DrawTarget<Color = Rgb565>>(disp: &mut D, snap: &UiSnapshot) -> Result<(), D::Error> {
    // Top bar background
    Rectangle::new(Point::new(0, 0), Size::new(320, 28))
        .into_styled(PrimitiveStyle::with_fill(CARD_BG))
        .draw(disp)?;

    // Rust-orange badge
    RoundedRectangle::with_equal_corners(
        Rectangle::new(Point::new(6, 4), Size::new(68, 20)),
        Size::new(4, 4),
    )
    .into_styled(PrimitiveStyle::with_fill(RUST_ORANGE))
    .draw(disp)?;

    let badge_style = MonoTextStyle::new(&FONT_7X13_BOLD, BG);
    Text::with_alignment("CYD-RS", Point::new(40, 18), badge_style, Alignment::Center).draw(disp)?;

    // Worker name
    let worker_style = MonoTextStyle::new(&FONT_7X13_BOLD, TEXT_PRIMARY);
    Text::new(snap.worker.as_str(), Point::new(82, 18), worker_style).draw(disp)?;

    // Status pill
    let (status_txt, status_col) = if snap.pool_connected {
        if snap.using_backup {
            ("BKUP", AMBER)
        } else {
            ("POOL", EMERALD)
        }
    } else if snap.wifi_connected {
        ("WIFI", CYAN)
    } else {
        ("BENCH", AMBER)
    };
    let status_style = MonoTextStyle::new(&FONT_6X10, status_col);
    Text::with_alignment(status_txt, Point::new(238, 17), status_style, Alignment::Right).draw(disp)?;

    // Clock HH:MM (once NTP synced) or Uptime MM:SS
    let mut up: String<12> = String::new();
    if let Some((hh, mm)) = snap.clock_hhmm {
        let _ = write!(up, "{:02}:{:02}", hh, mm);
    } else {
        let h = snap.uptime_secs / 3600;
        let m = (snap.uptime_secs % 3600) / 60;
        let s = snap.uptime_secs % 60;
        if h > 0 {
            let _ = write!(up, "{:02}:{:02}:{:02}", h, m, s);
        } else {
            let _ = write!(up, "{:02}:{:02}", m, s);
        }
    }
    let up_style = MonoTextStyle::new(&FONT_7X13_BOLD, TEXT_MUTED);
    Text::with_alignment(up.as_str(), Point::new(312, 18), up_style, Alignment::Right).draw(disp)?;

    Ok(())
}

fn draw_card<D: DrawTarget<Color = Rgb565>>(
    disp: &mut D,
    x: i32,
    y: i32,
    w: u32,
    h: u32,
) -> Result<(), D::Error> {
    RoundedRectangle::with_equal_corners(
        Rectangle::new(Point::new(x, y), Size::new(w, h)),
        Size::new(6, 6),
    )
    .into_styled(
        embedded_graphics::primitives::PrimitiveStyleBuilder::new()
            .fill_color(CARD_BG)
            .stroke_color(CARD_BORDER)
            .stroke_width(1)
            .build(),
    )
    .draw(disp)
}

fn draw_dash<D: DrawTarget<Color = Rgb565>>(disp: &mut D, snap: &UiSnapshot) -> Result<(), D::Error> {
    // Hero Hashrate Card (y: 34..122)
    draw_card(disp, 6, 34, 308, 86)?;

    let lbl_style = MonoTextStyle::new(&FONT_6X10, TEXT_MUTED);
    Text::new("HASHRATE (PURE RUST)", Point::new(14, 48), lbl_style).draw(disp)?;

    let mut hr_str: String<18> = String::new();
    if snap.total_khs >= 1000.0 {
        let _ = write!(hr_str, "{:.2} MH/s", snap.total_khs / 1000.0);
    } else {
        let _ = write!(hr_str, "{:.1} KH/s", snap.total_khs);
    }
    let hero_style = MonoTextStyle::new(&FONT_10X20, RUST_ORANGE);
    Text::with_baseline(hr_str.as_str(), Point::new(14, 58), hero_style, Baseline::Top).draw(disp)?;

    let mut split_str: String<32> = String::new();
    let _ = write!(split_str, "HW {:.1}  SW {:.1} KH/s", snap.hw_khs, snap.sw_khs);
    let sub_style = MonoTextStyle::new(&FONT_6X10, CYAN);
    Text::new(split_str.as_str(), Point::new(14, 98), sub_style).draw(disp)?;

    // Mini 24-bar sparkline on right side of hero card (x: 190..304, y: 48..108)
    let max_val = snap.history_khs.iter().copied().max().unwrap_or(1).max(1);
    for (idx, &val) in snap.history_khs.iter().enumerate() {
        let bar_h = ((val as u32 * 52) / max_val as u32).max(2) as u32;
        let bx = 192 + (idx as i32) * 5;
        let by = 104 - (bar_h as i32);
        let col = if idx == 23 { RUST_ORANGE } else { CYAN };
        Rectangle::new(Point::new(bx, by), Size::new(3, bar_h))
            .into_styled(PrimitiveStyle::with_fill(col))
            .draw(disp)?;
    }

    // 3 Telemetry Cards (y: 126..198)
    draw_card(disp, 6, 126, 98, 70)?;
    draw_card(disp, 111, 126, 98, 70)?;
    draw_card(disp, 216, 126, 98, 70)?;

    let val_style = MonoTextStyle::new(&FONT_9X15_BOLD, TEXT_PRIMARY);

    // Card 1: Shares
    Text::new("SHARES", Point::new(14, 140), lbl_style).draw(disp)?;
    let mut sh: String<14> = String::new();
    let _ = write!(sh, "{}/{}", snap.shares_ok, snap.shares_rej);
    Text::new(sh.as_str(), Point::new(14, 164), val_style).draw(disp)?;
    let mut pd: String<16> = String::new();
    let _ = write!(pd, "diff {:.2}", snap.pool_diff);
    Text::new(pd.as_str(), Point::new(14, 184), lbl_style).draw(disp)?;

    // Card 2: Best Diff
    Text::new("BEST DIFF", Point::new(119, 140), lbl_style).draw(disp)?;
    let mut bd: String<14> = String::new();
    if snap.best_diff >= 1000.0 {
        let _ = write!(bd, "{:.2}K", snap.best_diff / 1000.0);
    } else {
        let _ = write!(bd, "{:.2}", snap.best_diff);
    }
    Text::new(bd.as_str(), Point::new(119, 164), val_style).draw(disp)?;
    let gen_txt = if snap.genesis_ok { "SHA256d OK" } else { "SHA256d ?" };
    let gen_col = if snap.genesis_ok { EMERALD } else { AMBER };
    Text::new(gen_txt, Point::new(119, 184), MonoTextStyle::new(&FONT_6X10, gen_col)).draw(disp)?;

    // Card 3: Stratum Jobs / IP
    Text::new("JOBS / IP", Point::new(224, 140), lbl_style).draw(disp)?;
    let mut jb: String<14> = String::new();
    let _ = write!(jb, "#{}", snap.jobs_recv);
    Text::new(jb.as_str(), Point::new(224, 164), val_style).draw(disp)?;
    Text::new(snap.ip_str.as_str(), Point::new(224, 184), lbl_style).draw(disp)?;

    Ok(())
}

fn draw_bench<D: DrawTarget<Color = Rgb565>>(disp: &mut D, snap: &UiSnapshot) -> Result<(), D::Error> {
    draw_card(disp, 6, 34, 308, 162)?;
    let hdr = MonoTextStyle::new(&FONT_9X15_BOLD, RUST_ORANGE);
    let txt = MonoTextStyle::new(&FONT_7X13_BOLD, TEXT_PRIMARY);
    let mut line: String<40> = String::new();

    Text::new("PURE RUST SHA-256d BENCH", Point::new(16, 56), hdr).draw(disp)?;

    let _ = write!(line, "HW SHA Engine : {:>6.1} KH/s", snap.hw_khs);
    Text::new(line.as_str(), Point::new(16, 86), txt).draw(disp)?;

    line.clear();
    let _ = write!(line, "SW Core (Rust): {:>6.1} KH/s", snap.sw_khs);
    Text::new(line.as_str(), Point::new(16, 110), txt).draw(disp)?;

    line.clear();
    let _ = write!(line, "Combined Rate : {:>6.1} KH/s", snap.total_khs);
    Text::new(line.as_str(), Point::new(16, 134), MonoTextStyle::new(&FONT_7X13_BOLD, EMERALD)).draw(disp)?;

    let gtxt = if snap.genesis_ok {
        "Genesis Vector: VERIFIED"
    } else {
        "Genesis Vector: FAILED"
    };
    Text::new(gtxt, Point::new(16, 162), MonoTextStyle::new(&FONT_7X13_BOLD, CYAN)).draw(disp)?;
    Ok(())
}

fn draw_info<D: DrawTarget<Color = Rgb565>>(disp: &mut D, snap: &UiSnapshot) -> Result<(), D::Error> {
    draw_card(disp, 6, 34, 308, 162)?;
    let hdr = MonoTextStyle::new(&FONT_9X15_BOLD, CYAN);
    let txt = MonoTextStyle::new(&FONT_7X13_BOLD, TEXT_PRIMARY);
    Text::new("CYD-MINER-RS DEVICE INFO", Point::new(16, 56), hdr).draw(disp)?;
    Text::new("Board : ESP32-2432S028R (CYD)", Point::new(16, 84), txt).draw(disp)?;
    Text::new("Panel : ILI9341 320x240 SPI", Point::new(16, 106), txt).draw(disp)?;
    Text::new("Touch : XPT2046 (GPIO33/36)", Point::new(16, 128), txt).draw(disp)?;

    let mut p: String<40> = String::new();
    let _ = write!(p, "Pool  : {}:{}", snap.pool_host, snap.pool_port);
    Text::new(p.as_str(), Point::new(16, 150), txt).draw(disp)?;
    Text::new("Serial: 115200 baud CLI", Point::new(16, 172), MonoTextStyle::new(&FONT_6X10, TEXT_MUTED)).draw(disp)?;
    Ok(())
}

fn draw_footer<D: DrawTarget<Color = Rgb565>>(disp: &mut D, snap: &UiSnapshot) -> Result<(), D::Error> {
    Rectangle::new(Point::new(0, 204), Size::new(320, 36))
        .into_styled(PrimitiveStyle::with_fill(CARD_BG))
        .draw(disp)?;

    let pool_style = MonoTextStyle::new(&FONT_6X10, TEXT_MUTED);
    Text::new(snap.pool_host.as_str(), Point::new(8, 225), pool_style).draw(disp)?;

    let tabs = [
        (ScreenTab::Dash, "DASH", 174),
        (ScreenTab::Bench, "BENCH", 222),
        (ScreenTab::Info, "INFO", 270),
    ];
    for (tab, label, x) in tabs {
        let active = snap.tab == tab;
        let bg = if active { RUST_ORANGE } else { BG };
        let fg = if active { BG } else { TEXT_PRIMARY };
        RoundedRectangle::with_equal_corners(
            Rectangle::new(Point::new(x, 210), Size::new(44, 24)),
            Size::new(4, 4),
        )
        .into_styled(PrimitiveStyle::with_fill(bg))
        .draw(disp)?;
        Text::with_alignment(
            label,
            Point::new(x + 22, 226),
            MonoTextStyle::new(&FONT_6X10, fg),
            Alignment::Center,
        )
        .draw(disp)?;
    }
    Ok(())
}
