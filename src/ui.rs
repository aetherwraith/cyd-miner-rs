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

// --- Wotcha-Inspired Obsidian Modern Dark Palette ---
pub const BG: Rgb565 = Rgb565::BLACK; // #000000 true black canvas
pub const CARD_BG: Rgb565 = Rgb565::new(1, 3, 5); // #0C111E deep obsidian surface
pub const CARD_TOP: Rgb565 = Rgb565::new(2, 4, 7); // #131B2E elevated bar/tab surface
pub const CARD_BORDER: Rgb565 = Rgb565::new(4, 7, 10); // #1E293B crisp hairline border
pub const CYAN: Rgb565 = Rgb565::new(0, 60, 31); // #00F2FE Wotcha electric cyan
pub const BLUE: Rgb565 = Rgb565::new(9, 43, 31); // #4FACFE secondary sky blue
pub const BAR_DIM: Rgb565 = Rgb565::new(3, 18, 16); // #1A4880 muted sparkline bar
pub const EMERALD: Rgb565 = Rgb565::new(0, 57, 14); // #00E676 live/verified green
pub const GOLD: Rgb565 = Rgb565::new(30, 43, 3); // #F5AF19 best-diff gold
pub const AMBER: Rgb565 = Rgb565::new(31, 38, 0); // #FF9900 backup/bench amber
pub const TEXT_PRIMARY: Rgb565 = Rgb565::new(30, 61, 31); // #F0F4F8 crisp white
pub const TEXT_MUTED: Rgb565 = Rgb565::new(17, 38, 21); // #8A99AD slate muted

pub const fn rgb888_to_rgb565(rgb: u32) -> Rgb565 {
    let r = ((rgb >> 16) & 0xFF) as u8;
    let g = ((rgb >> 8) & 0xFF) as u8;
    let b = (rgb & 0xFF) as u8;
    Rgb565::new(r >> 3, g >> 2, b >> 3)
}

pub fn dim_rgb565(c: Rgb565) -> Rgb565 {
    Rgb565::new(c.r() >> 2, c.g() >> 2, c.b() >> 2)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ScreenTab {
    Dash,
    Bench,
    Info,
}

#[derive(Clone)]
pub struct UiSnapshot {
    pub worker: String<24>,
    pub pool_host: String<64>,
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
    pub accent: Rgb565,
    pub accent_dim: Rgb565,
    pub btc_price: u32,
    pub currency: String<8>,
    pub coin: &'static str,
    pub ap_mode: bool,
    pub fast_fee_sat: u16,
    pub net_diff: f64,
    pub blocks_found: u32,
    pub block_alert: bool,
    pub ota_slot: &'static str,
    pub night_dimming: bool,
    pub flip_display: bool,
    pub invert_colors: bool,
    pub shares_stale: u32,
    pub temp_c: f32,
    pub thermal_throttle: bool,
    pub hostname: String<24>,
    pub wifi_rssi: i8,
    pub failover_retry_s: u32,
    pub tts_secs: u32,
    pub last_share_err: String<64>,
    pub failover_reason: String<32>,
    pub night_dim: bool,
    pub safe_mode: bool,
    pub brightness: u8,
    pub auto_brightness: bool,
    pub hw_false_hits: u32,
    pub reset_reason: &'static str,
}

impl Default for UiSnapshot {
    fn default() -> Self {
        let mut worker = String::new();
        let _ = worker.push_str("cyd-rs");
        let mut pool_host = String::new();
        let _ = pool_host.push_str("offline (bench mode)");
        let mut ip_str = String::new();
        let _ = ip_str.push_str("--");
        let mut currency = String::new();
        let _ = currency.push_str("gbp");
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
            accent: CYAN,
            accent_dim: BAR_DIM,
            btc_price: 0,
            currency,
            coin: "btc",
            ap_mode: false,
            fast_fee_sat: 0,
            net_diff: 0.0,
            blocks_found: 0,
            block_alert: false,
            ota_slot: "factory",
            night_dimming: false,
            flip_display: false,
            invert_colors: false,
            shares_stale: 0,
            temp_c: 0.0,
            thermal_throttle: false,
            hostname: String::new(),
            wifi_rssi: 0,
            failover_retry_s: 0,
            tts_secs: 0,
            last_share_err: String::new(),
            failover_reason: String::new(),
            night_dim: false,
            safe_mode: false,
            brightness: 25,
            auto_brightness: true,
            hw_false_hits: 0,
            reset_reason: "unknown",
        }
    }
}

/// Verified ISO/IEC 18004 Version 3-M (29x29) QR matrix for `WIFI:S:cyd-miner-setup;T:nopass;;`.
const AP_QR_29: [u32; 29] = [
    0x1fd3737f, 0x105ef441, 0x1746425d, 0x1756055d, 0x1740135d, 0x10490341,
    0x1fd5557f, 0x0013b300, 0x13ee3bd1, 0x03c367b8, 0x122118c1, 0x09524027,
    0x082af86d, 0x03c61b8d, 0x1414fed0, 0x13333034, 0x143ba5c8, 0x0746eda9,
    0x16d48154, 0x004f5714, 0x09fbeed7, 0x0b109900, 0x155af37f, 0x131b2c41,
    0x03fb375d, 0x1635d05d, 0x1e1ac85d, 0x1a770c41, 0x085b017f,
];

fn format_count_compact(n: u32, out: &mut String<8>) {
    out.clear();
    if n >= 1_000_000 {
        let _ = write!(out, "{:.1}M", (n as f32) / 1_000_000.0);
    } else if n >= 10_000 {
        let _ = write!(out, "{:.1}K", (n as f32) / 1_000.0);
    } else {
        let _ = write!(out, "{}", n);
    }
}

fn format_solo_odds(total_khs: f32, net_diff: f64, out: &mut String<16>) {
    out.clear();
    if total_khs <= 0.0 || net_diff <= 0.0 {
        return;
    }
    let h_per_day = (total_khs as f64) * 1000.0 * 86_400.0;
    let days = (net_diff * 4_294_967_296.0) / h_per_day;
    let yrs = days / 365.25;
    if yrs >= 1_000_000_000.0 {
        let _ = write!(out, "1/{:.1}By", yrs / 1_000_000_000.0);
    } else if yrs >= 1_000_000.0 {
        let _ = write!(out, "1/{:.1}My", yrs / 1_000_000.0);
    } else if yrs >= 1_000.0 {
        let _ = write!(out, "1/{:.1}Ky", yrs / 1_000.0);
    } else if yrs >= 2.0 {
        let _ = write!(out, "1/{:.0}y", yrs);
    } else {
        let _ = write!(out, "1/{:.0}d", days.max(1.0));
    }
}

fn format_diff_compact(diff: f64, out: &mut String<14>) {
    out.clear();
    if diff >= 1_000_000_000_000.0 {
        let _ = write!(out, "{:.2}T", diff / 1_000_000_000_000.0);
    } else if diff >= 1_000_000_000.0 {
        let _ = write!(out, "{:.2}G", diff / 1_000_000_000.0);
    } else if diff >= 1_000_000.0 {
        let _ = write!(out, "{:.2}M", diff / 1_000_000.0);
    } else if diff >= 1000.0 {
        let _ = write!(out, "{:.2}K", diff / 1000.0);
    } else {
        let _ = write!(out, "{:.2}", diff);
    }
}

fn fill_rect<D: DrawTarget<Color = Rgb565>>(
    disp: &mut D,
    x: i32,
    y: i32,
    w: u32,
    h: u32,
    col: Rgb565,
) -> Result<(), D::Error> {
    Rectangle::new(Point::new(x, y), Size::new(w, h))
        .into_styled(PrimitiveStyle::with_fill(col))
        .draw(disp)
}

/// Centered OTA firmware update progress overlay.
pub fn draw_ota_progress<D: DrawTarget<Color = Rgb565>>(
    disp: &mut D,
    pct: u8,
    accent: Rgb565,
    full_bg: bool,
) -> Result<(), D::Error> {
    if full_bg {
        disp.clear(BG)?;
        draw_card(disp, 18, 56, 284, 128)?;
        Text::with_alignment(
            "OTA FIRMWARE UPDATE",
            Point::new(160, 86),
            MonoTextStyle::new(&FONT_9X15_BOLD, accent),
            Alignment::Center,
        )
        .draw(disp)?;
        RoundedRectangle::with_equal_corners(
            Rectangle::new(Point::new(40, 126), Size::new(240, 18)),
            Size::new(4, 4),
        )
        .into_styled(
            embedded_graphics::primitives::PrimitiveStyleBuilder::new()
                .fill_color(CARD_TOP)
                .stroke_color(CARD_BORDER)
                .stroke_width(1)
                .build(),
        )
        .draw(disp)?;
    }
    Rectangle::new(Point::new(70, 96), Size::new(180, 22))
        .into_styled(PrimitiveStyle::with_fill(CARD_BG))
        .draw(disp)?;
    let mut lbl: String<24> = String::new();
    let _ = write!(lbl, "Flashing {}%", pct.min(100));
    Text::with_alignment(
        lbl.as_str(),
        Point::new(160, 112),
        MonoTextStyle::new(&FONT_7X13_BOLD, TEXT_PRIMARY),
        Alignment::Center,
    )
    .draw(disp)?;
    let fill_w = ((pct.min(100) as u32) * 236) / 100;
    if fill_w > 0 {
        Rectangle::new(Point::new(42, 128), Size::new(fill_w, 14))
            .into_styled(PrimitiveStyle::with_fill(accent))
            .draw(disp)?;
    }
    Ok(())
}

/// Draw the full 320x240 frame (used on boot and tab switch).
pub fn draw_full<D: DrawTarget<Color = Rgb565>>(disp: &mut D, snap: &UiSnapshot) -> Result<(), D::Error> {
    disp.clear(BG)?;
    draw_header(disp, snap)?;
    match snap.tab {
        ScreenTab::Dash if snap.ap_mode => draw_ap_setup(disp, snap)?,
        ScreenTab::Dash => draw_dash(disp, snap)?,
        ScreenTab::Bench => draw_bench(disp, snap)?,
        ScreenTab::Info => draw_info(disp, snap)?,
    }
    draw_footer(disp, snap)?;
    Ok(())
}

fn draw_header_status<D: DrawTarget<Color = Rgb565>>(
    disp: &mut D,
    snap: &UiSnapshot,
    clock_only: bool,
) -> Result<(), D::Error> {
    if clock_only {
        fill_rect(disp, 240, 5, 74, 18, CARD_TOP)?;
    } else {
        fill_rect(disp, 184, 3, 132, 21, CARD_TOP)?;

        let (status_txt, status_col) = if snap.safe_mode {
            ("SAFE", AMBER)
        } else if snap.ap_mode {
            ("SETUP", AMBER)
        } else if snap.thermal_throttle {
            ("HOT!", AMBER)
        } else if snap.pool_connected {
            if snap.using_backup {
                ("BKUP", AMBER)
            } else {
                ("POOL", EMERALD)
            }
        } else if snap.wifi_connected {
            ("WIFI", BLUE)
        } else {
            ("BENCH", AMBER)
        };
        fill_rect(disp, 192, 11, 5, 5, status_col)?;
        Text::with_alignment(
            status_txt,
            Point::new(236, 17),
            MonoTextStyle::new(&FONT_6X10, status_col),
            Alignment::Right,
        )
        .draw(disp)?;
    }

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
        MonoTextStyle::new(&FONT_7X13_BOLD, TEXT_PRIMARY),
        Alignment::Right,
    )
    .draw(disp)?;
    Ok(())
}

/// Refresh only the dynamic values that changed since `prev` (or all dynamic values if `prev` is `None`).
pub fn draw_update_diff<D: DrawTarget<Color = Rgb565>>(
    disp: &mut D,
    snap: &UiSnapshot,
    prev: Option<&UiSnapshot>,
) -> Result<(), D::Error> {
    let hdr_worker_dirty = prev.map_or(false, |p| p.worker != snap.worker || p.accent != snap.accent);
    if hdr_worker_dirty {
        draw_header(disp, snap)?;
    } else {
        let pill_dirty = prev.map_or(true, |p| {
            p.safe_mode != snap.safe_mode
                || p.ap_mode != snap.ap_mode
                || p.thermal_throttle != snap.thermal_throttle
                || p.pool_connected != snap.pool_connected
                || p.using_backup != snap.using_backup
                || p.wifi_connected != snap.wifi_connected
        });
        let clock_dirty = prev.map_or(true, |p| {
            p.clock_hhmm != snap.clock_hhmm
                || (snap.clock_hhmm.is_none() && p.uptime_secs != snap.uptime_secs)
        });
        if pill_dirty || clock_dirty {
            draw_header_status(disp, snap, !pill_dirty)?;
        }
    }
    if prev.map_or(false, |p| p.pool_host != snap.pool_host || p.accent != snap.accent) {
        draw_footer(disp, snap)?;
    }

    match snap.tab {
        ScreenTab::Dash if snap.ap_mode => {}
        ScreenTab::Dash => {
            let price_dirty = prev.map_or(true, |p| {
                p.btc_price != snap.btc_price
                    || p.currency != snap.currency
                    || p.coin != snap.coin
            });
            if price_dirty {
                fill_rect(disp, 82, 40, 104, 14, CARD_BG)?;
                if snap.btc_price > 0 {
                    let mut p_str: String<18> = String::new();
                    let coin = if snap.coin == "bch" { "BCH " } else { "BTC " };
                    let cur = if snap.currency.as_str().eq_ignore_ascii_case("usd") {
                        "$"
                    } else if snap.currency.as_str().eq_ignore_ascii_case("eur") {
                        "EUR "
                    } else {
                        "GBP "
                    };
                    if snap.btc_price >= 1000 {
                        let _ = write!(
                            p_str,
                            "{}{}{:.1}K",
                            coin,
                            cur,
                            (snap.btc_price as f32) / 1000.0
                        );
                    } else {
                        let _ = write!(p_str, "{}{}{}", coin, cur, snap.btc_price);
                    }
                    Text::with_alignment(
                        p_str.as_str(),
                        Point::new(182, 48),
                        MonoTextStyle::new(&FONT_6X10, GOLD),
                        Alignment::Right,
                    )
                    .draw(disp)?;
                }
            }

            let hero_dirty = prev.map_or(true, |p| {
                (p.total_khs - snap.total_khs).abs() >= 0.05
                    || (p.hw_khs - snap.hw_khs).abs() >= 0.05
                    || (p.sw_khs - snap.sw_khs).abs() >= 0.05
                    || p.accent != snap.accent
                    || p.block_alert != snap.block_alert
            });
            let sub2_dirty = prev.map_or(true, |p| {
                p.fast_fee_sat != snap.fast_fee_sat
                    || (p.net_diff - snap.net_diff).abs() >= 1.0
                    || p.blocks_found != snap.blocks_found
                    || (p.total_khs == 0.0) != (snap.total_khs == 0.0)
                    || (p.total_khs - snap.total_khs).abs() >= 5.0
            });
            if hero_dirty {
                fill_rect(disp, 14, 54, 172, 46, CARD_BG)?;

                let mut hr_str: String<18> = String::new();
                if snap.block_alert {
                    let _ = write!(hr_str, "BLOCK FOUND!");
                    Text::with_baseline(
                        hr_str.as_str(),
                        Point::new(16, 56),
                        MonoTextStyle::new(&FONT_10X20, GOLD),
                        Baseline::Top,
                    )
                    .draw(disp)?;
                } else {
                    if snap.total_khs >= 1000.0 {
                        let _ = write!(hr_str, "{:.2} MH/s", snap.total_khs / 1000.0);
                    } else {
                        let _ = write!(hr_str, "{:.1} KH/s", snap.total_khs);
                    }
                    Text::with_baseline(
                        hr_str.as_str(),
                        Point::new(16, 56),
                        MonoTextStyle::new(&FONT_10X20, snap.accent),
                        Baseline::Top,
                    )
                    .draw(disp)?;
                }

                let mut split_str: String<32> = String::new();
                let _ = write!(split_str, "HW {:.1} | SW {:.1}", snap.hw_khs, snap.sw_khs);
                Text::new(
                    split_str.as_str(),
                    Point::new(16, 92),
                    MonoTextStyle::new(&FONT_6X10, BLUE),
                )
                .draw(disp)?;
            }
            if sub2_dirty {
                Rectangle::new(Point::new(14, 100), Size::new(172, 16))
                    .into_styled(PrimitiveStyle::with_fill(CARD_BG))
                    .draw(disp)?;
                let mut sub2: String<28> = String::new();
                let mut odds_str: String<16> = String::new();
                format_solo_odds(snap.total_khs, snap.net_diff, &mut odds_str);
                if snap.blocks_found > 0 {
                    let _ = write!(sub2, "BLK:{} ", snap.blocks_found);
                }
                if snap.fast_fee_sat > 0 && !odds_str.is_empty() {
                    let _ = write!(sub2, "{}sat | {}", snap.fast_fee_sat, odds_str);
                } else if snap.fast_fee_sat > 0 {
                    let _ = write!(sub2, "fee {} sat/vB", snap.fast_fee_sat);
                } else if !odds_str.is_empty() {
                    let _ = write!(sub2, "odds {}", odds_str);
                }
                if !sub2.is_empty() {
                    Text::new(
                        crate::prefix_chars(sub2.as_str(), 28),
                        Point::new(16, 108),
                        MonoTextStyle::new(&FONT_6X10, TEXT_MUTED),
                    )
                    .draw(disp)?;
                }
            }

            let spark_dirty = prev.map_or(true, |p| {
                p.history_khs != snap.history_khs || p.accent != snap.accent
            });
            if spark_dirty {
                let full_spark = prev.map_or(true, |p| p.accent != snap.accent);
                let prev_max = prev
                    .map(|p| p.history_khs.iter().copied().max().unwrap_or(1).max(1))
                    .unwrap_or(1);
                let max_val = snap.history_khs.iter().copied().max().unwrap_or(1).max(1);
                if full_spark {
                    Rectangle::new(Point::new(188, 46), Size::new(122, 60))
                        .into_styled(PrimitiveStyle::with_fill(CARD_BG))
                        .draw(disp)?;
                    Rectangle::new(Point::new(190, 105), Size::new(118, 1))
                        .into_styled(PrimitiveStyle::with_fill(CARD_BORDER))
                        .draw(disp)?;
                }
                for (idx, &val) in snap.history_khs.iter().enumerate() {
                    let bar_h = ((val as u32 * 52) / max_val as u32).max(2) as u32;
                    let old_h = prev
                        .map(|p| ((p.history_khs[idx] as u32 * 52) / prev_max as u32).max(2) as u32)
                        .unwrap_or(0);
                    if !full_spark && bar_h == old_h {
                        continue;
                    }
                    let bx = 190 + (idx as i32) * 5;
                    if !full_spark && bar_h < old_h {
                        let clear_h = old_h - bar_h;
                        Rectangle::new(Point::new(bx, 104 - old_h as i32), Size::new(3, clear_h))
                            .into_styled(PrimitiveStyle::with_fill(CARD_BG))
                            .draw(disp)?;
                    }
                    let by = 104 - (bar_h as i32);
                    let col = if idx == 23 { snap.accent } else { snap.accent_dim };
                    Rectangle::new(Point::new(bx, by), Size::new(3, bar_h))
                        .into_styled(PrimitiveStyle::with_fill(col))
                        .draw(disp)?;
                }
            }

            let lbl_style = MonoTextStyle::new(&FONT_6X10, TEXT_MUTED);
            let val_style = MonoTextStyle::new(&FONT_9X15_BOLD, TEXT_PRIMARY);

            let shares_dirty = prev.map_or(true, |p| {
                p.shares_ok != snap.shares_ok
                    || p.shares_rej != snap.shares_rej
                    || p.shares_stale != snap.shares_stale
                    || (p.pool_diff - snap.pool_diff).abs() >= 0.01
                    || p.pool_ping_ms != snap.pool_ping_ms
            });
            if shares_dirty {
                fill_rect(disp, 12, 150, 90, 40, CARD_BG)?;
                let mut ok_s: String<8> = String::new();
                format_count_compact(snap.shares_ok, &mut ok_s);
                let mut sh: String<16> = String::new();
                if snap.shares_stale > 0 {
                    let _ = write!(sh, "{}/{}/{}", ok_s, snap.shares_rej, snap.shares_stale);
                } else {
                    let _ = write!(sh, "{}/{}", ok_s, snap.shares_rej);
                }
                Text::new(crate::prefix_chars(sh.as_str(), 11), Point::new(14, 165), val_style)
                    .draw(disp)?;
                let mut pd: String<18> = String::new();
                if snap.pool_ping_ms > 0 {
                    if snap.pool_diff < 10.0 {
                        let _ = write!(pd, "d{:.2} {}ms", snap.pool_diff, snap.pool_ping_ms);
                    } else {
                        let _ = write!(pd, "d{:.0} {}ms", snap.pool_diff, snap.pool_ping_ms);
                    }
                } else if snap.pool_diff < 10.0 {
                    let _ = write!(pd, "diff {:.2}", snap.pool_diff);
                } else {
                    let _ = write!(pd, "diff {:.0}", snap.pool_diff);
                }
                Text::new(crate::prefix_chars(pd.as_str(), 14), Point::new(14, 185), lbl_style)
                    .draw(disp)?;
            }

            let best_dirty = prev.map_or(true, |p| {
                (p.session_best - snap.session_best).abs() >= 0.005
                    || (p.best_diff - snap.best_diff).abs() >= 0.005
            });
            if best_dirty {
                Rectangle::new(Point::new(117, 150), Size::new(88, 40))
                    .into_styled(PrimitiveStyle::with_fill(CARD_BG))
                    .draw(disp)?;
                let mut bd: String<14> = String::new();
                let show_best = if snap.session_best > 0.0 {
                    snap.session_best
                } else {
                    snap.best_diff
                };
                format_diff_compact(show_best, &mut bd);
                Text::new(
                    bd.as_str(),
                    Point::new(119, 165),
                    MonoTextStyle::new(&FONT_9X15_BOLD, GOLD),
                )
                .draw(disp)?;
                let mut ab_val: String<14> = String::new();
                format_diff_compact(snap.best_diff, &mut ab_val);
                let mut ab: String<18> = String::new();
                let _ = write!(ab, "all {}", ab_val);
                Text::new(crate::prefix_chars(ab.as_str(), 14), Point::new(119, 185), lbl_style).draw(disp)?;
            }

            let jobs_dirty = prev.map_or(true, |p| {
                p.jobs_recv != snap.jobs_recv || p.ip_str != snap.ip_str
            });
            if jobs_dirty {
                Rectangle::new(Point::new(219, 150), Size::new(92, 40))
                    .into_styled(PrimitiveStyle::with_fill(CARD_BG))
                    .draw(disp)?;
                let mut jb: String<14> = String::new();
                let _ = write!(jb, "#{}", snap.jobs_recv);
                Text::new(jb.as_str(), Point::new(221, 165), val_style).draw(disp)?;
                Text::new(
                    crate::prefix_chars(&snap.ip_str, 15),
                    Point::new(221, 185),
                    lbl_style,
                )
                .draw(disp)?;
            }
        }
        ScreenTab::Bench => {
            let bench_dirty = prev.map_or(true, |p| {
                (p.total_khs - snap.total_khs).abs() >= 0.05
                    || (p.hw_khs - snap.hw_khs).abs() >= 0.05
                    || (p.sw_khs - snap.sw_khs).abs() >= 0.05
            });
            if bench_dirty {
                draw_bench_values(disp, snap)?;
            }
        }
        ScreenTab::Info => {
            let info_dirty = prev.map_or(true, |p| {
                p.hostname != snap.hostname
                    || p.ota_slot != snap.ota_slot
                    || p.blocks_found != snap.blocks_found
                    || (p.temp_c - snap.temp_c).abs() >= 0.5
                    || p.wifi_rssi != snap.wifi_rssi
                    || p.pool_ping_ms != snap.pool_ping_ms
                    || p.shares_ok != snap.shares_ok
                    || p.shares_rej != snap.shares_rej
                    || p.shares_stale != snap.shares_stale
                    || p.using_backup != snap.using_backup
                    || p.failover_retry_s != snap.failover_retry_s
                    || p.failover_reason != snap.failover_reason
                    || p.hw_false_hits != snap.hw_false_hits
                    || p.reset_reason != snap.reset_reason
                    || p.last_share_err != snap.last_share_err
                    || p.night_dimming != snap.night_dimming
                    || p.night_dim != snap.night_dim
                    || p.flip_display != snap.flip_display
                    || p.invert_colors != snap.invert_colors
                    || p.brightness != snap.brightness
                    || p.auto_brightness != snap.auto_brightness
                    || p.pool_host != snap.pool_host
                    || p.pool_port != snap.pool_port
                    || p.ip_str != snap.ip_str
            });
            let info_btns_dirty = prev.map_or(true, |p| {
                p.flip_display != snap.flip_display
                    || p.night_dim != snap.night_dim
                    || p.accent != snap.accent
            });
            if info_dirty {
                draw_info_values(disp, snap)?;
            }
            if info_btns_dirty {
                draw_info_buttons(disp, snap)?;
            }
        }
    }
    Ok(())
}

fn draw_header<D: DrawTarget<Color = Rgb565>>(disp: &mut D, snap: &UiSnapshot) -> Result<(), D::Error> {
    // Elevated obsidian top bar + hairline divider
    Rectangle::new(Point::new(0, 0), Size::new(320, 27))
        .into_styled(PrimitiveStyle::with_fill(CARD_TOP))
        .draw(disp)?;
    Rectangle::new(Point::new(0, 27), Size::new(320, 1))
        .into_styled(PrimitiveStyle::with_fill(CARD_BORDER))
        .draw(disp)?;

    // Electric cyan badge (uses configured accent)
    RoundedRectangle::with_equal_corners(
        Rectangle::new(Point::new(6, 4), Size::new(64, 19)),
        Size::new(5, 5),
    )
    .into_styled(PrimitiveStyle::with_fill(snap.accent))
    .draw(disp)?;

    let badge_style = MonoTextStyle::new(&FONT_7X13_BOLD, BG);
    Text::with_alignment("CYD-RS", Point::new(38, 17), badge_style, Alignment::Center).draw(disp)?;

    // Worker name (clamped safely to 15 chars to avoid colliding with status dot)
    let worker_style = MonoTextStyle::new(&FONT_7X13_BOLD, TEXT_PRIMARY);
    Text::new(crate::prefix_chars(&snap.worker, 15), Point::new(78, 18), worker_style).draw(disp)?;

    draw_header_status(disp, snap, false)?;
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
    // Hero Hashrate Card (y: 34..120) with left accent bar
    draw_card(disp, 6, 34, 308, 86)?;
    Rectangle::new(Point::new(7, 42), Size::new(3, 70))
        .into_styled(PrimitiveStyle::with_fill(snap.accent))
        .draw(disp)?;

    let lbl_style = MonoTextStyle::new(&FONT_6X10, TEXT_MUTED);
    Text::new("HASHRATE", Point::new(16, 48), lbl_style).draw(disp)?;

    // 3 Telemetry Cards (y: 126..196) with colored top accent strips
    draw_card(disp, 6, 126, 98, 70)?;
    Rectangle::new(Point::new(14, 127), Size::new(82, 2))
        .into_styled(PrimitiveStyle::with_fill(EMERALD))
        .draw(disp)?;
    draw_card(disp, 111, 126, 98, 70)?;
    Rectangle::new(Point::new(119, 127), Size::new(82, 2))
        .into_styled(PrimitiveStyle::with_fill(GOLD))
        .draw(disp)?;
    draw_card(disp, 216, 126, 98, 70)?;
    Rectangle::new(Point::new(224, 127), Size::new(82, 2))
        .into_styled(PrimitiveStyle::with_fill(BLUE))
        .draw(disp)?;

    Text::new("SHARES", Point::new(14, 141), lbl_style).draw(disp)?;
    Text::new("BEST DIFF", Point::new(119, 141), lbl_style).draw(disp)?;
    Text::new("JOBS / IP", Point::new(224, 141), lbl_style).draw(disp)?;

    draw_update_diff(disp, snap, None)
}

fn draw_bench<D: DrawTarget<Color = Rgb565>>(disp: &mut D, snap: &UiSnapshot) -> Result<(), D::Error> {
    draw_card(disp, 6, 34, 308, 162)?;
    let hdr = MonoTextStyle::new(&FONT_9X15_BOLD, snap.accent);
    let txt = MonoTextStyle::new(&FONT_7X13_BOLD, TEXT_PRIMARY);

    Text::new("PURE RUST SHA-256d BENCH", Point::new(16, 56), hdr).draw(disp)?;
    Text::new("HW SHA Engine :", Point::new(16, 86), txt).draw(disp)?;
    Text::new("SW Core (Rust):", Point::new(16, 110), txt).draw(disp)?;
    Text::new("Combined Rate :", Point::new(16, 134), MonoTextStyle::new(&FONT_7X13_BOLD, EMERALD)).draw(disp)?;
    let gtxt = if snap.genesis_ok {
        "Genesis Vector: VERIFIED"
    } else {
        "Genesis Vector: FAILED"
    };
    Text::new(gtxt, Point::new(16, 162), MonoTextStyle::new(&FONT_7X13_BOLD, snap.accent)).draw(disp)?;
    draw_bench_values(disp, snap)
}

fn draw_bench_values<D: DrawTarget<Color = Rgb565>>(disp: &mut D, snap: &UiSnapshot) -> Result<(), D::Error> {
    Rectangle::new(Point::new(130, 72), Size::new(168, 72))
        .into_styled(PrimitiveStyle::with_fill(CARD_BG))
        .draw(disp)?;
    let txt = MonoTextStyle::new(&FONT_7X13_BOLD, TEXT_PRIMARY);
    let mut line: String<24> = String::new();

    let _ = write!(line, "{:>6.1} KH/s", snap.hw_khs);
    Text::new(line.as_str(), Point::new(132, 86), txt).draw(disp)?;

    line.clear();
    let _ = write!(line, "{:>6.1} KH/s", snap.sw_khs);
    Text::new(line.as_str(), Point::new(132, 110), txt).draw(disp)?;

    line.clear();
    let _ = write!(line, "{:>6.1} KH/s", snap.total_khs);
    Text::new(line.as_str(), Point::new(132, 134), MonoTextStyle::new(&FONT_7X13_BOLD, EMERALD)).draw(disp)?;
    Ok(())
}

fn draw_ap_setup<D: DrawTarget<Color = Rgb565>>(disp: &mut D, snap: &UiSnapshot) -> Result<(), D::Error> {
    draw_card(disp, 6, 34, 308, 162)?;
    // 8px white quiet zone around 29x29 QR at 4px/module (116x116 inside 132x132) without double-drawing center
    fill_rect(disp, 14, 42, 132, 8, Rgb565::WHITE)?;
    fill_rect(disp, 14, 166, 132, 8, Rgb565::WHITE)?;
    fill_rect(disp, 14, 50, 8, 116, Rgb565::WHITE)?;
    fill_rect(disp, 138, 50, 8, 116, Rgb565::WHITE)?;
    let qr_pixels = (0..(116usize * 116usize)).map(|i| {
        let r = (i / 116) / 4;
        let c = (i % 116) / 4;
        if (AP_QR_29[r] >> c) & 1 != 0 {
            Rgb565::BLACK
        } else {
            Rgb565::WHITE
        }
    });
    disp.fill_contiguous(&Rectangle::new(Point::new(22, 50), Size::new(116, 116)), qr_pixels)?;
    Text::new(
        "Open AP (no pass)",
        Point::new(26, 188),
        MonoTextStyle::new(&FONT_6X10, GOLD),
    )
    .draw(disp)?;

    let hdr = MonoTextStyle::new(&FONT_9X15_BOLD, snap.accent);
    let txt = MonoTextStyle::new(&FONT_7X13_BOLD, TEXT_PRIMARY);
    let mut_s = MonoTextStyle::new(&FONT_6X10, TEXT_MUTED);
    Text::new(if snap.safe_mode { "SAFE-MODE AP" } else { "WIFI SETUP" }, Point::new(158, 56), hdr).draw(disp)?;
    Text::new("1. Scan QR or join:", Point::new(158, 80), mut_s).draw(disp)?;
    Text::new("cyd-miner-setup", Point::new(158, 98), txt).draw(disp)?;
    Text::new("2. Open in browser:", Point::new(158, 122), mut_s).draw(disp)?;
    Text::new("192.168.4.1", Point::new(158, 140), MonoTextStyle::new(&FONT_7X13_BOLD, EMERALD)).draw(disp)?;
    Text::new("Captive portal active", Point::new(158, 166), mut_s).draw(disp)?;
    Text::new("Hold BOOT for menu", Point::new(158, 184), mut_s).draw(disp)?;
    Ok(())
}

/// Draw 2-point XPT2046 touchscreen calibration prompt (`step` 1 = top-left, 2 = bottom-right).
pub fn draw_touch_cal_target<D: DrawTarget<Color = Rgb565>>(
    disp: &mut D,
    step: u8,
    accent: Rgb565,
) -> Result<(), D::Error> {
    disp.clear(BG)?;
    let (cx, cy, msg) = if step == 1 {
        (20, 20, "CAL 1/2: Tap Top-Left Cross")
    } else {
        (300, 220, "CAL 2/2: Tap Bottom-Right")
    };
    Rectangle::new(Point::new(cx - 10, cy - 1), Size::new(21, 3))
        .into_styled(PrimitiveStyle::with_fill(accent))
        .draw(disp)?;
    Rectangle::new(Point::new(cx - 1, cy - 10), Size::new(3, 21))
        .into_styled(PrimitiveStyle::with_fill(accent))
        .draw(disp)?;
    Text::with_alignment(
        msg,
        Point::new(160, 118),
        MonoTextStyle::new(&FONT_7X13_BOLD, TEXT_PRIMARY),
        Alignment::Center,
    )
    .draw(disp)?;
    Text::with_alignment(
        "Auto-cancels in 15s if untouched",
        Point::new(160, 138),
        MonoTextStyle::new(&FONT_6X10, TEXT_MUTED),
        Alignment::Center,
    )
    .draw(disp)?;
    Ok(())
}

fn draw_info<D: DrawTarget<Color = Rgb565>>(disp: &mut D, snap: &UiSnapshot) -> Result<(), D::Error> {
    draw_card(disp, 6, 34, 308, 162)?;
    let hdr = MonoTextStyle::new(&FONT_9X15_BOLD, snap.accent);
    Text::new(
        concat!("CYD-MINER-RS v", env!("CARGO_PKG_VERSION")),
        Point::new(16, 54),
        hdr,
    )
    .draw(disp)?;
    draw_info_values(disp, snap)?;
    draw_info_buttons(disp, snap)?;
    Ok(())
}

fn draw_pill_button<D: DrawTarget<Color = Rgb565>>(
    disp: &mut D,
    x: i32,
    y: i32,
    w: u32,
    h: u32,
    radius: u32,
    label: &str,
    active: bool,
    inactive_bg: Rgb565,
    accent: Rgb565,
) -> Result<(), D::Error> {
    let bg = if active { accent } else { inactive_bg };
    let fg = if active { BG } else { TEXT_PRIMARY };
    let bd = if active { accent } else { CARD_BORDER };
    RoundedRectangle::with_equal_corners(
        Rectangle::new(Point::new(x, y), Size::new(w, h)),
        Size::new(radius, radius),
    )
    .into_styled(
        embedded_graphics::primitives::PrimitiveStyleBuilder::new()
            .fill_color(bg)
            .stroke_color(bd)
            .stroke_width(1)
            .build(),
    )
    .draw(disp)?;
    Text::with_alignment(
        label,
        Point::new(x + (w as i32) / 2, y + (h as i32) - 8),
        MonoTextStyle::new(&FONT_6X10, fg),
        Alignment::Center,
    )
    .draw(disp)?;
    Ok(())
}

pub fn draw_info_buttons<D: DrawTarget<Color = Rgb565>>(disp: &mut D, snap: &UiSnapshot) -> Result<(), D::Error> {
    let btns = [
        (14i32, "FLIP", snap.flip_display),
        (88, "NIGHT", snap.night_dim),
        (162, "BR -", false),
        (236, "BR +", false),
    ];
    for (bx, label, active) in btns {
        draw_pill_button(disp, bx, 164, 68, 24, 4, label, active, CARD_TOP, snap.accent)?;
    }
    Ok(())
}

fn draw_info_values<D: DrawTarget<Color = Rgb565>>(disp: &mut D, snap: &UiSnapshot) -> Result<(), D::Error> {
    let txt = MonoTextStyle::new(&FONT_7X13_BOLD, TEXT_PRIMARY);
    let mut line: String<48> = String::new();
    let _ = write!(
        line,
        "Host: {} | Slot: {} | Blk: {}",
        crate::prefix_chars(&snap.hostname, 10),
        snap.ota_slot,
        snap.blocks_found
    );
    fill_rect(disp, 14, 62, 292, 16, CARD_BG)?;
    Text::new(crate::prefix_chars(line.as_str(), 41), Point::new(16, 74), txt).draw(disp)?;

    fill_rect(disp, 14, 80, 292, 16, CARD_BG)?;
    if !snap.last_share_err.is_empty() && snap.hw_false_hits > 0 {
        let _ = write!(
            line,
            "Temp:{:.0}C | WiFi:{}dBm | HWerr:{}",
            snap.temp_c, snap.wifi_rssi, snap.hw_false_hits
        );
    } else if snap.reset_reason == "brownout" {
        let _ = write!(
            line,
            "Temp:{:.0}C | WiFi:{}dBm | BROWNOUT!",
            snap.temp_c, snap.wifi_rssi
        );
    } else {
        line.clear();
        if snap.wifi_rssi < 0 {
            let _ = write!(
                line,
                "Temp:{:.0}C | WiFi:{}dBm | Ping:{}ms",
                snap.temp_c, snap.wifi_rssi, snap.pool_ping_ms
            );
        } else {
            let _ = write!(
                line,
                "Temp:{:.0}C | Ping:{}ms | {}",
                snap.temp_c,
                snap.pool_ping_ms,
                if snap.invert_colors { "Inv" } else { "Norm" }
            );
        }
    }
    Text::new(crate::prefix_chars(line.as_str(), 41), Point::new(16, 92), txt).draw(disp)?;

    line.clear();
    let tot_sh = snap.shares_ok + snap.shares_rej + snap.shares_stale;
    let acc_pct = if tot_sh > 0 {
        ((snap.shares_ok as f32) * 100.0) / (tot_sh as f32)
    } else {
        100.0
    };
    if snap.using_backup && snap.failover_retry_s > 0 {
        let _ = write!(
            line,
            "Acc:{:.1}% | Bkup retry {}s ({})",
            acc_pct,
            snap.failover_retry_s,
            crate::prefix_chars(&snap.failover_reason, 12)
        );
    } else {
        let _ = write!(
            line,
            "Acc:{:.1}% | Br:{}{} | {} | {}",
            acc_pct,
            if snap.auto_brightness { "A" } else { "" },
            snap.brightness,
            if snap.flip_display { "180" } else { "0" },
            if snap.night_dimming { "NIGHT" } else { "DAY" }
        );
    }
    fill_rect(disp, 14, 98, 292, 16, CARD_BG)?;
    Text::new(crate::prefix_chars(line.as_str(), 41), Point::new(16, 110), txt).draw(disp)?;

    line.clear();
    let _ = write!(line, "Pool: {}:{}", crate::prefix_chars(&snap.pool_host, 28), snap.pool_port);
    fill_rect(disp, 14, 116, 292, 16, CARD_BG)?;
    Text::new(crate::prefix_chars(line.as_str(), 41), Point::new(16, 128), txt).draw(disp)?;

    line.clear();
    fill_rect(disp, 14, 134, 292, 16, CARD_BG)?;
    if !snap.last_share_err.is_empty() {
        let _ = write!(line, "Rej: {}", crate::prefix_chars(&snap.last_share_err, 36));
        Text::new(
            crate::prefix_chars(line.as_str(), 41),
            Point::new(16, 146),
            MonoTextStyle::new(&FONT_7X13_BOLD, AMBER),
        )
        .draw(disp)?;
    } else {
        let _ = write!(line, "IP  : {}", snap.ip_str);
        Text::new(crate::prefix_chars(line.as_str(), 41), Point::new(16, 146), txt).draw(disp)?;
    }
    Ok(())
}

fn draw_footer<D: DrawTarget<Color = Rgb565>>(disp: &mut D, snap: &UiSnapshot) -> Result<(), D::Error> {
    Rectangle::new(Point::new(0, 204), Size::new(320, 1))
        .into_styled(PrimitiveStyle::with_fill(CARD_BORDER))
        .draw(disp)?;
    Rectangle::new(Point::new(0, 205), Size::new(320, 35))
        .into_styled(PrimitiveStyle::with_fill(CARD_TOP))
        .draw(disp)?;

    let pool_style = MonoTextStyle::new(&FONT_6X10, TEXT_MUTED);
    Text::new(crate::prefix_chars(&snap.pool_host, 25), Point::new(8, 226), pool_style).draw(disp)?;

    let tabs = [
        (ScreenTab::Dash, "DASH", 174),
        (ScreenTab::Bench, "BENCH", 222),
        (ScreenTab::Info, "INFO", 270),
    ];
    for (tab, label, x) in tabs {
        draw_pill_button(disp, x, 211, 44, 23, 5, label, snap.tab == tab, CARD_BG, snap.accent)?;
    }
    Ok(())
}
