//! Unique 320x240 "Oxidized Telemetry" dashboard UI for `cyd-miner-rs`.
//!
//! Designed specifically for the ESP32-2432S028R (CYD) ILI9341 landscape panel.

use core::fmt::Write;
use embedded_graphics::{
    mono_font::{
        MonoFont, MonoTextStyle, MonoTextStyleBuilder,
        ascii::{FONT_10X20, FONT_6X10, FONT_7X13_BOLD, FONT_9X15_BOLD},
    },
    pixelcolor::Rgb565,
    prelude::*,
    primitives::{PrimitiveStyle, Rectangle},
    text::{Alignment, Baseline, Text},
};
use heapless::String;

/// Opaque background-filled text style: streams contiguous SPI2 DMA spans per character cell
/// instead of 10-25 tiny transparent pixel blocks per glyph (>10x faster SPI2 rendering!).
#[inline(always)]
fn txt_style(font: &'static MonoFont<'static>, fg: Rgb565, bg: Rgb565) -> MonoTextStyle<'static, Rgb565> {
    MonoTextStyleBuilder::new()
        .font(font)
        .text_color(fg)
        .background_color(bg)
        .build()
}

#[inline(always)]
fn disp_temp_c(c: f32, use_f: bool) -> f32 {
    if use_f { c * 1.8 + 32.0 } else { c }
}

fn format_hhmm(hh: u8, mm: u8, clock_12h: bool, out: &mut String<12>) {
    out.clear();
    if clock_12h {
        let h12 = match hh % 12 {
            0 => 12,
            h => h,
        };
        let ap = if hh < 12 { "A" } else { "P" };
        let _ = write!(out, "{}:{:02}{}", h12, mm, ap);
    } else {
        let _ = write!(out, "{:02}:{:02}", hh, mm);
    }
}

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
    Env,
    Bench,
    Info,
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub enum EnvPage {
    #[default]
    Overview,
    Temperature,
    Barometer,
    Extremes,
    Clock,
}

impl EnvPage {
    pub const fn index(self) -> u8 {
        match self {
            Self::Overview => 1,
            Self::Temperature => 2,
            Self::Barometer => 3,
            Self::Extremes => 4,
            Self::Clock => 5,
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::Overview => Self::Temperature,
            Self::Temperature => Self::Barometer,
            Self::Barometer => Self::Extremes,
            Self::Extremes => Self::Clock,
            Self::Clock => Self::Overview,
        }
    }

    pub const fn prev(self) -> Self {
        match self {
            Self::Overview => Self::Clock,
            Self::Temperature => Self::Overview,
            Self::Barometer => Self::Temperature,
            Self::Extremes => Self::Barometer,
            Self::Clock => Self::Extremes,
        }
    }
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
    pub last_share_err: String<64>,
    pub failover_reason: String<32>,
    pub night_dim: bool,
    pub safe_mode: bool,
    pub brightness: u8,
    pub auto_brightness: bool,
    pub hw_false_hits: u32,
    pub reset_reason: &'static str,
    pub env: crate::env::EnvSnapshot,
    pub env_page: EnvPage,
    pub env_auto_cycle: bool,
    pub env_pinned: bool,
    pub env_cycle_secs: u16,
    pub env_temp_offset: f32,
    pub env_spark_sig: u16,
    pub clock_dt: Option<(i32, u8, u8, u8, u8, u8, u8)>,
    pub use_fahrenheit: bool,
    pub mining_enabled: bool,
    pub mine_window_paused: bool,
    pub spark_window: u8,
    pub show_qr: bool,
    pub show_hw_diag: bool,
    pub touch_chip: &'static str,
    pub hw_loop_name: &'static str,
    pub heap_free: usize,
    pub heap_min_free: usize,
    pub sd_present: bool,
    pub sd_rows: u32,
    pub sd_bytes: u32,
    pub night_clock_active: bool,
    pub clock_12h: bool,
    pub night_clock_color: u8,
    pub has_backup_pool: bool,
    pub co2_alert_active: bool,
    pub mold_alert_active: bool,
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
            last_share_err: String::new(),
            failover_reason: String::new(),
            night_dim: false,
            safe_mode: false,
            brightness: 25,
            auto_brightness: true,
            hw_false_hits: 0,
            reset_reason: "unknown",
            env: crate::env::EnvSnapshot::default(),
            env_page: EnvPage::Overview,
            env_auto_cycle: false,
            env_pinned: false,
            env_cycle_secs: 10,
            env_temp_offset: 0.0,
            env_spark_sig: 0,
            clock_dt: None,
            use_fahrenheit: false,
            mining_enabled: true,
            mine_window_paused: false,
            spark_window: 0,
            show_qr: false,
            show_hw_diag: false,
            touch_chip: "XPT2046",
            hw_loop_name: "fast (247c)",
            heap_free: 0,
            heap_min_free: 0,
            sd_present: false,
            sd_rows: 0,
            sd_bytes: 0,
            night_clock_active: false,
            clock_12h: false,
            night_clock_color: 0,
            has_backup_pool: false,
            co2_alert_active: false,
            mold_alert_active: false,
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

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= 0x1D;
        }
        b >>= 1;
    }
    p
}

/// Pure-Rust `no_std` ISO/IEC 18004 Version 2-L (25x25, up to 32 bytes in Byte mode) QR encoder.
/// Bit `c` of row `r` is 1 for dark module, 0 for light module.
pub fn encode_qr_v2_l(data: &str) -> Option<[u32; 25]> {
    let bytes = data.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return None;
    }
    let mut cw = [0u8; 44];
    let mut bit_pos = 0usize;
    let push_bits = |buf: &mut [u8; 44], bp: &mut usize, val: u32, count: usize| {
        for i in (0..count).rev() {
            if ((val >> i) & 1) != 0 {
                buf[*bp / 8] |= 1 << (7 - (*bp % 8));
            }
            *bp += 1;
        }
    };
    push_bits(&mut cw, &mut bit_pos, 0b0100, 4);
    push_bits(&mut cw, &mut bit_pos, bytes.len() as u32, 8);
    for &b in bytes {
        push_bits(&mut cw, &mut bit_pos, b as u32, 8);
    }
    let term = (34 * 8 - bit_pos).min(4);
    bit_pos += term;
    if !bit_pos.is_multiple_of(8) {
        bit_pos += 8 - (bit_pos % 8);
    }
    let mut pad_idx = 0usize;
    while bit_pos < 34 * 8 {
        cw[bit_pos / 8] = if pad_idx.is_multiple_of(2) { 0xEC } else { 0x11 };
        bit_pos += 8;
        pad_idx += 1;
    }

    let mut gpoly = [0u8; 11];
    gpoly[0] = 1;
    let mut root = 1u8;
    for i in 0..10 {
        for j in (1..=i + 1).rev() {
            gpoly[j] ^= gf_mul(gpoly[j - 1], root);
        }
        root = gf_mul(root, 2);
    }
    let mut ec = [0u8; 10];
    for &b in &cw[..34] {
        let factor = b ^ ec[0];
        for j in 0..9 {
            ec[j] = ec[j + 1];
        }
        ec[9] = 0;
        for j in 0..10 {
            ec[j] ^= gf_mul(gpoly[j + 1], factor);
        }
    }
    cw[34..44].copy_from_slice(&ec);

    let mut mat = [0u32; 25];
    let mut res = [0u32; 25];
    let set_fn = |m: &mut [u32; 25], rs: &mut [u32; 25], r: usize, c: usize, dark: bool| {
        rs[r] |= 1u32 << c;
        if dark {
            m[r] |= 1u32 << c;
        } else {
            m[r] &= !(1u32 << c);
        }
    };

    for &(fr, fc) in &[(0isize, 0isize), (0, 18), (18, 0)] {
        for dr in -1isize..=7 {
            for dc in -1isize..=7 {
                let r = fr + dr;
                let c = fc + dc;
                if (0..25).contains(&r) && (0..25).contains(&c) {
                    let in_f = (0..7).contains(&dr) && (0..7).contains(&dc);
                    let dark = in_f
                        && (dr == 0
                            || dr == 6
                            || dc == 0
                            || dc == 6
                            || ((2..=4).contains(&dr) && (2..=4).contains(&dc)));
                    set_fn(&mut mat, &mut res, r as usize, c as usize, dark);
                }
            }
        }
    }
    for dr in -2isize..=2 {
        for dc in -2isize..=2 {
            let dark = dr.abs() == 2 || dc.abs() == 2 || (dr == 0 && dc == 0);
            set_fn(&mut mat, &mut res, (18 + dr) as usize, (18 + dc) as usize, dark);
        }
    }
    for i in 8..17 {
        set_fn(&mut mat, &mut res, 6, i, i % 2 == 0);
        set_fn(&mut mat, &mut res, i, 6, i % 2 == 0);
    }
    set_fn(&mut mat, &mut res, 17, 8, true);
    for i in 0..9 {
        if i != 6 {
            res[8] |= 1u32 << i;
            res[i] |= 1u32 << 8;
        }
    }
    for i in 17..25 {
        res[8] |= 1u32 << i;
    }
    for row in &mut res[18..25] {
        *row |= 1u32 << 8;
    }

    let mut bit_idx = 0usize;
    let mut up = true;
    let mut col = 24isize;
    while col > 0 {
        if col == 6 {
            col -= 1;
        }
        for step in 0..25isize {
            let r = (if up { 24 - step } else { step }) as usize;
            for dc in 0..2isize {
                let c = (col - dc) as usize;
                if ((res[r] >> c) & 1) == 0 {
                    let bit = if bit_idx < 44 * 8 {
                        ((cw[bit_idx / 8] >> (7 - (bit_idx % 8))) & 1) != 0
                    } else {
                        false
                    };
                    bit_idx += 1;
                    let dark = bit ^ ((r + c).is_multiple_of(2));
                    if dark {
                        mat[r] |= 1u32 << c;
                    }
                }
            }
        }
        up = !up;
        col -= 2;
    }

    const FMT_L_M0: u16 = 0x77C4;
    let put_fmt = |m: &mut [u32; 25], r: usize, c: usize, b_idx: u32| {
        if ((FMT_L_M0 >> b_idx) & 1) != 0 {
            m[r] |= 1u32 << c;
        } else {
            m[r] &= !(1u32 << c);
        }
    };
    const COPY1: [(usize, usize); 15] = [
        (8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8),
        (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8),
    ];
    const COPY2: [(usize, usize); 15] = [
        (24, 8), (23, 8), (22, 8), (21, 8), (20, 8), (19, 8), (18, 8),
        (8, 17), (8, 18), (8, 19), (8, 20), (8, 21), (8, 22), (8, 23), (8, 24),
    ];
    for i in 0..15 {
        let bit_no = 14 - (i as u32);
        put_fmt(&mut mat, COPY1[i].0, COPY1[i].1, bit_no);
        put_fmt(&mut mat, COPY2[i].0, COPY2[i].1, bit_no);
    }
    Some(mat)
}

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
            txt_style(&FONT_9X15_BOLD, accent, CARD_BG),
            Alignment::Center,
        )
        .draw(disp)?;
        draw_box(disp, 40, 126, 240, 18, CARD_TOP, CARD_BORDER)?;
    }
    fill_rect(disp, 70, 96, 180, 22, CARD_BG)?;
    let mut lbl: String<24> = String::new();
    let _ = write!(lbl, "Flashing {}%", pct.min(100));
    Text::with_alignment(
        lbl.as_str(),
        Point::new(160, 112),
        txt_style(&FONT_7X13_BOLD, TEXT_PRIMARY, CARD_BG),
        Alignment::Center,
    )
    .draw(disp)?;
    let fill_w = ((pct.min(100) as u32) * 236) / 100;
    if fill_w > 0 {
        fill_rect(disp, 42, 128, fill_w, 14, accent)?;
    }
    if fill_w < 236 {
        fill_rect(disp, 42 + fill_w as i32, 128, 236 - fill_w, 14, CARD_TOP)?;
    }
    Ok(())
}

/// Quantize finite `f32` to integer rounding steps so slow monotonic drift never freezes differential redraws.
#[inline(always)]
fn q_f32(v: f32, scale: f32) -> i32 {
    if !v.is_finite() {
        return i32::MIN;
    }
    let s = v * scale;
    (if s >= 0.0 { s + 0.5 } else { s - 0.5 }) as i32
}

#[inline(always)]
fn q_f64(v: f64, scale: f64) -> i64 {
    if !v.is_finite() {
        return i64::MIN;
    }
    let s = v * scale;
    (if s >= 0.0 { s + 0.5 } else { s - 0.5 }) as i64
}

/// Draw the full 320x240 frame (used on boot and tab switch).
pub fn draw_full<D: DrawTarget<Color = Rgb565>>(
    disp: &mut D,
    snap: &UiSnapshot,
    env_hist: Option<&crate::env::EnvHistory>,
) -> Result<(), D::Error> {
    if snap.night_clock_active && !snap.ap_mode {
        disp.clear(BG)?;
        return draw_night_clock(disp, snap, None);
    }
    disp.clear(BG)?;
    draw_header(disp, snap)?;
    if snap.show_qr && !snap.ap_mode {
        draw_ip_qr(disp, snap)?;
    } else if snap.show_hw_diag && !snap.ap_mode {
        draw_hw_diag(disp, snap)?;
    } else {
        match snap.tab {
            ScreenTab::Dash if snap.ap_mode => draw_ap_setup(disp, snap)?,
            ScreenTab::Dash => draw_dash(disp, snap, env_hist)?,
            ScreenTab::Env => draw_env(disp, snap, env_hist)?,
            ScreenTab::Bench => draw_bench(disp, snap)?,
            ScreenTab::Info => draw_info(disp, snap)?,
        }
    }
    draw_footer(disp, snap)?;
    Ok(())
}

/// Ultra-dim Night Clock palette (`0=Amber, 1=Red, 2=Cyan, 3=Green`).
const fn night_clock_palette(tint: u8) -> (Rgb565, Rgb565) {
    match tint {
        1 => (Rgb565::new(15, 1, 0), Rgb565::new(9, 0, 0)),     // Red
        2 => (Rgb565::new(0, 14, 15), Rgb565::new(0, 7, 8)),    // Cyan
        3 => (Rgb565::new(0, 16, 4), Rgb565::new(0, 8, 2)),     // Green
        _ => (Rgb565::new(14, 5, 0), Rgb565::new(8, 2, 0)),     // Amber (default)
    }
}

/// Ultra-dim minimalist Night Clock screen (zero-flicker 2x digits on pure black).
fn draw_night_clock<D: DrawTarget<Color = Rgb565>>(
    disp: &mut D,
    snap: &UiSnapshot,
    prev: Option<&UiSnapshot>,
) -> Result<(), D::Error> {
    let (nc_main, nc_dim) = night_clock_palette(snap.night_clock_color);
    let tint_changed = prev.is_some_and(|p| p.night_clock_color != snap.night_clock_color);
    let p_eff = if tint_changed { None } else { prev };

    let mut time_s: String<12> = String::new();
    if let Some((hh, mm)) = snap.clock_hhmm {
        format_hhmm(hh, mm, snap.clock_12h, &mut time_s);
    } else {
        let h = (snap.uptime_secs / 3600) % 100;
        let m = (snap.uptime_secs % 3600) / 60;
        let _ = write!(time_s, "{:02}:{:02}", h, m);
    }
    let mut prev_time_s: String<12> = String::new();
    let prev_t_opt = p_eff.map(|p| {
        if let Some((hh, mm)) = p.clock_hhmm {
            format_hhmm(hh, mm, p.clock_12h, &mut prev_time_s);
        } else {
            let h = (p.uptime_secs / 3600) % 100;
            let m = (p.uptime_secs % 3600) / 60;
            let _ = write!(prev_time_s, "{:02}:{:02}", h, m);
        }
        prev_time_s.as_str()
    });
    if prev_t_opt != Some(time_s.as_str()) {
        draw_text_2x_centered_diff(
            disp,
            time_s.as_str(),
            prev_t_opt,
            160,
            66,
            10,
            310,
            &FONT_10X20,
            nc_main,
            BG,
        )?;
    }

    let date_dirty = p_eff.is_none_or(|p| {
        let pd = p.clock_dt.map(|d| (d.0, d.1, d.2, d.3));
        let cd = snap.clock_dt.map(|d| (d.0, d.1, d.2, d.3));
        pd != cd
    });
    if date_dirty {
        fill_rect(disp, 10, 124, 300, 18, BG)?;
        if let Some((yr, mo, dy, wd, _, _, _)) = snap.clock_dt {
            const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
            const MONS: [&str; 12] = [
                "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
            ];
            let mut ds: String<24> = String::new();
            let _ = write!(
                ds,
                "{} {:02} {} {}",
                DAYS[(wd as usize) % 7],
                dy,
                MONS[(mo.saturating_sub(1) as usize) % 12],
                yr
            );
            Text::with_alignment(
                ds.as_str(),
                Point::new(160, 136),
                txt_style(&FONT_7X13_BOLD, nc_dim, BG),
                Alignment::Center,
            )
            .draw(disp)?;
        }
    }

    let sub_dirty = p_eff.is_none_or(|p| {
        p.mining_enabled != snap.mining_enabled
            || p.env.connected != snap.env.connected
            || q_f32(p.env.temp_c, 10.0) != q_f32(snap.env.temp_c, 10.0)
            || q_f32(p.total_khs, 0.1) != q_f32(snap.total_khs, 0.1)
            || p.use_fahrenheit != snap.use_fahrenheit
    });
    if sub_dirty {
        fill_rect(disp, 10, 174, 300, 16, BG)?;
        let mut sub: String<40> = String::new();
        if snap.env.connected && snap.env.sensor.has_temp() {
            let t = disp_temp_c(snap.env.temp_c, snap.use_fahrenheit);
            let u = if snap.use_fahrenheit { "F" } else { "C" };
            let _ = write!(sub, "{:.1}{}  ", t, u);
        }
        if snap.mining_enabled {
            if snap.total_khs >= 1000.0 {
                let _ = write!(sub, "{:.2} MH/s", snap.total_khs / 1000.0);
            } else {
                let _ = write!(sub, "{:.0} KH/s", snap.total_khs);
            }
        } else {
            let _ = sub.push_str("PAUSED");
        }
        Text::with_alignment(
            sub.as_str(),
            Point::new(160, 186),
            txt_style(&FONT_6X10, nc_dim, BG),
            Alignment::Center,
        )
        .draw(disp)?;
    }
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
        } else if !snap.mining_enabled && snap.env.connected {
            ("ENV", CYAN)
        } else if !snap.mining_enabled {
            ("PAUSE", AMBER)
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
            txt_style(&FONT_6X10, status_col, CARD_TOP),
            Alignment::Right,
        )
        .draw(disp)?;
    }

    let mut up: String<12> = String::new();
    if let Some((hh, mm)) = snap.clock_hhmm {
        format_hhmm(hh, mm, snap.clock_12h, &mut up);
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
        txt_style(&FONT_7X13_BOLD, TEXT_PRIMARY, CARD_TOP),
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
    env_hist: Option<&crate::env::EnvHistory>,
) -> Result<(), D::Error> {
    let nc_now = snap.night_clock_active && !snap.ap_mode;
    let nc_prev = prev.is_some_and(|p| p.night_clock_active && !p.ap_mode);
    if nc_now != nc_prev {
        return draw_full(disp, snap, env_hist);
    }
    if nc_now {
        return draw_night_clock(disp, snap, prev);
    }
    let hdr_worker_dirty = prev.is_some_and(|p| p.worker != snap.worker || p.accent != snap.accent);
    if hdr_worker_dirty {
        draw_header(disp, snap)?;
    } else {
        let pill_dirty = prev.is_none_or(|p| {
            p.safe_mode != snap.safe_mode
                || p.ap_mode != snap.ap_mode
                || p.thermal_throttle != snap.thermal_throttle
                || p.mining_enabled != snap.mining_enabled
                || p.env.connected != snap.env.connected
                || p.pool_connected != snap.pool_connected
                || p.using_backup != snap.using_backup
                || p.wifi_connected != snap.wifi_connected
        });
        let clock_dirty = prev.is_none_or(|p| {
            p.clock_hhmm != snap.clock_hhmm
                || p.clock_12h != snap.clock_12h
                || (snap.clock_hhmm.is_none() && p.uptime_secs != snap.uptime_secs)
        });
        if pill_dirty || clock_dirty {
            draw_header_status(disp, snap, !pill_dirty)?;
        }
    }
    if prev.is_some_and(|p| {
        p.pool_host != snap.pool_host
            || p.accent != snap.accent
            || p.env.connected != snap.env.connected
    }) {
        draw_footer(disp, snap)?;
    }

    if (snap.show_qr || snap.show_hw_diag) && !snap.ap_mode {
        return Ok(());
    }
    match snap.tab {
        ScreenTab::Dash if snap.ap_mode => {}
        ScreenTab::Dash => {
            let price_dirty = prev.is_none_or(|p| {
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
                        txt_style(&FONT_6X10, GOLD, CARD_BG),
                        Alignment::Right,
                    )
                    .draw(disp)?;
                }
            }

            let hero_dirty = prev.is_none_or(|p| {
                q_f32(p.total_khs, 10.0) != q_f32(snap.total_khs, 10.0)
                    || q_f32(p.hw_khs, 10.0) != q_f32(snap.hw_khs, 10.0)
                    || q_f32(p.sw_khs, 10.0) != q_f32(snap.sw_khs, 10.0)
                    || p.accent != snap.accent
                    || p.block_alert != snap.block_alert
            });
            let sub2_dirty = prev.is_none_or(|p| {
                p.fast_fee_sat != snap.fast_fee_sat
                    || q_f64(p.net_diff, 1.0) != q_f64(snap.net_diff, 1.0)
                    || p.blocks_found != snap.blocks_found
                    || (p.total_khs == 0.0) != (snap.total_khs == 0.0)
                    || q_f32(p.total_khs, 0.1) != q_f32(snap.total_khs, 0.1)
                    || p.env.has_power != snap.env.has_power
                    || q_f32(p.env.power_w, 100.0) != q_f32(snap.env.power_w, 100.0)
            });
            if hero_dirty {
                fill_rect(disp, 14, 54, 172, 46, CARD_BG)?;

                let mut hr_str: String<18> = String::new();
                if snap.block_alert {
                    let _ = write!(hr_str, "BLOCK FOUND!");
                    Text::with_baseline(
                        hr_str.as_str(),
                        Point::new(16, 56),
                        txt_style(&FONT_10X20, GOLD, CARD_BG),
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
                        txt_style(&FONT_10X20, snap.accent, CARD_BG),
                        Baseline::Top,
                    )
                    .draw(disp)?;
                }

                let mut split_str: String<32> = String::new();
                let _ = write!(split_str, "HW {:.1} | SW {:.1}", snap.hw_khs, snap.sw_khs);
                Text::new(
                    split_str.as_str(),
                    Point::new(16, 92),
                    txt_style(&FONT_6X10, BLUE, CARD_BG),
                )
                .draw(disp)?;
            }
            if sub2_dirty {
                fill_rect(disp, 14, 100, 172, 16, CARD_BG)?;
                let mut sub2: String<28> = String::new();
                let mut odds_str: String<16> = String::new();
                format_solo_odds(snap.total_khs, snap.net_diff, &mut odds_str);
                if snap.blocks_found > 0 {
                    let _ = write!(sub2, "BLK:{} ", snap.blocks_found);
                }
                if snap.env.has_power && snap.env.power_w > 0.05 {
                    let eff = snap.total_khs / snap.env.power_w;
                    let _ = write!(sub2, "{:.2}W ({:.0} KH/W)", snap.env.power_w, eff);
                } else if snap.fast_fee_sat > 0 && !odds_str.is_empty() {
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
                        txt_style(&FONT_6X10, TEXT_MUTED, CARD_BG),
                    )
                    .draw(disp)?;
                }
            }

            let spark_dirty = prev.is_none_or(|p| {
                p.history_khs != snap.history_khs
                    || p.accent != snap.accent
                    || p.spark_window != snap.spark_window
            });
            if spark_dirty {
                let full_spark = prev.is_none_or(|p| {
                    p.accent != snap.accent || p.spark_window != snap.spark_window
                });
                let prev_max = prev
                    .map(|p| p.history_khs.iter().copied().max().unwrap_or(1).max(1))
                    .unwrap_or(1);
                let max_val = snap.history_khs.iter().copied().max().unwrap_or(1).max(1);
                if full_spark {
                    fill_rect(disp, 188, 38, 122, 68, CARD_BG)?;
                    fill_rect(disp, 190, 105, 118, 1, CARD_BORDER)?;
                    let wlbl = match snap.spark_window {
                        1 => "15m",
                        2 => "1h",
                        _ => "48s",
                    };
                    Text::with_alignment(
                        wlbl,
                        Point::new(308, 46),
                        txt_style(&FONT_6X10, TEXT_MUTED, CARD_BG),
                        Alignment::Right,
                    )
                    .draw(disp)?;
                }
                for (idx, &val) in snap.history_khs.iter().enumerate() {
                    let bar_h = ((val as u32 * 52) / max_val as u32).max(2);
                    let old_h = prev
                        .map(|p| ((p.history_khs[idx] as u32 * 52) / prev_max as u32).max(2))
                        .unwrap_or(0);
                    if !full_spark && bar_h == old_h {
                        continue;
                    }
                    let bx = 190 + (idx as i32) * 5;
                    if !full_spark && bar_h < old_h {
                        let clear_h = old_h - bar_h;
                        fill_rect(disp, bx, 104 - old_h as i32, 3, clear_h, CARD_BG)?;
                    }
                    let by = 104 - (bar_h as i32);
                    let col = if idx == 23 { snap.accent } else { snap.accent_dim };
                    fill_rect(disp, bx, by, 3, bar_h, col)?;
                }
            }

            // Compact room pill on [DASH] when an env sensor is attached.
            let dash_env_dirty = prev.is_none_or(|p| {
                p.env.connected != snap.env.connected
                    || p.use_fahrenheit != snap.use_fahrenheit
                    || p.env.storm_alert != snap.env.storm_alert
                    || p.co2_alert_active != snap.co2_alert_active
                    || p.mold_alert_active != snap.mold_alert_active
                    || q_f32(p.env.temp_c, 10.0) != q_f32(snap.env.temp_c, 10.0)
                    || q_f32(p.env.humidity_pct, 1.0) != q_f32(snap.env.humidity_pct, 1.0)
                    || q_f32(p.env.pressure_hpa, 1.0) != q_f32(snap.env.pressure_hpa, 1.0)
                    || p.env.co2_ppm != snap.env.co2_ppm
                    || q_f32(p.env.lux, 1.0) != q_f32(snap.env.lux, 1.0)
                    || q_f32(p.env.power_w, 100.0) != q_f32(snap.env.power_w, 100.0)
            });
            if dash_env_dirty && (snap.env.connected || prev.is_some_and(|p| p.env.connected)) {
                fill_rect(disp, 188, 107, 122, 11, CARD_BG)?;
                if snap.env.connected {
                    let e = &snap.env;
                    let mut rp: String<20> = String::new();
                    if e.sensor.has_temp() {
                        let tv = disp_temp_c(e.temp_c, snap.use_fahrenheit);
                        let u = if snap.use_fahrenheit { "F" } else { "C" };
                        if e.sensor.has_humidity() {
                            let _ = write!(rp, "RM {:.1}{} {:.0}%", tv, u, e.humidity_pct);
                        } else {
                            let _ = write!(rp, "RM {:.1}{} {:.0}h", tv, u, e.pressure_hpa);
                        }
                    } else if e.has_co2_reading() {
                        let _ = write!(rp, "CO2 {}ppm", e.co2_ppm);
                    } else if e.has_power {
                        let _ = write!(rp, "PWR {:.2}W", e.power_w);
                    } else if e.has_lux {
                        let _ = write!(rp, "LUX {:.0}lx", e.lux);
                    }
                    if !rp.is_empty() {
                        let col = if e.storm_alert || snap.co2_alert_active || snap.mold_alert_active {
                            AMBER
                        } else {
                            CYAN
                        };
                        Text::with_alignment(
                            rp.as_str(),
                            Point::new(308, 115),
                            txt_style(&FONT_6X10, col, CARD_BG),
                            Alignment::Right,
                        )
                        .draw(disp)?;
                    }
                }
            }

            let lbl_style = txt_style(&FONT_6X10, TEXT_MUTED, CARD_BG);
            let val_style = txt_style(&FONT_9X15_BOLD, TEXT_PRIMARY, CARD_BG);

            let shares_dirty = prev.is_none_or(|p| {
                p.shares_ok != snap.shares_ok
                    || p.shares_rej != snap.shares_rej
                    || p.shares_stale != snap.shares_stale
                    || q_f64(p.pool_diff, 100.0) != q_f64(snap.pool_diff, 100.0)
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
                Text::new(crate::prefix_chars(sh.as_str(), 9), Point::new(14, 165), val_style)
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

            let best_dirty = prev.is_none_or(|p| {
                q_f64(p.session_best, 100.0) != q_f64(snap.session_best, 100.0)
                    || q_f64(p.best_diff, 100.0) != q_f64(snap.best_diff, 100.0)
            });
            if best_dirty {
                fill_rect(disp, 117, 150, 88, 40, CARD_BG)?;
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
                    txt_style(&FONT_9X15_BOLD, GOLD, CARD_BG),
                )
                .draw(disp)?;
                let mut ab_val: String<14> = String::new();
                format_diff_compact(snap.best_diff, &mut ab_val);
                let mut ab: String<18> = String::new();
                let _ = write!(ab, "all {}", ab_val);
                Text::new(crate::prefix_chars(ab.as_str(), 14), Point::new(119, 185), lbl_style).draw(disp)?;
            }

            let jobs_dirty = prev.is_none_or(|p| {
                p.jobs_recv != snap.jobs_recv || p.ip_str != snap.ip_str
            });
            if jobs_dirty {
                fill_rect(disp, 219, 150, 92, 40, CARD_BG)?;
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
            let bench_dirty = prev.is_none_or(|p| {
                q_f32(p.total_khs, 10.0) != q_f32(snap.total_khs, 10.0)
                    || q_f32(p.hw_khs, 10.0) != q_f32(snap.hw_khs, 10.0)
                    || q_f32(p.sw_khs, 10.0) != q_f32(snap.sw_khs, 10.0)
                    || p.mining_enabled != snap.mining_enabled
                    || p.mine_window_paused != snap.mine_window_paused
                    || p.has_backup_pool != snap.has_backup_pool
                    || p.using_backup != snap.using_backup
                    || p.accent != snap.accent
                    || p.env.has_power != snap.env.has_power
                    || q_f32(p.env.power_w, 100.0) != q_f32(snap.env.power_w, 100.0)
            });
            if bench_dirty {
                draw_bench_values(disp, snap)?;
            }
        }
        ScreenTab::Env => {
            draw_env_values(disp, snap, prev, env_hist)?;
        }
        ScreenTab::Info => {
            let info_dirty = prev.is_none_or(|p| {
                p.hostname != snap.hostname
                    || p.ota_slot != snap.ota_slot
                    || p.blocks_found != snap.blocks_found
                    || q_f32(p.temp_c, 1.0) != q_f32(snap.temp_c, 1.0)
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
                    || p.env.connected != snap.env.connected
                    || p.env.sensor != snap.env.sensor
                    || p.env.i2c_addr != snap.env.i2c_addr
                    || (p.env_temp_offset - snap.env_temp_offset).abs() >= 0.05
                    || p.env_auto_cycle != snap.env_auto_cycle
                    || p.env_cycle_secs != snap.env_cycle_secs
            });
            let info_btns_dirty = prev.is_none_or(|p| {
                p.flip_display != snap.flip_display
                    || p.night_dim != snap.night_dim
                    || p.auto_brightness != snap.auto_brightness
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
    fill_rect(disp, 0, 0, 320, 27, CARD_TOP)?;
    fill_rect(disp, 0, 27, 320, 1, CARD_BORDER)?;

    // Electric cyan badge (uses configured accent) — 3 fill_rect strips instead of ~200 DMA segments
    fill_rect(disp, 7, 4, 62, 1, snap.accent)?;
    fill_rect(disp, 6, 5, 64, 17, snap.accent)?;
    fill_rect(disp, 7, 22, 62, 1, snap.accent)?;

    let badge_style = txt_style(&FONT_7X13_BOLD, BG, snap.accent);
    Text::with_alignment("CYD-RS", Point::new(38, 17), badge_style, Alignment::Center).draw(disp)?;

    // Worker name (clamped safely to 15 chars to avoid colliding with status dot)
    let worker_style = txt_style(&FONT_7X13_BOLD, TEXT_PRIMARY, CARD_TOP);
    Text::new(crate::prefix_chars(&snap.worker, 15), Point::new(78, 18), worker_style).draw(disp)?;

    draw_header_status(disp, snap, false)?;
    Ok(())
}

/// Fast 1px-bordered box using 3 (solid) or 5 (bordered) contiguous `fill_rect` DMA transfers.
fn draw_box<D: DrawTarget<Color = Rgb565>>(
    disp: &mut D,
    x: i32,
    y: i32,
    w: u32,
    h: u32,
    fill: Rgb565,
    border: Rgb565,
) -> Result<(), D::Error> {
    if w < 3 || h < 3 {
        return fill_rect(disp, x, y, w, h, fill);
    }
    if fill == border {
        fill_rect(disp, x + 1, y, w - 2, 1, fill)?;
        fill_rect(disp, x, y + 1, w, h - 2, fill)?;
        return fill_rect(disp, x + 1, y + (h as i32) - 1, w - 2, 1, fill);
    }
    fill_rect(disp, x + 1, y, w - 2, 1, border)?;
    fill_rect(disp, x + 1, y + (h as i32) - 1, w - 2, 1, border)?;
    fill_rect(disp, x, y + 1, 1, h - 2, border)?;
    fill_rect(disp, x + (w as i32) - 1, y + 1, 1, h - 2, border)?;
    fill_rect(disp, x + 1, y + 1, w - 2, h - 2, fill)
}

fn draw_card<D: DrawTarget<Color = Rgb565>>(
    disp: &mut D,
    x: i32,
    y: i32,
    w: u32,
    h: u32,
) -> Result<(), D::Error> {
    draw_box(disp, x, y, w, h, CARD_BG, CARD_BORDER)
}

fn draw_dash<D: DrawTarget<Color = Rgb565>>(
    disp: &mut D,
    snap: &UiSnapshot,
    env_hist: Option<&crate::env::EnvHistory>,
) -> Result<(), D::Error> {
    // Hero Hashrate Card (y: 34..120) with left accent bar
    draw_card(disp, 6, 34, 308, 86)?;
    fill_rect(disp, 7, 42, 3, 70, snap.accent)?;

    let lbl_style = txt_style(&FONT_6X10, TEXT_MUTED, CARD_BG);
    Text::new("HASHRATE", Point::new(16, 48), lbl_style).draw(disp)?;

    // 3 Telemetry Cards (y: 126..196) with colored top accent strips
    draw_card(disp, 6, 126, 98, 70)?;
    fill_rect(disp, 14, 127, 82, 2, EMERALD)?;
    draw_card(disp, 111, 126, 98, 70)?;
    fill_rect(disp, 119, 127, 82, 2, GOLD)?;
    draw_card(disp, 216, 126, 98, 70)?;
    fill_rect(disp, 224, 127, 82, 2, BLUE)?;

    Text::new("SHARES", Point::new(14, 141), lbl_style).draw(disp)?;
    Text::new("BEST DIFF", Point::new(119, 141), lbl_style).draw(disp)?;
    Text::new("JOBS / IP", Point::new(224, 141), lbl_style).draw(disp)?;

    draw_update_diff(disp, snap, None, env_hist)
}

/// Zero-flicker 2x scaled glyph renderer streaming 1 contiguous DMA transfer per changed character
/// (painting both foreground and background simultaneously, with no pre-wipe flash).
#[allow(clippy::too_many_arguments)]
fn draw_text_2x_centered_diff<D: DrawTarget<Color = Rgb565>>(
    disp: &mut D,
    text: &str,
    prev_text: Option<&str>,
    cx: i32,
    top_y: i32,
    box_left: i32,
    box_right: i32,
    font: &MonoFont<'_>,
    col: Rgb565,
    bg: Rgb565,
) -> Result<(), D::Error> {
    let cw = font.character_size.width as usize;
    let ch = font.character_size.height as usize;
    let step_x = ((font.character_size.width + font.character_spacing) * 2) as i32;
    let total_w = (text.len() as i32) * step_x;
    let start_x = cx - total_w / 2;
    let h2 = (ch * 2) as u32;

    let same_len = prev_text.is_some_and(|p| p.len() == text.len());
    if !same_len {
        if start_x > box_left {
            fill_rect(disp, box_left, top_y, (start_x - box_left) as u32, h2, bg)?;
        }
        let end_x = start_x + total_w;
        if box_right > end_x {
            fill_rect(disp, end_x, top_y, (box_right - end_x) as u32, h2, bg)?;
        }
    }

    let img_w = font.image.size().width as usize;
    let glyphs_per_row = (img_w / cw).max(1);
    let gw2 = (cw * 2) as u32;
    let prev_bytes = if same_len { prev_text.map(|p| p.as_bytes()) } else { None };

    struct GlyphBits {
        rows: [u16; 20],
        w: u32,
        h: u32,
    }
    impl OriginDimensions for GlyphBits {
        fn size(&self) -> Size {
            Size::new(self.w, self.h)
        }
    }
    impl DrawTarget for GlyphBits {
        type Color = embedded_graphics::pixelcolor::BinaryColor;
        type Error = core::convert::Infallible;
        fn draw_iter<I>(&mut self, pixels: I) -> Result<(), Self::Error>
        where
            I: IntoIterator<Item = Pixel<Self::Color>>,
        {
            for Pixel(pt, c) in pixels {
                if c.is_on()
                    && pt.x >= 0
                    && pt.y >= 0
                    && (pt.x as usize) < 16
                    && (pt.y as usize) < 20
                {
                    self.rows[pt.y as usize] |= 1u16 << (pt.x as u32);
                }
            }
            Ok(())
        }
    }

    for (idx, c) in text.chars().enumerate() {
        if let Some(pb) = prev_bytes
            && idx < pb.len()
            && pb[idx] == (c as u8)
        {
            continue;
        }
        let g_idx = font.glyph_mapping.index(c);
        let gx = ((g_idx % glyphs_per_row) * cw) as i32;
        let gy = ((g_idx / glyphs_per_row) * ch) as i32;
        let mut gb = GlyphBits {
            rows: [0; 20],
            w: cw as u32,
            h: ch as u32,
        };
        let _ = embedded_graphics::image::ImageDrawable::draw_sub_image(
            &font.image,
            &mut gb,
            &Rectangle::new(Point::new(gx, gy), Size::new(cw as u32, ch as u32)),
        );
        let dest = Rectangle::new(
            Point::new(start_x + (idx as i32) * step_x, top_y),
            Size::new(gw2, h2),
        );
        let pixels = (0..ch).flat_map(|py| {
            let row = gb.rows[py];
            (0..2).flat_map(move |_| {
                (0..cw).flat_map(move |px| {
                    let c = if ((row >> px) & 1) != 0 { col } else { bg };
                    [c, c]
                })
            })
        });
        disp.fill_contiguous(&dest, pixels)?;
    }
    Ok(())
}

fn format_page_badge(page: EnvPage, auto: bool, pinned: bool, out: &mut String<12>) {
    out.clear();
    if pinned {
        let _ = write!(out, "{}/5 PIN", page.index());
    } else if auto {
        let _ = write!(out, "{}/5 AUTO", page.index());
    } else {
        let _ = write!(out, "{}/5", page.index());
    }
}

/// Extract chronological 24h sparkline ring + current value and compute `[lo, hi]` with `min_span` applied.
fn collect_spark_24h(
    env_hist: Option<&crate::env::EnvHistory>,
    is_press: bool,
    cur_val: i32,
    min_span: i32,
    pts: &mut [i32; 49],
) -> (usize, i32, i32) {
    let cnt = env_hist.map_or(0, |h| (h.spark_count as usize).min(48));
    if let Some(h) = env_hist {
        let start = if cnt < 48 {
            0
        } else {
            (h.spark_idx as usize) % 48
        };
        for (i, slot) in pts.iter_mut().enumerate().take(cnt) {
            let ring_i = (start + i) % 48;
            *slot = if is_press {
                h.press_24h[ring_i] as i32
            } else {
                h.temp_24h[ring_i] as i32
            };
        }
    }
    pts[cnt] = cur_val;
    let len = cnt + 1;
    let mut lo = i32::MAX;
    let mut hi = i32::MIN;
    for &v in &pts[..len] {
        lo = lo.min(v);
        hi = hi.max(v);
    }
    if hi - lo < min_span {
        let mid = (lo + hi) / 2;
        lo = mid - min_span / 2;
        hi = lo + min_span;
    }
    (len, lo, hi)
}

/// Draw sparkline interior inside an already-drawn static rounded frame (avoids border flicker).
#[allow(clippy::too_many_arguments)]
/// Integer Bresenham 2px-thick line helper replacing `embedded_graphics::primitives::Line` (-3 KB .text).
fn draw_thick_line<D: DrawTarget<Color = Rgb565>>(
    disp: &mut D,
    mut x0: i32,
    mut y0: i32,
    x1: i32,
    y1: i32,
    thick: u32,
    col: Rgb565,
) -> Result<(), D::Error> {
    let dx = (x1 - x0).abs();
    let dy = -(y1 - y0).abs();
    let sx = if x0 < x1 { 1 } else { -1 };
    let sy = if y0 < y1 { 1 } else { -1 };
    let mut err = dx + dy;
    loop {
        fill_rect(disp, x0, y0, thick, thick, col)?;
        if x0 == x1 && y0 == y1 {
            break;
        }
        let e2 = err * 2;
        if e2 >= dy {
            err += dy;
            x0 += sx;
        }
        if e2 <= dx {
            err += dx;
            y0 += sy;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn draw_env_sparkline_inner<D: DrawTarget<Color = Rgb565>>(
    disp: &mut D,
    x: i32,
    y: i32,
    w: u32,
    h: u32,
    pts: &[i32],
    lo: i32,
    hi: i32,
    col: Rgb565,
    label_lo: &str,
    label_hi: &str,
) -> Result<(), D::Error> {
    fill_rect(disp, x + 2, y + 2, w.saturating_sub(4), h.saturating_sub(4), CARD_TOP)?;
    if pts.is_empty() {
        return Ok(());
    }
    let span = (hi - lo).max(1);
    let px0 = x + 6;
    let pw = (w as i32 - 12).max(2);
    let py0 = y + 6;
    let ph = (h as i32 - 12).max(2);

    if pts.len() == 1 {
        let py = py0 + ph / 2;
        fill_rect(disp, px0, py, pw as u32, 1, col)?;
    } else {
        let n = pts.len() as i32 - 1;
        for i in 0..(pts.len() - 1) {
            let x0 = px0 + (i as i32) * pw / n;
            let x1 = px0 + ((i + 1) as i32) * pw / n;
            let y0 = py0 + ph - ((pts[i] - lo) * ph) / span;
            let y1 = py0 + ph - ((pts[i + 1] - lo) * ph) / span;
            draw_thick_line(disp, x0, y0, x1, y1, 2, col)?;
        }
    }
    let ms = txt_style(&FONT_6X10, TEXT_MUTED, CARD_TOP);
    Text::new(label_hi, Point::new(x + 4, y + 10), ms).draw(disp)?;
    Text::new(label_lo, Point::new(x + 4, y + (h as i32) - 3), ms).draw(disp)?;
    Ok(())
}

fn draw_env<D: DrawTarget<Color = Rgb565>>(
    disp: &mut D,
    snap: &UiSnapshot,
    env_hist: Option<&crate::env::EnvHistory>,
) -> Result<(), D::Error> {
    let lbl_style = txt_style(&FONT_6X10, TEXT_MUTED, CARD_BG);
    match snap.env_page {
        EnvPage::Overview => {
            draw_card(disp, 6, 34, 308, 86)?;
            fill_rect(disp, 7, 42, 3, 70, snap.accent)?;
            let mut hdr: String<24> = String::new();
            if snap.env.connected {
                let _ = write!(hdr, "{} ROOM", snap.env.sensor.as_str());
            } else {
                let _ = hdr.push_str("ENV SENSOR");
            }
            Text::new(hdr.as_str(), Point::new(16, 48), lbl_style).draw(disp)?;

            draw_card(disp, 6, 126, 98, 70)?;
            fill_rect(disp, 14, 127, 82, 2, EMERALD)?;
            draw_card(disp, 111, 126, 98, 70)?;
            fill_rect(disp, 119, 127, 82, 2, GOLD)?;
            draw_card(disp, 216, 126, 98, 70)?;
            fill_rect(disp, 224, 127, 82, 2, BLUE)?;

            Text::new("HUMIDITY", Point::new(14, 141), lbl_style).draw(disp)?;
            Text::new(
                if snap.env.has_co2_reading() {
                    "CO2 PPM"
                } else if snap.env.sensor.has_pressure() {
                    "PRESSURE"
                } else {
                    "DEW POINT"
                },
                Point::new(119, 141),
                lbl_style,
            )
            .draw(disp)?;
            Text::new(
                if snap.env.has_tvoc && !snap.env.sensor.has_pressure() {
                    "TVOC PPB"
                } else if snap.env.has_lux && !snap.env.sensor.has_pressure() {
                    "AMBIENT LUX"
                } else {
                    "ALTITUDE"
                },
                Point::new(224, 141),
                lbl_style,
            )
            .draw(disp)?;
        }
        EnvPage::Temperature => {
            draw_card(disp, 6, 34, 308, 162)?;
            fill_rect(disp, 7, 42, 3, 146, AMBER)?;
            Text::new("TEMPERATURE & 24H TREND", Point::new(16, 48), lbl_style).draw(disp)?;
            draw_box(disp, 16, 138, 288, 50, CARD_TOP, CARD_BORDER)?;
        }
        EnvPage::Barometer => {
            draw_card(disp, 6, 34, 308, 162)?;
            fill_rect(disp, 7, 42, 3, 146, CYAN)?;
            Text::new("BAROMETER & FORECAST", Point::new(16, 48), lbl_style).draw(disp)?;
            draw_box(disp, 16, 99, 288, 32, CARD_TOP, CARD_BORDER)?;
            // Static 970..1050 hPa color zones (x=20..300, w=280)
            fill_rect(disp, 20, 143, 105, 6, AMBER)?;
            fill_rect(disp, 125, 143, 46, 6, GOLD)?;
            fill_rect(disp, 171, 143, 31, 6, BLUE)?;
            fill_rect(disp, 202, 143, 98, 6, EMERALD)?;
            draw_box(disp, 16, 154, 168, 36, CARD_TOP, CARD_BORDER)?;
        }
        EnvPage::Extremes => {
            draw_card(disp, 6, 34, 308, 50)?;
            fill_rect(disp, 7, 40, 3, 38, AMBER)?;
            Text::new("DAILY TEMPERATURE", Point::new(16, 47), lbl_style).draw(disp)?;

            draw_card(disp, 6, 90, 308, 50)?;
            fill_rect(disp, 7, 96, 3, 38, CYAN)?;
            Text::new("DAILY PRESSURE", Point::new(16, 103), lbl_style).draw(disp)?;

            draw_card(disp, 6, 146, 308, 50)?;
            fill_rect(disp, 7, 152, 3, 38, EMERALD)?;
            Text::new(
                if snap.env.sensor.has_humidity() {
                    "DAILY HUMIDITY"
                } else {
                    "ALTITUDE & QNH"
                },
                Point::new(16, 159),
                lbl_style,
            )
            .draw(disp)?;
        }
        EnvPage::Clock => {
            draw_card(disp, 6, 34, 308, 162)?;
            fill_rect(disp, 7, 42, 3, 146, snap.accent)?;
            Text::new("CLOCK & ROOM", Point::new(16, 48), lbl_style).draw(disp)?;
            fill_rect(disp, 18, 146, 284, 1, CARD_BORDER)?;
        }
    }
    draw_env_values(disp, snap, None, env_hist)
}

fn draw_env_values<D: DrawTarget<Color = Rgb565>>(
    disp: &mut D,
    snap: &UiSnapshot,
    prev: Option<&UiSnapshot>,
    env_hist: Option<&crate::env::EnvHistory>,
) -> Result<(), D::Error> {
    if prev.is_some_and(|p| p.env.connected != snap.env.connected || p.env.sensor != snap.env.sensor) {
        return draw_env(disp, snap, env_hist);
    }
    let p_eff = prev.filter(|p| {
        p.tab == ScreenTab::Env
            && p.env_page == snap.env_page
            && p.env.connected == snap.env.connected
            && p.use_fahrenheit == snap.use_fahrenheit
    });
    match snap.env_page {
        EnvPage::Overview => draw_env_overview_values(disp, snap, p_eff),
        EnvPage::Temperature => draw_env_temp_values(disp, snap, p_eff, env_hist),
        EnvPage::Barometer => draw_env_baro_values(disp, snap, p_eff, env_hist),
        EnvPage::Extremes => draw_env_extremes_values(disp, snap, p_eff),
        EnvPage::Clock => draw_env_clock_values(disp, snap, p_eff),
    }
}

#[inline(never)]
fn draw_env_overview_values<D: DrawTarget<Color = Rgb565>>(
    disp: &mut D,
    snap: &UiSnapshot,
    prev: Option<&UiSnapshot>,
) -> Result<(), D::Error> {
    let e = &snap.env;
    let disp_temp = |c: f32| if snap.use_fahrenheit { c * 1.8 + 32.0 } else { c };
    let unit = if snap.use_fahrenheit { "F" } else { "C" };

    let qnh_dirty = prev.is_none_or(|p| {
        q_f32(p.env.qnh_hpa, 10.0) != q_f32(e.qnh_hpa, 10.0)
            || p.env.qnh_synced != e.qnh_synced
            || p.env_auto_cycle != snap.env_auto_cycle
            || p.env_pinned != snap.env_pinned
    });
    if qnh_dirty {
        fill_rect(disp, 125, 38, 185, 14, CARD_BG)?;
        let mut q_str: String<30> = String::new();
        let _ = write!(
            q_str,
            "QNH {:.1}{} | 1/5{}",
            e.qnh_hpa,
            if e.qnh_synced { "*" } else { "" },
            if snap.env_pinned {
                " P"
            } else if snap.env_auto_cycle {
                " A"
            } else {
                ""
            }
        );
        Text::with_alignment(
            q_str.as_str(),
            Point::new(306, 48),
            txt_style(&FONT_6X10, GOLD, CARD_BG),
            Alignment::Right,
        )
        .draw(disp)?;
    }

    if !e.connected {
        if prev.is_none() {
            fill_rect(disp, 14, 54, 294, 60, CARD_BG)?;
            fill_rect(disp, 10, 146, 90, 44, CARD_BG)?;
            fill_rect(disp, 115, 146, 90, 44, CARD_BG)?;
            fill_rect(disp, 220, 146, 90, 44, CARD_BG)?;
            Text::new(
                "No sensor",
                Point::new(16, 82),
                txt_style(&FONT_10X20, TEXT_MUTED, CARD_BG),
            )
            .draw(disp)?;
        }
        return Ok(());
    }

    let hero_left_dirty = prev.is_none_or(|p| {
        q_f32(disp_temp(p.env.temp_c), 10.0) != q_f32(disp_temp(e.temp_c), 10.0)
            || q_f32(disp_temp(p.env.min_temp_c), 10.0) != q_f32(disp_temp(e.min_temp_c), 10.0)
            || q_f32(disp_temp(p.env.max_temp_c), 10.0) != q_f32(disp_temp(e.max_temp_c), 10.0)
            || p.env.extremes_valid != e.extremes_valid
            || p.env.co2_ppm != e.co2_ppm
            || p.env.tvoc_ppb != e.tvoc_ppb
            || q_f32(p.env.power_w, 100.0) != q_f32(e.power_w, 100.0)
            || q_f32(p.env.bus_v, 100.0) != q_f32(e.bus_v, 100.0)
            || q_f32(p.env.current_ma, 1.0) != q_f32(e.current_ma, 1.0)
            || q_f32(p.env.lux, 1.0) != q_f32(e.lux, 1.0)
    });
    if hero_left_dirty {
        fill_rect(disp, 14, 54, 128, 60, CARD_BG)?;
        let mut t_str: String<16> = String::new();
        let mut sub: String<30> = String::new();
        if e.sensor.has_temp() {
            let _ = write!(t_str, "{:.1} {}", disp_temp(e.temp_c), unit);
            if e.extremes_valid {
                let _ = write!(
                    sub,
                    "L:{:.1} H:{:.1}{}",
                    disp_temp(e.min_temp_c),
                    disp_temp(e.max_temp_c),
                    unit
                );
            } else if e.sensor.has_humidity() {
                let _ = write!(sub, "Dew {:.1}{}", disp_temp(e.dew_point_c), unit);
            }
        } else if e.has_co2_reading() {
            let _ = write!(t_str, "{} ppm", e.co2_ppm);
            let _ = write!(sub, "TVOC {} ppb", e.tvoc_ppb);
        } else if e.has_power {
            let _ = write!(t_str, "{:.2} W", e.power_w);
            let _ = write!(sub, "{:.2}V {:.0}mA", e.bus_v, e.current_ma);
        } else if e.has_lux {
            let _ = write!(t_str, "{:.0} lx", e.lux);
            let _ = sub.push_str("BH1750 light");
        } else {
            let _ = t_str.push_str("--");
        }
        Text::new(
            t_str.as_str(),
            Point::new(16, 82),
            txt_style(&FONT_10X20, TEXT_PRIMARY, CARD_BG),
        )
        .draw(disp)?;
        Text::new(
            sub.as_str(),
            Point::new(16, 102),
            txt_style(&FONT_6X10, TEXT_MUTED, CARD_BG),
        )
        .draw(disp)?;
    }

    let hero_right_dirty = prev.is_none_or(|p| {
        p.env.iaq_score != e.iaq_score
            || p.env.co2_ppm != e.co2_ppm
            || p.env.tvoc_ppb != e.tvoc_ppb
            || p.env.has_tvoc != e.has_tvoc
            || p.env.has_lux != e.has_lux
            || p.co2_alert_active != snap.co2_alert_active
            || p.mold_alert_active != snap.mold_alert_active
            || q_f32(p.env.lux, 1.0) != q_f32(e.lux, 1.0)
            || q_f32(p.env.gas_kohm, 10.0) != q_f32(e.gas_kohm, 10.0)
            || q_f32(p.env.temp_c, 10.0) != q_f32(e.temp_c, 10.0)
            || q_f32(p.env.humidity_pct, 1.0) != q_f32(e.humidity_pct, 1.0)
            || q_f32(p.env.abs_humidity_gm3, 10.0) != q_f32(e.abs_humidity_gm3, 10.0)
            || q_f32(disp_temp(p.env.dew_point_c), 10.0) != q_f32(disp_temp(e.dew_point_c), 10.0)
            || q_f32(p.env.pressure_hpa, 1.0) != q_f32(e.pressure_hpa, 1.0)
            || q_f32(p.env.pressure_delta_3h, 10.0) != q_f32(e.pressure_delta_3h, 10.0)
            || p.env.storm_alert != e.storm_alert
    });
    if hero_right_dirty {
        fill_rect(disp, 144, 54, 164, 60, CARD_BG)?;
        if e.has_co2_reading() {
            let co2_col = if snap.co2_alert_active {
                AMBER
            } else if e.co2_ppm == 0 {
                TEXT_MUTED
            } else if e.co2_ppm < 1000 {
                EMERALD
            } else if e.co2_ppm < 1500 {
                GOLD
            } else {
                AMBER
            };
            let mut cs: String<22> = String::new();
            let _ = write!(cs, "{} ppm", e.co2_ppm);
            Text::with_alignment(
                cs.as_str(),
                Point::new(306, 72),
                txt_style(&FONT_7X13_BOLD, co2_col, CARD_BG),
                Alignment::Right,
            )
            .draw(disp)?;
            let mut sub_co2: String<24> = String::new();
            if e.has_tvoc {
                let _ = write!(sub_co2, "TVOC {} ppb", e.tvoc_ppb);
            } else {
                let _ = sub_co2.push_str(crate::env::co2_rating_desc(e.co2_ppm));
            }
            Text::with_alignment(
                sub_co2.as_str(),
                Point::new(306, 90),
                txt_style(&FONT_6X10, TEXT_MUTED, CARD_BG),
                Alignment::Right,
            )
            .draw(disp)?;
        } else if e.sensor.has_gas() {
            let iaq_col = if e.iaq_score >= 70 {
                EMERALD
            } else if e.iaq_score >= 45 {
                GOLD
            } else {
                AMBER
            };
            let mut iaq_s: String<22> = String::new();
            let _ = write!(
                iaq_s,
                "IAQ {} {}",
                e.iaq_score,
                crate::env::iaq_rating_desc(e.gas_kohm, e.iaq_score)
            );
            Text::with_alignment(
                crate::prefix_chars(&iaq_s, 18),
                Point::new(306, 72),
                txt_style(&FONT_7X13_BOLD, iaq_col, CARD_BG),
                Alignment::Right,
            )
            .draw(disp)?;

            let mut g_s: String<26> = String::new();
            let _ = write!(
                g_s,
                "Gas {:.1}k | Dew {:.1}{}",
                e.gas_kohm,
                disp_temp(e.dew_point_c),
                unit
            );
            Text::with_alignment(
                g_s.as_str(),
                Point::new(306, 90),
                txt_style(&FONT_6X10, TEXT_MUTED, CARD_BG),
                Alignment::Right,
            )
            .draw(disp)?;
        } else if e.sensor.has_humidity() {
            let comf = crate::env::comfort_desc(e.temp_c, e.humidity_pct, e.dew_point_c);
            let comf_col = match comf {
                "MOLD RISK" => AMBER,
                "HUMID" | "DRY" => GOLD,
                _ => EMERALD,
            };
            Text::with_alignment(
                comf,
                Point::new(306, 72),
                txt_style(&FONT_7X13_BOLD, comf_col, CARD_BG),
                Alignment::Right,
            )
            .draw(disp)?;
            let mut d_s: String<26> = String::new();
            let _ = write!(
                d_s,
                "Dew {:.1}{} | {:.1}g/m3",
                disp_temp(e.dew_point_c),
                unit,
                e.abs_humidity_gm3
            );
            Text::with_alignment(
                d_s.as_str(),
                Point::new(306, 90),
                txt_style(&FONT_6X10, TEXT_MUTED, CARD_BG),
                Alignment::Right,
            )
            .draw(disp)?;
        }

        if snap.co2_alert_active {
            Text::with_alignment(
                "CO2 ALERT!",
                Point::new(306, 108),
                txt_style(&FONT_6X10, AMBER, CARD_BG),
                Alignment::Right,
            )
            .draw(disp)?;
        } else if snap.mold_alert_active {
            Text::with_alignment(
                "MOLD ALERT!",
                Point::new(306, 108),
                txt_style(&FONT_6X10, AMBER, CARD_BG),
                Alignment::Right,
            )
            .draw(disp)?;
        } else if e.sensor.has_pressure() {
            let (fc, fc_col) = if e.storm_alert {
                ("STORM DROP!", AMBER)
            } else {
                (crate::env::weather_forecast_desc(e.pressure_hpa, e.pressure_delta_3h), BLUE)
            };
            Text::with_alignment(
                fc,
                Point::new(306, 108),
                txt_style(&FONT_6X10, fc_col, CARD_BG),
                Alignment::Right,
            )
            .draw(disp)?;
        } else if e.has_lux {
            let mut ls: String<18> = String::new();
            let _ = write!(ls, "{:.0} lx", e.lux);
            Text::with_alignment(
                ls.as_str(),
                Point::new(306, 108),
                txt_style(&FONT_6X10, GOLD, CARD_BG),
                Alignment::Right,
            )
            .draw(disp)?;
        }
    }

    let hum_dirty = prev.is_none_or(|p| {
        q_f32(p.env.humidity_pct, 10.0) != q_f32(e.humidity_pct, 10.0)
            || q_f32(p.env.abs_humidity_gm3, 10.0) != q_f32(e.abs_humidity_gm3, 10.0)
            || q_f32(p.env.temp_c, 10.0) != q_f32(e.temp_c, 10.0)
    });
    if hum_dirty {
        fill_rect(disp, 10, 146, 90, 44, CARD_BG)?;
        let mut c1: String<14> = String::new();
        let mut c1s: String<16> = String::new();
        let mut c1_col = TEXT_MUTED;
        if e.sensor.has_humidity() {
            let _ = write!(c1, "{:.1}%", e.humidity_pct);
            let comf = crate::env::comfort_desc(e.temp_c, e.humidity_pct, e.dew_point_c);
            let short = if comf == "MOLD RISK" { "MOLD!" } else { comf };
            c1_col = match comf {
                "MOLD RISK" => AMBER,
                "HUMID" | "DRY" => GOLD,
                _ => EMERALD,
            };
            let _ = write!(c1s, "{:.1}g {}", e.abs_humidity_gm3, short);
        } else {
            let _ = c1.push_str("--");
            let _ = c1s.push_str("BMP280");
        }
        Text::new(
            c1.as_str(),
            Point::new(14, 168),
            txt_style(&FONT_9X15_BOLD, TEXT_PRIMARY, CARD_BG),
        )
        .draw(disp)?;
        Text::new(
            crate::prefix_chars(c1s.as_str(), 14),
            Point::new(14, 186),
            txt_style(&FONT_6X10, c1_col, CARD_BG),
        )
        .draw(disp)?;
    }

    let press_dirty = prev.is_none_or(|p| {
        q_f32(p.env.pressure_hpa, 10.0) != q_f32(e.pressure_hpa, 10.0)
            || q_f32(p.env.pressure_delta_3h, 10.0) != q_f32(e.pressure_delta_3h, 10.0)
            || p.env.co2_ppm != e.co2_ppm
            || q_f32(disp_temp(p.env.dew_point_c), 10.0) != q_f32(disp_temp(e.dew_point_c), 10.0)
    });
    if press_dirty {
        fill_rect(disp, 115, 146, 90, 44, CARD_BG)?;
        let mut c2: String<14> = String::new();
        let mut c2s: String<16> = String::new();
        if e.has_co2_reading() {
            let _ = write!(c2, "{}", e.co2_ppm);
            let _ = write!(c2s, "ppm {}", crate::env::co2_rating_desc(e.co2_ppm));
        } else if e.sensor.has_pressure() {
            let _ = write!(c2, "{:.1}", e.pressure_hpa);
            let _ = write!(c2s, "hPa {:+.1} 3h", e.pressure_delta_3h);
        } else if e.sensor.has_humidity() {
            let _ = write!(c2, "{:.1}{}", disp_temp(e.dew_point_c), unit);
            let _ = c2s.push_str("dew point");
        } else {
            let _ = c2.push_str("--");
        }
        Text::new(
            c2.as_str(),
            Point::new(119, 168),
            txt_style(&FONT_9X15_BOLD, TEXT_PRIMARY, CARD_BG),
        )
        .draw(disp)?;
        Text::new(
            crate::prefix_chars(c2s.as_str(), 14),
            Point::new(119, 186),
            txt_style(&FONT_6X10, TEXT_MUTED, CARD_BG),
        )
        .draw(disp)?;
    }

    let alt_dirty = prev.is_none_or(|p| {
        q_f32(p.env.altitude_m, 1.0) != q_f32(e.altitude_m, 1.0)
            || q_f32(p.env.pressure_delta_3h, 10.0) != q_f32(e.pressure_delta_3h, 10.0)
            || p.env.has_tvoc != e.has_tvoc
            || p.env.tvoc_ppb != e.tvoc_ppb
            || p.env.has_lux != e.has_lux
            || q_f32(p.env.lux, 1.0) != q_f32(e.lux, 1.0)
    });
    if alt_dirty {
        fill_rect(disp, 220, 146, 90, 44, CARD_BG)?;
        let mut c3: String<14> = String::new();
        let mut c3s: String<16> = String::new();
        if e.has_tvoc && !e.sensor.has_pressure() {
            let _ = write!(c3, "{}", e.tvoc_ppb);
            let _ = c3s.push_str("ppb ENS160");
        } else if e.has_lux && !e.sensor.has_pressure() {
            let _ = write!(c3, "{:.0} lx", e.lux);
            let _ = c3s.push_str("BH1750");
        } else if e.sensor.has_pressure() {
            let _ = write!(c3, "{:.0} m", e.altitude_m);
            let _ = c3s.push_str(crate::prefix_chars(
                crate::env::pressure_tendency_desc(e.pressure_delta_3h),
                14,
            ));
        } else {
            let _ = c3.push_str("--");
            let _ = c3s.push_str(e.sensor.as_str());
        }
        Text::new(
            c3.as_str(),
            Point::new(224, 168),
            txt_style(&FONT_9X15_BOLD, TEXT_PRIMARY, CARD_BG),
        )
        .draw(disp)?;
        Text::new(
            c3s.as_str(),
            Point::new(224, 186),
            txt_style(&FONT_6X10, TEXT_MUTED, CARD_BG),
        )
        .draw(disp)?;
    }
    Ok(())
}

#[inline(never)]
fn draw_env_temp_values<D: DrawTarget<Color = Rgb565>>(
    disp: &mut D,
    snap: &UiSnapshot,
    prev: Option<&UiSnapshot>,
    env_hist: Option<&crate::env::EnvHistory>,
) -> Result<(), D::Error> {
    let e = &snap.env;
    if prev.is_none_or(|p| p.env_auto_cycle != snap.env_auto_cycle || p.env_pinned != snap.env_pinned) {
        fill_rect(disp, 210, 38, 100, 14, CARD_BG)?;
        let mut badge: String<12> = String::new();
        format_page_badge(EnvPage::Temperature, snap.env_auto_cycle, snap.env_pinned, &mut badge);
        Text::with_alignment(
            badge.as_str(),
            Point::new(306, 48),
            txt_style(&FONT_6X10, TEXT_MUTED, CARD_BG),
            Alignment::Right,
        )
        .draw(disp)?;
    }

    if !e.connected {
        if prev.is_none() {
            fill_rect(disp, 14, 54, 294, 136, CARD_BG)?;
            Text::with_alignment(
                "Sensor offline",
                Point::new(160, 118),
                txt_style(&FONT_9X15_BOLD, TEXT_MUTED, CARD_BG),
                Alignment::Center,
            )
            .draw(disp)?;
        }
        return Ok(());
    }

    let to_disp = |c: f32| if snap.use_fahrenheit { c * 1.8 + 32.0 } else { c };
    let (p_val, p_unit, s_val, s_unit) = if snap.use_fahrenheit {
        (e.temp_c * 1.8 + 32.0, "F", e.temp_c, "C")
    } else {
        (e.temp_c, "C", e.temp_c * 1.8 + 32.0, "F")
    };

    let temp_dirty = prev.is_none_or(|p| q_f32(p.env.temp_c, 10.0) != q_f32(e.temp_c, 10.0));
    if temp_dirty {
        let mut hero: String<16> = String::new();
        let _ = write!(hero, "{:.1} {}", p_val, p_unit);
        let mut prev_hero: String<16> = String::new();
        let prev_opt = prev.map(|p| {
            let pv = if snap.use_fahrenheit {
                p.env.temp_c * 1.8 + 32.0
            } else {
                p.env.temp_c
            };
            let _ = write!(prev_hero, "{:.1} {}", pv, p_unit);
            prev_hero.as_str()
        });
        draw_text_2x_centered_diff(
            disp,
            hero.as_str(),
            prev_opt,
            160,
            54,
            14,
            308,
            &FONT_10X20,
            AMBER,
            CARD_BG,
        )?;

        fill_rect(disp, 100, 98, 120, 16, CARD_BG)?;
        let mut sec: String<16> = String::new();
        let _ = write!(sec, "{:.1} {}", s_val, s_unit);
        Text::with_alignment(
            sec.as_str(),
            Point::new(160, 110),
            txt_style(&FONT_7X13_BOLD, TEXT_PRIMARY, CARD_BG),
            Alignment::Center,
        )
        .draw(disp)?;
    }

    let stat_dirty = prev.is_none_or(|p| {
        q_f32(p.env.min_temp_c, 10.0) != q_f32(e.min_temp_c, 10.0)
            || q_f32(p.env.max_temp_c, 10.0) != q_f32(e.max_temp_c, 10.0)
            || q_f32(p.env.dew_point_c, 10.0) != q_f32(e.dew_point_c, 10.0)
            || p.env.extremes_valid != e.extremes_valid
            || q_f32(p.env_temp_offset, 10.0) != q_f32(snap.env_temp_offset, 10.0)
    });
    if stat_dirty {
        fill_rect(disp, 14, 118, 294, 15, CARD_BG)?;
        let mut stat: String<46> = String::new();
        if e.extremes_valid && e.sensor.has_humidity() {
            let _ = write!(
                stat,
                "Min {:.1}{} | Max {:.1}{} | Dew {:.1}{}",
                to_disp(e.min_temp_c),
                p_unit,
                to_disp(e.max_temp_c),
                p_unit,
                to_disp(e.dew_point_c),
                p_unit
            );
        } else if e.extremes_valid {
            let _ = write!(
                stat,
                "Min {:.1}{} | Max {:.1}{} | dT {:.1}{}",
                to_disp(e.min_temp_c),
                p_unit,
                to_disp(e.max_temp_c),
                p_unit,
                to_disp(e.max_temp_c) - to_disp(e.min_temp_c),
                p_unit
            );
        } else {
            let _ = write!(stat, "Raw {:.2}C | Offset {:+.1}C", e.raw_temp_c, snap.env_temp_offset);
        }
        Text::with_alignment(
            stat.as_str(),
            Point::new(160, 128),
            txt_style(&FONT_6X10, CYAN, CARD_BG),
            Alignment::Center,
        )
        .draw(disp)?;
    }

    let chart_dirty = temp_dirty || prev.is_none_or(|p| p.env_spark_sig != snap.env_spark_sig);
    if chart_dirty {
        let mut pts = [0i32; 49];
        let cur_t10 = (e.temp_c * 10.0 + if e.temp_c >= 0.0 { 0.5 } else { -0.5 }) as i32;
        let (len, lo, hi) = collect_spark_24h(env_hist, false, cur_t10, 10, &mut pts);
        let mut l_lo: String<12> = String::new();
        let mut l_hi: String<12> = String::new();
        let _ = write!(l_lo, "{:.1}{}", to_disp(lo as f32 / 10.0), p_unit);
        let _ = write!(l_hi, "{:.1}{}", to_disp(hi as f32 / 10.0), p_unit);
        draw_env_sparkline_inner(
            disp,
            16,
            138,
            288,
            50,
            &pts[..len],
            lo,
            hi,
            AMBER,
            l_lo.as_str(),
            l_hi.as_str(),
        )?;
    }
    Ok(())
}

#[inline(never)]
fn draw_env_baro_values<D: DrawTarget<Color = Rgb565>>(
    disp: &mut D,
    snap: &UiSnapshot,
    prev: Option<&UiSnapshot>,
    env_hist: Option<&crate::env::EnvHistory>,
) -> Result<(), D::Error> {
    let e = &snap.env;
    if prev.is_none_or(|p| p.env_auto_cycle != snap.env_auto_cycle || p.env_pinned != snap.env_pinned) {
        fill_rect(disp, 210, 38, 100, 14, CARD_BG)?;
        let mut badge: String<12> = String::new();
        format_page_badge(EnvPage::Barometer, snap.env_auto_cycle, snap.env_pinned, &mut badge);
        Text::with_alignment(
            badge.as_str(),
            Point::new(306, 48),
            txt_style(&FONT_6X10, TEXT_MUTED, CARD_BG),
            Alignment::Right,
        )
        .draw(disp)?;
    }

    if !e.connected {
        if prev.is_none() {
            fill_rect(disp, 14, 52, 294, 138, CARD_BG)?;
            Text::with_alignment(
                "Sensor offline",
                Point::new(160, 118),
                txt_style(&FONT_9X15_BOLD, TEXT_MUTED, CARD_BG),
                Alignment::Center,
            )
            .draw(disp)?;
        }
        return Ok(());
    }

    // Capability-adaptive 24h chart when no barometer is attached: plot CO2 ppm or Power W (0 extra RAM!).
    if !e.sensor.has_pressure() {
        let is_co2 = e.has_co2_reading();
        let is_pwr = !is_co2 && e.has_power;
        let dirty = prev.is_none_or(|p| {
            p.env_spark_sig != snap.env_spark_sig
                || (is_co2 && p.env.co2_ppm != e.co2_ppm)
                || (is_pwr && q_f32(p.env.power_w, 100.0) != q_f32(e.power_w, 100.0))
        });
        if dirty {
            fill_rect(disp, 14, 52, 294, 138, CARD_BG)?;
            if is_co2 {
                let mut hero: String<18> = String::new();
                let _ = write!(hero, "{} ppm", e.co2_ppm);
                let col = if e.co2_ppm >= 1500 {
                    AMBER
                } else if e.co2_ppm >= 1000 {
                    GOLD
                } else {
                    EMERALD
                };
                draw_text_2x_centered_diff(
                    disp,
                    hero.as_str(),
                    None,
                    160,
                    54,
                    14,
                    308,
                    &FONT_9X15_BOLD,
                    col,
                    CARD_BG,
                )?;
                let co2_lbl = if e.co2_ppm >= 1500 {
                    "VENTILATE"
                } else if e.co2_ppm >= 1000 {
                    "STUFFY"
                } else if e.co2_ppm >= 700 {
                    "GOOD"
                } else {
                    "FRESH"
                };
                let mut sub: String<40> = String::new();
                let _ = write!(sub, "CO2 24H  |  {}", co2_lbl);
                Text::with_alignment(
                    sub.as_str(),
                    Point::new(160, 96),
                    txt_style(&FONT_6X10, TEXT_MUTED, CARD_BG),
                    Alignment::Center,
                )
                .draw(disp)?;
                let mut pts = [0i32; 49];
                let (len, lo, hi) = collect_spark_24h(env_hist, true, e.co2_ppm as i32, 100, &mut pts);
                let mut l_lo: String<10> = String::new();
                let mut l_hi: String<10> = String::new();
                let _ = write!(l_lo, "{}", lo);
                let _ = write!(l_hi, "{}", hi);
                draw_env_sparkline_inner(disp, 16, 114, 288, 72, &pts[..len], lo, hi, col, l_lo.as_str(), l_hi.as_str())?;
            } else if is_pwr {
                let mut hero: String<18> = String::new();
                let _ = write!(hero, "{:.2} W", e.power_w);
                draw_text_2x_centered_diff(
                    disp,
                    hero.as_str(),
                    None,
                    160,
                    54,
                    14,
                    308,
                    &FONT_9X15_BOLD,
                    CYAN,
                    CARD_BG,
                )?;
                let mut sub: String<44> = String::new();
                let _ = write!(
                    sub,
                    "POWER 24H | {:.2}V (min {:.2}V) | {:.0}mWh",
                    e.bus_v, e.min_bus_v, e.daily_mwh
                );
                Text::with_alignment(
                    sub.as_str(),
                    Point::new(160, 96),
                    txt_style(&FONT_6X10, TEXT_MUTED, CARD_BG),
                    Alignment::Center,
                )
                .draw(disp)?;
                let cur_mw = (e.power_w * 1000.0 + 0.5).clamp(0.0, 65535.0) as i32;
                let mut pts = [0i32; 49];
                let (len, lo, hi) = collect_spark_24h(env_hist, true, cur_mw, 100, &mut pts);
                let mut l_lo: String<10> = String::new();
                let mut l_hi: String<10> = String::new();
                let _ = write!(l_lo, "{:.2}W", lo as f32 / 1000.0);
                let _ = write!(l_hi, "{:.2}W", hi as f32 / 1000.0);
                draw_env_sparkline_inner(disp, 16, 114, 288, 72, &pts[..len], lo, hi, CYAN, l_lo.as_str(), l_hi.as_str())?;
            } else {
                Text::with_alignment(
                    "No barometer / CO2 / power",
                    Point::new(160, 118),
                    txt_style(&FONT_7X13_BOLD, TEXT_MUTED, CARD_BG),
                    Alignment::Center,
                )
                .draw(disp)?;
            }
        }
        return Ok(());
    }

    let press_dirty = prev.is_none_or(|p| q_f32(p.env.pressure_hpa, 10.0) != q_f32(e.pressure_hpa, 10.0));
    if press_dirty {
        let mut p_hero: String<18> = String::new();
        let _ = write!(p_hero, "{:.1} hPa", e.pressure_hpa);
        let mut prev_hero: String<18> = String::new();
        let prev_opt = prev.map(|p| {
            let _ = write!(prev_hero, "{:.1} hPa", p.env.pressure_hpa);
            prev_hero.as_str()
        });
        draw_text_2x_centered_diff(
            disp,
            p_hero.as_str(),
            prev_opt,
            160,
            52,
            14,
            308,
            &FONT_9X15_BOLD,
            CYAN,
            CARD_BG,
        )?;

        fill_rect(disp, 40, 84, 240, 12, CARD_BG)?;
        let mut units: String<36> = String::new();
        let _ = write!(
            units,
            "{:.2} inHg  |  {:.1} mmHg",
            e.pressure_hpa * 0.029529988,
            e.pressure_hpa * 0.7500617
        );
        Text::with_alignment(
            units.as_str(),
            Point::new(160, 93),
            txt_style(&FONT_6X10, TEXT_MUTED, CARD_BG),
            Alignment::Center,
        )
        .draw(disp)?;
    }

    let fc_dirty = prev.is_none_or(|p| {
        q_f32(p.env.pressure_hpa, 1.0) != q_f32(e.pressure_hpa, 1.0)
            || q_f32(p.env.pressure_delta_3h, 10.0) != q_f32(e.pressure_delta_3h, 10.0)
            || q_f32(p.env.qnh_hpa, 10.0) != q_f32(e.qnh_hpa, 10.0)
            || p.env.storm_alert != e.storm_alert
    });
    if fc_dirty {
        fill_rect(disp, 18, 101, 284, 28, CARD_TOP)?;
        let (fc_txt, fc_col) = if e.storm_alert {
            ("STORM DROP ALERT", AMBER)
        } else {
            let col = if e.pressure_hpa >= 1022.0 {
                EMERALD
            } else if e.pressure_hpa >= 1013.0 {
                BLUE
            } else if e.pressure_hpa >= 1000.0 {
                GOLD
            } else {
                AMBER
            };
            (crate::env::weather_forecast_desc(e.pressure_hpa, e.pressure_delta_3h), col)
        };
        Text::with_alignment(
            fc_txt,
            Point::new(160, 113),
            txt_style(&FONT_7X13_BOLD, fc_col, CARD_TOP),
            Alignment::Center,
        )
        .draw(disp)?;
        let mut tend: String<44> = String::new();
        let _ = write!(
            tend,
            "{} ({:+.1} hPa/3h) | QNH {:.1}",
            crate::env::pressure_tendency_desc(e.pressure_delta_3h),
            e.pressure_delta_3h,
            e.qnh_hpa
        );
        Text::with_alignment(
            tend.as_str(),
            Point::new(160, 126),
            txt_style(&FONT_6X10, TEXT_MUTED, CARD_TOP),
            Alignment::Center,
        )
        .draw(disp)?;
    }

    let calc_nx = |hpa: f32| 20 + (((hpa.clamp(970.0, 1050.0) - 970.0) * 280.0) / 80.0) as i32;
    let nx = calc_nx(e.pressure_hpa);
    if prev.is_none_or(|p| calc_nx(p.env.pressure_hpa) != nx) {
        fill_rect(disp, 14, 134, 292, 9, CARD_BG)?;
        // Downward-pointing 9x5 pointer using 5 contiguous horizontal strips (replaces embedded_graphics Triangle, saving ~3.5 KB .text!)
        for row in 0..5i32 {
            let half = 4 - row;
            fill_rect(disp, nx - half, 136 + row, (half * 2 + 1) as u32, 1, TEXT_PRIMARY)?;
        }
    }

    let baro_chart_dirty = press_dirty || prev.is_none_or(|p| p.env_spark_sig != snap.env_spark_sig);
    if baro_chart_dirty {
        let mut pts = [0i32; 49];
        let cur_p10 = (e.pressure_hpa * 10.0 + 0.5) as i32;
        let (len, lo, hi) = collect_spark_24h(env_hist, true, cur_p10, 15, &mut pts);
        let mut l_lo: String<10> = String::new();
        let mut l_hi: String<10> = String::new();
        let _ = write!(l_lo, "{:.0}", lo as f32 / 10.0);
        let _ = write!(l_hi, "{:.0}", hi as f32 / 10.0);
        draw_env_sparkline_inner(
            disp,
            16,
            154,
            168,
            36,
            &pts[..len],
            lo,
            hi,
            CYAN,
            l_lo.as_str(),
            l_hi.as_str(),
        )?;
    }

    let alt_dirty = prev.is_none_or(|p| {
        q_f32(p.env.altitude_m, 1.0) != q_f32(e.altitude_m, 1.0)
            || q_f32(p.env.min_press_hpa, 10.0) != q_f32(e.min_press_hpa, 10.0)
            || q_f32(p.env.max_press_hpa, 10.0) != q_f32(e.max_press_hpa, 10.0)
            || p.env.extremes_valid != e.extremes_valid
    });
    if alt_dirty {
        fill_rect(disp, 188, 154, 120, 36, CARD_BG)?;
        let alt_ft = e.altitude_m * 3.28084;
        let mut a_line: String<22> = String::new();
        let _ = write!(a_line, "{:.0}m ({:.0}ft)", e.altitude_m, alt_ft);
        Text::with_alignment(
            a_line.as_str(),
            Point::new(304, 168),
            txt_style(&FONT_7X13_BOLD, TEXT_PRIMARY, CARD_BG),
            Alignment::Right,
        )
        .draw(disp)?;
        let mut r_line: String<22> = String::new();
        if e.extremes_valid {
            let _ = write!(r_line, "{:.1}-{:.1} hPa", e.min_press_hpa, e.max_press_hpa);
        } else {
            let _ = write!(r_line, "970 - 1050 hPa");
        }
        Text::with_alignment(
            r_line.as_str(),
            Point::new(304, 184),
            txt_style(&FONT_6X10, TEXT_MUTED, CARD_BG),
            Alignment::Right,
        )
        .draw(disp)?;
    }
    Ok(())
}

#[inline(never)]
fn draw_env_extremes_values<D: DrawTarget<Color = Rgb565>>(
    disp: &mut D,
    snap: &UiSnapshot,
    prev: Option<&UiSnapshot>,
) -> Result<(), D::Error> {
    let e = &snap.env;
    let to_disp = |c: f32| if snap.use_fahrenheit { c * 1.8 + 32.0 } else { c };
    let unit = if snap.use_fahrenheit { "F" } else { "C" };

    if prev.is_none_or(|p| p.env_auto_cycle != snap.env_auto_cycle || p.env_pinned != snap.env_pinned) {
        fill_rect(disp, 210, 38, 100, 12, CARD_BG)?;
        let mut badge: String<12> = String::new();
        format_page_badge(EnvPage::Extremes, snap.env_auto_cycle, snap.env_pinned, &mut badge);
        Text::with_alignment(
            badge.as_str(),
            Point::new(306, 47),
            txt_style(&FONT_6X10, TEXT_MUTED, CARD_BG),
            Alignment::Right,
        )
        .draw(disp)?;
    }

    let fmt_hm = |hm: (u8, u8), out: &mut String<12>| {
        out.clear();
        if hm != crate::env::NO_HHMM {
            format_hhmm(hm.0, hm.1, snap.clock_12h, out);
        } else {
            let _ = out.push_str("--:--");
        }
    };

    let mut t1: String<32> = String::new();
    let mut t2: String<46> = String::new();
    let mut h_lo: String<12> = String::new();
    let mut h_hi: String<12> = String::new();

    // Card 1: Temp extremes
    let t_dirty = prev.is_none_or(|p| {
        p.env.extremes_valid != e.extremes_valid
            || p.clock_12h != snap.clock_12h
            || q_f32(p.env.min_temp_c, 10.0) != q_f32(e.min_temp_c, 10.0)
            || q_f32(p.env.max_temp_c, 10.0) != q_f32(e.max_temp_c, 10.0)
            || p.env.min_temp_hhmm != e.min_temp_hhmm
            || p.env.max_temp_hhmm != e.max_temp_hhmm
    });
    if t_dirty {
        fill_rect(disp, 14, 50, 294, 31, CARD_BG)?;
        if e.extremes_valid {
            let lo = to_disp(e.min_temp_c);
            let hi = to_disp(e.max_temp_c);
            let _ = write!(t1, "{:.1} - {:.1} {}", lo, hi, unit);
            fmt_hm(e.min_temp_hhmm, &mut h_lo);
            fmt_hm(e.max_temp_hhmm, &mut h_hi);
            let _ = write!(t2, "Lo {} | Hi {} | dT {:.1}{}", h_lo, h_hi, (hi - lo).max(0.0), unit);
        } else {
            let _ = t1.push_str("--");
        }
        Text::new(t1.as_str(), Point::new(16, 65), txt_style(&FONT_9X15_BOLD, AMBER, CARD_BG)).draw(disp)?;
        Text::new(t2.as_str(), Point::new(16, 78), txt_style(&FONT_6X10, TEXT_MUTED, CARD_BG)).draw(disp)?;
    }

    // Card 2: Pressure extremes
    let p_dirty = prev.is_none_or(|p| {
        p.env.extremes_valid != e.extremes_valid
            || p.env.sensor != e.sensor
            || p.clock_12h != snap.clock_12h
            || q_f32(p.env.min_press_hpa, 10.0) != q_f32(e.min_press_hpa, 10.0)
            || q_f32(p.env.max_press_hpa, 10.0) != q_f32(e.max_press_hpa, 10.0)
            || p.env.min_press_hhmm != e.min_press_hhmm
            || p.env.max_press_hhmm != e.max_press_hhmm
    });
    if p_dirty {
        fill_rect(disp, 14, 106, 294, 31, CARD_BG)?;
        t1.clear();
        t2.clear();
        if e.sensor.has_pressure() && e.extremes_valid && e.max_press_hpa >= e.min_press_hpa {
            let _ = write!(t1, "{:.1} - {:.1} hPa", e.min_press_hpa, e.max_press_hpa);
            fmt_hm(e.min_press_hhmm, &mut h_lo);
            fmt_hm(e.max_press_hhmm, &mut h_hi);
            let _ = write!(
                t2,
                "Lo {} | Hi {} | dP {:.1} hPa",
                h_lo,
                h_hi,
                (e.max_press_hpa - e.min_press_hpa).max(0.0)
            );
        } else {
            let _ = t1.push_str(if e.sensor.has_pressure() { "--" } else { "N/A (no barometer)" });
        }
        Text::new(t1.as_str(), Point::new(16, 121), txt_style(&FONT_9X15_BOLD, CYAN, CARD_BG)).draw(disp)?;
        Text::new(t2.as_str(), Point::new(16, 134), txt_style(&FONT_6X10, TEXT_MUTED, CARD_BG)).draw(disp)?;
    }

    // Card 3: Humidity extremes (or Altitude/QNH on BMP280)
    let h_dirty = prev.is_none_or(|p| {
        p.env.extremes_valid != e.extremes_valid
            || p.env.sensor != e.sensor
            || p.clock_12h != snap.clock_12h
            || q_f32(p.env.min_hum_pct, 10.0) != q_f32(e.min_hum_pct, 10.0)
            || q_f32(p.env.max_hum_pct, 10.0) != q_f32(e.max_hum_pct, 10.0)
            || p.env.min_hum_hhmm != e.min_hum_hhmm
            || p.env.max_hum_hhmm != e.max_hum_hhmm
            || (!e.sensor.has_humidity()
                && (q_f32(p.env.altitude_m, 1.0) != q_f32(e.altitude_m, 1.0)
                    || q_f32(p.env.qnh_hpa, 100.0) != q_f32(e.qnh_hpa, 100.0)
                    || p.env.qnh_synced != e.qnh_synced))
    });
    if h_dirty {
        fill_rect(disp, 14, 162, 294, 31, CARD_BG)?;
        t1.clear();
        t2.clear();
        if e.sensor.has_humidity() && e.extremes_valid {
            let _ = write!(t1, "{:.1}% - {:.1}%", e.min_hum_pct, e.max_hum_pct);
            fmt_hm(e.min_hum_hhmm, &mut h_lo);
            fmt_hm(e.max_hum_hhmm, &mut h_hi);
            let _ = write!(
                t2,
                "Lo {} | Hi {} | dH {:.1}%",
                h_lo,
                h_hi,
                (e.max_hum_pct - e.min_hum_pct).max(0.0)
            );
        } else {
            let _ = write!(t1, "{:.0} m ({:.0} ft)", e.altitude_m, e.altitude_m * 3.28084);
            let _ = write!(
                t2,
                "QNH {:.2} hPa ({})",
                e.qnh_hpa,
                if e.qnh_synced { "Open-Meteo" } else { "manual" }
            );
        }
        Text::new(t1.as_str(), Point::new(16, 177), txt_style(&FONT_9X15_BOLD, EMERALD, CARD_BG)).draw(disp)?;
        Text::new(t2.as_str(), Point::new(16, 190), txt_style(&FONT_6X10, TEXT_MUTED, CARD_BG)).draw(disp)?;
    }
    Ok(())
}

fn format_clock_hms(
    dt: Option<(i32, u8, u8, u8, u8, u8, u8)>,
    uptime_secs: u32,
    clock_12h: bool,
    out: &mut String<12>,
) {
    out.clear();
    if let Some((_, _, _, _, hh, mm, ss)) = dt {
        if clock_12h {
            let h12 = match hh % 12 {
                0 => 12,
                h => h,
            };
            let ap = if hh < 12 { "AM" } else { "PM" };
            let _ = write!(out, "{}:{:02}:{:02}{}", h12, mm, ss, ap);
        } else {
            let _ = write!(out, "{:02}:{:02}:{:02}", hh, mm, ss);
        }
    } else {
        let h = uptime_secs / 3600;
        let m = (uptime_secs % 3600) / 60;
        let s = uptime_secs % 60;
        let _ = write!(out, "{:02}:{:02}:{:02}", h, m, s);
    }
}

#[inline(never)]
fn draw_env_clock_values<D: DrawTarget<Color = Rgb565>>(
    disp: &mut D,
    snap: &UiSnapshot,
    prev: Option<&UiSnapshot>,
) -> Result<(), D::Error> {
    const DAYS: [&str; 7] = ["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"];
    const MONTHS: [&str; 12] = [
        "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC",
    ];

    if prev.is_none_or(|p| p.env_auto_cycle != snap.env_auto_cycle || p.env_pinned != snap.env_pinned) {
        fill_rect(disp, 210, 38, 100, 14, CARD_BG)?;
        let mut badge: String<12> = String::new();
        format_page_badge(EnvPage::Clock, snap.env_auto_cycle, snap.env_pinned, &mut badge);
        Text::with_alignment(
            badge.as_str(),
            Point::new(306, 48),
            txt_style(&FONT_6X10, TEXT_MUTED, CARD_BG),
            Alignment::Right,
        )
        .draw(disp)?;
    }

    // Per-digit zero-flicker 2x clock update (typically 1 single 20x40 DMA write/sec!)
    let mut t_str: String<12> = String::new();
    format_clock_hms(snap.clock_dt, snap.uptime_secs, snap.clock_12h, &mut t_str);
    let mut prev_t_str: String<12> = String::new();
    let prev_t_opt = prev.map(|p| {
        format_clock_hms(p.clock_dt, p.uptime_secs, p.clock_12h, &mut prev_t_str);
        prev_t_str.as_str()
    });
    if prev_t_opt != Some(t_str.as_str()) {
        draw_text_2x_centered_diff(
            disp,
            t_str.as_str(),
            prev_t_opt,
            160,
            62,
            14,
            308,
            &FONT_10X20,
            TEXT_PRIMARY,
            CARD_BG,
        )?;
    }

    // Date line: only redraws when Y/M/D or accent changes
    let date_key = |dt: Option<(i32, u8, u8, u8, u8, u8, u8)>| dt.map(|(y, m, d, w, ..)| (y, m, d, w));
    if prev.is_none_or(|p| date_key(p.clock_dt) != date_key(snap.clock_dt) || p.accent != snap.accent) {
        fill_rect(disp, 14, 112, 294, 24, CARD_BG)?;
        let mut d_str: String<28> = String::new();
        if let Some((y, m, d, wday, ..)) = snap.clock_dt {
            let dn = DAYS[(wday as usize).min(6)];
            let mn = MONTHS[m.saturating_sub(1).min(11) as usize];
            let _ = write!(d_str, "{}, {:02} {} {}", dn, d, mn, y);
        } else {
            let _ = d_str.push_str("SYNCING NTP...");
        }
        Text::with_alignment(
            d_str.as_str(),
            Point::new(160, 128),
            txt_style(&FONT_9X15_BOLD, snap.accent, CARD_BG),
            Alignment::Center,
        )
        .draw(disp)?;
    }

    // Bottom room + mining strip (only redraws when room or mining stats change)
    let e = &snap.env;
    let strip1_dirty = prev.is_none_or(|p| {
        p.env.connected != e.connected
            || q_f32(p.env.temp_c, 10.0) != q_f32(e.temp_c, 10.0)
            || q_f32(p.env.humidity_pct, 1.0) != q_f32(e.humidity_pct, 1.0)
            || q_f32(p.env.pressure_hpa, 10.0) != q_f32(e.pressure_hpa, 10.0)
            || q_f32(p.env.altitude_m, 1.0) != q_f32(e.altitude_m, 1.0)
            || p.env.iaq_score != e.iaq_score
            || p.env.co2_ppm != e.co2_ppm
            || p.env.tvoc_ppb != e.tvoc_ppb
            || p.env.has_power != e.has_power
            || q_f32(p.env.power_w, 100.0) != q_f32(e.power_w, 100.0)
            || q_f32(p.env.bus_v, 100.0) != q_f32(e.bus_v, 100.0)
            || q_f32(p.env.current_ma, 1.0) != q_f32(e.current_ma, 1.0)
            || p.env.has_lux != e.has_lux
            || q_f32(p.env.lux, 1.0) != q_f32(e.lux, 1.0)
    });
    if strip1_dirty {
        fill_rect(disp, 14, 150, 294, 20, CARD_BG)?;
        let mut l1: String<42> = String::new();
        if !e.connected {
            let _ = l1.push_str("Sensor offline");
        } else {
            let disp_temp = disp_temp_c(e.temp_c, snap.use_fahrenheit);
            let disp_dew = disp_temp_c(e.dew_point_c, snap.use_fahrenheit);
            let unit = if snap.use_fahrenheit { "F" } else { "C" };
            if e.sensor.has_gas() {
                let _ = write!(
                    l1,
                    "{:.1}{} | {:.0}% | {:.1}hPa | IAQ {}",
                    disp_temp, unit, e.humidity_pct, e.pressure_hpa, e.iaq_score
                );
            } else if e.sensor.has_temp() && e.has_co2_reading() {
                let _ = write!(
                    l1,
                    "{:.1}{} | {:.0}% | CO2 {}ppm",
                    disp_temp, unit, e.humidity_pct, e.co2_ppm
                );
            } else if e.sensor.has_humidity() && e.sensor.has_pressure() {
                let _ = write!(
                    l1,
                    "{:.1}{} | {:.0}% | {:.1}hPa | {:.0}m",
                    disp_temp, unit, e.humidity_pct, e.pressure_hpa, e.altitude_m
                );
            } else if e.sensor.has_humidity() {
                let _ = write!(
                    l1,
                    "{:.1}{} | {:.0}% | Dew {:.1}{}",
                    disp_temp, unit, e.humidity_pct, disp_dew, unit
                );
            } else if e.sensor.has_pressure() {
                let _ = write!(l1, "{:.1}{} | {:.1} hPa | {:.0}m", disp_temp, unit, e.pressure_hpa, e.altitude_m);
            } else if e.has_co2_reading() {
                let _ = write!(l1, "CO2 {}ppm | TVOC {}ppb", e.co2_ppm, e.tvoc_ppb);
            } else if e.has_power {
                let _ = write!(l1, "{:.2}V | {:.0}mA | {:.2}W", e.bus_v, e.current_ma, e.power_w);
            } else if e.has_lux {
                let _ = write!(l1, "Ambient Light: {:.1} lx", e.lux);
            }
        }
        Text::with_alignment(
            l1.as_str(),
            Point::new(160, 166),
            txt_style(&FONT_7X13_BOLD, TEXT_PRIMARY, CARD_BG),
            Alignment::Center,
        )
        .draw(disp)?;
    }

    let strip2_dirty = prev.is_none_or(|p| {
        p.mining_enabled != snap.mining_enabled
            || p.shares_ok != snap.shares_ok
            || q_f32(p.env.qnh_hpa, 10.0) != q_f32(e.qnh_hpa, 10.0)
            || q_f32(p.total_khs, 0.1) != q_f32(snap.total_khs, 0.1)
            || (p.total_khs >= 1000.0) != (snap.total_khs >= 1000.0)
    });
    if strip2_dirty {
        fill_rect(disp, 14, 172, 294, 18, CARD_BG)?;
        let mut l2: String<44> = String::new();
        if snap.mining_enabled {
            if snap.total_khs >= 1000.0 {
                let _ = write!(
                    l2,
                    "{:.2} MH/s | Sh:{} | QNH {:.1}",
                    snap.total_khs / 1000.0,
                    snap.shares_ok,
                    e.qnh_hpa
                );
            } else {
                let _ = write!(
                    l2,
                    "{:.0} KH/s | Sh:{} | QNH {:.1}",
                    snap.total_khs, snap.shares_ok, e.qnh_hpa
                );
            }
        } else {
            let _ = write!(l2, "Mining paused | QNH {:.1} hPa", e.qnh_hpa);
        }
        Text::with_alignment(
            l2.as_str(),
            Point::new(160, 184),
            txt_style(&FONT_6X10, TEXT_MUTED, CARD_BG),
            Alignment::Center,
        )
        .draw(disp)?;
    }
    Ok(())
}

fn draw_bench<D: DrawTarget<Color = Rgb565>>(disp: &mut D, snap: &UiSnapshot) -> Result<(), D::Error> {
    draw_card(disp, 6, 34, 308, 162)?;
    let hdr = txt_style(&FONT_9X15_BOLD, snap.accent, CARD_BG);
    let txt = txt_style(&FONT_7X13_BOLD, TEXT_PRIMARY, CARD_BG);

    Text::new("PURE RUST SHA-256d BENCH", Point::new(16, 56), hdr).draw(disp)?;
    Text::new("HW SHA Engine :", Point::new(16, 86), txt).draw(disp)?;
    Text::new("SW Core (Rust):", Point::new(16, 110), txt).draw(disp)?;
    Text::new("Combined Rate :", Point::new(16, 134), txt_style(&FONT_7X13_BOLD, EMERALD, CARD_BG)).draw(disp)?;
    let gtxt = if snap.genesis_ok {
        "Genesis: VERIFIED"
    } else {
        "Genesis: FAILED"
    };
    Text::new(gtxt, Point::new(16, 162), txt_style(&FONT_7X13_BOLD, snap.accent, CARD_BG)).draw(disp)?;
    draw_bench_values(disp, snap)
}

fn draw_bench_values<D: DrawTarget<Color = Rgb565>>(disp: &mut D, snap: &UiSnapshot) -> Result<(), D::Error> {
    fill_rect(disp, 130, 72, 168, 72, CARD_BG)?;
    let txt = txt_style(&FONT_7X13_BOLD, TEXT_PRIMARY, CARD_BG);
    let mut line: String<24> = String::new();

    let _ = write!(line, "{:>6.1} KH/s", snap.hw_khs);
    Text::new(line.as_str(), Point::new(132, 86), txt).draw(disp)?;

    line.clear();
    let _ = write!(line, "{:>6.1} KH/s", snap.sw_khs);
    Text::new(line.as_str(), Point::new(132, 110), txt).draw(disp)?;

    line.clear();
    let _ = write!(line, "{:>6.1} KH/s", snap.total_khs);
    Text::new(line.as_str(), Point::new(132, 134), txt_style(&FONT_7X13_BOLD, EMERALD, CARD_BG)).draw(disp)?;

    // Power line positioned below pills (y=184) so it never collides with [PRI]/[BKUP] at y=154..180.
    fill_rect(disp, 14, 178, 294, 14, CARD_BG)?;
    if snap.env.has_power {
        let eff = if snap.env.power_w > 0.05 {
            snap.total_khs / snap.env.power_w
        } else {
            0.0
        };
        let mut pl: String<46> = String::new();
        let _ = write!(
            pl,
            "{:.2}V(min{:.2}) {:.0}mA {:.2}W {:.0}K/W {:.0}mWh",
            snap.env.bus_v,
            snap.env.min_bus_v,
            snap.env.current_ma,
            snap.env.power_w,
            eff,
            snap.env.daily_mwh
        );
        let pcol = if snap.env.min_bus_v > 0.5 && snap.env.min_bus_v < 4.65 {
            AMBER
        } else {
            GOLD
        };
        Text::new(
            crate::prefix_chars(pl.as_str(), 46),
            Point::new(16, 189),
            txt_style(&FONT_6X10, pcol, CARD_BG),
        )
        .draw(disp)?;
    }

    // Interactive Pool Profile pill (tap x=150..214, y=150..176) when backup pool configured
    if snap.has_backup_pool {
        let (p_bg, p_txt) = if snap.using_backup {
            (AMBER, "BKUP")
        } else {
            (BLUE, "PRI")
        };
        draw_box(disp, 152, 150, 62, 24, p_bg, p_bg)?;
        Text::with_alignment(
            p_txt,
            Point::new(183, 166),
            txt_style(&FONT_7X13_BOLD, BG, p_bg),
            Alignment::Center,
        )
        .draw(disp)?;
    } else {
        fill_rect(disp, 152, 150, 62, 24, CARD_BG)?;
    }

    // Interactive Mining Pause / Resume pill (tap x=216..306, y=150..176)
    let (pill_bg, pill_fg, pill_txt) = if snap.mine_window_paused {
        (GOLD, BG, "SCHED")
    } else if snap.mining_enabled {
        (EMERALD, BG, "MINING")
    } else {
        (AMBER, BG, "PAUSED")
    };
    draw_box(disp, 220, 150, 84, 24, pill_bg, pill_bg)?;
    Text::with_alignment(
        pill_txt,
        Point::new(262, 166),
        txt_style(&FONT_7X13_BOLD, pill_fg, pill_bg),
        Alignment::Center,
    )
    .draw(disp)?;
    Ok(())
}

fn draw_qr_matrix<D: DrawTarget<Color = Rgb565>>(
    disp: &mut D,
    rows: &[u32],
    x: i32,
    y: i32,
    scale: usize,
    quiet: u32,
) -> Result<(), D::Error> {
    let px = (rows.len() * scale) as u32;
    let total = px + 2 * quiet;
    let qi = quiet as i32;
    fill_rect(disp, x, y, total, quiet, Rgb565::WHITE)?;
    fill_rect(disp, x, y + qi + px as i32, total, quiet, Rgb565::WHITE)?;
    fill_rect(disp, x, y + qi, quiet, px, Rgb565::WHITE)?;
    fill_rect(disp, x + qi + px as i32, y + qi, quiet, px, Rgb565::WHITE)?;
    let n = rows.len();
    let qr_pixels = (0..n).flat_map(|r| {
        let bits = rows[r];
        (0..scale).flat_map(move |_| {
            (0..n).flat_map(move |c| {
                let col = if (bits >> c) & 1 != 0 {
                    Rgb565::BLACK
                } else {
                    Rgb565::WHITE
                };
                core::iter::repeat_n(col, scale)
            })
        })
    });
    disp.fill_contiguous(&Rectangle::new(Point::new(x + qi, y + qi), Size::new(px, px)), qr_pixels)
}

fn draw_ap_setup<D: DrawTarget<Color = Rgb565>>(disp: &mut D, snap: &UiSnapshot) -> Result<(), D::Error> {
    draw_card(disp, 6, 34, 308, 162)?;
    draw_qr_matrix(disp, &AP_QR_29, 14, 42, 4, 8)?;
    Text::new(
        "Open AP (no pass)",
        Point::new(26, 188),
        txt_style(&FONT_6X10, GOLD, CARD_BG),
    )
    .draw(disp)?;

    let hdr = txt_style(&FONT_9X15_BOLD, snap.accent, CARD_BG);
    let txt = txt_style(&FONT_7X13_BOLD, TEXT_PRIMARY, CARD_BG);
    let mut_s = txt_style(&FONT_6X10, TEXT_MUTED, CARD_BG);
    Text::new(if snap.safe_mode { "SAFE-MODE AP" } else { "WIFI SETUP" }, Point::new(158, 56), hdr).draw(disp)?;
    Text::new("1. Scan QR or join:", Point::new(158, 80), mut_s).draw(disp)?;
    Text::new("cyd-miner-setup", Point::new(158, 98), txt).draw(disp)?;
    Text::new("2. Open in browser:", Point::new(158, 122), mut_s).draw(disp)?;
    Text::new("192.168.4.1", Point::new(158, 140), txt_style(&FONT_7X13_BOLD, EMERALD, CARD_BG)).draw(disp)?;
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
    fill_rect(disp, cx - 10, cy - 1, 21, 3, accent)?;
    fill_rect(disp, cx - 1, cy - 10, 3, 21, accent)?;
    Text::with_alignment(
        msg,
        Point::new(160, 118),
        txt_style(&FONT_7X13_BOLD, TEXT_PRIMARY, BG),
        Alignment::Center,
    )
    .draw(disp)?;
    Text::with_alignment(
        "Auto-cancels in 15s if untouched",
        Point::new(160, 138),
        txt_style(&FONT_6X10, TEXT_MUTED, BG),
        Alignment::Center,
    )
    .draw(disp)?;
    Ok(())
}

fn draw_info<D: DrawTarget<Color = Rgb565>>(disp: &mut D, snap: &UiSnapshot) -> Result<(), D::Error> {
    draw_card(disp, 6, 34, 308, 162)?;
    let hdr = txt_style(&FONT_9X15_BOLD, snap.accent, CARD_BG);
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

#[allow(clippy::too_many_arguments)]
fn draw_pill_button<D: DrawTarget<Color = Rgb565>>(
    disp: &mut D,
    x: i32,
    y: i32,
    w: u32,
    h: u32,
    _radius: u32,
    label: &str,
    active: bool,
    inactive_bg: Rgb565,
    accent: Rgb565,
) -> Result<(), D::Error> {
    let bg = if active { accent } else { inactive_bg };
    let fg = if active { BG } else { TEXT_PRIMARY };
    let bd = if active { accent } else { CARD_BORDER };
    draw_box(disp, x, y, w, h, bg, bd)?;
    Text::with_alignment(
        label,
        Point::new(x + (w as i32) / 2, y + (h as i32) - 8),
        txt_style(&FONT_6X10, fg, bg),
        Alignment::Center,
    )
    .draw(disp)?;
    Ok(())
}

fn draw_ip_qr<D: DrawTarget<Color = Rgb565>>(disp: &mut D, snap: &UiSnapshot) -> Result<(), D::Error> {
    draw_card(disp, 6, 34, 308, 162)?;
    let mut url: String<32> = String::new();
    let _ = write!(url, "http://{}/", snap.ip_str);
    if let Some(qr) = encode_qr_v2_l(url.as_str()) {
        draw_qr_matrix(disp, &qr, 14, 42, 4, 12)?;
    }
    Text::new(
        "DASHBOARD QR",
        Point::new(148, 62),
        txt_style(&FONT_9X15_BOLD, snap.accent, CARD_BG),
    )
    .draw(disp)?;
    Text::new(
        "Scan to open Web UI:",
        Point::new(148, 86),
        txt_style(&FONT_6X10, TEXT_MUTED, CARD_BG),
    )
    .draw(disp)?;
    Text::new(
        url.as_str(),
        Point::new(148, 106),
        txt_style(&FONT_7X13_BOLD, EMERALD, CARD_BG),
    )
    .draw(disp)?;
    let mut mdns_s: String<32> = String::new();
    let _ = write!(mdns_s, "{}.local", crate::prefix_chars(&snap.hostname, 18));
    Text::new(
        mdns_s.as_str(),
        Point::new(148, 128),
        txt_style(&FONT_6X10, TEXT_PRIMARY, CARD_BG),
    )
    .draw(disp)?;
    Text::new(
        "Tap anywhere to close",
        Point::new(148, 166),
        txt_style(&FONT_6X10, GOLD, CARD_BG),
    )
    .draw(disp)?;
    Ok(())
}

/// On-screen Hardware Diagnostics overlay (toggled by tapping top version/sensor header on `[INFO]`).
fn draw_hw_diag<D: DrawTarget<Color = Rgb565>>(disp: &mut D, snap: &UiSnapshot) -> Result<(), D::Error> {
    draw_card(disp, 6, 34, 308, 162)?;
    fill_rect(disp, 7, 42, 3, 146, snap.accent)?;
    Text::new(
        "HARDWARE DIAGNOSTICS",
        Point::new(16, 52),
        txt_style(&FONT_9X15_BOLD, snap.accent, CARD_BG),
    )
    .draw(disp)?;
    let t_pri = txt_style(&FONT_6X10, TEXT_PRIMARY, CARD_BG);
    let t_mut = txt_style(&FONT_6X10, TEXT_MUTED, CARD_BG);
    let mut line: String<48> = String::new();

    let _ = write!(
        line,
        "SHA: {} | FalseHits: {} | Slot: {}",
        snap.hw_loop_name, snap.hw_false_hits, snap.ota_slot
    );
    Text::new(crate::prefix_chars(&line, 47), Point::new(16, 72), t_pri).draw(disp)?;

    line.clear();
    let _ = write!(
        line,
        "Touch: {} | Reset: {} | RSSI: {}dBm",
        snap.touch_chip, snap.reset_reason, snap.wifi_rssi
    );
    Text::new(crate::prefix_chars(&line, 47), Point::new(16, 88), t_pri).draw(disp)?;

    line.clear();
    let _ = write!(
        line,
        "Heap: {:.1}KB free / {:.1}KB min | FlashSeq: {}",
        snap.heap_free as f32 / 1024.0,
        snap.heap_min_free as f32 / 1024.0,
        crate::config::config_flash_seq()
    );
    Text::new(crate::prefix_chars(&line, 47), Point::new(16, 104), t_pri).draw(disp)?;

    line.clear();
    let (addrs, alen) = crate::env::read_i2c_scan_addrs();
    let khz = crate::env::ENV_I2C_KHZ.load(core::sync::atomic::Ordering::Relaxed);
    if snap.env.connected {
        let _ = write!(
            line,
            "I2C0: {} {}kHz SDA{} SCL{} [",
            snap.env.sensor.as_str(),
            khz,
            snap.env.sda_pin,
            snap.env.scl_pin
        );
        for (i, &a) in addrs.iter().take(alen as usize).enumerate() {
            if i > 0 {
                let _ = line.push(',');
            }
            let _ = write!(line, "{:02X}", a);
        }
        let _ = line.push(']');
    } else {
        let _ = line.push_str("I2C0: no sensors detected (GPIO22/27)");
    }
    Text::new(crate::prefix_chars(&line, 47), Point::new(16, 120), t_pri).draw(disp)?;

    line.clear();
    if snap.sd_present {
        let _ = write!(
            line,
            "SD: CYDLOG.CSV {} rows ({:.1} KB)",
            snap.sd_rows,
            snap.sd_bytes as f32 / 1024.0
        );
    } else {
        let _ = line.push_str("SD: no microSD card detected (SPI3)");
    }
    Text::new(crate::prefix_chars(&line, 47), Point::new(16, 136), t_pri).draw(disp)?;

    if snap.env.has_power {
        line.clear();
        let _ = write!(
            line,
            "PWR: {:.2}V (min {:.2}V) | {:.2}W | {:.1} mWh",
            snap.env.bus_v, snap.env.min_bus_v, snap.env.power_w, snap.env.daily_mwh
        );
        Text::new(crate::prefix_chars(&line, 47), Point::new(16, 152), txt_style(&FONT_6X10, GOLD, CARD_BG))
            .draw(disp)?;
    }

    Text::new("Tap anywhere to close", Point::new(16, 182), t_mut).draw(disp)?;
    Ok(())
}

pub fn draw_info_buttons<D: DrawTarget<Color = Rgb565>>(disp: &mut D, snap: &UiSnapshot) -> Result<(), D::Error> {
    let btns = [
        (10i32, 56u32, "FLIP", snap.flip_display),
        (70, 60, "NIGHT", snap.night_dim),
        (134, 58, "AUTO", snap.auto_brightness),
        (196, 54, "BR -", false),
        (254, 56, "BR +", false),
    ];
    for (bx, bw, label, active) in btns {
        draw_pill_button(disp, bx, 164, bw, 24, 4, label, active, CARD_TOP, snap.accent)?;
    }
    Ok(())
}

fn draw_info_line<D: DrawTarget<Color = Rgb565>>(
    disp: &mut D,
    y: i32,
    text: &str,
    style: MonoTextStyle<'_, Rgb565>,
) -> Result<(), D::Error> {
    fill_rect(disp, 14, y, 292, 16, CARD_BG)?;
    Text::new(crate::prefix_chars(text, 41), Point::new(16, y + 12), style).draw(disp)?;
    Ok(())
}

fn draw_info_values<D: DrawTarget<Color = Rgb565>>(disp: &mut D, snap: &UiSnapshot) -> Result<(), D::Error> {
    let txt = txt_style(&FONT_7X13_BOLD, TEXT_PRIMARY, CARD_BG);
    let mut line: String<48> = String::new();
    let _ = write!(
        line,
        "Host: {} | Slot: {} | Blk: {}",
        crate::prefix_chars(&snap.hostname, 10),
        snap.ota_slot,
        snap.blocks_found
    );
    draw_info_line(disp, 62, line.as_str(), txt)?;

    line.clear();
    if snap.hw_false_hits > 0 {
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
    } else if snap.wifi_rssi < 0 {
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
    draw_info_line(disp, 80, line.as_str(), txt)?;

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
    draw_info_line(disp, 98, line.as_str(), txt)?;

    line.clear();
    let _ = write!(line, "Pool: {}:{}", crate::prefix_chars(&snap.pool_host, 28), snap.pool_port);
    draw_info_line(disp, 116, line.as_str(), txt)?;

    line.clear();
    if !snap.last_share_err.is_empty() {
        let _ = write!(line, "Rej: {}", crate::prefix_chars(&snap.last_share_err, 36));
        draw_info_line(disp, 134, line.as_str(), txt_style(&FONT_7X13_BOLD, AMBER, CARD_BG))?;
    } else if snap.ip_str.as_str() != "--" {
        let _ = write!(line, "IP  : {}  [QR]", snap.ip_str);
        draw_info_line(disp, 134, line.as_str(), txt)?;
    } else {
        let _ = write!(line, "IP  : {}", snap.ip_str);
        draw_info_line(disp, 134, line.as_str(), txt)?;
    }

    fill_rect(disp, 14, 150, 292, 12, CARD_BG)?;
    if snap.env.connected {
        let mut el: String<52> = String::new();
        let _ = write!(
            el,
            "Env:{} 0x{:02X} Off:{:+.1}C Cyc:{}",
            snap.env.sensor.as_str(),
            snap.env.i2c_addr,
            snap.env_temp_offset,
            if snap.env_auto_cycle {
                snap.env_cycle_secs
            } else {
                0
            }
        );
        Text::new(
            crate::prefix_chars(&el, 48),
            Point::new(16, 159),
            txt_style(&FONT_6X10, CYAN, CARD_BG),
        )
        .draw(disp)?;
    }
    Ok(())
}

fn draw_footer<D: DrawTarget<Color = Rgb565>>(disp: &mut D, snap: &UiSnapshot) -> Result<(), D::Error> {
    fill_rect(disp, 0, 204, 320, 1, CARD_BORDER)?;
    fill_rect(disp, 0, 205, 320, 35, CARD_TOP)?;

    let pool_style = txt_style(&FONT_6X10, TEXT_MUTED, CARD_TOP);
    if snap.env.connected {
        Text::new(crate::prefix_chars(&snap.pool_host, 19), Point::new(8, 226), pool_style).draw(disp)?;
        let tabs = [
            (ScreenTab::Dash, "DASH", 128),
            (ScreenTab::Env, "ENV", 176),
            (ScreenTab::Bench, "BNCH", 224),
            (ScreenTab::Info, "INFO", 272),
        ];
        for (tab, label, x) in tabs {
            draw_pill_button(disp, x, 211, 42, 23, 5, label, snap.tab == tab, CARD_BG, snap.accent)?;
        }
    } else {
        Text::new(crate::prefix_chars(&snap.pool_host, 25), Point::new(8, 226), pool_style).draw(disp)?;
        let tabs = [
            (ScreenTab::Dash, "DASH", 174),
            (ScreenTab::Bench, "BENCH", 222),
            (ScreenTab::Info, "INFO", 270),
        ];
        for (tab, label, x) in tabs {
            draw_pill_button(disp, x, 211, 44, 23, 5, label, snap.tab == tab, CARD_BG, snap.accent)?;
        }
    }
    Ok(())
}
