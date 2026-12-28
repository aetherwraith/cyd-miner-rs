//! Pure-`no_std` POSIX/IANA timezone DST resolver and NOAA solar night-dimming math.

const TZ_UTC: &str = "UTC0";
const TZ_CET: &str = "CET-1CEST,M3.5.0,M10.5.0/3";
const TZ_EET: &str = "EET-2EEST,M3.5.0/3,M10.5.0/4";

const IANA_ZONES: &[(&str, &str)] = &[
    ("UTC", TZ_UTC),
    ("UTC0", TZ_UTC),
    ("Europe/London", "GMT0BST,M3.5.0/1,M10.5.0"),
    ("Atlantic/Reykjavik", "GMT0"),
    ("Europe/Paris", TZ_CET),
    ("Europe/Berlin", TZ_CET),
    ("Europe/Rome", TZ_CET),
    ("Europe/Madrid", TZ_CET),
    ("Europe/Zurich", TZ_CET),
    ("Europe/Stockholm", TZ_CET),
    ("Europe/Warsaw", TZ_CET),
    ("Europe/Lisbon", "WET0WEST,M3.5.0/1,M10.5.0"),
    ("Europe/Athens", TZ_EET),
    ("Europe/Helsinki", TZ_EET),
    ("Europe/Kyiv", TZ_EET),
    ("Europe/Istanbul", "TRT-3"),
    ("Europe/Moscow", "MSK-3"),
    ("America/New_York", "EST5EDT,M3.2.0,M11.1.0"),
    ("America/Chicago", "CST6CDT,M3.2.0,M11.1.0"),
    ("America/Denver", "MST7MDT,M3.2.0,M11.1.0"),
    ("America/Phoenix", "MST7"),
    ("America/Los_Angeles", "PST8PDT,M3.2.0,M11.1.0"),
    ("America/Anchorage", "AKST9AKDT,M3.2.0,M11.1.0"),
    ("Pacific/Honolulu", "HST10"),
    ("America/Halifax", "AST4ADT,M3.2.0,M11.1.0"),
    ("America/St_Johns", "NST3:30NDT,M3.2.0,M11.1.0"),
    ("America/Mexico_City", "CST6"),
    ("America/Bogota", "COT5"),
    ("America/Sao_Paulo", "<-03>3"),
    ("Asia/Tokyo", "JST-9"),
    ("Asia/Shanghai", "CST-8"),
    ("Asia/Singapore", "SGT-8"),
    ("Asia/Bangkok", "ICT-7"),
    ("Asia/Kolkata", "IST-5:30"),
    ("Asia/Dubai", "GST-4"),
    ("Australia/Sydney", "AEST-10AEDT,M10.1.0,M4.1.0/3"),
    ("Australia/Brisbane", "AEST-10"),
    ("Australia/Adelaide", "ACST-9:30ACDT,M10.1.0,M4.1.0/3"),
    ("Australia/Perth", "AWST-8"),
    ("Pacific/Auckland", "NZST-12NZDT,M9.5.0,M4.1.0/3"),
];

/// Preset locations `(name, latitude, longitude, iana_timezone)` for solar night dimming.
pub const CITIES: &[(&str, f32, f32, &str)] = &[
    ("Belfast", 54.5973, -5.9301, "Europe/London"),
    ("London", 51.5074, -0.1278, "Europe/London"),
    ("Dublin", 53.3498, -6.2603, "Europe/London"),
    ("Edinburgh", 55.9533, -3.1883, "Europe/London"),
    ("Manchester", 53.4808, -2.2426, "Europe/London"),
    ("Cardiff", 51.4816, -3.1791, "Europe/London"),
    ("Paris", 48.8566, 2.3522, "Europe/Paris"),
    ("Berlin", 52.5200, 13.4050, "Europe/Berlin"),
    ("Amsterdam", 52.3676, 4.9041, "Europe/Paris"),
    ("Madrid", 40.4168, -3.7038, "Europe/Madrid"),
    ("Rome", 41.9028, 12.4964, "Europe/Rome"),
    ("Zurich", 47.3769, 8.5417, "Europe/Zurich"),
    ("Stockholm", 59.3293, 18.0686, "Europe/Stockholm"),
    ("Athens", 37.9838, 23.7275, "Europe/Athens"),
    ("New York", 40.7128, -74.0060, "America/New_York"),
    ("Chicago", 41.8781, -87.6298, "America/Chicago"),
    ("Denver", 39.7392, -104.9903, "America/Denver"),
    ("Los Angeles", 34.0522, -118.2437, "America/Los_Angeles"),
    ("Toronto", 43.6532, -79.3832, "America/New_York"),
    ("Sao Paulo", -23.5505, -46.6333, "America/Sao_Paulo"),
    ("Tokyo", 35.6762, 139.6503, "Asia/Tokyo"),
    ("Singapore", 1.3521, 103.8198, "Asia/Singapore"),
    ("Dubai", 25.2048, 55.2708, "Asia/Dubai"),
    ("Sydney", -33.8688, 151.2093, "Australia/Sydney"),
    ("Auckland", -36.8485, 174.7633, "Pacific/Auckland"),
];

pub fn lookup_city(name: &str) -> Option<(&'static str, f32, f32, &'static str)> {
    let q = name.trim_ascii();
    if q.is_empty() {
        return None;
    }
    for &(city, lat, lon, tz) in CITIES {
        if city.len() == q.len()
            && city.bytes().zip(q.bytes()).all(|(a, b)| {
                let nb = if b == b'_' { b' ' } else { b };
                a.eq_ignore_ascii_case(&nb)
            })
        {
            return Some((city, lat, lon, tz));
        }
    }
    None
}

pub fn resolve_posix_tz(tz: &str) -> Option<&str> {
    let t = tz.trim_ascii();
    if t.is_empty() {
        return None;
    }
    for &(iana, posix) in IANA_ZONES {
        if t.eq_ignore_ascii_case(iana) || t.eq_ignore_ascii_case(posix) {
            return Some(posix);
        }
    }
    Some(t)
}

#[derive(Clone, Copy)]
struct PosixRule {
    month: u8,
    week: u8,
    dow: u8,
    secs_in_day: i32,
}

fn days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    let y = y as i64 - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m as i64 + if m > 2 { -3 } else { 9 }) + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i32, u32, u32, u16, u8) {
    let z0 = z + 719_468;
    let era = if z0 >= 0 { z0 } else { z0 - 146_096 } / 146_097;
    let doe = z0 - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = (y + if m <= 2 { 1 } else { 0 }) as i32;
    let yday = (days_from_civil(year, m as u32, d as u32) - days_from_civil(year, 1, 1)) as u16;
    // 1970-01-01 was Thursday (4)
    let wday = (z + 4).rem_euclid(7) as u8;
    (year, m as u32, d as u32, yday, wday)
}

/// Convert local Unix timestamp seconds into `(year, month 1..=12, day 1..=31, wday 0=Sun..=6=Sat, hh, mm, ss)`.
pub fn local_datetime(local_secs: i64) -> (i32, u8, u8, u8, u8, u8, u8) {
    let days = local_secs.div_euclid(86_400);
    let tod = local_secs.rem_euclid(86_400);
    let (y, m, d, _, wday) = civil_from_days(days);
    (
        y,
        m as u8,
        d as u8,
        wday,
        (tod / 3600) as u8,
        ((tod % 3600) / 60) as u8,
        (tod % 60) as u8,
    )
}

fn parse_tz_abbr(s: &str) -> Option<&str> {
    if let Some(rest) = s.strip_prefix('<') {
        let end = rest.find('>')?;
        Some(&rest[end + 1..])
    } else {
        let idx = s
            .bytes()
            .position(|b| !b.is_ascii_alphabetic())
            .unwrap_or(s.len());
        if idx == 0 {
            None
        } else {
            Some(&s[idx..])
        }
    }
}

fn parse_u16_ascii(s: &str) -> Option<u16> {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 5 {
        return None;
    }
    let mut v = 0u32;
    for &c in b {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v * 10 + (c - b'0') as u32;
    }
    u16::try_from(v).ok()
}

fn parse_hms_secs(s: &str, max_h: u16) -> Option<i32> {
    let mut parts = s.split(':');
    let h = parse_u16_ascii(parts.next()?)?;
    let m = match parts.next() {
        Some(p) => parse_u16_ascii(p)?,
        None => 0,
    };
    let sec = match parts.next() {
        Some(p) => parse_u16_ascii(p)?,
        None => 0,
    };
    if parts.next().is_some() || h > max_h || m >= 60 || sec >= 60 {
        return None;
    }
    Some((h as i32) * 3600 + (m as i32) * 60 + (sec as i32))
}

/// Parse POSIX signed offset (`[+|-]HH[:MM[:SS]]`) into seconds EAST of UTC.
/// Note POSIX TZ sign convention is inverted (`EST5` => `-18000`).
fn parse_posix_offset(s: &str) -> Option<(i32, &str)> {
    let mut sign = -1i32;
    let mut rest = s;
    if let Some(r) = rest.strip_prefix('-') {
        sign = 1;
        rest = r;
    } else if let Some(r) = rest.strip_prefix('+') {
        sign = -1;
        rest = r;
    }
    let end = rest
        .bytes()
        .position(|b| !(b.is_ascii_digit() || b == b':'))
        .unwrap_or(rest.len());
    let secs = parse_hms_secs(&rest[..end], 24)?;
    Some((sign * secs, &rest[end..]))
}

fn parse_time_of_day(s: &str) -> i32 {
    let mut sign = 1i32;
    let mut rest = s;
    if let Some(r) = rest.strip_prefix('-') {
        sign = -1;
        rest = r;
    } else if let Some(r) = rest.strip_prefix('+') {
        rest = r;
    }
    parse_hms_secs(rest, 167)
        .map(|secs| sign * secs)
        .unwrap_or(2 * 3600)
}

fn parse_m_rule(s: &str) -> Option<PosixRule> {
    let body = s.strip_prefix('M').or_else(|| s.strip_prefix('m'))?;
    let (date_part, time_part) = match body.split_once('/') {
        Some((d, t)) => (d, Some(t)),
        None => (body, None),
    };
    let mut dp = date_part.split('.');
    let month = parse_u16_ascii(dp.next()?)? as u8;
    let week = parse_u16_ascii(dp.next()?)? as u8;
    let dow = parse_u16_ascii(dp.next()?)? as u8;
    if dp.next().is_some() || !(1..=12).contains(&month) || !(1..=5).contains(&week) || dow > 6 {
        return None;
    }
    let secs_in_day = time_part.map(parse_time_of_day).unwrap_or(2 * 3600);
    Some(PosixRule {
        month,
        week,
        dow,
        secs_in_day,
    })
}

fn rule_to_utc(year: i32, rule: PosixRule, local_offset_secs: i32) -> i64 {
    let m = rule.month as u32;
    let d1 = days_from_civil(year, m, 1);
    let w1 = (d1 + 4).rem_euclid(7) as u8;
    let delta = (rule.dow as i64 - w1 as i64).rem_euclid(7);
    let first_match = 1 + delta;
    let mut day = first_match + (rule.week as i64 - 1) * 7;
    let month_days = if m == 12 {
        days_from_civil(year + 1, 1, 1) - d1
    } else {
        days_from_civil(year, m + 1, 1) - d1
    };
    if day > month_days {
        day -= 7;
    }
    let midnight_utc = (d1 + day - 1) * 86_400;
    midnight_utc + rule.secs_in_day as i64 - local_offset_secs as i64
}

/// Validate whether `tz` is a recognized IANA zone, integer hour offset (`-12..=14`), `UTC`/`UTC0`,
/// or a syntactically valid POSIX TZ string.
pub fn is_valid_tz(tz: &str) -> bool {
    let t = tz.trim_ascii();
    if t.is_empty() || t.len() > 48 {
        return false;
    }
    if let Ok(hrs) = t.parse::<i16>() {
        return (-12..=14).contains(&hrs);
    }
    if t.eq_ignore_ascii_case("UTC") || t.eq_ignore_ascii_case("UTC0") {
        return true;
    }
    let Some(posix) = resolve_posix_tz(t) else {
        return false;
    };
    let Some(after_std) = parse_tz_abbr(posix) else {
        return false;
    };
    let Some((_, after_off)) = parse_posix_offset(after_std) else {
        return false;
    };
    if after_off.is_empty() {
        return true;
    }
    let Some(after_dst) = parse_tz_abbr(after_off) else {
        return false;
    };
    let after_dst_off = match parse_posix_offset(after_dst) {
        Some((_, r)) => r,
        None => after_dst,
    };
    if after_dst_off.is_empty() {
        return true;
    }
    let Some(rules) = after_dst_off.strip_prefix(',') else {
        return false;
    };
    let Some((r1, r2)) = rules.split_once(',') else {
        return false;
    };
    parse_m_rule(r1).is_some() && parse_m_rule(r2).is_some()
}

/// Compute local UTC offset in seconds (including POSIX DST if applicable).
pub fn local_offset_secs(utc_secs: u32, timezone: &str, legacy_offset_mins: i16) -> i32 {
    let Some(posix) = resolve_posix_tz(timezone) else {
        return (legacy_offset_mins as i32) * 60;
    };
    if (posix.eq_ignore_ascii_case("UTC0") || posix.eq_ignore_ascii_case("UTC"))
        && legacy_offset_mins != 0
    {
        return (legacy_offset_mins as i32) * 60;
    }

    let Some(after_std) = parse_tz_abbr(posix) else {
        return (legacy_offset_mins as i32) * 60;
    };
    let Some((std_off, after_off)) = parse_posix_offset(after_std) else {
        return (legacy_offset_mins as i32) * 60;
    };
    if after_off.is_empty() {
        return std_off;
    }
    let Some(after_dst) = parse_tz_abbr(after_off) else {
        return std_off;
    };
    let (dst_off, after_dst_off) = match parse_posix_offset(after_dst) {
        Some(v) => v,
        None => (std_off + 3600, after_dst),
    };
    let Some(rules_str) = after_dst_off.strip_prefix(',') else {
        return std_off;
    };
    let Some((s_rule, e_rule)) = rules_str.split_once(',') else {
        return std_off;
    };
    let (Some(start), Some(end)) = (parse_m_rule(s_rule), parse_m_rule(e_rule)) else {
        return std_off;
    };

    let utc = utc_secs as i64;
    let (year, _, _, _, _) = civil_from_days(utc.div_euclid(86_400));
    let t_start = rule_to_utc(year, start, std_off);
    let t_end = rule_to_utc(year, end, dst_off);
    let in_dst = if t_start < t_end {
        utc >= t_start && utc < t_end
    } else {
        utc >= t_start || utc < t_end
    };
    if in_dst { dst_off } else { std_off }
}

// --- Pure-no_std f32 trig helpers (uses ESP32 hardware single-precision FPU) ---

const PI: f32 = core::f32::consts::PI;
const TAU: f32 = core::f32::consts::TAU;

fn sin_cos_f32(x: f32) -> (f32, f32) {
    // Reduce to [-PI, PI]
    let mut a = x % TAU;
    if a > PI {
        a -= TAU;
    } else if a < -PI {
        a += TAU;
    }
    // Further fold into [-PI/2, PI/2] for high precision
    let (sign_cos, a_fold) = if a > PI * 0.5 {
        (-1.0f32, PI - a)
    } else if a < -PI * 0.5 {
        (-1.0f32, -PI - a)
    } else {
        (1.0f32, a)
    };
    let x2 = a_fold * a_fold;
    let sin_v = a_fold
        * (1.0 + x2 * (-1.0 / 6.0 + x2 * (1.0 / 120.0 + x2 * (-1.0 / 5040.0 + x2 / 362_880.0))));
    let cos_v = sign_cos
        * (1.0 + x2 * (-0.5 + x2 * (1.0 / 24.0 + x2 * (-1.0 / 720.0 + x2 / 40_320.0))));
    (sin_v, cos_v)
}

fn sqrt_f32(x: f32) -> f32 {
    if x <= 0.0 || !x.is_finite() {
        return 0.0;
    }
    // IEEE-754 half-exponent initial guess + 4 Newton iterations -> full 24-bit f32 precision.
    let mut g = f32::from_bits((x.to_bits() >> 1) + 0x1fc0_0000);
    for _ in 0..4 {
        g = 0.5 * (g + x / g);
    }
    g
}

fn acos_f32(x: f32) -> f32 {
    let x = x.clamp(-1.0, 1.0);
    let ax = x.abs();
    let r = sqrt_f32(1.0 - ax)
        * (core::f32::consts::FRAC_PI_2
            + ax * (-0.2145988 + ax * (0.08897899 + ax * (-0.050174305
            + ax * (0.03089188 + ax * (-0.017088126 + ax * (0.00667009 - 0.0012624911 * ax)))))));
    if x < 0.0 { PI - r } else { r }
}

fn wrap_minutes(m: f32) -> f32 {
    if !m.is_finite() {
        return 0.0;
    }
    let r = m % 1440.0;
    if r < 0.0 { r + 1440.0 } else { r }
}

fn signed_minute_diff(a: f32, b: f32) -> f32 {
    let mut d = wrap_minutes(a - b);
    if d >= 720.0 {
        d -= 1440.0;
    }
    d
}

/// Parse `"HH:MM"` (`00:00`..`23:59`) into minutes since local midnight (`0..1440`).
pub fn parse_hhmm_mins(s: &str) -> Option<i16> {
    let t = s.trim_ascii();
    let (hh, mm) = t.split_once(':')?;
    if hh.is_empty()
        || hh.len() > 2
        || mm.len() != 2
        || !hh.bytes().all(|b| b.is_ascii_digit())
        || !mm.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let h: u16 = hh.parse().ok()?;
    let m: u16 = mm.parse().ok()?;
    if h < 24 && m < 60 {
        Some((h * 60 + m) as i16)
    } else {
        None
    }
}

/// Fixed local-time night dimming fraction (`0.0` = day, `1.0` = night) with midnight wrap
/// (e.g. `22:00..07:00`) and symmetric linear `fade_mins` ramp clamped to avoid short-window jumps.
pub fn fixed_night_fraction(
    local_mins: f32,
    start_mins: i16,
    end_mins: i16,
    fade_mins: u8,
) -> f32 {
    if !(0..1440).contains(&start_mins) || !(0..1440).contains(&end_mins) || start_mins == end_mins {
        return 0.0;
    }
    let now = wrap_minutes(local_mins);
    let start = start_mins as f32;
    let end = end_mins as f32;
    let night_len = wrap_minutes(end - start);
    let day_len = 1440.0 - night_len;
    if fade_mins > 0 {
        let half = ((fade_mins as f32) * 0.5)
            .min(night_len * 0.5)
            .min(day_len * 0.5);
        if half > 0.0 {
            let past_start = signed_minute_diff(now, start);
            if past_start.abs() <= half {
                return (0.5 + past_start / (2.0 * half)).clamp(0.0, 1.0);
            }
            let past_end = signed_minute_diff(now, end);
            if past_end.abs() <= half {
                return (0.5 - past_end / (2.0 * half)).clamp(0.0, 1.0);
            }
        }
    }
    let since_start = wrap_minutes(now - start);
    if since_start < night_len { 1.0 } else { 0.0 }
}

#[cfg(test)]
pub fn sun_night_fraction(utc_secs: u32, lat_deg: f32, lon_deg: f32, fade_mins: u8) -> f32 {
    SolarCache::new().night_fraction(utc_secs, lat_deg, lon_deg, fade_mins)
}

/// Daily sunrise/sunset cache avoiding repeated trig calls on tick updates.
pub struct SolarCache {
    day: i64,
    lat_milli: i32,
    lon_milli: i32,
    state: u8,
    sunrise_min: f32,
    sunset_min: f32,
}

impl Default for SolarCache {
    fn default() -> Self {
        Self::new()
    }
}

impl SolarCache {
    pub const fn new() -> Self {
        Self {
            day: i64::MIN,
            lat_milli: 0,
            lon_milli: 0,
            state: 0,
            sunrise_min: 0.0,
            sunset_min: 0.0,
        }
    }

    pub fn night_fraction(&mut self, utc_secs: u32, lat_deg: f32, lon_deg: f32, fade_mins: u8) -> f32 {
        if !lat_deg.is_finite() || !lon_deg.is_finite() {
            return 0.0;
        }
        let lat_deg = lat_deg.clamp(-89.9, 89.9);
        let lon_deg = lon_deg.clamp(-180.0, 180.0);
        let days = (utc_secs as i64).div_euclid(86_400);
        let tod_secs = (utc_secs as i64).rem_euclid(86_400);
        let lat_m = (lat_deg * 1000.0) as i32;
        let lon_m = (lon_deg * 1000.0) as i32;

        if self.state == 0 || self.day != days || self.lat_milli != lat_m || self.lon_milli != lon_m {
            self.day = days;
            self.lat_milli = lat_m;
            self.lon_milli = lon_m;
            let (_, _, _, yday, _) = civil_from_days(days);
            let lat = lat_deg.clamp(-89.9, 89.9);
            let gamma = (TAU / 365.0) * (yday as f32);
            let (sg1, cg1) = sin_cos_f32(gamma);
            let (sg2, cg2) = sin_cos_f32(2.0 * gamma);
            let (sg3, cg3) = sin_cos_f32(3.0 * gamma);

            let eq_time = 229.18
                * (0.000075 + 0.001868 * cg1 - 0.032077 * sg1 - 0.014615 * cg2 - 0.040849 * sg2);
            let decl = 0.006918 - 0.399912 * cg1 + 0.070257 * sg1 - 0.006758 * cg2 + 0.000907 * sg2
                - 0.002697 * cg3
                + 0.00148 * sg3;

            let lat_rad = lat * (PI / 180.0);
            let (slat, clat) = sin_cos_f32(lat_rad);
            let (sdecl, cdecl) = sin_cos_f32(decl);
            let (_, czen) = sin_cos_f32(90.833 * (PI / 180.0));
            let denom = clat * cdecl;
            if denom.abs() < 1e-6 {
                self.state = 2;
            } else {
                let ha_arg = czen / denom - (slat / clat) * (sdecl / cdecl);
                if ha_arg <= -1.0 {
                    self.state = 2;
                } else if ha_arg >= 1.0 {
                    self.state = 3;
                } else {
                    let ha_deg = acos_f32(ha_arg) * (180.0 / PI);
                    let solar_noon = 720.0 - 4.0 * lon_deg - eq_time;
                    self.sunrise_min = wrap_minutes(solar_noon - 4.0 * ha_deg);
                    self.sunset_min = wrap_minutes(solar_noon + 4.0 * ha_deg);
                    self.state = 1;
                }
            }
        }

        match self.state {
            2 => 0.0,
            3 => 1.0,
            _ => {
                let now = (tod_secs as f32) / 60.0;
                let day_len = wrap_minutes(self.sunset_min - self.sunrise_min);
                let night_len = 1440.0 - day_len;
                if fade_mins > 0 {
                    let half = ((fade_mins as f32) * 0.5)
                        .min(day_len * 0.5)
                        .min(night_len * 0.5);
                    if half > 0.0 {
                        let past_sunset = signed_minute_diff(now, self.sunset_min);
                        if past_sunset.abs() <= half {
                            return (0.5 + past_sunset / (2.0 * half)).clamp(0.0, 1.0);
                        }
                        let past_sunrise = signed_minute_diff(now, self.sunrise_min);
                        if past_sunrise.abs() <= half {
                            return (0.5 - past_sunrise / (2.0 * half)).clamp(0.0, 1.0);
                        }
                    }
                }
                let since_rise = wrap_minutes(now - self.sunrise_min);
                if since_rise < day_len { 0.0 } else { 1.0 }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dst_london_and_nyc() {
        // 2026-07-15 12:00:00 UTC -> London BST (+1h), New York EDT (-4h)
        let july = 1_784_116_800u32;
        assert_eq!(local_offset_secs(july, "Europe/London", 0), 3600);
        assert_eq!(local_offset_secs(july, "America/New_York", 0), -4 * 3600);
        // 2026-01-15 12:00:00 UTC -> London GMT (0h), New York EST (-5h)
        let jan = 1_768_478_400u32;
        assert_eq!(local_offset_secs(jan, "Europe/London", 0), 0);
        assert_eq!(local_offset_secs(jan, "America/New_York", 0), -5 * 3600);
        // Southern hemisphere: Sydney in Jan (+11h AEDT) vs Jul (+10h AEST)
        assert_eq!(local_offset_secs(jan, "Australia/Sydney", 0), 11 * 3600);
        assert_eq!(local_offset_secs(july, "Australia/Sydney", 0), 10 * 3600);
    }

    #[test]
    fn test_solar_london() {
        // 2026-07-15 12:00:00 UTC (midday in London -> daytime 0.0)
        assert_eq!(sun_night_fraction(1_784_116_800, 51.5074, -0.1278, 30), 0.0);
        // 2026-07-15 00:30:00 UTC (midnight in London -> nighttime 1.0)
        assert_eq!(sun_night_fraction(1_784_075_400, 51.5074, -0.1278, 30), 1.0);
    }

    #[test]
    fn test_lookup_city() {
        let (name, lat, lon, tz) = lookup_city("belfast").expect("Belfast preset");
        assert_eq!(name, "Belfast");
        assert!((lat - 54.5973).abs() < 0.001);
        assert!((lon - (-5.9301)).abs() < 0.001);
        assert_eq!(tz, "Europe/London");
        assert!(resolve_posix_tz(tz).is_some());
        assert_eq!(lookup_city("new_york").map(|c| c.0), Some("New York"));
        assert!(lookup_city("atlantis").is_none());
    }

    #[test]
    fn test_local_datetime_known_epochs() {
        // 1970-01-01 00:00:00 UTC -> Thursday (dow=4)
        assert_eq!(local_datetime(0), (1970, 1, 1, 4, 0, 0, 0));
        // 2024-02-29 12:34:56 UTC (leap day, Thursday dow=4)
        let leap_day = 1_709_210_096i64;
        assert_eq!(local_datetime(leap_day), (2024, 2, 29, 4, 12, 34, 56));
        // 2025-03-01 00:00:00 UTC (Saturday dow=6)
        let mar1_2025 = 1_740_787_200i64;
        assert_eq!(local_datetime(mar1_2025), (2025, 3, 1, 6, 0, 0, 0));
        // 2026-07-04 23:59:59 UTC (Saturday dow=6)
        let jul4_2026 = 1_783_209_599i64;
        assert_eq!(local_datetime(jul4_2026), (2026, 7, 4, 6, 23, 59, 59));
    }
}
