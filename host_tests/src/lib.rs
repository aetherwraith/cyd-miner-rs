#![allow(dead_code)]

#[path = "../../src/net_util.rs"]
pub mod net_util;
#[path = "../../src/logs.rs"]
pub mod logs;
#[path = "../../src/time.rs"]
pub mod time;
#[path = "../../src/config.rs"]
pub mod config;
#[path = "../../src/migrate.rs"]
pub mod migrate;
#[path = "../../src/stratum.rs"]
pub mod stratum;

pub mod sha256_miner {
    const IV: [u32; 8] = [
        0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a,
        0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
    ];
    const K: [u32; 64] = [
        0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
        0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
        0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
        0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
        0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
        0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
        0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
        0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
    ];
    fn compress(state: &mut [u32; 8], block: &[u8]) {
        let mut w = [0u32; 64];
        for (j, ch) in block[..64].as_chunks::<4>().0.iter().enumerate() {
            w[j] = u32::from_be_bytes(*ch);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for r in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[r]).wrapping_add(w[r]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    }
    #[derive(Clone, Copy)]
    pub struct Sha256State {
        state: [u32; 8],
        buf: [u8; 64],
        buf_len: usize,
        total_len: u64,
    }
    impl Sha256State {
        pub const fn new() -> Self {
            Self { state: IV, buf: [0; 64], buf_len: 0, total_len: 0 }
        }
        pub fn update(&mut self, mut data: &[u8]) {
            self.total_len += data.len() as u64;
            if self.buf_len > 0 {
                let need = (64 - self.buf_len).min(data.len());
                self.buf[self.buf_len..self.buf_len + need].copy_from_slice(&data[..need]);
                self.buf_len += need;
                data = &data[need..];
                if self.buf_len == 64 {
                    compress(&mut self.state, &self.buf);
                    self.buf_len = 0;
                }
            }
            while data.len() >= 64 {
                compress(&mut self.state, &data[..64]);
                data = &data[64..];
            }
            if !data.is_empty() {
                self.buf[..data.len()].copy_from_slice(data);
                self.buf_len = data.len();
            }
        }
        pub fn finalize(mut self) -> [u8; 32] {
            let bits = self.total_len * 8;
            self.buf[self.buf_len] = 0x80;
            self.buf_len += 1;
            if self.buf_len > 56 {
                self.buf[self.buf_len..64].fill(0);
                compress(&mut self.state, &self.buf);
                self.buf_len = 0;
            }
            self.buf[self.buf_len..56].fill(0);
            self.buf[56..64].copy_from_slice(&bits.to_be_bytes());
            compress(&mut self.state, &self.buf);
            let mut out = [0u8; 32];
            for (i, w) in self.state.iter().enumerate() {
                out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
            }
            out
        }
    }
    impl Default for Sha256State {
        fn default() -> Self {
            Self::new()
        }
    }
    pub fn sha256(data: &[u8]) -> [u8; 32] {
        let mut s = Sha256State::new();
        s.update(data);
        s.finalize()
    }
    pub fn sha256d(data: &[u8]) -> [u8; 32] {
        sha256(&sha256(data))
    }

    #[derive(Clone, Copy)]
    pub struct HmacSha256 {
        inner: Sha256State,
        opad: [u8; 64],
    }

    impl HmacSha256 {
        pub fn new(key: &[u8]) -> Self {
            let mut kblk = [0u8; 64];
            if key.len() > 64 {
                kblk[..32].copy_from_slice(&sha256(key));
            } else {
                kblk[..key.len()].copy_from_slice(key);
            }
            let mut ipad = [0u8; 64];
            let mut opad = [0u8; 64];
            for i in 0..64 {
                ipad[i] = kblk[i] ^ 0x36;
                opad[i] = kblk[i] ^ 0x5C;
            }
            let mut inner = Sha256State::new();
            inner.update(&ipad);
            Self { inner, opad }
        }
        pub fn update(&mut self, data: &[u8]) {
            self.inner.update(data);
        }
        pub fn finalize(self) -> [u8; 32] {
            let inner_hash = self.inner.finalize();
            let mut outer = Sha256State::new();
            outer.update(&self.opad);
            outer.update(&inner_hash);
            outer.finalize()
        }
    }

    pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
        let mut diff = 0u8;
        for i in 0..32 {
            diff |= a[i] ^ b[i];
        }
        diff == 0
    }
}

extern crate alloc;

pub use net_util::*;

pub fn write_json_str(out: &mut dyn core::fmt::Write, s: &str) -> core::fmt::Result {
    out.write_char('"')?;
    write_json_escaped(out, s)?;
    out.write_char('"')
}

pub fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    let mut end = 0usize;
    for (i, ch) in s.char_indices() {
        let next = i + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    &s[..end]
}

pub fn hstr<const N: usize>(s: &str) -> heapless::String<N> {
    let mut out = heapless::String::new();
    let _ = out.push_str(truncate_utf8(s, N));
    out
}

pub fn write_json_escaped(out: &mut dyn core::fmt::Write, s: &str) -> core::fmt::Result {
    for c in s.chars() {
        match c {
            '"' => out.write_str("\\\"")?,
            '\\' => out.write_str("\\\\")?,
            '\n' => out.write_str("\\n")?,
            '\r' => out.write_str("\\r")?,
            '\t' => out.write_str("\\t")?,
            c if (c as u32) < 0x20 => write!(out, "\\u{:04x}", c as u32)?,
            c => out.write_char(c)?,
        }
    }
    Ok(())
}

pub struct SliceWriter<'a> {
    buf: &'a mut [u8],
    pub len: usize,
    pub overflowed: bool,
}

impl<'a> SliceWriter<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self {
            buf,
            len: 0,
            overflowed: false,
        }
    }
}

impl core::fmt::Write for SliceWriter<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        if self.overflowed {
            return Err(core::fmt::Error);
        }
        let b = s.as_bytes();
        if self.len.saturating_add(b.len()) > self.buf.len() {
            self.overflowed = true;
            return Err(core::fmt::Error);
        }
        self.buf[self.len..self.len + b.len()].copy_from_slice(b);
        self.len += b.len();
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::field_reassign_with_default)]
mod roundtrip_tests {
    use super::config::MinerConfig;
    use core::fmt::Write;

    #[test]
    fn miner_config_json_roundtrip() {
        let mut cfg = MinerConfig::default();
        cfg.ssid = crate::hstr("Test\"WiFi\\AP");
        cfg.wifi_pw = crate::hstr("secret\\123");
        cfg.pool_port = 13337;
        cfg.best_diff = 42.125;
        cfg.touch_cal = [210, 3910, 250, 3850];
        cfg.accent_rgb = 0x112233;
        cfg.temp_offset = -6;
        cfg.night_dim = true;
        cfg.env_temp_offset = -1.75;
        cfg.env_idle_offset = -0.5;
        cfg.env_temp_limit = 28.5;
        cfg.qnh_hpa = 1021.35;
        cfg.auto_qnh = false;
        cfg.use_fahrenheit = true;
        cfg.mining_enabled = false;
        cfg.env_auto_cycle = true;
        cfg.env_cycle_secs = 15;
        cfg.chain_api_url = crate::hstr("http://192.168.4.10:3006");
        let discord_url = "https://discord.com/api/webhooks/1234567890123456789/abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-abcd";
        assert!(discord_url.len() >= 120);
        cfg.alert_url = crate::hstr(discord_url);
        cfg.night_start_mins = 22 * 60;
        cfg.night_end_mins = 7 * 60;
        cfg.ota_require_sha256 = true;
        cfg.mine_start_mins = 23 * 60;
        cfg.mine_end_mins = 7 * 60;
        cfg.ntp_host = crate::hstr("192.168.4.1");
        cfg.ota_hmac_key = crate::hstr("super-secret-hmac-key");
        cfg.dac_chime = true;
        cfg.local_only_chain = true;
        cfg.night_clock = true;
        cfg.st7789 = true;
        cfg.bgr_display = true;
        cfg.clock_12h = true;
        cfg.night_clock_color = 2;
        cfg.co2_alert_ppm = 1400;
        cfg.mold_alert = true;
        cfg.ina_shunt_mohm = 50;
        let mut buf: heapless::String<3584> = heapless::String::new();
        cfg.write_json(false, &mut buf).unwrap();
        assert!(buf.write_str("").is_ok());
        let parsed = MinerConfig::from_json(&buf).expect("parse roundtrip");
        assert_eq!(parsed.ssid.as_str(), cfg.ssid.as_str());
        assert_eq!(parsed.wifi_pw.as_str(), cfg.wifi_pw.as_str());
        assert_eq!(parsed.pool_port, 13337);
        assert!((parsed.best_diff - 42.125).abs() < 1e-6);
        assert_eq!(parsed.touch_cal, [210, 3910, 250, 3850]);
        assert_eq!(parsed.accent_rgb, 0x112233);
        assert_eq!(parsed.temp_offset, -6);
        assert!(parsed.night_dim);
        assert!((parsed.env_temp_offset + 1.75).abs() < 0.01);
        assert!((parsed.env_idle_offset + 0.5).abs() < 0.01);
        assert!((parsed.env_temp_limit - 28.5).abs() < 0.05);
        assert!((parsed.qnh_hpa - 1021.35).abs() < 0.01);
        assert!(!parsed.auto_qnh);
        assert!(parsed.use_fahrenheit);
        assert!(!parsed.mining_enabled);
        assert!(parsed.env_auto_cycle);
        assert_eq!(parsed.env_cycle_secs, 15);
        assert_eq!(parsed.chain_api_url.as_str(), "http://192.168.4.10:3006");
        assert_eq!(parsed.alert_url.as_str(), discord_url);
        assert_eq!(parsed.night_start_mins, 1320);
        assert_eq!(parsed.night_end_mins, 420);
        assert!(parsed.ota_require_sha256);
        assert_eq!(parsed.mine_start_mins, 1380);
        assert_eq!(parsed.mine_end_mins, 420);
        assert_eq!(parsed.ntp_host.as_str(), "192.168.4.1");
        assert_eq!(parsed.ota_hmac_key.as_str(), "super-secret-hmac-key");
        assert!(parsed.dac_chime);
        assert!(parsed.local_only_chain);
        assert!(parsed.night_clock);
        assert!(parsed.st7789);
        assert!(parsed.bgr_display);
        assert!(parsed.clock_12h);
        assert_eq!(parsed.night_clock_color, 2);
        assert_eq!(parsed.co2_alert_ppm, 1400);
        assert!(parsed.mold_alert);
        assert_eq!(parsed.ina_shunt_mohm, 50);
        // Verify ota_hmac_key is masked when mask_secrets = true
        let mut masked: heapless::String<3584> = heapless::String::new();
        cfg.write_json(true, &mut masked).unwrap();
        assert!(masked.contains(r#""ota_hmac_key":"********""#));
        assert!(!masked.contains("super-secret-hmac-key"));

        // set_city returns false when city already matches
        let mut c2 = MinerConfig::default();
        assert!(c2.set_city("Belfast", true));
        assert!(!c2.set_city("Belfast", true));
    }

    #[test]
    fn worst_case_miner_config_fits_flash_buf() {
        let mut cfg = MinerConfig::default();
        cfg.ssid = crate::hstr("S".repeat(32).as_str());
        cfg.wifi_pw = crate::hstr("P".repeat(64).as_str());
        cfg.pool_host = crate::hstr("h".repeat(64).as_str());
        cfg.pool_port = 65535;
        cfg.wallet = crate::hstr("w".repeat(96).as_str());
        cfg.worker = crate::hstr("k".repeat(24).as_str());
        cfg.pool_pw = crate::hstr("x".repeat(32).as_str());
        cfg.backup_pool_host = crate::hstr("b".repeat(64).as_str());
        cfg.backup_pool_port = 65535;
        cfg.backup_wallet = crate::hstr("v".repeat(96).as_str());
        cfg.backup_worker = crate::hstr("j".repeat(24).as_str());
        cfg.backup_pool_pw = crate::hstr("y".repeat(32).as_str());
        cfg.mqtt_host = crate::hstr("m".repeat(64).as_str());
        cfg.mqtt_topic = crate::hstr("t".repeat(40).as_str());
        cfg.mqtt_user = crate::hstr("u".repeat(32).as_str());
        cfg.mqtt_pass = crate::hstr("q".repeat(64).as_str());
        cfg.timezone = crate::hstr("Z".repeat(48).as_str());
        cfg.hostname = crate::hstr("n".repeat(24).as_str());
        cfg.static_ip = crate::hstr("255.255.255.254");
        cfg.static_gw = crate::hstr("255.255.255.254");
        cfg.static_mask = crate::hstr("255.255.255.0");
        cfg.static_dns = crate::hstr("255.255.255.254");
        cfg.auth_pass = crate::hstr("a".repeat(32).as_str());
        cfg.chain_api_url = crate::hstr("c".repeat(96).as_str());
        cfg.alert_url = crate::hstr("u".repeat(160).as_str());
        cfg.night_start_mins = 1320;
        cfg.night_end_mins = 420;
        cfg.ota_require_sha256 = true;
        cfg.mine_start_mins = 1380;
        cfg.mine_end_mins = 420;
        cfg.ntp_host = crate::hstr("n".repeat(48).as_str());
        cfg.ota_hmac_key = crate::hstr("k".repeat(32).as_str());
        cfg.dac_chime = true;
        cfg.local_only_chain = true;
        cfg.night_clock = true;
        cfg.st7789 = true;
        cfg.bgr_display = true;
        cfg.clock_12h = true;
        cfg.night_clock_color = 3;
        cfg.co2_alert_ppm = 5000;
        cfg.mold_alert = true;
        cfg.ina_shunt_mohm = 5000;
        cfg.tls_pin = crate::hstr("a".repeat(64).as_str());
        cfg.best_diff = 1.23e18;
        cfg.shares_ok_total = u32::MAX;
        cfg.shares_rej_total = u32::MAX;
        cfg.shares_stale_total = u32::MAX;
        let mut raw = [0u8; 4096 - 16];
        let mut sw = crate::SliceWriter::new(&mut raw);
        cfg.write_json(false, &mut sw)
            .expect("worst-case MinerConfig must fit in 4096 - 16 bytes");
        assert!(!sw.overflowed);
        assert!(sw.len < 3600, "unexpectedly huge config JSON: {} B", sw.len);

        // Masked /api/config must fit comfortably in web.rs's 3200 B lazy io_buf
        let mut web_raw = [0u8; 3200];
        let mut wsw = crate::SliceWriter::new(&mut web_raw);
        cfg.write_json(true, &mut wsw)
            .expect("worst-case masked MinerConfig must fit in 3200 B web io_buf");
        assert!(!wsw.overflowed);
    }

    #[test]
    fn slice_writer_overflow_latch_and_http_header_fit() {
        let mut tiny = [0u8; 8];
        let mut sw = crate::SliceWriter::new(&mut tiny);
        assert!(sw.write_str("hello").is_ok());
        assert!(sw.write_str("world!").is_err());
        assert!(sw.overflowed);
        assert!(sw.write_str("x").is_err());
        let n = sw.len;
        assert_eq!(&tiny[..n], b"hello");

        // Regression test for v1.1.0 String<240> gzip+ETag header truncation bug!
        let mut gz_hdr: heapless::String<320> = heapless::String::new();
        write!(
            gz_hdr,
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Encoding: gzip\r\nVary: Accept-Encoding\r\nCache-Control: public, max-age=300\r\nETag: \"0123456789abcdef\"\r\nContent-Length: 99999\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n"
        )
        .expect("worst-case gzipped HTML header must fit cleanly in String<320>");
        assert!(gz_hdr.ends_with("\r\n\r\n"));
        assert!(gz_hdr.len() > 240 && gz_hdr.len() < 280);

        // Verify OPTIONS CORS preflight header fits cleanly in web.rs's String<384>
        let mut hdr: heapless::String<384> = heapless::String::new();
        let extra = "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Authorization, Content-Type, X-Api-Key, X-Firmware-Sha256, X-Firmware-Sig\r\nAccess-Control-Max-Age: 600\r\n";
        write!(
            hdr,
            "HTTP/1.1 204 No Content\r\nContent-Type: text/plain\r\n{}Content-Length: 0\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n",
            extra
        )
        .expect("OPTIONS header must fit in 384 B");
        assert!(hdr.contains("Access-Control-Allow-Origin: *"));
        assert!(hdr.ends_with("\r\n\r\n"));
    }

    #[test]
    fn miner_config_ignores_json_nulls_and_empty_mask() {
        let js = r#"{"ssid":"MyNet","wifi_pw":null,"pool_host":"pool.example","pool_port":null,"worker":"rig1","auth_pass":""}"#;
        let cfg = MinerConfig::from_json(js).expect("parse with nulls");
        assert_eq!(cfg.ssid.as_str(), "MyNet");
        assert!(cfg.wifi_pw.is_empty());
        assert_eq!(cfg.pool_port, MinerConfig::default().pool_port);
        assert_eq!(cfg.worker.as_str(), "rig1");

        let mut masked: heapless::String<3072> = heapless::String::new();
        cfg.write_json(true, &mut masked).unwrap();
        assert!(masked.contains(r#""wifi_pw":"""#));
        assert!(masked.contains(r#""auth_pass":"""#));
    }

    #[test]
    fn net_util_hardening_checks() {
        assert!((crate::parse_f64_ascii("1.0e-5").unwrap() - 1.0e-5).abs() < 1e-12);
        assert!((crate::parse_f64_ascii("-0.000125E+3").unwrap() - (-0.125)).abs() < 1e-12);
        assert!(crate::parse_f64_ascii("1e").is_none());

        let mut out = [0u8; 32];
        let n = crate::unescape_json_bytes(r"hi \uD83D\uDE00!", &mut out, true).unwrap();
        assert_eq!(core::str::from_utf8(&out[..n]).unwrap(), "hi \u{1F600}!");

        assert!(crate::unescape_json_bytes(r"\uD83D", &mut out, true).is_err());

        assert!(crate::walk_json_object(r#"{"a":[1,2}}"#, |_, _| Ok(())).is_err());
        assert!(crate::walk_json_object(r#"{"a":{"b":1]}"#, |_, _| Ok(())).is_err());

        assert!(crate::parse_content_length(b"Content-Length: 12abc\r\n").is_err());
        assert_eq!(crate::parse_content_length(b"Content-Length: 4096\r\n"), Ok(Some(4096)));

        let f_day = super::time::sun_night_fraction(1_784_116_800, 51.5074, -0.1278, 0);
        let f_night = super::time::sun_night_fraction(1_784_075_400, 51.5074, -0.1278, 0);
        assert_eq!(f_day, 0.0);
        assert_eq!(f_night, 1.0);
    }

    #[test]
    fn fixed_night_window_and_hhmm_parsing() {
        use super::time::{fixed_night_fraction, parse_hhmm_mins};

        assert_eq!(parse_hhmm_mins("00:00"), Some(0));
        assert_eq!(parse_hhmm_mins("22:00"), Some(1320));
        assert_eq!(parse_hhmm_mins("07:30"), Some(450));
        assert_eq!(parse_hhmm_mins("24:00"), None);
        assert_eq!(parse_hhmm_mins("12:60"), None);
        assert_eq!(parse_hhmm_mins("+9:+5"), None);
        assert_eq!(parse_hhmm_mins("bad"), None);

        assert_eq!(fixed_night_fraction(12.0 * 60.0, 1320, 420, 30), 0.0);
        assert_eq!(fixed_night_fraction(23.0 * 60.0, 1320, 420, 30), 1.0);
        assert_eq!(fixed_night_fraction(2.0 * 60.0, 1320, 420, 30), 1.0);
        assert!((fixed_night_fraction(22.0 * 60.0, 1320, 420, 30) - 0.5).abs() < 0.01);
        assert!((fixed_night_fraction(7.0 * 60.0, 1320, 420, 30) - 0.5).abs() < 0.01);
        let before_end = fixed_night_fraction(23.0 * 60.0 + 29.9, 23 * 60, 23 * 60 + 30, 60);
        let after_end = fixed_night_fraction(23.0 * 60.0 + 30.1, 23 * 60, 23 * 60 + 30, 60);
        assert!((before_end - after_end).abs() < 0.02, "jump: {} vs {}", before_end, after_end);
        assert_eq!(fixed_night_fraction(10.0 * 60.0, 480, 960, 0), 1.0);
        assert_eq!(fixed_night_fraction(18.0 * 60.0, 480, 960, 0), 0.0);
    }

    #[test]
    fn stratum_decoder_and_protocol_tests() {
        use super::stratum::{StratumEvent, StratumLineDecoder, compact_nbits_to_diff, hash_meets_nbits, parse_line};

        match parse_line(r#"{"id":1,"result":{"version-rolling":true,"version-rolling.mask":"ffffffff"},"error":null}"#, 1, 2) {
            StratumEvent::ConfigureOk { version_mask } => assert_eq!(version_mask, 0x1fff_e000),
            _ => panic!("expected ConfigureOk"),
        }

        match parse_line(r#"{"id":2,"result":[[["mining.notify","ab"]],"01020304",8],"error":null}"#, 1, 2) {
            StratumEvent::SubscribeOk(info) => {
                assert_eq!(info.extranonce1.as_slice(), &[1, 2, 3, 4]);
                assert_eq!(info.extranonce2_size, 8);
            }
            _ => panic!("expected SubscribeOk"),
        }

        match parse_line(r#"{"id":null,"method":"client.reconnect","params":[null,3334,5]}"#, 1, 2) {
            StratumEvent::Reconnect { host, port, wait_s } => {
                assert!(host.is_none());
                assert_eq!(port, Some(3334));
                assert_eq!(wait_s, 5);
            }
            _ => panic!("expected Reconnect"),
        }

        let mut dec = StratumLineDecoder::new();
        let big_cb1 = "aa".repeat(600);
        let notify = format!(
            "{{\"params\":[\"job42\",\"{}\",\"{}\",\"bb\",[],\"20000000\",\"1d00ffff\",\"65000000\",true],\"id\":null,\"method\":\"mining.notify\"}}\n",
            "00".repeat(32),
            big_cb1
        );
        let mut got_notify = None;
        for b in notify.bytes() {
            if let Some(ev) = dec.feed_byte(b, 1, 2) {
                got_notify = Some(ev);
            }
        }
        match got_notify {
            Some(StratumEvent::Notify(j)) => {
                assert_eq!(j.job_id.as_str(), "job42");
                assert!(j.clean_jobs);
                assert_eq!(j.nbits, [0x1d, 0x00, 0xff, 0xff]);
            }
            _ => panic!("expected streaming Notify for oversized coinb1"),
        }

        match parse_line(r#"{"id":5,"method":"","result":false,"error":[21,"Job not found",null]}"#, 1, 2) {
            StratumEvent::ShareReply { id, accepted, stale, error } => {
                assert_eq!(id, 5);
                assert!(!accepted);
                assert!(stale);
                assert_eq!(error.as_deref(), Some("Job not found"));
            }
            _ => panic!("expected ShareReply"),
        }

        assert!((compact_nbits_to_diff(&[0x1d, 0x00, 0xff, 0xff]) - 1.0).abs() < 1e-6);
        let mut easy_hash = [0u8; 32];
        easy_hash[27] = 0xFE;
        assert!(hash_meets_nbits(&easy_hash, &[0x1d, 0x00, 0xff, 0xff]));
        easy_hash[28] = 0x01;
        assert!(!hash_meets_nbits(&easy_hash, &[0x1d, 0x00, 0xff, 0xff]));
    }

    #[test]
    fn config_resolved_coin_and_pool_params() {
        let mut cfg = MinerConfig::default();
        cfg.coin = crate::hstr("auto");
        cfg.pool_host = crate::hstr("workbench.pool.io");
        cfg.wallet = crate::hstr("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
        assert_eq!(cfg.resolved_coin(false), "btc");
        cfg.pool_host = crate::hstr("bch.nexuspool.io");
        assert_eq!(cfg.resolved_coin(false), "bch");
        cfg.pool_host = crate::hstr("pool.example.com");
        cfg.wallet = crate::hstr("qp97c55nspk0jgd6swf5h06lrygshflsvg6seeay6m");
        assert_eq!(cfg.resolved_coin(false), "bch");
    }

    #[test]
    fn appended_sha_sliding_tail_across_chunk_sizes() {
        use super::sha256_miner::Sha256State;

        fn feed_appended(sha: &mut Sha256State, tail: &mut [u8; 32], tail_len: &mut usize, data: &[u8]) {
            let total = *tail_len + data.len();
            if total <= 32 {
                tail[*tail_len..total].copy_from_slice(data);
                *tail_len = total;
                return;
            }
            let flush = total - 32;
            if flush >= *tail_len {
                if *tail_len > 0 {
                    sha.update(&tail[..*tail_len]);
                }
                let from_data = flush - *tail_len;
                if from_data > 0 {
                    sha.update(&data[..from_data]);
                }
                tail.copy_from_slice(&data[from_data..]);
            } else {
                sha.update(&tail[..flush]);
                let keep = *tail_len - flush;
                tail.copy_within(flush..*tail_len, 0);
                tail[keep..keep + data.len()].copy_from_slice(data);
            }
            *tail_len = 32;
        }

        let mut payload = [0u8; 512];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = (i.wrapping_mul(37).wrapping_add(13)) as u8;
        }
        let digest = super::sha256_miner::sha256(&payload);
        let mut full = [0u8; 544];
        full[..512].copy_from_slice(&payload);
        full[512..].copy_from_slice(&digest);

        for chunk_sz in [1usize, 7, 17, 32, 33, 64, 129, 544] {
            let mut sha = Sha256State::new();
            let mut tail = [0u8; 32];
            let mut tail_len = 0usize;
            for ch in full.chunks(chunk_sz) {
                feed_appended(&mut sha, &mut tail, &mut tail_len, ch);
            }
            assert_eq!(tail_len, 32, "chunk_sz={}", chunk_sz);
            assert_eq!(tail, digest, "tail mismatch for chunk_sz={}", chunk_sz);
            assert_eq!(sha.finalize(), digest, "sha mismatch for chunk_sz={}", chunk_sz);
        }
    }

    #[test]
    fn log_ring_multibyte_utf8_seam_preserves_following_chars() {
        let p1: &[u8] = b"ok\xC3";
        let p2: &[u8] = b"\xA9\xE2\x82\xAC!";
        let mut out = heapless::String::<64>::new();
        let tail1 = &p1[2..];
        let mut take2 = 0usize;
        while take2 < p2.len() && take2 < 3 && (p2[take2] & 0xC0) == 0x80 {
            take2 += 1;
        }
        assert_eq!(take2, 1);
        let mut seam = [0u8; 7];
        seam[..tail1.len()].copy_from_slice(tail1);
        seam[tail1.len()..tail1.len() + take2].copy_from_slice(&p2[..take2]);
        let _ = out.push_str(core::str::from_utf8(&p1[..2]).unwrap());
        let _ = out.push_str(core::str::from_utf8(&seam[..tail1.len() + take2]).unwrap());
        let _ = out.push_str(core::str::from_utf8(&p2[take2..]).unwrap());
        assert_eq!(out.as_str(), "oké€!");
    }

    #[test]
    fn v103_stratum_version_mask_error_and_stale_code_21() {
        use super::stratum::{StratumEvent, parse_line};

        match parse_line(r#"{"id":null,"method":"mining.set_version_mask","params":["ffffffff"]}"#, 1, 2) {
            StratumEvent::SetVersionMask(m) => assert_eq!(m, 0x1fff_e000),
            _ => panic!("expected SetVersionMask"),
        }
        match parse_line(r#"{"id":1,"result":{"version-rolling":true,"version-rolling.mask":"1fffe000"},"error":[20,"denied",null]}"#, 1, 2) {
            StratumEvent::ConfigureOk { version_mask } => assert_eq!(version_mask, 0),
            _ => panic!("expected ConfigureOk(0) on error"),
        }
        match parse_line(r#"{"id":9,"result":false,"error":[21,"unknown-work",null]}"#, 1, 2) {
            StratumEvent::ShareReply { id, accepted, stale, .. } => {
                assert_eq!(id, 9);
                assert!(!accepted);
                assert!(stale);
            }
            _ => panic!("expected stale ShareReply for code 21"),
        }
    }

    #[test]
    fn v103_time_posix_overflow_and_solar_nan() {
        use super::time::{SolarCache, local_offset_secs};

        assert_eq!(local_offset_secs(1_780_000_000, "FOO9999999", 60), 3600);
        assert_eq!(local_offset_secs(1_780_000_000, "IST-5:30", 0), 5 * 3600 + 30 * 60);

        let mut sc = SolarCache::new();
        assert_eq!(sc.night_fraction(1_780_000_000, f32::NAN, 0.0, 30), 0.0);
        assert_eq!(sc.night_fraction(1_780_000_000, 51.5, f32::INFINITY, 30), 0.0);
        assert_eq!(sc.night_fraction(1_781_524_800, 75.0, 0.0, 30), 0.0);
        assert_eq!(sc.night_fraction(1_797_336_000, 75.0, 0.0, 30), 1.0);
    }

    #[test]
    fn v103_net_util_deep_negative_exp_and_wifi_pw_bounds() {
        let v = crate::parse_f64_ascii("1.000000000000000000e-291").unwrap();
        assert!(v > 0.5e-291 && v < 1.5e-291, "got {}", v);

        assert!(super::config::is_valid_wifi_pw(""));
        assert!(!super::config::is_valid_wifi_pw("1234567"));
        assert!(super::config::is_valid_wifi_pw("12345678"));
        assert!(super::config::is_valid_wifi_pw(&"a".repeat(64)));
        assert!(!super::config::is_valid_wifi_pw(&"a".repeat(65)));
    }

    #[test]
    fn v110_hmac_sha256_rfc4231_and_ct_eq() {
        use super::sha256_miner::{HmacSha256, ct_eq_32};

        fn hex32(b: [u8; 32]) -> String {
            b.iter().map(|x| format!("{:02x}", x)).collect()
        }

        let mut h1 = HmacSha256::new(&[0x0bu8; 20]);
        h1.update(b"Hi ");
        h1.update(b"There");
        let d1 = h1.finalize();
        assert_eq!(
            hex32(d1),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert!(ct_eq_32(&d1, &d1));
        let mut d1_flip = d1;
        d1_flip[31] ^= 1;
        assert!(!ct_eq_32(&d1, &d1_flip));

        let mut h2 = HmacSha256::new(b"Jefe");
        h2.update(b"what do ya want for nothing?");
        assert_eq!(
            hex32(h2.finalize()),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        let mut h6 = HmacSha256::new(&[0xaau8; 131]);
        h6.update(b"Test Using Larger Than Block-Size Key - Hash Key First");
        assert_eq!(
            hex32(h6.finalize()),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn v110_scheduled_mining_and_abs_humidity() {
        use super::time::fixed_night_fraction;

        assert!(fixed_night_fraction(23.5 * 60.0, 23 * 60, 7 * 60, 0) >= 0.5);
        assert!(fixed_night_fraction(3.0 * 60.0, 23 * 60, 7 * 60, 0) >= 0.5);
        assert!(fixed_night_fraction(14.0 * 60.0, 23 * 60, 7 * 60, 0) < 0.5);
        assert!(fixed_night_fraction(12.0 * 60.0, 9 * 60, 17 * 60, 0) >= 0.5);
        assert!(fixed_night_fraction(20.0 * 60.0, 9 * 60, 17 * 60, 0) < 0.5);

        let abs_h = |t: f32, rh: f32| -> f32 {
            let es = 6.112 * ((17.67 * t) / (t + 243.5)).exp();
            (es * rh * 2.1674) / (273.15 + t)
        };
        assert!((abs_h(20.0, 50.0) - 8.64).abs() < 0.15);
        assert!((abs_h(25.0, 80.0) - 18.43).abs() < 0.2);
    }

    #[test]
    fn v120_parse_stratum_host_tls_schemes() {
        use super::stratum::parse_stratum_host;

        assert_eq!(parse_stratum_host("stratum+ssl://solo.ckpool.org"), ("solo.ckpool.org", true));
        assert_eq!(parse_stratum_host("stratum+tls://pool.example.com/"), ("pool.example.com", true));
        assert_eq!(parse_stratum_host("tls://eu.stratum.braiins.com"), ("eu.stratum.braiins.com", true));
        assert_eq!(parse_stratum_host("SSL://POOL.TEST/"), ("POOL.TEST", true));
        assert_eq!(parse_stratum_host("stratum+tcp://public-pool.io"), ("public-pool.io", false));
        assert_eq!(parse_stratum_host("tcp://192.168.4.10"), ("192.168.4.10", false));
        assert_eq!(parse_stratum_host("  public-pool.io/ "), ("public-pool.io", false));
    }

    #[test]
    fn v120_sensirion_crc8_co2_and_bh1750_math() {
        // Sensirion datasheet CRC-8 (poly 0x31, init 0xFF): [0xBE, 0xEF] -> 0x92
        fn sensirion_crc8(bytes: &[u8]) -> u8 {
            let mut crc = 0xFFu8;
            for &b in bytes {
                crc ^= b;
                for _ in 0..8 {
                    crc = if (crc & 0x80) != 0 { (crc << 1) ^ 0x31 } else { crc << 1 };
                }
            }
            crc
        }
        assert_eq!(sensirion_crc8(&[0xBE, 0xEF]), 0x92);
        assert_eq!(sensirion_crc8(&[0x00, 0x00]), 0x81);

        // SHT4x conversion check: raw_t = 0x6666 (~25.0C), raw_rh = 0x8000 (~56.5% RH)
        let t_c = -45.0f32 + 175.0 * (0x6666u16 as f32) / 65535.0;
        let rh = (-6.0f32 + 125.0 * (0x8000u16 as f32) / 65535.0).clamp(0.0, 100.0);
        assert!((t_c - 25.0).abs() < 0.05);
        assert!((rh - 56.5).abs() < 0.1);

        // BH1750 high-res conversion: raw / 1.2 lux
        let lux = 1200_f32 / 1.2;
        assert!((lux - 1000.0).abs() < 0.01);
    }

    #[test]
    fn v130_ina_power_aht20_mqtts_and_sd_csv_header() {
        // INA226 & INA219 decode math (mirrors env::decode_ina_power)
        fn decode_ina_power(is_226: bool, bus_raw: u16, shunt_raw: i16, shunt_mohm: u16) -> (f32, f32, f32) {
            let shunt_ohm = (shunt_mohm.clamp(1, 5000) as f32) / 1000.0;
            let (bus_v, shunt_mv) = if is_226 {
                ((bus_raw as f32) * 0.00125, (shunt_raw as f32) * 0.0025)
            } else {
                (((bus_raw >> 3) as f32) * 0.004, (shunt_raw as f32) * 0.01)
            };
            let current_ma = (shunt_mv / shunt_ohm).max(0.0);
            let power_w = (bus_v * current_ma) / 1000.0;
            (bus_v, current_ma, power_w)
        }
        // INA226: 4000 * 1.25mV = 5.00V; 10000 * 2.5uV = 25.0mV across 100mOhm -> 250mA, 1.25W
        let (v226, ma226, w226) = decode_ina_power(true, 4000, 10000, 100);
        assert!((v226 - 5.0).abs() < 0.01);
        assert!((ma226 - 250.0).abs() < 0.1);
        assert!((w226 - 1.25).abs() < 0.01);
        // INA219: (1250 << 3) -> 5.00V; 2500 * 10uV = 25.0mV across 50mOhm -> 500mA, 2.50W
        let (v219, ma219, w219) = decode_ina_power(false, 1250 << 3, 2500, 50);
        assert!((v219 - 5.0).abs() < 0.01);
        assert!((ma219 - 500.0).abs() < 0.1);
        assert!((w219 - 2.50).abs() < 0.01);

        // AHT20 20-bit bit-unpacking (50% RH -> raw_h = 0x80000; 25C -> raw_t = 0x60000)
        let ab: [u8; 6] = [0x18, 0x80, 0x00, 0x06, 0x00, 0x00];
        let raw_h = ((ab[1] as u32) << 12) | ((ab[2] as u32) << 4) | ((ab[3] as u32) >> 4);
        let raw_t = (((ab[3] & 0x0F) as u32) << 16) | ((ab[4] as u32) << 8) | (ab[5] as u32);
        let rh = (raw_h as f32) * 100.0 / 1_048_576.0;
        let tc = (raw_t as f32) * 200.0 / 1_048_576.0 - 50.0;
        assert!((rh - 50.0).abs() < 0.01);
        assert!((tc - 25.0).abs() < 0.01);

        // mqtts:// host parser logic (mirrors mqtt::parse_mqtt_host)
        fn parse_mqtt_host(raw: &str) -> (&str, bool) {
            let s = raw.trim_ascii();
            for pfx in ["mqtts://", "tls://", "ssl://"] {
                if let Some(rest) = crate::strip_prefix_ascii_case(s, pfx) {
                    return (rest.trim_end_matches('/'), true);
                }
            }
            for pfx in ["mqtt://", "tcp://"] {
                if let Some(rest) = crate::strip_prefix_ascii_case(s, pfx) {
                    return (rest.trim_end_matches('/'), false);
                }
            }
            (s.trim_end_matches('/'), false)
        }
        assert_eq!(parse_mqtt_host("mqtts://broker.hivemq.com/"), ("broker.hivemq.com", true));
        assert_eq!(parse_mqtt_host("TLS://192.168.4.10"), ("192.168.4.10", true));
        assert_eq!(parse_mqtt_host("mqtt://homeassistant.local/"), ("homeassistant.local", false));
        assert_eq!(parse_mqtt_host("  192.168.4.5/ "), ("192.168.4.5", false));

        // GET /api/sd/csv header must fit comfortably in String<384>
        let mut hdr: heapless::String<384> = heapless::String::new();
        write!(
            hdr,
            "HTTP/1.1 200 OK\r\nContent-Type: text/csv; charset=utf-8\r\nContent-Disposition: attachment; filename=\"cydlog.csv\"\r\nCache-Control: no-store\r\nContent-Length: {}\r\nVary: Origin\r\nAccess-Control-Allow-Origin: http://192.168.4.60\r\nConnection: close\r\n\r\n",
            16_777_216u32
        )
        .expect("SD CSV header must fit in String<384>");
        assert!(hdr.ends_with("\r\n\r\n"));
    }

    #[test]
    fn v140_apply_json_validate_urls_and_sensors() {
        let mut cfg = MinerConfig::default();
        let ap = cfg
            .apply_json(
                r#"{"bgr_display":true,"clock_12h":true,"night_clock_color":2,"co2_alert_ppm":1500,"mold_alert":true,"wifi_pw":"********","pool_host":"solo.ckpool.org","pool_port":3333}"#,
                true,
            )
            .expect("valid v1.4.0 patch");
        assert!(ap.any && ap.pool && !ap.wifi && !ap.ip);
        assert!(cfg.validate().is_ok());
        assert!(cfg.bgr_display && cfg.clock_12h && cfg.mold_alert);
        assert_eq!(cfg.night_clock_color, 2);
        assert_eq!(cfg.co2_alert_ppm, 1500);

        // Validation rejects port 0, short wifi_pw, and https chain_api_url
        let mut bad = MinerConfig::default();
        bad.apply_json(r#"{"pool_port":0}"#, true).unwrap();
        assert!(bad.validate().is_err());

        let mut bad2 = MinerConfig::default();
        bad2.apply_json(r#"{"chain_api_url":"https://mempool.space"}"#, true).unwrap();
        assert!(bad2.validate().is_err());

        // URL validator (shared across config/cli/web)
        assert!(crate::is_valid_http_url("http://192.168.4.10:3006/api", false));
        assert!(!crate::is_valid_http_url("https://mempool.space", false));
        assert!(crate::is_valid_http_url("https://ntfy.sh/test", true));
        assert!(!crate::is_valid_http_url("http://bad host/a", true));
        assert!(!crate::is_valid_http_url("http://192.168.1.1:0/a", true));

        // SHT3x & ENS160 math checks
        let sht3_t = -45.0f32 + 175.0 * (0x6666u16 as f32) / 65535.0;
        let sht3_rh = (100.0f32 * (0x8000u16 as f32) / 65535.0).clamp(0.0, 100.0);
        assert!((sht3_t - 25.0).abs() < 0.05);
        assert!((sht3_rh - 50.0).abs() < 0.05);
    }

    #[test]
    fn v150_real_logs_ring_wrap_and_incidents() {
        use super::logs;

        logs::clear_logs_for_test();
        // Fill past 3072 B ring boundary with multi-byte UTF-8 to exercise wrap & seam handling
        let line = "LOG-ENTRY-café-€-0123456789abcdef\n";
        for _ in 0..120 {
            logs::push_log_bytes_for_test(line.as_bytes());
        }
        let mut out = alloc::string::String::new();
        logs::read_logs(&mut out);
        assert!(out.len() <= 2048 && out.len() > 1900, "unexpected len {}", out.len());
        assert!(out.ends_with(line));
        assert!(out.contains("café-€"));

        // IncidentRing > 8 entries keeps newest 8 and emits valid JSON with `tag`
        for i in 0..11u32 {
            let tag = alloc::format!("event_num_{}", i);
            logs::record_incident(100 + i * 10, &tag);
        }
        let mut inc_js = alloc::string::String::new();
        logs::write_incidents_json(&mut inc_js);
        assert!(inc_js.starts_with('[') && inc_js.ends_with(']'));
        assert!(!inc_js.contains("event_num_0"));
        assert!(!inc_js.contains("event_num_2"));
        assert!(inc_js.contains(r#"{"up":130,"tag":"event_num_3"}"#));
        assert!(inc_js.contains(r#"{"up":200,"tag":"event_num_10"}"#));
    }

    #[test]
    fn v150_config_strict_tls_pin_led_order_and_url_tz_hardening() {
        let mut cfg = MinerConfig::default();
        // led_enabled / led_mode key-order independence: explicit led_mode always wins over legacy led_enabled
        cfg.apply_json(r#"{"led_mode":"steady","led_enabled":false}"#, true)
            .unwrap();
        assert!(cfg.led_enabled && cfg.led_mode.as_str() == "steady");
        cfg.apply_json(r#"{"led_enabled":false,"led_mode":"steady"}"#, true)
            .unwrap();
        assert!(cfg.led_enabled && cfg.led_mode.as_str() == "steady");
        cfg.apply_json(r#"{"led_enabled":false}"#, true).unwrap();
        assert!(!cfg.led_enabled && cfg.led_mode.as_str() == "off");
        cfg.apply_json(r#"{"led_enabled":true}"#, true).unwrap();
        assert!(cfg.led_enabled && cfg.led_mode.as_str() == "status");

        // Strict web rejections for invalid enum / hex fields
        assert!(cfg.apply_json(r#"{"currency":"doge"}"#, true).is_err());
        assert!(cfg.apply_json(r#"{"coin":"eth"}"#, true).is_err());
        assert!(cfg.apply_json(r#"{"led_mode":"rainbow"}"#, true).is_err());
        assert!(cfg.apply_json(r#"{"accent":"nothex"}"#, true).is_err());
        assert!(cfg.apply_json(r#"{"city":"Atlantis"}"#, true).is_err());
        assert!(cfg.apply_json(r#"{"tls_pin":"short"}"#, true).is_err());

        // Valid 64-hex TLS pin roundtrips & parses into [u8; 32]
        let pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let patch = alloc::format!(r#"{{"tls_pin":"{}"}}"#, pin);
        cfg.apply_json(&patch, true).unwrap();
        assert!(cfg.validate().is_ok());
        assert!(cfg.active_tls_pin().is_some());
        assert_eq!(cfg.active_tls_pin().unwrap()[0], 0x01);
        assert_eq!(cfg.active_tls_pin().unwrap()[31], 0xEF);

        // URL parser hardening (query/fragment split, IPv6 bracket tail, extra colons)
        assert!(crate::is_valid_http_url("http://192.168.4.1?a=1", false));
        assert!(crate::is_valid_http_url("https://[::1]:8443/fw.bin#frag", true));
        assert!(!crate::is_valid_http_url("http://[::1]evil/a", false));
        assert!(!crate::is_valid_http_url("http://host:80:90/a", false));
        assert!(!crate::is_valid_http_url("http://host:/a", false));

        // Constant-time eq handles differing lengths safely
        assert!(crate::ct_eq(b"secret123", b"secret123"));
        assert!(!crate::ct_eq(b"secret123", b"secret124"));
        assert!(!crate::ct_eq(b"secret", b"secret123"));

        // Timezone validation & strict POSIX offset parsing (rejects malformed "EST5:xx")
        assert!(super::time::is_valid_tz("Europe/London"));
        assert!(super::time::is_valid_tz("EST5EDT,M3.2.0,M11.1.0"));
        assert!(super::time::is_valid_tz("-5"));
        assert!(!super::time::is_valid_tz("EST5:xx"));
        assert!(!super::time::is_valid_tz("Not/A_Zone"));
        assert_eq!(super::time::local_offset_secs(1_780_000_000, "EST5:xx", 60), 3600);
    }

    #[test]
    fn v160_eco_mode_mqtt_tls_pin_tz_validate_and_stratum_protocol() {
        let mut cfg = MinerConfig::default();
        assert!(!cfg.eco_mode);
        assert!(cfg.active_mqtt_tls_pin().is_none());

        let mpin = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        let patch = alloc::format!(r#"{{"eco_mode":true,"mqtt_tls_pin":"{}"}}"#, mpin);
        cfg.apply_json(&patch, true).unwrap();
        assert!(cfg.eco_mode);
        assert_eq!(cfg.active_mqtt_tls_pin().unwrap()[0], 0xFE);
        assert!(cfg.validate().is_ok());

        // Reject malformed mqtt_tls_pin & malformed timezone in validate()
        assert!(cfg.apply_json(r#"{"mqtt_tls_pin":"badhex"}"#, true).is_err());
        cfg.timezone = crate::hstr("Not/A_Zone");
        assert!(cfg.validate().is_err());
        cfg.apply_json(r#"{"timezone":"UTC"}"#, true).unwrap();
        assert_eq!(cfg.tz_offset_mins, 0);
        assert!(cfg.validate().is_ok());

        // Disabled backup/MQTT allows port 0; enabled rejects port 0
        cfg.backup_pool_host.clear();
        cfg.backup_pool_port = 0;
        cfg.mqtt_host.clear();
        cfg.mqtt_port = 0;
        assert!(cfg.validate().is_ok());
        cfg.mqtt_host = crate::hstr("192.168.1.5");
        assert!(cfg.validate().is_err());
        cfg.mqtt_port = 1883;
        assert!(cfg.validate().is_ok());

        // Stratum v1.6.0: client.get_version, client.show_message, strict en2_size bounds, 20 merkle branches
        assert_eq!(super::stratum::MAX_MERKLE_BRANCHES, 20);
        assert!(matches!(
            super::stratum::parse_line(r#"{"id":7,"method":"client.get_version","params":[]}"#, 1, 2),
            super::stratum::StratumEvent::GetVersion { id: Some(7) }
        ));
        assert!(matches!(
            super::stratum::parse_line(r#"{"id":null,"method":"client.show_message","params":["Hi miner"]}"#, 1, 2),
            super::stratum::StratumEvent::ShowMessage(ref m) if m.as_str() == "Hi miner"
        ));
        // en2_size == 0 or > 8 must be rejected (not clamped)
        assert!(matches!(
            super::stratum::parse_line(r#"{"id":2,"result":[[["mining.notify","1"]],"aabb",0],"error":null}"#, 1, 2),
            super::stratum::StratumEvent::SubscribeErr
        ));
        assert!(matches!(
            super::stratum::parse_line(r#"{"id":2,"result":[[["mining.notify","1"]],"aabb",12],"error":null}"#, 1, 2),
            super::stratum::StratumEvent::SubscribeErr
        ));
    }
}
