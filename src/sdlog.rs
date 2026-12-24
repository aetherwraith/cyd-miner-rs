//! Zero-dependency `no_std` SPI3 microSD FAT32 CSV telemetry logger for CYD (`ESP32-2432S028R`).
//!
//! CYD microSD slot wiring (`SPI3`): `CS=GPIO5`, `SCK=GPIO18`, `MISO=GPIO19`, `MOSI=GPIO23`.
//! Probes once at boot; if no FAT32 SDHC/SDXC card is inserted, exits immediately with 0 B heap/CPU.

use crate::web::WebTelemetry;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use embassy_time::{Duration, Timer};
use esp_hal::Blocking;
use esp_hal::gpio::{Level, Output, OutputConfig};
use esp_hal::peripherals::{GPIO5, GPIO18, GPIO19, GPIO23, SPI3};
use esp_hal::spi::Mode;
use esp_hal::spi::master::{Config as SpiConfig, Spi};
use esp_hal::time::Rate;
use log::{info, warn};

pub static SD_PRESENT: AtomicBool = AtomicBool::new(false);
pub static SD_ROWS_WRITTEN: AtomicU32 = AtomicU32::new(0);

const CSV_HEADER: &[u8] =
    b"uptime_s,utc_epoch,rate_khs,hw_khs,sw_khs,shares_ok,shares_rej,best_diff,temp_c,env_temp_c,env_hum,env_press_hpa,env_co2_ppm,env_lux\n";
const LOG_NAME_83: [u8; 11] = *b"CYDLOG  CSV";

struct SdCard<'d> {
    spi: Spi<'d, Blocking>,
    cs: Output<'d>,
    sdhc: bool,
}

impl<'d> SdCard<'d> {
    fn xfer(&mut self, tx: u8) -> u8 {
        let mut buf = [tx];
        let _ = self.spi.transfer(&mut buf);
        buf[0]
    }

    fn wait_ready(&mut self, max_bytes: usize) -> bool {
        for _ in 0..max_bytes {
            if self.xfer(0xFF) == 0xFF {
                return true;
            }
        }
        false
    }

    fn deselect(&mut self) {
        self.cs.set_high();
        let _ = self.xfer(0xFF);
    }

    fn send_cmd(&mut self, cmd: u8, arg: u32, crc: u8) -> u8 {
        self.deselect();
        self.cs.set_low();
        let _ = self.xfer(0xFF);
        if cmd != 0 {
            let _ = self.wait_ready(2048);
        }
        let ab = arg.to_be_bytes();
        let pkt = [0x40 | cmd, ab[0], ab[1], ab[2], ab[3], crc];
        let _ = self.spi.write(&pkt);
        if cmd == 12 {
            let _ = self.xfer(0xFF);
        }
        for _ in 0..16 {
            let r = self.xfer(0xFF);
            if (r & 0x80) == 0 {
                return r;
            }
        }
        0xFF
    }

    async fn init(&mut self) -> bool {
        self.cs.set_high();
        for _ in 0..10 {
            let _ = self.xfer(0xFF);
        }
        let mut r1 = 0xFF;
        for _ in 0..4 {
            r1 = self.send_cmd(0, 0, 0x95);
            self.deselect();
            if r1 == 0x01 {
                break;
            }
            Timer::after(Duration::from_millis(10)).await;
        }
        if r1 != 0x01 {
            return false;
        }
        // CMD8: check voltage range / SDv2
        let r8 = self.send_cmd(8, 0x0000_01AA, 0x87);
        let mut r7 = [0u8; 4];
        for b in &mut r7 {
            *b = self.xfer(0xFF);
        }
        self.deselect();
        if r8 != 0x01 || r7[2] != 0x01 || r7[3] != 0xAA {
            return false;
        }
        // ACMD41 (HCS=1) up to 1s
        let mut ready = false;
        for _ in 0..50 {
            let _ = self.send_cmd(55, 0, 0x65);
            self.deselect();
            let ra = self.send_cmd(41, 0x4000_0000, 0x77);
            self.deselect();
            if ra == 0x00 {
                ready = true;
                break;
            }
            Timer::after(Duration::from_millis(20)).await;
        }
        if !ready {
            return false;
        }
        // CMD58: read OCR (CCS bit 30 => SDHC/SDXC block addressing)
        let r58 = self.send_cmd(58, 0, 0xFD);
        let mut ocr = [0u8; 4];
        for b in &mut ocr {
            *b = self.xfer(0xFF);
        }
        self.deselect();
        if r58 != 0x00 {
            return false;
        }
        self.sdhc = (ocr[0] & 0x40) != 0;
        if !self.sdhc {
            // Force 512B block length on SDSC cards
            let r16 = self.send_cmd(16, 512, 0xFF);
            self.deselect();
            if r16 != 0x00 {
                return false;
            }
        }
        // Bump SPI3 to 4 MHz for fast block I/O
        let _ = self
            .spi
            .apply_config(&SpiConfig::default().with_frequency(Rate::from_mhz(4)).with_mode(Mode::_0));
        true
    }

    fn read_sector(&mut self, lba: u32, buf: &mut [u8; 512]) -> bool {
        let addr = if self.sdhc { lba } else { lba.saturating_mul(512) };
        if self.send_cmd(17, addr, 0xFF) != 0x00 {
            self.deselect();
            return false;
        }
        let mut tok = 0xFF;
        for _ in 0..20_000 {
            tok = self.xfer(0xFF);
            if tok != 0xFF {
                break;
            }
        }
        if tok != 0xFE {
            self.deselect();
            return false;
        }
        buf.fill(0xFF);
        let ok = self.spi.transfer(buf).is_ok();
        let _ = self.xfer(0xFF); // CRC hi
        let _ = self.xfer(0xFF); // CRC lo
        self.deselect();
        ok
    }

    fn write_sector(&mut self, lba: u32, buf: &[u8; 512]) -> bool {
        let addr = if self.sdhc { lba } else { lba.saturating_mul(512) };
        if self.send_cmd(24, addr, 0xFF) != 0x00 {
            self.deselect();
            return false;
        }
        let _ = self.xfer(0xFF);
        let _ = self.xfer(0xFE);
        if self.spi.write(buf).is_err() {
            self.deselect();
            return false;
        }
        let _ = self.xfer(0xFF); // dummy CRC
        let _ = self.xfer(0xFF);
        let resp = self.xfer(0xFF);
        let ok = (resp & 0x1F) == 0x05 && self.wait_ready(65_536);
        self.deselect();
        ok
    }
}

struct Fat32Log {
    fat_lba: u32,
    num_fats: u8,
    fat_sz: u32,
    data_lba: u32,
    sec_per_clus: u32,
    total_clus: u32,
    dir_lba: u32,
    dir_off: usize,
    cur_clus: u32,
    file_size: u32,
}

impl Fat32Log {
    fn clus_lba(&self, clus: u32) -> u32 {
        self.data_lba + clus.saturating_sub(2).saturating_mul(self.sec_per_clus)
    }

    fn read_fat(&self, sd: &mut SdCard<'_>, clus: u32, buf: &mut [u8; 512]) -> Option<u32> {
        let fat_sec = self.fat_lba + (clus / 128);
        let off = ((clus % 128) as usize) * 4;
        if !sd.read_sector(fat_sec, buf) {
            return None;
        }
        Some(u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) & 0x0FFF_FFFF)
    }

    fn write_fat(&self, sd: &mut SdCard<'_>, clus: u32, val: u32, buf: &mut [u8; 512]) -> bool {
        let rel_sec = clus / 128;
        let off = ((clus % 128) as usize) * 4;
        for f in 0..(self.num_fats as u32).min(2) {
            let sec = self.fat_lba + f * self.fat_sz + rel_sec;
            if !sd.read_sector(sec, buf) {
                return false;
            }
            let prev = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
            let next = (prev & 0xF000_0000) | (val & 0x0FFF_FFFF);
            buf[off..off + 4].copy_from_slice(&next.to_le_bytes());
            if !sd.write_sector(sec, buf) {
                return false;
            }
        }
        true
    }

    fn alloc_cluster(&self, sd: &mut SdCard<'_>, start_hint: u32, buf: &mut [u8; 512]) -> Option<u32> {
        let start_sec = (start_hint.max(2)) / 128;
        let max_sec = self.fat_sz.min((self.total_clus + 2).div_ceil(128));
        for step in 0..max_sec.min(512) {
            let rel = (start_sec + step) % max_sec;
            if !sd.read_sector(self.fat_lba + rel, buf) {
                return None;
            }
            for i in 0..128usize {
                let c = rel * 128 + (i as u32);
                if c < 2 || c >= self.total_clus + 2 {
                    continue;
                }
                let off = i * 4;
                let entry =
                    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) & 0x0FFF_FFFF;
                if entry == 0 {
                    if self.write_fat(sd, c, 0x0FFF_FFFF, buf) {
                        return Some(c);
                    }
                    return None;
                }
            }
        }
        None
    }

    fn open_or_create(sd: &mut SdCard<'_>, buf: &mut [u8; 512]) -> Option<Self> {
        if !sd.read_sector(0, buf) || buf[510] != 0x55 || buf[511] != 0xAA {
            return None;
        }
        // Check if sector 0 is already a FAT32 VBR (superfloppy) or an MBR partition table
        let mut part_lba = 0u32;
        let is_vbr = &buf[82..87] == b"FAT32";
        if !is_vbr {
            for p in 0..4usize {
                let off = 446 + p * 16;
                let ptype = buf[off + 4];
                if matches!(ptype, 0x0B | 0x0C) {
                    part_lba = u32::from_le_bytes([
                        buf[off + 8],
                        buf[off + 9],
                        buf[off + 10],
                        buf[off + 11],
                    ]);
                    break;
                }
            }
            if part_lba == 0 || !sd.read_sector(part_lba, buf) {
                return None;
            }
        }
        let bps = u16::from_le_bytes([buf[11], buf[12]]);
        let spc = buf[13] as u32;
        let rsvd = u16::from_le_bytes([buf[14], buf[15]]) as u32;
        let nfats = buf[16];
        let tot32 = u32::from_le_bytes([buf[32], buf[33], buf[34], buf[35]]);
        let fat_sz = u32::from_le_bytes([buf[36], buf[37], buf[38], buf[39]]);
        let root_clus = u32::from_le_bytes([buf[44], buf[45], buf[46], buf[47]]);
        if bps != 512 || spc == 0 || nfats == 0 || fat_sz == 0 || root_clus < 2 {
            return None;
        }
        let fat_lba = part_lba + rsvd;
        let data_lba = fat_lba + (nfats as u32) * fat_sz;
        let total_clus = tot32.saturating_sub(rsvd + (nfats as u32) * fat_sz) / spc;
        if total_clus < 65_525 {
            return None; // Not FAT32
        }

        let mut log = Self {
            fat_lba,
            num_fats: nfats,
            fat_sz,
            data_lba,
            sec_per_clus: spc,
            total_clus,
            dir_lba: 0,
            dir_off: 0,
            cur_clus: 0,
            file_size: 0,
        };

        // Scan first root cluster for `CYDLOG  CSV` or first free slot
        let root_lba = log.clus_lba(root_clus);
        let mut free_slot: Option<(u32, usize)> = None;
        for s in 0..spc {
            let lba = root_lba + s;
            if !sd.read_sector(lba, buf) {
                return None;
            }
            for e in 0..16usize {
                let off = e * 32;
                let first = buf[off];
                if first == 0x00 || first == 0xE5 {
                    if free_slot.is_none() {
                        free_slot = Some((lba, off));
                    }
                    if first == 0x00 {
                        break;
                    }
                    continue;
                }
                if buf[off + 11] == 0x0F {
                    continue; // LFN entry
                }
                if buf[off..off + 11] == LOG_NAME_83 {
                    let hi = u16::from_le_bytes([buf[off + 20], buf[off + 21]]) as u32;
                    let lo = u16::from_le_bytes([buf[off + 26], buf[off + 27]]) as u32;
                    let first_clus = (hi << 16) | lo;
                    let fsize = u32::from_le_bytes([
                        buf[off + 28],
                        buf[off + 29],
                        buf[off + 30],
                        buf[off + 31],
                    ]);
                    log.dir_lba = lba;
                    log.dir_off = off;
                    log.file_size = fsize;
                    // Walk FAT chain to last cluster
                    let mut c = if first_clus >= 2 {
                        first_clus
                    } else {
                        let nc = log.alloc_cluster(sd, root_clus + 1, buf)?;
                        if !sd.read_sector(lba, buf) {
                            return None;
                        }
                        buf[off + 20..off + 22].copy_from_slice(&((nc >> 16) as u16).to_le_bytes());
                        buf[off + 26..off + 28].copy_from_slice(&(nc as u16).to_le_bytes());
                        if !sd.write_sector(lba, buf) {
                            return None;
                        }
                        nc
                    };
                    for _ in 0..65_536 {
                        let nxt = log.read_fat(sd, c, buf)?;
                        if nxt >= 0x0FFF_FFF8 || nxt < 2 {
                            break;
                        }
                        c = nxt;
                    }
                    log.cur_clus = c;
                    return Some(log);
                }
            }
        }

        // Create `CYDLOG.CSV` in first free root dir slot
        let (dlba, doff) = free_slot?;
        let first_clus = log.alloc_cluster(sd, root_clus + 1, buf)?;
        if !sd.read_sector(dlba, buf) {
            return None;
        }
        buf[doff..doff + 32].fill(0);
        buf[doff..doff + 11].copy_from_slice(&LOG_NAME_83);
        buf[doff + 11] = 0x20; // Archive
        buf[doff + 20..doff + 22].copy_from_slice(&((first_clus >> 16) as u16).to_le_bytes());
        buf[doff + 26..doff + 28].copy_from_slice(&(first_clus as u16).to_le_bytes());
        if !sd.write_sector(dlba, buf) {
            return None;
        }
        log.dir_lba = dlba;
        log.dir_off = doff;
        log.cur_clus = first_clus;
        log.file_size = 0;
        let _ = log.append(sd, CSV_HEADER, buf);
        Some(log)
    }

    fn append(&mut self, sd: &mut SdCard<'_>, mut data: &[u8], buf: &mut [u8; 512]) -> bool {
        let clus_bytes = self.sec_per_clus * 512;
        while !data.is_empty() {
            let mut off_in_clus = self.file_size % clus_bytes;
            if self.file_size > 0 && off_in_clus == 0 {
                let Some(next_c) = self.alloc_cluster(sd, self.cur_clus + 1, buf) else {
                    return false;
                };
                if !self.write_fat(sd, self.cur_clus, next_c, buf) {
                    return false;
                }
                self.cur_clus = next_c;
                off_in_clus = 0;
            }
            let sec_in_clus = off_in_clus / 512;
            let off_in_sec = (off_in_clus % 512) as usize;
            let lba = self.clus_lba(self.cur_clus) + sec_in_clus;
            if off_in_sec == 0 {
                buf.fill(0);
            } else if !sd.read_sector(lba, buf) {
                return false;
            }
            let take = data.len().min(512 - off_in_sec);
            buf[off_in_sec..off_in_sec + take].copy_from_slice(&data[..take]);
            if !sd.write_sector(lba, buf) {
                return false;
            }
            self.file_size = self.file_size.saturating_add(take as u32);
            data = &data[take..];
        }
        // Update file size in root directory entry
        if !sd.read_sector(self.dir_lba, buf) {
            return false;
        }
        buf[self.dir_off + 28..self.dir_off + 32].copy_from_slice(&self.file_size.to_le_bytes());
        sd.write_sector(self.dir_lba, buf)
    }
}

/// Optional microSD CSV telemetry logger task on `SPI3` (`CS=GPIO5`, `SCK=GPIO18`, `MISO=GPIO19`, `MOSI=GPIO23`).
/// Exits immediately with 0 B heap/CPU when no FAT32 microSD card is inserted.
#[allow(clippy::too_many_arguments)]
pub async fn run_sd_logger_task<F, T, P>(
    spi3: SPI3<'static>,
    cs_pin: GPIO5<'static>,
    sck_pin: GPIO18<'static>,
    miso_pin: GPIO19<'static>,
    mosi_pin: GPIO23<'static>,
    get_tel: F,
    get_utc: T,
    is_paused: P,
) where
    F: Fn() -> WebTelemetry,
    T: Fn() -> u32,
    P: Fn() -> bool,
{
    Timer::after(Duration::from_secs(3)).await;
    let Ok(spi) = Spi::new(
        spi3,
        SpiConfig::default()
            .with_frequency(Rate::from_khz(400))
            .with_mode(Mode::_0),
    ) else {
        return;
    };
    let spi = spi.with_sck(sck_pin).with_mosi(mosi_pin).with_miso(miso_pin);
    let cs = Output::new(cs_pin, Level::High, OutputConfig::default());
    let mut sd = SdCard {
        spi,
        cs,
        sdhc: false,
    };
    if !sd.init().await {
        info!("SD: no microSD card detected on SPI3 (CSV logging off)");
        return;
    }
    alloc::boxed::Box::pin(run_sd_active_loop(sd, get_tel, get_utc, is_paused)).await;
}

async fn run_sd_active_loop<F, T, P>(
    mut sd: SdCard<'static>,
    get_tel: F,
    get_utc: T,
    is_paused: P,
) where
    F: Fn() -> WebTelemetry,
    T: Fn() -> u32,
    P: Fn() -> bool,
{
    let mut sec = [0u8; 512];
    let Some(mut fat) = Fat32Log::open_or_create(&mut sd, &mut sec) else {
        warn!("SD: card detected but no FAT32 volume found");
        return;
    };
    SD_PRESENT.store(true, Ordering::Release);
    info!(
        "SD: FAT32 CYDLOG.CSV ready (size={} B, sdhc={})",
        fat.file_size, sd.sdhc
    );
    let mut line = [0u8; 160];
    loop {
        Timer::after(Duration::from_secs(60)).await;
        if is_paused() {
            continue;
        }
        let n = {
            let t = get_tel();
            let utc = get_utc();
            let mut sw = crate::SliceWriter::new(&mut line);
            let (et, eh, ep, ec, el) = if t.env.connected {
                (
                    t.env.temp_c,
                    t.env.humidity_pct,
                    t.env.pressure_hpa,
                    t.env.co2_ppm,
                    t.env.lux,
                )
            } else {
                (0.0, 0.0, 0.0, 0, 0.0)
            };
            let _ = write!(
                sw,
                "{},{},{:.1},{:.1},{:.1},{},{},{:.3},{:.1},{:.2},{:.1},{:.2},{},{:.1}\n",
                t.uptime_secs,
                utc,
                t.rate_1m_khs,
                t.hw_khs,
                t.sw_khs,
                t.shares_ok,
                t.shares_rej,
                t.best_diff,
                t.temp_c,
                et,
                eh,
                ep,
                ec,
                el
            );
            if sw.overflowed { 0 } else { sw.len }
        };
        if n > 0 {
            if fat.append(&mut sd, &line[..n], &mut sec) {
                SD_ROWS_WRITTEN.fetch_add(1, Ordering::Relaxed);
            } else {
                warn!("SD: write failed (card removed?)");
                SD_PRESENT.store(false, Ordering::Release);
                return;
            }
        }
    }
}
