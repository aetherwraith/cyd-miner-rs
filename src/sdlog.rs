//! Zero-dependency `no_std` SPI3 microSD FAT32 CSV telemetry logger for CYD (`ESP32-2432S028R`).
//!
//! CYD microSD slot wiring (`SPI3`): `CS=GPIO5`, `SCK=GPIO18`, `MISO=GPIO19`, `MOSI=GPIO23`.
//! Probes once at boot; if no FAT32 SDHC/SDXC card is inserted, exits immediately with 0 B heap/CPU.
//! Supports multi-cluster FAT32 allocation, FSInfo updates, power-loss tail-cluster recovery,
//! 16 MiB automatic log rotation/reset, and on-demand streaming CSV download / clear over HTTP.

use crate::web::WebTelemetry;
use alloc::boxed::Box;
use core::cell::RefCell;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use critical_section::Mutex as CsMutex;
use embassy_futures::select::{Either, select};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::mutex::Mutex;
use embassy_sync::signal::Signal;
use embassy_time::{Duration, Instant, Timer};
use esp_hal::Blocking;
use esp_hal::gpio::{Level, Output, OutputConfig};
use esp_hal::peripherals::{GPIO5, GPIO18, GPIO19, GPIO23, SPI3};
use esp_hal::spi::Mode;
use esp_hal::spi::master::{Config as SpiConfig, Spi};
use esp_hal::time::Rate;
use log::{info, warn};

pub static SD_PRESENT: AtomicBool = AtomicBool::new(false);
pub static SD_BUSY: AtomicBool = AtomicBool::new(false);
pub static SD_ROWS_WRITTEN: AtomicU32 = AtomicU32::new(0);
pub static SD_FILE_BYTES: AtomicU32 = AtomicU32::new(0);

/// Serializes HTTP `/api/sd/*` operations (returns `503 Busy` on concurrent downloads).
pub static SD_OP_LOCK: Mutex<CriticalSectionRawMutex, ()> = Mutex::new(());

#[derive(Clone, Copy)]
enum SdCmd {
    Stat { seq: u32 },
    ReadChunk { seq: u32, offset: u32 },
    Clear { seq: u32 },
    Flush { seq: u32 },
}

#[derive(Clone, Copy)]
enum SdResp {
    Stat { seq: u32, size: u32 },
    Chunk { seq: u32, n: usize },
    Cleared { seq: u32, ok: bool },
    Flushed { seq: u32 },
    Paused { seq: u32 },
    Err { seq: u32 },
}

static SD_CMD_SEQ: AtomicU32 = AtomicU32::new(1);
/// Set while an HTTP CSV download is actively streaming so 16 MiB auto-rotation defers cleanly.
pub static SD_STREAM_ACTIVE: AtomicBool = AtomicBool::new(false);
static SD_CMD_SIG: Signal<CriticalSectionRawMutex, SdCmd> = Signal::new();
static SD_RESP_SIG: Signal<CriticalSectionRawMutex, SdResp> = Signal::new();
static SD_XFER_BUF: CsMutex<RefCell<Option<Box<[u8; 512]>>>> = CsMutex::new(RefCell::new(None));

/// Maximum `CYDLOG.CSV` size before automatic truncate-and-restart (16 MiB ≈ >4 years @ 1 row/min).
pub const MAX_CSV_BYTES: u32 = 16 * 1024 * 1024;

const CSV_HEADER: &[u8] =
    b"uptime_s,utc_epoch,rate_khs,hw_khs,sw_khs,shares_ok,shares_rej,best_diff,temp_c,env_temp_c,env_hum,env_press_hpa,env_co2_ppm,env_lux,pwr_v,pwr_ma,pwr_w\n";
const LOG_NAME_83: [u8; 11] = *b"CYDLOG  CSV";

struct SdBusyGuard;
impl SdBusyGuard {
    fn enter() -> Self {
        SD_BUSY.store(true, Ordering::Release);
        Self
    }
}
impl Drop for SdBusyGuard {
    fn drop(&mut self) {
        SD_BUSY.store(false, Ordering::Release);
    }
}

/// Query the current exact byte size of `CYDLOG.CSV` on the mounted microSD card.
/// Caller must hold `SD_OP_LOCK`.
pub async fn sd_csv_stat() -> Result<u32, &'static str> {
    if !SD_PRESENT.load(Ordering::Acquire) {
        return Err("no microSD card");
    }
    let seq = SD_CMD_SEQ.fetch_add(1, Ordering::Relaxed);
    SD_RESP_SIG.reset();
    SD_CMD_SIG.signal(SdCmd::Stat { seq });
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.as_ticks() == 0 {
            return Err("sd read timeout");
        }
        match embassy_time::with_timeout(rem, SD_RESP_SIG.wait()).await {
            Ok(SdResp::Stat { seq: rs, size }) if rs == seq => return Ok(size),
            Ok(SdResp::Paused { seq: rs }) if rs == seq => return Err("sd paused for ota"),
            Ok(SdResp::Err { seq: rs }) if rs == seq => return Err("sd stat error"),
            Ok(_) => continue, // Ignore stale response from an earlier timed-out command
            Err(_) => return Err("sd read timeout"),
        }
    }
}

/// Read up to `out.len().min(512)` bytes of `CYDLOG.CSV` starting at `offset`.
/// Caller must hold `SD_OP_LOCK`.
pub async fn sd_csv_read_chunk(offset: u32, out: &mut [u8]) -> Option<usize> {
    if !SD_PRESENT.load(Ordering::Acquire) {
        return None;
    }
    let seq = SD_CMD_SEQ.fetch_add(1, Ordering::Relaxed);
    SD_RESP_SIG.reset();
    SD_CMD_SIG.signal(SdCmd::ReadChunk { seq, offset });
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.as_ticks() == 0 {
            return None;
        }
        match embassy_time::with_timeout(rem, SD_RESP_SIG.wait()).await {
            Ok(SdResp::Chunk { seq: rs, n }) if rs == seq => {
                let take = n.min(out.len()).min(512);
                if take > 0 {
                    critical_section::with(|cs| {
                        if let Some(ref b) = *SD_XFER_BUF.borrow(cs).borrow() {
                            out[..take].copy_from_slice(&b[..take]);
                        }
                    });
                }
                return Some(take);
            }
            Ok(SdResp::Paused { seq: rs }) | Ok(SdResp::Err { seq: rs }) if rs == seq => {
                return None;
            }
            Ok(_) => continue,
            Err(_) => return None,
        }
    }
}

/// Flush any RAM-batched CSV rows to the microSD card cleanly before reboot or OTA.
pub async fn sd_csv_flush() {
    if !SD_PRESENT.load(Ordering::Acquire) {
        return;
    }
    let Ok(_lock) = embassy_time::with_timeout(Duration::from_millis(400), SD_OP_LOCK.lock()).await
    else {
        return;
    };
    let seq = SD_CMD_SEQ.fetch_add(1, Ordering::Relaxed);
    SD_RESP_SIG.reset();
    SD_CMD_SIG.signal(SdCmd::Flush { seq });
    let _ = embassy_time::with_timeout(Duration::from_millis(600), async {
        loop {
            match SD_RESP_SIG.wait().await {
                SdResp::Flushed { seq: rs } | SdResp::Paused { seq: rs } | SdResp::Err { seq: rs }
                    if rs == seq =>
                {
                    break;
                }
                _ => continue,
            }
        }
    })
    .await;
}

/// Truncate `CYDLOG.CSV`, free extra FAT32 clusters, and re-write the CSV header.
/// Caller must hold `SD_OP_LOCK`.
pub async fn sd_csv_clear() -> Result<(), &'static str> {
    if !SD_PRESENT.load(Ordering::Acquire) {
        return Err("no microSD card");
    }
    let seq = SD_CMD_SEQ.fetch_add(1, Ordering::Relaxed);
    SD_RESP_SIG.reset();
    SD_CMD_SIG.signal(SdCmd::Clear { seq });
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.as_ticks() == 0 {
            return Err("sd clear timeout");
        }
        match embassy_time::with_timeout(rem, SD_RESP_SIG.wait()).await {
            Ok(SdResp::Cleared { seq: rs, ok: true }) if rs == seq => return Ok(()),
            Ok(SdResp::Cleared { seq: rs, ok: false }) | Ok(SdResp::Err { seq: rs })
                if rs == seq =>
            {
                return Err("sd clear failed");
            }
            Ok(SdResp::Paused { seq: rs }) if rs == seq => return Err("sd paused for ota"),
            Ok(_) => continue,
            Err(_) => return Err("sd clear timeout"),
        }
    }
}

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

    /// Time-bounded SD card busy wait using 32-byte FIFO transfers (~10x less CPU overhead and
    /// independent of SPI clock rate, meeting SDHC §4.6.2.2 250 ms write-busy spec).
    fn wait_ready(&mut self, timeout_ms: u64) -> bool {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let mut chunk = [0xFFu8; 32];
        loop {
            chunk.fill(0xFF);
            if self.spi.transfer(&mut chunk).is_ok() && chunk.contains(&0xFF) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
        }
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
            let _ = self.wait_ready(50);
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
        let r8 = self.send_cmd(8, 0x0000_01AA, 0x87);
        let mut r7 = [0u8; 4];
        for b in &mut r7 {
            *b = self.xfer(0xFF);
        }
        self.deselect();
        if r8 != 0x01 || r7[2] != 0x01 || r7[3] != 0xAA {
            return false;
        }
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
            let r16 = self.send_cmd(16, 512, 0xFF);
            self.deselect();
            if r16 != 0x00 {
                return false;
            }
        }
        // Bump SPI3 to 20 MHz (exact 80/4 APB divider on native VSPI IOMUX; within SDHC 25 MHz spec)
        let _ = self.spi.apply_config(
            &SpiConfig::default()
                .with_frequency(Rate::from_mhz(20))
                .with_mode(Mode::_0),
        );
        true
    }

    fn read_sector(&mut self, lba: u32, buf: &mut [u8; 512]) -> bool {
        let addr = if self.sdhc { lba } else { lba.saturating_mul(512) };
        if self.send_cmd(17, addr, 0xFF) != 0x00 {
            self.deselect();
            return false;
        }
        // SD spec T_AC max = 100 ms (time-bounded regardless of SPI clock).
        let deadline = Instant::now() + Duration::from_millis(100);
        let mut tok;
        loop {
            tok = self.xfer(0xFF);
            if tok != 0xFF || Instant::now() >= deadline {
                break;
            }
        }
        if tok != 0xFE {
            self.deselect();
            return false;
        }
        buf.fill(0xFF);
        let ok = self.spi.transfer(buf).is_ok();
        let _ = self.xfer(0xFF);
        let _ = self.xfer(0xFF);
        self.deselect();
        ok
    }

    /// Async-friendly SD card busy wait: polls fast for ~250 us, then yields 1 ms slices so
    /// 250 ms NAND erase/program cycles never stall Core 0 HTTP/Wi-Fi/UI tasks.
    async fn wait_ready_async(&mut self, timeout_ms: u64) -> bool {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let mut chunk = [0xFFu8; 32];
        let mut fast = 0u8;
        loop {
            chunk.fill(0xFF);
            if self.spi.transfer(&mut chunk).is_ok() && chunk.contains(&0xFF) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            if fast < 8 {
                fast += 1;
            } else {
                Timer::after(Duration::from_millis(1)).await;
            }
        }
    }

    async fn write_sector_async(&mut self, lba: u32, buf: &[u8; 512]) -> bool {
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
        let _ = self.xfer(0xFF);
        let _ = self.xfer(0xFF);
        let resp = self.xfer(0xFF);
        let ok = (resp & 0x1F) == 0x05 && self.wait_ready_async(300).await;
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
        let _ = self.xfer(0xFF);
        let _ = self.xfer(0xFF);
        let resp = self.xfer(0xFF);
        // SDHC §4.6.2.2 allows up to 250 ms (300 ms with margin) for internal NAND erase/program.
        let ok = (resp & 0x1F) == 0x05 && self.wait_ready(300);
        self.deselect();
        ok
    }
}

struct Fat32Log {
    fat_lba: u32,
    num_fats: u8,
    fat_sz: u32,
    data_lba: u32,
    fsinfo_lba: Option<u32>,
    sec_per_clus: u32,
    total_clus: u32,
    alloc_hint: u32,
    dir_lba: u32,
    dir_off: usize,
    first_clus: u32,
    cur_clus: u32,
    file_size: u32,
    /// Cached cluster cursor for O(1) sequential HTTP streaming reads.
    stream_clus_idx: u32,
    stream_clus: u32,
}

impl Fat32Log {
    fn clus_lba(&self, clus: u32) -> u32 {
        self.data_lba
            .saturating_add(clus.saturating_sub(2).saturating_mul(self.sec_per_clus))
    }

    fn read_fat(&self, sd: &mut SdCard<'_>, clus: u32, buf: &mut [u8; 512]) -> Option<u32> {
        let fat_sec = self.fat_lba.checked_add(clus / 128)?;
        let off = ((clus % 128) as usize) * 4;
        if !sd.read_sector(fat_sec, buf) {
            return None;
        }
        Some(
            u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
                & 0x0FFF_FFFF,
        )
    }

    fn write_fat(&self, sd: &mut SdCard<'_>, clus: u32, val: u32, buf: &mut [u8; 512]) -> bool {
        let rel_sec = clus / 128;
        let off = ((clus % 128) as usize) * 4;
        for f in 0..(self.num_fats as u32).min(2) {
            let Some(sec) = self
                .fat_lba
                .checked_add(f.saturating_mul(self.fat_sz))
                .and_then(|v| v.checked_add(rel_sec))
            else {
                return false;
            };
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

    /// Update FSInfo `Free_Count = 0xFFFF_FFFF` (unknown, valid per FAT32 spec) and `Nxt_Free = alloc_hint`.
    fn update_fsinfo(&self, sd: &mut SdCard<'_>, buf: &mut [u8; 512]) {
        let Some(lba) = self.fsinfo_lba else {
            return;
        };
        if !sd.read_sector(lba, buf) {
            return;
        }
        // Verify FSInfo signatures: LeadSig 0x41615252, StrucSig 0x61417272, TrailSig 0xAA550000
        if buf[0..4] != [0x52, 0x52, 0x61, 0x41]
            || buf[484..488] != [0x72, 0x72, 0x41, 0x61]
            || buf[508..512] != [0x00, 0x00, 0x55, 0xAA]
        {
            return;
        }
        buf[488..492].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        buf[492..496].copy_from_slice(&self.alloc_hint.to_le_bytes());
        let _ = sd.write_sector(lba, buf);
    }

    async fn alloc_cluster(&mut self, sd: &mut SdCard<'_>, buf: &mut [u8; 512]) -> Option<u32> {
        let max_sec = self.fat_sz.min((self.total_clus.saturating_add(2)).div_ceil(128));
        if max_sec == 0 {
            return None;
        }
        let start_sec = (self.alloc_hint.max(2) / 128) % max_sec;
        // Cap single scan at 4096 FAT sectors and yield every 16 sectors so Wi-Fi/touch/WDT never stall.
        for step in 0..max_sec.min(4096) {
            if step > 0 && (step & 15) == 0 {
                embassy_futures::yield_now().await;
            }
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
                    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
                        & 0x0FFF_FFFF;
                if entry == 0 {
                    if self.write_fat(sd, c, 0x0FFF_FFFF, buf) {
                        self.alloc_hint = c.saturating_add(1);
                        self.update_fsinfo(sd, buf);
                        return Some(c);
                    }
                    return None;
                }
            }
        }
        None
    }

    /// Free all FAT32 clusters strictly following `keep_clus` and terminate `keep_clus` with EOC.
    /// Batches edits per 512 B FAT sector (up to 128 clusters per write -> 128x less FAT wear!)
    /// and yields asynchronously between FAT sectors so Core 0 WDT/Wi-Fi/HTTP never stall.
    async fn truncate_chain_after(
        &mut self,
        sd: &mut SdCard<'_>,
        keep_clus: u32,
        buf: &mut [u8; 512],
    ) -> bool {
        let Some(mut nxt) = self.read_fat(sd, keep_clus, buf) else {
            return false;
        };
        if !self.write_fat(sd, keep_clus, 0x0FFF_FFFF, buf) {
            return false;
        }
        let mut freed_any = false;
        let mut cur_rel_sec: Option<u32> = None;
        let mut dirty = false;
        let flush_fat_sec = |sd: &mut SdCard<'_>, rel: u32, data: &[u8; 512]| -> bool {
            for f in 0..(self.num_fats as u32).min(2) {
                let Some(sec) = self
                    .fat_lba
                    .checked_add(f.saturating_mul(self.fat_sz))
                    .and_then(|v| v.checked_add(rel))
                else {
                    return false;
                };
                if !sd.write_sector(sec, data) {
                    return false;
                }
            }
            true
        };
        for step in 0..65_536u32 {
            if !(2..0x0FFF_FFF8).contains(&nxt) || nxt >= self.total_clus + 2 {
                break;
            }
            let rel = nxt / 128;
            let off = ((nxt % 128) as usize) * 4;
            if cur_rel_sec != Some(rel) {
                if dirty
                    && let Some(prev_rel) = cur_rel_sec
                    && !flush_fat_sec(sd, prev_rel, buf)
                {
                    return false;
                }
                let Some(sec) = self.fat_lba.checked_add(rel) else {
                    return false;
                };
                if !sd.read_sector(sec, buf) {
                    return false;
                }
                cur_rel_sec = Some(rel);
                if step > 0 {
                    embassy_futures::yield_now().await;
                }
            }
            let prev = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
            let after = prev & 0x0FFF_FFFF;
            let cleared = prev & 0xF000_0000;
            buf[off..off + 4].copy_from_slice(&cleared.to_le_bytes());
            dirty = true;
            if !freed_any {
                self.alloc_hint = nxt;
                freed_any = true;
            }
            nxt = after;
        }
        if dirty
            && let Some(prev_rel) = cur_rel_sec
            && !flush_fat_sec(sd, prev_rel, buf)
        {
            return false;
        }
        if freed_any {
            self.update_fsinfo(sd, buf);
        }
        true
    }

    async fn open_or_create(sd: &mut SdCard<'_>, buf: &mut [u8; 512]) -> Option<Self> {
        if !sd.read_sector(0, buf) || buf[510] != 0x55 || buf[511] != 0xAA {
            return None;
        }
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
            if buf[510] != 0x55 || buf[511] != 0xAA || &buf[82..87] != b"FAT32" {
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
        let fsinfo_off = u16::from_le_bytes([buf[48], buf[49]]) as u32;
        if bps != 512 || spc == 0 || nfats == 0 || fat_sz == 0 || root_clus < 2 {
            return None;
        }
        let fat_lba = part_lba.checked_add(rsvd)?;
        let fats_span = (nfats as u32).checked_mul(fat_sz)?;
        let data_lba = fat_lba.checked_add(fats_span)?;
        let total_clus = tot32.saturating_sub(rsvd.saturating_add(fats_span)) / spc;
        if total_clus < 65_525 {
            return None;
        }

        let fsinfo_lba = if fsinfo_off > 0 && fsinfo_off < rsvd {
            part_lba.checked_add(fsinfo_off)
        } else {
            None
        };
        let mut alloc_hint = root_clus.saturating_add(1);
        if let Some(flba) = fsinfo_lba
            && sd.read_sector(flba, buf)
            && buf[0..4] == [0x52, 0x52, 0x61, 0x41]
            && buf[484..488] == [0x72, 0x72, 0x41, 0x61]
        {
            let nxt = u32::from_le_bytes([buf[492], buf[493], buf[494], buf[495]]);
            if nxt >= 2 && nxt < total_clus + 2 {
                alloc_hint = nxt;
            }
        }

        let mut log = Self {
            fat_lba,
            num_fats: nfats,
            fat_sz,
            data_lba,
            fsinfo_lba,
            sec_per_clus: spc,
            total_clus,
            alloc_hint,
            dir_lba: 0,
            dir_off: 0,
            first_clus: 0,
            cur_clus: 0,
            file_size: 0,
            stream_clus_idx: 0,
            stream_clus: 0,
        };

        // Scan root directory cluster chain (up to 16 clusters) for `CYDLOG  CSV` or first free slot
        let mut free_slot: Option<(u32, usize)> = None;
        let mut rc = root_clus;
        'scan: for _ in 0..16 {
            let root_lba = log.clus_lba(rc);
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
                            break 'scan;
                        }
                        continue;
                    }
                    if buf[off + 11] == 0x0F {
                        continue;
                    }
                    if buf[off..off + 11] == LOG_NAME_83 {
                        let hi = u16::from_le_bytes([buf[off + 20], buf[off + 21]]) as u32;
                        let lo = u16::from_le_bytes([buf[off + 26], buf[off + 27]]) as u32;
                        let mut first_clus = (hi << 16) | lo;
                        let fsize = u32::from_le_bytes([
                            buf[off + 28],
                            buf[off + 29],
                            buf[off + 30],
                            buf[off + 31],
                        ]);
                        log.dir_lba = lba;
                        log.dir_off = off;
                        log.file_size = fsize;
                        if first_clus < 2 || first_clus >= log.total_clus + 2 {
                            first_clus = log.alloc_cluster(sd, buf).await?;
                            if !sd.read_sector(lba, buf) {
                                return None;
                            }
                            buf[off + 20..off + 22]
                                .copy_from_slice(&((first_clus >> 16) as u16).to_le_bytes());
                            buf[off + 26..off + 28]
                                .copy_from_slice(&(first_clus as u16).to_le_bytes());
                            buf[off + 28..off + 32].copy_from_slice(&0u32.to_le_bytes());
                            if !sd.write_sector(lba, buf) {
                                return None;
                            }
                            log.file_size = 0;
                        }
                        log.first_clus = first_clus;
                        // Walk strictly to expected cluster for `file_size`, freeing any power-loss orphaned tail
                        let clus_bytes = spc * 512;
                        let expected_idx = if log.file_size == 0 {
                            0
                        } else {
                            (log.file_size - 1) / clus_bytes
                        };
                        let mut c = first_clus;
                        let mut reached = 0u32;
                        while reached < expected_idx {
                            let nxt = log.read_fat(sd, c, buf)?;
                            if !(2..0x0FFF_FFF8).contains(&nxt) || nxt >= log.total_clus + 2 {
                                // Truncated chain vs dir size — clamp file_size to valid chain end
                                log.file_size = (reached + 1).saturating_mul(clus_bytes);
                                break;
                            }
                            c = nxt;
                            reached += 1;
                        }
                        let _ = log.truncate_chain_after(sd, c, buf).await;
                        log.cur_clus = c;
                        log.stream_clus_idx = 0;
                        log.stream_clus = first_clus;
                        if log.file_size == 0 && !log.append(sd, CSV_HEADER, buf).await {
                            return None;
                        }
                        return Some(log);
                    }
                }
            }
            let nxt_rc = log.read_fat(sd, rc, buf)?;
            if !(2..0x0FFF_FFF8).contains(&nxt_rc) || nxt_rc >= log.total_clus + 2 {
                break;
            }
            rc = nxt_rc;
        }

        // Create `CYDLOG.CSV` in first free root dir slot
        let (dlba, doff) = free_slot?;
        let first_clus = log.alloc_cluster(sd, buf).await?;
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
        log.first_clus = first_clus;
        log.cur_clus = first_clus;
        log.stream_clus_idx = 0;
        log.stream_clus = first_clus;
        log.file_size = 0;
        if !log.append(sd, CSV_HEADER, buf).await {
            return None;
        }
        Some(log)
    }

    async fn clear(&mut self, sd: &mut SdCard<'_>, buf: &mut [u8; 512]) -> bool {
        if !self.truncate_chain_after(sd, self.first_clus, buf).await {
            return false;
        }
        self.cur_clus = self.first_clus;
        self.stream_clus_idx = 0;
        self.stream_clus = self.first_clus;
        self.file_size = 0;
        if !sd.read_sector(self.dir_lba, buf) {
            return false;
        }
        buf[self.dir_off + 28..self.dir_off + 32].copy_from_slice(&0u32.to_le_bytes());
        if !sd.write_sector(self.dir_lba, buf) {
            return false;
        }
        self.append(sd, CSV_HEADER, buf).await
    }

    fn read_chunk(&mut self, sd: &mut SdCard<'_>, offset: u32, buf: &mut [u8; 512]) -> Option<usize> {
        if offset >= self.file_size {
            return Some(0);
        }
        let clus_bytes = self.sec_per_clus * 512;
        let target_idx = offset / clus_bytes;
        if target_idx < self.stream_clus_idx || self.stream_clus < 2 {
            self.stream_clus_idx = 0;
            self.stream_clus = self.first_clus;
        }
        while self.stream_clus_idx < target_idx {
            let nxt = self.read_fat(sd, self.stream_clus, buf)?;
            if !(2..0x0FFF_FFF8).contains(&nxt) || nxt >= self.total_clus + 2 {
                return None;
            }
            self.stream_clus = nxt;
            self.stream_clus_idx += 1;
        }
        let off_in_clus = offset % clus_bytes;
        let sec_in_clus = off_in_clus / 512;
        let off_in_sec = (off_in_clus % 512) as usize;
        let lba = self.clus_lba(self.stream_clus) + sec_in_clus;
        if !sd.read_sector(lba, buf) {
            return None;
        }
        let rem_file = (self.file_size - offset) as usize;
        let take = rem_file.min(512 - off_in_sec);
        if off_in_sec > 0 {
            buf.copy_within(off_in_sec..off_in_sec + take, 0);
        }
        Some(take)
    }

    async fn append(&mut self, sd: &mut SdCard<'_>, mut data: &[u8], buf: &mut [u8; 512]) -> bool {
        let clus_bytes = self.sec_per_clus * 512;
        while !data.is_empty() {
            let mut off_in_clus = self.file_size % clus_bytes;
            if self.file_size > 0 && off_in_clus == 0 {
                let Some(next_c) = self.alloc_cluster(sd, buf).await else {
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
            if !sd.write_sector_async(lba, buf).await {
                return false;
            }
            self.file_size = self.file_size.saturating_add(take as u32);
            data = &data[take..];
        }
        if !sd.read_sector(self.dir_lba, buf) {
            return false;
        }
        buf[self.dir_off + 28..self.dir_off + 32].copy_from_slice(&self.file_size.to_le_bytes());
        sd.write_sector_async(self.dir_lba, buf).await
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
    Box::pin(run_sd_active_loop(sd, get_tel, get_utc, is_paused)).await;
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
    let Some(mut fat) = ({
        let _busy = SdBusyGuard::enter();
        Fat32Log::open_or_create(&mut sd, &mut sec).await
    }) else {
        warn!("SD: card detected but no FAT32 volume found");
        return;
    };
    critical_section::with(|cs| {
        *SD_XFER_BUF.borrow(cs).borrow_mut() = Some(Box::new([0u8; 512]));
    });
    SD_FILE_BYTES.store(fat.file_size, Ordering::Relaxed);
    SD_PRESENT.store(true, Ordering::Release);
    info!(
        "SD: FAT32 CYDLOG.CSV ready (size={} B, sdhc={})",
        fat.file_size, sd.sdhc
    );

    // Batch up to 4 rows (~4 min) in a 768 B RAM buffer before flushing to FAT32 (4x less SD wear!).
    // Flushes immediately on `Stat` / `ReadChunk` / `is_paused` so downloads and reboots are always fresh.
    let mut batch_buf = [0u8; 768];
    let mut batch_len: usize = 0;
    let mut batch_rows: u32 = 0;
    let mut line = [0u8; 192];
    let mut next_log = Instant::now() + Duration::from_secs(60);
    loop {
        match select(Timer::at(next_log), SD_CMD_SIG.wait()).await {
            Either::Second(cmd) => {
                let seq = match cmd {
                    SdCmd::Stat { seq }
                    | SdCmd::ReadChunk { seq, .. }
                    | SdCmd::Clear { seq }
                    | SdCmd::Flush { seq } => seq,
                };
                if is_paused() && !matches!(cmd, SdCmd::Flush { .. }) {
                    SD_RESP_SIG.signal(SdResp::Paused { seq });
                    continue;
                }
                let _busy = SdBusyGuard::enter();
                // Flush any buffered rows before Stat/ReadChunk/Flush so downloads & reboots are complete
                if batch_len > 0 && !matches!(cmd, SdCmd::Clear { .. }) {
                    if fat.append(&mut sd, &batch_buf[..batch_len], &mut sec).await {
                        SD_ROWS_WRITTEN.fetch_add(batch_rows, Ordering::Relaxed);
                        SD_FILE_BYTES.store(fat.file_size, Ordering::Relaxed);
                    }
                    batch_len = 0;
                    batch_rows = 0;
                }
                match cmd {
                    SdCmd::Flush { seq } => {
                        SD_RESP_SIG.signal(SdResp::Flushed { seq });
                    }
                    SdCmd::Stat { seq } => {
                        SD_RESP_SIG.signal(SdResp::Stat {
                            seq,
                            size: fat.file_size,
                        });
                    }
                    SdCmd::ReadChunk { seq, offset } => {
                        match fat.read_chunk(&mut sd, offset, &mut sec) {
                            Some(n) => {
                                if n > 0 {
                                    critical_section::with(|cs| {
                                        if let Some(ref mut b) = *SD_XFER_BUF.borrow(cs).borrow_mut()
                                        {
                                            b[..n].copy_from_slice(&sec[..n]);
                                        }
                                    });
                                }
                                SD_RESP_SIG.signal(SdResp::Chunk { seq, n });
                            }
                            None => SD_RESP_SIG.signal(SdResp::Err { seq }),
                        }
                    }
                    SdCmd::Clear { seq } => {
                        batch_len = 0;
                        batch_rows = 0;
                        let ok = fat.clear(&mut sd, &mut sec).await;
                        if ok {
                            SD_ROWS_WRITTEN.store(0, Ordering::Relaxed);
                            SD_FILE_BYTES.store(fat.file_size, Ordering::Relaxed);
                            info!("SD: CYDLOG.CSV cleared");
                        }
                        SD_RESP_SIG.signal(SdResp::Cleared { seq, ok });
                    }
                }
            }
            Either::First(()) => {
                next_log = Instant::now() + Duration::from_secs(60);
                if is_paused() {
                    // Never perform blocking SPI3 writes while OTA is active (SdCmd::Flush already drained before OTA/reboot).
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
                            if t.env.has_lux { t.env.lux } else { 0.0 },
                        )
                    } else {
                        (0.0, 0.0, 0.0, 0, 0.0)
                    };
                    let (pv, pma, pw) = if t.env.has_power {
                        (t.env.bus_v, t.env.current_ma, t.env.power_w)
                    } else {
                        (0.0, 0.0, 0.0)
                    };
                    let _ = writeln!(
                        sw,
                        "{},{},{:.1},{:.1},{:.1},{},{},{:.3},{:.1},{:.2},{:.1},{:.2},{},{:.1},{:.2},{:.1},{:.2}",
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
                        el,
                        pv,
                        pma,
                        pw
                    );
                    if sw.overflowed { 0 } else { sw.len }
                };
                if n > 0 {
                    // Append into `batch_buf` first whenever it fits so 4 rows flush in ONE single `fat.append`!
                    let fits = batch_len + n <= batch_buf.len();
                    if fits {
                        batch_buf[batch_len..batch_len + n].copy_from_slice(&line[..n]);
                        batch_len += n;
                        batch_rows += 1;
                    }
                    if !fits || batch_rows >= 4 {
                        let _busy = SdBusyGuard::enter();
                        let extra = if fits { 0 } else { n };
                        if !SD_STREAM_ACTIVE.load(Ordering::Acquire)
                            && fat.file_size.saturating_add((batch_len + extra) as u32) > MAX_CSV_BYTES
                        {
                            info!("SD: CYDLOG.CSV reached {} B cap; rotating/clearing", MAX_CSV_BYTES);
                            if !fat.clear(&mut sd, &mut sec).await {
                                warn!("SD: rotate/clear failed");
                                SD_PRESENT.store(false, Ordering::Release);
                                break;
                            }
                            SD_ROWS_WRITTEN.store(0, Ordering::Relaxed);
                        }
                        let mut ok = true;
                        if batch_len > 0 {
                            ok = fat.append(&mut sd, &batch_buf[..batch_len], &mut sec).await;
                            if ok {
                                SD_ROWS_WRITTEN.fetch_add(batch_rows, Ordering::Relaxed);
                                SD_FILE_BYTES.store(fat.file_size, Ordering::Relaxed);
                            }
                            batch_len = 0;
                            batch_rows = 0;
                        }
                        if ok && !fits {
                            batch_buf[..n].copy_from_slice(&line[..n]);
                            batch_len = n;
                            batch_rows = 1;
                        }
                        if !ok {
                            warn!("SD: write failed (card removed?)");
                            SD_PRESENT.store(false, Ordering::Release);
                            break;
                        }
                    }
                }
            }
        }
    }
    critical_section::with(|cs| {
        *SD_XFER_BUF.borrow(cs).borrow_mut() = None;
    });
}
