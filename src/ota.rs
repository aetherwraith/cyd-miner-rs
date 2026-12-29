//! Dual-partition OTA support (`esp-bootloader-esp-idf::ota_updater::OtaUpdater`)
//! and streaming `POST /update` / URL OTA handler for `cyd-miner-rs`.

use crate::https::{
    BufferedStream, ChunkedReader, HttpStream, ParsedHttpUrl, SplitTcp, alloc_tls_bufs,
    open_tcp_with_timeout, open_tls_split, parse_http_url, read_http_head, send_all, try_alloc_vec,
    write_get_request_range,
};
use crate::sha256_miner::{HmacSha256, Sha256State, ct_eq_32};
use alloc::vec::Vec;
use core::fmt::Write;
use embassy_net::Stack;
use embassy_net::tcp::TcpSocket;
use embassy_time::Duration;
use embedded_io_async::Read as AsyncRead;
use esp_bootloader_esp_idf::ota::OtaImageState;
use esp_bootloader_esp_idf::ota_updater::OtaUpdater;
use esp_bootloader_esp_idf::partitions::{
    AppPartitionSubType, PARTITION_TABLE_MAX_LEN, PartitionType, read_partition_table,
};
use esp_hal::Blocking;
use esp_hal::flash::Flash;
use heapless::String;
use log::info;

const SECTOR_SIZE: usize = 4096;
const SECTOR_WORDS: usize = SECTOR_SIZE / 4;

/// Metadata extracted from the inactive OTA slot's `esp_app_desc_t` header.
#[derive(Clone, Default)]
pub struct AltSlotMeta {
    pub slot: &'static str,
    pub version: String<32>,
    pub build_date: String<16>,
    pub valid: bool,
}

/// Extract `(version, build_date)` from the first >=144 bytes of an ESP32 app image (`esp_app_desc_t`).
pub fn parse_app_desc(first_sector: &[u8]) -> Option<(String<32>, String<16>)> {
    if first_sector.len() < 144 || validate_esp32_image_header(first_sector).is_err() {
        return None;
    }
    fn read_cstr(slice: &[u8]) -> &str {
        let nul = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        core::str::from_utf8(&slice[..nul]).unwrap_or("").trim_ascii()
    }
    let ver = read_cstr(&first_sector[48..80]);
    let date = read_cstr(&first_sector[128..144]);
    Some((crate::hstr(ver), crate::hstr(date)))
}

/// Parse a 64-character hex string (with optional single `0x`/`0X` prefix and ASCII whitespace) into a 32-byte digest.
pub fn parse_sha256_hex(hex: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    let t = hex.trim_ascii();
    let clean = t
        .strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .unwrap_or(t);
    if clean.len() != 64 {
        return None;
    }
    crate::stratum::hex_to_bytes(clean, &mut out)
        .ok()
        .filter(|&n| n == 32)
        .map(|_| out)
}

/// Validate booted OTA slot (`PendingVerify` -> `Valid`) AND read inactive slot `esp_app_desc_t`
/// in a single partition-table pass (saves 3 KB boot stack vs calling two separate readers).
#[inline(never)]
/// Inspect the OTA partition table on boot without immediately committing `PendingVerify -> Valid`
/// (deferred until healthy runtime via [`confirm_ota_valid`] so boot-crash loops auto-rollback).
/// Returns `(has_dual_ota, active_slot_name, alternate_slot_metadata, pending_verify)`.
pub fn init_ota_on_boot(flash: &mut Flash<'_, Blocking>) -> (bool, &'static str, AltSlotMeta, bool) {
    let mut pt_buf = [0u8; PARTITION_TABLE_MAX_LEN];
    let (slot, next_slot_opt, pending_verify) = {
        let Ok(mut ota) = OtaUpdater::new(flash, &mut pt_buf) else {
            return (false, "factory", AltSlotMeta::default(), false);
        };
        let pending = matches!(ota.current_ota_state(), Ok(OtaImageState::PendingVerify));
        let slot = match ota.selected_partition() {
            Ok(AppPartitionSubType::Ota0) => "ota_0",
            Ok(AppPartitionSubType::Ota1) => "ota_1",
            _ => "ota",
        };
        let next = ota.next_partition().ok().map(|(_, s)| s);
        (slot, next, pending)
    };
    let Some(next_slot) = next_slot_opt else {
        return (true, slot, AltSlotMeta::default(), pending_verify);
    };
    let alt_slot = match next_slot {
        AppPartitionSubType::Ota0 => "ota_0",
        AppPartitionSubType::Ota1 => "ota_1",
        _ => "ota",
    };
    let mut meta = AltSlotMeta {
        slot: alt_slot,
        ..Default::default()
    };
    if let Ok(pt) = read_partition_table(flash, &mut pt_buf)
        && let Some(entry) = pt.find_partition(PartitionType::App(next_slot)).ok().flatten()
    {
        let mut hdr_words = [0u32; 64]; // 256 bytes
        if flash.read(entry.offset(), &mut hdr_words).is_ok() {
            let hdr_bytes =
                unsafe { core::slice::from_raw_parts(hdr_words.as_ptr().cast::<u8>(), 256) };
            if let Some((version, build_date)) = parse_app_desc(hdr_bytes) {
                meta.version = version;
                meta.build_date = build_date;
                meta.valid = true;
            }
        }
    }
    (true, slot, meta, pending_verify)
}

/// Mark a newly booted `PendingVerify` OTA partition as `Valid` once the firmware reaches healthy uptime.
pub fn confirm_ota_valid(flash: &mut Flash<'_, Blocking>) -> bool {
    let mut pt_buf = [0u8; PARTITION_TABLE_MAX_LEN];
    let Ok(mut ota) = OtaUpdater::new(flash, &mut pt_buf) else {
        return true;
    };
    match ota.current_ota_state() {
        Ok(OtaImageState::PendingVerify) => {
            if ota.set_current_ota_state(OtaImageState::Valid).is_ok() {
                info!("OTA: confirmed newly booted partition as Valid after healthy uptime");
                true
            } else {
                false
            }
        }
        _ => true,
    }
}

/// Stream a `POST /update` firmware upload (either `multipart/form-data` or raw `.bin`)
/// directly into the inactive OTA partition in 4096-byte sectors, parking Core 1 only
/// during each brief flash erase/write or partition activation.
#[allow(clippy::too_many_arguments)]
pub async fn stream_ota_upload<E, X, P>(
    sock: &mut TcpSocket<'_>,
    flash: &mut Flash<'_, Blocking>,
    initial_body: &[u8],
    content_length: usize,
    boundary: Option<&str>,
    expected_sha256: Option<[u8; 32]>,
    expected_hmac: Option<(&[u8], [u8; 32])>,
    mut enter_flash: E,
    mut exit_flash: X,
    mut on_progress: P,
) -> Result<usize, &'static str>
where
    E: AsyncFnMut(),
    X: AsyncFnMut(),
    P: FnMut(u8),
{
    let mut stream = HttpStream::Tcp(sock);
    stream_ota_impl(
        &mut stream,
        flash,
        initial_body,
        Some(content_length),
        boundary,
        expected_sha256,
        expected_hmac,
        None,
        &mut enter_flash,
        &mut exit_flash,
        &mut on_progress,
    )
    .await
}

/// Format and transmit a GET request in a tightly scoped buffer so `req: String<896>`
/// does not stay live across the OTA streaming `.await`.
async fn send_ota_get(
    stream: &mut HttpStream<'_, '_, '_>,
    parsed: &ParsedHttpUrl<'_>,
    range_start: Option<u32>,
) -> Result<(), &'static str> {
    let mut req: String<896> = String::new();
    if write_get_request_range(&mut req, parsed, false, range_start).is_err() {
        return Err("ota url too long");
    }
    send_all(stream, req.as_bytes())
        .await
        .map_err(|_| "ota http send failed")
}

/// Download a raw `.bin` firmware image over HTTP or HTTPS (following `301`/`302`/`303`/`307`/`308` redirects,
/// handling `Content-Length`, chunked, and close-delimited transfers, and resuming interrupted transfers via
/// `Range: bytes=<offset>-` / `206 Partial Content` at committed 4 KB sector boundaries).
/// Callers must hold `crate::TLS_GATE` before entering flash/OTA.
#[allow(clippy::too_many_arguments)]
pub async fn stream_ota_from_url<E, X, P>(
    stack: Stack<'static>,
    flash: &mut Flash<'_, Blocking>,
    url: &str,
    expected_sha256: Option<[u8; 32]>,
    expected_hmac: Option<(&[u8], [u8; 32])>,
    mut enter_flash: E,
    mut exit_flash: X,
    mut on_progress: P,
) -> Result<usize, &'static str>
where
    E: AsyncFnMut(),
    X: AsyncFnMut(),
    P: FnMut(u8),
{
    let mut cur_url: String<768> = String::new();
    if cur_url.push_str(url.trim_ascii()).is_err() {
        return Err("ota url too long");
    }
    let mut loc_buf: String<768> = String::new();
    let mut tls_bufs: Option<(Vec<u8>, Vec<u8>)> = None;
    let mut resume_ckpt: Option<OtaCheckpoint> = None;
    let mut resume_retries = 0u8;

    let mut hop = 0u8;
    while hop < 8 {
        let parsed = parse_http_url(&cur_url)?;
        let scheme = if parsed.is_tls { "https" } else { "http" };
        let was_tls = parsed.is_tls;
        let host_port: String<128> = crate::hstr(parsed.host_port);
        let range_start = resume_ckpt.as_ref().map(|c| c.flash_off);

        let attempt_res: Result<HdrStreamRes, &'static str> = async {
            let ip = embassy_time::with_timeout(
                Duration::from_secs(6),
                crate::resolve_host(stack, parsed.host),
            )
            .await
            .ok()
            .flatten()
            .ok_or("ota dns failed")?;

            let mut rx_buf = try_alloc_vec(4096, 0u8).ok_or("low heap for ota rx")?;
            let mut tx_buf = try_alloc_vec(512, 0u8).ok_or("low heap for ota tx")?;
            let mut sock = TcpSocket::new(stack, &mut rx_buf, &mut tx_buf);
            open_tcp_with_timeout(&mut sock, ip, parsed.port, 10, 15)
                .await
                .map_err(|e| {
                    if e.contains("timeout") {
                        "ota connect timeout"
                    } else {
                        "ota connect failed"
                    }
                })?;

            if parsed.is_tls {
                if tls_bufs.is_none() {
                    tls_bufs = Some(alloc_tls_bufs().ok_or("low heap for tls ota")?);
                }
                let (tls_rx, tls_tx) = tls_bufs.as_mut().unwrap();
                let (rx_raw, tx_raw) = sock.split();
                let rx_cell = core::cell::RefCell::new(rx_raw);
                let tx_cell = core::cell::RefCell::new(tx_raw);
                let mut tls = open_tls_split(
                    SplitTcp::new(&rx_cell, &tx_cell),
                    parsed.host,
                    tls_rx,
                    tls_tx,
                    10,
                )
                .await
                .map_err(|e| {
                    if e.contains("timeout") {
                        "ota tls handshake timeout"
                    } else {
                        "ota tls handshake failed"
                    }
                })?;
                let mut stream = HttpStream::Tls(&mut tls);
                send_ota_get(&mut stream, &parsed, range_start).await?;
                read_hdrs_and_stream(
                    &mut stream,
                    &mut loc_buf,
                    flash,
                    expected_sha256,
                    expected_hmac,
                    &mut resume_ckpt,
                    &mut enter_flash,
                    &mut exit_flash,
                    &mut on_progress,
                )
                .await
            } else {
                let mut stream = HttpStream::Tcp(&mut sock);
                send_ota_get(&mut stream, &parsed, range_start).await?;
                read_hdrs_and_stream(
                    &mut stream,
                    &mut loc_buf,
                    flash,
                    expected_sha256,
                    expected_hmac,
                    &mut resume_ckpt,
                    &mut enter_flash,
                    &mut exit_flash,
                    &mut on_progress,
                )
                .await
            }
        }
        .await;

        let out = match attempt_res {
            Ok(v) => v,
            Err(e)
                if matches!(
                    e,
                    "ota dns failed"
                        | "ota connect timeout"
                        | "ota connect failed"
                        | "ota tls handshake timeout"
                        | "ota tls handshake failed"
                        | "ota http send failed"
                        | "ota header read error"
                ) =>
            {
                HdrStreamRes::Retry(e)
            }
            Err(e) => {
                if let Some(ref ck) = resume_ckpt {
                    invalidate_ota_slot_header(flash, ck.part_off, &mut enter_flash, &mut exit_flash)
                        .await;
                }
                return Err(e);
            }
        };

        match out {
            HdrStreamRes::Written(w) => return Ok(w),
            HdrStreamRes::Retry(err) => {
                if resume_retries < 3
                    && let Some(ref ck) = resume_ckpt
                    && ck.flash_off > 0
                    && (ck.flash_off as usize) < ck.total_len
                {
                    resume_retries += 1;
                    info!(
                        "OTA: transient error ({}), resuming from {} KB (try {}/3)",
                        err,
                        ck.flash_off / 1024,
                        resume_retries
                    );
                    embassy_time::Timer::after(Duration::from_millis(1500)).await;
                    continue;
                }
                if let Some(ref ck) = resume_ckpt {
                    invalidate_ota_slot_header(flash, ck.part_off, &mut enter_flash, &mut exit_flash)
                        .await;
                }
                return Err(err);
            }
            HdrStreamRes::Redirect => {
                hop += 1;
                let redir_err: Option<&'static str> = if was_tls
                    && crate::strip_prefix_ascii_case(&loc_buf, "http://").is_some()
                {
                    Some("refusing https to http ota redirect")
                } else if crate::strip_prefix_ascii_case(&loc_buf, "http://").is_some()
                    || crate::strip_prefix_ascii_case(&loc_buf, "https://").is_some()
                {
                    cur_url.clear();
                    let _ = cur_url.push_str(&loc_buf);
                    None
                } else if let Some(after) = loc_buf.strip_prefix("//") {
                    cur_url.clear();
                    if write!(cur_url, "{}://{}", scheme, after).is_err() {
                        Some("redirect url too long")
                    } else {
                        None
                    }
                } else if loc_buf.starts_with('/') {
                    cur_url.clear();
                    if write!(cur_url, "{}://{}{}", scheme, host_port, loc_buf).is_err() {
                        Some("redirect url too long")
                    } else {
                        None
                    }
                } else {
                    Some("unsupported ota redirect location")
                };
                if let Some(e) = redir_err {
                    if let Some(ref ck) = resume_ckpt {
                        invalidate_ota_slot_header(flash, ck.part_off, &mut enter_flash, &mut exit_flash)
                            .await;
                    }
                    return Err(e);
                }
            }
        }
    }
    if let Some(ref ck) = resume_ckpt {
        invalidate_ota_slot_header(flash, ck.part_off, &mut enter_flash, &mut exit_flash).await;
    }
    Err("too many ota redirects")
}

enum HdrStreamRes {
    Written(usize),
    Redirect,
    Retry(&'static str),
}

#[allow(clippy::too_many_arguments)]
async fn read_hdrs_and_stream<E: AsyncFnMut(), X: AsyncFnMut(), P: FnMut(u8)>(
    stream: &mut HttpStream<'_, '_, '_>,
    loc_buf: &mut String<768>,
    flash: &mut Flash<'_, Blocking>,
    expected_sha256: Option<[u8; 32]>,
    expected_hmac: Option<(&[u8], [u8; 32])>,
    resume_ckpt: &mut Option<OtaCheckpoint>,
    enter_flash: &mut E,
    exit_flash: &mut X,
    on_progress: &mut P,
) -> Result<HdrStreamRes, &'static str> {
    let mut bs = BufferedStream::new(stream, Duration::from_secs(8));
    let head = read_http_head(&mut bs, Some(loc_buf))
        .await
        .map_err(|_| "ota header read error")?;

    if matches!(head.status, 301 | 302 | 303 | 307 | 308) {
        if loc_buf.is_empty() {
            return Err("ota redirect missing location");
        }
        if head.location_overflow {
            return Err("redirect location too long");
        }
        return Ok(HdrStreamRes::Redirect);
    }
    if head.status == 206 {
        let Some(ref ck) = *resume_ckpt else {
            return Err("unexpected 206 partial content");
        };
        let rem_expected = ck.total_len.saturating_sub(ck.flash_off as usize);
        if head.chunked
            || head.content_range_start != Some(ck.flash_off)
            || head.content_length != Some(rem_expected)
        {
            return Err("ota range resume mismatch");
        }
    } else if head.status == 200 {
        if let Some(ref ck) = *resume_ckpt {
            invalidate_ota_slot_header(flash, ck.part_off, enter_flash, exit_flash).await;
        }
        *resume_ckpt = None;
    } else {
        return Err("ota url returned non-200 status");
    }
    let content_len_opt = if head.chunked { None } else { head.content_length };
    if head.chunked {
        bs.io_timeout = Duration::from_secs(12);
        let written = stream_ota_chunked(
            &mut bs,
            flash,
            expected_sha256,
            expected_hmac,
            enter_flash,
            exit_flash,
            on_progress,
        )
        .await?;
        Ok(HdrStreamRes::Written(written))
    } else {
        match stream_ota_impl(
            bs.inner,
            flash,
            &bs.rx[bs.pos..bs.len],
            content_len_opt,
            None,
            expected_sha256,
            expected_hmac,
            Some(resume_ckpt),
            enter_flash,
            exit_flash,
            on_progress,
        )
        .await
        {
            Ok(written) => Ok(HdrStreamRes::Written(written)),
            Err(e) if e == "upload socket error/timeout" || e == "unexpected EOF during upload" => {
                Ok(HdrStreamRes::Retry(e))
            }
            Err(e) => Err(e),
        }
    }
}

async fn resolve_ota_target<E: AsyncFnMut(), X: AsyncFnMut()>(
    flash: &mut Flash<'_, Blocking>,
    enter_flash: &mut E,
    exit_flash: &mut X,
) -> Result<(u32, usize, AppPartitionSubType), &'static str> {
    let mut pt_vec =
        try_alloc_vec(PARTITION_TABLE_MAX_LEN, 0u8).ok_or("low heap for partition table")?;
    let pt_arr: &mut [u8; PARTITION_TABLE_MAX_LEN] = (&mut pt_vec[..]).try_into().unwrap();
    enter_flash().await;
    let res = (|| {
        let next_slot = {
            let mut ota =
                OtaUpdater::new(flash, pt_arr).map_err(|_| "no dual-OTA partition table")?;
            let (_region, next_slot) = ota.next_partition().map_err(|_| "no next OTA slot")?;
            next_slot
        };
        let pt = read_partition_table(flash, pt_arr)
            .map_err(|_| "failed to read partition table")?;
        let entry = pt
            .find_partition(PartitionType::App(next_slot))
            .map_err(|_| "partition lookup failed")?
            .ok_or("no next OTA slot")?;
        Ok((entry.offset(), entry.len() as usize, next_slot))
    })();
    exit_flash().await;
    res
}

async fn activate_ota_target<E: AsyncFnMut(), X: AsyncFnMut()>(
    flash: &mut Flash<'_, Blocking>,
    enter_flash: &mut E,
    exit_flash: &mut X,
) -> Result<(), &'static str> {
    let mut pt_vec =
        try_alloc_vec(PARTITION_TABLE_MAX_LEN, 0u8).ok_or("low heap for ota activate")?;
    let pt_arr: &mut [u8; PARTITION_TABLE_MAX_LEN] = (&mut pt_vec[..]).try_into().unwrap();
    enter_flash().await;
    let act = OtaUpdater::new(flash, pt_arr).and_then(|mut ota| {
        // Work around esp-bootloader-esp-idf 0.7.0 bug: on erased otadata (Factory) with 2 OTA slots,
        // activating Ota1 directly computes ota_seq = ((1+1)+2)%2 = 0 (invalid for ESP-IDF bootloaders).
        // Seed Ota0 (seq=1) first so activating Ota1 writes seq=2 cleanly.
        if matches!(ota.selected_partition(), Ok(AppPartitionSubType::Factory)) {
            let _ = ota.ota_data()?.set_current_app_partition(AppPartitionSubType::Ota0);
        }
        ota.activate_next_partition()?;
        let _ = ota.set_current_ota_state(OtaImageState::New);
        Ok(())
    });
    exit_flash().await;
    act.map_err(|_| "failed to activate OTA partition")
}

/// Erase sector 0 of an incomplete OTA partition so a subsequent rollback can never activate it.
async fn invalidate_ota_slot_header<E: AsyncFnMut(), X: AsyncFnMut()>(
    flash: &mut Flash<'_, Blocking>,
    part_off: u32,
    enter_flash: &mut E,
    exit_flash: &mut X,
) {
    enter_flash().await;
    let _ = unsafe { flash.erase(part_off, part_off + SECTOR_SIZE as u32) };
    exit_flash().await;
}

/// Validate the alternate OTA partition contains a complete, integrity-verified ESP32 app image
/// (header + segment layout + ESP-IDF appended SHA-256) and flip boot selection to it.
pub async fn rollback_ota_slot<E, X>(
    flash: &mut Flash<'_, Blocking>,
    mut enter_flash: E,
    mut exit_flash: X,
) -> Result<&'static str, &'static str>
where
    E: AsyncFnMut(),
    X: AsyncFnMut(),
{
    let (part_off, part_cap, next_slot) =
        resolve_ota_target(flash, &mut enter_flash, &mut exit_flash).await?;
    let mut sector_words =
        try_alloc_vec(SECTOR_WORDS, 0u32).ok_or("low heap for rollback verify")?;

    // Read first sector and validate ESP32 image header + esp_app_desc magic.
    enter_flash().await;
    let rd_ok = flash.read(part_off, &mut sector_words).is_ok();
    exit_flash().await;
    if !rd_ok {
        return Err("failed to read alternate OTA slot");
    }
    let first = sector_bytes(&sector_words);
    validate_esp32_image_header(first)?;
    let seg_count = first[1] as usize;
    let hash_appended = first[23] == 1;

    // Walk segment headers to compute exact image body length and verify XOR checksum / appended SHA-256.
    let mut seg_ranges: [(usize, usize); 16] = [(0, 0); 16];
    let mut pos: usize = 24;
    for slot in seg_ranges.iter_mut().take(seg_count) {
        if pos + 8 > part_cap {
            return Err("alternate image truncated");
        }
        let mut sh = [0u8; 8];
        if pos + 8 <= SECTOR_SIZE {
            sh.copy_from_slice(&first[pos..pos + 8]);
        } else {
            let aligned = pos & !3;
            let shift = pos - aligned;
            let mut tmp = [0u32; 3];
            enter_flash().await;
            let ok = flash.read(part_off + aligned as u32, &mut tmp).is_ok();
            exit_flash().await;
            if !ok {
                return Err("failed to read alternate image segments");
            }
            let tb = unsafe { core::slice::from_raw_parts(tmp.as_ptr().cast::<u8>(), 12) };
            sh.copy_from_slice(&tb[shift..shift + 8]);
        }
        let seg_len = u32::from_le_bytes([sh[4], sh[5], sh[6], sh[7]]) as usize;
        let data_start = pos.checked_add(8).ok_or("alternate image segment overflow")?;
        pos = data_start
            .checked_add(seg_len)
            .ok_or("alternate image segment overflow")?;
        if pos > part_cap {
            return Err("alternate image exceeds partition");
        }
        *slot = (data_start, pos);
    }
    // ESP-IDF pads after last segment to `16*k + 15`, followed by 1 XOR checksum byte -> `(pos + 16) & !15`.
    let img_body_len = (pos + 16) & !15;
    let total_len = img_body_len + if hash_appended { 32 } else { 0 };
    if total_len < 1024 || total_len > part_cap {
        return Err("alternate image size invalid");
    }

    let mut sha = Sha256State::new();
    let mut xor_sum: u8 = 0xEF;
    let mut stored_xor: u8 = 0;
    let mut seg_idx = 0usize;
    let mut off = 0usize;
    while off < img_body_len {
        let take = (img_body_len - off).min(SECTOR_SIZE);
        if off > 0 {
            enter_flash().await;
            let ok = flash.read(part_off + off as u32, &mut sector_words).is_ok();
            exit_flash().await;
            if !ok {
                return Err("failed to read alternate image body");
            }
        }
        let chunk = &sector_bytes(&sector_words)[..take];
        if hash_appended {
            sha.update(chunk);
        }
        let chunk_end = off + take;
        while seg_idx < seg_count && seg_ranges[seg_idx].1 <= off {
            seg_idx += 1;
        }
        let mut s = seg_idx;
        while s < seg_count && seg_ranges[s].0 < chunk_end {
            let lo = seg_ranges[s].0.max(off) - off;
            let hi = seg_ranges[s].1.min(chunk_end) - off;
            for &b in &chunk[lo..hi] {
                xor_sum ^= b;
            }
            s += 1;
        }
        if chunk_end == img_body_len {
            stored_xor = chunk[take - 1];
        }
        off += take;
        embassy_futures::yield_now().await;
    }
    if xor_sum != stored_xor {
        return Err("alternate slot image corrupted (xor checksum mismatch)");
    }
    if hash_appended {
        // Read 32-byte appended SHA-256 footer (img_body_len is 16-byte aligned -> 4-byte aligned).
        let mut footer_words = [0u32; 8];
        enter_flash().await;
        let ok = flash
            .read(part_off + img_body_len as u32, &mut footer_words)
            .is_ok();
        exit_flash().await;
        if !ok {
            return Err("failed to read alternate image sha256");
        }
        let mut expected = [0u8; 32];
        for (dst, &w) in expected.as_chunks_mut::<4>().0.iter_mut().zip(footer_words.iter()) {
            *dst = w.to_le_bytes();
        }
        if sha.finalize() != expected {
            return Err("alternate slot image corrupted (sha256 mismatch)");
        }
    }
    drop(sector_words);

    activate_ota_target(flash, &mut enter_flash, &mut exit_flash).await?;
    let slot_name = match next_slot {
        AppPartitionSubType::Ota0 => "ota_0",
        AppPartitionSubType::Ota1 => "ota_1",
        _ => "ota",
    };
    info!("OTA rollback verified ({} B) & activated -> {}", total_len, slot_name);
    Ok(slot_name)
}

fn sector_bytes_mut(words: &mut [u32]) -> &mut [u8] {
    assert!(words.len() >= SECTOR_WORDS);
    unsafe { core::slice::from_raw_parts_mut(words.as_mut_ptr() as *mut u8, SECTOR_SIZE) }
}

fn sector_bytes(words: &[u32]) -> &[u8] {
    assert!(words.len() >= SECTOR_WORDS);
    unsafe { core::slice::from_raw_parts(words.as_ptr() as *const u8, SECTOR_SIZE) }
}

/// Feed streaming image bytes through a 32-byte delay tail so `sha` hashes `0..len-32`
/// and `tail` holds the final 32 bytes (ESP-IDF appended SHA-256 digest).
pub fn feed_appended_sha(sha: &mut Sha256State, tail: &mut [u8; 32], tail_len: &mut usize, data: &[u8]) {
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

#[derive(Clone)]
struct OtaCheckpoint {
    part_off: u32,
    part_cap: usize,
    total_len: usize,
    flash_off: u32,
    sha: Option<Sha256State>,
    hmac: Option<HmacSha256>,
    appended_sha: Sha256State,
    tail32: [u8; 32],
    tail_len: usize,
    hash_appended: bool,
    /// Deferred sector 0 image header (written atomically only after SHA-256/HMAC verify passes).
    sector0_words: Vec<u32>,
}

struct OtaWriter {
    part_off: u32,
    part_cap: usize,
    est_total: usize,
    sector_words: Vec<u32>,
    sector0_words: Vec<u32>,
    sector_fill: usize,
    flash_off: u32,
    last_pct: u8,
    sha: Option<Sha256State>,
    hmac: Option<HmacSha256>,
    appended_sha: Sha256State,
    tail32: [u8; 32],
    tail_len: usize,
    hash_appended: bool,
    first_byte: bool,
    last_committed: Option<OtaCheckpoint>,
}

impl OtaWriter {
    fn new(
        part_off: u32,
        part_cap: usize,
        est_total: usize,
        expected_sha256: Option<[u8; 32]>,
        hmac_key: Option<&[u8]>,
    ) -> Result<Self, &'static str> {
        let sector_words =
            try_alloc_vec(SECTOR_WORDS, 0xFFFF_FFFFu32).ok_or("low heap for sector buffer")?;
        let sector0_words =
            try_alloc_vec(SECTOR_WORDS, 0xFFFF_FFFFu32).ok_or("low heap for sector0 buffer")?;
        Ok(Self {
            part_off,
            part_cap,
            est_total,
            sector_words,
            sector0_words,
            sector_fill: 0,
            flash_off: 0,
            last_pct: 0,
            sha: expected_sha256.map(|_| Sha256State::new()),
            hmac: hmac_key.map(HmacSha256::new),
            appended_sha: Sha256State::new(),
            tail32: [0u8; 32],
            tail_len: 0,
            hash_appended: false,
            first_byte: true,
            last_committed: None,
        })
    }

    fn from_checkpoint(ck: &mut OtaCheckpoint) -> Result<Self, &'static str> {
        if ck.sector0_words.len() != SECTOR_WORDS {
            return Err("missing sector0 checkpoint");
        }
        let sector_words =
            try_alloc_vec(SECTOR_WORDS, 0xFFFF_FFFFu32).ok_or("low heap for sector buffer")?;
        let sector0_words = core::mem::take(&mut ck.sector0_words);
        let pct = ((ck.flash_off as u64 * 100) / (ck.total_len as u64).max(1)).min(99) as u8;
        let last_committed = Some(OtaCheckpoint {
            part_off: ck.part_off,
            part_cap: ck.part_cap,
            total_len: ck.total_len,
            flash_off: ck.flash_off,
            sha: ck.sha,
            hmac: ck.hmac,
            appended_sha: ck.appended_sha,
            tail32: ck.tail32,
            tail_len: ck.tail_len,
            hash_appended: ck.hash_appended,
            sector0_words: Vec::new(),
        });
        Ok(Self {
            part_off: ck.part_off,
            part_cap: ck.part_cap,
            est_total: ck.total_len,
            sector_words,
            sector0_words,
            sector_fill: 0,
            flash_off: ck.flash_off,
            last_pct: pct,
            sha: ck.sha,
            hmac: ck.hmac,
            appended_sha: ck.appended_sha,
            tail32: ck.tail32,
            tail_len: ck.tail_len,
            hash_appended: ck.hash_appended,
            first_byte: false,
            last_committed,
        })
    }

    async fn on_bytes_written<E: AsyncFnMut(), X: AsyncFnMut(), P: FnMut(u8)>(
        &mut self,
        flash: &mut Flash<'_, Blocking>,
        n: usize,
        enter_flash: &mut E,
        exit_flash: &mut X,
        on_progress: &mut P,
    ) -> Result<(), &'static str> {
        let sbytes = sector_bytes(&self.sector_words);
        let slice = &sbytes[self.sector_fill..self.sector_fill + n];
        if self.first_byte {
            self.first_byte = false;
            if slice[0] != 0xE9 {
                return Err("invalid ESP32 firmware magic (expected 0xE9)");
            }
        }
        if let Some(ref mut s) = self.sha {
            s.update(slice);
        }
        if let Some(ref mut h) = self.hmac {
            h.update(slice);
        }
        feed_appended_sha(&mut self.appended_sha, &mut self.tail32, &mut self.tail_len, slice);
        self.sector_fill += n;
        if self.flash_off == 0 && self.sector_fill >= 24 {
            self.hash_appended = sbytes[23] == 1;
        }
        if (self.flash_off as usize) + self.sector_fill > self.part_cap {
            return Err("image overflowed partition");
        }
        if self.sector_fill == SECTOR_SIZE {
            self.commit_sector(flash, enter_flash, exit_flash, on_progress)
                .await?;
        }
        Ok(())
    }

    async fn flush_slice<E: AsyncFnMut(), X: AsyncFnMut(), P: FnMut(u8)>(
        &mut self,
        data: &[u8],
        flash: &mut Flash<'_, Blocking>,
        enter_flash: &mut E,
        exit_flash: &mut X,
        on_progress: &mut P,
    ) -> Result<(), &'static str> {
        let mut idx = 0usize;
        while idx < data.len() {
            let take = (data.len() - idx).min(SECTOR_SIZE - self.sector_fill);
            sector_bytes_mut(&mut self.sector_words)[self.sector_fill..self.sector_fill + take]
                .copy_from_slice(&data[idx..idx + take]);
            idx += take;
            self.on_bytes_written(flash, take, enter_flash, exit_flash, on_progress)
                .await?;
        }
        Ok(())
    }

    async fn commit_sector<E: AsyncFnMut(), X: AsyncFnMut(), P: FnMut(u8)>(
        &mut self,
        flash: &mut Flash<'_, Blocking>,
        enter_flash: &mut E,
        exit_flash: &mut X,
        on_progress: &mut P,
    ) -> Result<(), &'static str> {
        if (self.flash_off as usize) + SECTOR_SIZE > self.part_cap {
            return Err("image overflowed partition");
        }
        if self.flash_off == 0 {
            // Atomic sector-0-last OTA: validate header, erase sector 0 immediately to mark alt slot
            // invalid, and buffer sector 0 in RAM until final SHA-256/HMAC verification succeeds!
            validate_esp32_image_header(sector_bytes(&self.sector_words))?;
            invalidate_ota_slot_header(flash, self.part_off, enter_flash, exit_flash).await;
            self.sector0_words.copy_from_slice(&self.sector_words);
        } else {
            write_sector_paused(
                flash,
                self.part_off,
                self.flash_off,
                &self.sector_words,
                enter_flash,
                exit_flash,
            )
            .await?;
        }
        embassy_futures::yield_now().await;
        self.flash_off += SECTOR_SIZE as u32;
        self.sector_fill = 0;
        // Keep `sector0_words` in `self` (moved into checkpoint only on retryable socket drop — 0 per-sector heap churn!)
        self.last_committed = Some(OtaCheckpoint {
            part_off: self.part_off,
            part_cap: self.part_cap,
            total_len: self.est_total,
            flash_off: self.flash_off,
            sha: self.sha,
            hmac: self.hmac,
            appended_sha: self.appended_sha,
            tail32: self.tail32,
            tail_len: self.tail_len,
            hash_appended: self.hash_appended,
            sector0_words: Vec::new(),
        });
        let pct = ((self.flash_off as u64 * 100) / (self.est_total as u64).max(1)).min(99) as u8;
        if pct != self.last_pct {
            self.last_pct = pct;
            on_progress(pct);
        }
        if self.flash_off.is_multiple_of(131_072) {
            info!("OTA: written {} KB", self.flash_off / 1024);
        }
        Ok(())
    }

    async fn finish<E: AsyncFnMut(), X: AsyncFnMut(), P: FnMut(u8)>(
        mut self,
        flash: &mut Flash<'_, Blocking>,
        expected_sha256: Option<[u8; 32]>,
        expected_hmac: Option<[u8; 32]>,
        enter_flash: &mut E,
        exit_flash: &mut X,
        on_progress: &mut P,
    ) -> Result<usize, &'static str> {
        // Require at least one full 4 KB sector so sector 0 was validated, erased, and buffered atomically.
        if (self.flash_off as usize) < SECTOR_SIZE {
            return Err("image too small");
        }
        if self.sector_fill > 0 {
            {
                let sbytes = sector_bytes_mut(&mut self.sector_words);
                sbytes[self.sector_fill..SECTOR_SIZE].fill(0xFF);
            }
            if (self.flash_off as usize) + SECTOR_SIZE > self.part_cap {
                return Err("image overflowed partition");
            }
            write_sector_paused(
                flash,
                self.part_off,
                self.flash_off,
                &self.sector_words,
                enter_flash,
                exit_flash,
            )
            .await?;
            self.flash_off += self.sector_fill as u32;
        }

        let total_written = self.flash_off as usize;
        let part_off = self.part_off;
        let sha = self.sha.take();
        let hmac = self.hmac.take();
        let appended_sha = self.appended_sha;
        let hash_appended = self.hash_appended;
        let tail32 = self.tail32;
        let tail_len = self.tail_len;
        let sector0_words = self.sector0_words;
        drop(self.sector_words);
        // Verify all integrity checks BEFORE committing buffered sector 0 to flash!
        if let Some(exp) = expected_sha256 {
            let actual = sha.map(|s| s.finalize()).unwrap_or([0u8; 32]);
            if !ct_eq_32(&actual, &exp) {
                return Err("SHA-256 mismatch");
            }
        }
        if let Some(exp_h) = expected_hmac {
            let actual = hmac.map(|h| h.finalize()).unwrap_or([0u8; 32]);
            if !ct_eq_32(&actual, &exp_h) {
                return Err("HMAC-SHA256 signature mismatch");
            }
        }
        if hash_appended {
            if tail_len != 32 {
                return Err("truncated ESP-IDF appended SHA-256");
            }
            let actual = appended_sha.finalize();
            if !ct_eq_32(&actual, &tail32) {
                return Err("ESP-IDF appended image SHA-256 mismatch");
            }
        }
        // All cryptographic checks passed — sector 0 was already erased on flash_off == 0, so write directly!
        write_erased_sector_paused(
            flash,
            part_off,
            0,
            &sector0_words,
            enter_flash,
            exit_flash,
        )
        .await?;
        drop(sector0_words);
        activate_ota_target(flash, enter_flash, exit_flash).await?;
        on_progress(100);
        info!("OTA complete ({} bytes written), rebooting...", total_written);
        Ok(total_written)
    }
}

#[allow(clippy::too_many_arguments)]
async fn stream_ota_chunked<E: AsyncFnMut(), X: AsyncFnMut(), P: FnMut(u8)>(
    bs: &mut BufferedStream<'_, HttpStream<'_, '_, '_>>,
    flash: &mut Flash<'_, Blocking>,
    expected_sha256: Option<[u8; 32]>,
    expected_hmac: Option<(&[u8], [u8; 32])>,
    enter_flash: &mut E,
    exit_flash: &mut X,
    on_progress: &mut P,
) -> Result<usize, &'static str> {
    on_progress(0);
    let (part_off, part_cap, next_slot) =
        resolve_ota_target(flash, enter_flash, exit_flash).await?;
    info!(
        "OTA write starting -> slot {}",
        match next_slot {
            AppPartitionSubType::Ota0 => "ota_0",
            AppPartitionSubType::Ota1 => "ota_1",
            _ => "ota",
        }
    );

    let mut w = OtaWriter::new(
        part_off,
        part_cap,
        part_cap,
        expected_sha256,
        expected_hmac.map(|(k, _)| k),
    )?;
    let mut cr = ChunkedReader::new(bs);
    let stream_res: Result<(), &'static str> = async {
        loop {
            let avail = SECTOR_SIZE - w.sector_fill;
            let n = {
                let sbytes = sector_bytes_mut(&mut w.sector_words);
                cr.read_chunk(&mut sbytes[w.sector_fill..w.sector_fill + avail])
                    .await?
            };
            if n == 0 {
                break;
            }
            w.on_bytes_written(flash, n, enter_flash, exit_flash, on_progress)
                .await?;
        }
        Ok(())
    }
    .await;
    if let Err(e) = stream_res {
        let wrote_hdr = w.flash_off > 0;
        drop(w);
        if wrote_hdr {
            invalidate_ota_slot_header(flash, part_off, enter_flash, exit_flash).await;
        }
        return Err(e);
    }
    w.finish(
        flash,
        expected_sha256,
        expected_hmac.map(|(_, sig)| sig),
        enter_flash,
        exit_flash,
        on_progress,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn stream_ota_impl<E: AsyncFnMut(), X: AsyncFnMut(), P: FnMut(u8)>(
    sock: &mut HttpStream<'_, '_, '_>,
    flash: &mut Flash<'_, Blocking>,
    initial_body: &[u8],
    content_length: Option<usize>,
    boundary: Option<&str>,
    expected_sha256: Option<[u8; 32]>,
    expected_hmac: Option<(&[u8], [u8; 32])>,
    mut checkpoint_slot: Option<&mut Option<OtaCheckpoint>>,
    enter_flash: &mut E,
    exit_flash: &mut X,
    on_progress: &mut P,
) -> Result<usize, &'static str> {
    if let Some(b) = boundary
        && b.len() > 128
    {
        return Err("multipart boundary too long");
    }
    let mut resuming_ck = checkpoint_slot.as_deref_mut().and_then(Option::take);
    if resuming_ck.is_none()
        && let Some(cl) = content_length
        && cl < SECTOR_SIZE
    {
        return Err("image too small");
    }

    let (part_cap, mut w) = if let Some(ref mut ck) = resuming_ck {
        info!("OTA resume continuing at {} KB", ck.flash_off / 1024);
        (ck.part_cap, OtaWriter::from_checkpoint(ck)?)
    } else {
        on_progress(0);
        // Resolve partition geometry then drop the 3 KB partition-table buffer before streaming!
        let (part_off, part_cap, next_slot) =
            resolve_ota_target(flash, enter_flash, exit_flash).await?;
        if let Some(cl) = content_length {
            let max_upload = if boundary.is_some() {
                part_cap + SECTOR_SIZE
            } else {
                part_cap
            };
            if cl > max_upload {
                return Err("image exceeds OTA partition size");
            }
        }
        info!(
        "OTA write starting -> slot {}",
        match next_slot {
            AppPartitionSubType::Ota0 => "ota_0",
            AppPartitionSubType::Ota1 => "ota_1",
            _ => "ota",
        }
    );
        let est_total = content_length.unwrap_or(part_cap);
        (
            part_cap,
            OtaWriter::new(
                part_off,
                part_cap,
                est_total,
                expected_sha256,
                expected_hmac.map(|(k, _)| k),
            )?,
        )
    };

    let mut saved_ckpt = false;
    let stream_res: Result<(), &'static str> = async {
        if boundary.is_none() {
            // Direct raw binary upload/download (Content-Length or HTTP/1.0 close-delimited).
            let max_len = content_length.unwrap_or(part_cap);
            let mut total_rx = 0usize;
            if !initial_body.is_empty() {
                if content_length.is_none() && initial_body.len() > max_len {
                    return Err("image overflowed partition");
                }
                let init_n = initial_body.len().min(max_len);
                w.flush_slice(&initial_body[..init_n], flash, enter_flash, exit_flash, on_progress)
                    .await?;
                total_rx += init_n;
            }
            let mut eof_seen = false;
            while total_rx < max_len {
                let want = (max_len - total_rx).min(SECTOR_SIZE - w.sector_fill);
                let read_res = {
                    let sbytes = sector_bytes_mut(&mut w.sector_words);
                    embassy_time::with_timeout(
                        Duration::from_secs(12),
                        sock.read(&mut sbytes[w.sector_fill..w.sector_fill + want]),
                    )
                    .await
                };
                let n = match read_res {
                    Ok(Ok(0)) => {
                        if content_length.is_none() {
                            eof_seen = true;
                            break;
                        }
                        if let Some(slot) = checkpoint_slot.as_deref_mut()
                            && content_length.is_some()
                            && let Some(mut ck) = w.last_committed.take()
                        {
                            ck.sector0_words = core::mem::take(&mut w.sector0_words);
                            *slot = Some(ck);
                            saved_ckpt = true;
                        }
                        return Err("unexpected EOF during upload");
                    }
                    Ok(Ok(n)) => n,
                    Ok(Err(_)) | Err(_) => {
                        if let Some(slot) = checkpoint_slot.as_deref_mut()
                            && content_length.is_some()
                            && let Some(mut ck) = w.last_committed.take()
                        {
                            ck.sector0_words = core::mem::take(&mut w.sector0_words);
                            *slot = Some(ck);
                            saved_ckpt = true;
                        }
                        return Err("upload socket error/timeout");
                    }
                };
                total_rx += n;
                w.on_bytes_written(flash, n, enter_flash, exit_flash, on_progress)
                    .await?;
            }
            // Close-delimited stream reached partition capacity: verify EOF so oversized images aren't truncated.
            if content_length.is_none() && !eof_seen {
                let mut probe = [0u8; 1];
                match embassy_time::with_timeout(Duration::from_secs(2), sock.read(&mut probe)).await {
                    Ok(Ok(0)) => {}
                    Ok(Ok(_)) => return Err("image overflowed partition"),
                    _ => return Err("upload socket error/timeout"),
                }
            }
        } else {
            // Multipart upload: strip part `\r\n\r\n` header & trailing `\r\n--<boundary>`.
            let cl = content_length.unwrap();
            let init_n = initial_body.len().min(cl);
            let mut stream_buf =
                try_alloc_vec(init_n.max(2560), 0u8).ok_or("low heap for multipart buffer")?;
            let mut buf_len = init_n;
            let mut total_rx = buf_len;
            stream_buf[..buf_len].copy_from_slice(&initial_body[..init_n]);

            while crate::find_http_header_end(&stream_buf[..buf_len]).is_none() {
                if buf_len >= stream_buf.len() || total_rx >= cl {
                    return Err("malformed multipart header");
                }
                let want = (cl - total_rx).min(stream_buf.len() - buf_len);
                match embassy_time::with_timeout(
                    Duration::from_secs(5),
                    sock.read(&mut stream_buf[buf_len..buf_len + want]),
                )
                .await
                {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return Err("upload read timeout"),
                    Ok(Ok(n)) => {
                        buf_len += n;
                        total_rx += n;
                    }
                }
            }
            let hdr_end = crate::find_http_header_end(&stream_buf[..buf_len]).unwrap();
            let rem = buf_len - hdr_end;
            stream_buf.copy_within(hdr_end..buf_len, 0);
            buf_len = rem;

            if buf_len == 0 && total_rx < cl {
                let want = (cl - total_rx).min(stream_buf.len());
                match embassy_time::with_timeout(
                    Duration::from_secs(5),
                    sock.read(&mut stream_buf[..want]),
                )
                .await
                {
                    Ok(Ok(n)) if n > 0 => {
                        buf_len = n;
                        total_rx += n;
                    }
                    _ => return Err("empty firmware payload"),
                }
            }
            if buf_len == 0 || stream_buf[0] != 0xE9 {
                return Err("invalid ESP32 firmware magic (expected 0xE9)");
            }

            let mut tail_marker: heapless::String<144> = heapless::String::new();
            if let Some(b) = boundary {
                let _ = write!(tail_marker, "\r\n--{}", b);
            }
            let keep_tail = tail_marker.len().max(136);
            let mut got_boundary = false;

            loop {
                let mut hit_boundary = false;
                if !tail_marker.is_empty()
                    && let Some(pos) = find_subslice(&stream_buf[..buf_len], tail_marker.as_bytes())
                {
                    buf_len = pos;
                    hit_boundary = true;
                    got_boundary = true;
                }
                let flush_len = if hit_boundary {
                    buf_len
                } else {
                    buf_len.saturating_sub(keep_tail)
                };
                if flush_len > 0 {
                    w.flush_slice(&stream_buf[..flush_len], flash, enter_flash, exit_flash, on_progress)
                        .await?;
                    let rem = buf_len - flush_len;
                    stream_buf.copy_within(flush_len..buf_len, 0);
                    buf_len = rem;
                }
                if hit_boundary {
                    // Drain remaining multipart epilogue quickly so client gets clean HTTP 200.
                    while total_rx < cl {
                        let want = (cl - total_rx).min(stream_buf.len());
                        match embassy_time::with_timeout(
                            Duration::from_secs(2),
                            sock.read(&mut stream_buf[..want]),
                        )
                        .await
                        {
                            Ok(Ok(n)) if n > 0 => total_rx += n,
                            _ => break,
                        }
                    }
                    break;
                }
                if total_rx >= cl {
                    break;
                }
                let want = (cl - total_rx).min(stream_buf.len() - buf_len);
                match embassy_time::with_timeout(
                    Duration::from_secs(5),
                    sock.read(&mut stream_buf[buf_len..buf_len + want]),
                )
                .await
                {
                    Ok(Ok(0)) => return Err("unexpected EOF during upload"),
                    Ok(Ok(n)) => {
                        buf_len += n;
                        total_rx += n;
                    }
                    Ok(Err(_)) | Err(_) => return Err("upload socket error/timeout"),
                }
            }
            if !got_boundary {
                return Err("missing multipart closing boundary");
            }
        }
        Ok(())
    }
    .await;
    if let Err(e) = stream_res {
        let _ = saved_ckpt;
        drop(w);
        return Err(e);
    }

    w.finish(
        flash,
        expected_sha256,
        expected_hmac.map(|(_, sig)| sig),
        enter_flash,
        exit_flash,
        on_progress,
    )
    .await
}

pub fn validate_esp32_image_header(first_sector: &[u8]) -> Result<(), &'static str> {
    if first_sector.len() < 36 || first_sector[0] != 0xE9 {
        return Err("invalid ESP32 firmware magic (expected 0xE9)");
    }
    if first_sector[1] == 0 || first_sector[1] > 16 {
        return Err("invalid ESP32 image segment count");
    }
    if first_sector[23] > 1 {
        return Err("invalid ESP32 image hash flag");
    }
    let chip_id = u16::from_le_bytes([first_sector[12], first_sector[13]]);
    if chip_id != 0x0000 {
        return Err("firmware is not built for ESP32");
    }
    let app_desc_magic = u32::from_le_bytes([
        first_sector[32],
        first_sector[33],
        first_sector[34],
        first_sector[35],
    ]);
    if app_desc_magic != 0xABCD_5432 {
        return Err("missing ESP-IDF esp_app_desc header");
    }
    Ok(())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

async fn write_erased_sector_paused<E: AsyncFnMut(), X: AsyncFnMut()>(
    flash: &mut Flash<'_, Blocking>,
    part_off: u32,
    offset: u32,
    sector_words: &[u32],
    enter_flash: &mut E,
    exit_flash: &mut X,
) -> Result<(), &'static str> {
    let abs = part_off + offset;
    enter_flash().await;
    let wr = unsafe { flash.write(abs, sector_words) };
    exit_flash().await;
    wr.map_err(|_| "flash sector write failed")
}

async fn write_sector_paused<E: AsyncFnMut(), X: AsyncFnMut()>(
    flash: &mut Flash<'_, Blocking>,
    part_off: u32,
    offset: u32,
    sector_words: &[u32],
    enter_flash: &mut E,
    exit_flash: &mut X,
) -> Result<(), &'static str> {
    let abs = part_off + offset;
    enter_flash().await;
    let er = unsafe { flash.erase(abs, abs + SECTOR_SIZE as u32) };
    let wr = if er.is_ok() {
        unsafe { flash.write(abs, sector_words) }
    } else {
        er
    };
    exit_flash().await;
    wr.map_err(|_| "flash sector write failed")
}
