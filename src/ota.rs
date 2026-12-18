//! Dual-partition OTA support (`esp-bootloader-esp-idf::ota_updater::OtaUpdater`)
//! and streaming `POST /update` handler for `cyd-miner-rs`.

extern crate alloc;

use alloc::vec;
use embassy_net::tcp::TcpSocket;
use embassy_time::Duration;
use esp_bootloader_esp_idf::ota::OtaImageState;
use esp_bootloader_esp_idf::ota_updater::OtaUpdater;
use esp_bootloader_esp_idf::partitions::PARTITION_TABLE_MAX_LEN;
use esp_hal::Blocking;
use esp_hal::flash::Flash;
use log::info;

/// Check partition table on boot; returns `(has_dual_ota, slot_name)`.
/// If the booted slot is `PendingVerify`, marks it `Valid` so it won't roll back.
pub fn validate_ota_on_boot(flash: &mut Flash<'_, Blocking>) -> (bool, &'static str) {
    let mut pt_buf = [0u8; PARTITION_TABLE_MAX_LEN];
    let Ok(mut ota) = OtaUpdater::new(flash, &mut pt_buf) else {
        return (false, "factory");
    };
    if let Ok(OtaImageState::PendingVerify) = ota.current_ota_state() {
        if ota.set_current_ota_state(OtaImageState::Valid).is_ok() {
            info!("OTA: marked newly booted partition as Valid");
        }
    }
    let slot = match ota.selected_partition() {
        Ok(esp_bootloader_esp_idf::partitions::AppPartitionSubType::Ota0) => "ota_0",
        Ok(esp_bootloader_esp_idf::partitions::AppPartitionSubType::Ota1) => "ota_1",
        _ => "ota",
    };
    (true, slot)
}

/// Stream a `POST /update` firmware upload (either `multipart/form-data` or raw `.bin`)
/// directly into the inactive OTA partition in 4096-byte sectors.
pub async fn stream_ota_upload(
    sock: &mut TcpSocket<'_>,
    flash: &mut Flash<'_, Blocking>,
    initial_body: &[u8],
    content_length: usize,
    boundary: Option<&str>,
) -> Result<usize, &'static str> {
    if content_length < 1024 {
        return Err("image too small");
    }

    let mut pt_buf = [0u8; PARTITION_TABLE_MAX_LEN];
    let mut ota = OtaUpdater::new(flash, &mut pt_buf).map_err(|_| "no dual-OTA partition table")?;
    let (mut region, next_slot) = ota.next_partition().map_err(|_| "no next OTA slot")?;
    let part_cap = region.capacity();
    if content_length > part_cap + 4096 {
        return Err("image exceeds OTA partition size");
    }
    info!("OTA upload starting -> slot {:?}", next_slot);

    let mut stream_buf = vec![0u8; 4096];
    let mut buf_len = 0usize;
    let mut total_rx = 0usize;

    let init_copy = initial_body.len().min(stream_buf.len());
    stream_buf[..init_copy].copy_from_slice(&initial_body[..init_copy]);
    buf_len += init_copy;
    total_rx += init_copy;

    // If multipart, strip the initial multipart headers up to `\r\n\r\n`
    if boundary.is_some() {
        while find_hdr_end(&stream_buf[..buf_len]).is_none() {
            if buf_len >= stream_buf.len() || total_rx >= content_length {
                return Err("malformed multipart header");
            }
            match embassy_time::with_timeout(
                Duration::from_secs(5),
                sock.read(&mut stream_buf[buf_len..]),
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
        let hdr_end = find_hdr_end(&stream_buf[..buf_len]).unwrap();
        let rem = buf_len - hdr_end;
        stream_buf.copy_within(hdr_end..buf_len, 0);
        buf_len = rem;
    }

    // Read more if needed to validate magic byte 0xE9
    if buf_len == 0 && total_rx < content_length {
        match embassy_time::with_timeout(Duration::from_secs(5), sock.read(&mut stream_buf)).await {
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

    let mut flash_off = 0u32;
    let mut sector_buf = vec![0xFFu8; 4096];
    let mut sector_fill = 0usize;

    // Hold a small tail window so we can strip `\r\n--<boundary>--` at EOF cleanly
    let mut tail_marker: heapless::String<96> = heapless::String::new();
    if let Some(b) = boundary {
        let _ = core::fmt::Write::write_fmt(&mut tail_marker, format_args!("\r\n--{}", b));
    }

    loop {
        // Determine how many bytes in `stream_buf[..buf_len]` are safe to flush
        let at_eof = total_rx >= content_length;
        if at_eof && !tail_marker.is_empty() {
            if let Some(pos) = find_subslice(&stream_buf[..buf_len], tail_marker.as_bytes()) {
                buf_len = pos;
            }
        }

        let flush_len = if at_eof {
            buf_len
        } else {
            buf_len.saturating_sub(128)
        };

        if flush_len > 0 {
            let mut idx = 0usize;
            while idx < flush_len {
                let take = (flush_len - idx).min(4096 - sector_fill);
                sector_buf[sector_fill..sector_fill + take]
                    .copy_from_slice(&stream_buf[idx..idx + take]);
                sector_fill += take;
                idx += take;

                if sector_fill == 4096 {
                    if (flash_off as usize) + 4096 > part_cap {
                        return Err("image overflowed partition");
                    }
                    region
                        .erase(flash_off, flash_off + 4096)
                        .map_err(|_| "flash erase failed")?;
                    region
                        .write(flash_off, &sector_buf)
                        .map_err(|_| "flash write failed")?;
                    flash_off += 4096;
                    sector_fill = 0;
                    if flash_off % 131_072 == 0 {
                        info!("OTA: written {} KB", flash_off / 1024);
                    }
                }
            }

            let rem = buf_len - flush_len;
            stream_buf.copy_within(flush_len..buf_len, 0);
            buf_len = rem;
        }

        if at_eof {
            break;
        }

        let want = (content_length - total_rx).min(stream_buf.len() - buf_len);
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

    if total_rx < content_length {
        return Err("incomplete firmware upload");
    }

    // Flush final partial sector (padded with 0xFF)
    if sector_fill > 0 {
        for b in &mut sector_buf[sector_fill..4096] {
            *b = 0xFF;
        }
        if (flash_off as usize) + 4096 > part_cap {
            return Err("image overflowed partition");
        }
        region
            .erase(flash_off, flash_off + 4096)
            .map_err(|_| "flash erase failed")?;
        region
            .write(flash_off, &sector_buf)
            .map_err(|_| "flash write failed")?;
        flash_off += sector_fill as u32;
    }

    drop(region);
    ota.activate_next_partition()
        .map_err(|_| "failed to activate OTA partition")?;
    let _ = ota.set_current_ota_state(OtaImageState::New);
    info!("OTA upload complete ({} bytes written), rebooting...", flash_off);
    Ok(flash_off as usize)
}

fn find_hdr_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}
