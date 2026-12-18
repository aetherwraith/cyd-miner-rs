//! Dual-partition OTA support (`esp-bootloader-esp-idf::ota_updater::OtaUpdater`)
//! and streaming `POST /update` handler for `cyd-miner-rs`.

extern crate alloc;

use alloc::vec::Vec;
use crate::chain::HalRng;
use crate::sha256_miner::Sha256State;
use core::fmt::Write;
use embassy_net::Stack;
use embassy_net::tcp::TcpSocket;
use embassy_time::Duration;
use embedded_io_async::{Read as AsyncRead, Write as AsyncWrite};
use embedded_tls::{Aes128GcmSha256, TlsConfig, TlsConnection, TlsContext, UnsecureProvider};
use esp_bootloader_esp_idf::ota::OtaImageState;
use esp_bootloader_esp_idf::ota_updater::OtaUpdater;
use esp_bootloader_esp_idf::partitions::PARTITION_TABLE_MAX_LEN;
use esp_hal::Blocking;
use esp_hal::flash::Flash;
use esp_hal::rng::Rng;
use heapless::String;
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
/// directly into the inactive OTA partition in 4096-byte sectors, parking Core 1 only
/// during each brief flash erase/write or partition activation.
pub async fn stream_ota_upload<E, X, P>(
    sock: &mut TcpSocket<'_>,
    flash: &mut Flash<'_, Blocking>,
    initial_body: &[u8],
    content_length: usize,
    boundary: Option<&str>,
    expected_sha256: Option<[u8; 32]>,
    enter_flash: E,
    exit_flash: X,
    on_progress: P,
) -> Result<usize, &'static str>
where
    E: AsyncFnMut(),
    X: AsyncFnMut(),
    P: FnMut(u8),
{
    stream_ota_from_reader(
        sock,
        flash,
        initial_body,
        content_length,
        boundary,
        expected_sha256,
        enter_flash,
        exit_flash,
        on_progress,
    )
    .await
}

/// Download a raw `.bin` firmware image over HTTP or HTTPS and write it to the inactive OTA slot.
pub async fn stream_ota_from_url<E, X, P>(
    stack: Stack<'static>,
    flash: &mut Flash<'_, Blocking>,
    url: &str,
    expected_sha256: Option<[u8; 32]>,
    enter_flash: E,
    exit_flash: X,
    on_progress: P,
) -> Result<usize, &'static str>
where
    E: AsyncFnMut(),
    X: AsyncFnMut(),
    P: FnMut(u8),
{
    let (is_tls, default_port, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, 443u16, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, 80u16, r)
    } else {
        return Err("url must start with http:// or https://");
    };
    let (host_port, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p_s)) => (h, p_s.parse::<u16>().map_err(|_| "invalid url port")?),
        None => (host_port, default_port),
    };
    if host.is_empty() {
        return Err("empty url host");
    }

    let ip = crate::resolve_host(stack, host)
        .await
        .ok_or("ota dns failed")?;

    let mut rx_buf = [0u8; 2048];
    let mut tx_buf = [0u8; 1024];
    let mut sock = TcpSocket::new(stack, &mut rx_buf, &mut tx_buf);
    sock.set_timeout(Some(Duration::from_secs(15)));
    sock.connect((ip, port))
        .await
        .map_err(|_| "ota connect failed")?;

    let mut req: String<256> = String::new();
    let _ = write!(
        req,
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: cyd-miner-rs/{}\r\nConnection: close\r\n\r\n",
        path,
        host,
        env!("CARGO_PKG_VERSION")
    );

    if is_tls {
        let mut tls_rx = Vec::new();
        let mut tls_tx = Vec::new();
        if tls_rx.try_reserve_exact(16384).is_err() || tls_tx.try_reserve_exact(1024).is_err() {
            return Err("low heap for tls ota");
        }
        tls_rx.resize(16384, 0);
        tls_tx.resize(1024, 0);
        let cfg = TlsConfig::new().with_server_name(host);
        let mut tls: TlsConnection<'_, TcpSocket<'_>, Aes128GcmSha256> =
            TlsConnection::new(sock, &mut tls_rx, &mut tls_tx);
        let mut rng = HalRng(Rng::new());
        tls.open(TlsContext::new(
            &cfg,
            UnsecureProvider::new::<Aes128GcmSha256>(&mut rng),
        ))
        .await
        .map_err(|_| "ota tls handshake failed")?;
        tls.write_all(req.as_bytes())
            .await
            .map_err(|_| "ota http send failed")?;
        let _ = tls.flush().await;
        read_hdrs_and_stream(
            &mut tls,
            flash,
            expected_sha256,
            enter_flash,
            exit_flash,
            on_progress,
        )
        .await
    } else {
        sock.write_all(req.as_bytes())
            .await
            .map_err(|_| "ota http send failed")?;
        let _ = sock.flush().await;
        read_hdrs_and_stream(
            &mut sock,
            flash,
            expected_sha256,
            enter_flash,
            exit_flash,
            on_progress,
        )
        .await
    }
}

async fn read_hdrs_and_stream<R: AsyncRead, E: AsyncFnMut(), X: AsyncFnMut(), P: FnMut(u8)>(
    reader: &mut R,
    flash: &mut Flash<'_, Blocking>,
    expected_sha256: Option<[u8; 32]>,
    enter_flash: E,
    exit_flash: X,
    on_progress: P,
) -> Result<usize, &'static str> {
    let mut hdr_buf = [0u8; 1024];
    let mut total = 0usize;
    let hdr_end = loop {
        if let Some(pos) = crate::find_http_header_end(&hdr_buf[..total]) {
            break pos;
        }
        if total >= hdr_buf.len() {
            return Err("ota response headers too large");
        }
        match embassy_time::with_timeout(Duration::from_secs(8), reader.read(&mut hdr_buf[total..])).await {
            Ok(Ok(n)) if n > 0 => total += n,
            _ => return Err("ota header read error"),
        }
    };
    let status_ok = core::str::from_utf8(&hdr_buf[..hdr_end - 4])
        .ok()
        .and_then(|h| h.lines().next())
        .is_some_and(|l| l.contains(" 200 "));
    if !status_ok {
        return Err("ota url returned non-200 status");
    }
    let cl = crate::parse_content_length(&hdr_buf[..hdr_end]);
    if cl < 1024 {
        return Err("ota content-length missing or too small");
    }
    stream_ota_from_reader(
        reader,
        flash,
        &hdr_buf[hdr_end..total],
        cl,
        None,
        expected_sha256,
        enter_flash,
        exit_flash,
        on_progress,
    )
    .await
}

async fn stream_ota_from_reader<R, E, X, P>(
    sock: &mut R,
    flash: &mut Flash<'_, Blocking>,
    initial_body: &[u8],
    content_length: usize,
    boundary: Option<&str>,
    expected_sha256: Option<[u8; 32]>,
    mut enter_flash: E,
    mut exit_flash: X,
    mut on_progress: P,
) -> Result<usize, &'static str>
where
    R: AsyncRead,
    E: AsyncFnMut(),
    X: AsyncFnMut(),
    P: FnMut(u8),
{
    on_progress(0);
    if content_length < 1024 {
        return Err("image too small");
    }

    let mut pt_buf = [0u8; PARTITION_TABLE_MAX_LEN];
    enter_flash().await;
    let ota_init = OtaUpdater::new(flash, &mut pt_buf);
    let mut ota = match ota_init {
        Ok(o) => o,
        Err(_) => {
            exit_flash().await;
            return Err("no dual-OTA partition table");
        }
    };
    let (mut region, next_slot) = match ota.next_partition() {
        Ok(v) => v,
        Err(_) => {
            exit_flash().await;
            return Err("no next OTA slot");
        }
    };
    exit_flash().await;
    let part_cap = region.capacity();
    let max_upload = if boundary.is_some() {
        part_cap + 4096
    } else {
        part_cap
    };
    if content_length > max_upload {
        return Err("image exceeds OTA partition size");
    }
    info!("OTA upload starting -> slot {:?}", next_slot);

    let mut stream_buf = alloc::vec![0u8; 2048];
    let mut buf_len = initial_body.len().min(stream_buf.len());
    let mut total_rx = buf_len;
    stream_buf[..buf_len].copy_from_slice(&initial_body[..buf_len]);

    // If multipart, strip the initial multipart headers up to `\r\n\r\n`
    if boundary.is_some() {
        while crate::find_http_header_end(&stream_buf[..buf_len]).is_none() {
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
        let hdr_end = crate::find_http_header_end(&stream_buf[..buf_len]).unwrap();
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
    let mut sector_buf = alloc::vec![0xFFu8; 4096];
    let mut sector_fill = 0usize;
    let mut last_pct = 0u8;
    let mut sha = expected_sha256.map(|_| Sha256State::new());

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
            if let Some(ref mut s) = sha {
                s.update(&stream_buf[..flush_len]);
            }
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
                    write_sector_paused(&mut region, flash_off, &sector_buf, &mut enter_flash, &mut exit_flash)
                        .await?;
                    embassy_futures::yield_now().await;
                    flash_off += 4096;
                    sector_fill = 0;
                    let pct = ((flash_off as u64 * 100) / (content_length as u64).max(1)).min(99) as u8;
                    if pct != last_pct {
                        last_pct = pct;
                        on_progress(pct);
                    }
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
        write_sector_paused(&mut region, flash_off, &sector_buf, &mut enter_flash, &mut exit_flash)
            .await?;
        flash_off += sector_fill as u32;
    }

    drop(region);
    if let (Some(exp), Some(s)) = (expected_sha256, sha) {
        if s.finalize() != exp {
            return Err("firmware sha256 mismatch");
        }
    }
    enter_flash().await;
    let act = ota.activate_next_partition();
    if act.is_ok() {
        let _ = ota.set_current_ota_state(OtaImageState::New);
    }
    exit_flash().await;
    act.map_err(|_| "failed to activate OTA partition")?;
    on_progress(100);
    info!("OTA upload complete ({} bytes written), rebooting...", flash_off);
    Ok(flash_off as usize)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

async fn write_sector_paused<E: AsyncFnMut(), X: AsyncFnMut()>(
    region: &mut esp_bootloader_esp_idf::partitions::AutoFlashRegion<'_, '_>,
    offset: u32,
    sector: &[u8],
    enter_flash: &mut E,
    exit_flash: &mut X,
) -> Result<(), &'static str> {
    enter_flash().await;
    let er = region.erase(offset, offset + 4096);
    let wr = if er.is_ok() {
        region.write(offset, sector)
    } else {
        er
    };
    exit_flash().await;
    wr.map_err(|_| "flash sector write failed")
}
