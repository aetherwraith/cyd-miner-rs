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
    mut enter_flash: E,
    mut exit_flash: X,
    mut on_progress: P,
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
        Some(content_length),
        boundary,
        expected_sha256,
        &mut enter_flash,
        &mut exit_flash,
        &mut on_progress,
    )
    .await
}

/// Download a raw `.bin` firmware image over HTTP or HTTPS (following `301`/`302`/`307`/`308` redirects
/// and handling both `Content-Length` and chunked transfers) and write it to the inactive OTA slot.
pub async fn stream_ota_from_url<E, X, P>(
    stack: Stack<'static>,
    flash: &mut Flash<'_, Blocking>,
    url: &str,
    expected_sha256: Option<[u8; 32]>,
    mut enter_flash: E,
    mut exit_flash: X,
    mut on_progress: P,
) -> Result<usize, &'static str>
where
    E: AsyncFnMut(),
    X: AsyncFnMut(),
    P: FnMut(u8),
{
    let _gate = crate::TLS_GATE.lock().await;
    let mut cur_url: String<384> = String::new();
    if cur_url.push_str(url.trim()).is_err() {
        return Err("ota url too long");
    }

    for _hop in 0..4 {
        let (is_tls, default_port, rest) = if let Some(r) = cur_url.strip_prefix("https://") {
            (true, 443u16, r)
        } else if let Some(r) = cur_url.strip_prefix("http://") {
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

        let mut rx_buf = alloc::vec![0u8; 2048];
        let mut tx_buf = alloc::vec![0u8; 1024];
        let mut sock = TcpSocket::new(stack, &mut rx_buf, &mut tx_buf);
        sock.set_timeout(Some(Duration::from_secs(15)));
        sock.connect((ip, port))
            .await
            .map_err(|_| "ota connect failed")?;

        let mut req: String<512> = String::new();
        let _ = write!(
            req,
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: cyd-miner-rs/{}\r\nConnection: close\r\n\r\n",
            path,
            host,
            env!("CARGO_PKG_VERSION")
        );

        enum UrlOutcome {
            Done(usize),
            Redirect(String<384>),
        }

        let out = if is_tls {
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
            match read_hdrs_and_stream(
                &mut tls,
                flash,
                expected_sha256,
                &mut enter_flash,
                &mut exit_flash,
                &mut on_progress,
            )
            .await?
            {
                HdrStreamRes::Written(w) => UrlOutcome::Done(w),
                HdrStreamRes::Redirect(loc) => UrlOutcome::Redirect(loc),
            }
        } else {
            sock.write_all(req.as_bytes())
                .await
                .map_err(|_| "ota http send failed")?;
            let _ = sock.flush().await;
            match read_hdrs_and_stream(
                &mut sock,
                flash,
                expected_sha256,
                &mut enter_flash,
                &mut exit_flash,
                &mut on_progress,
            )
            .await?
            {
                HdrStreamRes::Written(w) => UrlOutcome::Done(w),
                HdrStreamRes::Redirect(loc) => UrlOutcome::Redirect(loc),
            }
        };

        match out {
            UrlOutcome::Done(w) => return Ok(w),
            UrlOutcome::Redirect(loc) => {
                if loc.starts_with("http://") || loc.starts_with("https://") {
                    cur_url = loc;
                } else if loc.starts_with('/') {
                    let mut next: String<384> = String::new();
                    let scheme = if is_tls { "https" } else { "http" };
                    if write!(next, "{}://{}{}", scheme, host_port, loc).is_err() {
                        return Err("redirect url too long");
                    }
                    cur_url = next;
                } else {
                    return Err("unsupported ota redirect location");
                }
                continue;
            }
        }
    }
    Err("too many ota redirects")
}

enum HdrStreamRes {
    Written(usize),
    Redirect(String<384>),
}

struct ChunkedReader<'a, R> {
    inner: &'a mut R,
    initial: &'a [u8],
    init_pos: usize,
    rem_in_chunk: usize,
    done: bool,
    hdr_line: [u8; 32],
}

impl<'a, R: AsyncRead> ChunkedReader<'a, R> {
    fn new(inner: &'a mut R, initial: &'a [u8]) -> Self {
        Self {
            inner,
            initial,
            init_pos: 0,
            rem_in_chunk: 0,
            done: false,
            hdr_line: [0u8; 32],
        }
    }

    async fn read_byte(&mut self) -> Result<u8, &'static str> {
        if self.init_pos < self.initial.len() {
            let b = self.initial[self.init_pos];
            self.init_pos += 1;
            return Ok(b);
        }
        let mut b = [0u8; 1];
        match embassy_time::with_timeout(Duration::from_secs(6), self.inner.read(&mut b)).await {
            Ok(Ok(1)) => Ok(b[0]),
            _ => Err("chunked ota read error"),
        }
    }

    async fn read_chunk_size(&mut self) -> Result<usize, &'static str> {
        let mut len = 0usize;
        loop {
            let b = self.read_byte().await?;
            if b == b'\r' {
                continue;
            }
            if b == b'\n' {
                if len == 0 {
                    continue;
                }
                let s = core::str::from_utf8(&self.hdr_line[..len]).map_err(|_| "bad chunk hdr")?;
                let hex = s.split(';').next().unwrap_or("").trim();
                return usize::from_str_radix(hex, 16).map_err(|_| "bad chunk size");
            }
            if len < self.hdr_line.len() {
                self.hdr_line[len] = b;
                len += 1;
            }
        }
    }

    async fn read_chunk(&mut self, buf: &mut [u8]) -> Result<usize, &'static str> {
        if self.done || buf.is_empty() {
            return Ok(0);
        }
        if self.rem_in_chunk == 0 {
            let sz = self.read_chunk_size().await?;
            if sz == 0 {
                self.done = true;
                return Ok(0);
            }
            self.rem_in_chunk = sz;
        }
        let want = buf.len().min(self.rem_in_chunk);
        if self.init_pos < self.initial.len() {
            let avail = self.initial.len() - self.init_pos;
            let n = want.min(avail);
            buf[..n].copy_from_slice(&self.initial[self.init_pos..self.init_pos + n]);
            self.init_pos += n;
            self.rem_in_chunk -= n;
            if self.rem_in_chunk == 0 {
                let _ = self.read_byte().await;
                let _ = self.read_byte().await;
            }
            return Ok(n);
        }
        match embassy_time::with_timeout(Duration::from_secs(6), self.inner.read(&mut buf[..want])).await {
            Ok(Ok(0)) => Err("unexpected chunked EOF"),
            Ok(Ok(n)) => {
                self.rem_in_chunk -= n;
                if self.rem_in_chunk == 0 {
                    // Consume trailing `\r\n` after chunk data
                    let _ = self.read_byte().await;
                    let _ = self.read_byte().await;
                }
                Ok(n)
            }
            _ => Err("chunked payload read timeout"),
        }
    }
}

async fn read_hdrs_and_stream<R: AsyncRead, E: AsyncFnMut(), X: AsyncFnMut(), P: FnMut(u8)>(
    reader: &mut R,
    flash: &mut Flash<'_, Blocking>,
    expected_sha256: Option<[u8; 32]>,
    enter_flash: &mut E,
    exit_flash: &mut X,
    on_progress: &mut P,
) -> Result<HdrStreamRes, &'static str> {
    let mut hdr_buf = alloc::vec![0u8; 1536];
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
    let (status, loc_opt) = crate::parse_http_status_and_location(&hdr_buf[..hdr_end]);
    if matches!(status, 301 | 302 | 303 | 307 | 308) {
        let Some(loc) = loc_opt else {
            return Err("ota redirect missing location");
        };
        let mut next: String<384> = String::new();
        if next.push_str(loc).is_err() {
            return Err("redirect location too long");
        }
        return Ok(HdrStreamRes::Redirect(next));
    }
    if status != 200 {
        return Err("ota url returned non-200 status");
    }
    let chunked = crate::find_http_header(&hdr_buf[..hdr_end], "transfer-encoding")
        .is_some_and(|v| v.as_bytes().windows(7).any(|w| w.eq_ignore_ascii_case(b"chunked")));
    let cl = crate::parse_content_length(&hdr_buf[..hdr_end]);
    if !chunked && cl < 1024 {
        return Err("ota content-length missing or too small");
    }
    let content_len_opt = if chunked && cl == 0 { None } else { Some(cl) };
    let initial = &hdr_buf[hdr_end..total];
    let written = if content_len_opt.is_some() {
        stream_ota_from_reader(
            reader,
            flash,
            initial,
            content_len_opt,
            None,
            expected_sha256,
            enter_flash,
            exit_flash,
            on_progress,
        )
        .await?
    } else {
        // Chunked response: seed pre-read chunk bytes from hdr_buf if present isn't trivial,
        // so parse any buffered tail via small inline slice + ChunkedReader if empty.
        if !initial.is_empty() {
            stream_ota_chunked(
                reader,
                flash,
                initial,
                expected_sha256,
                enter_flash,
                exit_flash,
                on_progress,
            )
            .await?
        } else {
            stream_ota_chunked(
                reader,
                flash,
                &[],
                expected_sha256,
                enter_flash,
                exit_flash,
                on_progress,
            )
            .await?
        }
    };
    Ok(HdrStreamRes::Written(written))
}

async fn stream_ota_chunked<R: AsyncRead, E: AsyncFnMut(), X: AsyncFnMut(), P: FnMut(u8)>(
    reader: &mut R,
    flash: &mut Flash<'_, Blocking>,
    initial: &[u8],
    expected_sha256: Option<[u8; 32]>,
    enter_flash: &mut E,
    exit_flash: &mut X,
    on_progress: &mut P,
) -> Result<usize, &'static str> {
    on_progress(0);
    let mut pt_vec = alloc::vec![0u8; PARTITION_TABLE_MAX_LEN];
    let pt_arr: &mut [u8; PARTITION_TABLE_MAX_LEN] = (&mut pt_vec[..]).try_into().unwrap();
    enter_flash().await;
    let ota_init = OtaUpdater::new(flash, pt_arr);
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
    info!("OTA chunked download starting -> slot {:?}", next_slot);

    let mut cr = ChunkedReader::new(reader, initial);
    let mut stream_buf = alloc::vec![0u8; 2048];
    let mut sector_buf = alloc::vec![0xFFu8; 4096];
    let mut sector_fill = 0usize;
    let mut flash_off = 0u32;
    let mut sha = expected_sha256.map(|_| Sha256State::new());
    let mut first_byte = true;

    loop {
        let n = cr.read_chunk(&mut stream_buf).await?;
        if n == 0 {
            break;
        }
        if first_byte {
            first_byte = false;
            if stream_buf[0] != 0xE9 {
                return Err("invalid ESP32 firmware magic (expected 0xE9)");
            }
        }
        if let Some(ref mut s) = sha {
            s.update(&stream_buf[..n]);
        }
        let mut idx = 0usize;
        while idx < n {
            let take = (n - idx).min(4096 - sector_fill);
            sector_buf[sector_fill..sector_fill + take].copy_from_slice(&stream_buf[idx..idx + take]);
            sector_fill += take;
            idx += take;
            if sector_fill == 4096 {
                if (flash_off as usize) + 4096 > part_cap {
                    return Err("image overflowed partition");
                }
                write_sector_paused(&mut region, flash_off, &sector_buf, enter_flash, exit_flash).await?;
                embassy_futures::yield_now().await;
                flash_off += 4096;
                sector_fill = 0;
                on_progress(((flash_off as u64 * 100) / (part_cap as u64).max(1)).min(99) as u8);
            }
        }
    }
    if (flash_off as usize) + sector_fill < 1024 {
        return Err("image too small");
    }
    if sector_fill > 0 {
        sector_buf[sector_fill..4096].fill(0xFF);
        if (flash_off as usize) + 4096 > part_cap {
            return Err("image overflowed partition");
        }
        write_sector_paused(&mut region, flash_off, &sector_buf, enter_flash, exit_flash).await?;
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
    Ok(flash_off as usize)
}

async fn stream_ota_from_reader<R, E, X, P>(
    sock: &mut R,
    flash: &mut Flash<'_, Blocking>,
    initial_body: &[u8],
    content_length: Option<usize>,
    boundary: Option<&str>,
    expected_sha256: Option<[u8; 32]>,
    enter_flash: &mut E,
    exit_flash: &mut X,
    on_progress: &mut P,
) -> Result<usize, &'static str>
where
    R: AsyncRead,
    E: AsyncFnMut(),
    X: AsyncFnMut(),
    P: FnMut(u8),
{
    let content_length = content_length.ok_or("missing content length")?;
    on_progress(0);
    if content_length < 1024 {
        return Err("image too small");
    }

    let mut pt_vec = alloc::vec![0u8; PARTITION_TABLE_MAX_LEN];
    let pt_arr: &mut [u8; PARTITION_TABLE_MAX_LEN] = (&mut pt_vec[..]).try_into().unwrap();
    enter_flash().await;
    let ota_init = OtaUpdater::new(flash, pt_arr);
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

    let mut stream_buf = alloc::vec![0u8; initial_body.len().max(2560)];
    let mut buf_len = initial_body.len();
    let mut total_rx = buf_len;
    stream_buf[..buf_len].copy_from_slice(initial_body);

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
    let mut tail_marker: heapless::String<144> = heapless::String::new();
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
                    write_sector_paused(&mut region, flash_off, &sector_buf, enter_flash, exit_flash)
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
        write_sector_paused(&mut region, flash_off, &sector_buf, enter_flash, exit_flash)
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
