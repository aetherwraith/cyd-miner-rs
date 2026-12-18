//! Dual-partition OTA support (`esp-bootloader-esp-idf::ota_updater::OtaUpdater`)
//! and streaming `POST /update` handler for `cyd-miner-rs`.

extern crate alloc;

use alloc::vec::Vec;
use crate::chain::{HalRng, alloc_tls_bufs, try_alloc_vec};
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
    stream_ota_impl(
        sock,
        flash,
        initial_body,
        Some(content_length),
        false,
        boundary,
        expected_sha256,
        &mut enter_flash,
        &mut exit_flash,
        &mut on_progress,
    )
    .await
}

/// Download a raw `.bin` firmware image over HTTP or HTTPS (following `301`/`302`/`303`/`307`/`308` redirects
/// and handling both `Content-Length` and chunked transfers) and write it to the inactive OTA slot.
/// Callers must hold `crate::TLS_GATE` before entering flash/OTA.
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
    let mut cur_url: String<768> = String::new();
    if cur_url.push_str(url.trim()).is_err() {
        return Err("ota url too long");
    }
    let mut tls_bufs: Option<(Vec<u8>, Vec<u8>)> = None;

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

        let ip = embassy_time::with_timeout(Duration::from_secs(6), crate::resolve_host(stack, host))
            .await
            .ok()
            .flatten()
            .ok_or("ota dns failed")?;

        let mut rx_buf = try_alloc_vec(2048, 0).ok_or("low heap for ota rx")?;
        let mut tx_buf = try_alloc_vec(512, 0).ok_or("low heap for ota tx")?;
        let mut sock = TcpSocket::new(stack, &mut rx_buf, &mut tx_buf);
        sock.set_timeout(Some(Duration::from_secs(15)));
        embassy_time::with_timeout(Duration::from_secs(10), sock.connect((ip, port)))
            .await
            .map_err(|_| "ota connect timeout")?
            .map_err(|_| "ota connect failed")?;

        let mut req: String<896> = String::new();
        let hdr_host = if port != default_port { host_port } else { host };
        if write!(
            req,
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: cyd-miner-rs/{}\r\nConnection: close\r\n\r\n",
            path,
            hdr_host,
            env!("CARGO_PKG_VERSION")
        )
        .is_err()
        {
            return Err("ota url too long");
        }

        let out = if is_tls {
            if tls_bufs.is_none() {
                tls_bufs = Some(alloc_tls_bufs().ok_or("low heap for tls ota")?);
            }
            let (tls_rx, tls_tx) = tls_bufs.as_mut().unwrap();
            let cfg = TlsConfig::new().with_server_name(host);
            let mut tls: TlsConnection<'_, TcpSocket<'_>, Aes128GcmSha256> =
                TlsConnection::new(sock, tls_rx, tls_tx);
            let mut rng = HalRng(Rng::new());
            embassy_time::with_timeout(
                Duration::from_secs(10),
                tls.open(TlsContext::new(
                    &cfg,
                    UnsecureProvider::new::<Aes128GcmSha256>(&mut rng),
                )),
            )
            .await
            .map_err(|_| "ota tls handshake timeout")?
            .map_err(|_| "ota tls handshake failed")?;
            send_and_stream_ota(
                &mut tls,
                req.as_str(),
                flash,
                expected_sha256,
                &mut enter_flash,
                &mut exit_flash,
                &mut on_progress,
            )
            .await?
        } else {
            send_and_stream_ota(
                &mut sock,
                req.as_str(),
                flash,
                expected_sha256,
                &mut enter_flash,
                &mut exit_flash,
                &mut on_progress,
            )
            .await?
        };

        match out {
            HdrStreamRes::Written(w) => return Ok(w),
            HdrStreamRes::Redirect(loc) => {
                let scheme = if is_tls { "https" } else { "http" };
                if loc.starts_with("http://") || loc.starts_with("https://") {
                    cur_url = loc;
                } else if let Some(after) = loc.strip_prefix("//") {
                    let mut next: String<768> = String::new();
                    if write!(next, "{}://{}", scheme, after).is_err() {
                        return Err("redirect url too long");
                    }
                    cur_url = next;
                } else if loc.starts_with('/') {
                    let mut next: String<768> = String::new();
                    if write!(next, "{}://{}{}", scheme, host_port, loc).is_err() {
                        return Err("redirect url too long");
                    }
                    cur_url = next;
                } else {
                    return Err("unsupported ota redirect location");
                }
            }
        }
    }
    Err("too many ota redirects")
}

async fn send_and_stream_ota<
    S: AsyncRead + AsyncWrite,
    E: AsyncFnMut(),
    X: AsyncFnMut(),
    P: FnMut(u8),
>(
    stream: &mut S,
    req: &str,
    flash: &mut Flash<'_, Blocking>,
    expected_sha256: Option<[u8; 32]>,
    enter_flash: &mut E,
    exit_flash: &mut X,
    on_progress: &mut P,
) -> Result<HdrStreamRes, &'static str> {
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|_| "ota http send failed")?;
    let _ = stream.flush().await;
    read_hdrs_and_stream(
        stream,
        flash,
        expected_sha256,
        enter_flash,
        exit_flash,
        on_progress,
    )
    .await
}

enum HdrStreamRes {
    Written(usize),
    Redirect(String<768>),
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

    async fn consume_crlf(&mut self) -> Result<(), &'static str> {
        let b = self.read_byte().await?;
        if b == b'\r' {
            if self.read_byte().await? != b'\n' {
                return Err("bad chunk terminator");
            }
            Ok(())
        } else if b == b'\n' {
            Ok(())
        } else {
            Err("bad chunk terminator")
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
                self.consume_crlf().await?;
            }
            return Ok(n);
        }
        match embassy_time::with_timeout(Duration::from_secs(6), self.inner.read(&mut buf[..want])).await {
            Ok(Ok(0)) => Err("unexpected chunked EOF"),
            Ok(Ok(n)) => {
                self.rem_in_chunk -= n;
                if self.rem_in_chunk == 0 {
                    self.consume_crlf().await?;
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
    // Stream HTTP response headers line-by-line so long CDN/signed headers stay off heap.
    let mut rx = [0u8; 256];
    let mut rx_len = 0usize;
    let mut rx_pos = 0usize;
    let mut status: u16 = 0;
    let mut loc: String<768> = String::new();
    let mut loc_overflow = false;
    let mut cl: Option<usize> = None;
    let mut chunked = false;
    let mut hdr_lines = 0u16;

    let mut line_key: [u8; 32] = [0u8; 32];
    let mut line_val: [u8; 48] = [0u8; 48];
    let mut key_len = 0usize;
    let mut val_len = 0usize;
    let mut saw_colon = false;
    let mut is_loc_hdr = false;
    let mut line_chars = 0usize;

    loop {
        if rx_pos >= rx_len {
            rx_pos = 0;
            rx_len = match embassy_time::with_timeout(Duration::from_secs(8), reader.read(&mut rx)).await {
                Ok(Ok(n)) if n > 0 => n,
                _ => return Err("ota header read error"),
            };
        }
        let b = rx[rx_pos];
        rx_pos += 1;
        if b == b'\r' {
            continue;
        }
        if b == b'\n' {
            if line_chars == 0 {
                break;
            }
            if hdr_lines == 0 {
                if let Ok(s) = core::str::from_utf8(&line_key[..key_len]) {
                    status = s
                        .split_whitespace()
                        .nth(1)
                        .and_then(|c| c.parse::<u16>().ok())
                        .unwrap_or(0);
                }
            } else if saw_colon {
                if let (Ok(k), Ok(v)) = (
                    core::str::from_utf8(&line_key[..key_len]),
                    core::str::from_utf8(&line_val[..val_len]),
                ) {
                    let kt = k.trim();
                    let vt = v.trim();
                    if kt.eq_ignore_ascii_case("content-length") {
                        cl = vt.parse::<usize>().ok();
                    } else if kt.eq_ignore_ascii_case("transfer-encoding")
                        && vt.as_bytes().windows(7).any(|w| w.eq_ignore_ascii_case(b"chunked"))
                    {
                        chunked = true;
                    }
                }
            }
            hdr_lines += 1;
            key_len = 0;
            val_len = 0;
            saw_colon = false;
            is_loc_hdr = false;
            line_chars = 0;
            continue;
        }
        line_chars += 1;
        if hdr_lines == 0 {
            if key_len < line_key.len() {
                line_key[key_len] = b;
                key_len += 1;
            }
        } else if !saw_colon {
            if b == b':' {
                saw_colon = true;
                is_loc_hdr = core::str::from_utf8(&line_key[..key_len])
                    .is_ok_and(|k| k.trim().eq_ignore_ascii_case("location"));
                if is_loc_hdr {
                    loc.clear();
                    loc_overflow = false;
                }
            } else if key_len < line_key.len() {
                line_key[key_len] = b;
                key_len += 1;
            }
        } else if is_loc_hdr {
            if !(loc.is_empty() && (b == b' ' || b == b'\t')) {
                if loc.push(b as char).is_err() {
                    loc_overflow = true;
                }
            }
        } else if val_len < line_val.len() {
            line_val[val_len] = b;
            val_len += 1;
        }
    }

    if matches!(status, 301 | 302 | 303 | 307 | 308) {
        while loc.ends_with([' ', '\t']) {
            loc.pop();
        }
        if loc.is_empty() {
            return Err("ota redirect missing location");
        }
        if loc_overflow {
            return Err("redirect location too long");
        }
        return Ok(HdrStreamRes::Redirect(loc));
    }
    if status != 200 {
        return Err("ota url returned non-200 status");
    }
    let content_len_opt = if chunked { None } else { cl };
    if !chunked && content_len_opt.is_none_or(|n| n < 1024) {
        return Err("ota content-length missing or too small");
    }
    let written = stream_ota_impl(
        reader,
        flash,
        &rx[rx_pos..rx_len],
        content_len_opt,
        chunked,
        None,
        expected_sha256,
        enter_flash,
        exit_flash,
        on_progress,
    )
    .await?;
    Ok(HdrStreamRes::Written(written))
}

#[allow(clippy::too_many_arguments)]
async fn stream_ota_impl<R: AsyncRead, E: AsyncFnMut(), X: AsyncFnMut(), P: FnMut(u8)>(
    sock: &mut R,
    flash: &mut Flash<'_, Blocking>,
    initial_body: &[u8],
    content_length: Option<usize>,
    chunked: bool,
    boundary: Option<&str>,
    expected_sha256: Option<[u8; 32]>,
    enter_flash: &mut E,
    exit_flash: &mut X,
    on_progress: &mut P,
) -> Result<usize, &'static str> {
    if let Some(b) = boundary {
        if b.len() > 128 {
            return Err("multipart boundary too long");
        }
    }
    if !chunked {
        let cl = content_length.ok_or("missing content length")?;
        if cl < 1024 {
            return Err("image too small");
        }
    }
    on_progress(0);

    let mut pt_vec = try_alloc_vec(PARTITION_TABLE_MAX_LEN, 0).ok_or("low heap for partition table")?;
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
    if !chunked {
        let cl = content_length.unwrap_or(0);
        let max_upload = if boundary.is_some() {
            part_cap + 4096
        } else {
            part_cap
        };
        if cl > max_upload {
            return Err("image exceeds OTA partition size");
        }
    }
    info!("OTA write starting -> slot {:?}", next_slot);

    let mut sector_buf = try_alloc_vec(4096, 0xFF).ok_or("low heap for sector buffer")?;
    let mut sector_fill = 0usize;
    let mut flash_off = 0u32;
    let mut last_pct = 0u8;
    let mut sha = expected_sha256.map(|_| Sha256State::new());
    let mut first_byte = true;
    let est_total = content_length.unwrap_or(part_cap);

    if chunked {
        let mut cr = ChunkedReader::new(sock, initial_body);
        loop {
            let avail = 4096 - sector_fill;
            let n = cr.read_chunk(&mut sector_buf[sector_fill..sector_fill + avail]).await?;
            if n == 0 {
                break;
            }
            if first_byte {
                first_byte = false;
                if sector_buf[sector_fill] != 0xE9 {
                    return Err("invalid ESP32 firmware magic (expected 0xE9)");
                }
            }
            if let Some(ref mut s) = sha {
                s.update(&sector_buf[sector_fill..sector_fill + n]);
            }
            sector_fill += n;
            if sector_fill == 4096 {
                commit_sector(
                    &mut region,
                    &sector_buf,
                    part_cap,
                    est_total,
                    &mut flash_off,
                    &mut sector_fill,
                    &mut last_pct,
                    enter_flash,
                    exit_flash,
                    on_progress,
                )
                .await?;
            }
        }
    } else if boundary.is_none() {
        // Direct raw binary upload/download straight into sector_buf (no extra stream buffer).
        let cl = content_length.unwrap();
        let mut total_rx = 0usize;
        if !initial_body.is_empty() {
            let init_n = initial_body.len().min(cl);
            flush_ota_slice(
                &initial_body[..init_n],
                cl,
                part_cap,
                &mut region,
                &mut sector_buf,
                &mut sector_fill,
                &mut flash_off,
                &mut last_pct,
                &mut sha,
                &mut first_byte,
                enter_flash,
                exit_flash,
                on_progress,
            )
            .await?;
            total_rx += init_n;
        }
        while total_rx < cl {
            let want = (cl - total_rx).min(4096 - sector_fill);
            let n = match embassy_time::with_timeout(
                Duration::from_secs(5),
                sock.read(&mut sector_buf[sector_fill..sector_fill + want]),
            )
            .await
            {
                Ok(Ok(0)) => return Err("unexpected EOF during upload"),
                Ok(Ok(n)) => n,
                Ok(Err(_)) | Err(_) => return Err("upload socket error/timeout"),
            };
            if first_byte {
                first_byte = false;
                if sector_buf[sector_fill] != 0xE9 {
                    return Err("invalid ESP32 firmware magic (expected 0xE9)");
                }
            }
            if let Some(ref mut s) = sha {
                s.update(&sector_buf[sector_fill..sector_fill + n]);
            }
            sector_fill += n;
            total_rx += n;
            if sector_fill == 4096 {
                commit_sector(
                    &mut region,
                    &sector_buf,
                    part_cap,
                    cl,
                    &mut flash_off,
                    &mut sector_fill,
                    &mut last_pct,
                    enter_flash,
                    exit_flash,
                    on_progress,
                )
                .await?;
            }
        }
    } else {
        // Multipart upload: buffer sliding window to strip `\r\n\r\n` header & trailing `\r\n--<boundary>`.
        let cl = content_length.unwrap();
        let init_n = initial_body.len().min(cl);
        let mut stream_buf =
            try_alloc_vec(init_n.max(2560), 0).ok_or("low heap for multipart buffer")?;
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
            match embassy_time::with_timeout(Duration::from_secs(5), sock.read(&mut stream_buf[..want])).await {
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
            let _ = core::fmt::Write::write_fmt(&mut tail_marker, format_args!("\r\n--{}", b));
        }
        let keep_tail = tail_marker.len().max(136);

        loop {
            let mut hit_boundary = false;
            if !tail_marker.is_empty() {
                if let Some(pos) = find_subslice(&stream_buf[..buf_len], tail_marker.as_bytes()) {
                    buf_len = pos;
                    hit_boundary = true;
                }
            }
            let at_eof = total_rx >= cl || hit_boundary;
            let flush_len = if at_eof {
                buf_len
            } else {
                buf_len.saturating_sub(keep_tail)
            };
            if flush_len > 0 {
                flush_ota_slice(
                    &stream_buf[..flush_len],
                    cl,
                    part_cap,
                    &mut region,
                    &mut sector_buf,
                    &mut sector_fill,
                    &mut flash_off,
                    &mut last_pct,
                    &mut sha,
                    &mut first_byte,
                    enter_flash,
                    exit_flash,
                    on_progress,
                )
                .await?;
                let rem = buf_len - flush_len;
                stream_buf.copy_within(flush_len..buf_len, 0);
                buf_len = rem;
            }
            if hit_boundary {
                // Drain remaining multipart fields/epilogue quickly so client gets clean HTTP 200.
                while total_rx < cl {
                    let want = (cl - total_rx).min(stream_buf.len());
                    match embassy_time::with_timeout(Duration::from_secs(2), sock.read(&mut stream_buf[..want])).await {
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
        if total_rx < cl {
            return Err("incomplete firmware upload");
        }
    }

    if (flash_off as usize) + sector_fill < 1024 {
        return Err("image too small");
    }
    if sector_fill > 0 {
        if flash_off == 0 {
            validate_esp32_image_header(&sector_buf[..sector_fill])?;
        }
        sector_buf[sector_fill..4096].fill(0xFF);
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
    info!("OTA complete ({} bytes written), rebooting...", flash_off);
    Ok(flash_off as usize)
}

fn validate_esp32_image_header(first_sector: &[u8]) -> Result<(), &'static str> {
    if first_sector.len() < 24 || first_sector[0] != 0xE9 {
        return Err("invalid ESP32 firmware magic (expected 0xE9)");
    }
    let chip_id = u16::from_le_bytes([first_sector[12], first_sector[13]]);
    if chip_id != 0x0000 {
        return Err("firmware is not built for ESP32");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn commit_sector<E: AsyncFnMut(), X: AsyncFnMut(), P: FnMut(u8)>(
    region: &mut esp_bootloader_esp_idf::partitions::AutoFlashRegion<'_, '_>,
    sector_buf: &[u8],
    part_cap: usize,
    est_total: usize,
    flash_off: &mut u32,
    sector_fill: &mut usize,
    last_pct: &mut u8,
    enter_flash: &mut E,
    exit_flash: &mut X,
    on_progress: &mut P,
) -> Result<(), &'static str> {
    if *flash_off == 0 {
        validate_esp32_image_header(sector_buf)?;
    }
    if (*flash_off as usize) + 4096 > part_cap {
        return Err("image overflowed partition");
    }
    write_sector_paused(region, *flash_off, sector_buf, enter_flash, exit_flash).await?;
    embassy_futures::yield_now().await;
    *flash_off += 4096;
    *sector_fill = 0;
    let pct = ((*flash_off as u64 * 100) / (est_total as u64).max(1)).min(99) as u8;
    if pct != *last_pct {
        *last_pct = pct;
        on_progress(pct);
    }
    if *flash_off % 131_072 == 0 {
        info!("OTA: written {} KB", *flash_off / 1024);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn flush_ota_slice<E: AsyncFnMut(), X: AsyncFnMut(), P: FnMut(u8)>(
    data: &[u8],
    est_total: usize,
    part_cap: usize,
    region: &mut esp_bootloader_esp_idf::partitions::AutoFlashRegion<'_, '_>,
    sector_buf: &mut [u8],
    sector_fill: &mut usize,
    flash_off: &mut u32,
    last_pct: &mut u8,
    sha: &mut Option<Sha256State>,
    first_byte: &mut bool,
    enter_flash: &mut E,
    exit_flash: &mut X,
    on_progress: &mut P,
) -> Result<(), &'static str> {
    if data.is_empty() {
        return Ok(());
    }
    if *first_byte {
        *first_byte = false;
        if data[0] != 0xE9 {
            return Err("invalid ESP32 firmware magic (expected 0xE9)");
        }
    }
    if let Some(s) = sha.as_mut() {
        s.update(data);
    }
    let mut idx = 0usize;
    while idx < data.len() {
        let take = (data.len() - idx).min(4096 - *sector_fill);
        sector_buf[*sector_fill..*sector_fill + take].copy_from_slice(&data[idx..idx + take]);
        *sector_fill += take;
        idx += take;
        if *sector_fill == 4096 {
            commit_sector(
                region,
                sector_buf,
                part_cap,
                est_total,
                flash_off,
                sector_fill,
                last_pct,
                enter_flash,
                exit_flash,
                on_progress,
            )
            .await?;
        }
    }
    Ok(())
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
