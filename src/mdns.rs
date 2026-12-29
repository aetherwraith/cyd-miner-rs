//! Lightweight `no_std` mDNS/DNS-SD responder (`<hostname>.local`, `_services._dns-sd._udp.local`,
//! `_nerdminer._tcp.local`, `_http._tcp.local`) with rich `TXT` records, DNS `0xC0` compression,
//! `TTL=0` goodbye packets on reboot, and RFC 6762 legacy unicast / QU-bit support.

use core::fmt::Write;
use core::net::Ipv4Addr;
use embassy_net::udp::{PacketMetadata, UdpMetadata, UdpSocket};
use embassy_net::Stack;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use embassy_time::{Duration, Timer};
use heapless::String;
use log::info;

const MDNS_ADDR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const MDNS_PORT: u16 = 5353;

static MDNS_GOODBYE_SIG: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Trigger an immediate mDNS `TTL=0` goodbye announcement before rebooting.
pub fn signal_mdns_goodbye() {
    MDNS_GOODBYE_SIG.signal(());
}

#[derive(Clone, PartialEq, Eq)]
pub struct MdnsMeta {
    pub hostname: String<24>,
    pub worker: String<24>,
    pub coin: &'static str,
    pub env_sensor: &'static str,
}

fn push_label(lbl: &[u8], buf: &mut [u8], pos: &mut usize) -> bool {
    if *pos + 1 + lbl.len() > buf.len() {
        return false;
    }
    buf[*pos] = lbl.len() as u8;
    *pos += 1;
    buf[*pos..*pos + lbl.len()].copy_from_slice(lbl);
    *pos += lbl.len();
    true
}

fn push_ptr(target_off: usize, buf: &mut [u8], pos: &mut usize) -> bool {
    if *pos + 2 > buf.len() || target_off > 0x3FFF {
        return false;
    }
    buf[*pos] = 0xC0 | ((target_off >> 8) as u8);
    buf[*pos + 1] = (target_off & 0xFF) as u8;
    *pos += 2;
    true
}

fn encode_dns_name(labels: &[&[u8]], buf: &mut [u8], pos: &mut usize) -> bool {
    for &lbl in labels {
        if !push_label(lbl, buf, pos) {
            return false;
        }
    }
    if *pos >= buf.len() {
        return false;
    }
    buf[*pos] = 0;
    *pos += 1;
    true
}

fn append_a_record_compressed(
    host_local_off: Option<usize>,
    hostname: &[u8],
    ip: [u8; 4],
    ttl: u32,
    cache_flush: bool,
    out: &mut [u8],
    pos: &mut usize,
) -> bool {
    let ok = match host_local_off {
        Some(off) => push_ptr(off, out, pos),
        None => encode_dns_name(&[hostname, b"local"], out, pos),
    };
    if !ok || *pos + 14 > out.len() {
        return false;
    }
    let tb = ttl.to_be_bytes();
    let cls_hi = if cache_flush { 0x80 } else { 0x00 };
    // TYPE=A (1), CLASS=IN (+optional cache-flush), TTL, RDLENGTH=4, RDATA=ip
    out[*pos..*pos + 10]
        .copy_from_slice(&[0x00, 0x01, cls_hi, 0x01, tb[0], tb[1], tb[2], tb[3], 0x00, 0x04]);
    *pos += 10;
    out[*pos..*pos + 4].copy_from_slice(&ip);
    *pos += 4;
    true
}

/// Append RFC 6762 §6.1 NSEC record (`A`-only bitmap) so macOS/iOS/Linux don't wait 1–2s for AAAA.
fn append_nsec_a_only(
    name_ptr: usize,
    ttl: u32,
    cache_flush: bool,
    out: &mut [u8],
    pos: &mut usize,
) -> bool {
    if !push_ptr(name_ptr, out, pos) || *pos + 16 > out.len() {
        return false;
    }
    let tb = ttl.to_be_bytes();
    let cls_hi = if cache_flush { 0x80 } else { 0x00 };
    // TYPE=NSEC (47 = 0x002F), CLASS=IN|flush, TTL, RDLENGTH=6 (2B ptr + 4B bitmap: block 0, len 1, bit 1 = A)
    out[*pos..*pos + 10].copy_from_slice(&[
        0x00, 0x2F, cls_hi, 0x01, tb[0], tb[1], tb[2], tb[3], 0x00, 0x06,
    ]);
    *pos += 10;
    if !push_ptr(name_ptr, out, pos) {
        return false;
    }
    // Window block 0, bitmap length 1, bit 1 (TYPE 1 = A -> 0x40)
    out[*pos..*pos + 3].copy_from_slice(&[0x00, 0x01, 0x40]);
    // Fix RDLENGTH to 5 (2B ptr + 3B bitmap)
    out[*pos - 4..*pos - 2].copy_from_slice(&5u16.to_be_bytes());
    *pos += 3;
    true
}

fn build_a_response(
    txid: [u8; 2],
    hostname: &[u8],
    ip: [u8; 4],
    ttl: u32,
    cache_flush: bool,
    legacy_q: Option<&[u8]>,
    out: &mut [u8],
) -> usize {
    if hostname.is_empty() || out.len() < 128 {
        return 0;
    }
    let qd: u8 = if legacy_q.is_some() { 1 } else { 0 };
    // Header: ID=txid, Flags=0x8400 (Response, Authoritative), QD=qd, AN=1, NS=0, AR=1 (NSEC A-only)
    out[0..12].copy_from_slice(&[
        txid[0], txid[1], 0x84, 0x00, 0x00, qd, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    ]);
    let mut pos = 12;
    if let Some(q) = legacy_q {
        if pos + q.len() + 64 > out.len() {
            return 0;
        }
        out[pos..pos + q.len()].copy_from_slice(q);
        pos += q.len();
    }
    let a_name_off = pos;
    if !append_a_record_compressed(None, hostname, ip, ttl, cache_flush, out, &mut pos) {
        return 0;
    }
    if !append_nsec_a_only(a_name_off, ttl, cache_flush, out, &mut pos) {
        out[11] = 0; // drop AR count if NSEC didn't fit
    }
    pos
}

/// Build `_services._dns-sd._udp.local` PTR response advertising `_nerdminer._tcp.local` & `_http._tcp.local`.
fn build_services_response(txid: [u8; 2], ttl: u32, out: &mut [u8]) -> usize {
    if out.len() < 128 {
        return 0;
    }
    out[0..12].copy_from_slice(&[
        txid[0], txid[1], 0x84, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
    ]);
    let tb = ttl.to_be_bytes();
    let mut pos = 12;

    // 1. PTR `_services._dns-sd._udp.local` -> `_nerdminer._tcp.local`
    let svc_meta_off = pos;
    if !push_label(b"_services", out, &mut pos)
        || !push_label(b"_dns-sd", out, &mut pos)
        || !push_label(b"_udp", out, &mut pos)
    {
        return 0;
    }
    let local_off = pos;
    if !push_label(b"local", out, &mut pos) || pos + 11 > out.len() {
        return 0;
    }
    out[pos] = 0;
    pos += 1;
    let rd_pos = pos + 8;
    out[pos..pos + 8].copy_from_slice(&[0x00, 0x0C, 0x00, 0x01, tb[0], tb[1], tb[2], tb[3]]);
    pos += 10;
    let r1_start = pos;
    if !push_label(b"_nerdminer", out, &mut pos) {
        return 0;
    }
    let tcp_local_off = pos;
    if !push_label(b"_tcp", out, &mut pos) || !push_ptr(local_off, out, &mut pos) {
        return 0;
    }
    out[rd_pos..rd_pos + 2].copy_from_slice(&((pos - r1_start) as u16).to_be_bytes());

    // 2. PTR `_services._dns-sd._udp.local` -> `_http._tcp.local`
    if !push_ptr(svc_meta_off, out, &mut pos) || pos + 10 > out.len() {
        return 0;
    }
    let rd_pos = pos + 8;
    out[pos..pos + 8].copy_from_slice(&[0x00, 0x0C, 0x00, 0x01, tb[0], tb[1], tb[2], tb[3]]);
    pos += 10;
    let r2_start = pos;
    if !push_label(b"_http", out, &mut pos) || !push_ptr(tcp_local_off, out, &mut pos) {
        return 0;
    }
    out[rd_pos..rd_pos + 2].copy_from_slice(&((pos - r2_start) as u16).to_be_bytes());
    pos
}

fn build_txt_rdata(meta: &MdnsMeta, out: &mut [u8; 128]) -> usize {
    let mut pos = 0usize;
    let mut push_kv = |s: &str| {
        let b = s.as_bytes();
        if !b.is_empty() && b.len() <= 63 && pos + 1 + b.len() <= out.len() {
            out[pos] = b.len() as u8;
            pos += 1;
            out[pos..pos + b.len()].copy_from_slice(b);
            pos += b.len();
        }
    };
    push_kv(concat!("ver=", env!("CARGO_PKG_VERSION"), "-rs"));
    push_kv("board=ESP32-2432S028R");
    let mut kv: String<40> = String::new();
    let _ = write!(kv, "coin={}", meta.coin);
    push_kv(&kv);
    if !meta.worker.is_empty() {
        kv.clear();
        let _ = write!(kv, "worker={}", meta.worker);
        push_kv(&kv);
    }
    if !meta.env_sensor.is_empty() && meta.env_sensor != "none" {
        kv.clear();
        let _ = write!(kv, "env={}", meta.env_sensor);
        push_kv(&kv);
    }
    if pos == 0 {
        out[0] = 0;
        1
    } else {
        pos
    }
}

/// Build compressed DNS-SD response:
/// AN=2 (PTR `_nerdminer._tcp.local`, PTR `_http._tcp.local`), AR=5 (2× SRV + 2× rich TXT + A).
pub fn build_ptr_response(
    txid: [u8; 2],
    meta: &MdnsMeta,
    ip: [u8; 4],
    ttl: u32,
    cache_flush: bool,
    out: &mut [u8],
) -> usize {
    let hostname = meta.hostname.as_bytes();
    if hostname.is_empty() || out.len() < 400 {
        return 0;
    }
    let tb = ttl.to_be_bytes();
    let cls_hi = if cache_flush { 0x80 } else { 0x00 };
    out[0..12].copy_from_slice(&[
        txid[0], txid[1], 0x84, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x05,
    ]);
    let mut pos = 12;

    // 1. PTR `_nerdminer._tcp.local` -> `<host>._nerdminer._tcp.local`
    let nm_svc_off = pos;
    if !push_label(b"_nerdminer", out, &mut pos) {
        return 0;
    }
    let tcp_local_off = pos;
    if !push_label(b"_tcp", out, &mut pos) {
        return 0;
    }
    let local_off = pos;
    if !push_label(b"local", out, &mut pos) || pos + 11 > out.len() {
        return 0;
    }
    out[pos] = 0;
    pos += 1;
    let rd_pos = pos + 8;
    out[pos..pos + 8].copy_from_slice(&[0x00, 0x0C, 0x00, 0x01, tb[0], tb[1], tb[2], tb[3]]);
    pos += 10;
    let nm_inst_off = pos;
    if !push_label(hostname, out, &mut pos) || !push_ptr(nm_svc_off, out, &mut pos) {
        return 0;
    }
    out[rd_pos..rd_pos + 2].copy_from_slice(&((pos - nm_inst_off) as u16).to_be_bytes());

    // 2. PTR `_http._tcp.local` -> `<host>._http._tcp.local`
    let http_svc_off = pos;
    if !push_label(b"_http", out, &mut pos)
        || !push_ptr(tcp_local_off, out, &mut pos)
        || pos + 10 > out.len()
    {
        return 0;
    }
    let rd_pos = pos + 8;
    out[pos..pos + 8].copy_from_slice(&[0x00, 0x0C, 0x00, 0x01, tb[0], tb[1], tb[2], tb[3]]);
    pos += 10;
    let http_inst_off = pos;
    if !push_label(hostname, out, &mut pos) || !push_ptr(http_svc_off, out, &mut pos) {
        return 0;
    }
    out[rd_pos..rd_pos + 2].copy_from_slice(&((pos - http_inst_off) as u16).to_be_bytes());

    // 3. SRV `<host>._nerdminer._tcp.local` -> port 80, target `<host>.local`
    if !push_ptr(nm_inst_off, out, &mut pos) || pos + 16 > out.len() {
        return 0;
    }
    let rd_pos = pos + 8;
    out[pos..pos + 8].copy_from_slice(&[0x00, 0x21, cls_hi, 0x01, tb[0], tb[1], tb[2], tb[3]]);
    pos += 10;
    let srv_start = pos;
    out[pos..pos + 6].copy_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x50]);
    pos += 6;
    let host_local_off = pos;
    if !push_label(hostname, out, &mut pos) || !push_ptr(local_off, out, &mut pos) {
        return 0;
    }
    out[rd_pos..rd_pos + 2].copy_from_slice(&((pos - srv_start) as u16).to_be_bytes());

    // 4. SRV `<host>._http._tcp.local` -> port 80, target `<host>.local`
    if !push_ptr(http_inst_off, out, &mut pos) || pos + 18 > out.len() {
        return 0;
    }
    out[pos..pos + 8].copy_from_slice(&[0x00, 0x21, cls_hi, 0x01, tb[0], tb[1], tb[2], tb[3]]);
    out[pos + 8..pos + 10].copy_from_slice(&8u16.to_be_bytes()); // 6 B hdr + 2 B ptr
    out[pos + 10..pos + 16].copy_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x50]);
    pos += 16;
    if !push_ptr(host_local_off, out, &mut pos) {
        return 0;
    }

    // 5 & 6. Rich RFC 6763 TXT records (`ver`, `board`, `coin`, `worker`, `env`)
    let mut txt_buf = [0u8; 128];
    let txt_len = build_txt_rdata(meta, &mut txt_buf);
    for inst_off in [nm_inst_off, http_inst_off] {
        if !push_ptr(inst_off, out, &mut pos) || pos + 10 + txt_len > out.len() {
            return 0;
        }
        out[pos..pos + 8].copy_from_slice(&[0x00, 0x10, cls_hi, 0x01, tb[0], tb[1], tb[2], tb[3]]);
        out[pos + 8..pos + 10].copy_from_slice(&(txt_len as u16).to_be_bytes());
        pos += 10;
        out[pos..pos + txt_len].copy_from_slice(&txt_buf[..txt_len]);
        pos += txt_len;
    }

    // 7. A `<host>.local` -> ip
    if !append_a_record_compressed(Some(host_local_off), hostname, ip, ttl, cache_flush, out, &mut pos)
    {
        return 0;
    }
    pos
}

struct QueryMatch {
    want_a: bool,
    want_ptr: bool,
    want_services: bool,
    unicast: bool,
}

/// Check if an incoming DNS query packet mentions `<hostname>.local`, `_services._dns-sd._udp.local`,
/// or `_nerdminer`/`_http` directly inside `dns_walk_qname` without allocating label scratch buffers.
fn query_matches(pkt: &[u8], hostname: &[u8]) -> QueryMatch {
    let mut res = QueryMatch {
        want_a: false,
        want_ptr: false,
        want_services: false,
        unicast: false,
    };
    if pkt.len() < 12 || (pkt[2] & 0x80) != 0 {
        return res;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let mut pos = 12;

    for _ in 0..qdcount.min(8) {
        let mut lbl_idx = 0u8;
        let mut l0_host = false;
        let mut l0_svc = false;
        let mut l0_services = false;
        let mut l1_local = false;
        let mut l1_tcp = false;
        let mut l1_svc = false;
        let mut l1_dnssd = false;
        let mut l2_local = false;
        let mut l2_tcp = false;
        let mut l2_udp = false;
        let mut l3_local = false;

        let Some(next_pos) = crate::dns_walk_qname(pkt, pos, |lbl| {
            match lbl_idx {
                0 => {
                    l0_host = lbl.eq_ignore_ascii_case(hostname);
                    l0_svc = lbl.eq_ignore_ascii_case(b"_nerdminer")
                        || lbl.eq_ignore_ascii_case(b"_http");
                    l0_services = lbl.eq_ignore_ascii_case(b"_services");
                }
                1 => {
                    l1_local = lbl.eq_ignore_ascii_case(b"local");
                    l1_tcp = lbl.eq_ignore_ascii_case(b"_tcp");
                    l1_svc = lbl.eq_ignore_ascii_case(b"_nerdminer")
                        || lbl.eq_ignore_ascii_case(b"_http");
                    l1_dnssd = lbl.eq_ignore_ascii_case(b"_dns-sd");
                }
                2 => {
                    l2_local = lbl.eq_ignore_ascii_case(b"local");
                    l2_tcp = lbl.eq_ignore_ascii_case(b"_tcp");
                    l2_udp = lbl.eq_ignore_ascii_case(b"_udp");
                }
                3 => {
                    l3_local = lbl.eq_ignore_ascii_case(b"local");
                }
                _ => {}
            }
            lbl_idx = lbl_idx.saturating_add(1);
            true
        }) else {
            break;
        };
        pos = next_pos;
        if pos + 4 > pkt.len() {
            break;
        }
        let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let qclass_raw = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        let qu = (qclass_raw & 0x8000) != 0;
        let qclass = qclass_raw & 0x7FFF;
        pos += 4;
        if qclass != 1 && qclass != 255 {
            continue;
        }

        let mut matched = false;
        if lbl_idx == 2 && l0_host && l1_local && (qtype == 1 || qtype == 28 || qtype == 255) {
            res.want_a = true;
            matched = true;
        } else if lbl_idx == 4
            && l0_services
            && l1_dnssd
            && l2_udp
            && l3_local
            && (qtype == 12 || qtype == 255)
        {
            res.want_services = true;
            matched = true;
        } else if (lbl_idx == 2 || (lbl_idx == 3 && l2_local))
            && l0_svc
            && l1_tcp
            && (qtype == 12 || qtype == 33 || qtype == 255)
        {
            res.want_ptr = true;
            matched = true;
        } else if lbl_idx == 4 && l0_host && l1_svc && l2_tcp && l3_local {
            if qtype == 1 || qtype == 255 {
                res.want_a = true;
                matched = true;
            }
            if qtype == 12 || qtype == 33 || qtype == 16 || qtype == 255 {
                res.want_ptr = true;
                matched = true;
            }
        }
        if matched && qu {
            res.unicast = true;
        }
    }

    res
}

pub async fn run_mdns_responder<F>(stack: Stack<'static>, get_meta: F) -> !
where
    F: Fn() -> MdnsMeta,
{
    // Heap-box mDNS buffers so Soft-AP mode pays ~0 B static .bss when mDNS is never spawned.
    alloc::boxed::Box::pin(run_mdns_responder_inner(stack, get_meta)).await
}

async fn run_mdns_responder_inner<F>(stack: Stack<'static>, get_meta: F) -> !
where
    F: Fn() -> MdnsMeta,
{
    let mut rx_meta = [PacketMetadata::EMPTY; 4];
    let mut rx_buf = [0u8; 1024];
    let mut tx_meta = [PacketMetadata::EMPTY; 2];
    let mut tx_buf = [0u8; 512];

    loop {
        if !stack.is_link_up() {
            Timer::after(Duration::from_secs(1)).await;
            continue;
        }
        stack.wait_config_up().await;

        let Some(v4) = stack.config_v4() else {
            Timer::after(Duration::from_secs(1)).await;
            continue;
        };
        let ip = v4.address.address().octets();
        let _ = stack.join_multicast_group(MDNS_ADDR);

        let mut sock = UdpSocket::new(stack, &mut rx_meta, &mut rx_buf, &mut tx_meta, &mut tx_buf);
        if sock.bind(MDNS_PORT).is_err() {
            Timer::after(Duration::from_secs(5)).await;
            continue;
        }

        let meta = get_meta();
        info!(
            "mDNS active: {}.local -> {}.{}.{}.{}",
            meta.hostname, ip[0], ip[1], ip[2], ip[3]
        );

        // Two unsolicited announcements spaced 1 s apart per RFC 6762 §8.3 (resilient to multicast drop).
        let mut buf = [0u8; 1024];
        send_mdns_records(
            &sock, None, [0, 0], &meta, ip, 120, true, false, true, true, None, &mut buf,
        )
        .await;
        Timer::after(Duration::from_secs(1)).await;
        send_mdns_records(
            &sock, None, [0, 0], &meta, ip, 120, true, false, true, false, None, &mut buf,
        )
        .await;

        let mut last_meta = meta;
        let mut last_ip = ip;
        let mut last_mcast_reply: Option<embassy_time::Instant> = None;
        loop {
            if !stack.is_link_up() {
                break;
            }
            let cur_ip = stack
                .config_v4()
                .map(|c| c.address.address().octets())
                .unwrap_or(last_ip);
            let m_now = get_meta();
            if (m_now != last_meta && !m_now.hostname.is_empty()) || cur_ip != last_ip {
                if m_now.hostname != last_meta.hostname && !last_meta.hostname.is_empty() {
                    send_mdns_records(
                        &sock,
                        None,
                        [0, 0],
                        &last_meta,
                        last_ip,
                        0,
                        true,
                        false,
                        true,
                        false,
                        None,
                        &mut buf,
                    )
                    .await;
                }
                if !m_now.hostname.is_empty() {
                    last_meta = m_now;
                }
                last_ip = cur_ip;
                send_mdns_records(
                    &sock,
                    None,
                    [0, 0],
                    &last_meta,
                    last_ip,
                    120,
                    true,
                    false,
                    true,
                    false,
                    None,
                    &mut buf,
                )
                .await;
            }
            match embassy_futures::select::select3(
                Timer::after(Duration::from_secs(30)),
                MDNS_GOODBYE_SIG.wait(),
                sock.recv_from(&mut buf),
            )
            .await
            {
                embassy_futures::select::Either3::First(()) => {}
                embassy_futures::select::Either3::Second(()) => {
                    let m = get_meta();
                    // Single atomic TTL=0 goodbye packet covering PTR + SRV + TXT + A
                    send_mdns_records(
                        &sock, None, [0, 0], &m, cur_ip, 0, true, false, true, false, None, &mut buf,
                    )
                    .await;
                    Timer::after(Duration::from_secs(5)).await;
                }
                embassy_futures::select::Either3::Third(Ok((n, ep))) => {
                    let m = get_meta();
                    let qm = query_matches(&buf[..n], m.hostname.as_bytes());
                    if qm.want_a || qm.want_ptr || qm.want_services {
                        let legacy = ep.endpoint.port != MDNS_PORT;
                        let txid = if legacy && n >= 2 { [buf[0], buf[1]] } else { [0, 0] };
                        // RFC 6762 §6.7: copy first Question Section verbatim for legacy unicast replies
                        let mut q_copy = [0u8; 96];
                        let q_len = if legacy
                            && n >= 12
                            && u16::from_be_bytes([buf[4], buf[5]]) >= 1
                            && let Some(end_name) = crate::dns_skip_qname(&buf[..n], 12)
                            && end_name + 4 <= n
                            && (end_name + 4 - 12) <= q_copy.len()
                        {
                            let len = end_name + 4 - 12;
                            q_copy[..len].copy_from_slice(&buf[12..12 + len]);
                            len
                        } else {
                            0
                        };
                        let legacy_q = (q_len > 0).then_some(&q_copy[..q_len]);
                        let dst = if legacy || qm.unicast { Some(ep) } else { None };
                        // RFC 6762 §6: throttle multicast replies to at most once per second.
                        if dst.is_none() {
                            let now = embassy_time::Instant::now();
                            if last_mcast_reply
                                .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(1))
                            {
                                continue;
                            }
                            last_mcast_reply = Some(now);
                        }
                        // RFC 6762 §6.7: legacy unicast replies MUST cap TTL <= 10s and omit cache-flush.
                        let ttl = if legacy { 10 } else { 120 };
                        send_mdns_records(
                            &sock,
                            dst,
                            txid,
                            &m,
                            cur_ip,
                            ttl,
                            !legacy,
                            qm.want_a && !qm.want_ptr,
                            qm.want_ptr,
                            qm.want_services && !(legacy && qm.want_ptr),
                            legacy_q,
                            &mut buf,
                        )
                        .await;
                    }
                }
                embassy_futures::select::Either3::Third(Err(
                    embassy_net::udp::RecvError::Truncated,
                )) => continue,
            }
        }
        Timer::after(Duration::from_secs(2)).await;
    }
}

async fn send_to_dst(sock: &UdpSocket<'_>, unicast_dst: Option<UdpMetadata>, pkt: &[u8]) {
    if pkt.is_empty() {
        return;
    }
    match unicast_dst {
        Some(ep) => {
            let _ = sock.send_to(pkt, ep).await;
        }
        None => {
            let _ = sock.send_to(pkt, (MDNS_ADDR, MDNS_PORT)).await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_mdns_records(
    sock: &UdpSocket<'_>,
    unicast_dst: Option<UdpMetadata>,
    txid: [u8; 2],
    meta: &MdnsMeta,
    ip: [u8; 4],
    ttl: u32,
    cache_flush: bool,
    send_a: bool,
    send_ptr: bool,
    send_services: bool,
    legacy_q: Option<&[u8]>,
    resp: &mut [u8],
) {
    if send_services {
        let len = build_services_response(txid, ttl, resp);
        send_to_dst(sock, unicast_dst, &resp[..len]).await;
    }
    if send_a {
        let len = build_a_response(txid, meta.hostname.as_bytes(), ip, ttl, cache_flush, legacy_q, resp);
        send_to_dst(sock, unicast_dst, &resp[..len]).await;
    }
    if send_ptr {
        let len = build_ptr_response(txid, meta, ip, ttl, cache_flush, resp);
        send_to_dst(sock, unicast_dst, &resp[..len]).await;
    }
}
