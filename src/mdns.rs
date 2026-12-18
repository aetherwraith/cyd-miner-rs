//! Lightweight `no_std` mDNS responder (`<hostname>.local`, `_nerdminer._tcp.local`, `_http._tcp.local`)
//! with DNS `0xC0` name compression and RFC 6762 legacy unicast / QU-bit support.

use core::net::Ipv4Addr;
use embassy_net::udp::{PacketMetadata, UdpMetadata, UdpSocket};
use embassy_net::Stack;
use embassy_time::{Duration, Timer};
use log::info;

const MDNS_ADDR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const MDNS_PORT: u16 = 5353;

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
    // TYPE=A (1), CLASS=IN+cache-flush (0x8001), TTL=120, RDLENGTH=4, RDATA=ip
    out[*pos..*pos + 10]
        .copy_from_slice(&[0x00, 0x01, 0x80, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x04]);
    *pos += 10;
    out[*pos..*pos + 4].copy_from_slice(&ip);
    *pos += 4;
    true
}

fn build_a_response(txid: [u8; 2], hostname: &[u8], ip: [u8; 4], out: &mut [u8]) -> usize {
    if hostname.is_empty() || out.len() < 64 {
        return 0;
    }
    // Header: ID=txid, Flags=0x8400 (Response, Authoritative), QD=0, AN=1, NS=0, AR=0
    out[0..12].copy_from_slice(&[
        txid[0], txid[1], 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    ]);
    let mut pos = 12;
    if append_a_record_compressed(None, hostname, ip, out, &mut pos) {
        pos
    } else {
        0
    }
}

/// Build compressed DNS-SD response (~215–240 B even at max 24-char hostname vs 510 B uncompressed):
/// AN=2 (PTR `_nerdminer._tcp.local`, PTR `_http._tcp.local`), AR=5 (2× SRV + 2× TXT + A).
fn build_ptr_response(txid: [u8; 2], hostname: &[u8], ip: [u8; 4], out: &mut [u8]) -> usize {
    if hostname.is_empty() || out.len() < 160 {
        return 0;
    }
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
    out[pos..pos + 8].copy_from_slice(&[0x00, 0x0C, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78]);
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
    out[pos..pos + 8].copy_from_slice(&[0x00, 0x0C, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78]);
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
    out[pos..pos + 8].copy_from_slice(&[0x00, 0x21, 0x80, 0x01, 0x00, 0x00, 0x00, 0x78]);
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
    out[pos..pos + 8].copy_from_slice(&[0x00, 0x21, 0x80, 0x01, 0x00, 0x00, 0x00, 0x78]);
    out[pos + 8..pos + 10].copy_from_slice(&8u16.to_be_bytes()); // 6 B hdr + 2 B ptr
    out[pos + 10..pos + 16].copy_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x50]);
    pos += 16;
    if !push_ptr(host_local_off, out, &mut pos) {
        return 0;
    }

    // 5 & 6. Empty RFC 6763 TXT records for both service instances
    for inst_off in [nm_inst_off, http_inst_off] {
        if !push_ptr(inst_off, out, &mut pos) || pos + 11 > out.len() {
            return 0;
        }
        out[pos..pos + 11].copy_from_slice(&[
            0x00, 0x10, 0x80, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x01, 0x00,
        ]);
        pos += 11;
    }

    // 7. A `<host>.local` -> ip
    if !append_a_record_compressed(Some(host_local_off), hostname, ip, out, &mut pos) {
        return 0;
    }
    pos
}

struct QueryMatch {
    want_a: bool,
    want_ptr: bool,
    unicast: bool,
}

/// Check if an incoming DNS query packet mentions `<hostname>.local` or `_nerdminer`/`_http`
/// directly inside `dns_walk_qname` without allocating label scratch buffers.
fn query_matches(pkt: &[u8], hostname: &[u8]) -> QueryMatch {
    let mut res = QueryMatch {
        want_a: false,
        want_ptr: false,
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
        let mut l1_local = false;
        let mut l1_tcp = false;
        let mut l1_svc = false;
        let mut l2_local = false;
        let mut l2_tcp = false;
        let mut l3_local = false;

        let Some(next_pos) = crate::dns_walk_qname(pkt, pos, |lbl| {
            match lbl_idx {
                0 => {
                    l0_host = lbl.eq_ignore_ascii_case(hostname);
                    l0_svc = lbl.eq_ignore_ascii_case(b"_nerdminer")
                        || lbl.eq_ignore_ascii_case(b"_http");
                }
                1 => {
                    l1_local = lbl.eq_ignore_ascii_case(b"local");
                    l1_tcp = lbl.eq_ignore_ascii_case(b"_tcp");
                    l1_svc = lbl.eq_ignore_ascii_case(b"_nerdminer")
                        || lbl.eq_ignore_ascii_case(b"_http");
                }
                2 => {
                    l2_local = lbl.eq_ignore_ascii_case(b"local");
                    l2_tcp = lbl.eq_ignore_ascii_case(b"_tcp");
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
        if lbl_idx == 2 && l0_host && l1_local && (qtype == 1 || qtype == 255) {
            res.want_a = true;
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

pub async fn run_mdns_responder<F>(stack: Stack<'static>, get_hostname: F) -> !
where
    F: Fn() -> heapless::String<24>,
{
    let mut rx_meta = [PacketMetadata::EMPTY; 4];
    let mut rx_buf = [0u8; 512];
    let mut tx_meta = [PacketMetadata::EMPTY; 2];
    let mut tx_buf = [0u8; 320];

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

        let host = get_hostname();
        info!("mDNS active: {}.local -> {}.{}.{}.{}", host, ip[0], ip[1], ip[2], ip[3]);

        // Unsolicited announcement on boot/connect
        let mut buf = [0u8; 384];
        send_mdns_records(&sock, None, [0, 0], host.as_bytes(), ip, true, true, &mut buf).await;

        let mut last_host = host;
        let mut last_ip = ip;
        loop {
            if !stack.is_link_up() {
                break;
            }
            let cur_ip = stack
                .config_v4()
                .map(|c| c.address.address().octets())
                .unwrap_or(last_ip);
            let h_now = get_hostname();
            if (h_now != last_host && !h_now.is_empty()) || cur_ip != last_ip {
                if !h_now.is_empty() {
                    last_host = h_now;
                }
                last_ip = cur_ip;
                send_mdns_records(
                    &sock,
                    None,
                    [0, 0],
                    last_host.as_bytes(),
                    last_ip,
                    true,
                    true,
                    &mut buf,
                )
                .await;
            }
            match embassy_time::with_timeout(Duration::from_secs(30), sock.recv_from(&mut buf))
                .await
            {
                Ok(Ok((n, ep))) => {
                    let h = get_hostname();
                    let qm = query_matches(&buf[..n], h.as_bytes());
                    if qm.want_a || qm.want_ptr {
                        let legacy = ep.endpoint.port != MDNS_PORT;
                        let txid = if legacy && n >= 2 { [buf[0], buf[1]] } else { [0, 0] };
                        let dst = if legacy || qm.unicast { Some(ep) } else { None };
                        send_mdns_records(
                            &sock,
                            dst,
                            txid,
                            h.as_bytes(),
                            cur_ip,
                            qm.want_a && !qm.want_ptr,
                            qm.want_ptr,
                            &mut buf,
                        )
                        .await;
                    }
                }
                Ok(Err(embassy_net::udp::RecvError::Truncated)) => continue,
                Err(_) => {}
            }
        }
        Timer::after(Duration::from_secs(2)).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_mdns_records(
    sock: &UdpSocket<'_>,
    unicast_dst: Option<UdpMetadata>,
    txid: [u8; 2],
    host: &[u8],
    ip: [u8; 4],
    send_a: bool,
    send_ptr: bool,
    resp: &mut [u8],
) {
    if send_a {
        let len = build_a_response(txid, host, ip, resp);
        if len > 0 {
            match unicast_dst {
                Some(ep) => { let _ = sock.send_to(&resp[..len], ep).await; }
                None => { let _ = sock.send_to(&resp[..len], (MDNS_ADDR, MDNS_PORT)).await; }
            }
        }
    }
    if send_ptr {
        let len = build_ptr_response(txid, host, ip, resp);
        if len > 0 {
            match unicast_dst {
                Some(ep) => { let _ = sock.send_to(&resp[..len], ep).await; }
                None => { let _ = sock.send_to(&resp[..len], (MDNS_ADDR, MDNS_PORT)).await; }
            }
        }
    }
}
