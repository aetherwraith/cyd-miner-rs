//! Lightweight `no_std` mDNS responder (`<hostname>.local` + `_nerdminer._tcp.local`).

use core::net::Ipv4Addr;
use embassy_net::Stack;
use embassy_net::udp::{PacketMetadata, UdpSocket};
use embassy_time::{Duration, Timer};
use log::info;

const MDNS_ADDR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const MDNS_PORT: u16 = 5353;

fn encode_dns_name(labels: &[&[u8]], buf: &mut [u8], pos: &mut usize) -> bool {
    for &lbl in labels {
        if *pos + 1 + lbl.len() >= buf.len() {
            return false;
        }
        buf[*pos] = lbl.len() as u8;
        *pos += 1;
        buf[*pos..*pos + lbl.len()].copy_from_slice(lbl);
        *pos += lbl.len();
    }
    if *pos >= buf.len() {
        return false;
    }
    buf[*pos] = 0;
    *pos += 1;
    true
}

fn append_a_record(hostname: &[u8], ip: [u8; 4], out: &mut [u8], pos: &mut usize) -> bool {
    if !encode_dns_name(&[hostname, b"local"], out, pos) || *pos + 14 > out.len() {
        return false;
    }
    // TYPE=A (1), CLASS=IN+cache-flush (0x8001), TTL=120, RDLENGTH=4, RDATA=ip
    out[*pos..*pos + 10].copy_from_slice(&[0x00, 0x01, 0x80, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x04]);
    *pos += 10;
    out[*pos..*pos + 4].copy_from_slice(&ip);
    *pos += 4;
    true
}

fn build_a_response(hostname: &[u8], ip: [u8; 4], out: &mut [u8]) -> usize {
    if hostname.is_empty() || out.len() < 64 {
        return 0;
    }
    // Header: ID=0, Flags=0x8400 (Response, Authoritative), QD=0, AN=1, NS=0, AR=0
    out[0..12].copy_from_slice(&[
        0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    ]);
    let mut pos = 12;
    if append_a_record(hostname, ip, out, &mut pos) { pos } else { 0 }
}

fn append_ptr_and_srv(
    svc: &[u8],
    hostname: &[u8],
    out: &mut [u8],
    pos: &mut usize,
) -> bool {
    if !encode_dns_name(&[svc, b"_tcp", b"local"], out, pos) || *pos + 10 > out.len() {
        return false;
    }
    let rd_pos = *pos + 8;
    out[*pos..*pos + 8].copy_from_slice(&[0x00, 0x0C, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78]);
    *pos += 10;
    let start = *pos;
    if !encode_dns_name(&[hostname, svc, b"_tcp", b"local"], out, pos) {
        return false;
    }
    let len = (*pos - start) as u16;
    out[rd_pos..rd_pos + 2].copy_from_slice(&len.to_be_bytes());
    true
}

fn append_srv(
    svc: &[u8],
    hostname: &[u8],
    out: &mut [u8],
    pos: &mut usize,
) -> bool {
    if !encode_dns_name(&[hostname, svc, b"_tcp", b"local"], out, pos) || *pos + 16 > out.len() {
        return false;
    }
    let rd_pos = *pos + 8;
    out[*pos..*pos + 8].copy_from_slice(&[0x00, 0x21, 0x80, 0x01, 0x00, 0x00, 0x00, 0x78]);
    *pos += 10;
    let start = *pos;
    out[*pos..*pos + 6].copy_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x50]);
    *pos += 6;
    if !encode_dns_name(&[hostname, b"local"], out, pos) {
        return false;
    }
    let len = (*pos - start) as u16;
    out[rd_pos..rd_pos + 2].copy_from_slice(&len.to_be_bytes());
    true
}

fn build_ptr_response(hostname: &[u8], ip: [u8; 4], out: &mut [u8]) -> usize {
    if hostname.is_empty() || out.len() < 64 {
        return 0;
    }
    // Header: AN=2 (PTR _nerdminer._tcp.local, PTR _http._tcp.local), AR=3 (2x SRV + A)
    out[0..12].copy_from_slice(&[
        0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03,
    ]);
    let mut pos = 12;

    if !append_ptr_and_srv(b"_nerdminer", hostname, out, &mut pos)
        || !append_ptr_and_srv(b"_http", hostname, out, &mut pos)
        || !append_srv(b"_nerdminer", hostname, out, &mut pos)
        || !append_srv(b"_http", hostname, out, &mut pos)
        || !append_a_record(hostname, ip, out, &mut pos)
    {
        return 0;
    }
    pos
}

/// Check if an incoming DNS query packet mentions `<hostname>.local` or `_nerdminer`/`_http`.
fn query_matches(pkt: &[u8], hostname: &[u8]) -> (bool, bool) {
    if pkt.len() < 12 || (pkt[2] & 0x80) != 0 {
        return (false, false); // not a query
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let mut pos = 12;
    let mut want_a = false;
    let mut want_ptr = false;

    for _ in 0..qdcount.min(8) {
        // Walk labels into a small scratch comparison
        let mut lbl_idx = 0usize;
        let mut first_lbl: [u8; 32] = [0; 32];
        let mut first_len = 0usize;
        let mut second_lbl: [u8; 16] = [0; 16];
        let mut second_len = 0usize;
        let mut third_lbl: [u8; 16] = [0; 16];
        let mut third_len = 0usize;
        let mut fourth_lbl: [u8; 16] = [0; 16];
        let mut fourth_len = 0usize;

        let mut cur = pos;
        let mut jumped = false;
        let mut hops = 0u8;
        while cur < pkt.len() && hops < 4 {
            let l = pkt[cur] as usize;
            if l == 0 {
                if !jumped {
                    pos = cur + 1;
                }
                break;
            }
            if (l & 0xC0) == 0xC0 {
                if cur + 1 >= pkt.len() {
                    return (false, false);
                }
                let ptr = (((l & 0x3F) << 8) | (pkt[cur + 1] as usize)) as usize;
                if !jumped {
                    pos = cur + 2;
                    jumped = true;
                }
                if ptr >= pkt.len() {
                    return (false, false);
                }
                cur = ptr;
                hops += 1;
                continue;
            }
            cur += 1;
            if cur + l > pkt.len() {
                return (false, false);
            }
            if lbl_idx == 0 && l <= first_lbl.len() {
                first_lbl[..l].copy_from_slice(&pkt[cur..cur + l]);
                first_len = l;
            } else if lbl_idx == 1 && l <= second_lbl.len() {
                second_lbl[..l].copy_from_slice(&pkt[cur..cur + l]);
                second_len = l;
            } else if lbl_idx == 2 && l <= third_lbl.len() {
                third_lbl[..l].copy_from_slice(&pkt[cur..cur + l]);
                third_len = l;
            } else if lbl_idx == 3 && l <= fourth_lbl.len() {
                fourth_lbl[..l].copy_from_slice(&pkt[cur..cur + l]);
                fourth_len = l;
            }
            cur += l;
            if !jumped {
                pos = cur;
            }
            lbl_idx += 1;
        }
        if pos + 4 > pkt.len() {
            break;
        }
        let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        pos += 4; // QTYPE + QCLASS

        if lbl_idx == 2
            && first_len == hostname.len()
            && first_lbl[..first_len].eq_ignore_ascii_case(hostname)
            && second_lbl[..second_len].eq_ignore_ascii_case(b"local")
            && (qtype == 1 || qtype == 255)
        {
            want_a = true;
        } else if (lbl_idx == 2 || (lbl_idx == 3 && third_lbl[..third_len].eq_ignore_ascii_case(b"local")))
            && (first_lbl[..first_len].eq_ignore_ascii_case(b"_nerdminer")
                || first_lbl[..first_len].eq_ignore_ascii_case(b"_http"))
            && second_lbl[..second_len].eq_ignore_ascii_case(b"_tcp")
            && (qtype == 12 || qtype == 33 || qtype == 255)
        {
            want_ptr = true;
        } else if lbl_idx == 4
            && first_len == hostname.len()
            && first_lbl[..first_len].eq_ignore_ascii_case(hostname)
            && (second_lbl[..second_len].eq_ignore_ascii_case(b"_nerdminer")
                || second_lbl[..second_len].eq_ignore_ascii_case(b"_http"))
            && third_lbl[..third_len].eq_ignore_ascii_case(b"_tcp")
            && fourth_lbl[..fourth_len].eq_ignore_ascii_case(b"local")
        {
            if qtype == 1 || qtype == 255 {
                want_a = true;
            }
            if qtype == 12 || qtype == 33 || qtype == 16 || qtype == 255 {
                want_ptr = true;
            }
        }
    }

    (want_a, want_ptr)
}

pub async fn run_mdns_responder<F>(stack: Stack<'static>, get_hostname: F) -> !
where
    F: Fn() -> heapless::String<24>,
{
    let mut rx_meta = [PacketMetadata::EMPTY; 4];
    let mut rx_buf = [0u8; 512];
    let mut tx_meta = [PacketMetadata::EMPTY; 4];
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

        let host = get_hostname();
        info!("mDNS active: {}.local -> {}.{}.{}.{}", host, ip[0], ip[1], ip[2], ip[3]);

        // Unsolicited announcement on boot/connect (reuse single 768 B buffer for both RX & TX)
        let mut buf = [0u8; 768];
        send_mdns_records(&sock, host.as_bytes(), ip, true, true, &mut buf).await;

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
                send_mdns_records(&sock, last_host.as_bytes(), last_ip, true, true, &mut buf).await;
            }
            match embassy_time::with_timeout(Duration::from_secs(30), sock.recv_from(&mut buf)).await
            {
                Ok(Ok((n, _))) => {
                    let h = get_hostname();
                    let (want_a, want_ptr) = query_matches(&buf[..n], h.as_bytes());
                    send_mdns_records(
                        &sock,
                        h.as_bytes(),
                        cur_ip,
                        want_a && !want_ptr,
                        want_ptr,
                        &mut buf,
                    )
                    .await;
                }
                Ok(Err(embassy_net::udp::RecvError::Truncated)) => continue,
                Err(_) => {}
            }
        }
        Timer::after(Duration::from_secs(2)).await;
    }
}

async fn send_mdns_records(
    sock: &UdpSocket<'_>,
    host: &[u8],
    ip: [u8; 4],
    send_a: bool,
    send_ptr: bool,
    resp: &mut [u8],
) {
    if send_a {
        let len = build_a_response(host, ip, resp);
        if len > 0 {
            let _ = sock.send_to(&resp[..len], (MDNS_ADDR, MDNS_PORT)).await;
        }
    }
    if send_ptr {
        let len = build_ptr_response(host, ip, resp);
        if len > 0 {
            let _ = sock.send_to(&resp[..len], (MDNS_ADDR, MDNS_PORT)).await;
        }
    }
}
