//! Captive-portal UDP port 53 wildcard DNS + UDP port 67 minimal DHCPv4 server
//! for `cyd-miner-setup` soft-AP mode.

use alloc::boxed::Box;
use core::fmt::Write;
use embassy_net::Stack;
use embassy_net::udp::{PacketMetadata, UdpSocket};
use embassy_time::{Duration, Timer};
use heapless::String;
use log::info;

struct CaptiveDnsBufs {
    rx_meta: [PacketMetadata; 2],
    rx_buf: [u8; 320],
    tx_meta: [PacketMetadata; 2],
    tx_buf: [u8; 320],
    pkt: [u8; 288],
}

/// Respond to all DNS queries on UDP/53 with `ap_ip` so phones/laptops open the captive portal.
/// Buffers are heap-allocated only while Soft-AP link is up (0 idle `.bss` in STA mode).
pub async fn run_captive_dns(stack: Stack<'static>, ap_ip: [u8; 4]) -> ! {
    loop {
        if !stack.is_link_up() {
            Timer::after(Duration::from_millis(500)).await;
            continue;
        }
        let mut b = Box::new(CaptiveDnsBufs {
            rx_meta: [PacketMetadata::EMPTY; 2],
            rx_buf: [0u8; 320],
            tx_meta: [PacketMetadata::EMPTY; 2],
            tx_buf: [0u8; 320],
            pkt: [0u8; 288],
        });
        let mut sock = UdpSocket::new(
            stack,
            &mut b.rx_meta,
            &mut b.rx_buf,
            &mut b.tx_meta,
            &mut b.tx_buf,
        );
        if sock.bind(53).is_err() {
            Timer::after(Duration::from_secs(2)).await;
            continue;
        }
        info!("Captive DNS active on UDP/53");

        loop {
            if !stack.is_link_up() {
                break;
            }
            match embassy_time::with_timeout(Duration::from_secs(5), sock.recv_from(&mut b.pkt))
                .await
            {
                // QR==0 (query) && OPCODE==0 (standard QUERY)
                Ok(Ok((n, ep))) if n >= 12 && (b.pkt[2] & 0xF8) == 0 => {
                    let qd = u16::from_be_bytes([b.pkt[4], b.pkt[5]]);
                    if qd == 0 {
                        continue;
                    }
                    let Some(q_end) = crate::dns_skip_qname(&b.pkt[..n], 12) else {
                        continue;
                    };
                    let ans = q_end + 4;
                    if ans > n {
                        continue;
                    }
                    let qtype = u16::from_be_bytes([b.pkt[q_end], b.pkt[q_end + 1]]);
                    if (qtype == 1 || qtype == 255) && ans + 16 > b.pkt.len() {
                        continue;
                    }
                    b.pkt[2] = 0x80 | (b.pkt[2] & 0x01); // QR=1, preserve RD
                    b.pkt[3] = 0x80; // RA=1, RCODE=0
                    b.pkt[4..6].copy_from_slice(&[0x00, 0x01]); // QDCOUNT=1
                    b.pkt[8..12].fill(0);
                    if qtype == 1 || qtype == 255 {
                        b.pkt[6..8].copy_from_slice(&[0x00, 0x01]); // ANCOUNT=1
                        b.pkt[ans..ans + 12].copy_from_slice(&[
                            0xC0, 0x0C, // pointer to QNAME
                            0x00, 0x01, // TYPE A
                            0x00, 0x01, // CLASS IN
                            0x00, 0x00, 0x00, 0x3C, // TTL 60s
                            0x00, 0x04, // RDLENGTH 4
                        ]);
                        b.pkt[ans + 12..ans + 16].copy_from_slice(&ap_ip);
                        let _ = sock.send_to(&b.pkt[..ans + 16], ep).await;
                    } else {
                        // Return clean NODATA for AAAA / HTTPS / SRV / etc.
                        b.pkt[6..8].copy_from_slice(&[0x00, 0x00]); // ANCOUNT=0
                        let _ = sock.send_to(&b.pkt[..ans], ep).await;
                    }
                }
                Ok(Err(embassy_net::udp::RecvError::Truncated)) => continue,
                _ => {}
            }
        }
        Timer::after(Duration::from_millis(500)).await;
    }
}

struct ApDhcpBufs {
    rx_meta: [PacketMetadata; 2],
    rx_buf: [u8; 768],
    tx_meta: [PacketMetadata; 2],
    tx_buf: [u8; 384],
    pkt: [u8; 576],
    leases: [([u8; 6], u8); 19],
}

/// Minimal DHCPv4 server on UDP/67 for soft-AP clients (`192.168.4.2`..`192.168.4.20`).
/// Buffers are heap-allocated only while Soft-AP link is up (0 idle `.bss` in STA mode).
pub async fn run_ap_dhcp_server(stack: Stack<'static>, ap_ip: [u8; 4]) -> ! {
    let mut next_host: u8 = 2;
    let mut lease_wr = 0usize;

    loop {
        if !stack.is_link_up() {
            Timer::after(Duration::from_millis(500)).await;
            continue;
        }
        let mut b = Box::new(ApDhcpBufs {
            rx_meta: [PacketMetadata::EMPTY; 2],
            rx_buf: [0u8; 768],
            tx_meta: [PacketMetadata::EMPTY; 2],
            tx_buf: [0u8; 384],
            pkt: [0u8; 576],
            leases: [([0u8; 6], 0); 19],
        });
        let mut sock = UdpSocket::new(
            stack,
            &mut b.rx_meta,
            &mut b.rx_buf,
            &mut b.tx_meta,
            &mut b.tx_buf,
        );
        if sock.bind(67).is_err() {
            Timer::after(Duration::from_secs(2)).await;
            continue;
        }
        info!(
            "Soft-AP DHCPv4 server active on UDP/67 ({}.{}.{}.2-20)",
            ap_ip[0], ap_ip[1], ap_ip[2]
        );

        loop {
            if !stack.is_link_up() {
                break;
            }
            match embassy_time::with_timeout(Duration::from_secs(5), sock.recv_from(&mut b.pkt))
                .await
            {
                Ok(Ok((n, _ep))) if n >= 244 && b.pkt[0] == 1 => {
                    if b.pkt[236..240] != [99, 130, 83, 99] {
                        continue;
                    }
                    let mut msg_type = 0u8;
                    let mut req_ip = [0u8; 4];
                    let mut i = 240usize;
                    while i < n {
                        let opt = b.pkt[i];
                        if opt == 255 {
                            break;
                        }
                        if opt == 0 {
                            i += 1;
                            continue;
                        }
                        if i + 1 >= n {
                            break;
                        }
                        let len = b.pkt[i + 1] as usize;
                        if i + 2 + len > n {
                            break;
                        }
                        if opt == 53 && len >= 1 {
                            msg_type = b.pkt[i + 2];
                        } else if opt == 50 && len == 4 {
                            req_ip.copy_from_slice(&b.pkt[i + 2..i + 6]);
                        }
                        i += 2 + len;
                    }

                    let mut mac = [0u8; 6];
                    mac.copy_from_slice(&b.pkt[28..34]);

                    if msg_type == 7 {
                        // DHCPRELEASE: free the client's lease immediately
                        for slot in &mut b.leases {
                            if slot.0 == mac {
                                *slot = ([0u8; 6], 0);
                            }
                        }
                        continue;
                    }
                    let reply_type = match msg_type {
                        1 => 2u8,     // DISCOVER -> OFFER
                        3 | 8 => 5u8, // REQUEST / INFORM -> ACK
                        _ => continue,
                    };

                    let ciaddr = [b.pkt[12], b.pkt[13], b.pkt[14], b.pkt[15]];
                    let requested = if req_ip != [0u8; 4] { req_ip } else { ciaddr };

                    let existing = b
                        .leases
                        .iter()
                        .find(|&&(m, h)| h >= 2 && m == mac)
                        .map(|&(_, h)| h);
                    let in_use_by_other = |h: u8| b.leases.iter().any(|&(m, lh)| lh == h && m != mac);
                    let mut alloc_host = || -> u8 {
                        for _ in 0..19 {
                            let h = next_host;
                            next_host = if next_host >= 20 { 2 } else { next_host + 1 };
                            if !in_use_by_other(h) {
                                return h;
                            }
                        }
                        let h = next_host;
                        next_host = if next_host >= 20 { 2 } else { next_host + 1 };
                        h
                    };

                    let is_inform = msg_type == 8;
                    let mut nak = false;
                    let offer_last = if is_inform {
                        0
                    } else if let Some(h) = existing {
                        if requested != [0u8; 4]
                            && (requested[0..3] != ap_ip[0..3] || requested[3] != h)
                            && msg_type == 3
                        {
                            nak = true;
                            0
                        } else {
                            h
                        }
                    } else if requested != [0u8; 4] {
                        if requested[0..3] == ap_ip[0..3]
                            && (2..=250).contains(&requested[3])
                            && !in_use_by_other(requested[3])
                        {
                            requested[3]
                        } else if msg_type == 3 {
                            nak = true;
                            0
                        } else {
                            alloc_host()
                        }
                    } else {
                        alloc_host()
                    };
                    if !is_inform && !nak && existing.is_none() {
                        // Evict any existing entry holding `offer_last` first so two MACs never share an IP.
                        if let Some(same_ip) = b.leases.iter_mut().find(|s| s.1 == offer_last) {
                            *same_ip = (mac, offer_last);
                        } else if let Some(free) = b.leases.iter_mut().find(|s| s.1 == 0) {
                            *free = (mac, offer_last);
                        } else {
                            b.leases[lease_wr] = (mac, offer_last);
                            lease_wr = (lease_wr + 1) % b.leases.len();
                        }
                    }
                    let reply_type = if nak { 6u8 } else { reply_type };
                    let yiaddr = if nak || is_inform {
                        [0u8; 4]
                    } else {
                        [ap_ip[0], ap_ip[1], ap_ip[2], offer_last]
                    };

                    let htype = b.pkt[1];
                    let hlen = b.pkt[2];
                    let xid = [b.pkt[4], b.pkt[5], b.pkt[6], b.pkt[7]];
                    let flags = [b.pkt[10], b.pkt[11]];
                    let mut chaddr = [0u8; 16];
                    chaddr.copy_from_slice(&b.pkt[28..44]);

                    b.pkt[..344].fill(0);
                    b.pkt[0] = 2; // BOOTREPLY
                    b.pkt[1] = htype;
                    b.pkt[2] = hlen;
                    b.pkt[4..8].copy_from_slice(&xid);
                    b.pkt[10..12].copy_from_slice(&flags); // RFC 2131 §4.1 echo client flags
                    // RFC 2131 Table 3: ciaddr MUST be 0 in DHCPOFFER; only echo on DHCPINFORM or DHCPACK.
                    if is_inform || (msg_type == 3 && !nak && ciaddr != [0u8; 4]) {
                        b.pkt[12..16].copy_from_slice(&ciaddr);
                    }
                    b.pkt[16..20].copy_from_slice(&yiaddr);
                    if !nak {
                        b.pkt[20..24].copy_from_slice(&ap_ip); // SIADDR
                    }
                    b.pkt[28..44].copy_from_slice(&chaddr);
                    b.pkt[236..240].copy_from_slice(&[99, 130, 83, 99]);

                    let mut p = 240usize;
                    // Option 53: DHCP Message Type
                    b.pkt[p..p + 3].copy_from_slice(&[53, 1, reply_type]);
                    p += 3;
                    // Option 54: Server Identifier
                    b.pkt[p..p + 2].copy_from_slice(&[54, 4]);
                    b.pkt[p + 2..p + 6].copy_from_slice(&ap_ip);
                    p += 6;
                    if !nak {
                        if !is_inform {
                            // Option 51: Lease Time (3600s) — MUST NOT be sent on DHCPINFORM
                            b.pkt[p..p + 6].copy_from_slice(&[51, 4, 0, 0, 0x0E, 0x10]);
                            p += 6;
                        }
                        // Option 1: Subnet Mask
                        b.pkt[p..p + 6].copy_from_slice(&[1, 4, 255, 255, 255, 0]);
                        p += 6;
                        // Option 3: Router
                        b.pkt[p..p + 2].copy_from_slice(&[3, 4]);
                        b.pkt[p + 2..p + 6].copy_from_slice(&ap_ip);
                        p += 6;
                        // Option 6: DNS Server
                        b.pkt[p..p + 2].copy_from_slice(&[6, 4]);
                        b.pkt[p + 2..p + 6].copy_from_slice(&ap_ip);
                        p += 6;
                        // Option 114: RFC 8910 Captive Portal API URI ("http://<ap_ip>/api/captive")
                        let mut cap_uri: String<40> = String::new();
                        let _ = write!(
                            cap_uri,
                            "http://{}.{}.{}.{}/api/captive",
                            ap_ip[0], ap_ip[1], ap_ip[2], ap_ip[3]
                        );
                        let cap_b = cap_uri.as_bytes();
                        b.pkt[p] = 114;
                        b.pkt[p + 1] = cap_b.len() as u8;
                        b.pkt[p + 2..p + 2 + cap_b.len()].copy_from_slice(cap_b);
                        p += 2 + cap_b.len();
                    }
                    b.pkt[p] = 255;
                    p += 1;

                    let tx_len = p.max(300); // Pad to 300 B BOOTP minimum
                    let dst_ip = if is_inform && ciaddr != [0u8; 4] {
                        embassy_net::Ipv4Address::new(ciaddr[0], ciaddr[1], ciaddr[2], ciaddr[3])
                    } else {
                        embassy_net::Ipv4Address::new(255, 255, 255, 255)
                    };
                    let _ = sock.send_to(&b.pkt[..tx_len], (dst_ip, 68)).await;
                }
                Ok(Err(embassy_net::udp::RecvError::Truncated)) => continue,
                _ => {}
            }
        }
        Timer::after(Duration::from_millis(500)).await;
    }
}
