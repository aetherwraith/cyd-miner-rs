//! Captive-portal UDP port 53 wildcard DNS + UDP port 67 minimal DHCPv4 server
//! for `cyd-miner-setup` soft-AP mode.

use embassy_net::Stack;
use embassy_net::udp::{PacketMetadata, UdpSocket};
use embassy_time::{Duration, Timer};
use log::info;

/// Respond to all DNS queries on UDP/53 with `ap_ip` so phones/laptops open the captive portal.
pub async fn run_captive_dns(stack: Stack<'static>, ap_ip: [u8; 4]) -> ! {
    let mut rx_meta = [PacketMetadata::EMPTY; 4];
    let mut rx_buf = [0u8; 512];
    let mut tx_meta = [PacketMetadata::EMPTY; 4];
    let mut tx_buf = [0u8; 512];
    let mut pkt = [0u8; 288];

    loop {
        if !stack.is_link_up() {
            Timer::after(Duration::from_millis(500)).await;
            continue;
        }
        let mut sock = UdpSocket::new(stack, &mut rx_meta, &mut rx_buf, &mut tx_meta, &mut tx_buf);
        if sock.bind(53).is_err() {
            Timer::after(Duration::from_secs(2)).await;
            continue;
        }
        info!("Captive DNS active on UDP/53");

        loop {
            if !stack.is_link_up() {
                break;
            }
            match embassy_time::with_timeout(Duration::from_secs(5), sock.recv_from(&mut pkt)).await
            {
                Ok(Ok((n, ep))) if n >= 12 && (pkt[2] & 0x80) == 0 => {
                    let qd = u16::from_be_bytes([pkt[4], pkt[5]]);
                    if qd == 0 {
                        continue;
                    }
                    // Find end of first question (QNAME + QTYPE + QCLASS)
                    let mut q_end = 12usize;
                    while q_end < n {
                        let l = pkt[q_end] as usize;
                        if l == 0 {
                            q_end += 1;
                            break;
                        }
                        if (l & 0xC0) == 0xC0 {
                            q_end += 2;
                            break;
                        }
                        q_end = q_end.saturating_add(1 + l);
                    }
                    if q_end + 4 > n || q_end + 4 + 16 > pkt.len() {
                        continue;
                    }
                    let qtype = u16::from_be_bytes([pkt[q_end], pkt[q_end + 1]]);
                    let q_len = (q_end + 4) - 12;
                    pkt[2] = 0x80 | (pkt[2] & 0x01); // QR=1, preserve RD
                    pkt[3] = 0x80; // RA=1, RCODE=0
                    pkt[4..6].copy_from_slice(&[0x00, 0x01]); // QDCOUNT=1
                    pkt[8..12].fill(0);
                    let ans = 12 + q_len;
                    if qtype == 1 || qtype == 255 {
                        pkt[6..8].copy_from_slice(&[0x00, 0x01]); // ANCOUNT=1
                        pkt[ans..ans + 12].copy_from_slice(&[
                            0xC0, 0x0C, // pointer to QNAME
                            0x00, 0x01, // TYPE A
                            0x00, 0x01, // CLASS IN
                            0x00, 0x00, 0x00, 0x3C, // TTL 60s
                            0x00, 0x04, // RDLENGTH 4
                        ]);
                        pkt[ans + 12..ans + 16].copy_from_slice(&ap_ip);
                        let _ = sock.send_to(&pkt[..ans + 16], ep).await;
                    } else {
                        // Return clean NODATA for AAAA / HTTPS / SRV / etc.
                        pkt[6..8].copy_from_slice(&[0x00, 0x00]); // ANCOUNT=0
                        let _ = sock.send_to(&pkt[..ans], ep).await;
                    }
                }
                Ok(Err(embassy_net::udp::RecvError::Truncated)) => continue,
                _ => {}
            }
        }
        Timer::after(Duration::from_millis(500)).await;
    }
}

/// Minimal DHCPv4 server on UDP/67 for soft-AP clients (`192.168.4.2`..`192.168.4.20`).
pub async fn run_ap_dhcp_server(stack: Stack<'static>, ap_ip: [u8; 4]) -> ! {
    let mut rx_meta = [PacketMetadata::EMPTY; 2];
    let mut rx_buf = [0u8; 768];
    let mut tx_meta = [PacketMetadata::EMPTY; 2];
    let mut tx_buf = [0u8; 768];
    let mut pkt = [0u8; 576];
    let mut next_host: u8 = 2;
    let mut leases: [([u8; 6], u8); 8] = [([0u8; 6], 0); 8];
    let mut lease_wr = 0usize;

    loop {
        if !stack.is_link_up() {
            Timer::after(Duration::from_millis(500)).await;
            continue;
        }
        let mut sock = UdpSocket::new(stack, &mut rx_meta, &mut rx_buf, &mut tx_meta, &mut tx_buf);
        if sock.bind(67).is_err() {
            Timer::after(Duration::from_secs(2)).await;
            continue;
        }
        info!("AP DHCPv4 server active on UDP/67");

        loop {
            if !stack.is_link_up() {
                break;
            }
            match embassy_time::with_timeout(Duration::from_secs(5), sock.recv_from(&mut pkt)).await
            {
                Ok(Ok((n, _))) if n >= 244 && pkt[0] == 1 && pkt[236..240] == [99, 130, 83, 99] => {
                    // Parse DHCP option 53 (Message Type) and option 50 (Requested IP)
                    let mut msg_type = 0u8;
                    let mut req_ip = [0u8; 4];
                    let mut i = 240usize;
                    while i < n {
                        let opt = pkt[i];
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
                        let len = pkt[i + 1] as usize;
                        if i + 2 + len > n {
                            break;
                        }
                        if opt == 53 && len == 1 {
                            msg_type = pkt[i + 2];
                        } else if opt == 50 && len == 4 {
                            req_ip.copy_from_slice(&pkt[i + 2..i + 6]);
                        }
                        i += 2 + len;
                    }

                    let reply_type = match msg_type {
                        1 => 2u8, // DISCOVER -> OFFER
                        3 => 5u8, // REQUEST -> ACK
                        _ => continue,
                    };

                    let requested = if req_ip != [0u8; 4] {
                        req_ip
                    } else {
                        [pkt[12], pkt[13], pkt[14], pkt[15]] // ciaddr on RENEW
                    };

                    let mut mac = [0u8; 6];
                    mac.copy_from_slice(&pkt[28..34]);
                    let existing = leases.iter().find(|&&(m, h)| h >= 2 && m == mac).map(|&(_, h)| h);
                    let in_use_by_other = |h: u8| {
                        leases.iter().any(|&(m, lh)| lh == h && m != mac)
                    };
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

                    let mut nak = false;
                    let offer_last = if let Some(h) = existing {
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
                    if !nak && existing.is_none() {
                        leases[lease_wr] = (mac, offer_last);
                        lease_wr = (lease_wr + 1) % leases.len();
                    }
                    let reply_type = if nak { 6u8 } else { reply_type };
                    let yiaddr = if nak {
                        [0u8; 4]
                    } else {
                        [ap_ip[0], ap_ip[1], ap_ip[2], offer_last]
                    };

                    let htype = pkt[1];
                    let hlen = pkt[2];
                    let xid = [pkt[4], pkt[5], pkt[6], pkt[7]];
                    let mut chaddr = [0u8; 16];
                    chaddr.copy_from_slice(&pkt[28..44]);

                    pkt[..344].fill(0);
                    pkt[0] = 2; // BOOTREPLY
                    pkt[1] = htype;
                    pkt[2] = hlen;
                    pkt[4..8].copy_from_slice(&xid); // XID
                    pkt[10..12].copy_from_slice(&[0x80, 0x00]); // Broadcast flag
                    pkt[16..20].copy_from_slice(&yiaddr); // YIADDR
                    pkt[20..24].copy_from_slice(&ap_ip); // SIADDR
                    pkt[28..44].copy_from_slice(&chaddr); // CHADDR
                    pkt[236..240].copy_from_slice(&[99, 130, 83, 99]); // Magic cookie

                    let mut p = 240usize;
                    // Option 53: DHCP Message Type
                    pkt[p..p + 3].copy_from_slice(&[53, 1, reply_type]);
                    p += 3;
                    // Option 54: Server Identifier
                    pkt[p..p + 2].copy_from_slice(&[54, 4]);
                    pkt[p + 2..p + 6].copy_from_slice(&ap_ip);
                    p += 6;
                    if !nak {
                        // Option 51: Lease Time (3600s)
                        pkt[p..p + 6].copy_from_slice(&[51, 4, 0, 0, 0x0E, 0x10]);
                        p += 6;
                        // Option 1: Subnet Mask
                        pkt[p..p + 6].copy_from_slice(&[1, 4, 255, 255, 255, 0]);
                        p += 6;
                        // Option 3: Router
                        pkt[p..p + 2].copy_from_slice(&[3, 4]);
                        pkt[p + 2..p + 6].copy_from_slice(&ap_ip);
                        p += 6;
                        // Option 6: DNS Server
                        pkt[p..p + 2].copy_from_slice(&[6, 4]);
                        pkt[p + 2..p + 6].copy_from_slice(&ap_ip);
                        p += 6;
                        // Option 114: RFC 8910 Captive Portal API URI ("http://192.168.4.1/api/captive")
                        const CAP_URI: &[u8] = b"http://192.168.4.1/api/captive";
                        pkt[p] = 114;
                        pkt[p + 1] = CAP_URI.len() as u8;
                        pkt[p + 2..p + 2 + CAP_URI.len()].copy_from_slice(CAP_URI);
                        p += 2 + CAP_URI.len();
                    }
                    pkt[p] = 255;
                    p += 1;

                    let bcast = embassy_net::Ipv4Address::new(255, 255, 255, 255);
                    let _ = sock.send_to(&pkt[..p], (bcast, 68)).await;
                }
                Ok(Err(embassy_net::udp::RecvError::Truncated)) => continue,
                _ => {}
            }
        }
        Timer::after(Duration::from_millis(500)).await;
    }
}
