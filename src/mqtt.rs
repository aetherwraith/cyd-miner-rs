//! Minimal zero-alloc `no_std` MQTT 3.1.1 client for `cyd-miner-rs`.
//!
//! Publishes JSON telemetry to `<topic>/state` every 30s and subscribes to
//! `<topic>/cmd` (`identify`, `screen_on`, `screen_off`, `reboot`).

use crate::config::MinerConfig;
use crate::web::WebTelemetry;
use core::fmt::Write;
use embassy_net::dns::DnsQueryType;
use embassy_net::tcp::TcpSocket;
use embassy_net::{IpAddress, Stack};
use embassy_time::{Duration, Instant, Timer};
use embedded_io_async::Write as AsyncWrite;
use heapless::String;
use log::{info, warn};

pub enum MqttCmd {
    Identify,
    ScreenOn,
    ScreenOff,
    Reboot,
}

fn encode_rem_len(mut len: usize, out: &mut [u8], pos: &mut usize) {
    loop {
        let mut byte = (len % 128) as u8;
        len /= 128;
        if len > 0 {
            byte |= 0x80;
        }
        out[*pos] = byte;
        *pos += 1;
        if len == 0 {
            break;
        }
    }
}

fn build_connect(client_id: &str, out: &mut [u8]) -> Option<usize> {
    let cid = client_id.as_bytes();
    let rem_len = 10 + 2 + cid.len();
    if 5 + rem_len > out.len() {
        return None;
    }
    let mut pos = 0;
    out[pos] = 0x10; // CONNECT
    pos += 1;
    encode_rem_len(rem_len, out, &mut pos);
    // Protocol Name "MQTT", Level 4 (3.1.1), Flags=0x02 (CleanSession), KeepAlive=60s
    out[pos..pos + 10].copy_from_slice(&[0x00, 0x04, b'M', b'Q', b'T', b'T', 0x04, 0x02, 0x00, 60]);
    pos += 10;
    out[pos..pos + 2].copy_from_slice(&(cid.len() as u16).to_be_bytes());
    pos += 2;
    out[pos..pos + cid.len()].copy_from_slice(cid);
    Some(pos + cid.len())
}

fn build_subscribe(pkt_id: u16, topic: &str, out: &mut [u8]) -> Option<usize> {
    let tb = topic.as_bytes();
    let rem_len = 2 + 2 + tb.len() + 1;
    if 5 + rem_len > out.len() {
        return None;
    }
    let mut pos = 0;
    out[pos] = 0x82; // SUBSCRIBE QoS 1
    pos += 1;
    encode_rem_len(rem_len, out, &mut pos);
    out[pos..pos + 2].copy_from_slice(&pkt_id.to_be_bytes());
    pos += 2;
    out[pos..pos + 2].copy_from_slice(&(tb.len() as u16).to_be_bytes());
    pos += 2;
    out[pos..pos + tb.len()].copy_from_slice(tb);
    pos += tb.len();
    out[pos] = 0x00; // QoS 0
    Some(pos + 1)
}

fn build_publish(topic: &str, payload: &[u8], retain: bool, out: &mut [u8]) -> Option<usize> {
    let tb = topic.as_bytes();
    let rem_len = 2 + tb.len() + payload.len();
    if 5 + rem_len > out.len() {
        return None;
    }
    let mut pos = 0;
    out[pos] = if retain { 0x31 } else { 0x30 };
    pos += 1;
    encode_rem_len(rem_len, out, &mut pos);
    out[pos..pos + 2].copy_from_slice(&(tb.len() as u16).to_be_bytes());
    pos += 2;
    out[pos..pos + tb.len()].copy_from_slice(tb);
    pos += tb.len();
    out[pos..pos + payload.len()].copy_from_slice(payload);
    Some(pos + payload.len())
}

pub async fn run_mqtt_client<F, G>(stack: Stack<'static>, get_state: F, mut on_cmd: G) -> !
where
    F: Fn() -> (WebTelemetry, MinerConfig),
    G: FnMut(MqttCmd),
{
    let mut rx_buf = [0u8; 1024];
    let mut tx_buf = [0u8; 1024];
    let mut pkt_buf = [0u8; 640];
    let mut read_buf = [0u8; 256];
    let mut topic_buf: String<64> = String::new();
    let mut payload_buf: String<480> = String::new();

    loop {
        if !stack.is_link_up() {
            Timer::after(Duration::from_secs(2)).await;
            continue;
        }
        stack.wait_config_up().await;

        let (_, cfg) = get_state();
        if cfg.mqtt_host.is_empty() {
            Timer::after(Duration::from_secs(5)).await;
            continue;
        }

        let remote_ip: IpAddress = match cfg.mqtt_host.parse() {
            Ok(ip) => ip,
            Err(_) => match stack.dns_query(cfg.mqtt_host.as_str(), DnsQueryType::A).await {
                Ok(addrs) if !addrs.is_empty() => addrs[0],
                _ => {
                    Timer::after(Duration::from_secs(10)).await;
                    continue;
                }
            },
        };

        let mut sock = TcpSocket::new(stack, &mut rx_buf, &mut tx_buf);
        sock.set_timeout(Some(Duration::from_secs(30)));
        if sock.connect((remote_ip, cfg.mqtt_port)).await.is_err() {
            Timer::after(Duration::from_secs(10)).await;
            continue;
        }

        let mut cid_buf: String<40> = String::new();
        let ip_tail = stack
            .config_v4()
            .map(|c| c.address.address().octets()[3])
            .unwrap_or(0);
        let _ = write!(cid_buf, "{}-{}", cfg.worker, ip_tail);
        let Some(n_conn) = build_connect(&cid_buf, &mut pkt_buf) else {
            Timer::after(Duration::from_secs(10)).await;
            continue;
        };
        if sock.write_all(&pkt_buf[..n_conn]).await.is_err() {
            Timer::after(Duration::from_secs(5)).await;
            continue;
        }
        // Wait briefly for CONNACK
        match embassy_time::with_timeout(Duration::from_secs(3), sock.read(&mut read_buf)).await {
            Ok(Ok(n)) if n >= 4 && read_buf[0] == 0x20 && read_buf[3] == 0x00 => {}
            _ => {
                warn!("MQTT CONNACK failed");
                Timer::after(Duration::from_secs(10)).await;
                continue;
            }
        }
        info!("MQTT connected to {}:{}", cfg.mqtt_host, cfg.mqtt_port);

        let base_topic = if cfg.mqtt_topic.is_empty() {
            cfg.worker.as_str()
        } else {
            cfg.mqtt_topic.as_str()
        };

        topic_buf.clear();
        let _ = write!(topic_buf, "{}/cmd", base_topic);
        if let Some(n_sub) = build_subscribe(1, &topic_buf, &mut pkt_buf) {
            let _ = sock.write_all(&pkt_buf[..n_sub]).await;
        }

        let mut last_pub = Instant::now() - Duration::from_secs(30);
        let mut last_ping = Instant::now();

        loop {
            if !stack.is_link_up() {
                break;
            }
            let (tel, cur_cfg) = get_state();
            if cur_cfg.mqtt_host != cfg.mqtt_host
                || cur_cfg.mqtt_port != cfg.mqtt_port
                || cur_cfg.mqtt_topic != cfg.mqtt_topic
                || cur_cfg.worker != cfg.worker
            {
                break;
            }

            if last_pub.elapsed() >= Duration::from_secs(30) {
                last_pub = Instant::now();
                topic_buf.clear();
                let _ = write!(topic_buf, "{}/state", base_topic);
                payload_buf.clear();
                let _ = write!(
                    payload_buf,
                    "{{\"rate_khs\":{:.1},\"shares_ok\":{},\"best_diff\":{:.3},\"jobs\":{},\"pool\":{}}}",
                    tel.total_khs, tel.shares_ok, tel.best_diff, tel.jobs_recv, tel.pool_connected
                );
                if let Some(len) = build_publish(&topic_buf, payload_buf.as_bytes(), false, &mut pkt_buf)
                {
                    if sock.write_all(&pkt_buf[..len]).await.is_err() {
                        break;
                    }
                }
            }

            if last_ping.elapsed() >= Duration::from_secs(25) {
                last_ping = Instant::now();
                if sock.write_all(&[0xC0, 0x00]).await.is_err() {
                    break;
                }
            }

            match embassy_time::with_timeout(Duration::from_millis(250), sock.read(&mut read_buf)).await
            {
                Ok(Ok(0)) | Ok(Err(_)) => break,
                Ok(Ok(n)) => {
                    let mut off = 0usize;
                    while off + 2 <= n {
                        let hdr = read_buf[off];
                        let mut mul = 1usize;
                        let mut rem_len = 0usize;
                        let mut hdr_bytes = 1usize;
                        let mut ok_len = false;
                        while off + hdr_bytes < n && hdr_bytes <= 4 {
                            let b = read_buf[off + hdr_bytes];
                            rem_len += ((b & 0x7F) as usize) * mul;
                            hdr_bytes += 1;
                            if (b & 0x80) == 0 {
                                ok_len = true;
                                break;
                            }
                            mul *= 128;
                        }
                        if !ok_len || off + hdr_bytes + rem_len > n {
                            break;
                        }
                        let body = &read_buf[off + hdr_bytes..off + hdr_bytes + rem_len];
                        if (hdr & 0xF0) == 0x30 && body.len() >= 2 {
                            let tlen = u16::from_be_bytes([body[0], body[1]]) as usize;
                            let qos = (hdr >> 1) & 0x03;
                            let pid_bytes = if qos > 0 { 2 } else { 0 };
                            if 2 + tlen + pid_bytes <= body.len() {
                                let payload = &body[2 + tlen + pid_bytes..];
                                if let Ok(text) = core::str::from_utf8(payload) {
                                    let cmd = text.trim();
                                    if cmd.contains("identify") {
                                        on_cmd(MqttCmd::Identify);
                                    } else if cmd.contains("screen_off") {
                                        on_cmd(MqttCmd::ScreenOff);
                                    } else if cmd.contains("screen_on") {
                                        on_cmd(MqttCmd::ScreenOn);
                                    } else if cmd.contains("reboot") {
                                        on_cmd(MqttCmd::Reboot);
                                    }
                                }
                            }
                        }
                        off += hdr_bytes + rem_len;
                    }
                }
                Err(_) => {}
            }
        }
        Timer::after(Duration::from_secs(5)).await;
    }
}
