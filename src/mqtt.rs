//! Zero-alloc `no_std` MQTT 3.1.1 client with auth, LWT, stream reassembly, and HA discovery.

use crate::config::MinerConfig;
use crate::web::WebTelemetry;
use core::fmt::Write;
use embassy_net::Stack;
use embassy_net::tcp::TcpSocket;
use embassy_time::{Duration, Instant, Timer};
use embedded_io_async::Write as AsyncWrite;
use heapless::String;
use log::{info, warn};

pub enum MqttCmd {
    Identify,
    ScreenOn,
    ScreenOff,
    Reboot,
    NightDim(bool),
    AutoBrightness(bool),
    Brightness(u8),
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

fn push_mqtt_str(s: &str, out: &mut [u8], pos: &mut usize) -> bool {
    let b = s.as_bytes();
    if *pos + 2 + b.len() > out.len() {
        return false;
    }
    out[*pos..*pos + 2].copy_from_slice(&(b.len() as u16).to_be_bytes());
    *pos += 2;
    out[*pos..*pos + b.len()].copy_from_slice(b);
    *pos += b.len();
    true
}

fn build_connect(
    client_id: &str,
    will_topic: &str,
    will_msg: &str,
    user: &str,
    pass: &str,
    out: &mut [u8],
) -> Option<usize> {
    let mut flags = 0x02u8 | 0x04 | 0x20; // CleanSession | Will | WillRetain
    if !user.is_empty() {
        flags |= 0x80;
    }
    if !pass.is_empty() {
        flags |= 0x40;
    }
    let mut rem_len = 10 + 2 + client_id.len() + 2 + will_topic.len() + 2 + will_msg.len();
    if !user.is_empty() {
        rem_len += 2 + user.len();
    }
    if !pass.is_empty() {
        rem_len += 2 + pass.len();
    }
    if 5 + rem_len > out.len() {
        return None;
    }

    let mut pos = 0;
    out[pos] = 0x10; // CONNECT
    pos += 1;
    encode_rem_len(rem_len, out, &mut pos);
    out[pos..pos + 10].copy_from_slice(&[0x00, 0x04, b'M', b'Q', b'T', b'T', 0x04, flags, 0x00, 60]);
    pos += 10;

    if !push_mqtt_str(client_id, out, &mut pos)
        || !push_mqtt_str(will_topic, out, &mut pos)
        || !push_mqtt_str(will_msg, out, &mut pos)
    {
        return None;
    }
    if !user.is_empty() && !push_mqtt_str(user, out, &mut pos) {
        return None;
    }
    if !pass.is_empty() && !push_mqtt_str(pass, out, &mut pos) {
        return None;
    }
    Some(pos)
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
    if !push_mqtt_str(topic, out, &mut pos) {
        return None;
    }
    out[pos] = 0x00;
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
    if !push_mqtt_str(topic, out, &mut pos) {
        return None;
    }
    out[pos..pos + payload.len()].copy_from_slice(payload);
    Some(pos + payload.len())
}

const HA_SENSORS: &[(&str, &str, &str, &str, &str, &str)] = &[
    ("hashrate", "Hashrate", "{{ value_json.rate_khs }}", "kH/s", "", "measurement"),
    ("shares_ok", "Accepted Shares", "{{ value_json.shares_ok }}", "", "", "total_increasing"),
    ("shares_stale", "Stale Shares", "{{ value_json.shares_stale }}", "", "", "total_increasing"),
    ("best_diff", "Best Difficulty", "{{ value_json.best_diff }}", "", "", "measurement"),
    ("blocks_found", "Blocks Found", "{{ value_json.blocks_found }}", "", "", "total_increasing"),
    ("temp_c", "Chip Temperature", "{{ value_json.temp_c }}", "°C", "temperature", "measurement"),
    ("wifi_rssi", "WiFi Signal", "{{ value_json.wifi_rssi }}", "dBm", "signal_strength", "measurement"),
    ("uptime", "Uptime", "{{ value_json.uptime_s }}", "s", "duration", "total_increasing"),
];

async fn publish_ha_discovery(
    sock: &mut TcpSocket<'_>,
    node_id: &str,
    base_topic: &str,
    pkt_buf: &mut [u8],
    topic_buf: &mut String<80>,
    payload_buf: &mut String<640>,
) -> bool {
    for &(key, label, tmpl, unit, dev_cls, st_cls) in HA_SENSORS {
        topic_buf.clear();
        let _ = write!(topic_buf, "homeassistant/sensor/{}/{}/config", node_id, key);
        payload_buf.clear();
        let _ = write!(payload_buf, "{{\"name\":\"{}\",\"uniq_id\":", label);
        let mut uid: String<64> = String::new();
        let _ = write!(uid, "{}_{}", node_id, key);
        crate::write_json_str(payload_buf, &uid);
        let mut t_s: String<64> = String::new();
        let _ = write!(t_s, "{}/state", base_topic);
        let _ = write!(payload_buf, ",\"stat_t\":");
        crate::write_json_str(payload_buf, &t_s);
        t_s.clear();
        let _ = write!(t_s, "{}/status", base_topic);
        let _ = write!(payload_buf, ",\"avty_t\":");
        crate::write_json_str(payload_buf, &t_s);
        let _ = write!(payload_buf, ",\"val_tpl\":\"{}\",\"stat_cla\":\"{}\"", tmpl, st_cls);
        if !unit.is_empty() {
            let _ = write!(payload_buf, ",\"unit_of_meas\":\"{}\"", unit);
        }
        if !dev_cls.is_empty() {
            let _ = write!(payload_buf, ",\"dev_cla\":\"{}\"", dev_cls);
        }
        let _ = write!(payload_buf, ",\"dev\":{{\"ids\":[");
        crate::write_json_str(payload_buf, node_id);
        let _ = write!(payload_buf, "],\"name\":");
        crate::write_json_str(payload_buf, node_id);
        let _ = write!(
            payload_buf,
            ",\"mdl\":\"ESP32-2432S028R\",\"sw\":\"{}-rs\"}}}}",
            env!("CARGO_PKG_VERSION")
        );
        if let Some(len) = build_publish(topic_buf, payload_buf.as_bytes(), true, pkt_buf) {
            if sock.write_all(&pkt_buf[..len]).await.is_err() {
                return false;
            }
        }
    }
    true
}

pub async fn run_mqtt_client<K, F, G>(
    stack: Stack<'static>,
    get_cfg_gen: K,
    get_state: F,
    mut on_cmd: G,
) -> !
where
    K: Fn() -> u32,
    F: Fn() -> (WebTelemetry, MinerConfig),
    G: FnMut(MqttCmd),
{
    let mut rx_buf = [0u8; 1024];
    let mut tx_buf = [0u8; 1024];
    let mut pkt_buf = [0u8; 768];
    let mut rx_stream = [0u8; 512];
    let mut topic_buf: String<80> = String::new();
    let mut payload_buf: String<640> = String::new();

    loop {
        if !stack.is_link_up() {
            Timer::after(Duration::from_secs(2)).await;
            continue;
        }
        stack.wait_config_up().await;

        let (_, cfg) = get_state();
        if !cfg.mqtt_enabled || cfg.mqtt_host.is_empty() {
            Timer::after(Duration::from_secs(5)).await;
            continue;
        }

        let Some(remote_ip) = crate::resolve_host(stack, cfg.mqtt_host.as_str()).await else {
            Timer::after(Duration::from_secs(10)).await;
            continue;
        };

        let mut sock = TcpSocket::new(stack, &mut rx_buf, &mut tx_buf);
        sock.set_timeout(Some(Duration::from_secs(30)));
        if sock.connect((remote_ip, cfg.mqtt_port)).await.is_err() {
            Timer::after(Duration::from_secs(10)).await;
            continue;
        }

        let host_name = cfg.resolved_hostname();
        let base_topic = if cfg.mqtt_topic.is_empty() {
            host_name
        } else {
            cfg.mqtt_topic.as_str()
        };

        let mut cid_buf: String<40> = String::new();
        let ip_tail = stack
            .config_v4()
            .map(|c| c.address.address().octets()[3])
            .unwrap_or(0);
        let _ = write!(cid_buf, "{}-{}", host_name, ip_tail);

        topic_buf.clear();
        let _ = write!(topic_buf, "{}/status", base_topic);

        let Some(n_conn) = build_connect(
            &cid_buf,
            &topic_buf,
            "offline",
            &cfg.mqtt_user,
            &cfg.mqtt_pass,
            &mut pkt_buf,
        ) else {
            Timer::after(Duration::from_secs(10)).await;
            continue;
        };
        if sock.write_all(&pkt_buf[..n_conn]).await.is_err() {
            Timer::after(Duration::from_secs(5)).await;
            continue;
        }

        // Accumulate CONNACK cleanly across fragmented TCP reads
        let mut rx_len = 0usize;
        let conn_deadline = Instant::now() + Duration::from_secs(4);
        let mut connack_ok = false;
        while rx_len < 4 {
            let rem = conn_deadline.saturating_duration_since(Instant::now());
            if rem.as_ticks() == 0 {
                break;
            }
            match embassy_time::with_timeout(rem, sock.read(&mut rx_stream[rx_len..4])).await {
                Ok(Ok(n)) if n > 0 => rx_len += n,
                _ => break,
            }
        }
        if rx_len >= 4 && rx_stream[0] == 0x20 && rx_stream[3] == 0x00 {
            connack_ok = true;
            rx_stream.copy_within(4..rx_len, 0);
            rx_len -= 4;
        }
        if !connack_ok {
            warn!("MQTT CONNACK failed");
            Timer::after(Duration::from_secs(10)).await;
            continue;
        }
        info!("MQTT connected to {}:{}", cfg.mqtt_host, cfg.mqtt_port);

        let mut last_cfg_gen = get_cfg_gen();
        if let Some(n_on) = build_publish(&topic_buf, b"online", true, &mut pkt_buf) {
            if sock.write_all(&pkt_buf[..n_on]).await.is_err() {
                Timer::after(Duration::from_secs(5)).await;
                continue;
            }
        }
        if !publish_ha_discovery(
            &mut sock,
            host_name,
            base_topic,
            &mut pkt_buf,
            &mut topic_buf,
            &mut payload_buf,
        )
        .await
        {
            Timer::after(Duration::from_secs(5)).await;
            continue;
        }

        topic_buf.clear();
        let _ = write!(topic_buf, "{}/cmd", base_topic);
        if let Some(n_sub) = build_subscribe(1, &topic_buf, &mut pkt_buf) {
            if sock.write_all(&pkt_buf[..n_sub]).await.is_err() {
                Timer::after(Duration::from_secs(5)).await;
                continue;
            }
        }

        let mut last_pub = Instant::now() - Duration::from_secs(30);
        let mut drain_rem = 0usize;
        let mut last_ping = Instant::now();
        let mut last_rx = Instant::now();

        loop {
            if !stack.is_link_up() || last_rx.elapsed() >= Duration::from_secs(75) {
                break;
            }
            let cur_gen = get_cfg_gen();
            if cur_gen != last_cfg_gen {
                last_cfg_gen = cur_gen;
                let (_, cur_cfg) = get_state();
                if !cur_cfg.mqtt_enabled
                    || cur_cfg.mqtt_host != cfg.mqtt_host
                    || cur_cfg.mqtt_port != cfg.mqtt_port
                    || cur_cfg.mqtt_topic != cfg.mqtt_topic
                    || cur_cfg.mqtt_user != cfg.mqtt_user
                    || cur_cfg.mqtt_pass != cfg.mqtt_pass
                    || cur_cfg.resolved_hostname() != host_name
                {
                    break;
                }
            }

            if last_pub.elapsed() >= Duration::from_secs(30) {
                last_pub = Instant::now();
                let (tel, _) = get_state();
                topic_buf.clear();
                let _ = write!(topic_buf, "{}/state", base_topic);
                payload_buf.clear();
                let _ = write!(
                    payload_buf,
                    "{{\"rate_khs\":{:.1},\"shares_ok\":{},\"shares_stale\":{},\"best_diff\":{:.3},\"blocks_found\":{},\"temp_c\":{:.1},\"wifi_rssi\":{},\"uptime_s\":{},\"jobs\":{},\"pool\":{}}}",
                    tel.total_khs,
                    tel.shares_ok,
                    tel.shares_stale,
                    tel.best_diff,
                    tel.blocks_found,
                    tel.temp_c,
                    tel.wifi_rssi,
                    tel.uptime_secs,
                    tel.jobs_recv,
                    tel.pool_connected
                );
                if let Some(len) = build_publish(&topic_buf, payload_buf.as_bytes(), false, &mut pkt_buf) {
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

            match embassy_time::with_timeout(Duration::from_millis(250), sock.read(&mut rx_stream[rx_len..])).await {
                Ok(Ok(0)) | Ok(Err(_)) => break,
                Ok(Ok(n)) => {
                    last_rx = Instant::now();
                    if drain_rem > 0 {
                        let skip = drain_rem.min(n);
                        drain_rem -= skip;
                        if skip < n {
                            rx_stream.copy_within(rx_len + skip..rx_len + n, rx_len);
                            rx_len += n - skip;
                        }
                    } else {
                        rx_len += n;
                    }
                    let mut off = 0usize;
                    let mut protocol_err = false;
                    while off + 2 <= rx_len {
                        let hdr = rx_stream[off];
                        let mut mul = 1usize;
                        let mut rem_len = 0usize;
                        let mut hdr_bytes = 1usize;
                        let mut ok_len = false;
                        while off + hdr_bytes < rx_len && hdr_bytes <= 4 {
                            let b = rx_stream[off + hdr_bytes];
                            rem_len += ((b & 0x7F) as usize) * mul;
                            hdr_bytes += 1;
                            if (b & 0x80) == 0 {
                                ok_len = true;
                                break;
                            }
                            mul *= 128;
                        }
                        if !ok_len {
                            if hdr_bytes > 4 {
                                protocol_err = true;
                            }
                            break;
                        }
                        let pkt_total = hdr_bytes + rem_len;
                        if pkt_total > rx_stream.len() {
                            // Oversized incoming packet: discard buffered prefix and drain tail
                            let avail = rx_len - off;
                            if pkt_total > avail {
                                drain_rem = pkt_total - avail;
                                off = rx_len;
                            } else {
                                off += pkt_total;
                            }
                            break;
                        }
                        if off + pkt_total > rx_len {
                            break; // Wait for remainder in next TCP segment
                        }
                        let body = &rx_stream[off + hdr_bytes..off + hdr_bytes + rem_len];
                        if (hdr & 0xF0) == 0x30 && body.len() >= 2 {
                            let tlen = u16::from_be_bytes([body[0], body[1]]) as usize;
                            let qos = (hdr >> 1) & 0x03;
                            let pid_bytes = if qos > 0 { 2 } else { 0 };
                            if qos == 1 && 2 + tlen + 2 <= body.len() {
                                let ack = [0x40, 0x02, body[2 + tlen], body[3 + tlen]];
                                let _ = sock.write_all(&ack).await;
                            }
                            if 2 + tlen + pid_bytes <= body.len() {
                                let payload = &body[2 + tlen + pid_bytes..];
                                if let Ok(text) = core::str::from_utf8(payload) {
                                    let cmd = text.trim();
                                    if cmd.eq_ignore_ascii_case("identify") {
                                        on_cmd(MqttCmd::Identify);
                                    } else if cmd.eq_ignore_ascii_case("screen_off") {
                                        on_cmd(MqttCmd::ScreenOff);
                                    } else if cmd.eq_ignore_ascii_case("screen_on") {
                                        on_cmd(MqttCmd::ScreenOn);
                                    } else if cmd.eq_ignore_ascii_case("reboot") {
                                        on_cmd(MqttCmd::Reboot);
                                    } else if let Some(val) = cmd.strip_prefix("night_dim:") {
                                        if let Some(b) = crate::parse_bool_flag(val) {
                                            on_cmd(MqttCmd::NightDim(b));
                                        }
                                    } else if let Some(val) = cmd.strip_prefix("auto_brightness:") {
                                        if let Some(b) = crate::parse_bool_flag(val) {
                                            on_cmd(MqttCmd::AutoBrightness(b));
                                        }
                                    } else if let Some(val) = cmd.strip_prefix("brightness:") {
                                        if let Ok(b) = val.trim().parse::<u8>() {
                                            on_cmd(MqttCmd::Brightness(b.clamp(1, 100)));
                                        }
                                    }
                                }
                            }
                        }
                        off += pkt_total;
                    }
                    if protocol_err {
                        break;
                    }
                    if off > 0 {
                        rx_stream.copy_within(off..rx_len, 0);
                        rx_len -= off;
                    }
                }
                Err(_) => {}
            }
        }
        Timer::after(Duration::from_secs(5)).await;
    }
}
