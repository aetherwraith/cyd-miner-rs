//! Zero-alloc `no_std` MQTT 3.1.1 client with auth, LWT, stream reassembly, and HA discovery.

use crate::https::{TransportRx, TransportTx};
use crate::web::WebTelemetry;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, Ordering};
use embassy_net::Stack;
use embassy_net::tcp::TcpSocket;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_sync::signal::Signal;
use embassy_time::{Duration, Instant, Timer};
use heapless::String;
use log::{info, warn};

/// Parse an optional MQTT URI scheme prefix (`mqtts://`, `tls://`, `ssl://`, `mqtt://`, `tcp://`),
/// returning `(clean_host, use_tls)`.
pub fn parse_mqtt_host(raw: &str) -> (&str, bool) {
    let s = raw.trim_ascii();
    for pfx in ["mqtts://", "tls://", "ssl://"] {
        if let Some(rest) = crate::strip_prefix_ascii_case(s, pfx) {
            return (rest.trim_end_matches('/'), true);
        }
    }
    for pfx in ["mqtt://", "tcp://"] {
        if let Some(rest) = crate::strip_prefix_ascii_case(s, pfx) {
            return (rest.trim_end_matches('/'), false);
        }
    }
    (s.trim_end_matches('/'), false)
}

static MQTT_CONNECTED: AtomicBool = AtomicBool::new(false);
static MQTT_GOODBYE_SIG: Signal<CriticalSectionRawMutex, ()> = Signal::new();
static MQTT_EVENT_QUEUE: Channel<
    CriticalSectionRawMutex,
    alloc::boxed::Box<(String<24>, String<96>)>,
    4,
> = Channel::new();

pub fn is_mqtt_connected() -> bool {
    MQTT_CONNECTED.load(Ordering::Acquire)
}

/// Signal the MQTT client to publish `offline` + clean `DISCONNECT` before rebooting.
pub fn signal_mqtt_goodbye() {
    if MQTT_CONNECTED.load(Ordering::Acquire) {
        MQTT_GOODBYE_SIG.signal(());
    }
}

/// Queue an immediate non-retained `{base_topic}/event` JSON pulse (dropped if MQTT isn't connected).
pub fn queue_mqtt_event(event: &str, detail: &str) {
    if MQTT_CONNECTED.load(Ordering::Acquire) {
        let _ = MQTT_EVENT_QUEUE.try_send(alloc::boxed::Box::new((
            crate::hstr(event),
            crate::hstr(detail),
        )));
    }
}

struct MqttConnGuard;
impl Drop for MqttConnGuard {
    fn drop(&mut self) {
        MQTT_CONNECTED.store(false, Ordering::Release);
        while MQTT_EVENT_QUEUE.try_receive().is_ok() {}
    }
}

async fn publish_mqtt_event<'t, 's: 't, 'a: 's>(
    tx: &mut TransportTx<'t, 's, 'a>,
    base_topic: &str,
    ev: &str,
    detail: &str,
    topic_buf: &mut String<80>,
    payload_buf: &mut String<768>,
) -> bool {
    topic_buf.clear();
    if write!(topic_buf, "{}/event", base_topic).is_err() {
        return true;
    }
    payload_buf.clear();
    let ok = payload_buf.push_str("{\"event\":").is_ok()
        && crate::write_json_str(payload_buf, ev).is_ok()
        && payload_buf.push_str(",\"detail\":").is_ok()
        && crate::write_json_str(payload_buf, detail).is_ok()
        && write!(payload_buf, ",\"uptime_s\":{}}}", Instant::now().as_secs()).is_ok();
    if !ok {
        return true;
    }
    stream_publish(tx, topic_buf, payload_buf.as_bytes(), false).await
}

#[derive(Clone, PartialEq, Eq)]
pub struct MqttConnCfg {
    pub host: String<64>,
    pub port: u16,
    pub topic: String<40>,
    pub user: String<32>,
    pub pass: String<64>,
    pub hostname: String<24>,
    pub tls_pin: Option<[u8; 32]>,
}

pub enum MqttCmd {
    Identify,
    ScreenOn,
    ScreenOff,
    Reboot,
    NightDim(bool),
    NightClock(bool),
    AutoBrightness(bool),
    Brightness(u8),
    Mining(bool),
    PoolPrimary,
    PoolBackup,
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
    let has_user = !user.is_empty();
    let has_pass = has_user && !pass.is_empty(); // MQTT 3.1.1 [MQTT-3.1.2-22]
    let mut flags = 0x02u8 | 0x04 | 0x20; // CleanSession | Will | WillRetain
    if has_user {
        flags |= 0x80;
    }
    if has_pass {
        flags |= 0x40;
    }
    let mut rem_len = 10 + 2 + client_id.len() + 2 + will_topic.len() + 2 + will_msg.len();
    if has_user {
        rem_len += 2 + user.len();
    }
    if has_pass {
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
    if has_user && !push_mqtt_str(user, out, &mut pos) {
        return None;
    }
    if has_pass && !push_mqtt_str(pass, out, &mut pos) {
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

async fn stream_publish<'t, 's: 't, 'a: 's>(
    tx: &mut TransportTx<'t, 's, 'a>,
    topic: &str,
    payload: &[u8],
    retain: bool,
) -> bool {
    let tb = topic.as_bytes();
    let Some(rem_len) = tb.len().checked_add(2).and_then(|v| v.checked_add(payload.len())) else {
        return false;
    };
    let mut hdr = [0u8; 96];
    let mut pos = 0usize;
    hdr[pos] = if retain { 0x31 } else { 0x30 };
    pos += 1;
    encode_rem_len(rem_len, &mut hdr, &mut pos);
    if !push_mqtt_str(topic, &mut hdr, &mut pos) {
        return false;
    }
    tx.write_raw(&hdr[..pos]).await.is_ok()
        && tx.write_raw(payload).await.is_ok()
        && tx.flush().await.is_ok()
}

type HaEntity = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
);

// (component, key, name, value_template, unit, device_class, state_class, extra_json)
const HA_ENTITIES: &[HaEntity] = &[
    ("sensor", "hashrate", "Hashrate", "{{ value_json.rate_khs }}", "kH/s", "", "measurement", ""),
    ("sensor", "shares_ok", "Accepted Shares", "{{ value_json.shares_ok }}", "", "", "total_increasing", ""),
    ("sensor", "shares_rej", "Rejected Shares", "{{ value_json.shares_rej }}", "", "", "total_increasing", ""),
    ("sensor", "shares_stale", "Stale Shares", "{{ value_json.shares_stale }}", "", "", "total_increasing", ",\"ent_cat\":\"diagnostic\""),
    ("sensor", "best_diff", "Best Difficulty", "{{ value_json.best_diff }}", "", "", "measurement", ""),
    ("sensor", "blocks_found", "Blocks Found", "{{ value_json.blocks_found }}", "", "", "total_increasing", ""),
    ("sensor", "pool_ping", "Pool Ping", "{{ value_json.pool_ping_ms }}", "ms", "duration", "measurement", ",\"ent_cat\":\"diagnostic\""),
    ("sensor", "pool_luck", "Pool Luck", "{{ value_json.pool_luck_pct }}", "%", "", "measurement", ""),
    ("sensor", "block_height", "Chain Height", "{{ value_json.block_height }}", "", "", "measurement", ""),
    ("sensor", "temp_c", "Chip Temperature", "{{ value_json.temp_c }}", "°C", "temperature", "measurement", ""),
    ("sensor", "wifi_rssi", "WiFi Signal", "{{ value_json.wifi_rssi }}", "dBm", "signal_strength", "measurement", ",\"ent_cat\":\"diagnostic\""),
    ("sensor", "uptime", "Uptime", "{{ value_json.uptime_s }}", "s", "duration", "total_increasing", ",\"ent_cat\":\"diagnostic\""),
    ("binary_sensor", "pool", "Pool Online", "{{ 'ON' if value_json.pool else 'OFF' }}", "", "connectivity", "", ""),
    ("binary_sensor", "thermal", "Thermal Throttle", "{{ 'ON' if value_json.thermal_throttle else 'OFF' }}", "", "problem", "", ""),
    ("switch", "screen", "Screen", "{{ 'ON' if value_json.screen_on else 'OFF' }}", "", "", "", ",\"cmd_t\":\"~/cmd\",\"pl_on\":\"screen_on\",\"pl_off\":\"screen_off\",\"stat_on\":\"ON\",\"stat_off\":\"OFF\""),
    ("switch", "night_dim", "Night Dimming", "{{ 'ON' if value_json.night_dim else 'OFF' }}", "", "", "", ",\"cmd_t\":\"~/cmd\",\"pl_on\":\"night_dim:true\",\"pl_off\":\"night_dim:false\",\"stat_on\":\"ON\",\"stat_off\":\"OFF\""),
    ("switch", "night_clock", "Night Clock", "{{ 'ON' if value_json.night_clock else 'OFF' }}", "", "", "", ",\"cmd_t\":\"~/cmd\",\"pl_on\":\"night_clock:true\",\"pl_off\":\"night_clock:false\",\"stat_on\":\"ON\",\"stat_off\":\"OFF\""),
    ("switch", "auto_brightness", "Auto Brightness", "{{ 'ON' if value_json.auto_brightness else 'OFF' }}", "", "", "", ",\"cmd_t\":\"~/cmd\",\"pl_on\":\"auto_brightness:true\",\"pl_off\":\"auto_brightness:false\",\"stat_on\":\"ON\",\"stat_off\":\"OFF\""),
    ("switch", "mining", "Mining", "{{ 'ON' if value_json.mining_enabled else 'OFF' }}", "", "", "", ",\"cmd_t\":\"~/cmd\",\"pl_on\":\"mining:true\",\"pl_off\":\"mining:false\",\"stat_on\":\"ON\",\"stat_off\":\"OFF\""),
    ("switch", "backup_pool", "Backup Pool", "{{ 'ON' if value_json.using_backup else 'OFF' }}", "", "", "", ",\"cmd_t\":\"~/cmd\",\"pl_on\":\"pool:backup\",\"pl_off\":\"pool:primary\",\"stat_on\":\"ON\",\"stat_off\":\"OFF\""),
    ("number", "brightness", "Brightness", "{{ value_json.brightness }}", "%", "", "", ",\"cmd_t\":\"~/cmd\",\"cmd_tpl\":\"brightness:{{ value | int }}\",\"min\":1,\"max\":100"),
    ("button", "identify", "Identify LED", "", "", "", "", ",\"cmd_t\":\"~/cmd\",\"pl_prs\":\"identify\""),
    ("button", "reboot", "Reboot", "", "", "restart", "", ",\"cmd_t\":\"~/cmd\",\"pl_prs\":\"reboot\""),
];

const HA_ENV_TEMP_ENTITIES: &[HaEntity] = &[
    ("sensor", "env_temp_c", "Room Temperature", "{{ value_json.env_temp_c | default(none) }}", "°C", "temperature", "measurement", ""),
];

const HA_ENV_PRESS_ENTITIES: &[HaEntity] = &[
    ("sensor", "env_pressure", "Barometric Pressure", "{{ value_json.env_pressure_hpa | default(none) }}", "hPa", "atmospheric_pressure", "measurement", ""),
    ("sensor", "env_altitude", "Pressure Altitude", "{{ value_json.env_altitude_m | default(none) }}", "m", "", "measurement", ""),
];

const HA_ENV_HUM_ENTITIES: &[HaEntity] = &[
    ("sensor", "env_humidity", "Room Humidity", "{{ value_json.env_humidity | default(none) }}", "%", "humidity", "measurement", ""),
    ("sensor", "env_abs_hum", "Absolute Humidity", "{{ value_json.env_abs_hum | default(none) }}", "g/m³", "", "measurement", ""),
    ("sensor", "env_comfort", "Room Comfort", "{{ value_json.env_comfort | default(none) }}", "", "", "", ""),
];

const HA_ENV_GAS_ENTITIES: &[HaEntity] = &[
    ("sensor", "env_gas", "VOC Gas Resistance", "{{ value_json.env_gas_kohm | default(none) }}", "kOhm", "", "measurement", ""),
    ("sensor", "env_iaq", "Air Quality Score", "{{ value_json.env_iaq | default(none) }}", "", "", "measurement", ""),
];

const HA_ENV_CO2_ENTITIES: &[HaEntity] = &[
    ("sensor", "env_co2", "CO2 Concentration", "{{ value_json.env_co2_ppm | default(none) }}", "ppm", "carbon_dioxide", "measurement", ""),
];

const HA_ENV_TVOC_ENTITIES: &[HaEntity] = &[
    ("sensor", "env_tvoc", "TVOC Concentration", "{{ value_json.env_tvoc_ppb | default(none) }}", "ppb", "volatile_organic_compounds_parts", "measurement", ""),
];

const HA_ENV_LUX_ENTITIES: &[HaEntity] = &[
    ("sensor", "env_lux", "Ambient Light", "{{ value_json.env_lux | default(none) }}", "lx", "illuminance", "measurement", ""),
];

const HA_ENV_PWR_ENTITIES: &[HaEntity] = &[
    ("sensor", "pwr_v", "Supply Voltage", "{{ value_json.pwr_v | default(none) }}", "V", "voltage", "measurement", ""),
    ("sensor", "pwr_min_v", "Min Supply Voltage", "{{ value_json.pwr_min_v | default(none) }}", "V", "voltage", "measurement", ",\"ent_cat\":\"diagnostic\""),
    ("sensor", "pwr_ma", "Supply Current", "{{ value_json.pwr_ma | default(none) }}", "mA", "current", "measurement", ""),
    ("sensor", "pwr_w", "Power Draw", "{{ value_json.pwr_w | default(none) }}", "W", "power", "measurement", ""),
    ("sensor", "pwr_mwh", "Daily Energy", "{{ value_json.pwr_mwh | default(none) }}", "mWh", "", "total_increasing", ""),
    ("sensor", "pwr_eff", "Mining Efficiency", "{{ value_json.pwr_eff | default(none) }}", "kH/s/W", "", "measurement", ""),
];

#[allow(clippy::too_many_arguments)]
async fn publish_ha_env_entities<'t, 's: 't, 'a: 's>(
    tx: &mut TransportTx<'t, 's, 'a>,
    node_id: &str,
    base_topic: &str,
    ip_str: &str,
    kind: crate::env::SensorKind,
    has_tvoc: bool,
    has_lux: bool,
    has_power: bool,
    topic_buf: &mut String<80>,
    payload_buf: &mut String<768>,
) -> bool {
    if kind.has_temp()
        && !publish_ha_entities(tx, node_id, base_topic, ip_str, HA_ENV_TEMP_ENTITIES, topic_buf, payload_buf).await
    {
        return false;
    }
    if kind.has_pressure()
        && !publish_ha_entities(tx, node_id, base_topic, ip_str, HA_ENV_PRESS_ENTITIES, topic_buf, payload_buf).await
    {
        return false;
    }
    if kind.has_humidity()
        && !publish_ha_entities(tx, node_id, base_topic, ip_str, HA_ENV_HUM_ENTITIES, topic_buf, payload_buf).await
    {
        return false;
    }
    if kind.has_gas()
        && !publish_ha_entities(tx, node_id, base_topic, ip_str, HA_ENV_GAS_ENTITIES, topic_buf, payload_buf).await
    {
        return false;
    }
    if (kind.has_co2() || has_tvoc)
        && !publish_ha_entities(tx, node_id, base_topic, ip_str, HA_ENV_CO2_ENTITIES, topic_buf, payload_buf).await
    {
        return false;
    }
    if has_tvoc
        && !publish_ha_entities(tx, node_id, base_topic, ip_str, HA_ENV_TVOC_ENTITIES, topic_buf, payload_buf).await
    {
        return false;
    }
    if has_lux
        && !publish_ha_entities(tx, node_id, base_topic, ip_str, HA_ENV_LUX_ENTITIES, topic_buf, payload_buf).await
    {
        return false;
    }
    if has_power
        && !publish_ha_entities(tx, node_id, base_topic, ip_str, HA_ENV_PWR_ENTITIES, topic_buf, payload_buf).await
    {
        return false;
    }
    true
}

async fn publish_ha_entities<'t, 's: 't, 'a: 's>(
    tx: &mut TransportTx<'t, 's, 'a>,
    node_id: &str,
    base_topic: &str,
    ip_str: &str,
    entities: &[HaEntity],
    topic_buf: &mut String<80>,
    payload_buf: &mut String<768>,
) -> bool {
    for (idx, &(comp, key, label, tmpl, unit, dev_cls, st_cls, extra)) in entities.iter().enumerate() {
        topic_buf.clear();
        if write!(topic_buf, "homeassistant/{}/{}/{}/config", comp, node_id, key).is_err() {
            warn!("MQTT HA topic overflow for {}", key);
            continue;
        }
        payload_buf.clear();
        let mut uid: String<64> = String::new();
        let mut ok = write!(uid, "{}_{}", node_id, key).is_ok();
        ok = ok && write!(payload_buf, "{{\"~\":").is_ok();
        ok = ok && crate::write_json_str(payload_buf, base_topic).is_ok();
        ok = ok && write!(payload_buf, ",\"name\":\"{}\",\"uniq_id\":", label).is_ok();
        ok = ok && crate::write_json_str(payload_buf, &uid).is_ok();
        ok = ok && write!(payload_buf, ",\"avty_t\":\"~/status\"").is_ok();
        if ok && !tmpl.is_empty() {
            ok = write!(payload_buf, ",\"stat_t\":\"~/state\",\"val_tpl\":\"{}\"", tmpl).is_ok();
        }
        if ok && !st_cls.is_empty() {
            ok = write!(payload_buf, ",\"stat_cla\":\"{}\"", st_cls).is_ok();
        }
        if ok && !unit.is_empty() {
            ok = write!(payload_buf, ",\"unit_of_meas\":\"{}\"", unit).is_ok();
        }
        if ok && !dev_cls.is_empty() {
            ok = write!(payload_buf, ",\"dev_cla\":\"{}\"", dev_cls).is_ok();
        }
        if ok && !extra.is_empty() {
            ok = payload_buf.push_str(extra).is_ok();
        }
        ok = ok && write!(payload_buf, ",\"dev\":{{\"ids\":[").is_ok();
        ok = ok && crate::write_json_str(payload_buf, node_id).is_ok();
        ok = ok && write!(payload_buf, "],\"name\":").is_ok();
        ok = ok && crate::write_json_str(payload_buf, node_id).is_ok();
        if ok && !ip_str.is_empty() && ip_str != "--" {
            ok = write!(payload_buf, ",\"cu\":\"http://{}/\"", ip_str).is_ok();
        }
        ok = ok
            && write!(
                payload_buf,
                ",\"mdl\":\"ESP32-2432S028R\",\"sw\":\"{}-rs\"}}}}",
                env!("CARGO_PKG_VERSION")
            )
            .is_ok();
        if !ok {
            warn!("MQTT HA discovery payload overflow for {}", key);
            continue;
        }
        if !stream_publish(tx, topic_buf, payload_buf.as_bytes(), true).await {
            return false;
        }
        if idx % 4 == 3 {
            embassy_futures::yield_now().await;
        }
    }
    true
}

pub async fn run_mqtt_client<K, F, M, G, P>(
    stack: Stack<'static>,
    get_cfg_gen: K,
    get_tel: F,
    get_conn: M,
    mut on_cmd: G,
    is_paused: P,
    ota_pause_sig: &'static Signal<CriticalSectionRawMutex, ()>,
) -> !
where
    K: Fn() -> u32,
    F: Fn() -> WebTelemetry,
    M: Fn() -> Option<MqttConnCfg>,
    G: FnMut(MqttCmd),
    P: Fn() -> bool,
{
    let mut fail_backoff_s: u64 = 5;
    loop {
        if !stack.is_link_up() || is_paused() {
            fail_backoff_s = 5;
            Timer::after(Duration::from_secs(2)).await;
            continue;
        }
        stack.wait_config_up().await;

        let Some(conn_cfg) = get_conn() else {
            fail_backoff_s = 5;
            Timer::after(Duration::from_secs(5)).await;
            continue;
        };

        // Heap-box active MQTT session so disabled MQTT uses ~0 B of static .bss.
        let connected = alloc::boxed::Box::pin(run_mqtt_session(
            stack,
            conn_cfg,
            &get_cfg_gen,
            &get_tel,
            &get_conn,
            &mut on_cmd,
            &is_paused,
            ota_pause_sig,
        ))
        .await;
        let delay_s = if connected {
            fail_backoff_s = 5;
            5
        } else {
            let d = fail_backoff_s;
            fail_backoff_s = (fail_backoff_s * 2).min(60);
            d
        };
        Timer::after(Duration::from_secs(delay_s)).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_mqtt_session<K, F, M, G, P>(
    stack: Stack<'static>,
    conn_cfg: MqttConnCfg,
    get_cfg_gen: &K,
    get_tel: &F,
    get_conn: &M,
    on_cmd: &mut G,
    is_paused: &P,
    ota_pause_sig: &'static Signal<CriticalSectionRawMutex, ()>,
) -> bool
where
    K: Fn() -> u32,
    F: Fn() -> WebTelemetry,
    M: Fn() -> Option<MqttConnCfg>,
    G: FnMut(MqttCmd),
    P: Fn() -> bool,
{
    let (dial_host, use_tls) = parse_mqtt_host(conn_cfg.host.as_str());
    let Ok(Some(remote_ip)) = embassy_time::with_timeout(
        Duration::from_secs(6),
        crate::resolve_host(stack, dial_host),
    )
    .await
    else {
        return false;
    };

    let mut rx_buf = [0u8; 512];
    let mut tx_buf = [0u8; 512];
    let mut rx_stream = [0u8; 256];
    let mut topic_buf: String<80> = String::new();
    let mut payload_buf: String<768> = String::new();

    // Connect TCP BEFORE locking TLS_GATE so a down/firewalled broker never blocks OTA/chain for 8 s!
    let mut raw_sock = TcpSocket::new(stack, &mut rx_buf, &mut tx_buf);
    raw_sock.set_timeout(Some(Duration::from_secs(30)));
    raw_sock.set_keep_alive(Some(Duration::from_secs(30)));
    match embassy_time::with_timeout(
        Duration::from_secs(8),
        raw_sock.connect((remote_ip, conn_cfg.port)),
    )
    .await
    {
        Ok(Ok(())) => {}
        _ => return false,
    }

    let (tcp_rx_raw, tcp_tx_raw) = raw_sock.split();
    let tcp_rx_cell = core::cell::RefCell::new(tcp_rx_raw);
    let tcp_tx_cell = core::cell::RefCell::new(tcp_tx_raw);

    let mut _persist_tls_guard: Option<crate::PersistentTlsGuard> = None;
    let mut tls_bufs: Option<(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>)>;
    let mut tls_conn = if use_tls {
        let _tls_gate = crate::TLS_GATE.lock().await;
        if is_paused() {
            return false;
        }
        if esp_alloc::HEAP.free() < 44_000 {
            warn!("MQTT TLS: heap below 44 KB safety floor");
            return false;
        }
        let Some(bufs) = crate::https::alloc_tls_bufs() else {
            warn!("MQTT TLS: low heap for TLS buffers");
            return false;
        };
        tls_bufs = Some(bufs);
        // Track persistent TLS ownership as soon as the 17.6 KB buffers are live so OTA waits cleanly.
        _persist_tls_guard = Some(crate::PersistentTlsGuard::enter());
        let (tls_rx, tls_tx) = tls_bufs.as_mut().unwrap();
        let split_io = crate::https::SplitTcp::new(&tcp_rx_cell, &tcp_tx_cell);
        let tls_res = {
            let _tls_act = crate::TlsActiveGuard::enter();
            crate::https::open_tls_io_pinned(
                split_io,
                dial_host,
                tls_rx,
                tls_tx,
                8,
                conn_cfg.tls_pin,
            )
            .await
        };
        if is_paused() {
            return false;
        }
        match tls_res {
            Ok(t) => Some(t),
            Err(e) => {
                warn!("MQTT TLS handshake failed ({}:{}): {}", dial_host, conn_cfg.port, e);
                return false;
            }
        }
    } else {
        None
    };

    let (mut rx_io, mut tx_io) = match tls_conn.as_mut() {
        Some(t) => {
            let (r, w) = t.split();
            (TransportRx::Tls(r), TransportTx::Tls(w))
        }
        None => (TransportRx::Tcp(&tcp_rx_cell), TransportTx::Tcp(&tcp_tx_cell)),
    };

    let host_name = conn_cfg.hostname.as_str();
    let trimmed_topic = conn_cfg.topic.as_str().trim_matches('/');
    let base_topic = if trimmed_topic.is_empty() {
        host_name
    } else {
        trimmed_topic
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
        &conn_cfg.user,
        &conn_cfg.pass,
        &mut rx_stream,
    ) else {
        return false;
    };
    if tx_io.write_and_flush(&rx_stream[..n_conn]).await.is_err() {
        return false;
    }

    // Accumulate 4-byte CONNACK cleanly across fragmented TCP/TLS reads.
    let mut rx_len = 0usize;
    let conn_deadline = Instant::now() + Duration::from_secs(4);
    while rx_len < 4 {
        let rem = conn_deadline.saturating_duration_since(Instant::now());
        if rem.as_ticks() == 0 {
            break;
        }
        match embassy_time::with_timeout(rem, rx_io.read(&mut rx_stream[rx_len..4])).await {
            Ok(Ok(n)) if n > 0 => rx_len += n,
            _ => break,
        }
    }
    if !(rx_len == 4 && rx_stream[0] == 0x20 && rx_stream[1] == 0x02 && rx_stream[3] == 0x00) {
        if rx_len == 4 && rx_stream[0] == 0x20 {
            warn!("MQTT CONNACK rejected (rc={})", rx_stream[3]);
        } else {
            warn!("MQTT CONNACK failed (len={})", rx_len);
        }
        return false;
    }
    rx_len = 0;
    MQTT_GOODBYE_SIG.reset();
    MQTT_CONNECTED.store(true, Ordering::Release);
    let _conn_guard = MqttConnGuard;
    info!(
        "MQTT {} connected to {}:{}",
        if use_tls { "TLS" } else { "TCP" },
        dial_host,
        conn_cfg.port
    );

    let mut ip_buf: String<16> = String::new();
    if let Some(v4) = stack.config_v4() {
        let _ = write!(ip_buf, "{}", v4.address.address());
    }

    let mut last_cfg_gen = get_cfg_gen();
    if !stream_publish(&mut tx_io, &topic_buf, b"online", true).await {
        return true;
    }
    if !publish_ha_entities(
        &mut tx_io,
        host_name,
        base_topic,
        ip_buf.as_str(),
        HA_ENTITIES,
        &mut topic_buf,
        &mut payload_buf,
    )
    .await
    {
        return true;
    }
    let mut published_env: (crate::env::SensorKind, bool, bool, bool) =
        (crate::env::SensorKind::None, false, false, false);

    topic_buf.clear();
    let _ = write!(topic_buf, "{}/cmd", base_topic);
    if let Some(n_sub) = build_subscribe(1, &topic_buf, &mut rx_stream)
        && tx_io.write_raw(&rx_stream[..n_sub]).await.is_err()
    {
        return true;
    }
    if let Some(n_sub) = build_subscribe(2, "homeassistant/status", &mut rx_stream)
        && tx_io.write_and_flush(&rx_stream[..n_sub]).await.is_err()
    {
        return true;
    }

    let mut last_pub: Option<Instant> = None;
    let mut drain_rem = 0usize;
    let mut last_ping = Instant::now();
    let mut last_rx = Instant::now();
    let mut read_chunk = [0u8; 128];

    'mqtt: loop {
        // Keep `read_fut` pinned across timers & event pulses so split TLS records are never cancelled!
        let read_res = {
            let mut read_fut = core::pin::pin!(rx_io.read(&mut read_chunk));
            loop {
                if !stack.is_link_up() || last_rx.elapsed() >= Duration::from_secs(75) {
                    break 'mqtt;
                }
                if use_tls && is_paused() {
                    // Release 17.6 KB TLS buffers cleanly (500ms cap) while OTA is active
                    topic_buf.clear();
                    let _ = write!(topic_buf, "{}/status", base_topic);
                    let _ = embassy_time::with_timeout(Duration::from_millis(500), async {
                        let _ = stream_publish(&mut tx_io, &topic_buf, b"offline", true).await;
                        let _ = tx_io.write_and_flush(&[0xE0, 0x00]).await;
                    })
                    .await;
                    break 'mqtt;
                }
                let cur_gen = get_cfg_gen();
                if cur_gen != last_cfg_gen {
                    last_cfg_gen = cur_gen;
                    if get_conn().as_ref() != Some(&conn_cfg) {
                        topic_buf.clear();
                        let _ = write!(topic_buf, "{}/status", base_topic);
                        let _ = stream_publish(&mut tx_io, &topic_buf, b"offline", true).await;
                        let _ = tx_io.write_and_flush(&[0xE0, 0x00]).await;
                        break 'mqtt;
                    }
                }

                if last_pub.is_none_or(|t| t.elapsed() >= Duration::from_secs(30)) {
                    last_pub = Some(Instant::now());
                    // Fetch telemetry ONCE per 30 s tick (avoids cloning ~700 B WebTelemetry twice).
                    let tel = get_tel();
                    let cur_env = if tel.env.connected {
                        (tel.env.sensor, tel.env.has_tvoc, tel.env.has_lux, tel.env.has_power)
                    } else {
                        (crate::env::SensorKind::None, false, false, false)
                    };
                    if (cur_env.0 != crate::env::SensorKind::None || cur_env.1 || cur_env.2 || cur_env.3)
                        && cur_env != published_env
                    {
                        if !publish_ha_env_entities(
                            &mut tx_io,
                            host_name,
                            base_topic,
                            ip_buf.as_str(),
                            cur_env.0,
                            cur_env.1,
                            cur_env.2,
                            cur_env.3,
                            &mut topic_buf,
                            &mut payload_buf,
                        )
                        .await
                        {
                            break 'mqtt;
                        }
                        published_env = cur_env;
                    }
                    topic_buf.clear();
                    let _ = write!(topic_buf, "{}/state", base_topic);
                    let fmt_ok = {
                        payload_buf.clear();
                        let mut ok = write!(
                            payload_buf,
                            "{{\"rate_khs\":{:.1},\"shares_ok\":{},\"shares_rej\":{},\"shares_stale\":{},\"best_diff\":{:.3},\"blocks_found\":{},\"pool_ping_ms\":{},\"pool_luck_pct\":{},\"block_height\":{},\"temp_c\":{:.1},\"thermal_throttle\":{},\"wifi_rssi\":{},\"uptime_s\":{},\"jobs\":{},\"pool\":{},\"using_backup\":{},\"screen_on\":{},\"night_dim\":{},\"night_clock\":{},\"auto_brightness\":{},\"mining_enabled\":{},\"brightness\":{}",
                            tel.total_khs,
                            tel.shares_ok,
                            tel.shares_rej,
                            tel.shares_stale,
                            tel.best_diff,
                            tel.blocks_found,
                            tel.pool_ping_ms,
                            tel.pool_luck_pct,
                            tel.block_height,
                            tel.temp_c,
                            tel.thermal_throttle,
                            tel.wifi_rssi,
                            tel.uptime_secs,
                            tel.jobs_recv,
                            tel.pool_connected,
                            tel.using_backup,
                            tel.screen_on,
                            tel.night_dim_cfg,
                            tel.night_clock_cfg,
                            tel.auto_brightness,
                            tel.mining_enabled,
                            tel.brightness
                        )
                        .is_ok();
                        if ok && tel.env.connected {
                            if tel.env.sensor.has_temp() {
                                ok = write!(payload_buf, ",\"env_temp_c\":{:.2}", tel.env.temp_c).is_ok();
                            }
                            if ok && tel.env.sensor.has_pressure() {
                                ok = write!(
                                    payload_buf,
                                    ",\"env_pressure_hpa\":{:.2},\"env_altitude_m\":{:.1}",
                                    tel.env.pressure_hpa, tel.env.altitude_m
                                )
                                .is_ok();
                            }
                            if ok && tel.env.sensor.has_humidity() {
                                let comf = crate::env::comfort_desc(
                                    tel.env.temp_c,
                                    tel.env.humidity_pct,
                                    tel.env.dew_point_c,
                                );
                                ok = write!(
                                    payload_buf,
                                    ",\"env_humidity\":{:.1},\"env_abs_hum\":{:.1},\"env_comfort\":\"{}\"",
                                    tel.env.humidity_pct, tel.env.abs_humidity_gm3, comf
                                )
                                .is_ok();
                            }
                            if ok && tel.env.sensor.has_gas() {
                                ok = write!(
                                    payload_buf,
                                    ",\"env_gas_kohm\":{:.1},\"env_iaq\":{}",
                                    tel.env.gas_kohm, tel.env.iaq_score
                                )
                                .is_ok();
                            }
                            if ok && tel.env.has_co2_reading() {
                                ok = write!(payload_buf, ",\"env_co2_ppm\":{}", tel.env.co2_ppm).is_ok();
                            }
                            if ok && tel.env.has_tvoc {
                                ok = write!(payload_buf, ",\"env_tvoc_ppb\":{}", tel.env.tvoc_ppb).is_ok();
                            }
                            if ok && tel.env.has_lux {
                                ok = write!(payload_buf, ",\"env_lux\":{:.1}", tel.env.lux).is_ok();
                            }
                            if ok && tel.env.has_power {
                                let eff = if tel.env.power_w > 0.05 {
                                    tel.rate_1m_khs / tel.env.power_w
                                } else {
                                    0.0
                                };
                                ok = write!(
                                    payload_buf,
                                    ",\"pwr_v\":{:.2},\"pwr_min_v\":{:.2},\"pwr_ma\":{:.1},\"pwr_w\":{:.2},\"pwr_mwh\":{:.1},\"pwr_eff\":{:.1}",
                                    tel.env.bus_v,
                                    tel.env.min_bus_v,
                                    tel.env.current_ma,
                                    tel.env.power_w,
                                    tel.env.daily_mwh,
                                    eff
                                )
                                .is_ok();
                            }
                        }
                        ok && payload_buf.push('}').is_ok()
                    };
                    if !fmt_ok {
                        warn!("MQTT state payload overflow (> {} B)", payload_buf.capacity());
                    } else if !stream_publish(&mut tx_io, &topic_buf, payload_buf.as_bytes(), false).await {
                        break 'mqtt;
                    }
                }

                if last_ping.elapsed() >= Duration::from_secs(25) {
                    last_ping = Instant::now();
                    if tx_io.write_and_flush(&[0xC0, 0x00]).await.is_err() {
                        break 'mqtt;
                    }
                }

                while let Ok(item) = MQTT_EVENT_QUEUE.try_receive() {
                    let (ev, detail) = *item;
                    if !publish_mqtt_event(
                        &mut tx_io,
                        base_topic,
                        &ev,
                        &detail,
                        &mut topic_buf,
                        &mut payload_buf,
                    )
                    .await
                    {
                        break 'mqtt;
                    }
                }

                let rem = |limit: Duration, elapsed: Duration| {
                    limit.checked_sub(elapsed).unwrap_or(Duration::from_secs(0))
                };
                let next_pub_in = last_pub
                    .map_or(Duration::from_secs(0), |t| rem(Duration::from_secs(30), t.elapsed()));
                let next_ping_in = rem(Duration::from_secs(25), last_ping.elapsed());
                let wait_for = next_pub_in
                    .min(next_ping_in)
                    .min(Duration::from_secs(2))
                    .max(Duration::from_millis(50));

                let ota_wait = async {
                    if use_tls {
                        ota_pause_sig.wait().await;
                    } else {
                        core::future::pending::<()>().await;
                    }
                };
                match embassy_futures::select::select(
                    embassy_futures::select::select4(
                        MQTT_GOODBYE_SIG.wait(),
                        MQTT_EVENT_QUEUE.receive(),
                        ota_wait,
                        Timer::after(wait_for),
                    ),
                    &mut read_fut,
                )
                .await
                {
                    embassy_futures::select::Either::First(
                        embassy_futures::select::Either4::First(()),
                    ) => {
                        topic_buf.clear();
                        let _ = write!(topic_buf, "{}/status", base_topic);
                        let _ = embassy_time::with_timeout(Duration::from_millis(500), async {
                            let _ = stream_publish(&mut tx_io, &topic_buf, b"offline", true).await;
                            let _ = tx_io.write_and_flush(&[0xE0, 0x00]).await;
                        })
                        .await;
                        break 'mqtt;
                    }
                    embassy_futures::select::Either::First(
                        embassy_futures::select::Either4::Second(item),
                    ) => {
                        let (ev, detail) = *item;
                        if !publish_mqtt_event(
                            &mut tx_io,
                            base_topic,
                            &ev,
                            &detail,
                            &mut topic_buf,
                            &mut payload_buf,
                        )
                        .await
                        {
                            break 'mqtt;
                        }
                    }
                    embassy_futures::select::Either::First(
                        embassy_futures::select::Either4::Third(()),
                    )
                    | embassy_futures::select::Either::First(
                        embassy_futures::select::Either4::Fourth(()),
                    ) => {}
                    embassy_futures::select::Either::Second(res) => break res,
                }
            }
        };

        match read_res {
            Ok(0) | Err(_) => break 'mqtt,
            Ok(mut n) => {
                last_rx = Instant::now();
                let mut src_off = 0usize;
                while n > 0 {
                    if drain_rem > 0 {
                        let skip = drain_rem.min(n);
                        drain_rem -= skip;
                        src_off += skip;
                        n -= skip;
                        if n == 0 {
                            break;
                        }
                    }
                    let space = rx_stream.len().saturating_sub(rx_len);
                    let take = n.min(space);
                    if take == 0 {
                        break;
                    }
                    rx_stream[rx_len..rx_len + take]
                        .copy_from_slice(&read_chunk[src_off..src_off + take]);
                    rx_len += take;
                    src_off += take;
                    n -= take;

                    let mut off = 0usize;
                    let mut protocol_err = false;
                    let mut ha_birth = false;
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
                            let avail = rx_len - off;
                            drain_rem = pkt_total - avail;
                            off = rx_len;
                            break;
                        }
                        if off + pkt_total > rx_len {
                            break;
                        }
                        let body = &rx_stream[off + hdr_bytes..off + hdr_bytes + rem_len];
                        if hdr == 0x62 && body.len() == 2 {
                            let comp = [0x70, 0x02, body[0], body[1]];
                            let _ = tx_io.write_and_flush(&comp).await;
                        } else if (hdr & 0xF0) == 0x30 && body.len() >= 2 {
                            let tlen = u16::from_be_bytes([body[0], body[1]]) as usize;
                            let qos = (hdr >> 1) & 0x03;
                            let pid_bytes = if qos > 0 { 2 } else { 0 };
                            if qos == 1 && 2 + tlen + 2 <= body.len() {
                                let ack = [0x40, 0x02, body[2 + tlen], body[3 + tlen]];
                                let _ = tx_io.write_and_flush(&ack).await;
                            } else if qos == 2 && 2 + tlen + 2 <= body.len() {
                                let rec = [0x50, 0x02, body[2 + tlen], body[3 + tlen]];
                                let _ = tx_io.write_and_flush(&rec).await;
                            }
                            if 2 + tlen + pid_bytes <= body.len() {
                                let retained = (hdr & 0x01) != 0;
                                let pub_topic = core::str::from_utf8(&body[2..2 + tlen]).unwrap_or("");
                                let payload = &body[2 + tlen + pid_bytes..];
                                if let Ok(text) = core::str::from_utf8(payload) {
                                    let cmd = text.trim_ascii();
                                    if pub_topic == "homeassistant/status" {
                                        if !retained && cmd.eq_ignore_ascii_case("online") {
                                            ha_birth = true;
                                        }
                                    } else if !retained && pub_topic.strip_prefix(base_topic) == Some("/cmd") {
                                        if cmd.eq_ignore_ascii_case("identify") {
                                            on_cmd(MqttCmd::Identify);
                                        } else if cmd.eq_ignore_ascii_case("screen_off") {
                                            on_cmd(MqttCmd::ScreenOff);
                                        } else if cmd.eq_ignore_ascii_case("screen_on") {
                                            on_cmd(MqttCmd::ScreenOn);
                                        } else if cmd.eq_ignore_ascii_case("reboot") {
                                            on_cmd(MqttCmd::Reboot);
                                        } else if let Some(val) =
                                            crate::strip_prefix_ascii_case(cmd, "night_dim:")
                                            && let Some(b) = crate::parse_bool_flag(val)
                                        {
                                            on_cmd(MqttCmd::NightDim(b));
                                        } else if let Some(val) =
                                            crate::strip_prefix_ascii_case(cmd, "night_clock:")
                                            && let Some(b) = crate::parse_bool_flag(val)
                                        {
                                            on_cmd(MqttCmd::NightClock(b));
                                        } else if cmd.eq_ignore_ascii_case("pool:primary") {
                                            on_cmd(MqttCmd::PoolPrimary);
                                        } else if cmd.eq_ignore_ascii_case("pool:backup") {
                                            on_cmd(MqttCmd::PoolBackup);
                                        } else if let Some(val) =
                                            crate::strip_prefix_ascii_case(cmd, "auto_brightness:")
                                            && let Some(b) = crate::parse_bool_flag(val)
                                        {
                                            on_cmd(MqttCmd::AutoBrightness(b));
                                        } else if let Some(val) =
                                            crate::strip_prefix_ascii_case(cmd, "mining:")
                                            && let Some(b) = crate::parse_bool_flag(val)
                                        {
                                            on_cmd(MqttCmd::Mining(b));
                                        } else if let Some(val) =
                                            crate::strip_prefix_ascii_case(cmd, "brightness:")
                                            && let Ok(b) = val.trim_ascii().parse::<u8>()
                                        {
                                            on_cmd(MqttCmd::Brightness(b.clamp(1, 100)));
                                        }
                                    }
                                }
                            }
                        }
                        off += pkt_total;
                    }
                    if protocol_err {
                        break 'mqtt;
                    }
                    if off > 0 {
                        rx_stream.copy_within(off..rx_len, 0);
                        rx_len -= off;
                    }
                    if ha_birth {
                        info!("MQTT: Home Assistant online — republishing discovery");
                        if !publish_ha_entities(
                            &mut tx_io,
                            host_name,
                            base_topic,
                            ip_buf.as_str(),
                            HA_ENTITIES,
                            &mut topic_buf,
                            &mut payload_buf,
                        )
                        .await
                        {
                            break 'mqtt;
                        }
                        published_env = (crate::env::SensorKind::None, false, false, false);
                        last_pub = None;
                    }
                }
            }
        }
    }
    true
}
