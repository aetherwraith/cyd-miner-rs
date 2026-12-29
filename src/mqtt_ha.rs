//! Home Assistant MQTT Auto-Discovery entity tables & batched publisher for `cyd-miner-rs`.

use crate::https::TransportTx;
use core::fmt::Write;
use heapless::String;
use log::warn;

pub(crate) type HaEntity = (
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
pub(crate) const HA_ENTITIES: &[HaEntity] = &[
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
    ("switch", "eco_mode", "Eco Mode (HW-Only)", "{{ 'ON' if value_json.eco_mode else 'OFF' }}", "", "", "", ",\"cmd_t\":\"~/cmd\",\"pl_on\":\"eco:true\",\"pl_off\":\"eco:false\",\"stat_on\":\"ON\",\"stat_off\":\"OFF\""),
    ("switch", "backup_pool", "Backup Pool", "{{ 'ON' if value_json.using_backup else 'OFF' }}", "", "", "", ",\"cmd_t\":\"~/cmd\",\"pl_on\":\"pool:backup\",\"pl_off\":\"pool:primary\",\"stat_on\":\"ON\",\"stat_off\":\"OFF\""),
    ("select", "tab", "Display Tab", "{{ value_json.active_tab }}", "", "", "", ",\"cmd_t\":\"~/cmd\",\"cmd_tpl\":\"tab:{{ value }}\",\"ops\":[\"Dash\",\"Bench\",\"Info\",\"Env\"]"),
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
    ("sensor", "pwr_wh", "Daily Energy", "{{ value_json.pwr_wh | default(none) }}", "Wh", "energy", "total_increasing", ""),
    ("sensor", "pwr_eff", "Mining Efficiency", "{{ value_json.pwr_eff | default(none) }}", "kH/s/W", "", "measurement", ""),
];

#[allow(clippy::too_many_arguments)]
pub(crate) async fn publish_ha_env_entities<'t, 's: 't, 'a: 's>(
    tx: &mut TransportTx<'t, 's, 'a>,
    dev_id: &str,
    mac_id: &str,
    node_name: &str,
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
        && !publish_ha_entities(tx, dev_id, mac_id, node_name, base_topic, ip_str, HA_ENV_TEMP_ENTITIES, topic_buf, payload_buf).await
    {
        return false;
    }
    if kind.has_pressure()
        && !publish_ha_entities(tx, dev_id, mac_id, node_name, base_topic, ip_str, HA_ENV_PRESS_ENTITIES, topic_buf, payload_buf).await
    {
        return false;
    }
    if kind.has_humidity()
        && !publish_ha_entities(tx, dev_id, mac_id, node_name, base_topic, ip_str, HA_ENV_HUM_ENTITIES, topic_buf, payload_buf).await
    {
        return false;
    }
    if kind.has_gas()
        && !publish_ha_entities(tx, dev_id, mac_id, node_name, base_topic, ip_str, HA_ENV_GAS_ENTITIES, topic_buf, payload_buf).await
    {
        return false;
    }
    if (kind.has_co2() || has_tvoc)
        && !publish_ha_entities(tx, dev_id, mac_id, node_name, base_topic, ip_str, HA_ENV_CO2_ENTITIES, topic_buf, payload_buf).await
    {
        return false;
    }
    if has_tvoc
        && !publish_ha_entities(tx, dev_id, mac_id, node_name, base_topic, ip_str, HA_ENV_TVOC_ENTITIES, topic_buf, payload_buf).await
    {
        return false;
    }
    if has_lux
        && !publish_ha_entities(tx, dev_id, mac_id, node_name, base_topic, ip_str, HA_ENV_LUX_ENTITIES, topic_buf, payload_buf).await
    {
        return false;
    }
    if has_power
        && !publish_ha_entities(tx, dev_id, mac_id, node_name, base_topic, ip_str, HA_ENV_PWR_ENTITIES, topic_buf, payload_buf).await
    {
        return false;
    }
    true
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn publish_ha_entities<'t, 's: 't, 'a: 's>(
    tx: &mut TransportTx<'t, 's, 'a>,
    dev_id: &str,
    mac_id: &str,
    node_name: &str,
    base_topic: &str,
    ip_str: &str,
    entities: &[HaEntity],
    topic_buf: &mut String<80>,
    payload_buf: &mut String<768>,
) -> bool {
    for (idx, &(comp, key, label, tmpl, unit, dev_cls, st_cls, extra)) in entities.iter().enumerate() {
        topic_buf.clear();
        if write!(topic_buf, "homeassistant/{}/{}/{}/config", comp, dev_id, key).is_err() {
            warn!("MQTT HA topic overflow for {}", key);
            continue;
        }
        payload_buf.clear();
        let mut uid: String<64> = String::new();
        let mut ok = write!(uid, "{}_{}", dev_id, key).is_ok();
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
        ok = ok && crate::write_json_str(payload_buf, dev_id).is_ok();
        ok = ok && write!(payload_buf, "],\"name\":").is_ok();
        ok = ok && crate::write_json_str(payload_buf, node_name).is_ok();
        if ok && mac_id.len() == 12 {
            ok = write!(
                payload_buf,
                ",\"cns\":[[\"mac\",\"{}:{}:{}:{}:{}:{}\"]]",
                &mac_id[0..2],
                &mac_id[2..4],
                &mac_id[4..6],
                &mac_id[6..8],
                &mac_id[8..10],
                &mac_id[10..12]
            )
            .is_ok();
        }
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
        // Coalesce 2 discovery packets per TLS flush (fits inside 1024 B TLS TX record; halves AEAD/Wi-Fi TX bursts).
        let flush_now = idx % 2 == 1 || idx + 1 == entities.len();
        if !crate::mqtt::stream_publish_opt(tx, topic_buf, payload_buf.as_bytes(), true, flush_now).await {
            return false;
        }
        if idx % 4 == 3 {
            embassy_futures::yield_now().await;
        }
    }
    true
}
