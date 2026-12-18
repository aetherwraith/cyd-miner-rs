//! Lightweight `no_std` async HTTP/1.1 server for `cyd-miner-rs`.
//!
//! Provides:
//! - `GET /`            Dark-mode single-page dashboard & settings UI
//! - `GET /probe`       Lightweight fleet discovery JSON
//! - `GET /api/status`  Full live telemetry JSON
//! - `GET /api/config`  Masked config JSON
//! - `POST /api/config` Live config update + flash persistence
//! - `POST /api/identify` 10s RGB LED strobe + screen wake

use crate::config::MinerConfig;
use crate::ota::stream_ota_upload;
use core::fmt::Write;
use embassy_net::Stack;
use embassy_net::tcp::TcpSocket;
use embassy_time::{Duration, Timer};
use embedded_io_async::Write as AsyncWrite;
use esp_hal::Blocking;
use esp_hal::flash::Flash;
use heapless::String;
use serde::Deserialize;

#[derive(Clone, Default)]
pub struct WebTelemetry {
    pub worker: String<24>,
    pub ip_str: String<16>,
    pub pool_host: String<40>,
    pub pool_port: u16,
    pub wifi_connected: bool,
    pub pool_connected: bool,
    pub using_backup: bool,
    pub total_khs: f32,
    pub hw_khs: f32,
    pub sw_khs: f32,
    pub shares_ok: u32,
    pub shares_rej: u32,
    pub session_best: f64,
    pub best_diff: f64,
    pub pool_diff: f64,
    pub pool_ping_ms: u32,
    pub jobs_recv: u32,
    pub uptime_secs: u32,
    pub brightness: u8,
    pub screen_on: bool,
    pub block_height: u32,
    pub fast_fee_sat: u16,
    pub btc_price: u32,
    pub has_dual_ota: bool,
    pub ota_slot: &'static str,
}

#[derive(Deserialize, Default)]
pub struct ConfigPatch<'a> {
    pub ssid: Option<&'a str>,
    pub wifi_pw: Option<&'a str>,
    pub pool_host: Option<&'a str>,
    pub pool_port: Option<u16>,
    pub wallet: Option<&'a str>,
    pub worker: Option<&'a str>,
    pub backup_pool_host: Option<&'a str>,
    pub backup_pool_port: Option<u16>,
    pub tz_offset_mins: Option<i16>,
    pub screen_timeout_mins: Option<u8>,
    pub led_enabled: Option<bool>,
    pub mqtt_host: Option<&'a str>,
    pub mqtt_port: Option<u16>,
    pub mqtt_topic: Option<&'a str>,
    pub currency: Option<&'a str>,
}

pub enum WebAction {
    UpdateConfig {
        patch_json: String<512>,
    },
    Identify,
    Reboot,
}

const INDEX_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>cyd-miner-rs</title>
<style>
:root{--bg:#05070c;--card:#0c111b;--bd:#1b2434;--rust:#f74c00;--cyan:#38bdf8;--ok:#10b981;--txt:#e2e8f0;--mut:#64748b}
*{box-sizing:border-box;margin:0;padding:0;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
body{background:var(--bg);color:var(--txt);padding:16px;max-width:780px;margin:0 auto}
header{display:flex;justify-content:space-between;align-items:center;padding:12px 16px;background:var(--card);border:1px solid var(--bd);border-radius:10px;margin-bottom:14px}
.badge{background:var(--rust);color:#000;font-weight:700;padding:4px 10px;border-radius:6px;font-size:13px}
.pill{font-size:12px;padding:3px 8px;border-radius:999px;border:1px solid var(--bd);color:var(--ok)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin-bottom:14px}
.card{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:14px}
.lbl{font-size:11px;color:var(--mut);text-transform:uppercase;margin-bottom:6px}
.val{font-size:22px;font-weight:700;color:var(--txt)}
.hero{color:var(--rust);font-size:28px}
.sub{font-size:12px;color:var(--cyan);margin-top:4px}
form{display:grid;grid-template-columns:1fr 1fr;gap:10px}
label{font-size:11px;color:var(--mut);display:block;margin-bottom:4px}
input{width:100%;background:#060910;border:1px solid var(--bd);color:var(--txt);padding:8px;border-radius:6px;font-size:13px}
.row{grid-column:1/-1;display:flex;gap:10px;margin-top:6px}
button{background:var(--rust);color:#000;border:none;padding:9px 14px;border-radius:6px;font-weight:700;cursor:pointer}
button.sec{background:#182234;color:var(--txt)}
#msg{font-size:12px;color:var(--ok);margin-left:auto;align-self:center}
@media(max-width:560px){form{grid-template-columns:1fr}}
</style>
</head>
<body>
<header>
  <div><span class="badge">CYD-MINER-RS</span> <span id="wk" style="margin-left:8px;font-weight:700">...</span></div>
  <div><span id="st" class="pill">...</span> <span id="up" style="font-size:12px;color:var(--mut);margin-left:8px">0s</span></div>
</header>
<div class="grid">
  <div class="card"><div class="lbl">Hashrate</div><div class="val hero" id="hr">--</div><div class="sub" id="sp">HW -- / SW --</div></div>
  <div class="card"><div class="lbl">Shares</div><div class="val" id="sh">0/0</div><div class="sub" id="pd">diff --</div></div>
  <div class="card"><div class="lbl">Best Diff</div><div class="val" id="sb">0.00</div><div class="sub" id="ab">all 0.00</div></div>
  <div class="card"><div class="lbl">Jobs / IP</div><div class="val" id="jb">#0</div><div class="sub" id="ip">--</div></div>
</div>
<div class="card">
  <div class="lbl" style="margin-bottom:10px">Configuration</div>
  <form id="cfg">
    <div><label>Pool Host</label><input name="pool_host" id="f_ph"></div>
    <div><label>Pool Port</label><input name="pool_port" id="f_pp" type="number"></div>
    <div><label>Wallet</label><input name="wallet" id="f_wl"></div>
    <div><label>Worker</label><input name="worker" id="f_wk"></div>
    <div><label>Backup Host</label><input name="backup_pool_host" id="f_bh"></div>
    <div><label>Backup Port</label><input name="backup_pool_port" id="f_bp" type="number"></div>
    <div><label>Timezone (mins)</label><input name="tz_offset_mins" id="f_tz" type="number"></div>
    <div><label>Screen Timeout (mins)</label><input name="screen_timeout_mins" id="f_to" type="number"></div>
    <div class="row">
      <button type="submit">Save &amp; Apply</button>
      <button type="button" class="sec" onclick="ident()">Identify LED</button>
      <span id="msg"></span>
    </div>
  </form>
</div>
<script>
const $=id=>document.getElementById(id);
async function poll(){
  try{
    const r=await fetch('/api/status');const d=await r.json();
    $('wk').textContent=d.hostname;$('st').textContent=d.pool_connected?(d.using_backup?'BACKUP':'POOL'):'OFFLINE';
    $('up').textContent=d.uptime_s+'s';
    $('hr').textContent=d.rate_khs>=1000?(d.rate_khs/1000).toFixed(2)+' MH/s':d.rate_khs.toFixed(1)+' KH/s';
    $('sp').textContent='HW '+d.hw_khs.toFixed(1)+' / SW '+d.sw_khs.toFixed(1);
    $('sh').textContent=d.shares_ok+'/'+d.shares_rej;
    $('pd').textContent='diff '+Math.round(d.pool_diff)+(d.pool_ping_ms?' ('+d.pool_ping_ms+'ms)':'');
    $('sb').textContent=d.session_best.toFixed(2);$('ab').textContent='all '+d.best_diff.toFixed(2);
    $('jb').textContent='#'+d.jobs;$('ip').textContent=d.ip;
  }catch(e){}
}
async function loadCfg(){
  const r=await fetch('/api/config');const c=await r.json();
  $('f_ph').value=c.pool_host||'';$('f_pp').value=c.pool_port||3351;
  $('f_wl').value=c.wallet||'';$('f_wk').value=c.worker||'';
  $('f_bh').value=c.backup_pool_host||'';$('f_bp').value=c.backup_pool_port||3333;
  $('f_tz').value=c.tz_offset_mins||0;$('f_to').value=c.screen_timeout_mins||0;
}
$('cfg').onsubmit=async e=>{
  e.preventDefault();
  const body={
    pool_host:$('f_ph').value,pool_port:+$('f_pp').value,
    wallet:$('f_wl').value,worker:$('f_wk').value,
    backup_pool_host:$('f_bh').value,backup_pool_port:+$('f_bp').value,
    tz_offset_mins:+$('f_tz').value,screen_timeout_mins:+$('f_to').value
  };
  const r=await fetch('/api/config',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  $('msg').textContent=r.ok?'Saved!':'Error';setTimeout(()=>$('msg').textContent='',2500);
};
async function ident(){await fetch('/api/identify',{method:'POST'});$('msg').textContent='Identifying 10s...';setTimeout(()=>$('msg').textContent='',2500);}
loadCfg();poll();setInterval(poll,2000);
</script>
</body>
</html>"#;

const UPDATE_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>cyd-miner-rs OTA</title>
<style>
body{background:#05070c;color:#e2e8f0;font-family:ui-monospace,monospace;padding:24px;max-width:520px;margin:0 auto}
.card{background:#0c111b;border:1px solid #1b2434;border-radius:10px;padding:18px}
h2{color:#f74c00;margin-bottom:12px}
input{margin:12px 0;width:100%;color:#e2e8f0}
button{background:#f74c00;color:#000;border:none;padding:10px 16px;border-radius:6px;font-weight:700;cursor:pointer}
#st{margin-top:12px;font-size:13px;color:#38bdf8}
</style>
</head>
<body>
<div class="card">
  <h2>CYD-MINER-RS OTA UPDATE</h2>
  <form id="f">
    <input type="file" id="bin" accept=".bin" required>
    <button type="submit">Upload &amp; Flash</button>
  </form>
  <div id="st">Select firmware.bin (ESP32)</div>
  <div style="margin-top:12px"><a href="/" style="color:#64748b">&larr; Back to Dashboard</a></div>
</div>
<script>
document.getElementById('f').onsubmit=async e=>{
  e.preventDefault();
  const file=document.getElementById('bin').files[0];if(!file)return;
  const st=document.getElementById('st');st.textContent='Uploading '+file.size+' bytes...';
  const fd=new FormData();fd.append('update',file,file.name);
  try{
    const r=await fetch('/update',{method:'POST',body:fd});
    const t=await r.text();
    st.textContent=r.ok?'Success! Rebooting...':'Failed: '+t;
  }catch(err){st.textContent='Error: '+err;}
};
</script>
</body>
</html>"#;

pub fn format_probe_json(t: &WebTelemetry, out: &mut String<768>) {
    out.clear();
    let _ = write!(
        out,
        "{{\"version\":\"0.5.0-rs\",\"boardModel\":\"ESP32-2432S028R\",\"hostname\":\"{}\",\"ip\":\"{}\",\"rate_khs\":{:.1},\"shares_ok\":{},\"shares_rej\":{},\"best_diff\":{:.3},\"pool_connected\":{},\"uptime_s\":{},\"hasDualOta\":{}}}",
        t.worker,
        t.ip_str,
        t.total_khs,
        t.shares_ok,
        t.shares_rej,
        t.best_diff,
        t.pool_connected,
        t.uptime_secs,
        t.has_dual_ota
    );
}

pub fn format_status_json(t: &WebTelemetry, out: &mut String<768>) {
    out.clear();
    let _ = write!(
        out,
        "{{\"version\":\"0.5.0-rs\",\"boardModel\":\"ESP32-2432S028R\",\"hostname\":\"{}\",\"ip\":\"{}\",\"uptime_s\":{},\"rate_khs\":{:.1},\"hw_khs\":{:.1},\"sw_khs\":{:.1},\"shares_ok\":{},\"shares_rej\":{},\"session_best\":{:.3},\"best_diff\":{:.3},\"pool_diff\":{:.1},\"pool_ping_ms\":{},\"jobs\":{},\"pool_host\":\"{}\",\"pool_port\":{},\"using_backup\":{},\"wifi_connected\":{},\"pool_connected\":{},\"brightness\":{},\"screen_on\":{},\"block_height\":{},\"fast_fee_sat\":{},\"btc_price\":{}}}",
        t.worker,
        t.ip_str,
        t.uptime_secs,
        t.total_khs,
        t.hw_khs,
        t.sw_khs,
        t.shares_ok,
        t.shares_rej,
        t.session_best,
        t.best_diff,
        t.pool_diff,
        t.pool_ping_ms,
        t.jobs_recv,
        t.pool_host,
        t.pool_port,
        t.using_backup,
        t.wifi_connected,
        t.pool_connected,
        t.brightness,
        t.screen_on,
        t.block_height,
        t.fast_fee_sat,
        t.btc_price
    );
}

pub fn format_config_json(cfg: &MinerConfig, out: &mut String<768>) {
    out.clear();
    let _ = write!(
        out,
        "{{\"ssid\":\"{}\",\"wifi_pw\":\"********\",\"pool_host\":\"{}\",\"pool_port\":{},\"wallet\":\"{}\",\"worker\":\"{}\",\"backup_pool_host\":\"{}\",\"backup_pool_port\":{},\"tz_offset_mins\":{},\"screen_timeout_mins\":{},\"brightness\":{},\"led_enabled\":{}}}",
        cfg.ssid,
        cfg.pool_host,
        cfg.pool_port,
        cfg.wallet,
        cfg.worker,
        cfg.backup_pool_host,
        cfg.backup_pool_port,
        cfg.tz_offset_mins,
        cfg.screen_timeout_mins,
        cfg.brightness,
        cfg.led_enabled
    );
}

pub fn apply_config_patch(cfg: &mut MinerConfig, json: &str) -> Result<bool, ()> {
    let (patch, _) = serde_json_core::from_str::<ConfigPatch>(json).map_err(|_| ())?;
    let mut net_changed = false;

    if let Some(v) = patch.ssid {
        cfg.ssid.clear();
        let _ = cfg.ssid.push_str(v);
        net_changed = true;
    }
    if let Some(v) = patch.wifi_pw {
        if !v.is_empty() && v != "********" {
            cfg.wifi_pw.clear();
            let _ = cfg.wifi_pw.push_str(v);
            net_changed = true;
        }
    }
    if let Some(v) = patch.pool_host {
        cfg.pool_host.clear();
        let _ = cfg.pool_host.push_str(v);
        net_changed = true;
    }
    if let Some(v) = patch.pool_port {
        cfg.pool_port = v;
        net_changed = true;
    }
    if let Some(v) = patch.wallet {
        cfg.wallet.clear();
        let _ = cfg.wallet.push_str(v);
        net_changed = true;
    }
    if let Some(v) = patch.worker {
        cfg.worker.clear();
        let _ = cfg.worker.push_str(v);
        net_changed = true;
    }
    if let Some(v) = patch.backup_pool_host {
        cfg.backup_pool_host.clear();
        let _ = cfg.backup_pool_host.push_str(v);
    }
    if let Some(v) = patch.backup_pool_port {
        cfg.backup_pool_port = v;
    }
    if let Some(v) = patch.tz_offset_mins {
        cfg.tz_offset_mins = v.clamp(-720, 840);
    }
    if let Some(v) = patch.screen_timeout_mins {
        cfg.screen_timeout_mins = v;
    }
    if let Some(v) = patch.led_enabled {
        cfg.led_enabled = v;
    }
    if let Some(v) = patch.mqtt_host {
        cfg.mqtt_host.clear();
        let _ = cfg.mqtt_host.push_str(v);
    }
    if let Some(v) = patch.mqtt_port {
        cfg.mqtt_port = v;
    }
    if let Some(v) = patch.mqtt_topic {
        cfg.mqtt_topic.clear();
        let _ = cfg.mqtt_topic.push_str(v);
    }
    if let Some(v) = patch.currency {
        cfg.currency.clear();
        let _ = cfg.currency.push_str(v);
    }

    Ok(net_changed)
}

async fn write_http_response(
    sock: &mut TcpSocket<'_>,
    status: &str,
    content_type: &str,
    body: &[u8],
) {
    let mut hdr: String<256> = String::new();
    let _ = write!(
        hdr,
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n",
        status,
        content_type,
        body.len()
    );
    let _ = sock.write_all(hdr.as_bytes()).await;
    let _ = sock.write_all(body).await;
    let _ = sock.flush().await;
}

pub async fn run_http_server<F, G, H>(
    stack: Stack<'static>,
    get_state: F,
    mut on_action: G,
    mut on_ota: H,
) -> !
where
    F: Fn() -> (WebTelemetry, MinerConfig),
    G: FnMut(WebAction),
    H: AsyncFnMut(&mut TcpSocket<'_>, &[u8], usize, Option<&str>) -> Result<usize, &'static str>,
{
    let mut rx_buf = [0u8; 4096];
    let mut tx_buf = [0u8; 2048];
    let mut req_buf = [0u8; 1536];
    let mut json_buf: String<768> = String::new();

    loop {
        if !stack.is_link_up() {
            Timer::after(Duration::from_millis(500)).await;
            continue;
        }
        stack.wait_config_up().await;

        let mut sock = TcpSocket::new(stack, &mut rx_buf, &mut tx_buf);
        sock.set_timeout(Some(Duration::from_secs(5)));

        if sock.accept(80).await.is_err() {
            Timer::after(Duration::from_millis(50)).await;
            continue;
        }

        let mut total = 0usize;
        while total < req_buf.len() {
            match embassy_time::with_timeout(
                Duration::from_millis(300),
                sock.read(&mut req_buf[total..]),
            )
            .await
            {
                Ok(Ok(0)) | Ok(Err(_)) => break,
                Ok(Ok(n)) => {
                    total += n;
                    if let Some(hdr_end) = find_header_end(&req_buf[..total]) {
                        let first = core::str::from_utf8(&req_buf[..hdr_end]).unwrap_or("");
                        if first.starts_with("POST /update") {
                            break;
                        }
                        let cl = parse_content_length(&req_buf[..hdr_end]);
                        if total >= hdr_end + cl {
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }

        if total > 0 {
            let hdr_end_pos = find_header_end(&req_buf[..total]).unwrap_or(total);
            let req_str = core::str::from_utf8(&req_buf[..hdr_end_pos]).unwrap_or("");
            let first_line = req_str.lines().next().unwrap_or("");
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let path = parts.next().unwrap_or("/");

            match (method, path) {
                ("GET", "/") => {
                    write_http_response(
                        &mut sock,
                        "200 OK",
                        "text/html; charset=utf-8",
                        INDEX_HTML.as_bytes(),
                    )
                    .await;
                }
                ("GET", "/probe") => {
                    let (tel, _) = get_state();
                    format_probe_json(&tel, &mut json_buf);
                    write_http_response(
                        &mut sock,
                        "200 OK",
                        "application/json",
                        json_buf.as_bytes(),
                    )
                    .await;
                }
                ("GET", "/api/status") | ("GET", "/status") => {
                    let (tel, _) = get_state();
                    format_status_json(&tel, &mut json_buf);
                    write_http_response(
                        &mut sock,
                        "200 OK",
                        "application/json",
                        json_buf.as_bytes(),
                    )
                    .await;
                }
                ("GET", "/api/config") => {
                    let (_, cfg) = get_state();
                    format_config_json(&cfg, &mut json_buf);
                    write_http_response(
                        &mut sock,
                        "200 OK",
                        "application/json",
                        json_buf.as_bytes(),
                    )
                    .await;
                }
                ("POST", "/api/config") => {
                    if let Some(hdr_end) = find_header_end(&req_buf[..total]) {
                        let body = core::str::from_utf8(&req_buf[hdr_end..total]).unwrap_or("");
                        let mut p: String<512> = String::new();
                        if p.push_str(body).is_ok() {
                            on_action(WebAction::UpdateConfig { patch_json: p });
                            write_http_response(
                                &mut sock,
                                "200 OK",
                                "application/json",
                                b"{\"ok\":true}",
                            )
                            .await;
                        } else {
                            write_http_response(
                                &mut sock,
                                "400 Bad Request",
                                "application/json",
                                b"{\"error\":\"body too large\"}",
                            )
                            .await;
                        }
                    } else {
                        write_http_response(
                            &mut sock,
                            "400 Bad Request",
                            "application/json",
                            b"{\"error\":\"missing body\"}",
                        )
                        .await;
                    }
                }
                ("GET", "/update") => {
                    write_http_response(
                        &mut sock,
                        "200 OK",
                        "text/html; charset=utf-8",
                        UPDATE_HTML.as_bytes(),
                    )
                    .await;
                }
                ("GET", "/api/system/update") => {
                    let (tel, _) = get_state();
                    json_buf.clear();
                    let _ = write!(
                        json_buf,
                        "{{\"boardModel\":\"ESP32-2432S028R\",\"hasDualOta\":{},\"version\":\"0.5.0-rs\",\"slot\":\"{}\"}}",
                        tel.has_dual_ota, tel.ota_slot
                    );
                    write_http_response(
                        &mut sock,
                        "200 OK",
                        "application/json",
                        json_buf.as_bytes(),
                    )
                    .await;
                }
                ("POST", "/update") => {
                    if let Some(hdr_end) = find_header_end(&req_buf[..total]) {
                        let cl = parse_content_length(&req_buf[..hdr_end]);
                        let mut b_buf: String<80> = String::new();
                        if let Some(b) = parse_boundary(&req_buf[..hdr_end]) {
                            let _ = b_buf.push_str(b);
                        }
                        let b_opt = if b_buf.is_empty() { None } else { Some(b_buf.as_str()) };
                        match on_ota(&mut sock, &req_buf[hdr_end..total], cl, b_opt).await {
                            Ok(written) => {
                                json_buf.clear();
                                let _ = write!(json_buf, "{{\"ok\":true,\"written\":{}}}", written);
                                write_http_response(
                                    &mut sock,
                                    "200 OK",
                                    "application/json",
                                    json_buf.as_bytes(),
                                )
                                .await;
                                sock.close();
                                Timer::after(Duration::from_millis(300)).await;
                                on_action(WebAction::Reboot);
                            }
                            Err(msg) => {
                                json_buf.clear();
                                let _ = write!(json_buf, "{{\"ok\":false,\"error\":\"{}\"}}", msg);
                                write_http_response(
                                    &mut sock,
                                    "500 Internal Server Error",
                                    "application/json",
                                    json_buf.as_bytes(),
                                )
                                .await;
                            }
                        }
                    } else {
                        write_http_response(
                            &mut sock,
                            "400 Bad Request",
                            "application/json",
                            b"{\"error\":\"missing headers\"}",
                        )
                        .await;
                    }
                }
                ("POST", "/api/identify") => {
                    on_action(WebAction::Identify);
                    write_http_response(
                        &mut sock,
                        "200 OK",
                        "application/json",
                        b"{\"ok\":true,\"identifying\":true}",
                    )
                    .await;
                }
                ("OPTIONS", _) => {
                    write_http_response(&mut sock, "204 No Content", "text/plain", b"").await;
                }
                _ => {
                    write_http_response(
                        &mut sock,
                        "404 Not Found",
                        "application/json",
                        b"{\"error\":\"not found\"}",
                    )
                    .await;
                }
            }
        }

        sock.close();
        Timer::after(Duration::from_millis(10)).await;
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
}

fn parse_content_length(hdr_bytes: &[u8]) -> usize {
    let s = core::str::from_utf8(hdr_bytes).unwrap_or("");
    for line in s.lines() {
        if line.len() > 15 && line[..15].eq_ignore_ascii_case("content-length:") {
            if let Ok(n) = line[15..].trim().parse::<usize>() {
                return n;
            }
        }
    }
    0
}

fn parse_boundary(hdr_bytes: &[u8]) -> Option<&str> {
    let s = core::str::from_utf8(hdr_bytes).ok()?;
    for line in s.lines() {
        if line.len() > 13 && line[..13].eq_ignore_ascii_case("content-type:") {
            if let Some(idx) = line.find("boundary=") {
                let b = line[idx + 9..].trim().trim_matches('"');
                if !b.is_empty() {
                    return Some(b);
                }
            }
        }
    }
    None
}

/// Helper used by `main.rs` to run `stream_ota_upload` with `Flash`.
pub async fn run_ota_with_flash(
    sock: &mut TcpSocket<'_>,
    flash: &mut Flash<'_, Blocking>,
    initial_body: &[u8],
    content_length: usize,
    boundary: Option<&str>,
) -> Result<usize, &'static str> {
    stream_ota_upload(sock, flash, initial_body, content_length, boundary).await
}
