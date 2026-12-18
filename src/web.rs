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
    pub accent_rgb: u32,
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
    pub accent_rgb: Option<u32>,
    pub auto_brightness: Option<bool>,
}

pub enum WebAction {
    UpdateConfig {
        patch_json: String<512>,
    },
    Identify,
    Reboot,
}

const INDEX_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark">
<title>cyd-miner-rs</title>
<style>
:root{
  --bg:#090c10;--card:rgba(18,24,38,.78);--card-hi:rgba(26,35,54,.88);
  --bd:rgba(255,255,255,.08);--glow:rgba(0,242,254,.24);
  --cyan:#00f2fe;--blue:#4facfe;--gold:#f5af19;--ok:#00e676;--warn:#ff9900;--err:#ff1744;
  --txt:#f0f4f8;--mut:#8a99ad;--dim:#5c6b7e;
  --sans:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
  --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
}
*{box-sizing:border-box;margin:0;padding:0}
body{
  background:radial-gradient(900px 420px at 12% -8%,color-mix(in srgb,var(--cyan) 10%,transparent),transparent 60%),
             radial-gradient(700px 380px at 92% 0%,rgba(79,172,254,.08),transparent 55%),var(--bg);
  color:var(--txt);font-family:var(--sans);padding:18px;max-width:920px;margin:0 auto;min-block-size:100dvh;
}
header{
  display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;
  padding:14px 18px;background:var(--card);backdrop-filter:blur(14px);
  border:1px solid var(--bd);border-radius:14px;margin-bottom:16px;
  box-shadow:0 10px 30px rgba(0,0,0,.45);
}
.brand{display:flex;align-items:center;gap:10px;min-inline-size:0}
.badge{
  background:linear-gradient(135deg,var(--cyan),var(--blue));color:#041018;
  font-weight:800;padding:4px 10px;border-radius:7px;font-size:12px;letter-spacing:.04em;
}
#wk{font-weight:700;font-size:16px;letter-spacing:-.01em}
.hdr-r{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.pill{
  display:inline-flex;align-items:center;gap:6px;font-size:12px;font-weight:600;
  padding:4px 10px;border-radius:999px;border:1px solid var(--bd);
  background:rgba(0,230,118,.08);color:var(--ok);
}
.pill.off{background:rgba(255,23,68,.08);color:var(--err)}
.pill.bk{background:rgba(255,153,0,.10);color:var(--warn)}
.dot{width:7px;height:7px;border-radius:50%;background:currentColor;box-shadow:0 0 8px currentColor}
.meta{font-family:var(--mono);font-size:12px;color:var(--mut);font-variant-numeric:tabular-nums}
.nav-btn{
  text-decoration:none;font-size:12px;font-weight:600;color:var(--txt);
  padding:5px 11px;border-radius:8px;border:1px solid var(--bd);background:rgba(255,255,255,.03);
  transition:border-color .15s,background .15s;
}
.nav-btn:hover{border-color:var(--glow);background:var(--card-hi)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin-bottom:16px}
.card{
  position:relative;overflow:hidden;background:var(--card);backdrop-filter:blur(14px);
  border:1px solid var(--bd);border-radius:14px;padding:16px;min-inline-size:0;
  box-shadow:0 10px 28px rgba(0,0,0,.40);
}
.card::before{content:"";position:absolute;inset-block-start:0;inset-inline:0;height:2px;background:var(--accent,var(--cyan));opacity:.85}
.card.ok{--accent:var(--ok)}.card.gold{--accent:var(--gold)}.card.blue{--accent:var(--blue)}
.lbl{font-size:11px;font-weight:600;color:var(--mut);text-transform:uppercase;letter-spacing:.07em;margin-bottom:8px}
.val{font-family:var(--mono);font-size:24px;font-weight:700;color:var(--txt);font-variant-numeric:tabular-nums;line-height:1.15}
.hero{
  font-size:28px;background:linear-gradient(90deg,var(--cyan),var(--blue));
  -webkit-background-clip:text;background-clip:text;color:transparent;
}
.sub{font-family:var(--mono);font-size:12px;color:var(--mut);margin-top:6px;font-variant-numeric:tabular-nums}
.spark{width:100%;height:34px;display:block;margin-top:10px}
.cfg-card::before{background:linear-gradient(90deg,var(--cyan),var(--blue))}
form{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px}
label{font-size:11px;font-weight:600;color:var(--mut);display:block;margin-bottom:5px;letter-spacing:.03em}
input{
  width:100%;background:rgba(6,9,16,.85);border:1px solid var(--bd);color:var(--txt);
  padding:9px 11px;border-radius:8px;font-family:var(--mono);font-size:13px;outline:none;
  transition:border-color .15s,box-shadow .15s;
}
input:focus-visible{border-color:var(--cyan);box-shadow:0 0 0 3px color-mix(in srgb,var(--cyan) 16%,transparent)}
input[type=color]{padding:3px 6px;height:38px;cursor:pointer}
.row{grid-column:1/-1;display:flex;flex-wrap:wrap;align-items:center;gap:10px;margin-top:4px}
button{
  background:linear-gradient(135deg,var(--cyan),var(--blue));color:#041018;
  border:none;padding:9px 16px;border-radius:8px;font-weight:700;font-size:13px;cursor:pointer;
}
button.sec{background:rgba(255,255,255,.06);color:var(--txt);border:1px solid var(--bd)}
button.sec:hover{border-color:var(--glow);background:rgba(255,255,255,.10)}
#msg{font-size:12px;color:var(--ok);margin-inline-start:auto;font-weight:600}
</style>
</head>
<body>
<header>
  <div class="brand"><span class="badge">CYD-MINER-RS</span><span id="wk">...</span></div>
  <div class="hdr-r">
    <span id="st" class="pill"><span class="dot"></span><span id="st_t">...</span></span>
    <span id="up" class="meta">0s</span>
    <a class="nav-btn" href="/update">OTA Update</a>
  </div>
</header>
<div class="grid">
  <div class="card">
    <div class="lbl">Hashrate</div>
    <div class="val hero" id="hr">--</div>
    <div class="sub" id="sp">HW -- / SW --</div>
    <svg class="spark" id="spk" viewBox="0 0 240 34" preserveAspectRatio="none"></svg>
  </div>
  <div class="card ok"><div class="lbl">Shares</div><div class="val" id="sh">0/0</div><div class="sub" id="pd">diff --</div></div>
  <div class="card gold"><div class="lbl">Best Difficulty</div><div class="val" id="sb">0.00</div><div class="sub" id="ab">all 0.00</div></div>
  <div class="card blue"><div class="lbl">Jobs &amp; Network</div><div class="val" id="jb">#0</div><div class="sub" id="ip">--</div></div>
</div>
<div class="card cfg-card">
  <div class="lbl" style="margin-bottom:12px">Miner Configuration</div>
  <form id="cfg">
    <div><label for="f_ph">Pool Host</label><input name="pool_host" id="f_ph"></div>
    <div><label for="f_pp">Pool Port</label><input name="pool_port" id="f_pp" type="number"></div>
    <div><label for="f_wl">Wallet</label><input name="wallet" id="f_wl"></div>
    <div><label for="f_wk">Worker</label><input name="worker" id="f_wk"></div>
    <div><label for="f_bh">Backup Host</label><input name="backup_pool_host" id="f_bh"></div>
    <div><label for="f_bp">Backup Port</label><input name="backup_pool_port" id="f_bp" type="number"></div>
    <div><label for="f_tz">Timezone (mins)</label><input name="tz_offset_mins" id="f_tz" type="number"></div>
    <div><label for="f_to">Screen Timeout (mins)</label><input name="screen_timeout_mins" id="f_to" type="number"></div>
    <div><label for="f_ac">Accent / LED Colour</label><input id="f_ac" type="color" value="#00f2fe"></div>
    <div><label for="f_ab">Auto Backlight (LDR)</label><input id="f_ab" type="checkbox" style="width:18px;height:18px;margin-top:8px"></div>
    <div class="row">
      <button type="submit">Save &amp; Apply</button>
      <button type="button" class="sec" onclick="ident()">Identify LED</button>
      <span id="msg"></span>
    </div>
  </form>
</div>
<script>
const $=id=>document.getElementById(id),hist=[];
function drawSpark(){
  const s=$('spk');if(!hist.length)return;
  const mx=Math.max(...hist,1),mn=Math.min(...hist),span=Math.max(mx-mn,1);
  const pts=hist.map((v,i)=>{
    const x=hist.length>1?(i/(hist.length-1))*240:240;
    const y=30-((v-mn)/span)*24;
    return x.toFixed(1)+','+y.toFixed(1);
  }).join(' ');
  s.innerHTML='<polyline fill="none" stroke="var(--cyan)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" points="'+pts+'"/>';
}
async function poll(){
  try{
    const r=await fetch('/api/status');const d=await r.json();
    if(d.accent)document.documentElement.style.setProperty('--cyan',d.accent);
    $('wk').textContent=d.hostname;
    const pill=$('st');pill.className='pill'+(d.pool_connected?(d.using_backup?' bk':''):' off');
    $('st_t').textContent=d.pool_connected?(d.using_backup?'BACKUP':'POOL'):'OFFLINE';
    $('up').textContent=d.uptime_s+'s';
    $('hr').textContent=d.rate_khs>=1000?(d.rate_khs/1000).toFixed(2)+' MH/s':d.rate_khs.toFixed(1)+' KH/s';
    $('sp').textContent='HW '+d.hw_khs.toFixed(1)+' / SW '+d.sw_khs.toFixed(1)+' KH/s';
    hist.push(d.rate_khs);if(hist.length>24)hist.shift();drawSpark();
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
  if(c.accent){$('f_ac').value=c.accent;document.documentElement.style.setProperty('--cyan',c.accent);}
  $('f_ab').checked=c.auto_brightness!==false;
}
$('cfg').onsubmit=async e=>{
  e.preventDefault();
  const acHex=$('f_ac').value.replace('#','');
  const body={
    pool_host:$('f_ph').value,pool_port:+$('f_pp').value,
    wallet:$('f_wl').value,worker:$('f_wk').value,
    backup_pool_host:$('f_bh').value,backup_pool_port:+$('f_bp').value,
    tz_offset_mins:+$('f_tz').value,screen_timeout_mins:+$('f_to').value,
    accent_rgb:parseInt(acHex,16)||0xf2fe,auto_brightness:$('f_ab').checked
  };
  document.documentElement.style.setProperty('--cyan',$('f_ac').value);
  const r=await fetch('/api/config',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  $('msg').textContent=r.ok?'Saved!':'Error';setTimeout(()=>$('msg').textContent='',2500);
};
async function ident(){await fetch('/api/identify',{method:'POST'});$('msg').textContent='Identifying 10s...';setTimeout(()=>$('msg').textContent='',2500);}
loadCfg();poll();setInterval(poll,2000);
</script>
</body>
</html>"##;

const UPDATE_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark">
<title>cyd-miner-rs OTA</title>
<style>
:root{--bg:#090c10;--card:rgba(18,24,38,.78);--bd:rgba(255,255,255,.08);--cyan:#00f2fe;--blue:#4facfe;--txt:#f0f4f8;--mut:#8a99ad}
*{box-sizing:border-box;margin:0;padding:0}
body{
  background:radial-gradient(700px 360px at 20% 0%,rgba(0,242,254,.10),transparent 60%),var(--bg);
  color:var(--txt);font-family:system-ui,-apple-system,sans-serif;padding:24px;max-width:540px;margin:0 auto;
}
.card{background:var(--card);backdrop-filter:blur(14px);border:1px solid var(--bd);border-radius:14px;padding:20px;box-shadow:0 10px 30px rgba(0,0,0,.45)}
h2{font-size:18px;background:linear-gradient(90deg,var(--cyan),var(--blue));-webkit-background-clip:text;background-clip:text;color:transparent;margin-bottom:6px}
.sub{font-size:12px;color:var(--mut);margin-bottom:14px}
input[type=file]{width:100%;padding:12px;border:1px dashed rgba(0,242,254,.30);border-radius:10px;background:rgba(6,9,16,.7);color:var(--txt);margin-bottom:12px}
button{background:linear-gradient(135deg,var(--cyan),var(--blue));color:#041018;border:none;padding:10px 18px;border-radius:8px;font-weight:700;cursor:pointer}
.bar{height:6px;border-radius:999px;background:rgba(255,255,255,.07);overflow:hidden;margin-top:14px}
.fill{height:100%;width:0%;background:linear-gradient(90deg,var(--cyan),var(--blue));transition:width .15s}
#st{margin-top:10px;font-family:ui-monospace,monospace;font-size:12px;color:var(--cyan)}
a{display:inline-block;margin-top:14px;color:var(--mut);font-size:12px;text-decoration:none}
a:hover{color:var(--txt)}
</style>
</head>
<body>
<div class="card">
  <h2>CYD-MINER-RS OTA UPDATE</h2>
  <div class="sub" id="slot">Checking OTA slot...</div>
  <form id="f">
    <input type="file" id="bin" accept=".bin" required>
    <button type="submit">Upload &amp; Flash</button>
  </form>
  <div class="bar"><div class="fill" id="pg"></div></div>
  <div id="st">Select firmware.bin (ESP32)</div>
  <a href="/">&larr; Back to Dashboard</a>
</div>
<script>
fetch('/api/system/update').then(r=>r.json()).then(d=>{
  document.getElementById('slot').textContent='Active slot: '+d.slot+' | Version: '+d.version;
}).catch(()=>{});
document.getElementById('f').onsubmit=e=>{
  e.preventDefault();
  const file=document.getElementById('bin').files[0];if(!file)return;
  const st=document.getElementById('st'),pg=document.getElementById('pg');
  st.textContent='Uploading '+file.size+' bytes...';
  const fd=new FormData();fd.append('update',file,file.name);
  const xhr=new XMLHttpRequest();
  xhr.open('POST','/update',true);
  xhr.upload.onprogress=ev=>{if(ev.lengthComputable){const p=Math.round((ev.loaded/ev.total)*100);pg.style.width=p+'%';st.textContent='Flashing... '+p+'%';}};
  xhr.onload=()=>{st.textContent=xhr.status===200?'Success! Rebooting...':'Failed: '+xhr.responseText;if(xhr.status===200)pg.style.width='100%';};
  xhr.onerror=()=>{st.textContent='Upload error';};
  xhr.send(fd);
};
</script>
</body>
</html>"#;

fn write_json_str(out: &mut String<768>, s: &str) {
    let _ = out.push('"');
    for c in s.chars() {
        match c {
            '"' => {
                let _ = out.push_str("\\\"");
            }
            '\\' => {
                let _ = out.push_str("\\\\");
            }
            c if (c as u32) < 0x20 => {}
            c => {
                let _ = out.push(c);
            }
        }
    }
    let _ = out.push('"');
}

fn set_str<const N: usize>(dst: &mut String<N>, val: &str) -> bool {
    if dst.as_str() == val || val.len() > dst.capacity() {
        return false;
    }
    dst.clear();
    let _ = dst.push_str(val);
    true
}

pub fn format_probe_json(t: &WebTelemetry, out: &mut String<768>) {
    out.clear();
    let _ = out.push_str("{\"version\":\"0.5.0-rs\",\"boardModel\":\"ESP32-2432S028R\",\"hostname\":");
    write_json_str(out, &t.worker);
    let _ = out.push_str(",\"ip\":");
    write_json_str(out, &t.ip_str);
    let _ = write!(
        out,
        ",\"rate_khs\":{:.1},\"shares_ok\":{},\"shares_rej\":{},\"best_diff\":{:.3},\"pool_connected\":{},\"uptime_s\":{},\"hasDualOta\":{}}}",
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
    let _ = out.push_str("{\"version\":\"0.5.0-rs\",\"boardModel\":\"ESP32-2432S028R\",\"hostname\":");
    write_json_str(out, &t.worker);
    let _ = out.push_str(",\"ip\":");
    write_json_str(out, &t.ip_str);
    let _ = write!(
        out,
        ",\"uptime_s\":{},\"rate_khs\":{:.1},\"hw_khs\":{:.1},\"sw_khs\":{:.1},\"shares_ok\":{},\"shares_rej\":{},\"session_best\":{:.3},\"best_diff\":{:.3},\"pool_diff\":{:.1},\"pool_ping_ms\":{},\"jobs\":{},\"pool_host\":",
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
        t.jobs_recv
    );
    write_json_str(out, &t.pool_host);
    let _ = write!(
        out,
        ",\"pool_port\":{},\"using_backup\":{},\"wifi_connected\":{},\"pool_connected\":{},\"brightness\":{},\"screen_on\":{},\"block_height\":{},\"fast_fee_sat\":{},\"btc_price\":{},\"accent\":\"#{:06x}\"}}",
        t.pool_port,
        t.using_backup,
        t.wifi_connected,
        t.pool_connected,
        t.brightness,
        t.screen_on,
        t.block_height,
        t.fast_fee_sat,
        t.btc_price,
        t.accent_rgb & 0x00FF_FFFF
    );
}

pub fn format_config_json(cfg: &MinerConfig, out: &mut String<768>) {
    out.clear();
    let _ = out.push_str("{\"ssid\":");
    write_json_str(out, &cfg.ssid);
    let _ = out.push_str(",\"wifi_pw\":\"********\",\"pool_host\":");
    write_json_str(out, &cfg.pool_host);
    let _ = write!(out, ",\"pool_port\":{},\"wallet\":", cfg.pool_port);
    write_json_str(out, &cfg.wallet);
    let _ = out.push_str(",\"worker\":");
    write_json_str(out, &cfg.worker);
    let _ = out.push_str(",\"backup_pool_host\":");
    write_json_str(out, &cfg.backup_pool_host);
    let _ = write!(
        out,
        ",\"backup_pool_port\":{},\"tz_offset_mins\":{},\"screen_timeout_mins\":{},\"brightness\":{},\"led_enabled\":{},\"auto_brightness\":{},\"accent\":\"#{:06x}\",\"mqtt_host\":",
        cfg.backup_pool_port,
        cfg.tz_offset_mins,
        cfg.screen_timeout_mins,
        cfg.brightness,
        cfg.led_enabled,
        cfg.auto_brightness,
        cfg.accent_rgb & 0x00FF_FFFF
    );
    write_json_str(out, &cfg.mqtt_host);
    let _ = write!(out, ",\"mqtt_port\":{},\"mqtt_topic\":", cfg.mqtt_port);
    write_json_str(out, &cfg.mqtt_topic);
    let _ = out.push_str(",\"currency\":");
    write_json_str(out, &cfg.currency);
    let _ = out.push('}');
}

pub fn apply_config_patch(cfg: &mut MinerConfig, json: &str) -> Result<(bool, bool), ()> {
    let (patch, _) = serde_json_core::from_str::<ConfigPatch>(json).map_err(|_| ())?;
    let mut wifi_changed = false;
    let mut pool_changed = false;

    if let Some(v) = patch.ssid {
        if set_str(&mut cfg.ssid, v) {
            wifi_changed = true;
        }
    }
    if let Some(v) = patch.wifi_pw {
        if !v.is_empty() && v != "********" && set_str(&mut cfg.wifi_pw, v) {
            wifi_changed = true;
        }
    }
    if let Some(v) = patch.pool_host {
        if set_str(&mut cfg.pool_host, v) {
            pool_changed = true;
        }
    }
    if let Some(v) = patch.pool_port {
        if cfg.pool_port != v {
            cfg.pool_port = v;
            pool_changed = true;
        }
    }
    if let Some(v) = patch.wallet {
        if set_str(&mut cfg.wallet, v) {
            pool_changed = true;
        }
    }
    if let Some(v) = patch.worker {
        if set_str(&mut cfg.worker, v) {
            pool_changed = true;
        }
    }
    if let Some(v) = patch.backup_pool_host {
        set_str(&mut cfg.backup_pool_host, v);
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
        set_str(&mut cfg.mqtt_host, v);
    }
    if let Some(v) = patch.mqtt_port {
        cfg.mqtt_port = v;
    }
    if let Some(v) = patch.mqtt_topic {
        set_str(&mut cfg.mqtt_topic, v);
    }
    if let Some(v) = patch.currency {
        set_str(&mut cfg.currency, v);
    }
    if let Some(v) = patch.accent_rgb {
        cfg.accent_rgb = v & 0x00FF_FFFF;
    }
    if let Some(v) = patch.auto_brightness {
        cfg.auto_brightness = v;
    }

    Ok((wifi_changed, pool_changed))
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

        match embassy_time::with_timeout(Duration::from_secs(30), sock.accept(80)).await {
            Ok(Ok(())) => {}
            _ => {
                Timer::after(Duration::from_millis(50)).await;
                continue;
            }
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
            let raw_path = parts.next().unwrap_or("/");
            let path = raw_path.split('?').next().unwrap_or("/");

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
                let raw_b = line[idx + 9..].split(';').next().unwrap_or("");
                let b = raw_b.trim().trim_matches('"');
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
