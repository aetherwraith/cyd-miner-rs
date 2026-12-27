use core::cell::{Cell, RefCell};
use core::sync::atomic::{AtomicBool, AtomicI8, AtomicU32, Ordering};
use critical_section::Mutex as CsMutex;
use cyd_miner_rs::config::MinerConfig;
use cyd_miner_rs::env::{EnvHistory, EnvSnapshot};
use cyd_miner_rs::mqtt::{MqttCmd, MqttConnCfg};
use cyd_miner_rs::ota::AltSlotMeta;
use cyd_miner_rs::sha256_miner::{abort_hw_mining, hash_to_difficulty};
use cyd_miner_rs::stratum::{PreparedWork, hash_meets_nbits};
use cyd_miner_rs::web::{HistorySnapshot, NotableShare, PreviewPatch, WebTelemetry};
use embassy_net::StackResources;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_sync::mutex::Mutex;
use embassy_sync::signal::Signal;
use embassy_time::{Duration, Timer};
use esp_hal::Blocking;
use esp_hal::flash::Flash;
use esp_hal::system::Stack as CoreStack;
use heapless::{String, Vec};
use mipidsi::options::Rotation;
use static_cell::StaticCell;

/// Zero-overhead Core-0-only mutex (never masks interrupts or grabs Core 1 spinlocks;
/// retains `RefCell` dynamic borrow checks). Only for state NEVER accessed from Core 1.
pub struct Core0Mutex<T>(RefCell<T>);
// SAFETY: Accessed exclusively from cooperatively-scheduled Core 0 Embassy tasks.
unsafe impl<T> Sync for Core0Mutex<T> {}
impl<T> Core0Mutex<T> {
    pub const fn new(val: T) -> Self {
        Self(RefCell::new(val))
    }
    #[inline]
    pub fn lock<R>(&self, f: impl FnOnce(&RefCell<T>) -> R) -> R {
        f(&self.0)
    }
}

/// Zero-overhead Core-0-only `Cell` wrapper (never masks interrupts or grabs Core 1 spinlocks).
pub struct Core0Cell<T: Copy>(Cell<T>);
// SAFETY: Accessed exclusively from cooperatively-scheduled Core 0 Embassy tasks.
unsafe impl<T: Copy> Sync for Core0Cell<T> {}
impl<T: Copy> Core0Cell<T> {
    pub const fn new(val: T) -> Self {
        Self(Cell::new(val))
    }
    #[inline]
    pub fn get(&self) -> T {
        self.0.get()
    }
    #[inline]
    pub fn set(&self, val: T) {
        self.0.set(val);
    }
}

#[derive(Clone)]
pub struct ShareSubmit {
    pub job_id: String<64>,
    pub en2_hex: String<16>,
    pub ntime_hex: String<10>,
    pub nonce: u32,
    pub version_bits: Option<u32>,
    pub pool_diff: f64,
    pub share_diff: f64,
}

// Packed Core 0 event bitmask: single Relaxed load != 0 replaces 820 idle S32C1I RMWs/sec!
pub static EVENT_FLAGS: AtomicU32 = AtomicU32::new(0);
pub const EVT_CONFIG_DIRTY: u32 = 1 << 0;
pub const EVT_REBOOT: u32 = 1 << 1;
pub const EVT_FACTORY_RESET: u32 = 1 << 2;
pub const EVT_IDENTIFY: u32 = 1 << 3;
pub const EVT_SHARE_FLASH: u32 = 1 << 4;
pub const EVT_BLOCK_FLASH: u32 = 1 << 5;
pub const EVT_TOUCH_CAL: u32 = 1 << 6;
pub const EVT_STATS_RESET: u32 = 1 << 7;

#[inline]
pub fn set_evt(mask: u32) {
    EVENT_FLAGS.fetch_or(mask, Ordering::Release);
}
#[inline]
pub fn take_evt(mask: u32) -> bool {
    (EVENT_FLAGS.fetch_and(!mask, Ordering::AcqRel) & mask) != 0
}
#[inline]
pub fn has_evt(mask: u32) -> bool {
    (EVENT_FLAGS.load(Ordering::Acquire) & mask) != 0
}

// Cross-core shared state (Core 0 <-> Core 1)
pub static SW_HASHES: AtomicU32 = AtomicU32::new(0);
pub static HW_HASHES: AtomicU32 = AtomicU32::new(0);
pub static BEST_DIFF: CsMutex<Cell<f64>> = CsMutex::new(Cell::new(0.0));
pub static SESSION_BEST: CsMutex<Cell<f64>> = CsMutex::new(Cell::new(0.0));
pub static CURRENT_WORK: CsMutex<RefCell<Option<PreparedWork>>> = CsMutex::new(RefCell::new(None));
pub static SHARE_QUEUE: CsMutex<RefCell<Vec<ShareSubmit, 4>>> = CsMutex::new(RefCell::new(Vec::new()));
pub static SHARE_SIGNAL: Signal<CriticalSectionRawMutex, ()> = Signal::new();
pub static WORK_GEN: AtomicU32 = AtomicU32::new(0);
pub static CORE1_STARTED: AtomicBool = AtomicBool::new(false);
pub static FLASH_PAUSE: AtomicBool = AtomicBool::new(false);
pub static CORE1_PAUSED: AtomicBool = AtomicBool::new(false);
pub static HW_THERMAL_SLEEP: AtomicBool = AtomicBool::new(false);
pub static ROLL_EN2_REQ: AtomicBool = AtomicBool::new(false);
pub static CORE1_RESET_BEST: AtomicBool = AtomicBool::new(false);
pub static BLOCKS_FOUND: AtomicU32 = AtomicU32::new(0);
pub static POOL_CONNECTED: AtomicBool = AtomicBool::new(false);

// Core-0-only atomics & state (no ISR masking!)
pub static POOL_DIFF: Core0Cell<f64> = Core0Cell::new(1.0);
pub static NET_DIFF: Core0Cell<f64> = Core0Cell::new(0.0);
pub static OK_WORK_DIFF: Core0Cell<f64> = Core0Cell::new(0.0);
pub static SHARES_OK: AtomicU32 = AtomicU32::new(0);
pub static SHARES_REJ: AtomicU32 = AtomicU32::new(0);
pub static SHARES_STALE: AtomicU32 = AtomicU32::new(0);
pub static OTA_PROGRESS_PCT: AtomicU32 = AtomicU32::new(255);
pub static THERMAL_THROTTLE: AtomicBool = AtomicBool::new(false);
pub static POOL_PING_MS: AtomicU32 = AtomicU32::new(0);
pub static USING_BACKUP: AtomicBool = AtomicBool::new(false);
/// Requested manual pool switch: 0=none, 1=primary, 2=backup
pub static POOL_SWITCH_CMD: AtomicU32 = AtomicU32::new(0);
pub static BOOT_EPOCH_SECS: AtomicU32 = AtomicU32::new(0);
pub static JOBS_RECV: AtomicU32 = AtomicU32::new(0);
pub static WIFI_CONNECTED: AtomicBool = AtomicBool::new(false);
pub static WIFI_RECONNECT: AtomicBool = AtomicBool::new(false);
pub static POOL_RECONNECT: AtomicBool = AtomicBool::new(false);
pub static BRIGHTNESS_PCT: AtomicU32 = AtomicU32::new(25);
pub static BLOCK_HEIGHT: AtomicU32 = AtomicU32::new(0);
pub static FAST_FEE_SAT: AtomicU32 = AtomicU32::new(0);
pub static BTC_PRICE: AtomicU32 = AtomicU32::new(0);
pub static SCREEN_CMD: AtomicU32 = AtomicU32::new(0); // 1=on, 2=off
pub static HAS_DUAL_OTA: AtomicBool = AtomicBool::new(false);
pub static CFG_GEN: AtomicU32 = AtomicU32::new(1);
pub static AP_MODE: AtomicBool = AtomicBool::new(false);
pub static STA_FALLBACK_AP: AtomicBool = AtomicBool::new(false);
pub static OTA_ACTIVE: AtomicBool = AtomicBool::new(false);
/// Signals Stratum TLS / `mqtts://` to immediately release their 17.6 KB TLS buffers on OTA start.
pub static OTA_PAUSE_SIG: Signal<CriticalSectionRawMutex, ()> = Signal::new();
pub static WIFI_RSSI: AtomicI8 = AtomicI8::new(0);
pub static FAILOVER_RETRY_S: AtomicU32 = AtomicU32::new(0);
pub static FAILOVER_REASON: Core0Mutex<String<32>> = Core0Mutex::new(String::new());
pub static LAST_SHARE_ERR: Core0Mutex<String<64>> = Core0Mutex::new(String::new());
pub static WIFI_SCAN_REQ: AtomicBool = AtomicBool::new(false);
pub static WIFI_SCAN_DONE: AtomicU32 = AtomicU32::new(0);
pub static SAFE_MODE_AP: AtomicBool = AtomicBool::new(false);
pub static MINING_ENABLED: AtomicBool = AtomicBool::new(true);
pub static ENV_QNH_SYNC_REQ: AtomicBool = AtomicBool::new(false);
pub static ENV_RESET_EXT_REQ: AtomicBool = AtomicBool::new(false);
pub static POOL_RECONNECTS: AtomicU32 = AtomicU32::new(0);
pub static WIFI_RECONNECTS: AtomicU32 = AtomicU32::new(0);
pub static LAST_JOB_UPTIME_S: AtomicU32 = AtomicU32::new(0);
pub static HW_STALLS: AtomicU32 = AtomicU32::new(0);
pub static LDR_RAW: AtomicU32 = AtomicU32::new(0);
pub static ALT_OTA_META: Core0Mutex<AltSlotMeta> = Core0Mutex::new(AltSlotMeta {
    slot: "",
    version: String::new(),
    build_date: String::new(),
    valid: false,
});

pub static WIFI_SCAN_JSON: Mutex<CriticalSectionRawMutex, Option<alloc::boxed::Box<String<512>>>> =
    Mutex::new(None);
pub static OTA_SLOT: Mutex<CriticalSectionRawMutex, &'static str> = Mutex::new("factory");
pub static SHARED_FLASH: Mutex<CriticalSectionRawMutex, Option<Flash<'static, Blocking>>> =
    Mutex::new(None);
pub static PENDING_MQTT_CMD: Channel<CriticalSectionRawMutex, MqttCmd, 4> = Channel::new();
pub static SHARED_CFG: Core0Mutex<Option<alloc::boxed::Box<MinerConfig>>> = Core0Mutex::new(None);
pub static SHARED_TELEMETRY: Core0Mutex<Option<alloc::boxed::Box<WebTelemetry>>> =
    Core0Mutex::new(None);
pub static SHARED_HISTORY: Core0Mutex<HistorySnapshot> = Core0Mutex::new(HistorySnapshot {
    rate_1m: [0; 60],
    temp_1m: [0; 60],
    count: 0,
    notable: [NotableShare {
        uptime_s: 0,
        diff: 0.0,
        accepted: false,
    }; 8],
    notable_len: 0,
});
/// Validated JSON config patch string (40–300 B instead of a 2 KB `Box<ConfigPatch>`).
pub static PENDING_WEB_PATCH: Channel<CriticalSectionRawMutex, alloc::boxed::Box<str>, 2> =
    Channel::new();
pub static PENDING_PREVIEW: Channel<CriticalSectionRawMutex, PreviewPatch, 4> = Channel::new();
pub type OtaUrlReq = (String<256>, Option<String<64>>, Option<String<64>>);
/// Async URL OTA request queued by `POST /api/ota_url` (returns `202 Accepted` immediately).
pub static OTA_URL_REQ: Channel<CriticalSectionRawMutex, alloc::boxed::Box<OtaUrlReq>, 1> =
    Channel::new();
pub static UDP_CELEBRATE_SIG: Signal<CriticalSectionRawMutex, ()> = Signal::new();
pub static UDP_CELEBRATE_BLOCK: AtomicBool = AtomicBool::new(false);
pub static ALERT_QUEUE: Channel<
    CriticalSectionRawMutex,
    alloc::boxed::Box<(String<32>, String<96>)>,
    4,
> = Channel::new();

pub fn queue_alert(title: &str, body: &str) {
    let enabled = with_config(|c| !c.alert_url.is_empty());
    if enabled {
        let _ = ALERT_QUEUE.try_send(alloc::boxed::Box::new((
            cyd_miner_rs::hstr(title),
            cyd_miner_rs::hstr(body),
        )));
    }
}

pub static SHARED_ENV: Core0Mutex<EnvSnapshot> = Core0Mutex::new(EnvSnapshot::new());
pub static SHARED_ENV_HIST: Core0Mutex<Option<alloc::boxed::Box<EnvHistory>>> =
    Core0Mutex::new(None);

pub static mut APP_CORE_STACK: CoreStack<4096> = CoreStack::new();
pub static NET_RESOURCES: StaticCell<StackResources<16>> = StaticCell::new();

pub const fn disp_rotation(flip: bool) -> Rotation {
    if flip {
        Rotation::Deg270
    } else {
        Rotation::Deg90
    }
}

pub fn build_sta_v4(cfg: &MinerConfig) -> embassy_net::ConfigV4 {
    let ip_s = cfg.static_ip.trim_ascii();
    if !ip_s.is_empty()
        && ip_s != "0.0.0.0"
        && !ip_s.starts_with("127.")
        && cyd_miner_rs::is_valid_ipv4(ip_s)
        && let Ok(ip) = ip_s.parse::<embassy_net::Ipv4Address>()
    {
        let prefix = cyd_miner_rs::mask_to_prefix(&cfg.static_mask)
            .filter(|&p| (1..=30).contains(&p))
            .unwrap_or(24);
        let gw_s = cfg.static_gw.trim_ascii();
        let gateway = if !gw_s.is_empty() && gw_s != "0.0.0.0" && !gw_s.starts_with("127.") {
            gw_s.parse::<embassy_net::Ipv4Address>().ok()
        } else {
            None
        };
        let mut static_cfg = embassy_net::StaticConfigV4 {
            address: embassy_net::Ipv4Cidr::new(ip, prefix),
            gateway,
            dns_servers: Default::default(),
        };
        let dns_s = cfg.static_dns.trim_ascii();
        if !dns_s.is_empty()
            && dns_s != "0.0.0.0"
            && !dns_s.starts_with("127.")
            && let Ok(d) = dns_s.parse::<embassy_net::Ipv4Address>()
        {
            let _ = static_cfg.dns_servers.push(d);
        } else if let Some(gw) = gateway {
            let _ = static_cfg.dns_servers.push(gw);
        }
        embassy_net::ConfigV4::Static(static_cfg)
    } else {
        embassy_net::ConfigV4::Dhcp(Default::default())
    }
}

#[esp_hal::ram]
pub fn park_core1_in_iram() {
    CORE1_PAUSED.store(true, Ordering::Release);
    while FLASH_PAUSE.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }
    CORE1_PAUSED.store(false, Ordering::Release);
}

pub async fn enter_flash_pause() {
    if !CORE1_STARTED.load(Ordering::Acquire) {
        return;
    }
    FLASH_PAUSE.store(true, Ordering::Release);
    abort_hw_mining();
    while !CORE1_PAUSED.load(Ordering::Acquire) {
        abort_hw_mining();
        Timer::after(Duration::from_millis(1)).await;
    }
}

pub async fn exit_flash_pause() {
    if !CORE1_STARTED.load(Ordering::Acquire) {
        return;
    }
    FLASH_PAUSE.store(false, Ordering::Release);
    while CORE1_PAUSED.load(Ordering::Acquire) {
        Timer::after(Duration::from_millis(1)).await;
    }
}

pub async fn with_flash_paused<R>(f: impl FnOnce() -> R) -> R {
    enter_flash_pause().await;
    let res = f();
    exit_flash_pause().await;
    res
}

pub fn update_best_diff(hash: &[u8; 32]) -> f64 {
    let diff = hash_to_difficulty(hash);
    critical_section::with(|cs| {
        let sb = SESSION_BEST.borrow(cs);
        if diff > sb.get() {
            sb.set(diff);
        }
        let ab = BEST_DIFF.borrow(cs);
        if diff > ab.get() {
            ab.set(diff);
        }
    });
    diff
}

pub fn maybe_queue_share(work: &PreparedWork, nonce: u32, version_bits: Option<u32>, hash: &[u8; 32]) {
    let diff = update_best_diff(hash);
    if hash_meets_nbits(hash, &work.nbits) {
        // Keep Core 1's 4 KB stack free of float formatting/heap allocs; Core 0 emits the webhook alert.
        BLOCKS_FOUND.fetch_add(1, Ordering::AcqRel);
        set_evt(EVT_BLOCK_FLASH);
        UDP_CELEBRATE_BLOCK.store(true, Ordering::Release);
        UDP_CELEBRATE_SIG.signal(());
    }
    if POOL_CONNECTED.load(Ordering::Relaxed) && diff >= work.pool_diff {
        let pushed = critical_section::with(|cs| {
            SHARE_QUEUE
                .borrow(cs)
                .borrow_mut()
                .push(ShareSubmit {
                    job_id: work.job_id.clone(),
                    en2_hex: work.extranonce2_hex.clone(),
                    ntime_hex: work.ntime_hex.clone(),
                    nonce,
                    version_bits,
                    pool_diff: work.pool_diff,
                    share_diff: diff,
                })
                .is_ok()
        });
        if pushed {
            SHARE_SIGNAL.signal(());
        }
    }
}

pub fn with_config<R>(f: impl FnOnce(&MinerConfig) -> R) -> R {
    SHARED_CFG.lock(|cell| {
        let g = cell.borrow();
        f(g.as_deref().expect("cfg init"))
    })
}

#[allow(clippy::large_stack_frames)]
pub fn read_config() -> MinerConfig {
    with_config(Clone::clone)
}

#[allow(clippy::large_stack_frames)]
pub fn read_telemetry() -> WebTelemetry {
    SHARED_TELEMETRY.lock(|cell| cell.borrow().as_deref().cloned().unwrap_or_default())
}

pub fn read_mqtt_conn() -> Option<MqttConnCfg> {
    with_config(|c| {
        if !c.mqtt_enabled || c.mqtt_host.trim_ascii().is_empty() {
            return None;
        }
        Some(MqttConnCfg {
            host: c.mqtt_host.clone(),
            port: c.mqtt_port,
            topic: c.mqtt_topic.clone(),
            user: c.mqtt_user.clone(),
            pass: c.mqtt_pass.clone(),
            hostname: c.resolved_hostname(),
        })
    })
}

pub fn read_history() -> HistorySnapshot {
    SHARED_HISTORY.lock(|cell| cell.borrow().clone())
}

pub fn read_env() -> EnvSnapshot {
    SHARED_ENV.lock(|cell| *cell.borrow())
}

pub fn read_env_history() -> EnvHistory {
    SHARED_ENV_HIST.lock(|cell| {
        cell.borrow()
            .as_deref()
            .copied()
            .unwrap_or_else(EnvHistory::new)
    })
}

#[allow(clippy::large_stack_frames)]
pub fn read_scan_json() -> String<512> {
    WIFI_SCAN_JSON
        .try_lock()
        .map(|g| match g.as_deref() {
            Some(s) if !s.is_empty() => s.clone(),
            _ => cyd_miner_rs::hstr("[]"),
        })
        .unwrap_or_else(|_| cyd_miner_rs::hstr("[]"))
}
