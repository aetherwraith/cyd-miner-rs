use core::cell::{Cell, RefCell};
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};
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
use esp_hal::system::{Cpu, Stack as CoreStack};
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
        debug_assert_eq!(Cpu::current(), Cpu::ProCpu);
        f(&self.0)
    }
    #[inline]
    pub fn with<R>(&self, f: impl FnOnce(&T) -> R) -> R {
        debug_assert_eq!(Cpu::current(), Cpu::ProCpu);
        f(&self.0.borrow())
    }
    #[inline]
    pub fn with_mut<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        debug_assert_eq!(Cpu::current(), Cpu::ProCpu);
        f(&mut self.0.borrow_mut())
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
        debug_assert_eq!(Cpu::current(), Cpu::ProCpu);
        self.0.get()
    }
    #[inline]
    pub fn set(&self, val: T) {
        debug_assert_eq!(Cpu::current(), Cpu::ProCpu);
        self.0.set(val);
    }
    #[inline]
    pub fn replace(&self, val: T) -> T {
        debug_assert_eq!(Cpu::current(), Cpu::ProCpu);
        self.0.replace(val)
    }
}

impl Core0Cell<u32> {
    #[inline]
    pub fn inc(&self) -> u32 {
        let next = self.get().wrapping_add(1);
        self.set(next);
        next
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

// Packed Core 0 event bitmask: single Relaxed load != 0 replaces idle S32C1I RMWs!
pub static EVENT_FLAGS: AtomicU32 = AtomicU32::new(0);
pub const EVT_CONFIG_DIRTY: u32 = 1 << 0;
pub const EVT_REBOOT: u32 = 1 << 1;
pub const EVT_FACTORY_RESET: u32 = 1 << 2;
pub const EVT_IDENTIFY: u32 = 1 << 3;
pub const EVT_SHARE_FLASH: u32 = 1 << 4;
pub const EVT_BLOCK_FLASH: u32 = 1 << 5;
pub const EVT_TOUCH_CAL: u32 = 1 << 6;
pub const EVT_STATS_RESET: u32 = 1 << 7;
pub const EVT_OTA_ROLLBACK: u32 = 1 << 8;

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

// OTA lifecycle state machine (exposed in GET /api/system/update & GET /api/diag)
pub const OTA_ST_IDLE: u8 = 0;
pub const OTA_ST_QUEUED: u8 = 1;
pub const OTA_ST_ACTIVE: u8 = 2;
pub const OTA_ST_REBOOTING: u8 = 3;
pub const OTA_ST_ERROR: u8 = 4;

pub const fn ota_state_str(st: u8) -> &'static str {
    match st {
        OTA_ST_QUEUED => "queued",
        OTA_ST_ACTIVE => "active",
        OTA_ST_REBOOTING => "rebooting",
        OTA_ST_ERROR => "error",
        _ => "idle",
    }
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
pub static MINING_ENABLED: AtomicBool = AtomicBool::new(true);
pub static ECO_MODE: AtomicBool = AtomicBool::new(false);
pub static PSU_SAG_ACTIVE: AtomicBool = AtomicBool::new(false);

// Core-0-only state (zero S32C1I / zero ISR critical-section overhead!)
pub static POOL_DIFF: Core0Cell<f64> = Core0Cell::new(1.0);
pub static NET_DIFF: Core0Cell<f64> = Core0Cell::new(0.0);
pub static OK_WORK_DIFF: Core0Cell<f64> = Core0Cell::new(0.0);
pub static SHARES_OK: Core0Cell<u32> = Core0Cell::new(0);
pub static SHARES_REJ: Core0Cell<u32> = Core0Cell::new(0);
pub static SHARES_STALE: Core0Cell<u32> = Core0Cell::new(0);
pub static POOL_PING_MS: Core0Cell<u32> = Core0Cell::new(0);
pub static USING_BACKUP: Core0Cell<bool> = Core0Cell::new(false);
/// Requested manual pool switch: 0=none, 1=primary, 2=backup
pub static POOL_SWITCH_CMD: Core0Cell<u32> = Core0Cell::new(0);
pub static BOOT_EPOCH_SECS: Core0Cell<u32> = Core0Cell::new(0);
pub static JOBS_RECV: Core0Cell<u32> = Core0Cell::new(0);
pub static BRIGHTNESS_PCT: Core0Cell<u32> = Core0Cell::new(25);
pub static BLOCK_HEIGHT: Core0Cell<u32> = Core0Cell::new(0);
pub static FAST_FEE_SAT: Core0Cell<u32> = Core0Cell::new(0);
pub static BTC_PRICE: Core0Cell<u32> = Core0Cell::new(0);
pub static SCREEN_CMD: Core0Cell<u32> = Core0Cell::new(0); // 1=on, 2=off
pub static HAS_DUAL_OTA: Core0Cell<bool> = Core0Cell::new(false);
pub static CFG_GEN: Core0Cell<u32> = Core0Cell::new(1);
pub static AP_MODE: Core0Cell<bool> = Core0Cell::new(false);
pub static STA_FALLBACK_AP: Core0Cell<bool> = Core0Cell::new(false);
pub static SAFE_MODE_AP: Core0Cell<bool> = Core0Cell::new(false);
pub static WIFI_RSSI: Core0Cell<i8> = Core0Cell::new(0);
pub static FAILOVER_RETRY_S: Core0Cell<u32> = Core0Cell::new(0);
pub static POOL_RECONNECTS: Core0Cell<u32> = Core0Cell::new(0);
pub static WIFI_RECONNECTS: Core0Cell<u32> = Core0Cell::new(0);
pub static LAST_JOB_UPTIME_S: Core0Cell<u32> = Core0Cell::new(0);
pub static HW_STALLS: Core0Cell<u32> = Core0Cell::new(0);
pub static LDR_RAW: Core0Cell<u32> = Core0Cell::new(0);
pub static OTA_SLOT: Core0Cell<&'static str> = Core0Cell::new("factory");
pub static TOUCH_CHIP: Core0Cell<&'static str> = Core0Cell::new("none");

// Cross-task flags & signals
pub static OTA_PROGRESS_PCT: AtomicU32 = AtomicU32::new(255);
pub static OTA_STATE: AtomicU8 = AtomicU8::new(OTA_ST_IDLE);
pub static OTA_ACTIVE: AtomicBool = AtomicBool::new(false);
pub static THERMAL_THROTTLE: AtomicBool = AtomicBool::new(false);
pub static WIFI_CONNECTED: AtomicBool = AtomicBool::new(false);
pub static WIFI_RECONNECT: AtomicBool = AtomicBool::new(false);
pub static POOL_RECONNECT: AtomicBool = AtomicBool::new(false);
pub static WIFI_SCAN_REQ: AtomicBool = AtomicBool::new(false);
pub static WIFI_SCAN_DONE: AtomicU32 = AtomicU32::new(0);
pub static ENV_QNH_SYNC_REQ: AtomicBool = AtomicBool::new(false);
pub static ENV_RESET_EXT_REQ: AtomicBool = AtomicBool::new(false);

/// Separate OTA pause signals so Stratum TLS and `mqtts://` never steal each other's waker!
pub static OTA_PAUSE_STRATUM: Signal<CriticalSectionRawMutex, ()> = Signal::new();
pub static OTA_PAUSE_MQTT: Signal<CriticalSectionRawMutex, ()> = Signal::new();
/// Event-driven webhook alert wakeup for `chain_task` (<50ms latency instead of 5s polling).
pub static ALERT_SIG: Signal<CriticalSectionRawMutex, ()> = Signal::new();

pub static OTA_LAST_ERR: Core0Mutex<String<48>> = Core0Mutex::new(String::new());
pub static FAILOVER_REASON: Core0Mutex<String<32>> = Core0Mutex::new(String::new());
pub static LAST_SHARE_ERR: Core0Mutex<String<64>> = Core0Mutex::new(String::new());
pub static ALT_OTA_META: Core0Mutex<AltSlotMeta> = Core0Mutex::new(AltSlotMeta {
    slot: "",
    version: String::new(),
    build_date: String::new(),
    valid: false,
});
pub static WIFI_SCAN_JSON: Core0Mutex<Option<alloc::boxed::Box<String<512>>>> =
    Core0Mutex::new(None);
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
pub type OtaUrlReq = (String<256>, Option<[u8; 32]>, Option<[u8; 32]>);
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
    if enabled
        && ALERT_QUEUE
            .try_send(alloc::boxed::Box::new((
                cyd_miner_rs::hstr(title),
                cyd_miner_rs::hstr(body),
            )))
            .is_ok()
    {
        ALERT_SIG.signal(());
    }
}

pub static SHARED_ENV: Core0Mutex<EnvSnapshot> = Core0Mutex::new(EnvSnapshot::new());
pub static SHARED_ENV_HIST: Core0Mutex<Option<alloc::boxed::Box<EnvHistory>>> =
    Core0Mutex::new(None);

pub static mut APP_CORE_STACK: CoreStack<4096> = CoreStack::new();
/// 18 sockets: 4 HTTP + Stratum + MQTT + Chain/Alert + Env QNH + mDNS + SNTP + UDP 33339 + DNS/DHCP + Pool probe + OTA + spare.
pub static NET_RESOURCES: StaticCell<StackResources<18>> = StaticCell::new();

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
        let mut dhcp = embassy_net::DhcpConfig::default();
        let h = cfg.resolved_hostname();
        if !h.is_empty() {
            dhcp.hostname = h.as_str().try_into().ok();
        }
        embassy_net::ConfigV4::Dhcp(dhcp)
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
    let _ = enter_flash_pause_bounded(250).await;
}

/// Bounded Core 1 park for graceful reboot: if Core 1 is wedged in HW SHA BUSY, pulses
/// `reset_sha_peripheral()` after `max_ms` instead of deadlocking shutdown.
pub async fn enter_flash_pause_bounded(max_ms: u32) -> bool {
    if !CORE1_STARTED.load(Ordering::Acquire) {
        return true;
    }
    FLASH_PAUSE.store(true, Ordering::Release);
    abort_hw_mining();
    for _ in 0..max_ms {
        if CORE1_PAUSED.load(Ordering::Acquire) {
            return true;
        }
        abort_hw_mining();
        Timer::after(Duration::from_millis(1)).await;
    }
    cyd_miner_rs::hw::reset_sha_peripheral();
    for _ in 0..40 {
        if CORE1_PAUSED.load(Ordering::Acquire) {
            return true;
        }
        abort_hw_mining();
        Timer::after(Duration::from_millis(1)).await;
    }
    false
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
    let is_block = hash_meets_nbits(hash, &work.nbits);
    if is_block {
        // Keep Core 1's 4 KB stack free of float formatting/heap allocs; Core 0 emits the webhook alert.
        BLOCKS_FOUND.fetch_add(1, Ordering::AcqRel);
        set_evt(EVT_BLOCK_FLASH);
        UDP_CELEBRATE_BLOCK.store(true, Ordering::Release);
        UDP_CELEBRATE_SIG.signal(());
    }
    if POOL_CONNECTED.load(Ordering::Relaxed) && (is_block || diff >= work.pool_diff) {
        let item = ShareSubmit {
            job_id: work.job_id.clone(),
            en2_hex: work.extranonce2_hex.clone(),
            ntime_hex: work.ntime_hex.clone(),
            nonce,
            version_bits,
            pool_diff: work.pool_diff,
            share_diff: diff,
        };
        let pushed = critical_section::with(|cs| {
            let mut q = SHARE_QUEUE.borrow(cs).borrow_mut();
            if q.is_full() {
                // Never drop a winning block or higher-difficulty share behind low-diff backlog.
                if let Some((min_idx, min_diff)) = q
                    .iter()
                    .enumerate()
                    .map(|(i, s)| (i, s.share_diff))
                    .min_by(|a, b| a.1.total_cmp(&b.1))
                    && (is_block || diff > min_diff)
                {
                    q[min_idx] = item;
                    return true;
                }
                return false;
            }
            q.push(item).is_ok()
        });
        if pushed {
            SHARE_SIGNAL.signal(());
        }
    }
}

pub fn with_config<R>(f: impl FnOnce(&MinerConfig) -> R) -> R {
    SHARED_CFG.with(|g| f(g.as_deref().expect("cfg init")))
}

#[allow(clippy::large_stack_frames)]
pub fn read_config() -> MinerConfig {
    with_config(Clone::clone)
}

#[allow(clippy::large_stack_frames)]
pub fn read_telemetry() -> WebTelemetry {
    SHARED_TELEMETRY.with(|g| g.as_deref().cloned().unwrap_or_default())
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
            tls_pin: c.active_mqtt_tls_pin(),
        })
    })
}

pub fn read_history() -> HistorySnapshot {
    SHARED_HISTORY.with(Clone::clone)
}

pub fn read_env() -> EnvSnapshot {
    SHARED_ENV.with(|e| *e)
}

pub fn read_env_history() -> EnvHistory {
    SHARED_ENV_HIST.with(|h| h.as_deref().copied().unwrap_or_else(EnvHistory::new))
}

#[allow(clippy::large_stack_frames)]
pub fn read_scan_json() -> String<512> {
    WIFI_SCAN_JSON.with(|g| match g.as_deref() {
        Some(s) if !s.is_empty() => s.clone(),
        _ => cyd_miner_rs::hstr("[]"),
    })
}
