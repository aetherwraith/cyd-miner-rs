use core::cell::{Cell, RefCell};
use core::sync::atomic::{AtomicBool, AtomicI8, AtomicU32, Ordering};
use critical_section::Mutex as CsMutex;
use cyd_miner_rs::config::MinerConfig;
use cyd_miner_rs::env::{EnvHistory, EnvSnapshot};
use cyd_miner_rs::mqtt::{MqttCmd, MqttConnCfg};
use cyd_miner_rs::sha256_miner::{abort_hw_mining, hash_to_difficulty};
use cyd_miner_rs::stratum::{PreparedWork, hash_meets_nbits};
use cyd_miner_rs::web::{ConfigPatch, HistorySnapshot, NotableShare, PreviewPatch, WebTelemetry};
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

// Shared telemetry & mining state
pub static SW_HASHES: AtomicU32 = AtomicU32::new(0);
pub static HW_HASHES: AtomicU32 = AtomicU32::new(0);
pub static BEST_DIFF: CsMutex<Cell<f64>> = CsMutex::new(Cell::new(0.0));
pub static SESSION_BEST: CsMutex<Cell<f64>> = CsMutex::new(Cell::new(0.0));
pub static POOL_DIFF: CsMutex<Cell<f64>> = CsMutex::new(Cell::new(1.0));
pub static SHARES_OK: AtomicU32 = AtomicU32::new(0);
pub static SHARES_REJ: AtomicU32 = AtomicU32::new(0);
pub static SHARES_STALE: AtomicU32 = AtomicU32::new(0);
pub static OTA_PROGRESS_PCT: AtomicU32 = AtomicU32::new(255);
pub static THERMAL_THROTTLE: AtomicBool = AtomicBool::new(false);
pub static POOL_PING_MS: AtomicU32 = AtomicU32::new(0);
pub static USING_BACKUP: AtomicBool = AtomicBool::new(false);
pub static SHARE_FLASH: AtomicBool = AtomicBool::new(false);
pub static BOOT_EPOCH_SECS: AtomicU32 = AtomicU32::new(0);
pub static JOBS_RECV: AtomicU32 = AtomicU32::new(0);
pub static WIFI_CONNECTED: AtomicBool = AtomicBool::new(false);
pub static POOL_CONNECTED: AtomicBool = AtomicBool::new(false);
pub static WORK_GEN: AtomicU32 = AtomicU32::new(0);
pub static CONFIG_DIRTY: AtomicBool = AtomicBool::new(false);
pub static WIFI_RECONNECT: AtomicBool = AtomicBool::new(false);
pub static POOL_RECONNECT: AtomicBool = AtomicBool::new(false);
pub static CORE1_STARTED: AtomicBool = AtomicBool::new(false);
pub static FLASH_PAUSE: AtomicBool = AtomicBool::new(false);
pub static CORE1_PAUSED: AtomicBool = AtomicBool::new(false);
pub static BRIGHTNESS_PCT: AtomicU32 = AtomicU32::new(25);
pub static IDENTIFY_REQ: AtomicBool = AtomicBool::new(false);
pub static BLOCK_HEIGHT: AtomicU32 = AtomicU32::new(0);
pub static FAST_FEE_SAT: AtomicU32 = AtomicU32::new(0);
pub static BTC_PRICE: AtomicU32 = AtomicU32::new(0);
pub static SCREEN_CMD: AtomicU32 = AtomicU32::new(0); // 1=on, 2=off
pub static HAS_DUAL_OTA: AtomicBool = AtomicBool::new(false);
pub static REBOOT_REQ: AtomicBool = AtomicBool::new(false);
pub static FACTORY_RESET_REQ: AtomicBool = AtomicBool::new(false);
pub static CFG_GEN: AtomicU32 = AtomicU32::new(1);
pub static AP_MODE: AtomicBool = AtomicBool::new(false);
pub static STA_FALLBACK_AP: AtomicBool = AtomicBool::new(false);
pub static OTA_ACTIVE: AtomicBool = AtomicBool::new(false);
pub static BLOCKS_FOUND: AtomicU32 = AtomicU32::new(0);
pub static BLOCK_FOUND_FLASH: AtomicBool = AtomicBool::new(false);
pub static NET_DIFF: CsMutex<Cell<f64>> = CsMutex::new(Cell::new(0.0));
pub static WIFI_RSSI: AtomicI8 = AtomicI8::new(0);
pub static FAILOVER_RETRY_S: AtomicU32 = AtomicU32::new(0);
pub static FAILOVER_REASON: CsMutex<RefCell<String<32>>> = CsMutex::new(RefCell::new(String::new()));
pub static LAST_SHARE_ERR: CsMutex<RefCell<String<64>>> = CsMutex::new(RefCell::new(String::new()));
pub static TOUCH_CAL_REQ: AtomicBool = AtomicBool::new(false);
pub static HW_THERMAL_SLEEP: AtomicBool = AtomicBool::new(false);
pub static ROLL_EN2_REQ: AtomicBool = AtomicBool::new(false);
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
pub static STATS_RESET_REQ: AtomicBool = AtomicBool::new(false);

pub static WIFI_SCAN_JSON: Mutex<CriticalSectionRawMutex, String<512>> = Mutex::new(String::new());
pub static OTA_SLOT: Mutex<CriticalSectionRawMutex, &'static str> = Mutex::new("factory");
pub static SHARED_FLASH: Mutex<CriticalSectionRawMutex, Option<Flash<'static, Blocking>>> =
    Mutex::new(None);
pub static PENDING_MQTT_CMD: Channel<CriticalSectionRawMutex, MqttCmd, 4> = Channel::new();
pub static SHARED_CFG: CsMutex<RefCell<Option<MinerConfig>>> = CsMutex::new(RefCell::new(None));
pub static SHARED_TELEMETRY: CsMutex<RefCell<Option<WebTelemetry>>> = CsMutex::new(RefCell::new(None));
pub static SHARED_HISTORY: CsMutex<RefCell<HistorySnapshot>> = CsMutex::new(RefCell::new(HistorySnapshot {
    rate_1m: [0; 60],
    temp_1m: [0; 60],
    count: 0,
    notable: [NotableShare {
        uptime_s: 0,
        diff: 0.0,
        accepted: false,
    }; 8],
    notable_len: 0,
}));
pub static OK_WORK_DIFF: CsMutex<Cell<f64>> = CsMutex::new(Cell::new(0.0));
pub static PENDING_WEB_PATCH: Channel<CriticalSectionRawMutex, alloc::boxed::Box<ConfigPatch>, 2> =
    Channel::new();
pub static PENDING_PREVIEW: Channel<CriticalSectionRawMutex, PreviewPatch, 4> = Channel::new();
pub static RECONNECT_TARGET: Mutex<CriticalSectionRawMutex, Option<(String<64>, u16)>> =
    Mutex::new(None);
pub static CURRENT_WORK: CsMutex<RefCell<Option<PreparedWork>>> = CsMutex::new(RefCell::new(None));
pub static SHARE_QUEUE: CsMutex<RefCell<Vec<ShareSubmit, 8>>> = CsMutex::new(RefCell::new(Vec::new()));
pub static SHARE_SIGNAL: Signal<CriticalSectionRawMutex, ()> = Signal::new();
pub static UDP_CELEBRATE_SIG: Signal<CriticalSectionRawMutex, ()> = Signal::new();
pub static UDP_CELEBRATE_BLOCK: AtomicBool = AtomicBool::new(false);
pub static ALERT_QUEUE: Channel<CriticalSectionRawMutex, (String<32>, String<96>), 4> =
    Channel::new();

pub fn queue_alert(title: &str, body: &str) {
    let enabled = with_config(|c| !c.alert_url.is_empty());
    if enabled {
        let _ = ALERT_QUEUE.try_send((cyd_miner_rs::hstr(title), cyd_miner_rs::hstr(body)));
    }
}
pub static SHARED_ENV: CsMutex<RefCell<EnvSnapshot>> = CsMutex::new(RefCell::new(EnvSnapshot {
    connected: false,
    sensor: cyd_miner_rs::env::SensorKind::None,
    i2c_addr: 0,
    sda_pin: 22,
    scl_pin: 27,
    raw_temp_c: 0.0,
    temp_c: 0.0,
    humidity_pct: 0.0,
    pressure_hpa: 0.0,
    altitude_m: 0.0,
    qnh_hpa: 1013.25,
    gas_kohm: 0.0,
    voc_baseline_kohm: 0.0,
    iaq_score: 0,
    dew_point_c: 0.0,
    pressure_delta_3h: 0.0,
    storm_alert: false,
    min_temp_c: 999.0,
    max_temp_c: -999.0,
    min_temp_hhmm: cyd_miner_rs::env::NO_HHMM,
    max_temp_hhmm: cyd_miner_rs::env::NO_HHMM,
    min_press_hpa: 9999.0,
    max_press_hpa: 0.0,
    min_press_hhmm: cyd_miner_rs::env::NO_HHMM,
    max_press_hhmm: cyd_miner_rs::env::NO_HHMM,
    min_hum_pct: 100.0,
    max_hum_pct: 0.0,
    min_hum_hhmm: cyd_miner_rs::env::NO_HHMM,
    max_hum_hhmm: cyd_miner_rs::env::NO_HHMM,
    extremes_valid: false,
    qnh_synced: false,
    sample_count: 0,
}));
pub static SHARED_ENV_HIST: CsMutex<RefCell<EnvHistory>> = CsMutex::new(RefCell::new(EnvHistory {
    press_5m: [0; 36],
    press_count: 0,
    press_idx: 0,
    temp_24h: [0; 48],
    press_24h: [0; 48],
    spark_count: 0,
    spark_idx: 0,
}));

pub static mut APP_CORE_STACK: CoreStack<4096> = CoreStack::new();
pub static NET_RESOURCES: StaticCell<StackResources<14>> = StaticCell::new();

pub const fn disp_rotation(flip: bool) -> Rotation {
    if flip {
        Rotation::Deg270
    } else {
        Rotation::Deg90
    }
}

pub fn build_sta_v4(cfg: &MinerConfig) -> embassy_net::ConfigV4 {
    if let Ok(ip) = cfg.static_ip.trim().parse::<embassy_net::Ipv4Address>() {
        let prefix = cyd_miner_rs::mask_to_prefix(&cfg.static_mask).unwrap_or(24);
        let gateway = cfg.static_gw.trim().parse::<embassy_net::Ipv4Address>().ok();
        let mut static_cfg = embassy_net::StaticConfigV4 {
            address: embassy_net::Ipv4Cidr::new(ip, prefix),
            gateway,
            dns_servers: Default::default(),
        };
        if let Ok(d) = cfg.static_dns.trim().parse::<embassy_net::Ipv4Address>() {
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
    while FLASH_PAUSE.load(Ordering::Acquire) {}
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
        BLOCKS_FOUND.fetch_add(1, Ordering::AcqRel);
        BLOCK_FOUND_FLASH.store(true, Ordering::Release);
        UDP_CELEBRATE_BLOCK.store(true, Ordering::Release);
        UDP_CELEBRATE_SIG.signal(());
        let host = with_config(|c| c.resolved_hostname());
        let mut bmsg: String<96> = String::new();
        let _ = core::fmt::write(
            &mut bmsg,
            format_args!("{} found a block! (diff {:.2})", host, diff),
        );
        queue_alert("BLOCK FOUND!", &bmsg);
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
    critical_section::with(|cs| {
        let g = SHARED_CFG.borrow(cs).borrow();
        f(g.as_ref().expect("cfg init"))
    })
}

pub fn read_telemetry() -> WebTelemetry {
    critical_section::with(|cs| SHARED_TELEMETRY.borrow(cs).borrow().clone()).unwrap_or_default()
}

pub fn read_config() -> MinerConfig {
    with_config(|c| c.clone())
}

pub fn read_mqtt_conn() -> Option<MqttConnCfg> {
    with_config(|c| {
        if !c.mqtt_enabled || c.mqtt_host.trim().is_empty() {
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
    critical_section::with(|cs| SHARED_HISTORY.borrow(cs).borrow().clone())
}

pub fn read_env() -> EnvSnapshot {
    critical_section::with(|cs| *SHARED_ENV.borrow(cs).borrow())
}

pub fn read_env_history() -> EnvHistory {
    critical_section::with(|cs| *SHARED_ENV_HIST.borrow(cs).borrow())
}

pub fn read_scan_json() -> String<512> {
    WIFI_SCAN_JSON
        .try_lock()
        .map(|g| {
            if g.is_empty() {
                cyd_miner_rs::hstr("[]")
            } else {
                g.clone()
            }
        })
        .unwrap_or_else(|_| cyd_miner_rs::hstr("[]"))
}
