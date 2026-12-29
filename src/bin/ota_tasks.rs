use core::sync::atomic::Ordering;
use cyd_miner_rs::logs::record_incident;
use cyd_miner_rs::ota::{rollback_ota_slot, stream_ota_from_url, stream_ota_upload};
use embassy_net::Stack;
use embassy_net::tcp::TcpSocket;
use embassy_time::{Duration, Instant, Timer};
use heapless::String;
use log::{info, warn};

use crate::state::*;

pub enum OtaJob<'a, 's> {
    Upload(&'a mut TcpSocket<'s>, &'a [u8], usize, Option<&'a str>),
    Url(Stack<'static>, &'a str),
}

struct OtaActiveGuard {
    keep_for_reboot: bool,
}
impl Drop for OtaActiveGuard {
    fn drop(&mut self) {
        if !self.keep_for_reboot {
            OTA_ACTIVE.store(false, Ordering::Release);
        }
    }
}

fn on_ota_progress(pct: u8) {
    OTA_PROGRESS_PCT.store(pct as u32, Ordering::Release);
}

pub fn ota_progress_opt() -> Option<u8> {
    let st = OTA_STATE.load(Ordering::Acquire);
    let busy = OTA_ACTIVE.load(Ordering::Acquire)
        || matches!(st, OTA_ST_QUEUED | OTA_ST_ACTIVE | OTA_ST_REBOOTING);
    if !busy {
        return None;
    }
    let raw = OTA_PROGRESS_PCT.load(Ordering::Acquire);
    Some(if raw == 255 { 0 } else { raw.min(100) as u8 })
}

#[allow(clippy::large_stack_frames)]
pub fn queue_ota_url(
    url: String<256>,
    sha_opt: Option<[u8; 32]>,
    sig_opt: Option<[u8; 32]>,
) -> Result<(), &'static str> {
    if AP_MODE.get() {
        return Err("ota url unavailable in AP mode");
    }
    let st = OTA_STATE.load(Ordering::Acquire);
    if OTA_ACTIVE.load(Ordering::Acquire)
        || matches!(st, OTA_ST_QUEUED | OTA_ST_ACTIVE | OTA_ST_REBOOTING)
    {
        return Err("ota already in progress");
    }
    let (req_sha, hmac_req) =
        with_config(|c| (c.ota_require_sha256, c.active_ota_hmac_key().is_some()));
    if req_sha && sha_opt.is_none() {
        return Err("sha256 required by config");
    }
    if hmac_req && sig_opt.is_none() {
        return Err("firmware hmac signature required");
    }
    OTA_STATE.store(OTA_ST_QUEUED, Ordering::Release);
    OTA_PROGRESS_PCT.store(0, Ordering::Release);
    OTA_LAST_ERR.with_mut(|e| e.clear());
    if OTA_URL_REQ
        .try_send(alloc::boxed::Box::new((url, sha_opt, sig_opt)))
        .is_err()
    {
        OTA_STATE.store(OTA_ST_IDLE, Ordering::Release);
        OTA_PROGRESS_PCT.store(255, Ordering::Release);
        return Err("ota already queued");
    }
    Ok(())
}

#[allow(clippy::large_stack_frames)]
pub async fn run_ota_job(
    job: OtaJob<'_, '_>,
    sha_opt: Option<[u8; 32]>,
    sig_opt: Option<[u8; 32]>,
) -> Result<usize, &'static str> {
    let (req_sha, hmac_key): (bool, Option<String<32>>) = with_config(|c| {
        (
            c.ota_require_sha256,
            c.active_ota_hmac_key().map(cyd_miner_rs::hstr),
        )
    });
    if req_sha && sha_opt.is_none() {
        return Err("sha256 required by config");
    }
    let expected_hmac = match (hmac_key.as_deref(), sig_opt) {
        (Some(k), Some(sig)) => Some((k.as_bytes(), sig)),
        (Some(_), None) => return Err("firmware hmac signature required"),
        (None, _) => None,
    };
    if OTA_ACTIVE
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err("ota already in progress");
    }
    let mut ota_guard = OtaActiveGuard {
        keep_for_reboot: false,
    };
    OTA_STATE.store(OTA_ST_ACTIVE, Ordering::Release);
    OTA_LAST_ERR.with_mut(|e| e.clear());

    // Wake BOTH Stratum TLS and mqtts:// on separate signals so neither steals the other's waker.
    OTA_PAUSE_STRATUM.signal(());
    OTA_PAUSE_MQTT.signal(());
    cyd_miner_rs::sdlog::sd_csv_flush().await;
    // Wait until persistent TLS sessions actually drop their 17.6 KB buffers (up to 2.5 s).
    for _ in 0..250 {
        if cyd_miner_rs::ACTIVE_PERSISTENT_TLS.load(Ordering::Acquire) == 0 {
            break;
        }
        Timer::after(Duration::from_millis(10)).await;
    }

    let _gate = cyd_miner_rs::TLS_GATE.lock().await;
    let _tls_active = cyd_miner_rs::TlsActiveGuard::enter();
    cyd_miner_rs::hw::record_phase(
        cyd_miner_rs::hw::PHASE_OTA,
        Instant::now().as_secs() as u32,
    );
    let mut fguard = SHARED_FLASH.lock().await;
    let Some(ref mut flash) = *fguard else {
        OTA_STATE.store(OTA_ST_ERROR, Ordering::Release);
        OTA_LAST_ERR.with_mut(|e| *e = cyd_miner_rs::hstr("flash busy"));
        OTA_PROGRESS_PCT.store(255, Ordering::Release);
        return Err("flash busy");
    };
    OTA_PROGRESS_PCT.store(0, Ordering::Release);
    let res = match job {
        OtaJob::Upload(sock, init_body, cl, boundary) => alloc::boxed::Box::pin(stream_ota_upload(
            sock,
            flash,
            init_body,
            cl,
            boundary,
            sha_opt,
            expected_hmac,
            enter_flash_pause,
            exit_flash_pause,
            on_ota_progress,
        ))
        .await,
        OtaJob::Url(stack, url) => alloc::boxed::Box::pin(stream_ota_from_url(
            stack,
            flash,
            url,
            sha_opt,
            expected_hmac,
            enter_flash_pause,
            exit_flash_pause,
            on_ota_progress,
        ))
        .await,
    };
    match res {
        Ok(_) => {
            // Keep OTA_ACTIVE=true through the 300-500ms pre-reboot window so a second OTA cannot race.
            ota_guard.keep_for_reboot = true;
            OTA_PROGRESS_PCT.store(100, Ordering::Release);
            OTA_STATE.store(OTA_ST_REBOOTING, Ordering::Release);
        }
        Err(msg) => {
            let touched_flash = OTA_PROGRESS_PCT.load(Ordering::Acquire) > 0;
            OTA_PROGRESS_PCT.store(255, Ordering::Release);
            OTA_STATE.store(OTA_ST_ERROR, Ordering::Release);
            OTA_LAST_ERR.with_mut(|e| *e = cyd_miner_rs::hstr(msg));
            // Only clear ALT_OTA_META if flash writes actually began (don't wipe valid rollback metadata on pre-flash DNS/404 errors).
            if touched_flash {
                ALT_OTA_META.with_mut(|m| {
                    m.valid = false;
                    m.version.clear();
                    m.build_date.clear();
                });
            }
        }
    }
    res
}

/// Background worker for async `POST /api/ota_url` (`202 Accepted`): frees the HTTP socket immediately
/// and tracks progress/errors via `OTA_STATE` + `OTA_PROGRESS_PCT` (`GET /api/system/update`).
#[allow(clippy::large_stack_frames)]
#[embassy_executor::task]
pub async fn ota_url_worker_task(stack: Stack<'static>) {
    loop {
        let req = OTA_URL_REQ.receive().await;
        let (url, sha_opt, sig_opt) = *req;
        info!("Async URL OTA starting: {}", url);
        match alloc::boxed::Box::pin(run_ota_job(OtaJob::Url(stack, &url), sha_opt, sig_opt)).await
        {
            Ok(n) => {
                info!("Async URL OTA complete ({} bytes), scheduling reboot", n);
                Timer::after(Duration::from_millis(500)).await;
                set_evt(EVT_REBOOT);
            }
            Err(e) => {
                warn!("Async URL OTA failed: {}", e);
                record_incident(Instant::now().as_secs() as u32, e);
            }
        }
    }
}

pub async fn run_ota_rollback() -> Result<&'static str, &'static str> {
    if OTA_ACTIVE
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err("ota already in progress");
    }
    let mut ota_guard = OtaActiveGuard {
        keep_for_reboot: false,
    };
    cyd_miner_rs::sdlog::sd_csv_flush().await;
    let _gate = cyd_miner_rs::TLS_GATE.lock().await;
    let mut fguard = SHARED_FLASH.lock().await;
    let Some(ref mut flash) = *fguard else {
        return Err("flash busy");
    };
    let res = rollback_ota_slot(flash, enter_flash_pause, exit_flash_pause).await;
    if res.is_ok() {
        ota_guard.keep_for_reboot = true;
        OTA_STATE.store(OTA_ST_REBOOTING, Ordering::Release);
    }
    res
}
