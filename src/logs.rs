//! Zero-alloc circular log ring buffer forwarding `log` records to both UART and `/api/logs`.

use core::cell::RefCell;
use core::fmt::Write;
use critical_section::Mutex as CsMutex;
use heapless::String;
use log::{Level, LevelFilter, Log, Metadata, Record};

const RING_CAP: usize = 2048;

struct ByteRing {
    buf: [u8; RING_CAP],
    head: usize,
    len: usize,
    total_written: usize,
}

impl ByteRing {
    const fn new() -> Self {
        Self {
            buf: [0u8; RING_CAP],
            head: 0,
            len: 0,
            total_written: 0,
        }
    }

    fn push_bytes(&mut self, mut bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        self.total_written = self.total_written.wrapping_add(bytes.len());
        if bytes.len() >= RING_CAP {
            bytes = &bytes[bytes.len() - RING_CAP..];
            self.buf.copy_from_slice(bytes);
            self.head = 0;
            self.len = RING_CAP;
            return;
        }
        let n = bytes.len();
        let tail = (self.head + self.len) % RING_CAP;
        let first = n.min(RING_CAP - tail);
        self.buf[tail..tail + first].copy_from_slice(&bytes[..first]);
        if first < n {
            self.buf[..n - first].copy_from_slice(&bytes[first..]);
        }
        let new_len = self.len + n;
        if new_len > RING_CAP {
            self.head = (self.head + new_len - RING_CAP) % RING_CAP;
            self.len = RING_CAP;
        } else {
            self.len = new_len;
        }
    }
}

static LOG_RING: CsMutex<RefCell<ByteRing>> = CsMutex::new(RefCell::new(ByteRing::new()));

struct RingLogger;

impl Log for RingLogger {
    fn enabled(&self, _metadata: &Metadata) -> bool {
        true
    }

    fn log(&self, record: &Record) {
        let lvl = match record.level() {
            Level::Error => 'E',
            Level::Warn => 'W',
            Level::Info => 'I',
            Level::Debug => 'D',
            Level::Trace => 'T',
        };
        let mut line: String<192> = String::new();
        let _ = write!(line, "[{}] {}", lvl, record.args());
        if line.len() >= line.capacity() {
            let _ = line.pop();
        }
        let _ = line.push('\n');
        let txt = line.as_str();
        critical_section::with(|cs| {
            LOG_RING.borrow(cs).borrow_mut().push_bytes(txt.as_bytes());
        });
        #[cfg(target_arch = "xtensa")]
        esp_println::print!("{}", txt);
    }

    fn flush(&self) {}
}

static LOGGER: RingLogger = RingLogger;

/// Install the combined UART + circular buffer logger.
pub fn init_logger(level: LevelFilter) {
    unsafe {
        let _ = log::set_logger_racy(&LOGGER);
        log::set_max_level_racy(level);
    }
}

/// Append raw bytes directly to the log ring (useful in host tests).
#[cfg(any(test, not(target_arch = "xtensa")))]
pub fn push_log_bytes_for_test(bytes: &[u8]) {
    critical_section::with(|cs| LOG_RING.borrow(cs).borrow_mut().push_bytes(bytes));
}

/// Clear the log ring and incident ring (host tests).
#[cfg(any(test, not(target_arch = "xtensa")))]
pub fn clear_logs_for_test() {
    critical_section::with(|cs| {
        *LOG_RING.borrow(cs).borrow_mut() = ByteRing::new();
        *INCIDENTS.borrow(cs).borrow_mut() = IncidentRing::new();
    });
}

/// Copy complete buffered log lines into `out` via chunked snapshots (never holds ISRs masked across 2 KB).
pub fn read_logs(out: &mut dyn Write) {
    read_logs_chunked(|s| {
        let _ = out.write_str(s);
    });
}

/// Stream buffered log lines in 128-byte snapshots outside the critical section using a monotonic
/// byte sequence cursor so concurrent writes never shift or drop unread chunks.
pub fn read_logs_chunked(mut emit: impl FnMut(&str)) {
    let mut snap = [0u8; 128];
    let mut read_seq: Option<usize> = None;
    loop {
        let (n, done) = critical_section::with(|cs| {
            let ring = LOG_RING.borrow(cs).borrow();
            if ring.len == 0 {
                return (0, true);
            }
            let oldest_seq = ring.total_written.wrapping_sub(ring.len);
            let first_len = ring.len.min(RING_CAP - ring.head);
            let s1 = &ring.buf[ring.head..ring.head + first_len];
            let s2 = &ring.buf[..ring.len - first_len];

            let mut cur_off = match read_seq {
                None => {
                    // When wrapped full, drop any partial leading line before the first `\n`.
                    if ring.len == RING_CAP {
                        s1.iter()
                            .position(|&b| b == b'\n')
                            .map(|nl| nl + 1)
                            .or_else(|| {
                                s2.iter()
                                    .position(|&b| b == b'\n')
                                    .map(|nl| s1.len() + nl + 1)
                            })
                            .unwrap_or(0)
                    } else {
                        0
                    }
                }
                Some(seq) => {
                    let delta = seq.wrapping_sub(oldest_seq);
                    if delta > ring.len {
                        // Reader fell behind a wrap — advance to oldest valid line boundary.
                        s1.iter()
                            .position(|&b| b == b'\n')
                            .map(|nl| nl + 1)
                            .or_else(|| {
                                s2.iter()
                                    .position(|&b| b == b'\n')
                                    .map(|nl| s1.len() + nl + 1)
                            })
                            .unwrap_or(0)
                    } else {
                        delta
                    }
                }
            };

            if cur_off >= ring.len {
                return (0, true);
            }
            let avail = ring.len - cur_off;
            let want = avail.min(snap.len());
            for (i, dst) in snap[..want].iter_mut().enumerate() {
                let idx = cur_off + i;
                *dst = if idx < s1.len() {
                    s1[idx]
                } else {
                    s2[idx - s1.len()]
                };
            }
            // Trim trailing incomplete UTF-8 lead bytes so we never split a multi-byte char across chunks.
            let mut take = want;
            if take == snap.len() && cur_off + take < ring.len {
                let mut back = 0usize;
                while back < 3 && back < take && (snap[take - 1 - back] & 0xC0) == 0x80 {
                    back += 1;
                }
                if back < take {
                    let lead = snap[take - 1 - back];
                    let expected = if lead < 0x80 {
                        1
                    } else if (lead & 0xE0) == 0xC0 {
                        2
                    } else if (lead & 0xF0) == 0xE0 {
                        3
                    } else if (lead & 0xF8) == 0xF0 {
                        4
                    } else {
                        1
                    };
                    if back + 1 < expected {
                        take -= back + 1;
                    }
                }
            }
            if take == 0 {
                take = want;
            }
            cur_off += take;
            read_seq = Some(oldest_seq.wrapping_add(cur_off));
            (take, cur_off >= ring.len)
        });
        if n > 0 {
            for chunk in snap[..n].utf8_chunks() {
                if !chunk.valid().is_empty() {
                    emit(chunk.valid());
                }
                if !chunk.invalid().is_empty() {
                    emit("\u{FFFD}");
                }
            }
        }
        if done || n == 0 {
            break;
        }
    }
}

/// Compact 8-entry in-memory incident ring (pool failovers, Wi-Fi drops, HW stalls, OTA errors) for `/api/diag`.
#[derive(Clone, Copy)]
struct Incident {
    uptime_s: u32,
    len: u8,
    tag: [u8; 40],
}

impl Incident {
    const EMPTY: Self = Self {
        uptime_s: 0,
        len: 0,
        tag: [0u8; 40],
    };

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.tag[..self.len as usize]).unwrap_or("")
    }
}

struct IncidentRing {
    items: [Incident; 8],
    next: usize,
    count: usize,
}

impl IncidentRing {
    const fn new() -> Self {
        Self {
            items: [Incident::EMPTY; 8],
            next: 0,
            count: 0,
        }
    }
}

static INCIDENTS: CsMutex<RefCell<IncidentRing>> = CsMutex::new(RefCell::new(IncidentRing::new()));

pub fn record_incident(uptime_s: u32, tag: &str) {
    let trimmed = crate::truncate_utf8(tag, 40);
    let mut entry = Incident {
        uptime_s,
        len: trimmed.len() as u8,
        tag: [0u8; 40],
    };
    entry.tag[..trimmed.len()].copy_from_slice(trimmed.as_bytes());
    critical_section::with(|cs| {
        let mut r = INCIDENTS.borrow(cs).borrow_mut();
        let idx = r.next % 8;
        r.items[idx] = entry;
        r.next = (idx + 1) % 8;
        if r.count < 8 {
            r.count += 1;
        }
    });
}

pub fn write_incidents_json(out: &mut dyn Write) {
    let mut tmp = [Incident::EMPTY; 8];
    let n = critical_section::with(|cs| {
        let r = INCIDENTS.borrow(cs).borrow();
        let cnt = r.count.min(8);
        let start = if cnt < 8 { 0 } else { r.next % 8 };
        for (dst, i) in tmp.iter_mut().zip(0..cnt) {
            *dst = r.items[(start + i) % 8];
        }
        cnt
    });
    let _ = out.write_char('[');
    for (i, inc) in tmp.iter().take(n).enumerate() {
        if i > 0 {
            let _ = out.write_char(',');
        }
        let _ = write!(out, "{{\"up\":{},\"tag\":", inc.uptime_s);
        let _ = crate::write_json_str(out, inc.as_str());
        let _ = out.write_char('}');
    }
    let _ = out.write_char(']');
}
