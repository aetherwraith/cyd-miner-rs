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
}

impl ByteRing {
    const fn new() -> Self {
        Self {
            buf: [0u8; RING_CAP],
            head: 0,
            len: 0,
        }
    }

    fn push_bytes(&mut self, mut bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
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

    fn append_utf8_to(&self, out: &mut dyn Write) {
        if self.len == 0 {
            return;
        }
        let first_len = self.len.min(RING_CAP - self.head);
        let s1 = &self.buf[self.head..self.head + first_len];
        let s2 = &self.buf[..self.len - first_len];

        // When wrapped full, drop any partial leading line before the first `\n`.
        let skip = if self.len == RING_CAP {
            s1.iter()
                .position(|&b| b == b'\n')
                .map(|nl| nl + 1)
                .or_else(|| s2.iter().position(|&b| b == b'\n').map(|nl| s1.len() + nl + 1))
                .unwrap_or(0)
        } else {
            0
        };
        let (p1, p2) = if skip <= s1.len() {
            (&s1[skip..], s2)
        } else {
            (&[][..], &s2[skip - s1.len()..])
        };

        let mut push_valid = |slice: &[u8]| {
            for chunk in slice.utf8_chunks() {
                if out.write_str(chunk.valid()).is_err() {
                    return false;
                }
                if !chunk.invalid().is_empty() && out.write_char('\u{FFFD}').is_err() {
                    return false;
                }
            }
            true
        };

        if p2.is_empty() {
            let _ = push_valid(p1);
            return;
        }

        // Preserve any multi-byte UTF-8 sequence split across the ring wrap boundary.
        let mut split = 0usize;
        for chunk in p1.utf8_chunks() {
            let ok = chunk.valid().len();
            if split + ok == p1.len() {
                split = p1.len();
                break;
            }
            if split + ok + chunk.invalid().len() == p1.len() && chunk.invalid().len() < 4 {
                split += ok;
                break;
            }
            split += ok + chunk.invalid().len();
        }
        if !push_valid(&p1[..split]) {
            return;
        }
        let tail1 = &p1[split..];
        if tail1.is_empty() {
            let _ = push_valid(p2);
            return;
        }
        // Only pull leading UTF-8 continuation bytes (`10xxxxxx`, at most 3) from `p2` so we
        // never slice a subsequent multi-byte character in `p2` in half.
        let mut take2 = 0usize;
        while take2 < p2.len() && take2 < 3 && (p2[take2] & 0xC0) == 0x80 {
            take2 += 1;
        }
        let mut seam = [0u8; 7];
        seam[..tail1.len()].copy_from_slice(tail1);
        seam[tail1.len()..tail1.len() + take2].copy_from_slice(&p2[..take2]);
        if push_valid(&seam[..tail1.len() + take2]) {
            let _ = push_valid(&p2[take2..]);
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

/// Copy complete buffered log lines into `out` (fast memory writer, e.g. HTTP `/api/logs`).
pub fn read_logs(out: &mut dyn Write) {
    critical_section::with(|cs| LOG_RING.borrow(cs).borrow().append_utf8_to(out));
}

/// Stream buffered log lines in 128-byte snapshots outside the critical section so slow sinks
/// (like 115,200 baud UART in `cli.rs`) never mask interrupts or stall Core 1/Wi-Fi ISRs.
pub fn read_logs_chunked(mut emit: impl FnMut(&str)) {
    let mut snap = [0u8; 128];
    let mut cursor = 0usize;
    let mut skip_done = false;
    loop {
        let (n, done) = critical_section::with(|cs| {
            let ring = LOG_RING.borrow(cs).borrow();
            if ring.len == 0 {
                return (0, true);
            }
            let first_len = ring.len.min(RING_CAP - ring.head);
            let s1 = &ring.buf[ring.head..ring.head + first_len];
            let s2 = &ring.buf[..ring.len - first_len];
            if !skip_done {
                skip_done = true;
                if ring.len == RING_CAP {
                    cursor = s1
                        .iter()
                        .position(|&b| b == b'\n')
                        .map(|nl| nl + 1)
                        .or_else(|| s2.iter().position(|&b| b == b'\n').map(|nl| s1.len() + nl + 1))
                        .unwrap_or(0);
                }
            }
            if cursor >= ring.len {
                return (0, true);
            }
            let avail = ring.len - cursor;
            let want = avail.min(snap.len());
            for (i, dst) in snap[..want].iter_mut().enumerate() {
                let idx = cursor + i;
                *dst = if idx < s1.len() { s1[idx] } else { s2[idx - s1.len()] };
            }
            // Trim trailing incomplete UTF-8 lead bytes so we never split a multi-byte char across chunks
            let mut take = want;
            if take == snap.len() && cursor + take < ring.len {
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
            cursor += take;
            (take, cursor >= ring.len)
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

/// Compact 8-entry in-memory incident ring (pool failovers, Wi-Fi drops, HW stalls) for `/api/diag`.
#[derive(Clone)]
struct Incident {
    uptime_s: u32,
    tag: String<24>,
}

struct IncidentRing {
    items: [Option<Incident>; 8],
    next: usize,
    count: usize,
}

impl IncidentRing {
    const fn new() -> Self {
        Self {
            items: [const { None }; 8],
            next: 0,
            count: 0,
        }
    }
}

static INCIDENTS: CsMutex<RefCell<IncidentRing>> = CsMutex::new(RefCell::new(IncidentRing::new()));

pub fn record_incident(uptime_s: u32, tag: &str) {
    let entry = Incident {
        uptime_s,
        tag: crate::hstr(tag),
    };
    critical_section::with(|cs| {
        let mut r = INCIDENTS.borrow(cs).borrow_mut();
        let idx = r.next % 8;
        r.items[idx] = Some(entry);
        r.next = (idx + 1) % 8;
        if r.count < 8 {
            r.count += 1;
        }
    });
}

pub fn write_incidents_json(out: &mut dyn Write) {
    let mut tmp: [Option<Incident>; 8] = [const { None }; 8];
    let n = critical_section::with(|cs| {
        let r = INCIDENTS.borrow(cs).borrow();
        let cnt = r.count.min(8);
        let start = if cnt < 8 { 0 } else { r.next % 8 };
        for i in 0..cnt {
            tmp[i] = r.items[(start + i) % 8].clone();
        }
        cnt
    });
    let _ = out.write_char('[');
    for (i, item) in tmp.iter().take(n).enumerate() {
        if let Some(inc) = item {
            if i > 0 {
                let _ = out.write_char(',');
            }
            let _ = write!(out, "{{\"up\":{},\"tag\":", inc.uptime_s);
            let _ = crate::write_json_str(out, &inc.tag);
            let _ = out.write_char('}');
        }
    }
    let _ = out.write_char(']');
}
