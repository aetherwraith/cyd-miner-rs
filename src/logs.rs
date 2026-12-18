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

    fn push_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if self.len < RING_CAP {
                let idx = (self.head + self.len) % RING_CAP;
                self.buf[idx] = b;
                self.len += 1;
            } else {
                self.buf[self.head] = b;
                self.head = (self.head + 1) % RING_CAP;
            }
        }
    }

    fn copy_raw_to(&self, dst: &mut [u8; RING_CAP]) -> usize {
        if self.len == 0 {
            return 0;
        }
        let first_len = self.len.min(RING_CAP - self.head);
        dst[..first_len].copy_from_slice(&self.buf[self.head..self.head + first_len]);
        let rem = self.len - first_len;
        if rem > 0 {
            dst[first_len..first_len + rem].copy_from_slice(&self.buf[..rem]);
        }
        let total = first_len + rem;
        if self.len == RING_CAP {
            if let Some(nl) = dst[..total].iter().position(|&b| b == b'\n') {
                let start = nl + 1;
                dst.copy_within(start..total, 0);
                return total - start;
            }
        }
        total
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

/// Copy complete buffered log lines into `out`.
pub fn read_logs<const N: usize>(out: &mut String<N>) {
    let mut raw = [0u8; RING_CAP];
    let n = critical_section::with(|cs| LOG_RING.borrow(cs).borrow().copy_raw_to(&mut raw));
    out.clear();
    for chunk in raw[..n].utf8_chunks() {
        if out.push_str(chunk.valid()).is_err() {
            break;
        }
        if !chunk.invalid().is_empty() && out.push('\u{FFFD}').is_err() {
            break;
        }
    }
}
