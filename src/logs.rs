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

    fn dump_to(&self, out: &mut String<2048>) {
        out.clear();
        let mut linear = [0u8; RING_CAP];
        let mut n = 0usize;
        let mut skipped_partial = self.len < RING_CAP;
        for i in 0..self.len {
            let b = self.buf[(self.head + i) % RING_CAP];
            if !skipped_partial {
                if b == b'\n' {
                    skipped_partial = true;
                }
                continue;
            }
            linear[n] = b;
            n += 1;
        }
        for chunk in linear[..n].utf8_chunks() {
            if out.push_str(chunk.valid()).is_err() {
                break;
            }
            if !chunk.invalid().is_empty() && out.push('\u{FFFD}').is_err() {
                break;
            }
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
        let _ = write!(line, "[{}] {}\n", lvl, record.args());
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
pub fn read_logs(out: &mut String<2048>) {
    critical_section::with(|cs| {
        LOG_RING.borrow(cs).borrow().dump_to(out);
    });
}
