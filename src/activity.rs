//! Keeps recent log messages in memory for the dashboard. Nothing is written to
//! disk.

use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard, PoisonError};

use log::{Level, LevelFilter, Log, Metadata, Record};

const CAPACITY: usize = 1000;

#[derive(Debug, Clone)]
pub struct Entry {
    /// Counts up from 0, so a reader can tell which entries are new.
    pub number: u64,
    /// `HH:MM:SS` where the user lives, see [`set_own_zone`].
    pub time: String,
    pub level: Level,
    pub text: String,
}

struct Activity {
    entries: Mutex<VecDeque<Entry>>,
    to_stderr: bool,
}

static ACTIVITY: std::sync::OnceLock<Activity> = std::sync::OnceLock::new();

/// The Windows time zone of the user. Argus moves the clock of Windows to the zone
/// of the exit, and the times of the log would jump with it.
static OWN_ZONE: Mutex<Option<String>> = Mutex::new(None);

/// Writes the times of new entries in the user's own zone. `None` keeps the clock
/// of Windows.
pub fn set_own_zone(zone: Option<String>) {
    *OWN_ZONE.lock().unwrap_or_else(PoisonError::into_inner) = zone;
}

/// Starts collecting. Does nothing if called again.
pub fn init(to_stderr: bool) {
    let activity = ACTIVITY.get_or_init(|| Activity {
        entries: Mutex::new(VecDeque::new()),
        to_stderr,
    });
    if log::set_logger(activity).is_ok() {
        log::set_max_level(LevelFilter::Info);
    }
}

/// A copy of everything remembered, oldest first.
pub fn entries() -> Vec<Entry> {
    ACTIVITY.get().map_or(Vec::new(), |activity| {
        activity.lock().iter().cloned().collect()
    })
}

impl Activity {
    fn lock(&self) -> MutexGuard<'_, VecDeque<Entry>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Log for Activity {
    /// Libraries log details that mean nothing to the user.
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.level() <= Level::Info && metadata.target().starts_with("argus")
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let time = clock();
        let text = record.args().to_string();
        if self.to_stderr {
            eprintln!("{time} {:5} {text}", record.level());
        }
        let mut entries = self.lock();
        let number = entries.back().map_or(0, |last| last.number + 1);
        if entries.len() == CAPACITY {
            entries.pop_front();
        }
        entries.push_back(Entry {
            number,
            time,
            level: record.level(),
            text,
        });
    }

    fn flush(&self) {}
}

#[cfg(windows)]
fn clock() -> String {
    use windows_sys::Win32::Foundation::SYSTEMTIME;

    let zone = OWN_ZONE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |passed| passed.as_secs());
    // Zones differ from UTC by whole minutes, so the seconds are those of UTC.
    if let Some(own) = zone.and_then(|zone| crate::windows_backend::clock_in(&zone, unix)) {
        return format!("{:02}:{:02}:{:02}", own.hour, own.minute, unix % 60);
    }
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;

    let mut now = SYSTEMTIME::default();
    // SAFETY: valid out pointer.
    unsafe { GetLocalTime(&raw mut now) };
    format!("{:02}:{:02}:{:02}", now.wHour, now.wMinute, now.wSecond)
}

/// UTC, until those platforms have a backend.
#[cfg(not(windows))]
fn clock() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format!(
        "{:02}:{:02}:{:02}",
        now / 3600 % 24,
        now / 60 % 60,
        now % 60
    )
}
