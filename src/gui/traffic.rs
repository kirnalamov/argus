//! How much has gone through the tunnel. Windows counts the bytes of every network
//! adapter anyway; this only reads the counter of the tunnel. Totals per half hour are
//! kept in a file next to the settings, without any addresses. A second file has the
//! totals of each program.

mod programs;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use self::programs::Programs;
use super::clock;
use crate::supervisor::AgentState;

pub const MINUTE: u64 = 60;
pub const HALF_HOUR: u64 = 1800;
/// How many half hours are kept: a month, and the day it starts in.
const HALVES: u64 = 31 * 48;
const EVERY: Duration = Duration::from_secs(3);
const SAVE_EVERY: u64 = 300;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Bucket {
    pub received: u64,
    pub sent: u64,
    /// The sum of all measurements, in milliseconds, and their number.
    latency: u64,
    measured: u64,
}

impl Bucket {
    fn add(&mut self, other: &Self) {
        self.received += other.received;
        self.sent += other.sent;
        self.latency += other.latency;
        self.measured += other.measured;
    }

    /// The average, in milliseconds.
    pub fn latency(&self) -> Option<f32> {
        (self.measured > 0).then(|| self.latency as f32 / self.measured as f32)
    }
}

/// An adapter with the bytes it has received and sent.
type Counters = (u64, (u64, u64));

#[derive(Debug, Default)]
pub struct History {
    /// By the number of the minute since 1970.
    minutes: BTreeMap<u64, Bucket>,
    /// By the number of the half hour since 1970.
    halves: BTreeMap<u64, Bucket>,
    last: Option<Counters>,
    programs: Programs,
    /// Whether the system lets us see what each program does.
    pub counts_programs: bool,
}

/// What a program has received and sent. `None` if it has no name.
type Used = (Option<PathBuf>, (u64, u64));

impl History {
    /// Takes in the counters of the tunnel, or that there is none.
    fn record(&mut self, now: u64, tunnel: Option<Counters>, latency: Option<u32>) {
        let mut bucket = Bucket::default();
        if let (Some((id, new)), Some((old_id, old))) = (tunnel, self.last)
            && id == old_id
        {
            // An adapter that was created anew counts from 0 again.
            bucket.received = new.0.saturating_sub(old.0);
            bucket.sent = new.1.saturating_sub(old.1);
        }
        self.last = tunnel;
        if let Some(latency) = latency.filter(|_| tunnel.is_some()) {
            bucket.latency = latency.into();
            bucket.measured = 1;
        }
        self.minutes.entry(now / MINUTE).or_default().add(&bucket);
        self.halves.entry(now / HALF_HOUR).or_default().add(&bucket);
        let oldest = (now / MINUTE).saturating_sub(61);
        self.minutes.retain(|minute, _| *minute >= oldest);
        let oldest = (now / HALF_HOUR).saturating_sub(HALVES);
        self.halves.retain(|half, _| *half >= oldest);
        self.programs.forget(now);
    }

    pub fn add_program(&mut self, now: u64, program: Option<&Path>, bytes: u64) {
        self.programs.add(now, program, bytes);
    }

    /// What each program has moved in this time: in the one minute that it starts in,
    /// or in the half hours.
    pub fn programs_between(
        &self,
        is_minute: bool,
        start: u64,
        end: u64,
    ) -> Vec<(Option<&Path>, u64)> {
        if is_minute {
            self.programs.minute(start / MINUTE)
        } else {
            self.programs.between(start, end)
        }
    }

    pub fn minute(&self, minute: u64) -> Bucket {
        self.minutes.get(&minute).copied().unwrap_or_default()
    }

    /// The sum of the half hours that start in this time.
    pub fn between(&self, start: u64, end: u64) -> Bucket {
        let mut sum = Bucket::default();
        let range = start.div_ceil(HALF_HOUR)..end.div_ceil(HALF_HOUR);
        if !range.is_empty() {
            self.halves.range(range).for_each(|(_, b)| sum.add(b));
        }
        sum
    }

    fn write(&self) -> String {
        let used = self
            .halves
            .iter()
            .filter(|(_, b)| b.received + b.sent + b.measured > 0);
        used.map(|(half, b)| {
            format!(
                "{half} {} {} {} {}\n",
                b.received, b.sent, b.latency, b.measured
            )
        })
        .collect()
    }

    /// Skips what it does not understand.
    fn read(text: &str) -> Self {
        let bucket = |line: &str| {
            let numbers: Result<Vec<u64>, _> = line.split(' ').map(str::parse).collect();
            let &[half, received, sent, latency, measured] = &numbers.ok()?[..] else {
                return None;
            };
            // More than any network can carry would only break the sums.
            let is_sane = [half, received, sent, latency, measured]
                .iter()
                .all(|number| *number < 1 << 50);
            let bucket = Bucket {
                received,
                sent,
                latency,
                measured,
            };
            is_sane.then_some((half, bucket))
        };
        Self {
            halves: text.lines().filter_map(bucket).collect(),
            ..Self::default()
        }
    }
}

/// Reads the counters in the background until it is dropped.
#[derive(Default)]
pub struct Traffic {
    history: Arc<Mutex<History>>,
    worker: Option<(Sender<()>, JoinHandle<()>)>,
}

impl Traffic {
    pub fn start(settings: &Path, state: impl Fn() -> AgentState + Send + 'static) -> Self {
        let file = settings.with_file_name("traffic.txt");
        let programs_file = settings.with_file_name("traffic_programs.txt");
        let read = |file: &Path| fs::read_to_string(file).unwrap_or_default();
        let history = Arc::new(Mutex::new(History {
            programs: Programs::read(&read(&programs_file)),
            ..History::read(&read(&file))
        }));
        let (stop, stopped) = mpsc::channel();
        let shared = history.clone();
        let work = move || {
            let mut saved_at = clock::unix();
            let meter = Meter::start();
            lock(&shared).counts_programs = meter.is_some();
            loop {
                let over = stopped.recv_timeout(EVERY) != Err(RecvTimeoutError::Timeout);
                let state = state();
                let now = clock::unix();
                let used = meter.as_ref().map(|meter| meter.take(&state));
                let mut history = lock(&shared);
                history.record(now, counters(&state), state.latency);
                for (program, (received, sent)) in used.into_iter().flatten() {
                    history.add_program(now, program.as_deref(), received + sent);
                }
                drop(history);
                if over || now.abs_diff(saved_at) >= SAVE_EVERY {
                    saved_at = now;
                    let history = lock(&shared);
                    let (text, programs) = (history.write(), history.programs.write());
                    drop(history);
                    save(&file, &text);
                    save(&programs_file, &programs);
                }
                if over {
                    return;
                }
            }
        };
        let worker = std::thread::Builder::new()
            .name("traffic".into())
            .spawn(work);
        Self {
            history,
            worker: worker.ok().map(|worker| (stop, worker)),
        }
    }

    pub fn history(&self) -> MutexGuard<'_, History> {
        lock(&self.history)
    }
}

impl Drop for Traffic {
    fn drop(&mut self) {
        if let Some((stop, worker)) = self.worker.take() {
            drop(stop);
            let _ = worker.join();
        }
    }
}

fn lock(history: &Mutex<History>) -> MutexGuard<'_, History> {
    history.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Nothing depends on these numbers, so failing to keep them is no reason to complain.
fn save(file: &Path, text: &str) {
    let temporary = file.with_extension("tmp");
    let _ = fs::write(&temporary, text).and_then(|()| fs::rename(&temporary, file));
}

/// Tells the programs apart. Only there if the system allows it.
#[cfg(windows)]
struct Meter(crate::windows_backend::UsageMeter);

#[cfg(windows)]
impl Meter {
    fn start() -> Option<Self> {
        let meter = crate::windows_backend::UsageMeter::start();
        meter.map(Self).map_err(|error| log::debug!("{error}")).ok()
    }

    /// Only what goes through the tunnel, like the sum of all programs.
    fn take(&self, state: &AgentState) -> Vec<Used> {
        self.0.take(match &state.path {
            Some(crate::backend::SecurePath::Tunnel(tunnel)) => {
                crate::windows_backend::addresses_of(tunnel.id)
            }
            _ => Vec::new(),
        })
    }
}

#[cfg(not(windows))]
struct Meter;

#[cfg(not(windows))]
impl Meter {
    fn start() -> Option<Self> {
        None
    }

    fn take(&self, _: &AgentState) -> Vec<Used> {
        Vec::new()
    }
}

#[cfg(windows)]
fn counters(state: &AgentState) -> Option<Counters> {
    match &state.path {
        Some(crate::backend::SecurePath::Tunnel(tunnel)) => {
            Some((tunnel.id, crate::windows_backend::traffic_of(tunnel.id)?))
        }
        _ => None,
    }
}

#[cfg(not(windows))]
fn counters(_: &AgentState) -> Option<Counters> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_797_450_840;

    #[test]
    fn counts_only_what_is_new() {
        let mut history = History::default();
        // What went through before the start is not ours to count.
        history.record(NOW, Some((1, (5000, 500))), None);
        assert_eq!(history.minute(NOW / 60).received, 0);
        history.record(NOW + 3, Some((1, (5100, 520))), Some(20));
        history.record(NOW + 6, Some((1, (5300, 520))), Some(40));
        let minute = history.minute(NOW / 60);
        assert_eq!((minute.received, minute.sent), (300, 20));
        assert_eq!(minute.latency(), Some(30.0));
        // The adapter is gone, and comes back with fresh counters.
        history.record(NOW + 9, None, Some(50));
        history.record(NOW + 12, Some((1, (10, 10))), None);
        history.record(NOW + 15, Some((2, (90, 90))), None);
        assert_eq!(history.minute(NOW / 60), minute);
        let day = history.between(NOW - 86_400, NOW + HALF_HOUR);
        assert_eq!(day.received, 300);
    }

    #[test]
    fn survives_a_restart_and_forgets_in_time() {
        let mut history = History::default();
        history.record(NOW, Some((1, (0, 0))), None);
        history.record(NOW, Some((1, (70, 7))), Some(9));
        let text = history.write();
        let mut read = History::read(&format!("nonsense\n1 2 3\n{text}"));
        assert_eq!(read.halves, history.halves);
        read.record(NOW + 40 * 86_400, None, None);
        assert_eq!(read.between(0, NOW + HALF_HOUR), Bucket::default());
    }
}
