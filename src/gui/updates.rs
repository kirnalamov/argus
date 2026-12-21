//! Whether a newer Argus has been released, and its installation. Both talk to GitHub,
//! so they happen on threads of their own.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use crate::update::{self, Release};

/// The network may not be up yet right after signing in.
const FIRST: Duration = Duration::from_secs(20);
const EVERY: Duration = Duration::from_secs(3 * 60 * 60);
const AFTER_FAILURE: Duration = Duration::from_secs(60 * 60);
/// The speed is the average over this long, so that it does not jump.
const SPEED_WINDOW: Duration = Duration::from_secs(3);
/// The window is drawn again at most this often while the download goes on.
const REDRAW: Duration = Duration::from_millis(100);

/// The bytes that have come. Written by the thread of the download.
#[derive(Debug, Default)]
pub struct Received(AtomicU64);

/// How far the download is, for the window.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Progress {
    pub received: u64,
    pub total: u64,
    /// Bytes per second, once there is enough to tell.
    pub speed: Option<f64>,
}

impl Progress {
    pub fn share(&self) -> f32 {
        if self.total == 0 {
            0.0
        } else {
            (self.received as f64 / self.total as f64).clamp(0.0, 1.0) as f32
        }
    }

    pub fn is_complete(&self) -> bool {
        self.total > 0 && self.received >= self.total
    }

    /// Seconds still to wait at this speed.
    pub fn left(&self) -> Option<u64> {
        let speed = self.speed.filter(|speed| *speed > 0.0)?;
        Some((self.total.saturating_sub(self.received) as f64 / speed).ceil() as u64)
    }
}

/// Bytes per second over the last samples.
fn speed(samples: &VecDeque<(Instant, u64)>) -> Option<f64> {
    let (first, last) = (samples.front()?, samples.back()?);
    let seconds = last.0.duration_since(first.0).as_secs_f64();
    (seconds >= 0.5).then(|| last.1.saturating_sub(first.1) as f64 / seconds)
}

/// A newer version.
#[derive(Debug, Clone)]
pub struct Found {
    pub release: Release,
    /// This is the installed copy and has the rights to replace itself. Otherwise the
    /// page of the release is offered instead.
    pub can_install: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Checked {
    Latest,
    Failed(String),
}

#[derive(Default)]
pub struct UpdateUi {
    /// Only the real window asks GitHub, not previews and tests.
    pub may_check: bool,
    next: Option<Instant>,
    checking: Option<Receiver<Result<Option<Found>, String>>>,
    /// The outcome of the last check, for the settings.
    pub checked: Option<Checked>,
    pub found: Option<Found>,
    /// The offer is hidden until the next start.
    pub later: bool,
    installing: Option<Receiver<Result<(), String>>>,
    received: Option<Arc<Received>>,
    /// When how much had come, for the speed.
    samples: VecDeque<(Instant, u64)>,
    /// The new version has started to install itself, and will close this one.
    pub launched: bool,
    pub error: Option<String>,
}

impl UpdateUi {
    pub fn is_checking(&self) -> bool {
        self.checking.is_some()
    }

    pub fn is_installing(&self) -> bool {
        self.installing.is_some() || self.launched
    }

    /// While the update downloads.
    pub fn progress(&self) -> Option<Progress> {
        let received = self.received.as_ref()?;
        let total = self.found.as_ref()?.release.program.size;
        Some(Progress {
            received: received.0.load(Ordering::Relaxed),
            total,
            speed: speed(&self.samples),
        })
    }

    fn sample(&mut self) {
        let Some(received) = &self.received else {
            return;
        };
        let now = Instant::now();
        let bytes = received.0.load(Ordering::Relaxed);
        if self.samples.back().is_none_or(|last| last.1 != bytes) {
            self.samples.push_back((now, bytes));
        }
        while self
            .samples
            .front()
            .is_some_and(|first| now.duration_since(first.0) > SPEED_WINDOW)
            && self.samples.len() > 2
        {
            self.samples.pop_front();
        }
    }

    /// Takes the answers, and asks again when it is time. Runs with every frame.
    pub fn update(&mut self, enabled: bool, wake: impl Fn() + Send + 'static) {
        self.sample();
        self.receive(enabled);
        if !enabled {
            // Switched on again, it checks soon.
            self.next = None;
            self.found = None;
            self.checked = None;
            return;
        }
        let now = Instant::now();
        let next = *self.next.get_or_insert(now + FIRST);
        if self.may_check && self.checking.is_none() && !self.is_installing() && now >= next {
            self.check(wake);
        }
    }

    /// Right now, rather than at the next regular check.
    pub fn check_now(&mut self) {
        self.next = Some(Instant::now());
    }

    fn check(&mut self, wake: impl Fn() + Send + 'static) {
        let (send, answer) = mpsc::channel();
        self.checking = Some(answer);
        std::thread::spawn(move || {
            let found = platform::own_version().and_then(update::check);
            let found = found.map(|found| {
                found.map(|release| Found {
                    release,
                    can_install: platform::can_install(),
                })
            });
            let _ = send.send(found);
            wake();
        });
    }

    fn receive(&mut self, enabled: bool) {
        if let Some(answer) = &self.checking {
            let result = match answer.try_recv() {
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => {
                    Some(Err(t!("the check for updates was interrupted").to_owned()))
                }
                Ok(result) => Some(result),
            };
            if let Some(result) = result {
                self.checking = None;
                let now = Instant::now();
                match result {
                    _ if !enabled => {}
                    Ok(found) => {
                        self.next = Some(now + EVERY);
                        self.checked = Some(Checked::Latest);
                        self.found = found;
                    }
                    Err(error) => {
                        // Not a fault of Argus, and it tries again by itself.
                        log::info!(
                            "{}",
                            tf!(
                                "Could not check for updates: {error}. Argus tries again in an hour.",
                                error
                            )
                        );
                        self.next = Some(now + AFTER_FAILURE);
                        self.checked = Some(Checked::Failed(error));
                    }
                }
            }
        }
        if let Some(answer) = &self.installing {
            let result = match answer.try_recv() {
                Err(TryRecvError::Empty) => return,
                Err(TryRecvError::Disconnected) => Err(t!("The work was interrupted.").to_owned()),
                Ok(result) => result,
            };
            self.installing = None;
            self.received = None;
            self.samples.clear();
            match result {
                Ok(()) => self.launched = true,
                Err(error) => {
                    log::error!("{}", tf!("the update failed: {error}", error));
                    self.error = Some(error);
                }
            }
        }
    }

    /// Downloads the release, checks it and lets it install itself. It closes this
    /// program and starts the new version.
    /// `hold` keeps the protected apps offline until the new version runs.
    pub fn install(
        &mut self,
        hold: impl Fn(bool) -> Result<(), String> + Send + 'static,
        wake: impl Fn() + Send + 'static,
    ) {
        let Some(found) = self.found.clone().filter(|found| found.can_install) else {
            return;
        };
        if self.is_installing() {
            return;
        }
        self.error = None;
        let (send, answer) = mpsc::channel();
        self.installing = Some(answer);
        let received = Arc::new(Received::default());
        self.received = Some(received.clone());
        self.samples.clear();
        self.samples.push_back((Instant::now(), 0));
        std::thread::spawn(move || {
            let drawn = std::cell::Cell::new(Instant::now());
            let progress = |bytes: u64| {
                received.0.store(bytes, Ordering::Relaxed);
                if drawn.get().elapsed() >= REDRAW {
                    drawn.set(Instant::now());
                    wake();
                }
            };
            let result = platform::install(&found.release, &progress, &hold);
            let _ = send.send(result);
            wake();
        });
    }
}

#[cfg(windows)]
mod platform {
    use crate::update::{self, Release, Version};
    use crate::windows_backend as system;

    pub fn own_version() -> Result<Version, String> {
        Ok(system::own_version())
    }

    pub fn can_install() -> bool {
        let is_installed = matches!(system::installed(), Ok(Some(installed)) if installed.is_this);
        is_installed && system::is_elevated().unwrap_or(false)
    }

    pub fn install(
        release: &Release,
        progress: &dyn Fn(u64),
        hold: &dyn Fn(bool) -> Result<(), String>,
    ) -> Result<(), String> {
        let program = update::download(release, progress)?;
        let version = update::written(release.version);
        log::info!(
            "{}",
            tf!(
                "Argus {version} was downloaded and its checksum matches",
                version
            )
        );
        let file = system::stage_update(&program, release.version).map_err(|e| e.to_string())?;
        // Until the new version has its rules in force, the apps have no network.
        hold(true).map_err(|error| {
            tf!(
                "could not keep the apps offline during the update: {error}",
                error
            )
        })?;
        crate::gui::setup::launch_update(&file).inspect_err(|_| {
            if let Err(error) = hold(false) {
                log::error!("{error}");
            }
        })
    }
}

#[cfg(not(windows))]
mod platform {
    use crate::update::{Release, Version};

    pub fn own_version() -> Result<Version, String> {
        crate::update::parse_version(env!("CARGO_PKG_VERSION"))
            .ok_or_else(|| "CARGO_PKG_VERSION".to_owned())
    }

    pub fn can_install() -> bool {
        false
    }

    pub fn install(
        _: &Release,
        _: &dyn Fn(u64),
        _: &dyn Fn(bool) -> Result<(), String>,
    ) -> Result<(), String> {
        Err(t!("updates are installed only on Windows so far").into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_is_asked_without_permission() {
        let mut ui = UpdateUi::default();
        ui.check_now();
        ui.update(true, || {});
        assert!(!ui.is_checking(), "a test must not reach GitHub");
        ui.may_check = true;
        ui.update(false, || {});
        ui.check_now();
        ui.update(false, || {});
        assert!(!ui.is_checking());
        assert!(ui.next.is_none());
    }

    #[test]
    fn the_speed_is_an_average() {
        let start = Instant::now();
        let at = |ms: u64, bytes: u64| (start + Duration::from_millis(ms), bytes);
        let mut samples = VecDeque::from([at(0, 0)]);
        assert_eq!(speed(&samples), None);
        samples.push_back(at(200, 100_000));
        assert_eq!(speed(&samples), None, "too soon to tell");
        samples.push_back(at(2000, 4_000_000));
        assert_eq!(speed(&samples), Some(2_000_000.0));
        let progress = Progress {
            received: 4_000_000,
            total: 10_000_000,
            speed: speed(&samples),
        };
        assert_eq!(progress.left(), Some(3));
        assert!((progress.share() - 0.4).abs() < 1e-6);
        assert!(!progress.is_complete());
    }

    #[test]
    fn the_first_check_waits_for_the_network() {
        let mut ui = UpdateUi {
            may_check: true,
            ..UpdateUi::default()
        };
        ui.update(true, || {});
        assert!(!ui.is_checking());
        assert!(ui.next.unwrap() > Instant::now() + FIRST / 2);
    }
}
