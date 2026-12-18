//! Whether a newer Argus has been released, and its installation. Both talk to GitHub,
//! so they happen on threads of their own.

use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use crate::update::{self, Release};

/// The network may not be up yet right after signing in.
const FIRST: Duration = Duration::from_secs(20);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const AFTER_FAILURE: Duration = Duration::from_secs(60 * 60);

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

    /// Takes the answers, and asks again when it is time. Runs with every frame.
    pub fn update(&mut self, enabled: bool, wake: impl Fn() + Send + 'static) {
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

    /// Right now, rather than once a day.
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
                        self.next = Some(now + DAY);
                        self.checked = Some(Checked::Latest);
                        self.found = found;
                    }
                    Err(error) => {
                        log::warn!("{}", tf!("checking for updates: {error}", error));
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
    pub fn install(&mut self, wake: impl Fn() + Send + 'static) {
        let Some(found) = self.found.clone().filter(|found| found.can_install) else {
            return;
        };
        if self.is_installing() {
            return;
        }
        self.error = None;
        let (send, answer) = mpsc::channel();
        self.installing = Some(answer);
        std::thread::spawn(move || {
            let _ = send.send(platform::install(&found.release));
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

    pub fn install(release: &Release) -> Result<(), String> {
        let program = update::download(release)?;
        let version = update::written(release.version);
        log::info!(
            "{}",
            tf!(
                "Argus {version} was downloaded and its checksum matches",
                version
            )
        );
        let file = system::stage_update(&program, release.version).map_err(|e| e.to_string())?;
        crate::gui::setup::launch_update(&file)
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

    pub fn install(_: &Release) -> Result<(), String> {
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
