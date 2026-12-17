//! The switch for starting with Windows. Asking the Task Scheduler takes a moment, so
//! it happens on a thread of its own.

use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, TryRecvError};

use crate::backend::Result;
pub use platform::Autostart;

type Answer = std::result::Result<Autostart, String>;

#[derive(Default)]
pub struct AutostartUi {
    /// `None` until it is known.
    pub state: Option<Answer>,
    waiting: Option<Receiver<Answer>>,
    /// For working on the looks: nothing is changed.
    pub is_preview: bool,
}

impl AutostartUi {
    pub fn is_busy(&self) -> bool {
        self.waiting.is_some()
    }

    /// Takes over the answer of the system, and asks for the first one.
    pub fn update(&mut self, wake: impl FnOnce() + Send + 'static) {
        if let Some(answer) = &self.waiting {
            match answer.try_recv() {
                Ok(state) => {
                    self.state = Some(state);
                    self.waiting = None;
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    self.state = Some(Err(t!("checking the autostart was interrupted").into()));
                    self.waiting = None;
                }
            }
        } else if self.state.is_none() {
            self.run(platform::autostart, wake);
        }
    }

    /// Switches it on or off. `file` is the configuration, if it is not the usual one.
    pub fn set(&mut self, on: bool, file: Option<PathBuf>, wake: impl FnOnce() + Send + 'static) {
        if self.is_preview {
            let state = if on { Autostart::On } else { Autostart::Off };
            self.state = Some(Ok(state));
            return;
        }
        let work = move || {
            if on {
                platform::enable_autostart(file.as_deref())?;
                log::info!("{}", t!("Argus will start with Windows"));
            } else {
                platform::disable_autostart()?;
                log::info!("{}", t!("Argus no longer starts with Windows"));
            }
            platform::autostart()
        };
        self.run(work, wake);
    }

    fn run(
        &mut self,
        work: impl FnOnce() -> Result<Autostart> + Send + 'static,
        wake: impl FnOnce() + Send + 'static,
    ) {
        let (send, answer) = mpsc::channel();
        self.waiting = Some(answer);
        std::thread::spawn(move || {
            let _ = send.send(work().map_err(|error| error.to_string()));
            wake();
        });
    }
}

#[cfg(windows)]
mod platform {
    pub use crate::windows_backend::{Autostart, autostart, disable_autostart, enable_autostart};
}

#[cfg(not(windows))]
mod platform {
    use std::path::Path;

    use crate::backend::{BackendError, Result};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Autostart {
        Off,
        On,
        OtherVersion,
    }

    pub fn autostart() -> Result<Autostart> {
        Ok(Autostart::Off)
    }

    pub fn enable_autostart(_: Option<&Path>) -> Result<()> {
        Err(BackendError::InvalidArgument(
            t!("autostart is only available on Windows so far").into(),
        ))
    }

    pub fn disable_autostart() -> Result<()> {
        Ok(())
    }
}
