//! Local per-application network kill switch. See `docs/ARCHITECTURE.md`.

#[macro_use]
pub mod lang;

pub mod activity;
pub mod backend;
pub mod browser;
pub mod config;
pub mod console;
pub mod geo_sync;
#[cfg(feature = "gui")]
pub mod gui;
pub mod supervisor;
pub mod update;
pub mod verify;
#[cfg(windows)]
pub mod windows_backend;

use backend::{Result, SecurityBackend};

/// The enforcement backend for the current OS.
pub fn platform_backend() -> Result<Box<dyn SecurityBackend>> {
    #[cfg(windows)]
    {
        // Per user, like the region setting whose original value is kept there.
        let directory = std::env::var_os("LOCALAPPDATA").ok_or_else(|| {
            backend::BackendError::InvalidArgument(
                t!("the variable LOCALAPPDATA is not set").into(),
            )
        })?;
        let state_dir = std::path::Path::new(&directory).join("argus");
        Ok(Box::new(windows_backend::WindowsBackend::new(&state_dir)))
    }
    #[cfg(not(windows))]
    Err(backend::BackendError::Unsupported(t!("protecting apps")))
}

/// Registers `cleanup` to run before the system ends this process: on Ctrl+C,
/// logoff and shutdown.
pub fn on_termination(cleanup: impl Fn() + Send + Sync + 'static) -> Result<()> {
    #[cfg(windows)]
    return windows_backend::on_termination(cleanup);
    #[cfg(not(windows))]
    {
        let _ = cleanup;
        Err(backend::BackendError::Unsupported(t!(
            "quitting on a signal"
        )))
    }
}
