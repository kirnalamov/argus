//! Owns the supervisor and the configuration file on behalf of the user interface.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use crate::backend::SecurityBackend;
use crate::config::{Config, ConfigError, same_image};
use crate::geo_sync::ExitLocator;
use crate::lang;
use crate::supervisor::{self, AgentState, BeforeRun, Status, SupervisorHandle};

/// Why nothing is being protected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// There is no configuration file yet.
    NotConfigured,
    NeedsAdministrator,
    Other(String),
}

/// Shared with the termination handler.
type Running = Arc<Mutex<Option<SupervisorHandle>>>;

pub struct Controller {
    backend: Arc<dyn SecurityBackend>,
    file: PathBuf,
    config: Option<Config>,
    running: Running,
    problem: Option<Problem>,
    on_change: Arc<dyn Fn() + Send + Sync>,
    before_run: Option<BeforeRun>,
}

impl Controller {
    /// Starts protecting right away if possible.
    pub fn new(
        backend: Arc<dyn SecurityBackend>,
        file: PathBuf,
        on_change: Arc<dyn Fn() + Send + Sync>,
    ) -> Self {
        let mut controller = Self {
            backend,
            file,
            config: None,
            running: Running::default(),
            problem: None,
            on_change,
            before_run: None,
        };
        controller.start();
        controller
    }

    /// Runs before protected apps are started or resumed.
    pub fn set_before_run(&mut self, hook: BeforeRun) {
        if let Some(handle) = self.handle() {
            handle.set_before_run(hook.clone());
        }
        self.before_run = Some(hook);
    }

    pub fn file(&self) -> &Path {
        &self.file
    }

    pub fn config(&self) -> Option<&Config> {
        self.config.as_ref()
    }

    pub fn problem(&self) -> Option<&Problem> {
        self.problem.as_ref()
    }

    /// Looked up offline, so it takes a location database.
    pub fn country(&self, ip: IpAddr) -> Option<String> {
        let geo_sync = self.config.as_ref()?.geo_sync.as_ref()?;
        ExitLocator::new(geo_sync).ok()?.country(ip)
    }

    pub fn backend(&self) -> &dyn SecurityBackend {
        &*self.backend
    }

    /// Keeps the protected apps offline while a newer version replaces this one
    /// (`true`), or lifts that again if it did not start (`false`).
    pub fn holder(&self) -> impl Fn(bool) -> Result<(), String> + Send + 'static {
        let backend = self.backend.clone();
        move |hold| {
            let result = if hold {
                backend.hand_over()
            } else {
                backend.take_over()
            };
            result.map_err(|error| error.to_string())
        }
    }

    /// Finds out whether a program runs, for use on another thread.
    pub fn process_finder(&self) -> impl Fn(&Path) -> bool + Send + 'static {
        let backend = self.backend.clone();
        move |program| {
            let found = backend.find_running(&[program.to_owned()]);
            // When in doubt, the rule for the older version stays.
            found.map_or(true, |processes| {
                processes
                    .iter()
                    .filter_map(|p| p.image.as_deref())
                    .any(|image| same_image(image, program))
            })
        }
    }

    pub fn is_administrator(&self) -> bool {
        self.backend.preflight().is_ok()
    }

    pub fn state(&self) -> AgentState {
        self.handle()
            .map_or_else(AgentState::stopped, |handle| handle.state())
    }

    /// The same for use on another thread.
    pub fn watcher(&self) -> impl Fn() -> AgentState + Send + 'static {
        let running = self.running.clone();
        move || {
            let running = running.lock().unwrap_or_else(PoisonError::into_inner);
            running
                .as_ref()
                .map_or_else(AgentState::stopped, SupervisorHandle::state)
        }
    }

    /// `None` unless a supervisor is alive.
    pub fn handle(&self) -> Option<SupervisorHandle> {
        self.running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .filter(|handle| handle.state().status != Status::Stopped)
    }

    /// Reads the file and starts protecting. The outcome is in `problem`.
    pub fn start(&mut self) {
        if self.handle().is_some() {
            return;
        }
        let before = self.problem.take();
        self.problem = self.try_start().err();
        // Starting is tried again and again: the same reason once is enough.
        if let Some(Problem::Other(reason)) = &self.problem
            && !matches!(&before, Some(Problem::Other(old)) if old == reason)
        {
            log::error!("{}", tf!("protection did not start: {reason}", reason));
        }
    }

    fn try_start(&mut self) -> Result<(), Problem> {
        #[cfg(windows)]
        if self.is_administrator() && Some(&self.file) == default_file().as_ref() {
            // Otherwise a normal program could plant a configuration.
            for path in self.file.parent().into_iter().chain([self.file.as_path()]) {
                crate::windows_backend::check_protected(path)
                    .map_err(|e| Problem::Other(e.to_string()))?;
            }
        }
        let former = former_file(&self.file).filter(|_| !self.file.exists());
        let mut config = match Config::load(former.as_ref().unwrap_or(&self.file)) {
            Ok(config) => config,
            Err(ConfigError::Read { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                self.config = None;
                return Err(if self.is_administrator() {
                    Problem::NotConfigured
                } else {
                    Problem::NeedsAdministrator
                });
            }
            Err(error) => {
                self.config = None;
                return Err(Problem::Other(error.to_string()));
            }
        };
        if let Some(language) = config.desktop.language {
            lang::choose(language);
        }
        config.follow_updates();
        self.config = Some(config.clone());
        if !self.is_administrator() {
            return Err(Problem::NeedsAdministrator);
        }
        if let Some(former) = former {
            self.save(&config).map_err(Problem::Other)?;
            log::info!("{}", tf!("settings moved from {}", former.display()));
        }
        let on_change = self.on_change.clone();
        let handle = supervisor::start(self.backend.clone(), config, Box::new(move || on_change()))
            .map_err(|e| Problem::Other(e.to_string()))?;
        if let Some(hook) = &self.before_run {
            handle.set_before_run(hook.clone());
        }
        #[cfg(windows)]
        crate::windows_backend::serve_console(handle.clone());
        *self.running.lock().unwrap_or_else(PoisonError::into_inner) = Some(handle);
        Ok(())
    }

    /// Saves a configuration and puts it into force without a gap in protection.
    pub fn commit(&mut self, config: Config) -> Result<(), String> {
        supervisor::validate(&config).map_err(|e| e.to_string())?;
        self.save(&config)?;
        self.config = Some(config.clone());
        match self.handle() {
            Some(handle) => handle.reload(config).map_err(|e| e.to_string()),
            None => {
                self.start();
                Ok(())
            }
        }
    }

    /// A file next to the settings, which only administrators can change either.
    pub fn file_beside(&self, name: &str) -> Result<PathBuf, String> {
        let file = self.file.with_file_name(name);
        #[cfg(windows)]
        if Some(&self.file) == default_file().as_ref() {
            for path in self.file.parent().into_iter().chain([file.as_path()]) {
                crate::windows_backend::check_protected(path).map_err(|e| e.to_string())?;
            }
        }
        Ok(file)
    }

    /// Keeps the displayed paths up to date. The supervisor does the same on its own.
    pub fn follow_updates(&mut self) {
        if let Some(config) = &mut self.config {
            config.follow_updates();
        }
    }

    fn save(&self, config: &Config) -> Result<(), String> {
        #[cfg(windows)]
        if Some(&self.file) == default_file().as_ref()
            && let Some(directory) = self.file.parent()
        {
            crate::windows_backend::create_protected_directory(directory)
                .map_err(|e| e.to_string())?;
        }
        config.save(&self.file).map_err(|e| e.to_string())
    }

    /// Returns once apps are resumed, rules removed and settings restored.
    pub fn stop(&self) {
        stop(&self.running);
    }

    /// The same for use on another thread.
    pub fn stopper(&self) -> impl Fn() + Send + Sync + 'static {
        let running = self.running.clone();
        move || stop(&running)
    }
}

fn stop(running: &Running) {
    let handle = running
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    if let Some(handle) = handle {
        #[cfg(windows)]
        crate::windows_backend::stop_serving_console();
        handle.stop();
    }
}

/// Where the configuration lives unless the command line says otherwise. Normal
/// programs must not be able to change it, or they could switch protection off.
pub fn default_file() -> Option<PathBuf> {
    if cfg!(windows) {
        let data = std::env::var_os("ProgramData")?;
        Some(Path::new(&data).join("argus").join("config.toml"))
    } else {
        Some("/etc/argus/config.toml".into())
    }
}

/// The settings from before the program was renamed. `None` unless `file` is the
/// default one and nobody but an administrator could have written them.
#[cfg(windows)]
fn former_file(file: &Path) -> Option<PathBuf> {
    if Some(file) != default_file().as_deref() {
        return None;
    }
    let directory = file.parent()?.with_file_name("guard");
    let former = directory.join(file.file_name()?);
    let is_trusted = |path: &Path| crate::windows_backend::check_protected(path).is_ok();
    (former.is_file() && is_trusted(&directory) && is_trusted(&former)).then_some(former)
}

#[cfg(not(windows))]
fn former_file(_: &Path) -> Option<PathBuf> {
    None
}
