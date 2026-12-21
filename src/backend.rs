//! The OS-independent contract every platform backend implements, and the
//! launch sequence built on top of it.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::config::{Config, HomeRegion, OnAgentExit, ProtectedApp, SecureRoute};
use crate::geo_sync::proxy::{ProxyEndpoint, ProxyError};
use crate::geo_sync::{ExitLocation, GeoError};

pub type ProcessId = u32;
pub type Result<T, E = BackendError> = std::result::Result<T, E>;

#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    #[error("{}", tf!("administrator rights are needed: {}", .0))]
    InsufficientPrivileges(&'static str),
    #[error("{context}: {source}")]
    Os {
        context: String,
        source: std::io::Error,
    },
    #[error("{}", tf!("not supported on this system yet: {}", .0))]
    Unsupported(&'static str),
    #[error(
        "{}", t!("another copy of Argus (or its former version, guard) is already running and controls the network rules. Close it first")
    )]
    AlreadyRunning,
    #[error("{}", t!("the tunnel or proxy is not working"))]
    PathDown,
    #[error("{}", tf!("several adapters match the tunnel settings: {}", .0.join(", ")))]
    AmbiguousTunnel(Vec<String>),
    #[error("{}", tf!("“{}” is an ordinary network adapter, not a tunnel", .0))]
    NotATunnel(String),
    #[error("{}", tf!("port {} is taken by {}, not by the given proxy", .port, owner.display()))]
    ProxyImpostor { port: u16, owner: PathBuf },
    #[error(transparent)]
    ProxySetting(#[from] ProxyError),
    #[error(transparent)]
    ExitUnknown(#[from] GeoError),
    #[error("{}", tf!("the route could not be checked: {}", .0))]
    RouteNotVerified(String),
    #[error("{}", tf!("another program was started instead of {}: {}", expected.display(), actual.display()))]
    ImageMismatch { expected: PathBuf, actual: PathBuf },
    #[error("{}", tf!("process {} is not running", .0))]
    NoSuchProcess(ProcessId),
    #[error("{0}")]
    InvalidArgument(String),
}

/// An active tunnel interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelInterface {
    pub name: String,
    /// What filters bind to: the LUID on Windows, the interface index on Unix.
    /// It usually changes when a VPN client recreates its adapter.
    pub id: u64,
}

/// A running proxy on this machine that carries traffic out securely.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalProxy {
    pub endpoint: ProxyEndpoint,
    /// The only executable allowed to serve `endpoint`.
    pub process: PathBuf,
}

/// The one way out that protected apps may use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurePath {
    Tunnel(TunnelInterface),
    Proxy(LocalProxy),
}

/// What one protected executable may do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRules {
    pub image: PathBuf,
    /// Whether it may use the secure path. It never gets any other way out.
    pub online: bool,
    pub allow_loopback: bool,
}

/// The complete desired packet-filter state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterPolicy {
    /// If an executable appears more than once, the strictest rules count.
    pub images: Vec<ImageRules>,
    /// `None` means there is no way out, so protected images get no network.
    pub path: Option<SecurePath>,
    pub guard_dns: bool,
}

impl FilterPolicy {
    /// Covers every executable in the configuration. `online` decides which apps may
    /// use `path`.
    ///
    /// With `path: None` there is no system-wide DNS guard, because the VPN client
    /// needs DNS to reconnect. Freeze protected processes *before* applying a policy
    /// without the guard, or their lookups can leak via the OS resolver.
    pub fn new(
        config: &Config,
        path: Option<SecurePath>,
        online: impl Fn(&ProtectedApp) -> bool,
    ) -> Self {
        let rules = |app| {
            let (online, allow_loopback) = (online(app), config.allow_loopback(app));
            app.images().map(move |image| ImageRules {
                image: image.clone(),
                online,
                allow_loopback,
            })
        };
        Self {
            images: config.apps.iter().flat_map(rules).collect(),
            guard_dns: config.policy.guard_dns && path.is_some(),
            path,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LaunchSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub working_dir: Option<PathBuf>,
    /// Have the OS kill the process tree when the agent exits for any reason.
    pub kill_with_agent: bool,
    /// Set when a command typed in a terminal starts the app.
    pub console: Option<ConsoleLaunch>,
}

/// What a command in a terminal hands over: the app runs as its child, in its
/// console, with its environment, as if the terminal had started it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleLaunch {
    /// The process of the command, which becomes the parent of the app.
    pub parent: ProcessId,
    /// When `parent` was created, so that a reused process id is noticed.
    pub parent_created: u64,
    /// Standard input, output and error, as handles of `parent`.
    pub stdio: [u64; 3],
    pub environment: Vec<(String, String)>,
    pub working_dir: PathBuf,
    /// The arguments as they were typed, after those of the app.
    pub raw_args: String,
    /// Has the command create the program. Without it the agent creates it.
    pub creator: Option<ConsoleCreator>,
}

/// What the command is asked to create, suspended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleOrder {
    pub program: PathBuf,
    pub command_line: String,
    pub working_dir: PathBuf,
}

/// Has the command create the program, which then gets its console: a new process
/// gets the console of the process that creates it, whatever parent it is given,
/// and the agent has none. Returns the process and thread ids of the program, which
/// waits suspended until the agent has checked it and lets it go.
#[derive(Clone)]
#[allow(clippy::type_complexity)]
pub struct ConsoleCreator(
    pub Arc<dyn Fn(&ConsoleOrder) -> std::result::Result<(u32, u32), String> + Send + Sync>,
);

impl std::fmt::Debug for ConsoleCreator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ConsoleCreator")
    }
}

impl PartialEq for ConsoleCreator {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for ConsoleCreator {}

/// Starting a Microsoft Store app. It cannot be created suspended: the system starts
/// it itself, so it runs from the moment it is activated.
#[derive(Debug, Clone)]
pub struct PackageLaunch {
    /// `PackageFamilyName!AppId`.
    pub aumid: String,
    pub args: Vec<String>,
    pub kill_with_agent: bool,
    /// What the app's rules cover. The process that comes up must be one of them.
    pub covered: Vec<PathBuf>,
}

/// A process that exists but has not executed any of its own code.
///
/// Dropping it without calling [`resume`](Self::resume) kills the process, so an
/// error on the launch path can never leave an unverified app behind.
#[must_use = "dropping a suspended process kills it"]
pub trait SuspendedProcess: Send {
    fn pid(&self) -> ProcessId;
    fn resume(self: Box<Self>) -> Result<()>;

    /// For a console launch: a handle to the process that its parent can wait on,
    /// as a handle of the parent.
    fn parent_handle(&self) -> Option<u64> {
        None
    }
}

/// A launched app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Launched {
    pub pid: ProcessId,
    /// See [`SuspendedProcess::parent_handle`].
    pub parent_handle: Option<u64>,
}

#[derive(Debug, Default)]
pub struct FreezeReport {
    /// Processes newly frozen by this call.
    pub frozen: Vec<ProcessId>,
    /// Processes that are still running, and why.
    pub failed: Vec<(ProcessId, BackendError)>,
    /// False if the tree was still spawning children when the call gave up.
    pub settled: bool,
}

impl FreezeReport {
    pub fn is_complete(&self) -> bool {
        self.settled && self.failed.is_empty()
    }
}

/// A running process that belongs to a protected app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningProcess {
    pub pid: ProcessId,
    /// `None` if the system does not let us see it.
    pub image: Option<PathBuf>,
    /// The protected executable it is, or was started by.
    pub app: PathBuf,
    /// The process that started it, if that one is in the list too.
    pub parent: Option<ProcessId>,
}

/// A connection that the filters of Argus did not let out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosedConnection {
    /// The executable as the policy named it.
    pub image: PathBuf,
    pub remote: Option<SocketAddr>,
    /// A name lookup, which may not go past the proxy.
    pub lookup: bool,
}

/// Only hints to look again. They carry no details, because by the time they are
/// handled the situation may have changed once more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendEvent {
    /// Interfaces, addresses or routes changed.
    NetworkChanged,
    /// A launched app started another process.
    ProcessStarted,
}

/// The time zone and region that the user had without Argus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnEnvironment {
    /// The Windows time zone name, e.g. `W. Europe Standard Time`.
    pub zone: String,
    /// The Windows GeoID. `None` if the user has no region set.
    pub region: Option<i32>,
}

/// What a clock on the wall shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalTime {
    pub year: u16,
    pub month: u16,
    pub day: u16,
    /// 0 is Sunday.
    pub weekday: u16,
    pub hour: u16,
    pub minute: u16,
}

/// Receives events, on any thread.
pub type Notify = Box<dyn Fn(BackendEvent) + Send + Sync>;

/// Keeps an event subscription alive; dropping it unsubscribes.
pub type Subscription = Box<dyn Send>;

/// One operating system's enforcement mechanisms.
///
/// Implementations are shared between the supervisor, tray and signal handlers,
/// so every method takes `&self` and may be called from any thread.
pub trait SecurityBackend: Send + Sync {
    fn name(&self) -> &'static str;

    /// Fails if the agent lacks the rights to enforce anything.
    fn preflight(&self) -> Result<()>;

    /// The active tunnel or proxy, or `None` if it is missing or down.
    fn find_path(&self, route: &SecureRoute) -> Result<Option<SecurePath>>;

    /// A number that changes when `path` may have got another exit while it is
    /// still the same tunnel or proxy. Not every switch is visible from here.
    fn path_revision(&self, path: &SecurePath) -> Result<u64>;

    /// Names of active interfaces that could be a tunnel.
    fn tunnel_candidates(&self) -> Result<Vec<String>>;

    // Tier 1: packet filtering.

    /// Atomically replaces all filters. On error the previous ones stay active.
    fn apply_filters(&self, policy: &FilterPolicy) -> Result<()>;
    fn remove_filters(&self) -> Result<()>;

    /// Keeps the executables of the filters in force without any network after the
    /// agent ends, until an agent starts again: for the moment a newer version
    /// replaces this one. Without filters in force it does nothing.
    fn hand_over(&self) -> Result<()> {
        Ok(())
    }

    /// Lifts what [`Self::hand_over`] left. Call it once the filters are in force.
    fn take_over(&self) -> Result<()> {
        Ok(())
    }

    /// Brings console programs in line with `config`: the copies of interpreters,
    /// the commands that terminals find, and the network block that keeps the copies
    /// offline whenever no agent runs. Needs administrator rights.
    fn prepare_console(&self, config: &Config) -> Result<()> {
        let _ = config;
        Ok(())
    }

    /// Whether the applied filters still exist. The system drops them if its
    /// filtering service is restarted.
    fn filters_active(&self) -> Result<bool>;

    // Tier 2: launch control.

    fn spawn_suspended(&self, spec: &LaunchSpec) -> Result<Box<dyn SuspendedProcess>>;

    /// Opens a terminal window for the user that runs `command`, one of the commands
    /// of console programs. The command asks the agent for the program, as if it was
    /// typed, and the window stays open once the program ends, with what it wrote.
    fn open_terminal(&self, command: &str) -> Result<()> {
        let _ = command;
        Err(BackendError::Unsupported(t!("opening a terminal")))
    }

    /// Starts a Store app and returns the process that hosts it. The filters must be in
    /// force already, since nothing holds the app back. Kills it and fails if it
    /// comes up elevated or as a program the rules do not cover.
    fn activate_package(&self, launch: &PackageLaunch) -> Result<ProcessId> {
        let _ = launch;
        Err(BackendError::Unsupported(t!(
            "launching apps from the Microsoft Store"
        )))
    }

    /// Calls `notify` on changes until the result is dropped. Processes are
    /// reported only for apps launched after this call.
    fn watch(&self, notify: Notify) -> Result<Subscription>;

    /// Outbound connections of protected executables that the filters closed since
    /// the last call. Systems that cannot tell return none.
    fn closed(&self) -> Vec<ClosedConnection> {
        Vec::new()
    }

    // Tier 3: freezing.

    /// Processes whose executable is one of `images`, everything they started, and
    /// everything that apps launched by this backend started.
    fn find_running(&self, images: &[PathBuf]) -> Result<Vec<RunningProcess>>;

    /// Processes of the interpreter `runtime` that run `script`. A console program
    /// runs in a copy of its interpreter, so these were started past Argus, such as
    /// in a terminal that was open before the program was added.
    fn running_script(&self, runtime: &Path, script: &Path) -> Vec<ProcessId> {
        let _ = (runtime, script);
        Vec::new()
    }

    /// Freezes `root` and all its descendants. Processes this backend already
    /// froze are skipped, so calling it repeatedly is safe.
    fn freeze_tree(&self, root: ProcessId) -> Result<FreezeReport>;

    /// Lets processes go on that were held from their start until the filters cover
    /// them: those started inside console programs. Only those among `seen`, the
    /// processes whose executables the filters were just made for. Call it after
    /// the filters and any freezing are in place.
    fn release_held(&self, seen: &[ProcessId]) {
        let _ = seen;
    }

    /// Resumes everything this backend froze, returning those that failed. Failed
    /// ones stay tracked, so the call can be retried.
    fn thaw_all(&self) -> Vec<(ProcessId, BackendError)>;

    // Tier 4: time zone and region.

    /// Remembers the user's own time zone and region. Does nothing if they are
    /// already remembered, including by an earlier run that crashed: in that case
    /// the current settings are not the user's own.
    fn snapshot_environment(&self) -> Result<()>;

    /// Sets the system's time zone and region to match `exit`, taking a snapshot
    /// first if there is none. A part that `exit` does not determine is left as is.
    fn sync_environment(&self, exit: &ExitLocation) -> Result<()>;

    /// What to set instead of the remembered settings when they are put back.
    fn set_home(&self, home: Option<&HomeRegion>) {
        let _ = home;
    }

    /// The user's own settings: the remembered ones, or else the current ones.
    fn own_environment(&self) -> Option<OwnEnvironment> {
        None
    }

    /// Puts back the remembered settings, except those the user has changed since.
    /// Does nothing without a snapshot. Call it whenever protection is paused, and
    /// at startup to clean up after a crash. At startup, call it only once
    /// `apply_filters` has ruled out that another agent is running.
    fn restore_environment(&self) -> Result<()>;

    /// Resumes frozen processes, removes all rules and restores the environment if
    /// this object changed it.
    /// Attempts every step even if one fails. Safe to call repeatedly;
    /// implementations also do this on drop.
    fn shutdown(&self) -> Result<()>;
}

/// Starts a protected app so that it cannot run before its traffic is confined.
///
/// `path` must be verified and in force in the packet filters already. The process
/// runs only if that is still the active path once it has been created.
pub fn secure_launch(
    backend: &dyn SecurityBackend,
    config: &Config,
    app: &ProtectedApp,
    path: &SecurePath,
) -> Result<ProcessId> {
    secure_launch_with(backend, config, app, path, None).map(|launched| launched.pid)
}

/// Like [`secure_launch`], for a command typed in a terminal if `console` is set.
pub fn secure_launch_with(
    backend: &dyn SecurityBackend,
    config: &Config,
    app: &ProtectedApp,
    path: &SecurePath,
    console: Option<ConsoleLaunch>,
) -> Result<Launched> {
    ensure_covered(config, &app.path)?;
    if console.is_some() && app.package.is_some() {
        return Err(BackendError::InvalidArgument(
            t!("an app from the Microsoft Store cannot be a console program").into(),
        ));
    }
    if let Some(aumid) = &app.package {
        // Activation cannot be undone by dropping a handle. The filters are bound to
        // the tunnel, so even if it goes down right now, the app has no way out.
        if backend.find_path(&config.route)?.as_ref() != Some(path) {
            return Err(BackendError::PathDown);
        }
        let pid = backend.activate_package(&PackageLaunch {
            aumid: aumid.clone(),
            args: app.args.clone(),
            kill_with_agent: config.on_agent_exit(app) == OnAgentExit::Terminate,
            covered: app.images().cloned().collect(),
        })?;
        return Ok(Launched {
            pid,
            parent_handle: None,
        });
    }
    let process = backend.spawn_suspended(&LaunchSpec {
        program: app.path.clone(),
        args: app.args.clone(),
        working_dir: app.working_dir.clone(),
        kill_with_agent: config.on_agent_exit(app) == OnAgentExit::Terminate,
        console,
    })?;

    // From here on, every early return drops `process`, which kills it.
    if backend.find_path(&config.route)?.as_ref() != Some(path) {
        return Err(BackendError::PathDown);
    }
    let launched = Launched {
        pid: process.pid(),
        parent_handle: process.parent_handle(),
    };
    process.resume()?;
    Ok(launched)
}

fn ensure_covered(config: &Config, image: &Path) -> Result<()> {
    if config.images().any(|i| i == image) {
        Ok(())
    } else {
        Err(BackendError::InvalidArgument(tf!(
            "{} is not in the list of protected programs",
            image.display()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_guard_is_lifted_without_a_tunnel() {
        let path = if cfg!(windows) { r"C:\a.exe" } else { "/bin/a" };
        let config = Config::parse(&format!(
            "[tunnel]\ninterface='wg0'\n[[app]]\nname='a'\npath='{path}'"
        ))
        .unwrap();
        let tunnel = SecurePath::Tunnel(TunnelInterface {
            name: "wg0".into(),
            id: 1,
        });
        assert!(FilterPolicy::new(&config, Some(tunnel), |_| true).guard_dns);
        assert!(!FilterPolicy::new(&config, None, |_| true).guard_dns);
    }
}
