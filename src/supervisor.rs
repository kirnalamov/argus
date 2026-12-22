//! Connects the backend's mechanisms: watches the tunnel or proxy, and lets
//! protected apps run only while it is up and verified.
//!
//! One thread makes all decisions. Everyone else reads [`AgentState`] and sends
//! commands through a [`SupervisorHandle`].

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Condvar, Mutex, PoisonError, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crate::backend::{
    BackendError, BackendEvent, ClosedConnection, ConsoleLaunch, FilterPolicy, ImageRules,
    ProcessId, Result, RunningProcess, SecurePath, SecurityBackend, Subscription, secure_launch,
    secure_launch_with,
};
use crate::config::{self, Config, OnWrongExit, ProtectedApp, SecureRoute};
use crate::geo_sync::ExitLocation;
use crate::verify::{CheckError, ExitCheck, ExitVerifier};

/// Events are only hints, so the situation is also looked at this often.
const POLL: Duration = Duration::from_secs(2);
/// The same cause of closed connections is told again after this long.
const RETELL: Duration = Duration::from_secs(10 * 60);
/// Pause before repeating a check that did not pass.
const RETRY: Duration = Duration::from_secs(5);
/// A network change that left the path alone triggers a check after `SETTLE`, but
/// not more often than every `MIN_CHECK_GAP`.
const SETTLE: Duration = Duration::from_secs(1);
const MIN_CHECK_GAP: Duration = Duration::from_secs(10);
/// How often Argus looks for console programs started past it.
const OUTSIDE_EVERY: Duration = Duration::from_secs(10);
/// Pause before asking again while the tunnel carries nothing.
const RECONNECT: Duration = Duration::from_secs(3);
/// So many checks may go unheard before this is reported as a problem. A VPN client
/// that switches servers needs a while.
const PATIENCE: u32 = 5;
/// Windows ends a process about 5 seconds after asking it to stop.
const STOP_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    Starting,
    /// Apps run, and only through the verified path.
    Protected,
    /// The path is up and its exit is being checked. Apps are frozen.
    Checking,
    /// The path is up but did not pass the check. Apps are frozen.
    Blocked(String),
    /// Apps are frozen.
    PathDown(String),
    /// The kill switch is on. Apps run without any network.
    Locked,
    /// Switched off by the user. Apps run unprotected.
    Paused,
    /// The packet filters could not be set. Apps are frozen.
    Failed(String),
    /// The agent has ended and cleaned up.
    Stopped,
}

/// Why apps stand still, for the journal.
fn why_frozen(status: &Status) -> String {
    match status {
        Status::Checking | Status::Starting => t!(
            "The exit of the tunnel is being checked. The apps go on as soon as it is confirmed."
        )
        .to_owned(),
        Status::Blocked(reason) => tf!(
            "The exit did not pass the check: {reason}. The apps stay frozen until it does.",
            reason
        ),
        Status::PathDown(reason) => tf!(
            "The tunnel is gone: {reason}. The apps go on when it is back.",
            reason
        ),
        Status::Failed(reason) => tf!(
            "Argus could not put its network rules in place: {reason}. The apps stay frozen so that nothing gets past the tunnel.",
            reason
        ),
        _ => t!("The apps stand still while Argus changes its network rules.").to_owned(),
    }
}

impl Status {
    /// Whether protected apps have to stand still.
    pub fn is_holding(&self) -> bool {
        matches!(
            self,
            Self::Checking | Self::Blocked(_) | Self::PathDown(_) | Self::Failed(_)
        )
    }

    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Blocked(reason) | Self::PathDown(reason) | Self::Failed(reason) => Some(reason),
            _ => None,
        }
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Starting => t!("Starting"),
            Self::Protected => t!("Protection is on"),
            Self::Checking => t!("Checking the exit, apps are frozen"),
            Self::Blocked(_) => t!("Exit not confirmed, apps are frozen"),
            Self::PathDown(_) => t!("The tunnel is gone, apps are frozen"),
            Self::Locked => t!("The apps are cut off"),
            Self::Paused => t!("Paused, no protection"),
            Self::Failed(_) => t!("Error, apps are frozen"),
            Self::Stopped => t!("Stopped, no protection"),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppRun {
    Stopped,
    Running,
    Frozen,
}

/// What an app's own rules allow while the secure path is up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Open,
    /// A kill switch is on, the app's own or the general one.
    Offline,
    /// The app may not use this exit. It runs without network.
    WrongExitOffline,
    /// The app may not use this exit. It is frozen.
    WrongExitFrozen,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppState {
    pub name: String,
    pub run: AppRun,
    pub access: Access,
    /// Will be launched as soon as that is safe.
    pub waiting: bool,
    /// Executables the app started that are not in its `helpers`. They get the same
    /// packet filters for as long as the agent runs.
    pub found: Vec<PathBuf>,
    /// Its processes and those they started, as last seen.
    pub processes: Vec<AppProcess>,
    /// Connections that Argus did not let out, since the start.
    pub closed: Option<Closed>,
    /// Started by a command in a terminal.
    pub in_terminal: bool,
    /// Runs in a copy of its interpreter, which has no network at all while Argus
    /// is paused or closed.
    pub in_copy: bool,
    /// Processes of a console program that run its script past Argus, in the
    /// original interpreter, without any protection.
    pub outside: Vec<ProcessId>,
    /// How often a command in a terminal started it under protection.
    pub terminal_starts: u32,
}

/// Connections of an app that the filters closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Closed {
    /// Of the last one.
    pub why: ClosedWhy,
    pub remote: Option<SocketAddr>,
    pub count: u32,
    /// Grows whenever it is worth telling the user: on a new cause, and then at
    /// most every [`RETELL`].
    pub told: u32,
}

/// Why a connection was closed: what the app sees is only a refusal by Windows,
/// such as WSAEACCES, "access forbidden by its access permissions".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClosedWhy {
    /// It went out past the tunnel, so its address is routed outside it.
    PastTunnel,
    /// It went out directly instead of through the proxy.
    PastProxy,
    /// It looked a name up itself, which would tell the network what it visits.
    Lookup,
    /// The exit does not fit the rule of the app.
    WrongExit,
    /// The kill switch is on.
    KillSwitch,
    /// There is no verified secure path yet.
    NoPath,
}

impl ClosedWhy {
    /// A few words, after "connection closed".
    pub fn cause(self) -> &'static str {
        match self {
            Self::PastTunnel => t!("it went past the tunnel"),
            Self::PastProxy => t!("it went past the proxy"),
            Self::Lookup => t!("a name lookup past the proxy"),
            Self::WrongExit => t!("this exit is not allowed for it"),
            Self::KillSwitch => t!("its network is switched off"),
            Self::NoPath => t!("no protected connection yet"),
        }
    }

    /// What it means and what to do.
    pub fn advice(self) -> &'static str {
        match self {
            Self::PastTunnel => t!(
                "The tunnel client most likely sends this address directly, not through the tunnel: look at its exceptions (split tunneling, direct routes, lists of services). Until the address goes through the tunnel, the app cannot reach it."
            ),
            Self::PastProxy => t!(
                "The app does not use the proxy for this connection. Set the proxy in its settings, or protect it with a tunnel."
            ),
            Self::Lookup => t!(
                "The app looks names up itself instead of asking the proxy. Set it to resolve names through the proxy (SOCKS5 with remote DNS)."
            ),
            Self::WrongExit => t!(
                "Switch to an exit that the rule allows, or change the rule on the page of the app."
            ),
            Self::KillSwitch => {
                t!("The app has no network until it is switched on again in Argus.")
            }
            Self::NoPath => t!(
                "The app gets the network once the tunnel or proxy is up and its exit is checked."
            ),
        }
    }
}

/// Why a command typed in a terminal waits, short enough for one line there.
fn wait_reason(status: &Status) -> String {
    match status {
        Status::Paused => t!("protection is off: switch it on in Argus").into(),
        Status::PathDown(_) => t!("the tunnel is not connected").into(),
        Status::Starting | Status::Checking => t!("Argus is checking the exit").into(),
        status => status.to_string(),
    }
}

/// Programs try IPv6 and local addresses on the side, and do without them.
fn worth_telling(why: ClosedWhy, remote: Option<SocketAddr>) -> bool {
    if why == ClosedWhy::Lookup {
        return true;
    }
    let Some(IpAddr::V4(ip)) = remote.map(|remote| remote.ip()) else {
        return false;
    };
    let shared = ip.octets()[0] == 100 && (ip.octets()[1] & 0xc0) == 64;
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || shared)
}

/// A process of an app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppProcess {
    pub pid: ProcessId,
    /// The process of the list that started it.
    pub parent: Option<ProcessId>,
    /// `None` if Windows does not let Argus see it.
    pub image: Option<PathBuf>,
    pub frozen: bool,
}

/// What the user interface shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentState {
    pub status: Status,
    pub path: Option<SecurePath>,
    pub exit: Option<ExitLocation>,
    /// When `exit` was last confirmed.
    pub exit_checked: Option<SystemTime>,
    /// The location that time zone and region currently match.
    pub synced: Option<ExitLocation>,
    pub lock_mode: bool,
    /// How long the exit takes to answer, in milliseconds.
    pub latency: Option<u32>,
    pub apps: Vec<AppState>,
}

impl AgentState {
    pub fn stopped() -> Self {
        Self {
            status: Status::Stopped,
            path: None,
            exit: None,
            exit_checked: None,
            synced: None,
            lock_mode: false,
            latency: None,
            apps: Vec::new(),
        }
    }
}

pub type SharedState = Arc<RwLock<AgentState>>;
/// Called after every change of the shared state, on the supervisor's thread.
pub type OnChange = Box<dyn Fn() + Send>;

/// Called before protected apps are started or resumed, on the supervisor's thread.
/// It must return soon.
pub type BeforeRun = Arc<dyn Fn() + Send + Sync>;

type CheckResult = Result<Option<ExitLocation>, CheckError>;

/// A command typed in a terminal that asks for its program.
pub struct ConsoleRequest {
    /// As `console.command` in the settings.
    pub command: String,
    pub launch: ConsoleLaunch,
    pub reply: Sender<ConsoleReply>,
    /// Set once the command is gone, for example after Ctrl+C.
    pub cancelled: Arc<AtomicBool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsoleReply {
    /// Not yet safe to start, for the reason given.
    Waiting(String),
    Started {
        pid: ProcessId,
        /// For the command to wait on, as one of its handles.
        handle: Option<u64>,
    },
    Failed(String),
}

enum Event {
    Backend(BackendEvent),
    Console(Box<ConsoleRequest>),
    Checked(u64, CheckResult),
    Pause,
    Resume,
    Launch(String),
    Reload(Box<Config>, Option<Arc<dyn ExitCheck>>),
    BeforeRun(BeforeRun),
    Stop,
}

/// Controls a running supervisor. Clones control the same one.
#[derive(Clone)]
pub struct SupervisorHandle {
    events: Sender<Event>,
    state: SharedState,
    stopped: Arc<Signal>,
    backend: Arc<dyn SecurityBackend>,
}

impl SupervisorHandle {
    pub fn state(&self) -> AgentState {
        read(&self.state)
    }

    /// Starts an app as soon as that is safe.
    pub fn launch(&self, app: &str) {
        self.send(Event::Launch(app.to_owned()));
    }

    /// Starts the program of a command typed in a terminal as soon as that is safe.
    /// Returns false if this supervisor has stopped.
    pub fn launch_console(&self, request: ConsoleRequest) -> bool {
        self.events.send(Event::Console(Box::new(request))).is_ok()
    }

    /// Stops protecting: resumes apps, lifts all rules and restores the time zone
    /// and region.
    pub fn pause(&self) {
        self.send(Event::Pause);
    }

    pub fn resume(&self) {
        self.send(Event::Resume);
    }

    pub fn set_before_run(&self, hook: BeforeRun) {
        self.send(Event::BeforeRun(hook));
    }

    /// Switches to another configuration without a moment of lower protection.
    /// On error the current one stays in force.
    pub fn reload(&self, config: Config) -> Result<()> {
        let check = exit_check(&config)?;
        self.send(Event::Reload(Box::new(config), check));
        Ok(())
    }

    /// Stops the supervisor and returns once everything is cleaned up.
    pub fn stop(&self) {
        self.send(Event::Stop);
        if !self.stopped.wait(Some(STOP_TIMEOUT)) {
            log::error!(
                "{}",
                t!("the protection module does not respond, restoring the settings without it")
            );
            if let Err(error) = self.backend.shutdown() {
                log::error!(
                    "{}",
                    tf!("not everything could be restored: {error}", error)
                );
            }
        }
    }

    /// Returns once the supervisor has stopped.
    pub fn wait(&self) {
        self.stopped.wait(None);
    }

    /// Commands to a supervisor that has already stopped have no effect.
    fn send(&self, event: Event) {
        let _ = self.events.send(event);
    }
}

#[derive(Default)]
struct Signal {
    set: Mutex<bool>,
    changed: Condvar,
}

impl Signal {
    fn set(&self) {
        *self.set.lock().unwrap_or_else(PoisonError::into_inner) = true;
        self.changed.notify_all();
    }

    /// Returns whether the signal was set in time.
    fn wait(&self, timeout: Option<Duration>) -> bool {
        let set = self.set.lock().unwrap_or_else(PoisonError::into_inner);
        let timeout = timeout.unwrap_or(Duration::MAX);
        let result = self.changed.wait_timeout_while(set, timeout, |set| !*set);
        *result.unwrap_or_else(PoisonError::into_inner).0
    }
}

fn read(state: &SharedState) -> AgentState {
    state.read().unwrap_or_else(PoisonError::into_inner).clone()
}

fn exit_check(config: &Config) -> Result<Option<Arc<dyn ExitCheck>>> {
    Ok(ExitVerifier::new(config)?.map(|verifier| Arc::new(verifier) as _))
}

/// Whether `config` can be put into force, as far as that can be told beforehand.
pub fn validate(config: &Config) -> Result<()> {
    exit_check(config).map(|_| ())
}

/// Starts protecting. When this returns, the packet filters are in force.
pub fn start(
    backend: Arc<dyn SecurityBackend>,
    config: Config,
    on_change: OnChange,
) -> Result<SupervisorHandle> {
    let check = exit_check(&config)?;
    start_with(backend, config, check, on_change)
}

/// Like [`start`], with a custom exit check.
pub fn start_with(
    backend: Arc<dyn SecurityBackend>,
    config: Config,
    check: Option<Arc<dyn ExitCheck>>,
    on_change: OnChange,
) -> Result<SupervisorHandle> {
    backend.preflight()?;
    let (mut supervisor, events) = Supervisor::new(backend, config, check, on_change);
    let handle = SupervisorHandle {
        events: supervisor.events.clone(),
        state: supervisor.shared.clone(),
        stopped: supervisor.stopped.clone(),
        backend: supervisor.backend.clone(),
    };
    // On error, dropping the supervisor cleans up.
    supervisor.take_control()?;
    thread::Builder::new()
        .name("supervisor".into())
        .spawn(move || supervisor.run(&events))
        .map_err(|source| BackendError::Os {
            context: t!("starting the protection module").into(),
            source,
        })?;
    Ok(handle)
}

struct Supervisor {
    backend: Arc<dyn SecurityBackend>,
    before_run: Option<BeforeRun>,
    config: Config,
    check: Option<Arc<dyn ExitCheck>>,
    /// For the watcher and for check threads.
    events: Sender<Event>,
    watch: Option<Subscription>,

    status: Status,
    /// The path that `status` refers to, with its revision.
    route: Option<(SecurePath, u64)>,
    exit: Option<ExitLocation>,
    synced: Option<ExitLocation>,
    latency: Option<u32>,

    processes: Vec<RunningProcess>,
    frozen: HashSet<ProcessId>,
    /// Processes already reported as impossible to freeze.
    unfreezable: HashSet<ProcessId>,
    /// Some processes could not be resumed yet.
    thaw_again: bool,
    /// Executables found at run time, with the protected ones that started them.
    found: BTreeMap<PathBuf, BTreeSet<PathBuf>>,
    /// The access of every app that the filters now reflect. `None` while they allow
    /// nobody out.
    applied: Option<Vec<Access>>,
    /// The last access written to the log, by app.
    logged: BTreeMap<String, Access>,
    /// Closed connections by app, with the cause last told and when.
    closed: BTreeMap<String, (Closed, Option<(ClosedWhy, Instant)>)>,
    /// Frozen although allowed to run, because a frozen app started them.
    collateral: HashSet<ProcessId>,
    launches: Vec<String>,
    console_launches: Vec<ConsoleRequest>,
    /// Console programs running past Argus, by app.
    outside: BTreeMap<String, Vec<ProcessId>>,
    outside_seen: Option<Instant>,
    /// Starts from a terminal, by app.
    terminal_starts: BTreeMap<String, u32>,

    checks_started: u64,
    /// The only check whose result still counts.
    current_check: Option<u64>,
    last_check: Option<Instant>,
    exit_checked: Option<SystemTime>,
    next_check: Instant,
    /// The network changed while a check was running.
    check_again: bool,
    /// Checks in a row that found no connection through the path.
    unheard: u32,
    /// The network has changed since the last answer.
    unsettled: bool,

    shared: SharedState,
    on_change: OnChange,
    stopped: Arc<Signal>,
}

/// Cleans up however the supervisor ends, including by a panic.
impl Drop for Supervisor {
    fn drop(&mut self) {
        self.watch = None;
        if let Err(error) = self.backend.shutdown() {
            log::error!(
                "{}",
                tf!("not everything could be restored: {error}", error)
            );
        }
        self.processes.clear();
        self.frozen.clear();
        self.route = None;
        self.exit = None;
        self.synced = None;
        self.latency = None;
        self.status = Status::Stopped;
        log::info!(
            "{}",
            t!("stopped: apps unfrozen, rules removed, time zone and region restored")
        );
        self.publish();
        self.stopped.set();
    }
}

impl Supervisor {
    fn new(
        backend: Arc<dyn SecurityBackend>,
        mut config: Config,
        check: Option<Arc<dyn ExitCheck>>,
        on_change: OnChange,
    ) -> (Self, Receiver<Event>) {
        let (events, receiver) = mpsc::channel();
        config.follow_updates();
        let supervisor = Self {
            backend,
            before_run: None,
            config,
            check,
            events,
            watch: None,
            status: Status::Starting,
            route: None,
            exit: None,
            synced: None,
            latency: None,
            processes: Vec::new(),
            frozen: HashSet::new(),
            unfreezable: HashSet::new(),
            thaw_again: false,
            found: BTreeMap::new(),
            applied: None,
            logged: BTreeMap::new(),
            closed: BTreeMap::new(),
            collateral: HashSet::new(),
            launches: Vec::new(),
            console_launches: Vec::new(),
            outside: BTreeMap::new(),
            outside_seen: None,
            terminal_starts: BTreeMap::new(),
            checks_started: 0,
            current_check: None,
            last_check: None,
            exit_checked: None,
            next_check: Instant::now(),
            check_again: false,
            unheard: 0,
            unsettled: false,
            shared: Arc::new(RwLock::new(AgentState::stopped())),
            on_change,
            stopped: Arc::default(),
        };
        (supervisor, receiver)
    }

    /// Blocks all protected apps and undoes what a crashed run left behind.
    fn take_control(&mut self) -> Result<()> {
        // An unusable path is reported by the first evaluation.
        self.route = self.find_route().ok().flatten();
        // Before the filters, which need the copies of interpreters to exist.
        self.prepare_console();
        // The first step, because it fails if another agent is running. That one's
        // time zone sync must not be undone.
        self.apply(false)?;
        // The version that this one replaced kept the apps offline until now.
        if let Err(error) = self.backend.take_over() {
            log::warn!(
                "{}",
                tf!("could not remove the rules of the update: {error}", error)
            );
        }
        self.backend.set_home(self.config.home.as_ref());
        if let Err(error) = self.backend.restore_environment() {
            log::warn!(
                "{}",
                tf!(
                    "could not restore the settings after the last run: {error}",
                    error
                )
            );
        }
        let events = self.events.clone();
        let watch = self.backend.watch(Box::new(move |event| {
            let _ = events.send(Event::Backend(event));
        }));
        match watch {
            Ok(watch) => self.watch = Some(watch),
            Err(error) => log::warn!(
                "{}",
                tf!(
                    "the system does not report changes, only the regular checks work: {error}",
                    error
                )
            ),
        }
        Ok(())
    }

    fn run(mut self, events: &Receiver<Event>) {
        loop {
            self.evaluate();
            match events.recv_timeout(self.idle_time()) {
                Ok(event) => {
                    // Network changes come in bursts. One look covers them all.
                    for event in std::iter::once(event).chain(events.try_iter()) {
                        if !self.handle(event) {
                            return;
                        }
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }

    fn idle_time(&self) -> Duration {
        if self.check_is_pending() {
            POLL.min(self.next_check.saturating_duration_since(Instant::now()))
        } else {
            POLL
        }
    }

    /// Returns false if the supervisor has to stop.
    fn handle(&mut self, event: Event) -> bool {
        match event {
            Event::Backend(BackendEvent::NetworkChanged) => {
                // Most changes concern other adapters, addresses of no interest or
                // routes of the system. Those that can bring another exit change the
                // revision of the path, and `route_is_up` holds the apps for them.
                self.unsettled = true;
                self.check_soon();
            }
            // Only wakes the loop up.
            Event::Backend(BackendEvent::ProcessStarted) => {}
            Event::Checked(id, result) => self.finish_check(id, result),
            Event::Pause => self.pause(),
            Event::Resume => {
                if self.status == Status::Paused {
                    log::info!("{}", t!("protection resumed"));
                    self.status = Status::Starting;
                }
            }
            Event::Launch(app) => {
                let known = self.config.apps.iter().find(|a| a.name == app);
                // A console program started in a window of its own takes the window
                // with it when it ends, and with it what it wrote, an error too.
                // In a terminal it stays, and the command waits for a safe moment.
                if let Some(console) = known.and_then(|app| app.console.as_ref())
                    && known.is_some_and(|app| app.package.is_none())
                {
                    match self.backend.open_terminal(&console.command) {
                        Ok(()) => log::info!("{}", tf!("{app}: opened in a terminal", app)),
                        Err(error) => log::error!(
                            "{}",
                            tf!("{app}: could not open a terminal: {error}", app, error)
                        ),
                    }
                    return true;
                }
                let wrong_exit =
                    known.is_some_and(|app| self.access(app) == Access::WrongExitFrozen);
                if !self.is_open() || wrong_exit {
                    log::info!("{}", tf!("{app}: will start as soon as it is safe", app));
                }
                // A second click while waiting does not mean two windows.
                if !self.launches.contains(&app) {
                    self.launches.push(app);
                }
            }
            Event::Console(request) => self.queue_console(*request),
            Event::Reload(config, check) => self.reload(*config, check),
            Event::BeforeRun(hook) => self.before_run = Some(hook),
            Event::Stop => return false,
        }
        true
    }

    /// Looks at the whole situation and reacts to whatever has changed.
    fn evaluate(&mut self) {
        if self.thaw_again && !self.status.is_holding() {
            self.thaw();
        }
        if self.status != Status::Paused {
            if self.config.follow_updates()
                && let Err(error) = self.apply(self.is_open())
            {
                self.fail(&error);
            }
            self.check_filters();
            match self.find_route() {
                Ok(Some(route)) => self.route_is_up(route),
                Ok(None) => {
                    self.route_is_down(t!("no matching tunnel or proxy is connected").into())
                }
                Err(error) => self.route_is_down(error.to_string()),
            }
        }
        self.survey();
        if self.is_open() && self.applied != Some(self.accesses()) {
            self.readjust();
        }
        self.freeze();
        // New processes of console programs wait for this point: covered by the
        // filters and, if they must be, frozen.
        let seen: Vec<_> = self.processes.iter().map(|p| p.pid).collect();
        self.backend.release_held(&seen);
        self.thaw_allowed();
        self.log_access();
        self.take_closed();
        self.look_outside();
        self.start_due_check();
        self.launch_waiting();
        self.publish();
    }

    /// Whether apps run according to their own rules.
    fn is_open(&self) -> bool {
        matches!(self.status, Status::Protected | Status::Locked)
    }

    fn access(&self, app: &ProtectedApp) -> Access {
        if self.config.policy.lock_mode || app.lock_mode {
            Access::Offline
        } else if app.allows(self.exit.as_ref()) {
            Access::Open
        } else {
            match app.on_wrong_exit {
                OnWrongExit::Freeze => Access::WrongExitFrozen,
                OnWrongExit::Offline => Access::WrongExitOffline,
            }
        }
    }

    fn accesses(&self) -> Vec<Access> {
        let apps = self.config.apps.iter();
        apps.map(|app| self.access(app)).collect()
    }

    /// Puts changed rules of single apps into force. Freezes before the filters
    /// change, and the caller resumes afterwards.
    fn readjust(&mut self) {
        self.list_processes();
        self.freeze();
        if let Err(error) = self.apply(true) {
            self.fail(&error);
        }
    }

    fn fail(&mut self, error: &BackendError) {
        self.current_check = None;
        self.freeze_now(why_frozen(&Status::Failed(error.to_string())));
        self.set_status(Status::Failed(error.to_string()));
    }

    /// Explains the connections that the filters closed: once per cause, and then
    /// at most every [`RETELL`], so that a busy app does not flood the log.
    fn take_closed(&mut self) {
        for connection in self.backend.closed() {
            let Some(app) = self.owner(&connection.image) else {
                continue;
            };
            let why = self.why_closed(app, &connection);
            let name = app.name.clone();
            let (closed, told) = self.closed.entry(name.clone()).or_insert((
                Closed {
                    why,
                    remote: None,
                    count: 0,
                    told: 0,
                },
                None,
            ));
            closed.why = why;
            closed.remote = connection.remote;
            closed.count = closed.count.saturating_add(1);
            let due = told.is_none_or(|(before, at)| before != why || at.elapsed() >= RETELL);
            if !due || !worth_telling(why, connection.remote) {
                continue;
            }
            closed.told += 1;
            *told = Some((why, Instant::now()));
            let remote = connection
                .remote
                .map_or_else(|| t!("a server").to_owned(), |remote| remote.to_string());
            log::warn!(
                "{}",
                tf!(
                    "{}: Argus closed a connection to {}: {}. {}",
                    name,
                    remote,
                    why.cause(),
                    why.advice()
                )
            );
        }
    }

    /// The app that an executable belongs to, also one it started.
    fn owner(&self, image: &Path) -> Option<&ProtectedApp> {
        let is = |other: &Path| config::same_image(image, other);
        let apps = || self.config.apps.iter();
        if let Some(app) = apps().find(|app| app.images().any(|i| is(i))) {
            return Some(app);
        }
        let (_, starters) = self.found.iter().find(|(found, _)| is(found))?;
        apps().find(|app| {
            app.images()
                .any(|i| starters.iter().any(|s| config::same_image(i, s)))
        })
    }

    fn why_closed(&self, app: &ProtectedApp, connection: &ClosedConnection) -> ClosedWhy {
        if !self.is_open() {
            return ClosedWhy::NoPath;
        }
        match self.access(app) {
            Access::Offline => ClosedWhy::KillSwitch,
            Access::WrongExitOffline | Access::WrongExitFrozen if self.exit.is_none() => {
                ClosedWhy::NoPath
            }
            Access::WrongExitOffline | Access::WrongExitFrozen => ClosedWhy::WrongExit,
            Access::Open => match &self.route {
                Some((SecurePath::Proxy(_), _)) if connection.lookup => ClosedWhy::Lookup,
                Some((SecurePath::Proxy(_), _)) => ClosedWhy::PastProxy,
                _ => ClosedWhy::PastTunnel,
            },
        }
    }

    fn log_access(&mut self) {
        if !self.is_open() {
            return;
        }
        // Until the exit is known, there is nothing to say about it.
        let known = self.exit.is_some();
        let mut logged = BTreeMap::new();
        for app in &self.config.apps {
            let access = self.access(app);
            let old = self.logged.get(&app.name).copied().unwrap_or(Access::Open);
            let exit = self.exit.as_ref().map(ToString::to_string);
            let exit = exit.unwrap_or_default();
            match access {
                _ if access == old => {}
                Access::WrongExitFrozen if known => {
                    log::warn!(
                        "{}",
                        tf!(
                            "{}: the IP does not fit ({exit}), waiting for an allowed one",
                            app.name,
                            exit
                        )
                    );
                }
                Access::WrongExitOffline if known => {
                    log::warn!(
                        "{}",
                        tf!(
                            "{}: the IP does not fit ({exit}), network cut off",
                            app.name,
                            exit
                        )
                    );
                }
                Access::WrongExitFrozen | Access::WrongExitOffline => {
                    logged.insert(app.name.clone(), old);
                    continue;
                }
                Access::Offline => log::info!("{}", tf!("{}: network cut off", app.name)),
                Access::Open => log::info!("{}", tf!("{}: network allowed", app.name)),
            }
            logged.insert(app.name.clone(), access);
        }
        self.logged = logged;
    }

    /// Windows drops all rules if its filtering service restarts.
    fn check_filters(&mut self) {
        // After a failure the rules are set again in any case.
        if matches!(self.status, Status::Starting | Status::Failed(_)) {
            return;
        }
        let problem = match self.backend.filters_active() {
            Ok(true) => return,
            Ok(false) => t!("the network rules are gone").to_owned(),
            Err(error) => error.to_string(),
        };
        self.freeze_now(why_frozen(&Status::Failed(problem.clone())));
        self.current_check = None;
        self.set_status(Status::Failed(problem));
    }

    fn find_route(&self) -> Result<Option<(SecurePath, u64)>> {
        let Some(path) = self.backend.find_path(&self.config.route)? else {
            return Ok(None);
        };
        let revision = self.backend.path_revision(&path)?;
        Ok(Some((path, revision)))
    }

    fn route_is_down(&mut self, reason: String) {
        self.unheard = 0;
        if matches!(self.status, Status::PathDown(_)) {
            self.set_status(Status::PathDown(reason));
        } else {
            self.hold(None, Status::PathDown(reason));
        }
    }

    fn route_is_up(&mut self, route: (SecurePath, u64)) {
        let same = self.route.as_ref() == Some(&route);
        match self.status {
            Status::Locked if same && self.config.policy.lock_mode => {}
            // Opening would bring the DNS guard back, and with it the VPN client could
            // not reconnect.
            Status::Checking | Status::Blocked(_) if same && self.unheard > 0 => {}
            _ if self.config.policy.lock_mode => {
                self.unheard = 0;
                self.release(route, Status::Locked);
            }
            Status::Protected | Status::Checking | Status::Blocked(_) if same => {}
            _ if self.check.is_none() => self.release(route, Status::Protected),
            _ => {
                if self.status == Status::Protected {
                    log::warn!(
                        "{}",
                        t!("the tunnel or proxy has changed, checking the exit again")
                    );
                }
                self.unheard = 0;
                self.next_check = Instant::now();
                self.hold(Some(route), Status::Checking);
            }
        }
    }

    /// Freezes the apps and takes their network away.
    fn hold(&mut self, route: Option<(SecurePath, u64)>, status: Status) {
        self.current_check = None;
        // This lifts the DNS guard, so that a VPN client can find its server. Apps must
        // stand still before that, or their lookups leak.
        self.freeze_now(why_frozen(&status));
        self.route = route;
        self.exit = None;
        self.latency = None;
        match self.apply(false) {
            Ok(()) => self.set_status(status),
            Err(error) => self.set_status(Status::Failed(error.to_string())),
        }
    }

    /// Opens `route` to the apps, or locks them in `lock_mode`, and lets them run.
    fn release(&mut self, route: (SecurePath, u64), status: Status) {
        if status == Status::Locked {
            self.current_check = None;
        }
        self.route = Some(route);
        match self.apply(true) {
            Ok(()) => {
                self.set_status(status);
                self.freeze();
                self.thaw_allowed();
            }
            Err(error) => self.fail(&error),
        }
    }

    /// Sets the filters. Without `permit`, no app gets out whatever its own rules say.
    ///
    /// The DNS guard concerns every program, so it only lasts as long as the path is
    /// known to work. Many VPN clients keep their adapter while they look for another
    /// server, and the guard would cut them off along with the whole computer.
    fn apply(&mut self, permit: bool) -> Result<()> {
        let path = self.route.as_ref().map(|(path, _)| path.clone());
        let online = |app: &ProtectedApp| permit && self.access(app) == Access::Open;
        let mut policy = FilterPolicy::new(&self.config, path, online);
        policy.guard_dns &= permit;
        for (image, starters) in &self.found {
            // An installer may have deleted a helper again.
            if !image.is_file() {
                continue;
            }
            let apps = self.config.apps.iter();
            let mut apps = apps.filter(|app| app.images().any(|i| starters.contains(i)));
            policy.images.push(ImageRules {
                image: image.clone(),
                online: apps.clone().all(online),
                allow_loopback: apps.all(|app| self.config.allow_loopback(app)),
            });
        }
        self.applied = None;
        self.backend.apply_filters(&policy)?;
        self.applied = permit.then(|| self.accesses());
        Ok(())
    }

    /// Updates the process list, and covers executables that apps have started.
    fn survey(&mut self) {
        self.list_processes();
        let mut changed = false;
        for process in &self.processes {
            let Some(image) = &process.image else {
                continue;
            };
            let known = self.found.get(image);
            if known.is_some_and(|starters| starters.contains(&process.app))
                || !self.needs_cover(image)
            {
                continue;
            }
            log::info!(
                "{}",
                tf!(
                    "{} starts {}: the same rules apply",
                    file_name(&process.app),
                    image.display()
                )
            );
            let starters = self.found.entry(image.clone()).or_default();
            starters.insert(process.app.clone());
            changed = true;
        }
        if changed
            && self.status != Status::Paused
            && let Err(error) = self.apply(self.is_open())
        {
            self.fail(&error);
        }
    }

    /// Finds console programs that run in their original interpreter, which has no
    /// rules: started in a terminal that was open before the program was added.
    fn look_outside(&mut self) {
        if self
            .outside_seen
            .is_some_and(|seen| seen.elapsed() < OUTSIDE_EVERY)
        {
            return;
        }
        self.outside_seen = Some(Instant::now());
        let mut outside = BTreeMap::new();
        for app in &self.config.apps {
            let Some(runtime) = app.console.as_ref().and_then(|c| c.runtime.as_ref()) else {
                continue;
            };
            let Some(script) = app.args.first().filter(|arg| arg.contains(['\\', '/'])) else {
                continue;
            };
            let pids = self.backend.running_script(runtime, Path::new(script));
            if pids.is_empty() {
                continue;
            }
            if self.outside.get(&app.name) != Some(&pids) {
                log::warn!(
                    "{}",
                    tf!(
                        "{}: runs without protection in a terminal that was open before it was added",
                        app.name
                    )
                );
            }
            outside.insert(app.name.clone(), pids);
        }
        self.outside = outside;
    }

    fn needs_cover(&self, image: &Path) -> bool {
        let is = |other: &Path| config::same_image(image, other);
        let own = std::env::current_exe().is_ok_and(|own| is(&own));
        let proxy = matches!(&self.config.route, SecureRoute::Proxy(proxy) if is(&proxy.process));
        !own
            && !proxy
            && !config::is_system_image(image)
            && !self.config.images().any(|i| is(i))
            // The configured path may be a link to this one.
            && !self.config.images().any(|i| {
                i.file_name() == image.file_name()
                    && i.canonicalize().ok() == image.canonicalize().ok()
            })
    }

    /// Freezes all apps, whatever the status says so far.
    fn freeze_now(&mut self, why: String) {
        self.list_processes();
        self.freeze_all(self.processes.iter().map(|p| p.pid).collect(), why);
    }

    /// Whether the status or the app's own rules forbid it to run.
    fn must_freeze(&self, process: &RunningProcess) -> bool {
        let owned = |app: &&ProtectedApp| app.images().any(|image| *image == process.app);
        self.status.is_holding()
            || self.is_open()
                && self
                    .config
                    .apps
                    .iter()
                    .filter(owned)
                    .any(|app| self.access(app) == Access::WrongExitFrozen)
    }

    /// Freezes whatever must not run and still does.
    fn freeze(&mut self) {
        let processes = self.processes.iter();
        let pids = processes.filter(|p| self.must_freeze(p)).map(|p| p.pid);
        let why = if self.status.is_holding() {
            why_frozen(&self.status)
        } else {
            t!("The exit is not one that the rules of these apps allow. They go on when it is.")
                .to_owned()
        };
        self.freeze_all(pids.collect(), why);
    }

    /// The app that a process belongs to, by the name the person gave it.
    fn app_name(&self, pid: ProcessId) -> String {
        let Some(process) = self.processes.iter().find(|p| p.pid == pid) else {
            return format!("{pid}");
        };
        let owns = |app: &&ProtectedApp| app.images().any(|image| *image == process.app);
        match self.config.apps.iter().find(owns) {
            Some(app) => app.name.clone(),
            None => process
                .app
                .file_name()
                .map_or_else(|| format!("{pid}"), |name| name.to_string_lossy().into()),
        }
    }

    /// Resumes whatever may run again.
    fn thaw_allowed(&mut self) {
        if !self.is_open() || self.frozen.is_empty() {
            return;
        }
        let allowed = |p: &&RunningProcess| self.frozen.contains(&p.pid) && !self.must_freeze(p);
        let mut processes = self.processes.iter();
        let some_may_run = processes
            .clone()
            .filter(allowed)
            .any(|p| !self.collateral.contains(&p.pid));
        if !some_may_run && processes.any(|p| self.must_freeze(p)) {
            return;
        }
        // Only everything can be resumed at once. The others stay confined by the
        // filters until they are frozen again.
        self.thaw();
        self.freeze();
        let allowed = |p: &&RunningProcess| self.frozen.contains(&p.pid) && !self.must_freeze(p);
        self.collateral = self
            .processes
            .iter()
            .filter(allowed)
            .map(|p| p.pid)
            .collect();
    }

    fn list_processes(&mut self) {
        let images: Vec<_> = self.config.images().cloned().collect();
        match self.backend.find_running(&images) {
            Ok(processes) => self.processes = processes,
            Err(error) => log::error!(
                "{}",
                tf!("could not get the list of processes: {error}", error)
            ),
        }
    }

    /// `why` goes into the journal, with the apps and how many of their processes.
    fn freeze_all(&mut self, pids: Vec<ProcessId>, why: String) {
        let mut count = 0;
        let mut apps: Vec<(String, usize)> = Vec::new();
        for pid in pids {
            if self.frozen.contains(&pid) {
                continue;
            }
            let failed = match self.backend.freeze_tree(pid) {
                Ok(report) => {
                    count += report.frozen.len();
                    if !report.frozen.is_empty() {
                        let name = self.app_name(pid);
                        match apps.iter_mut().find(|(known, _)| *known == name) {
                            Some((_, n)) => *n += report.frozen.len(),
                            None => apps.push((name, report.frozen.len())),
                        }
                    }
                    self.frozen.extend(report.frozen);
                    if !report.settled {
                        log::warn!(
                            "{}",
                            tf!(
                                "process {pid} keeps starting others, it will be frozen again shortly",
                                pid
                            )
                        );
                    }
                    report.failed
                }
                Err(BackendError::NoSuchProcess(_)) => continue,
                Err(error) => vec![(pid, error)],
            };
            for (pid, error) in failed {
                if self.unfreezable.insert(pid) {
                    let mut known = self.processes.iter().filter(|p| p.pid == pid);
                    let image = known.find_map(|p| p.image.as_ref()?.file_name());
                    let name = image.map_or("?".into(), |name| name.to_string_lossy());
                    log::error!(
                        "{}",
                        tf!(
                            "could not freeze {name}, process {pid}: {error}",
                            name,
                            pid,
                            error
                        )
                    );
                }
            }
        }
        if count > 0 {
            // The first line is the entry, the others are its details.
            let mut text = tf!("processes frozen: {count}", count);
            text.push('\n');
            text.push_str(&why);
            for (name, n) in apps {
                text.push('\n');
                text.push_str(&tf!(
                    "{name}: processes {n}, with the ones it started",
                    name,
                    n
                ));
            }
            log::info!("{text}");
        }
    }

    fn prepare_run(&self) {
        if let Some(hook) = &self.before_run {
            hook();
        }
    }

    fn thaw(&mut self) {
        if !self.frozen.is_empty() {
            self.prepare_run();
        }
        let failed = self.backend.thaw_all();
        for (pid, error) in &failed {
            log::error!(
                "{}",
                tf!("could not unfreeze process {pid}: {error}", pid, error)
            );
        }
        self.thaw_again = !failed.is_empty();
        if !self.frozen.is_empty() && !self.thaw_again {
            log::info!("{}", t!("processes unfrozen"));
        }
        self.frozen = failed.into_iter().map(|(pid, _)| pid).collect();
        self.unfreezable.clear();
    }

    fn check_is_pending(&self) -> bool {
        self.check.is_some()
            && self.current_check.is_none()
            && matches!(
                self.status,
                Status::Protected | Status::Locked | Status::Checking | Status::Blocked(_)
            )
    }

    /// The exit may have changed although the path looks the same.
    fn check_soon(&mut self) {
        if self.current_check.is_some() {
            self.check_again = true;
        }
        let now = Instant::now();
        // Apps wait for it, so it does not wait for the usual gap.
        let earliest = match self.last_check {
            Some(last) if self.exit.is_some() || !self.is_open() => last + MIN_CHECK_GAP,
            _ => now,
        };
        self.next_check = self.next_check.min(earliest.max(now + SETTLE));
    }

    /// Checks run on their own thread, since a lost tunnel must be noticed even
    /// while a check is waiting for an answer.
    fn start_due_check(&mut self) {
        if !self.check_is_pending() || Instant::now() < self.next_check {
            return;
        }
        let (Some(check), Some((path, _))) = (self.check.clone(), self.route.clone()) else {
            return;
        };
        self.checks_started += 1;
        let id = self.checks_started;
        self.current_check = Some(id);
        self.last_check = Some(Instant::now());
        self.check_again = false;
        let events = self.events.clone();
        let started = thread::Builder::new()
            .name("exit-check".into())
            .spawn(move || {
                let result = catch_unwind(AssertUnwindSafe(|| check.check(&path)))
                    .unwrap_or_else(|_| Err(CheckError::Unanswered(t!("the check failed").into())));
                let _ = events.send(Event::Checked(id, result));
            });
        if let Err(error) = started {
            self.finish_check(id, Err(CheckError::Unanswered(error.to_string())));
        }
    }

    fn finish_check(&mut self, id: u64, result: CheckResult) {
        if self.current_check != Some(id) {
            return;
        }
        self.current_check = None;
        let Some(route) = self.route.clone() else {
            return;
        };
        // The answer says nothing about a path that has changed meanwhile. The
        // evaluation that follows every event deals with that.
        if !matches!(self.find_route(), Ok(Some(current)) if current == route) {
            return;
        }
        let interval = self.check.as_ref().map_or(RETRY, |check| check.interval());
        self.next_check = Instant::now() + interval;
        if !matches!(result, Err(CheckError::Unreachable(_))) {
            self.unheard = 0;
            self.unsettled = false;
        }
        match result {
            Err(CheckError::Unreachable(reason)) => self.hear_nothing(route, &reason),
            // Only shows that the path works. Nobody uses it at the moment.
            _ if self.status == Status::Locked => {}
            Ok(exit) => self.accept(route, exit),
            Err(CheckError::Unanswered(reason)) if self.status == Status::Protected => {
                // The filters still allow nothing but the verified path.
                log::warn!(
                    "{}",
                    tf!(
                        "a regular check of the exit got no answer: {reason}",
                        reason
                    )
                );
            }
            Err(error) => {
                self.next_check = Instant::now() + RETRY;
                let status = Status::Blocked(error.to_string());
                if matches!(self.status, Status::Blocked(_)) {
                    self.set_status(status);
                } else {
                    self.hold(Some(route), status);
                }
            }
        }
        if self.check_again {
            self.check_soon();
        }
    }

    /// The adapter is there, but leads nowhere.
    fn hear_nothing(&mut self, route: (SecurePath, u64), reason: &str) {
        self.unheard += 1;
        self.next_check = Instant::now() + RECONNECT;
        log::warn!(
            "{}",
            tf!(
                "no connection through the tunnel, attempt {}: {reason}",
                self.unheard,
                reason
            )
        );
        if self.is_open() {
            // A single failure may be chance, unless the network has just changed.
            let is_lost = self.unheard > 1 || self.unsettled;
            if is_lost && self.config.policy.guard_dns {
                self.hold(Some(route), Status::Checking);
            }
        } else if self.unheard >= PATIENCE {
            self.set_status(Status::Blocked(
                t!("The tunnel is up, but there is no internet behind it. Check the tunnel or choose another server").into(),
            ));
        }
    }

    fn accept(&mut self, route: (SecurePath, u64), exit: Option<ExitLocation>) {
        if self.config.geo_sync.is_some()
            && let Some(exit) = &exit
            && !self
                .synced
                .as_ref()
                .is_some_and(|old| same_place(old, exit))
        {
            // Apps must not run with one country's address and another's clock.
            if self.status == Status::Protected {
                log::warn!("{}", tf!("the exit has changed: {exit}", exit));
                self.hold(Some(route.clone()), Status::Checking);
            }
            if let Err(error) = self.backend.sync_environment(exit) {
                self.next_check = Instant::now() + RETRY;
                self.set_status(Status::Blocked(tf!(
                    "could not set the time zone and region for {exit}: {error}",
                    exit,
                    error
                )));
                return;
            }
            log::info!(
                "{}",
                tf!("time zone and region match the exit {exit}", exit)
            );
            self.synced = Some(exit.clone());
        }
        self.exit = exit;
        self.exit_checked = Some(SystemTime::now());
        self.latency = self.check.as_ref().and_then(|check| check.latency());
        if self.config.policy.lock_mode {
            self.release(route, Status::Locked);
        } else if self.status != Status::Protected {
            self.release(route, Status::Protected);
        }
    }

    fn pause(&mut self) {
        if self.status == Status::Paused {
            return;
        }
        self.current_check = None;
        // Resumed first, while the filters still confine them.
        self.thaw();
        if let Err(error) = self.backend.remove_filters() {
            log::error!(
                "{}",
                tf!("could not remove the network rules: {error}", error)
            );
        }
        match self.backend.restore_environment() {
            Ok(()) => self.synced = None,
            Err(error) => log::error!(
                "{}",
                tf!("could not restore the time zone and region: {error}", error)
            ),
        }
        self.route = None;
        self.latency = None;
        self.set_status(Status::Paused);
    }

    fn reload(&mut self, mut config: Config, check: Option<Arc<dyn ExitCheck>>) {
        config.follow_updates();
        let removed = self
            .config
            .images()
            .any(|old| !config.images().any(|new| config::same_image(old, new)));
        let recheck = config.route != self.config.route
            || config.geo_sync != self.config.geo_sync
            || config.verification != self.config.verification;
        let unsync = config.geo_sync.is_none() && self.synced.is_some();
        self.config = config;
        self.prepare_console();
        self.backend.set_home(self.config.home.as_ref());
        self.check = check;
        log::info!("{}", t!("settings applied"));

        if removed {
            let apps: BTreeSet<_> = self.config.images().cloned().collect();
            self.found.retain(|_, starters| {
                starters.retain(|image| apps.contains(image));
                !starters.is_empty()
            });
        }
        if unsync {
            match self.backend.restore_environment() {
                Ok(()) => self.synced = None,
                Err(error) => log::error!(
                    "{}",
                    tf!("could not restore the time zone and region: {error}", error)
                ),
            }
        }
        if self.status == Status::Paused {
            return;
        }
        if removed && !self.frozen.is_empty() {
            // Lets go of apps that are no longer protected. The others are frozen
            // again right away, and stay confined by the filters in between.
            self.thaw();
            self.list_processes();
            self.freeze();
        }
        if self.check.is_none() {
            self.exit = None;
        } else if self.exit.is_none() {
            self.next_check = Instant::now();
        }
        if recheck {
            self.exit = None;
            self.next_check = Instant::now();
            // Closes the old path before the new one is looked for.
            self.hold(None, Status::Checking);
        } else if self.status == Status::Locked && !self.config.policy.lock_mode {
            // The next evaluation checks the exit and then opens the path.
        } else if self.is_open() {
            self.readjust();
        } else if let Err(error) = self.apply(false) {
            self.fail(&error);
        }
    }

    fn console_app(&self, command: &str) -> Option<&ProtectedApp> {
        self.config.apps.iter().find(|app| {
            app.console
                .as_ref()
                .is_some_and(|console| console.in_terminal && console.command == command)
        })
    }

    fn queue_console(&mut self, request: ConsoleRequest) {
        let Some(app) = self.console_app(&request.command) else {
            let text = tf!(
                "Argus protects no program with the command “{}”",
                request.command
            );
            let _ = request.reply.send(ConsoleReply::Failed(text));
            return;
        };
        let wrong_exit = self.access(app) == Access::WrongExitFrozen;
        if !self.is_open() || wrong_exit {
            let reason = if wrong_exit {
                t!("the exit to the internet is not one this program may use").to_owned()
            } else {
                wait_reason(&self.status)
            };
            let app = &app.name;
            log::info!("{}", tf!("{app}: will start as soon as it is safe", app));
            let _ = request.reply.send(ConsoleReply::Waiting(reason));
        }
        self.console_launches.push(request);
    }

    fn launch_console_waiting(&mut self, path: &SecurePath) {
        for request in std::mem::take(&mut self.console_launches) {
            if request.cancelled.load(Ordering::Relaxed) {
                continue;
            }
            let Some(app) = self.console_app(&request.command) else {
                let text = tf!(
                    "Argus protects no program with the command “{}”",
                    request.command
                );
                let _ = request.reply.send(ConsoleReply::Failed(text));
                continue;
            };
            if self.access(app) == Access::WrongExitFrozen {
                self.console_launches.push(request);
                continue;
            }
            let name = app.name.clone();
            let launch = request.launch.clone();
            match secure_launch_with(&*self.backend, &self.config, app, path, Some(launch)) {
                Ok(launched) => {
                    let pid = launched.pid;
                    log::info!(
                        "{}",
                        tf!("{name}: started from a terminal (process {pid})", name, pid)
                    );
                    let _ = request.reply.send(ConsoleReply::Started {
                        pid,
                        handle: launched.parent_handle,
                    });
                    *self.terminal_starts.entry(name.clone()).or_default() += 1;
                    self.list_processes();
                }
                Err(BackendError::PathDown) => self.console_launches.push(request),
                Err(error) => {
                    log::error!(
                        "{}\n{}",
                        tf!("{name}: could not be started: {error}", name, error),
                        launch_details(app, Some((&request.command, &request.launch)))
                    );
                    let _ = request.reply.send(ConsoleReply::Failed(error.to_string()));
                }
            }
        }
    }

    /// A failure leaves the copies made earlier, which still work.
    fn prepare_console(&self) {
        if !self.config.apps.iter().any(|app| app.console.is_some()) {
            // Takes out commands and blocks of console programs removed meanwhile.
            if let Err(error) = self.backend.prepare_console(&self.config) {
                log::debug!("{error}");
            }
            return;
        }
        if let Err(error) = self.backend.prepare_console(&self.config) {
            log::error!(
                "{}",
                tf!("could not prepare the console programs: {error}", error)
            );
        }
    }

    fn launch_waiting(&mut self) {
        if !self.is_open() {
            return;
        }
        let Some((path, _)) = self.route.clone() else {
            return;
        };
        self.console_launches
            .retain(|request| !request.cancelled.load(Ordering::Relaxed));
        if !self.launches.is_empty() || !self.console_launches.is_empty() {
            self.prepare_run();
        }
        self.launch_console_waiting(&path);
        for name in std::mem::take(&mut self.launches) {
            let Some(app) = self.config.apps.iter().find(|app| app.name == name) else {
                log::error!("{}", tf!("there is no protected app “{name}”", name));
                continue;
            };
            if self.access(app) == Access::WrongExitFrozen {
                self.launches.push(name);
                continue;
            }
            match secure_launch(&*self.backend, &self.config, app, &path) {
                Ok(pid) => {
                    log::info!("{}", tf!("{name}: started (process {pid})", name, pid));
                    self.list_processes();
                }
                // The next evaluation notices it too. Try again afterwards.
                Err(BackendError::PathDown) => self.launches.push(name),
                Err(error) => log::error!(
                    "{}\n{}",
                    tf!("{name}: could not be started: {error}", name, error),
                    launch_details(app, None)
                ),
            }
        }
    }

    fn set_status(&mut self, status: Status) {
        if self.status != status {
            match status.reason() {
                Some(reason) => log::warn!("{status}: {reason}"),
                None => log::info!("{status}"),
            }
            self.status = status;
        }
    }

    fn publish(&self) {
        let state = AgentState {
            status: self.status.clone(),
            path: self.route.as_ref().map(|(path, _)| path.clone()),
            exit: self.exit.clone(),
            exit_checked: self.exit.as_ref().and(self.exit_checked),
            synced: self.synced.clone(),
            lock_mode: self.config.policy.lock_mode,
            latency: self.latency,
            apps: self.app_states(),
        };
        if read(&self.shared) != state {
            *self.shared.write().unwrap_or_else(PoisonError::into_inner) = state;
            (self.on_change)();
        }
    }

    fn app_states(&self) -> Vec<AppState> {
        self.config
            .apps
            .iter()
            .map(|app| {
                let owns = |image: &Path| app.images().any(|i| i == image);
                let processes: Vec<AppProcess> = self
                    .processes
                    .iter()
                    .filter(|p| owns(&p.app))
                    .map(|p| AppProcess {
                        pid: p.pid,
                        parent: p.parent,
                        image: p.image.clone(),
                        frozen: self.frozen.contains(&p.pid),
                    })
                    .collect();
                let mut running = self.processes.iter().filter(|p| owns(&p.app)).peekable();
                let run = if running.peek().is_none() {
                    AppRun::Stopped
                } else if running.any(|p| self.frozen.contains(&p.pid)) {
                    AppRun::Frozen
                } else {
                    AppRun::Running
                };
                let found = self.found.iter();
                let found = found.filter(|(image, starters)| {
                    starters.iter().any(|i| owns(i))
                        && !app.images().any(|i| config::same_image(i, image))
                });
                AppState {
                    name: app.name.clone(),
                    run,
                    access: self.access(app),
                    waiting: self.launches.contains(&app.name)
                        || app.console.as_ref().is_some_and(|console| {
                            let mut requests = self.console_launches.iter();
                            requests.any(|request| request.command == console.command)
                        }),
                    found: found.map(|(image, _)| image.clone()).collect(),
                    processes,
                    closed: self.closed.get(&app.name).map(|(closed, _)| closed.clone()),
                    in_terminal: app.console.as_ref().is_some_and(|c| c.in_terminal),
                    in_copy: app.console.as_ref().is_some_and(|c| c.runtime.is_some()),
                    outside: self.outside.get(&app.name).cloned().unwrap_or_default(),
                    terminal_starts: self.terminal_starts.get(&app.name).copied().unwrap_or(0),
                }
            })
            .collect()
    }
}

/// The address alone does not matter: servers rotate theirs.
fn same_place(a: &ExitLocation, b: &ExitLocation) -> bool {
    a.country == b.country && a.timezone == b.timezone
}

fn file_name(path: &Path) -> String {
    path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into(),
    )
}

/// What was started how, for the details of a failed start in the journal.
fn launch_details(app: &ProtectedApp, console: Option<(&str, &ConsoleLaunch)>) -> String {
    let mut lines = vec![tf!("Program: {}", app.path.display())];
    if !app.args.is_empty() {
        lines.push(tf!("Arguments: {}", app.args.join(" ")));
    }
    match console {
        Some((command, launch)) => {
            let typed = format!("{command} {}", launch.raw_args.trim());
            lines.push(tf!("Typed in a terminal: {}", typed.trim()));
            lines.push(tf!("Folder: {}", launch.working_dir.display()));
        }
        None => {
            if let Some(folder) = &app.working_dir {
                lines.push(tf!("Folder: {}", folder.display()));
            }
        }
    }
    lines.join("\n")
}

#[cfg(test)]
pub(crate) mod tests;
