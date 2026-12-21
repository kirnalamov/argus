use std::sync::atomic::{AtomicU32, Ordering};

use super::*;
use crate::backend::{
    FreezeReport, LaunchSpec, LocalProxy, Notify, SuspendedProcess, TunnelInterface,
};

/// Image paths have to be absolute and must exist to get filters.
pub(crate) fn app_path() -> PathBuf {
    std::env::temp_dir().join("argus-test-app.exe")
}

/// The simulated system. It checks by itself that apps never run unprotected.
#[derive(Default)]
struct World {
    tunnel: Option<u64>,
    revision: u64,
    filters: Option<FilterPolicy>,
    running: Vec<RunningProcess>,
    frozen: HashSet<ProcessId>,
    location: Option<ExitLocation>,
    /// What to do to the tunnel while an app is being created.
    on_spawn: Option<fn(&mut World)>,
    filters_fail: bool,
    /// Reported by the filters at the next look.
    closed: Vec<ClosedConnection>,
    /// Processes that run the script of a console program past the agent.
    outside: Vec<ProcessId>,
    log: Vec<String>,
}

impl World {
    fn note(&mut self, text: impl Into<String>) {
        self.log.push(text.into());
    }

    fn all_frozen(&self) -> bool {
        self.running.iter().all(|p| self.frozen.contains(&p.pid))
    }

    /// Whether protected apps can currently reach the tunnel.
    fn is_open(&self) -> bool {
        self.filters
            .as_ref()
            .is_some_and(|f| f.path.is_some() && f.images.iter().any(|i| i.online))
    }

    fn start(&mut self, pid: ProcessId, image: &Path) {
        self.running.push(RunningProcess {
            pid,
            image: Some(image.to_owned()),
            app: app_path(),
            parent: None,
        });
    }
}

#[derive(Clone, Default)]
pub(crate) struct Fake(Arc<Mutex<World>>);

impl Fake {
    #[cfg(feature = "gui")]
    pub(crate) fn with_tunnel() -> Self {
        let fake = Self::default();
        fake.world().tunnel = Some(1);
        fake
    }

    fn world(&self) -> std::sync::MutexGuard<'_, World> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn take_log(&self) -> Vec<String> {
        std::mem::take(&mut self.world().log)
    }
}

struct FakeProcess(Fake, bool);

impl SuspendedProcess for FakeProcess {
    fn pid(&self) -> ProcessId {
        99
    }
    fn resume(mut self: Box<Self>) -> Result<()> {
        self.1 = true;
        let mut world = self.0.world();
        world.note("launch");
        world.start(99, &app_path());
        Ok(())
    }
}

impl Drop for FakeProcess {
    fn drop(&mut self) {
        if !self.1 {
            self.0.world().note("kill");
        }
    }
}

impl SecurityBackend for Fake {
    fn name(&self) -> &'static str {
        "fake"
    }
    fn preflight(&self) -> Result<()> {
        Ok(())
    }
    fn find_path(&self, route: &SecureRoute) -> Result<Option<SecurePath>> {
        Ok(self.world().tunnel.map(|id| match route {
            SecureRoute::Tunnel(_) => SecurePath::Tunnel(TunnelInterface {
                name: "wg0".into(),
                id,
            }),
            SecureRoute::Proxy(proxy) => SecurePath::Proxy(LocalProxy {
                endpoint: proxy.url.unwrap(),
                process: proxy.process.clone(),
            }),
        }))
    }
    fn path_revision(&self, _: &SecurePath) -> Result<u64> {
        Ok(self.world().revision)
    }
    fn tunnel_candidates(&self) -> Result<Vec<String>> {
        Ok(vec![])
    }
    fn apply_filters(&self, policy: &FilterPolicy) -> Result<()> {
        let mut world = self.world();
        if world.filters_fail {
            return Err(BackendError::AlreadyRunning);
        }
        let had_filters = world.filters.is_some();
        // Users may switch the guard off while apps run.
        let is_open = policy.images.iter().any(|image| image.online);
        if had_filters && !policy.guard_dns && !is_open {
            assert!(world.all_frozen(), "the DNS guard was lifted too early");
        }
        world.filters = Some(policy.clone());
        let text = match (world.is_open(), policy.path.is_some()) {
            (true, _) => "open",
            (false, true) => "close",
            (false, false) => "close without argus",
        };
        world.note(text);
        Ok(())
    }
    fn remove_filters(&self) -> Result<()> {
        let mut world = self.world();
        world.filters = None;
        world.note("remove");
        Ok(())
    }
    fn take_over(&self) -> Result<()> {
        self.world().note("take over");
        Ok(())
    }
    fn running_script(&self, _: &Path, _: &Path) -> Vec<ProcessId> {
        self.world().outside.clone()
    }
    fn filters_active(&self) -> Result<bool> {
        Ok(self.world().filters.is_some())
    }
    fn open_terminal(&self, command: &str) -> Result<()> {
        self.world().note(format!("terminal {command}"));
        Ok(())
    }
    fn spawn_suspended(&self, _: &LaunchSpec) -> Result<Box<dyn SuspendedProcess>> {
        let mut world = self.world();
        if let Some(action) = world.on_spawn.take() {
            action(&mut world);
        }
        Ok(Box::new(FakeProcess(self.clone(), false)))
    }
    fn watch(&self, _: Notify) -> Result<Subscription> {
        Ok(Box::new(()))
    }
    fn closed(&self) -> Vec<ClosedConnection> {
        std::mem::take(&mut self.world().closed)
    }
    fn find_running(&self, _: &[PathBuf]) -> Result<Vec<RunningProcess>> {
        Ok(self.world().running.clone())
    }
    fn freeze_tree(&self, root: ProcessId) -> Result<FreezeReport> {
        let mut world = self.world();
        assert!(world.frozen.insert(root), "frozen twice");
        world.note("freeze");
        Ok(FreezeReport {
            frozen: vec![root],
            failed: vec![],
            settled: true,
        })
    }
    fn thaw_all(&self) -> Vec<(ProcessId, BackendError)> {
        let mut world = self.world();
        assert!(world.filters.is_some(), "resumed without any rules");
        if !world.frozen.is_empty() {
            world.frozen.clear();
            world.note("thaw");
        }
        vec![]
    }
    fn snapshot_environment(&self) -> Result<()> {
        Ok(())
    }
    fn sync_environment(&self, exit: &ExitLocation) -> Result<()> {
        let mut world = self.world();
        assert!(world.all_frozen(), "apps saw the clock change");
        world.location = Some(exit.clone());
        world.note(format!("sync {}", exit.country));
        Ok(())
    }
    fn restore_environment(&self) -> Result<()> {
        let mut world = self.world();
        if world.location.take().is_some() {
            world.note("restore");
        }
        Ok(())
    }
    fn shutdown(&self) -> Result<()> {
        let mut world = self.world();
        world.frozen.clear();
        world.filters = None;
        world.location = None;
        world.note("shutdown");
        Ok(())
    }
}

struct FakeCheck(Mutex<CheckResult>, AtomicU32);

impl ExitCheck for FakeCheck {
    fn check(&self, _: &SecurePath) -> CheckResult {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.lock().unwrap().clone()
    }
    fn interval(&self) -> Duration {
        Duration::from_secs(3600)
    }
}

fn exit(country: &str) -> CheckResult {
    Ok(Some(ExitLocation {
        ip: "9.9.9.9".parse().unwrap(),
        country: country.into(),
        timezone: None,
    }))
}

fn rejected() -> CheckResult {
    Err(CheckError::Rejected("country DE".into()))
}

fn unanswered() -> CheckResult {
    Err(CheckError::Unanswered("timeout".into()))
}

fn unreachable() -> CheckResult {
    Err(CheckError::Unreachable("no route".into()))
}

fn config(extra: &str) -> Config {
    Config::parse(&format!(
        "[tunnel]\ninterface='wg0'\n[policy]\n{extra}\n[geo_sync]\n[[app]]\nname='a'\npath='{}'",
        app_path().display()
    ))
    .unwrap()
}

struct Rig {
    supervisor: Supervisor,
    events: Receiver<Event>,
    fake: Fake,
    check: Arc<FakeCheck>,
}

impl Rig {
    /// The tunnel is up, its exit is in NL, and the protected app already runs.
    fn new() -> Self {
        let fake = Fake::default();
        fake.world().tunnel = Some(1);
        fake.world().start(10, &app_path());
        let check = Arc::new(FakeCheck(Mutex::new(exit("NL")), AtomicU32::new(0)));
        let (supervisor, events) = Supervisor::new(
            Arc::new(fake.clone()),
            config(""),
            Some(check.clone()),
            Box::new(|| {}),
        );
        Self {
            supervisor,
            events,
            fake,
            check,
        }
    }

    fn protected() -> Self {
        let mut rig = Self::new();
        rig.supervisor.take_control().unwrap();
        rig.settle();
        assert_eq!(rig.supervisor.status, Status::Protected);
        rig.fake.take_log();
        rig
    }

    /// Runs until no check is waiting for its result.
    fn settle(&mut self) {
        self.supervisor.evaluate();
        while self.supervisor.current_check.is_some() {
            let event = self.events.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(self.supervisor.handle(event));
            self.supervisor.evaluate();
        }
    }

    fn set_exit(&self, result: CheckResult) {
        *self.check.0.lock().unwrap() = result;
    }

    fn check_now(&mut self) {
        self.supervisor.next_check = Instant::now();
        self.settle();
    }

    fn status(&self) -> &Status {
        &self.supervisor.status
    }

    fn app(&self) -> AppState {
        read(&self.supervisor.shared).apps[0].clone()
    }
}

fn closed_to(remote: &str) -> ClosedConnection {
    ClosedConnection {
        image: app_path(),
        remote: Some(remote.parse().unwrap()),
        lookup: false,
    }
}

#[test]
fn a_connection_past_the_tunnel_is_explained_once_in_a_while() {
    let mut rig = Rig::protected();
    rig.fake.world().closed = vec![
        closed_to("142.251.127.95:443"),
        closed_to("142.251.127.95:443"),
    ];
    rig.supervisor.evaluate();
    let closed = rig.app().closed.unwrap();
    assert_eq!(closed.why, ClosedWhy::PastTunnel);
    assert_eq!((closed.count, closed.told), (2, 1));

    // Local addresses and IPv6 are tried on the side: counted, never told.
    rig.fake.world().closed = vec![closed_to("192.168.1.20:80"), closed_to("[2001:db8::1]:443")];
    rig.supervisor.evaluate();
    let closed = rig.app().closed.unwrap();
    assert_eq!((closed.count, closed.told), (4, 1));
}

#[test]
fn a_connection_closed_on_a_wrong_exit_says_so() {
    let mut rig = Rig::protected();
    rig.supervisor.config.apps[0].lock_mode = true;
    rig.fake.world().closed = vec![closed_to("142.251.127.95:443")];
    rig.supervisor.evaluate();
    let closed = rig.app().closed.unwrap();
    assert_eq!((closed.why, closed.told), (ClosedWhy::KillSwitch, 1));
}

#[test]
fn connections_of_other_programs_are_not_counted() {
    let mut rig = Rig::protected();
    let mut other = closed_to("142.251.127.95:443");
    other.image = std::env::temp_dir().join("argus-test-other.exe");
    rig.fake.world().closed = vec![other];
    rig.supervisor.evaluate();
    assert_eq!(rig.app().closed, None);
}

#[test]
fn running_apps_wait_for_the_first_check() {
    let mut rig = Rig::new();
    rig.supervisor.take_control().unwrap();
    rig.supervisor.evaluate();
    assert_eq!(*rig.status(), Status::Checking);
    assert_eq!(rig.app().run, AppRun::Frozen);
    assert!(!rig.fake.world().is_open());

    rig.settle();
    assert_eq!(*rig.status(), Status::Protected);
    assert_eq!(rig.app().run, AppRun::Running);
    let log = rig.fake.take_log();
    // The rules left by an update go only once the new ones are in force.
    let order = [
        "close",
        "take over",
        "freeze",
        "close",
        "sync NL",
        "open",
        "thaw",
    ];
    assert_eq!(log, order);
}

#[test]
fn a_lost_tunnel_freezes_until_the_next_one_is_verified() {
    let mut rig = Rig::protected();
    rig.fake.world().tunnel = None;
    rig.settle();
    assert!(matches!(rig.status(), Status::PathDown(_)));
    assert_eq!(read(&rig.supervisor.shared).exit, None);
    assert_eq!(rig.fake.take_log(), ["freeze", "close without argus"]);

    // Apps that are started meanwhile are caught as well.
    rig.fake.world().start(11, &app_path());
    rig.settle();
    assert!(rig.fake.world().all_frozen());
    rig.fake.take_log();

    rig.fake.world().tunnel = Some(2);
    rig.set_exit(exit("CH"));
    rig.settle();
    assert_eq!(*rig.status(), Status::Protected);
    let log = rig.fake.take_log();
    assert_eq!(log, ["close", "sync CH", "open", "thaw"]);
}

#[test]
fn a_server_switch_on_the_same_tunnel_freezes_at_once() {
    let mut rig = Rig::protected();
    rig.fake.world().revision += 1;
    rig.supervisor.evaluate();
    assert_eq!(*rig.status(), Status::Checking);
    assert_eq!(rig.fake.take_log(), ["freeze", "close"]);
    rig.settle();
    // Still the same country, so the clock stays untouched.
    assert_eq!(rig.fake.take_log(), ["open", "thaw"]);
}

#[test]
fn a_moved_exit_found_by_a_regular_check_is_synced_while_frozen() {
    let mut rig = Rig::protected();
    rig.set_exit(exit("JP"));
    rig.check_now();
    assert_eq!(*rig.status(), Status::Protected);
    let log = rig.fake.take_log();
    assert_eq!(log, ["freeze", "close", "sync JP", "open", "thaw"]);
}

#[test]
fn a_wrong_exit_blocks_until_it_is_right_again() {
    let mut rig = Rig::protected();
    rig.set_exit(rejected());
    rig.check_now();
    assert!(matches!(rig.status(), Status::Blocked(_)));
    assert_eq!(rig.fake.take_log(), ["freeze", "close"]);
    rig.check_now();
    assert!(!rig.fake.world().is_open());

    rig.set_exit(exit("NL"));
    rig.check_now();
    assert_eq!(rig.fake.take_log(), ["open", "thaw"]);
}

#[test]
fn a_silent_service_blocks_only_before_the_first_answer() {
    let mut rig = Rig::protected();
    rig.set_exit(unanswered());
    rig.check_now();
    assert_eq!(*rig.status(), Status::Protected);
    assert!(rig.fake.take_log().is_empty());

    let mut rig = Rig::new();
    rig.set_exit(unanswered());
    rig.supervisor.take_control().unwrap();
    rig.settle();
    assert!(matches!(rig.status(), Status::Blocked(_)));
    assert!(rig.fake.world().all_frozen() && !rig.fake.world().is_open());
}

/// Whether DNS outside the tunnel is blocked for every program.
fn guards_dns(rig: &Rig) -> bool {
    rig.fake.world().filters.as_ref().unwrap().guard_dns
}

#[test]
fn a_dead_tunnel_does_not_cut_off_the_whole_computer() {
    let mut rig = Rig::protected();
    assert!(guards_dns(&rig));
    // The VPN client switches servers and keeps its adapter.
    rig.set_exit(unreachable());
    rig.check_now();
    assert_eq!(*rig.status(), Status::Protected, "may have been chance");
    rig.check_now();
    assert_eq!(*rig.status(), Status::Checking);
    assert!(!guards_dns(&rig), "the VPN client cannot find its server");
    assert!(rig.fake.world().all_frozen() && !rig.fake.world().is_open());

    for _ in 0..PATIENCE {
        rig.check_now();
        assert!(!guards_dns(&rig));
    }
    assert!(matches!(rig.status(), Status::Blocked(_)));

    rig.set_exit(exit("US"));
    rig.check_now();
    assert_eq!(*rig.status(), Status::Protected);
    assert!(guards_dns(&rig) && rig.fake.world().is_open());
    assert_eq!(rig.app().run, AppRun::Running);
}

#[test]
fn after_a_network_change_one_failure_is_enough() {
    let mut rig = Rig::protected();
    rig.set_exit(unreachable());
    let changed = Event::Backend(BackendEvent::NetworkChanged);
    rig.supervisor.handle(changed);
    rig.check_now();
    assert_eq!(*rig.status(), Status::Checking);
    assert!(!guards_dns(&rig));
}

#[test]
fn the_kill_switch_does_not_cut_off_the_vpn_client() {
    let mut rig = Rig::protected();
    let check: Arc<dyn ExitCheck> = rig.check.clone();
    rig.supervisor.reload(config("lock_mode=true"), Some(check));
    rig.settle();
    assert_eq!(*rig.status(), Status::Locked);
    assert!(guards_dns(&rig));

    rig.set_exit(unreachable());
    rig.check_now();
    rig.check_now();
    assert!(!guards_dns(&rig) && rig.fake.world().all_frozen());
    rig.settle();
    assert!(!guards_dns(&rig), "locked again without a connection");

    rig.set_exit(exit("NL"));
    rig.check_now();
    assert_eq!(*rig.status(), Status::Locked);
    assert!(guards_dns(&rig) && !rig.fake.world().is_open());
    assert_eq!(rig.app().run, AppRun::Running);
}

#[test]
fn an_answer_for_a_replaced_tunnel_is_ignored() {
    let mut rig = Rig::new();
    rig.supervisor.take_control().unwrap();
    rig.supervisor.evaluate();
    // Replaced while the check is under way.
    rig.fake.world().tunnel = Some(2);
    let event = rig.events.recv_timeout(Duration::from_secs(5)).unwrap();
    rig.supervisor.handle(event);
    assert!(!rig.fake.world().is_open());
    rig.settle();
    assert_eq!(*rig.status(), Status::Protected);
    assert_eq!(rig.check.1.load(Ordering::SeqCst), 2);
}

#[test]
fn network_changes_lead_to_another_check_but_not_to_many() {
    let mut rig = Rig::protected();
    for _ in 0..50 {
        let event = Event::Backend(BackendEvent::NetworkChanged);
        rig.supervisor.handle(event);
        rig.supervisor.evaluate();
    }
    let wait = rig.supervisor.next_check - Instant::now();
    assert!(wait > SETTLE && wait <= MIN_CHECK_GAP, "{wait:?}");
    assert_eq!(rig.check.1.load(Ordering::SeqCst), 1);
}

#[test]
fn executables_started_by_an_app_get_the_same_rules() {
    let directory = tempfile::tempdir().unwrap();
    let child = directory.path().join("updater.exe");
    let shell = directory.path().join("explorer.exe");
    std::fs::write(&child, "").unwrap();
    std::fs::write(&shell, "").unwrap();

    let mut rig = Rig::protected();
    rig.fake.world().start(20, &child);
    rig.fake.world().start(21, &shell);
    rig.settle();
    assert_eq!(rig.fake.take_log(), ["open"]);
    let images = || {
        let filters = rig.fake.world().filters.clone().unwrap();
        filters
            .images
            .into_iter()
            .map(|i| i.image)
            .collect::<Vec<_>>()
    };
    assert_eq!(images(), [app_path(), child.clone()]);
    assert_eq!(rig.app().found, std::slice::from_ref(&child));

    // A deleted file must not make every later update fail.
    std::fs::remove_file(&child).unwrap();
    rig.fake.world().tunnel = None;
    rig.settle();
    assert!(matches!(rig.status(), Status::PathDown(_)));
}

#[test]
fn lost_filters_are_put_back() {
    let mut rig = Rig::protected();
    rig.fake.world().filters = None;
    rig.settle();
    assert_eq!(*rig.status(), Status::Protected);
    let log = rig.fake.take_log();
    assert_eq!(log, ["freeze", "close", "open", "thaw"]);
}

#[test]
fn apps_stay_frozen_while_filters_cannot_be_set() {
    let mut rig = Rig::protected();
    rig.fake.world().filters_fail = true;
    rig.fake.world().revision += 1;
    rig.settle();
    assert!(matches!(rig.status(), Status::Failed(_)));
    rig.settle();
    assert!(rig.fake.world().all_frozen());

    rig.fake.world().filters_fail = false;
    rig.settle();
    assert_eq!(*rig.status(), Status::Protected);
    assert!(rig.fake.world().frozen.is_empty());
}

#[test]
fn lock_mode_lets_apps_run_without_network() {
    let mut rig = Rig::protected();
    let check: Arc<dyn ExitCheck> = rig.check.clone();
    rig.supervisor
        .reload(config("lock_mode=true"), Some(check.clone()));
    rig.settle();
    assert_eq!(*rig.status(), Status::Locked);
    assert!(!rig.fake.world().is_open());
    assert_eq!(rig.app().run, AppRun::Running);

    // Without a tunnel even lookups by the system resolver would leak.
    rig.fake.world().tunnel = None;
    rig.settle();
    assert_eq!(rig.app().run, AppRun::Frozen);
    rig.fake.world().tunnel = Some(1);
    rig.settle();
    assert_eq!(*rig.status(), Status::Locked);

    rig.fake.take_log();
    rig.supervisor.reload(config(""), Some(check));
    assert!(!rig.fake.world().is_open());
    rig.settle();
    assert_eq!(*rig.status(), Status::Protected);
    let log = rig.fake.take_log();
    assert_eq!(log, ["freeze", "close", "open", "thaw"]);
}

#[test]
fn pausing_restores_everything_and_resuming_starts_over() {
    let mut rig = Rig::protected();
    rig.supervisor.handle(Event::Pause);
    rig.settle();
    assert_eq!(*rig.status(), Status::Paused);
    assert_eq!(rig.fake.take_log(), ["remove", "restore"]);

    rig.supervisor.handle(Event::Resume);
    rig.settle();
    assert_eq!(*rig.status(), Status::Protected);
    let log = rig.fake.take_log();
    assert_eq!(log, ["freeze", "close", "sync NL", "open", "thaw"]);
}

#[test]
fn launches_wait_for_protection() {
    let mut rig = Rig::protected();
    rig.fake.world().running.clear();
    rig.fake.world().tunnel = None;
    rig.settle();
    rig.supervisor.handle(Event::Launch("a".into()));
    rig.settle();
    assert_eq!(rig.app().run, AppRun::Stopped);
    rig.fake.take_log();

    // The tunnel is replaced just as the app is created.
    rig.fake.world().on_spawn = Some(|world| world.tunnel = Some(3));
    rig.fake.world().tunnel = Some(2);
    rig.settle();
    rig.settle();
    assert_eq!(rig.app().run, AppRun::Running);
    assert_eq!(
        rig.fake.take_log(),
        ["close", "open", "kill", "close", "open", "launch"]
    );
}

#[test]
fn reloading_applies_only_what_is_needed() {
    let mut rig = Rig::protected();
    let check: Option<Arc<dyn ExitCheck>> = Some(rig.check.clone());
    rig.supervisor
        .reload(config("guard_dns=false"), check.clone());
    rig.settle();
    assert_eq!(
        rig.fake.take_log(),
        ["open"],
        "no freeze for a small change"
    );

    let mut proxy = config("");
    proxy.route = SecureRoute::Proxy(crate::config::ProxyConfig {
        url: Some("socks5://127.0.0.1:10808".parse().unwrap()),
        process: app_path().with_file_name("xray.exe"),
    });
    rig.supervisor.reload(proxy, check);
    assert!(rig.fake.world().all_frozen());
    rig.settle();
    assert_eq!(*rig.status(), Status::Protected);
    let path = rig.fake.world().filters.clone().unwrap().path;
    assert!(matches!(path, Some(SecurePath::Proxy(_))));

    // Without geo_sync the original settings come back.
    rig.fake.take_log();
    let mut plain = config("");
    plain.geo_sync = None;
    rig.supervisor.reload(plain, None);
    rig.settle();
    assert_eq!(*rig.status(), Status::Protected);
    assert_eq!(rig.fake.take_log()[0], "restore");
}

#[test]
fn a_removed_app_is_released() {
    let mut rig = Rig::protected();
    rig.fake.world().tunnel = None;
    rig.settle();
    rig.fake.take_log();
    let mut empty = config("");
    empty.apps.clear();
    rig.fake.world().running.clear();
    rig.supervisor.reload(empty, Some(rig.check.clone()));
    assert_eq!(rig.fake.take_log(), ["thaw", "close without argus"]);
}

/// Two running apps. `rules` are the settings of the second one.
fn two_apps(rules: &str) -> (Rig, PathBuf) {
    let second = app_path().with_file_name("argus-second.exe");
    let mut rig = Rig::protected();
    rig.fake.world().running.push(RunningProcess {
        pid: 30,
        image: Some(second.clone()),
        app: second.clone(),
        parent: None,
    });
    let config = reload_rules(&mut rig, rules);
    assert_eq!(config.apps.len(), 2);
    (rig, second)
}

fn reload_rules(rig: &mut Rig, rules: &str) -> Config {
    let second = app_path().with_file_name("argus-second.exe");
    let text = format!(
        "[tunnel]\ninterface='wg0'\n[geo_sync]\n[[app]]\nname='a'\npath='{}'\n\
         [[app]]\nname='b'\npath='{}'\n{rules}",
        app_path().display(),
        second.display()
    );
    let config = Config::parse(&text).unwrap();
    rig.supervisor
        .reload(config.clone(), Some(rig.check.clone()));
    rig.settle();
    config
}

/// Whether the filters let the app out, and whether it runs.
fn situation(rig: &Rig, image: &Path) -> (bool, bool) {
    let world = rig.fake.world();
    let filters = world.filters.as_ref().unwrap();
    let rules = filters.images.iter().find(|i| i.image == image).unwrap();
    let process = world.running.iter().find(|p| p.app == image).unwrap();
    let runs = !world.frozen.contains(&process.pid);
    (filters.path.is_some() && rules.online, runs)
}

#[test]
fn an_app_with_saved_addresses_waits_for_one_of_them() {
    // The exit is 9.9.9.9 in NL.
    let (mut rig, second) = two_apps("exit_rule='ips'\nallowed_ips=[{ip='9.9.9.8'}]");
    assert_eq!(*rig.status(), Status::Protected);
    assert_eq!(situation(&rig, &app_path()), (true, true));
    assert_eq!(situation(&rig, &second), (false, false));
    let state = read(&rig.supervisor.shared);
    assert_eq!(state.apps[1].access, Access::WrongExitFrozen);

    // It stays that way without any further freezing or thawing.
    rig.fake.take_log();
    rig.settle();
    rig.settle();
    assert!(rig.fake.take_log().is_empty());

    reload_rules(&mut rig, "exit_rule='ips'\nallowed_ips=[{ip='9.9.9.9'}]");
    assert_eq!(situation(&rig, &second), (true, true));
}

#[test]
fn another_address_in_the_same_country_counts_as_a_change() {
    let (mut rig, second) = two_apps("exit_rule='ips'\nallowed_ips=[{ip='9.9.9.9'}]");
    assert_eq!(situation(&rig, &second), (true, true));
    let Ok(Some(mut other)) = exit("NL") else {
        unreachable!()
    };
    other.ip = "9.9.9.10".parse().unwrap();
    rig.set_exit(Ok(Some(other)));
    rig.fake.take_log();
    rig.check_now();
    assert_eq!(situation(&rig, &app_path()), (true, true));
    assert_eq!(situation(&rig, &second), (false, false));
    // Frozen before the filters change, and the first app never notices.
    assert_eq!(rig.fake.take_log(), ["freeze", "open"]);

    rig.set_exit(exit("NL"));
    rig.check_now();
    assert_eq!(situation(&rig, &second), (true, true));
    assert_eq!(rig.fake.take_log(), ["open", "thaw"]);
}

#[test]
fn a_network_change_that_leaves_the_tunnel_alone_does_not_freeze_the_apps() {
    let (mut rig, second) = two_apps("exit_rule='country'\nallowed_country='NL'");
    assert_eq!(situation(&rig, &second), (true, true));
    // Windows reports changes of every adapter, often every few seconds.
    for _ in 0..3 {
        rig.supervisor
            .handle(Event::Backend(BackendEvent::NetworkChanged));
        rig.supervisor.evaluate();
        assert_eq!(situation(&rig, &app_path()), (true, true));
        assert_eq!(situation(&rig, &second), (true, true));
    }
    // A change of the tunnel's addresses or routes may bring another server.
    rig.fake.world().revision += 1;
    rig.supervisor
        .handle(Event::Backend(BackendEvent::NetworkChanged));
    rig.supervisor.evaluate();
    assert_eq!(situation(&rig, &second), (false, false));
    rig.check_now();
    assert_eq!(situation(&rig, &second), (true, true));
}

#[test]
fn a_connection_closed_while_the_exit_is_checked_says_so() {
    let (mut rig, second) = two_apps("exit_rule='country'\nallowed_country='NL'");
    rig.fake.world().revision += 1;
    rig.supervisor
        .handle(Event::Backend(BackendEvent::NetworkChanged));
    rig.supervisor.evaluate();
    let app = rig.supervisor.config.apps[1].clone();
    let connection = ClosedConnection {
        image: second,
        remote: None,
        lookup: false,
    };
    assert_eq!(
        rig.supervisor.why_closed(&app, &connection),
        ClosedWhy::NoPath
    );
}

#[test]
fn a_console_program_started_from_the_dashboard_opens_in_a_terminal() {
    let mut rig = Rig::protected();
    let text = format!(
        "[tunnel]\ninterface='wg0'\n[[app]]\nname='tool'\npath='{}'\nconsole={{command='tool'}}",
        app_path().display()
    );
    rig.supervisor
        .reload(Config::parse(&text).unwrap(), Some(rig.check.clone()));
    rig.settle();
    rig.fake.world().log.clear();
    rig.supervisor.handle(Event::Launch("tool".into()));
    rig.settle();
    // In a window of its own, it would vanish with its output when it ends.
    let log = rig.fake.world().log.clone();
    assert!(log.contains(&"terminal tool".to_owned()), "{log:?}");
    assert!(!log.contains(&"launch".to_owned()), "{log:?}");
}

#[test]
fn a_console_program_started_past_argus_is_reported() {
    let mut rig = Rig::protected();
    let text = format!(
        "[tunnel]\ninterface='wg0'\n[geo_sync]\n[[app]]\nname='codex'\npath='{}'\n\
         args=['C:/npm/codex/bin/codex.js']\n\
         console={{command='codex', runtime='C:/nodejs/node.exe'}}",
        app_path().display()
    );
    let config = Config::parse(&text).unwrap();
    rig.supervisor.reload(config, Some(rig.check.clone()));
    rig.settle();
    assert!(rig.app().in_terminal);
    assert!(rig.app().outside.is_empty());
    rig.fake.world().outside = vec![77];
    rig.supervisor.outside_seen = None;
    rig.settle();
    assert_eq!(rig.app().outside, [77]);
}

#[test]
fn an_app_can_lose_its_network_instead_of_being_frozen() {
    let (mut rig, second) =
        two_apps("exit_rule='country'\nallowed_country='DE'\non_wrong_exit='offline'");
    assert_eq!(situation(&rig, &second), (false, true));
    reload_rules(&mut rig, "exit_rule='country'\nallowed_country='NL'");
    assert_eq!(situation(&rig, &second), (true, true));
    reload_rules(&mut rig, "lock_mode=true");
    assert_eq!(situation(&rig, &second), (false, true));
    assert_eq!(situation(&rig, &app_path()), (true, true));
}

#[test]
fn a_lost_tunnel_freezes_apps_whatever_their_rules() {
    let (mut rig, second) = two_apps("exit_rule='country'\nallowed_country='DE'");
    rig.fake.world().tunnel = None;
    rig.settle();
    assert!(rig.fake.world().all_frozen());
    rig.fake.world().tunnel = Some(2);
    rig.settle();
    assert_eq!(situation(&rig, &app_path()), (true, true));
    assert_eq!(situation(&rig, &second), (false, false));
}

#[test]
fn a_launch_waits_for_the_right_exit() {
    let mut rig = Rig::protected();
    rig.fake.world().running.clear();
    let rules = "exit_rule='country'\nallowed_country='DE'";
    reload_rules(&mut rig, rules);
    // Both apps count as one here: the fake only ever starts the first one's process.
    rig.supervisor.handle(Event::Launch("b".into()));
    rig.settle();
    rig.settle();
    assert!(rig.fake.world().running.is_empty());
    assert!(read(&rig.supervisor.shared).apps[1].waiting);
    rig.set_exit(exit("DE"));
    rig.check_now();
    assert_eq!(rig.fake.world().running.len(), 1);
    assert!(!read(&rig.supervisor.shared).apps[1].waiting);
}

#[test]
fn a_program_started_by_two_apps_gets_the_stricter_rules() {
    let directory = tempfile::tempdir().unwrap();
    let child = directory.path().join("child.exe");
    std::fs::write(&child, "").unwrap();
    let (mut rig, second) = two_apps("lock_mode=true");
    rig.fake.world().start(40, &child);
    rig.settle();
    let online = |rig: &Rig| {
        let filters = rig.fake.world().filters.clone().unwrap();
        filters
            .images
            .iter()
            .find(|i| i.image == child)
            .unwrap()
            .online
    };
    assert!(online(&rig));
    rig.fake.world().running.push(RunningProcess {
        pid: 41,
        image: Some(child.clone()),
        app: second,
        parent: None,
    });
    rig.settle();
    assert!(!online(&rig));
}

#[test]
fn the_handle_controls_a_real_thread() {
    let fake = Fake::default();
    fake.world().tunnel = Some(1);
    let changes = Arc::new(AtomicU32::new(0));
    let counter = changes.clone();
    let handle = start_with(
        Arc::new(fake.clone()),
        config(""),
        None,
        Box::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
        }),
    )
    .unwrap();
    let wait_for = |status: Status| {
        let deadline = Instant::now() + Duration::from_secs(5);
        while handle.state().status != status {
            assert!(Instant::now() < deadline, "{:?}", handle.state());
            thread::sleep(Duration::from_millis(5));
        }
    };
    wait_for(Status::Protected);
    handle.pause();
    wait_for(Status::Paused);
    handle.resume();
    wait_for(Status::Protected);
    assert!(changes.load(Ordering::SeqCst) >= 3);

    handle.stop();
    assert_eq!(handle.state().status, Status::Stopped);
    assert_eq!(fake.take_log().last().unwrap(), "shutdown");
    // Late commands are harmless.
    handle.launch("a");
    handle.stop();
    handle.wait();
}
