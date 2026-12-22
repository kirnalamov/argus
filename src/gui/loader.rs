//! Reads the firewall, the catalog and icons without blocking the window.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

use super::catalog::{self, Icon, Program};
use super::firewall::{self, Firewall, MemoryStore, Op, Originals, Store};
use super::related::{self, Related};
use crate::config::{FirewallApp, Home, may_still_start, newer_version, same_image};

/// How often to look for updated programs. It takes no time while nothing changes.
const LOOK: Duration = Duration::from_secs(5);
/// How often to look whether the last process of an older version has ended.
const LOOK_AGAIN: Duration = Duration::from_secs(30);
/// Protected apps do not wait longer than this for their rules.
const PATIENCE: Duration = Duration::from_secs(2);

type IsRunning = Box<dyn Fn(&Path) -> bool + Send>;

enum Request {
    Catalog,
    Firewall,
    Write(Vec<Op>),
    /// Keep every later change in memory.
    Simulate,
    /// Write down in this file what the rules were before Argus changed them.
    Remember(PathBuf),
    /// Keep rules up to date: these, and every one that Argus has made.
    Follow(Vec<FirewallApp>),
    /// Find the other programs of an app.
    Related(PathBuf),
    /// Look for updated programs now, and say when that is done.
    Look(Sender<()>),
    Icon(String),
}

enum Answer {
    Catalog(Result<Vec<Program>, String>),
    /// The rules, those among them that name an older version of a program, and what
    /// some of them were before Argus.
    Firewall(
        Result<Firewall, String>,
        Vec<(usize, PathBuf)>,
        Arc<Originals>,
    ),
    Written(Result<(), String>),
    Related(PathBuf, Vec<Related>),
    Icon(String, Option<Icon>),
}

/// How long a read catalog counts as current.
const CATALOG_FRESH: std::time::Duration = std::time::Duration::from_secs(15);

/// `None` until it has been read.
type Loaded<T> = Option<Result<T, String>>;

pub struct Loader {
    requests: Sender<Request>,
    answers: Receiver<Answer>,
    pub catalog: Loaded<Vec<Program>>,
    pub firewall: Loaded<Arc<Firewall>>,
    /// Rules that name the folder of an older version, by index, with the new path.
    pub outdated: Vec<(usize, PathBuf)>,
    /// What rules of others were before Argus changed them.
    pub originals: Arc<Originals>,
    /// The programs of the app that was asked about last.
    related: Option<(PathBuf, Option<Vec<Related>>)>,
    firewall_requested: bool,
    /// When the catalog arrived last, and whether it is being read again.
    catalog_read: Option<std::time::Instant>,
    catalog_asked: bool,
    writing: bool,
    written: Option<Result<(), String>>,
    /// Icons that were asked for, whether or not they have arrived.
    asked: HashSet<String>,
}

impl Loader {
    /// `wake` is called whenever something has been read.
    pub fn new(wake: impl Fn() + Send + 'static, is_running: IsRunning) -> Self {
        let (requests, inbox) = mpsc::channel();
        let (outbox, answers) = mpsc::channel();
        let spawned = thread::Builder::new()
            .name("loader".into())
            .spawn(move || with_com(|| work(&inbox, &outbox, &wake, is_running)));
        if let Err(error) = spawned {
            log::error!(
                "{}",
                tf!(
                    "could not start reading the list of programs: {error}",
                    error
                )
            );
        }
        Self {
            requests,
            answers,
            catalog: None,
            firewall: None,
            outdated: Vec::new(),
            originals: Arc::default(),
            related: None,
            firewall_requested: false,
            catalog_read: None,
            catalog_asked: false,
            writing: false,
            written: None,
            asked: HashSet::new(),
        }
    }

    pub fn load_catalog(&mut self) {
        self.catalog_asked = true;
        let _ = self.requests.send(Request::Catalog);
    }

    /// Reads the catalog again if it is older than a moment: programs installed
    /// meanwhile must show up. What was read before stays visible meanwhile.
    pub fn refresh_catalog(&mut self) {
        let stale = self
            .catalog_read
            .is_some_and(|read| read.elapsed() > CATALOG_FRESH);
        if stale && !self.catalog_asked {
            self.load_catalog();
        }
    }

    /// What was read before stays visible meanwhile.
    pub fn load_firewall(&mut self) {
        if !self.firewall_requested {
            self.firewall_requested = true;
            let _ = self.requests.send(Request::Firewall);
        }
    }

    /// Carries out the changes, then reads the rules again.
    pub fn write_firewall(&mut self, ops: Vec<Op>) {
        self.writing = true;
        self.firewall_requested = true;
        let _ = self.requests.send(Request::Write(ops));
    }

    /// For the preview: nothing reaches the real firewall.
    pub fn simulate_firewall_writes(&self) {
        let _ = self.requests.send(Request::Simulate);
    }

    /// From now on, what rules were before Argus is kept in this file.
    pub fn remember_originals(&self, file: PathBuf) {
        let _ = self.requests.send(Request::Remember(file));
    }

    /// All programs of the app that this one belongs to. `None` until they are found.
    pub fn related(&mut self, program: &Path) -> Option<&[Related]> {
        if self
            .related
            .as_ref()
            .is_none_or(|(path, _)| path != program)
        {
            self.related = Some((program.to_owned(), None));
            let _ = self.requests.send(Request::Related(program.to_owned()));
        }
        self.related.as_ref()?.1.as_deref()
    }

    /// From now on, moves rules along when their programs are updated.
    pub fn follow(&self, apps: Vec<FirewallApp>) {
        let _ = self.requests.send(Request::Follow(apps));
    }

    /// Brings the rules up to date before returning, if that is possible soon.
    pub fn updater(&self) -> impl Fn() + Send + Sync + 'static {
        let requests = self.requests.clone();
        move || {
            let (done, wait) = mpsc::channel();
            if requests.send(Request::Look(done)).is_ok() {
                let _ = wait.recv_timeout(PATIENCE);
            }
        }
    }

    /// Something is being written or read, so no further change should start.
    pub fn is_busy(&self) -> bool {
        self.writing || self.firewall_requested
    }

    /// How the last write ended, once.
    pub fn take_written(&mut self) -> Option<Result<(), String>> {
        self.written.take()
    }

    /// What people call a program. One without an entry in the Start menu may be a part
    /// of an app that has one.
    pub fn program_name(&self, path: &Path) -> String {
        let catalog = self.catalog.as_ref().and_then(|read| read.as_ref().ok());
        let programs = || catalog.into_iter().flatten();
        let home = Home::of(path).map(|(home, _)| home);
        let is_family = |program: &&Program| {
            let other = Home::of(&program.path);
            matches!((&home, other), (Some(a), Some((b, _))) if a.is_same(&b))
        };
        let known = programs()
            .find(|program| same_image(&program.path, path))
            .or_else(|| programs().find(is_family));
        firewall::program_name(path, known.map(|program| program.name.as_str()))
    }

    pub fn load_icon(&mut self, source: &str) {
        if !self.asked.contains(source) {
            self.asked.insert(source.to_owned());
            let _ = self.requests.send(Request::Icon(source.to_owned()));
        }
    }

    /// Takes in what has arrived. Returns the new icons.
    pub fn receive(&mut self) -> HashMap<String, Icon> {
        let mut icons = HashMap::new();
        for answer in self.answers.try_iter() {
            match answer {
                Answer::Catalog(result) => {
                    self.catalog = Some(result);
                    self.catalog_read = Some(std::time::Instant::now());
                    self.catalog_asked = false;
                }
                Answer::Firewall(result, outdated, originals) => {
                    self.outdated = outdated;
                    self.originals = originals;
                    self.firewall = Some(result.map(Arc::new));
                    self.firewall_requested = false;
                }
                Answer::Written(result) => {
                    self.writing = false;
                    self.written = Some(result);
                }
                Answer::Related(program, list) => {
                    if let Some((path, found)) = &mut self.related
                        && *path == program
                    {
                        *found = Some(list);
                    }
                }
                Answer::Icon(source, icon) => {
                    icons.extend(icon.map(|icon| (source, icon)));
                }
            }
        }
        icons
    }
}

/// Changes the rules, and keeps what those of others were before.
struct Keeper {
    store: Box<dyn Store>,
    originals: Arc<Originals>,
    /// `None` while nothing is written to the disk.
    file: Option<PathBuf>,
}

impl Keeper {
    /// Changes that the user asked for.
    fn write(&mut self, ops: &[Op]) -> Result<(), String> {
        let next = self.originals.after(ops);
        self.carry_out(ops, next)
    }

    /// Changes that follow an update of a program.
    fn follow(&mut self, ops: &[Op]) -> Result<(), String> {
        let next = self.originals.after_update(ops);
        self.carry_out(ops, next)
    }

    fn carry_out(&mut self, ops: &[Op], next: Originals) -> Result<(), String> {
        let earlier = self.originals.clone();
        // First, so that a crash in between forgets nothing.
        self.note(next.clone());
        let result = self.store.write(ops);
        if (!result.is_ok() || next != *earlier)
            && let Ok(firewall) = self.store.read()
        {
            self.note(match result {
                Ok(()) => next.settled(&firewall.rules),
                Err(_) => next.after_failure(&earlier, &firewall.rules),
            });
        }
        result
    }

    fn note(&mut self, originals: Originals) {
        if originals == *self.originals {
            return;
        }
        self.originals = Arc::new(originals);
        let Some(file) = &self.file else {
            return;
        };
        let temporary = file.with_extension("tmp");
        let written = serde_json::to_string_pretty(&*self.originals)
            .map_err(std::io::Error::other)
            .and_then(|text| fs::write(&temporary, text))
            .and_then(|()| fs::rename(&temporary, file));
        if let Err(error) = written {
            let name = file.display();
            log::warn!("{}", tf!("could not write {name}: {error}", name, error));
        }
    }

    fn remember(&mut self, file: PathBuf) {
        match load_originals(&file) {
            Ok(originals) => {
                self.originals = Arc::new(originals);
                self.file = Some(file);
            }
            // The file stays as it is, for whoever wants to look into it.
            Err(error) => {
                let name = file.display();
                log::warn!("{}", tf!("could not read {name}: {error}", name, error));
            }
        }
    }
}

fn load_originals(file: &Path) -> Result<Originals, String> {
    match fs::read_to_string(file) {
        Ok(text) => serde_json::from_str(&text).map_err(|error| error.to_string()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Originals::default()),
        Err(error) => Err(error.to_string()),
    }
}

/// Moves rules along with their programs.
struct Follower {
    is_running: IsRunning,
    /// `None` until Argus may change rules.
    apps: Option<Vec<FirewallApp>>,
    /// Where the programs of all rules were at the last look.
    homes: Vec<(Home, Option<PathBuf>)>,
    /// The rules may have changed since the last look.
    is_due: bool,
    /// Processes of an older version still run.
    waits_since: Option<Instant>,
    /// Programs whose rules could not be changed. They are not tried again.
    failed: HashSet<String>,
}

impl Follower {
    /// Whether a program may have moved. Costs next to nothing.
    fn must_look(&self) -> bool {
        self.apps.is_some()
            && (self.is_due
                || self
                    .waits_since
                    .is_some_and(|last| last.elapsed() >= LOOK_AGAIN)
                || self
                    .homes
                    .iter()
                    .any(|(home, last)| home.current() != *last))
    }

    /// Reads the rules, after having brought them up to date.
    fn read(&mut self, keeper: &mut Keeper) -> Answer {
        let mut read = keeper.store.read();
        if let Ok(firewall) = &read
            && self.update(firewall, keeper)
        {
            read = keeper.store.read();
        }
        let outdated = read.as_ref().map(|firewall| {
            self.remember(firewall);
            let rules = &firewall.rules;
            let mut outdated = firewall::outdated(rules, &newer_version);
            // A copy for the new version exists while the old one still runs.
            outdated.retain(|(index, program)| {
                let moved = firewall::Rule {
                    program: Some(program.clone()),
                    ..rules[*index].clone()
                };
                !rules.iter().any(|rule| rule.is_same(&moved))
            });
            outdated
        });
        let outdated = outdated.unwrap_or_default();
        Answer::Firewall(read, outdated, keeper.originals.clone())
    }

    fn remember(&mut self, firewall: &Firewall) {
        self.is_due = false;
        self.homes.clear();
        for rule in &firewall.rules {
            if let Some((home, _)) = rule.program.as_deref().and_then(Home::of)
                && !self.homes.iter().any(|(known, _)| known.is_same(&home))
            {
                let now = home.current();
                self.homes.push((home, now));
            }
        }
    }

    /// Returns whether anything was written.
    fn update(&mut self, firewall: &Firewall, keeper: &mut Keeper) -> bool {
        let Some(apps) = &self.apps else {
            return false;
        };
        // Until the old version is gone for good, its rule stays next to the new one.
        let is_in_use = |path: &Path| (self.is_running)(path) || may_still_start(path);
        let (updates, waits) =
            firewall::plan_updates(&firewall.rules, apps, &newer_version, &is_in_use);
        self.waits_since = waits.then(Instant::now);
        let mut wrote = false;
        for update in updates {
            if self.failed.contains(&update.name) {
                continue;
            }
            let name = &update.name;
            match keeper.follow(&update.ops) {
                Ok(()) => {
                    wrote = true;
                    // Clearing up after the old version is no news.
                    if update.ops.iter().any(|op| !matches!(op, Op::Delete(_))) {
                        log::info!(
                            "{}",
                            tf!("Firewall rules for {name} updated to the new version", name)
                        );
                    }
                }
                Err(error) => {
                    log::warn!(
                        "{}",
                        tf!(
                            "the firewall rules for {name} point to an old version and could not be updated: {error}",
                            name,
                            error
                        )
                    );
                    self.failed.insert(update.name);
                }
            }
        }
        wrote
    }
}

/// Ends when the window is gone.
fn work(
    inbox: &Receiver<Request>,
    outbox: &Sender<Answer>,
    wake: &dyn Fn(),
    is_running: IsRunning,
) {
    let mut follower = Follower {
        is_running,
        apps: None,
        homes: Vec::new(),
        is_due: false,
        waits_since: None,
        failed: HashSet::new(),
    };
    let mut icons: VecDeque<String> = VecDeque::new();
    let mut keeper = Keeper {
        store: firewall::real_store(),
        originals: Arc::default(),
        file: None,
    };
    loop {
        // The slow icons wait until nothing else is wanted.
        let request = match inbox.try_recv() {
            Ok(request) => request,
            Err(_) => match icons.pop_front() {
                Some(source) => {
                    let icon = catalog::read_icon(&source);
                    if outbox.send(Answer::Icon(source, icon)).is_err() {
                        return;
                    }
                    wake();
                    continue;
                }
                None => match inbox.recv_timeout(LOOK) {
                    Ok(request) => request,
                    Err(RecvTimeoutError::Timeout) if !follower.must_look() => continue,
                    Err(RecvTimeoutError::Timeout) => Request::Firewall,
                    Err(RecvTimeoutError::Disconnected) => return,
                },
            },
        };
        let answer = match request {
            Request::Icon(source) => {
                icons.push_back(source);
                continue;
            }
            Request::Catalog => Answer::Catalog(catalog::read()),
            Request::Related(program) => {
                let list = related::find(&program);
                Answer::Related(program, list)
            }
            Request::Firewall => follower.read(&mut keeper),
            Request::Follow(apps) => {
                follower.apps = Some(apps);
                follower.failed.clear();
                follower.read(&mut keeper)
            }
            Request::Look(done) => {
                let answer = follower.must_look().then(|| follower.read(&mut keeper));
                let _ = done.send(());
                let Some(answer) = answer else {
                    continue;
                };
                answer
            }
            Request::Simulate => {
                keeper.store = Box::new(MemoryStore::default());
                continue;
            }
            Request::Remember(file) => {
                keeper.remember(file);
                continue;
            }
            Request::Write(ops) => {
                if outbox.send(Answer::Written(keeper.write(&ops))).is_err() {
                    return;
                }
                follower.read(&mut keeper)
            }
        };
        if outbox.send(answer).is_err() {
            return;
        }
        wake();
    }
}

/// Runs `work` with COM initialized on this thread.
fn with_com<T>(work: impl FnOnce() -> T) -> T {
    #[cfg(windows)]
    {
        use windows::Win32::System::Com::{
            COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize,
        };
        // SAFETY: the thread is ours, and each success is paired with one release
        // after all interfaces are gone.
        unsafe {
            let initialized = CoInitializeEx(None, COINIT_APARTMENTTHREADED).is_ok();
            let result = work();
            if initialized {
                CoUninitialize();
            }
            result
        }
    }
    #[cfg(not(windows))]
    work()
}

#[cfg(test)]
pub fn on_com_thread<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    thread::spawn(|| with_com(work)).join().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::firewall::{Memory, Rule, perform};

    struct Rules(Memory);

    impl Store for Rules {
        fn read(&mut self) -> Result<Firewall, String> {
            Ok(Firewall {
                profiles: Vec::new(),
                rules: self.0.snapshot(),
            })
        }

        fn write(&mut self, ops: &[Op]) -> Result<(), String> {
            perform(&mut self.0, ops).map_err(|error| error.to_string())
        }
    }

    fn keeper(memory: &Memory, file: &Path) -> Keeper {
        let mut keeper = Keeper {
            store: Box::new(Rules(memory.clone())),
            originals: Arc::default(),
            file: None,
        };
        keeper.remember(file.to_owned());
        keeper
    }

    #[test]
    fn what_rules_were_before_argus_is_known_after_a_restart() {
        let folder = std::env::temp_dir().join(format!("argus-originals-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let file = folder.join(firewall::ORIGINALS);
        let block = Rule {
            raw_name: "installer".into(),
            name: "installer".into(),
            program: Some(r"C:\app\a.exe".into()),
            allow: false,
            ..Rule::default()
        };
        let memory = Memory::new(vec![block.clone()]);
        let off = Op::Enable {
            rule: block.clone(),
            on: false,
        };
        keeper(&memory, &file)
            .write(std::slice::from_ref(&off))
            .unwrap();
        // The rule is no longer like that, so this fails and changes nothing.
        let noted = fs::read_to_string(&file).unwrap();
        keeper(&memory, &file).write(&[off]).unwrap_err();
        assert_eq!(fs::read_to_string(&file).unwrap(), noted);

        let mut again = keeper(&memory, &file);
        let plan = again.originals.restore(&memory.snapshot(), None);
        again.write(&plan.ops).unwrap();
        assert_eq!(memory.snapshot(), [block]);
        assert_eq!(*keeper(&memory, &file).originals, Originals::default());

        // Notes that cannot be read are not overwritten.
        fs::write(&file, "broken").unwrap();
        let mut unsure = keeper(&memory, &file);
        let rule = memory.snapshot().remove(0);
        unsure.write(&[Op::Delete(rule)]).unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "broken");
        fs::remove_dir_all(&folder).unwrap();
    }
}
