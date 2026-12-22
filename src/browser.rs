//! The link between Argus and its browser extension.
//!
//! A browser starts Argus.exe itself as the extension's native messaging host. That
//! copy runs without administrator rights and does nothing but pass messages: it
//! asks the running Argus over a named pipe and forwards the answers. The extension
//! talks to it in the browser's framing, a length and then JSON; the pipe carries one
//! JSON object per line.
//!
//! What the extension learns is a [`Snapshot`]: the state of the protection, the exit,
//! the rules for sites, and whether Argus protects the browser itself. What it may ask
//! for is narrow: a [`SiteChange`], which the user confirms in the window of Argus unless
//! it only closes more, and to note that a site is no longer checked in one browser.

mod change;
pub mod extension;
pub mod host;

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub use change::{Plan, SiteChange};
use serde::{Deserialize, Serialize};

use crate::backend::SecurePath;
use crate::config::{Config, SavedIp, SiteRule, normalize_domain};
use crate::supervisor::{AgentState, Status};

/// The name under which browsers know the host.
pub const HOST_NAME: &str = "argus.browser";
/// The extension's id in Firefox. Chromium browsers derive theirs from the key in
/// the extension's manifest.
pub const FIREFOX_ID: &str = "browser@argus.local";
/// The extension in Chromium, as the key in its manifest makes it.
const CHROMIUM_ORIGIN: &str = "chrome-extension://jeemkeomifchlmkidbpoabilmknopjmm/";
/// Browsers send at most 4 GiB; Argus takes far less.
const MAX_MESSAGE: u32 = 1 << 20;
/// How long the host waits before it asks a missing Argus again.
const RETRY: Duration = Duration::from_secs(2);

/// What the extension knows about Argus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub version: String,
    pub status: StatusCode,
    /// Why apps stand still, in the language of Argus.
    pub reason: Option<String>,
    pub route: Option<Route>,
    pub exit: Option<Exit>,
    /// Whether `exit` is checked and in use right now. Sites open only then.
    pub exit_known: bool,
    /// When `exit` was last confirmed, in seconds since 1970.
    #[serde(default)]
    pub exit_checked: Option<u64>,
    /// Whether Argus could read its settings. Otherwise `sites` says nothing, and the
    /// rules the extension heard last go on closing.
    #[serde(default)]
    pub settings_read: bool,
    pub sites: Vec<Site>,
    /// Exits a rule may offer: the current one first, then those that rules name, then
    /// others seen since Argus started.
    pub exits: Vec<Exit>,
    /// The browser that asks, filled in for each connection of the pipe.
    #[serde(default)]
    pub browser: Option<BrowserSeen>,
    /// The language Argus shows, such as `ru`: the extension speaks it too, whatever
    /// the language of the browser. Empty from an Argus that does not say.
    #[serde(default)]
    pub language: String,
}

/// The browser whose extension asks, as Argus sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserSeen {
    /// The name of its executable, such as `chrome.exe`.
    pub name: String,
    /// Whether it is one of the protected apps, so that it goes online only through
    /// the tunnel or proxy. Otherwise the exit of Argus may not be the browser's.
    pub protected: bool,
}

/// The browser among the processes that started the host, nearest first. Chromium
/// starts its hosts through `cmd.exe`.
pub fn browser_of(ancestors: &[PathBuf]) -> Option<&PathBuf> {
    ancestors.iter().find(|image| {
        let name = image
            .file_name()
            .map(|name| name.to_string_lossy().to_ascii_lowercase());
        !matches!(name.as_deref(), Some("cmd.exe" | "conhost.exe"))
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusCode {
    Starting,
    Protected,
    Checking,
    Blocked,
    PathDown,
    Locked,
    Paused,
    Failed,
    Stopped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Route {
    Tunnel { name: String },
    Proxy { name: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exit {
    pub ip: IpAddr,
    /// ISO 3166-1 alpha-2 code, if known.
    pub country: Option<String>,
    /// When it was last in use, in seconds since 1970, if Argus saw that and it is not
    /// in use now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seen: Option<u64>,
    /// Whether a protected app may use it, so that it is no mere typing error.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub app: bool,
}

pub fn unix_seconds(time: SystemTime) -> Option<u64> {
    let since = time.duration_since(UNIX_EPOCH).ok()?;
    Some(since.as_secs())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Site {
    pub domain: String,
    pub subdomains: bool,
    pub exits: Vec<Exit>,
    /// Codes of the countries in which any exit will do.
    #[serde(default)]
    pub countries: Vec<String>,
}

impl From<&Status> for StatusCode {
    fn from(status: &Status) -> Self {
        match status {
            Status::Starting => Self::Starting,
            Status::Protected => Self::Protected,
            Status::Checking => Self::Checking,
            Status::Blocked(_) => Self::Blocked,
            Status::PathDown(_) => Self::PathDown,
            Status::Locked => Self::Locked,
            Status::Paused => Self::Paused,
            Status::Failed(_) => Self::Failed,
            Status::Stopped => Self::Stopped,
        }
    }
}

impl From<&SavedIp> for Exit {
    fn from(saved: &SavedIp) -> Self {
        Self {
            ip: saved.ip,
            country: saved.country.clone(),
            seen: None,
            app: false,
        }
    }
}

impl From<&SiteRule> for Site {
    fn from(rule: &SiteRule) -> Self {
        Self {
            domain: rule.domain.clone(),
            subdomains: rule.subdomains,
            exits: rule.allowed_ips.iter().map(Exit::from).collect(),
            countries: rule.allowed_countries.clone(),
        }
    }
}

/// What Argus tells its extension now. `seen` are exits that were in use before, and
/// `country` is what Argus knows of an address whose country the settings do not say.
pub fn snapshot(
    state: &AgentState,
    config: Option<&Config>,
    seen: &[Exit],
    country: impl Fn(IpAddr) -> Option<String>,
) -> Snapshot {
    let exit = state.exit.as_ref().map(|exit| Exit {
        ip: exit.ip,
        country: Some(exit.country.clone()),
        seen: None,
        app: false,
    });
    // Paused, the browser may not use the tunnel at all; stopped, nobody knows.
    // Without settings nobody knows the rules either.
    let exit_known = exit.is_some()
        && config.is_some()
        && matches!(state.status, Status::Protected | Status::Locked);
    let rules = config.map_or(&[][..], |config| &config.sites);
    let apps = config.into_iter().flat_map(|config| &config.apps);
    let for_apps = apps.flat_map(|app| &app.allowed_ips).map(|saved| Exit {
        app: true,
        ..Exit::from(saved)
    });
    let for_sites = rules.iter().flat_map(|rule| &rule.allowed_ips);
    let saved = for_apps.chain(for_sites.map(Exit::from));
    let mut exits: Vec<Exit> = Vec::new();
    let candidates = exit.iter().cloned().chain(saved);
    for candidate in candidates.chain(seen.iter().cloned()) {
        match exits.iter_mut().find(|known| known.ip == candidate.ip) {
            Some(known) => {
                known.country = known.country.take().or(candidate.country);
                known.seen = known.seen.or(candidate.seen);
                known.app |= candidate.app;
            }
            None => exits.push(candidate),
        }
    }
    for known in &mut exits {
        if known.country.is_none() {
            known.country = country(known.ip);
        }
        if exit_known && exit.as_ref().is_some_and(|exit| exit.ip == known.ip) {
            known.seen = None;
        }
    }
    let mut sites: Vec<Site> = rules.iter().map(Site::from).collect();
    for needed in sites.iter_mut().flat_map(|site| &mut site.exits) {
        if needed.country.is_none() {
            let known = exits.iter().find(|known| known.ip == needed.ip);
            needed.country = known.and_then(|known| known.country.clone());
        }
    }
    Snapshot {
        version: env!("CARGO_PKG_VERSION").into(),
        status: StatusCode::from(&state.status),
        reason: state.status.reason().map(Into::into),
        route: state.path.as_ref().map(|path| match path {
            SecurePath::Tunnel(tunnel) => Route::Tunnel {
                name: tunnel.name.clone(),
            },
            SecurePath::Proxy(proxy) => Route::Proxy {
                name: proxy.endpoint.to_string(),
            },
        }),
        exit,
        exit_known,
        exit_checked: state.exit_checked.and_then(unix_seconds),
        settings_read: config.is_some(),
        sites,
        exits,
        browser: None,
        language: crate::lang::current().code().into(),
    }
}

/// A rule as the extension asks for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewSite {
    pub domain: String,
    pub subdomains: bool,
    pub exits: Vec<Exit>,
    /// Codes of the countries in which any exit will do.
    #[serde(default)]
    pub countries: Vec<String>,
}

impl NewSite {
    /// The rule for the settings. A site needs at least one exit or country, or it
    /// would never open.
    pub fn to_rule(&self) -> Result<SiteRule, String> {
        let domain = normalize_domain(&self.domain)?;
        if self.exits.is_empty() && self.countries.is_empty() {
            return Err(t!("choose at least one exit at which the site opens").into());
        }
        let mut allowed_ips: Vec<SavedIp> = Vec::new();
        for exit in &self.exits {
            if !allowed_ips.iter().any(|saved| saved.ip == exit.ip) {
                allowed_ips.push(SavedIp {
                    ip: exit.ip,
                    name: String::new(),
                    country: exit.country.clone(),
                });
            }
        }
        let mut rule = SiteRule::new(domain, self.subdomains, allowed_ips);
        for country in &self.countries {
            if !crate::geo_sync::countries().any(|known| known == country) {
                return Err(tf!("there is no country with the code {}", country));
            }
            if !rule.allows_country(country) {
                rule.allowed_countries.push(country.clone());
            }
        }
        Ok(rule)
    }
}

/// What the running Argus does for the pipe. Called on the pipe's threads.
pub trait Desk: Send + Sync {
    /// `None` until there is anything to tell.
    fn snapshot(&self) -> Option<Snapshot>;
    /// Changes the rules. If the user must confirm it first, calls `asking` and then
    /// waits for them. `browser` is the program that asks, if it is known.
    fn change_site(
        &self,
        change: SiteChange,
        browser: Option<&Path>,
        asking: &mut dyn FnMut(),
    ) -> Result<(), String>;
    /// Whether a program is one of the protected apps.
    fn protects(&self, image: &Path) -> bool;
    /// The extension of a browser has come to listen, or has gone.
    fn listening(&self, browser: &Path, there: bool);
    /// A site that is no longer checked in one browser goes into the journal.
    fn off_here(&self, domain: &str, browser: &str);
}

/// The first line a client of the pipe sends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PipeRequest {
    /// Every change of the [`Snapshot`], one per line, until the client goes.
    Watch,
    ChangeSite(SiteChange),
    OffHere {
        domain: String,
        browser: String,
    },
}

/// The line that answers a request other than [`PipeRequest::Watch`], or that refuses
/// any request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipeReply {
    pub error: Option<String>,
    /// Not the answer yet: Argus asks the user first, and another line follows.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub asking: bool,
}

/// One JSON object and a line break.
pub fn line_of(value: &impl Serialize) -> String {
    let mut line = serde_json::to_string(value).unwrap_or_default();
    line.push('\n');
    line
}

/// What the extension sends to the host.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FromExtension {
    ChangeSite {
        id: u64,
        change: SiteChange,
    },
    OffHere {
        domain: String,
        browser: String,
    },
    /// Shows the window of Argus, or starts it.
    OpenArgus,
}

/// What the host sends to the extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ToExtension {
    State {
        connected: bool,
        agent: Option<Box<Snapshot>>,
        problem: Option<Problem>,
    },
    /// The user is asked in the window of Argus. A reply follows.
    Asking {
        id: u64,
    },
    Reply {
        id: u64,
        error: Option<String>,
    },
}

/// Why the host cannot reach Argus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Problem {
    NotRunning,
    /// Something else listens under the name of Argus.
    Untrusted,
    /// Argus does not answer this host, most likely because it is another copy of Argus.
    /// The host ends then: the browser starts whichever file is registered by now.
    Refused(String),
    Failed(String),
}

/// Whether a browser started this program as the host of the extension. Chromium
/// passes the extension's origin, Firefox the manifest and the extension's id.
pub fn is_host_call(args: &[String]) -> bool {
    args.iter()
        .any(|arg| arg.starts_with("chrome-extension://") || arg == FIREFOX_ID)
}

/// Reads one message in the framing of native messaging. `None` once the browser
/// has closed the connection.
pub fn read_message(input: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut length = [0; 4];
    match input.read_exact(&mut length) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let length = u32::from_ne_bytes(length);
    if length > MAX_MESSAGE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the message is too long",
        ));
    }
    let mut message = vec![0; length as usize];
    input.read_exact(&mut message)?;
    Ok(Some(message))
}

pub fn write_message(output: &mut impl Write, message: &ToExtension) -> io::Result<()> {
    let json = serde_json::to_vec(message).map_err(io::Error::other)?;
    let length = u32::try_from(json.len()).map_err(io::Error::other)?;
    output.write_all(&length.to_ne_bytes())?;
    output.write_all(&json)?;
    output.flush()
}

/// A connection to the pipe of the running Argus.
pub trait Duplex: Read + Write + Send {}
impl<T: Read + Write + Send> Duplex for T {}

/// What the host needs of the system.
pub trait HostSystem: Send + Sync + 'static {
    fn connect(&self) -> Result<Box<dyn Duplex>, Problem>;
    fn open_argus(&self);
    /// Ends the host, although the browser has not closed the connection.
    fn leave(&self);
}

/// The host: forwards messages until the browser closes the connection, or until Argus
/// refuses to answer it.
pub fn run_host<W: Write + Send + 'static>(
    mut input: impl Read,
    output: W,
    system: Arc<dyn HostSystem>,
) -> io::Result<()> {
    let output = Arc::new(Mutex::new(output));
    let done = Arc::new(AtomicBool::new(false));
    {
        let (output, system, done) = (output.clone(), system.clone(), done.clone());
        std::thread::spawn(move || watch(&*system, &output, &done));
    }
    let result = (|| {
        while let Some(message) = read_message(&mut input)? {
            let Ok(message) = serde_json::from_slice::<FromExtension>(&message) else {
                continue;
            };
            match message {
                // On a thread of its own, since the user may take long to answer.
                FromExtension::ChangeSite { id, change } => {
                    let (output, system) = (output.clone(), system.clone());
                    std::thread::spawn(move || {
                        let request = PipeRequest::ChangeSite(change);
                        let error = ask(&*system, &request, &mut || {
                            let _ = send(&output, &ToExtension::Asking { id });
                        })
                        .err();
                        let _ = send(&output, &ToExtension::Reply { id, error });
                    });
                }
                FromExtension::OffHere { domain, browser } => {
                    let request = PipeRequest::OffHere { domain, browser };
                    let _ = ask(&*system, &request, &mut || {});
                }
                FromExtension::OpenArgus => system.open_argus(),
            }
        }
        Ok(())
    })();
    done.store(true, Ordering::Relaxed);
    result
}

fn send<W: Write>(output: &Mutex<W>, message: &ToExtension) -> io::Result<()> {
    let mut output = output.lock().unwrap_or_else(PoisonError::into_inner);
    write_message(&mut *output, message)
}

/// One request, one answer. Calls `asking` if Argus asks the user before it answers.
fn ask(
    system: &dyn HostSystem,
    request: &PipeRequest,
    asking: &mut dyn FnMut(),
) -> Result<(), String> {
    let mut pipe = system.connect().map_err(|problem| match problem {
        Problem::NotRunning => t!("Argus is not running").to_owned(),
        Problem::Untrusted => t!("the program answering in the name of Argus is not Argus").into(),
        Problem::Refused(text) | Problem::Failed(text) => text,
    })?;
    // Refused, the pipe takes nothing any more, but the reason can still be read.
    let _ = pipe.write_all(line_of(request).as_bytes());
    for line in BufReader::new(pipe).lines() {
        let line = line.map_err(|e| e.to_string())?;
        let Ok(reply) = serde_json::from_str::<PipeReply>(&line) else {
            break;
        };
        if !reply.asking {
            return reply.error.map_or(Ok(()), Err);
        }
        asking();
    }
    Err(t!("Argus closed the connection before it answered").into())
}

/// Passes every change of the state on, and says when Argus cannot be reached.
fn watch<W: Write>(system: &dyn HostSystem, output: &Mutex<W>, done: &AtomicBool) {
    let mut last = None;
    let mut tell = |message: ToExtension| {
        if last.as_ref() == Some(&message) {
            return true;
        }
        let sent = send(output, &message).is_ok();
        last = Some(message);
        sent
    };
    // At least one attempt, also if the browser has already gone again.
    loop {
        let problem = match system.connect() {
            Ok(mut pipe) => {
                // Refused, the pipe takes nothing any more, but the reason can still
                // be read.
                let _ = pipe.write_all(line_of(&PipeRequest::Watch).as_bytes());
                // Argus has quit or is being updated, unless it says otherwise.
                let mut problem = Problem::NotRunning;
                for line in BufReader::new(pipe).lines() {
                    let Ok(line) = line else { break };
                    if let Ok(PipeReply {
                        error: Some(text), ..
                    }) = serde_json::from_str(&line)
                    {
                        problem = Problem::Refused(text);
                        break;
                    }
                    let Ok(snapshot) = serde_json::from_str::<Snapshot>(&line) else {
                        continue;
                    };
                    let state = ToExtension::State {
                        connected: true,
                        agent: Some(Box::new(snapshot)),
                        problem: None,
                    };
                    if !tell(state) {
                        return;
                    }
                }
                problem
            }
            Err(problem) => problem,
        };
        let refused = matches!(problem, Problem::Refused(_));
        let state = ToExtension::State {
            connected: false,
            agent: None,
            problem: Some(problem),
        };
        if refused {
            tell(state);
            system.leave();
            return;
        }
        if !tell(state) || done.load(Ordering::Relaxed) {
            return;
        }
        std::thread::sleep(RETRY);
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::sync::mpsc;

    use super::*;
    use crate::backend::TunnelInterface;
    use crate::config::Config;
    use crate::geo_sync::ExitLocation;

    fn config() -> Config {
        Config::parse(
            r#"
            [tunnel]
            interface = "wg0"
            [[app]]
            name = "App"
            path = 'C:\App\app.exe'
            exit_rule = "ips"
            allowed_ips = [{ ip = "198.51.100.24", country = "DE" }]
            [[site]]
            domain = "github.com"
            allowed_ips = [{ ip = "203.0.113.7", country = "NL" }]
            [[site]]
            domain = "app.slack.com"
            subdomains = false
            allowed_ips = [{ ip = "198.51.100.24" }]
            allowed_countries = ["FR"]
            "#,
        )
        .unwrap()
    }

    fn protected() -> AgentState {
        AgentState {
            status: Status::Protected,
            path: Some(SecurePath::Tunnel(TunnelInterface {
                name: "wg0".into(),
                id: 7,
            })),
            exit: Some(ExitLocation {
                ip: "203.0.113.7".parse().unwrap(),
                country: "NL".into(),
                timezone: Some("Europe/Amsterdam".into()),
            }),
            ..AgentState::stopped()
        }
    }

    fn told(state: &AgentState, config: Option<&Config>) -> Snapshot {
        snapshot(state, config, &[], |_| None)
    }

    #[test]
    fn the_snapshot_names_the_exit_and_the_sites() {
        let snapshot = told(&protected(), Some(&config()));
        assert_eq!(snapshot.status, StatusCode::Protected);
        assert!(snapshot.exit_known);
        assert_eq!(snapshot.route, Some(Route::Tunnel { name: "wg0".into() }));
        let domains: Vec<_> = snapshot.sites.iter().map(|s| s.domain.as_str()).collect();
        assert_eq!(domains, ["github.com", "app.slack.com"]);
        assert!(!snapshot.sites[1].subdomains);
        assert!(snapshot.settings_read && snapshot.exit_known);
        let unread = told(&protected(), None);
        assert!(!unread.settings_read && !unread.exit_known);
        assert_eq!(snapshot.sites[1].countries, ["FR"]);
        let exits: Vec<_> = snapshot
            .exits
            .iter()
            .map(|e| (e.ip.to_string(), e.country.clone()))
            .collect();
        assert_eq!(
            exits,
            [
                ("203.0.113.7".to_owned(), Some("NL".to_owned())),
                ("198.51.100.24".to_owned(), Some("DE".to_owned())),
            ]
        );
    }

    #[test]
    fn an_exit_counts_only_while_it_is_in_use() {
        for status in [
            Status::Paused,
            Status::Checking,
            Status::PathDown("gone".into()),
            Status::Stopped,
        ] {
            let state = AgentState {
                status,
                ..protected()
            };
            assert!(
                !told(&state, Some(&config())).exit_known,
                "{:?}",
                state.status
            );
        }
        let locked = AgentState {
            status: Status::Locked,
            ..protected()
        };
        assert!(told(&locked, Some(&config())).exit_known);
    }

    #[test]
    fn a_new_rule_needs_a_domain_and_an_exit() {
        let exit = Exit {
            ip: "203.0.113.7".parse().unwrap(),
            country: Some("NL".into()),
            seen: None,
            app: false,
        };
        let site = NewSite {
            domain: "https://App.Slack.com/client".into(),
            subdomains: true,
            exits: vec![exit.clone(), exit.clone()],
            countries: Vec::new(),
        };
        let rule = site.to_rule().unwrap();
        assert_eq!(rule.domain, "app.slack.com");
        assert_eq!(rule.allowed_ips.len(), 1);
        let none = NewSite {
            exits: Vec::new(),
            ..site.clone()
        };
        assert!(none.to_rule().is_err());
        let country = |code: &str| NewSite {
            countries: vec![code.into(), code.into()],
            ..none.clone()
        };
        assert_eq!(country("DE").to_rule().unwrap().allowed_countries, ["DE"]);
        assert!(country("XX").to_rule().is_err());
        // An extension that knows no countries does not send any.
        let older = r#"{"domain":"github.com","subdomains":true,"exits":[]}"#;
        let older: NewSite = serde_json::from_str(older).unwrap();
        assert!(older.to_rule().is_err());
        let bad = NewSite {
            domain: "not a site".into(),
            ..site
        };
        assert!(bad.to_rule().is_err());
    }

    #[test]
    fn earlier_exits_are_offered_with_the_time_they_were_in_use() {
        let exit = |ip: &str, seen| Exit {
            ip: ip.parse().unwrap(),
            country: None,
            seen,
            app: false,
        };
        // The current exit is in use now, whenever it was seen before.
        let seen = [
            exit("203.0.113.7", Some(5)),
            exit("198.51.100.24", Some(6)),
            exit("192.0.2.1", Some(7)),
        ];
        let country = |ip: IpAddr| (ip.to_string() == "192.0.2.1").then(|| "FR".to_owned());
        let now = AgentState {
            exit_checked: Some(UNIX_EPOCH + Duration::from_secs(1000)),
            ..protected()
        };
        let snapshot = snapshot(&now, Some(&config()), &seen, country);
        let exits: Vec<_> = snapshot
            .exits
            .iter()
            .map(|e| (e.ip.to_string(), e.country.as_deref(), e.seen, e.app))
            .collect();
        assert_eq!(
            exits,
            [
                ("203.0.113.7".to_owned(), Some("NL"), None, false),
                ("198.51.100.24".to_owned(), Some("DE"), Some(6), true),
                ("192.0.2.1".to_owned(), Some("FR"), Some(7), false),
            ]
        );
        assert_eq!(snapshot.exit_checked, Some(1000));
        // The settings do not say where the exit of app.slack.com is, an app's rule does.
        assert_eq!(snapshot.sites[1].exits[0].country.as_deref(), Some("DE"));
    }

    #[test]
    fn the_browser_is_the_first_ancestor_that_is_not_a_shell() {
        let chain = |list: &[&str]| list.iter().map(PathBuf::from).collect::<Vec<_>>();
        let chrome = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
        let cmd = r"C:\Windows\System32\CMD.EXE";
        let ancestors = chain(&[cmd, chrome, r"C:\Windows\explorer.exe"]);
        assert_eq!(browser_of(&ancestors), Some(&PathBuf::from(chrome)));
        let firefox = r"C:\Program Files\Mozilla Firefox\firefox.exe";
        assert_eq!(
            browser_of(&chain(&[firefox])),
            Some(&PathBuf::from(firefox))
        );
        assert_eq!(browser_of(&chain(&[cmd])), None);
    }

    #[test]
    fn the_extension_learns_the_language_of_argus() {
        use crate::lang::{Language, with};
        for language in Language::ALL {
            let snapshot = with(language, || told(&protected(), None));
            assert_eq!(snapshot.language, language.code());
        }
        let text = with(Language::Russian, || {
            serde_json::to_string(&told(&protected(), None))
        });
        assert!(text.unwrap().contains(r#""language":"ru""#));
    }

    #[test]
    fn whether_the_browser_is_protected_reaches_the_extension() {
        let mut snapshot = told(&protected(), None);
        assert!(snapshot.browser.is_none());
        snapshot.browser = Some(BrowserSeen {
            name: "chrome.exe".into(),
            protected: false,
        });
        let field = r#","browser":{"name":"chrome.exe","protected":false}"#;
        let text = serde_json::to_string(&snapshot).unwrap();
        assert!(text.contains(field), "{text}");
        // What an Argus without the field sends still reads.
        let older = text.replace(field, "");
        assert!(
            serde_json::from_str::<Snapshot>(&older)
                .unwrap()
                .browser
                .is_none()
        );
    }

    #[test]
    fn browsers_are_recognized_by_their_arguments() {
        let args = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(is_host_call(&args(&[
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/",
            "--parent-window=0"
        ])));
        assert!(is_host_call(&args(&[
            r"C:\ProgramData\argus\browser\firefox.json",
            FIREFOX_ID
        ])));
        assert!(!is_host_call(&args(&[])));
        assert!(!is_host_call(&args(&["--hidden", r"C:\argus\config.toml"])));
    }

    #[test]
    fn messages_keep_their_framing() {
        let mut buffer = Vec::new();
        let message = ToExtension::Reply {
            id: 3,
            error: Some("no".into()),
        };
        write_message(&mut buffer, &message).unwrap();
        let length = u32::from_ne_bytes(buffer[..4].try_into().unwrap()) as usize;
        assert_eq!(length, buffer.len() - 4);
        let mut input = Cursor::new(buffer);
        let read = read_message(&mut input).unwrap().unwrap();
        assert_eq!(
            String::from_utf8(read).unwrap(),
            r#"{"type":"reply","id":3,"error":"no"}"#
        );
        assert!(read_message(&mut input).unwrap().is_none());

        let mut too_long = Cursor::new((MAX_MESSAGE + 1).to_ne_bytes().to_vec());
        assert!(read_message(&mut too_long).is_err());
    }

    /// Answers a watch with one state, and every other request with success, after asking
    /// the user.
    struct Scripted {
        snapshot: Snapshot,
        requests: Mutex<mpsc::Sender<String>>,
    }

    struct Call {
        snapshot: Snapshot,
        reply: Cursor<Vec<u8>>,
        requests: mpsc::Sender<String>,
        written: Vec<u8>,
    }

    impl Read for Call {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.reply.read(buffer)
        }
    }

    impl Write for Call {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.written.extend_from_slice(buffer);
            if self.written.ends_with(b"\n") {
                let line = String::from_utf8_lossy(&self.written).into_owned();
                let reply = if line == "\"watch\"\n" {
                    line_of(&self.snapshot)
                } else {
                    let asking = PipeReply {
                        asking: true,
                        error: None,
                    };
                    line_of(&asking) + &line_of(&PipeReply::default())
                };
                self.reply = Cursor::new(reply.into_bytes());
                let _ = self.requests.send(line);
                self.written.clear();
            }
            Ok(buffer.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl HostSystem for Scripted {
        fn connect(&self) -> Result<Box<dyn Duplex>, Problem> {
            Ok(Box::new(Call {
                snapshot: self.snapshot.clone(),
                reply: Cursor::new(Vec::new()),
                requests: self.requests.lock().unwrap().clone(),
                written: Vec::new(),
            }))
        }
        fn open_argus(&self) {}
        fn leave(&self) {
            panic!("the host was not refused");
        }
    }

    /// Argus refuses the host and closes the pipe at once: writing fails, but what it
    /// said can be read, as with a real named pipe.
    struct Refusing(Mutex<mpsc::Sender<()>>);

    struct Closed(Cursor<Vec<u8>>);

    impl Read for Closed {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.0.read(buffer)
        }
    }

    impl Write for Closed {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl HostSystem for Refusing {
        fn connect(&self) -> Result<Box<dyn Duplex>, Problem> {
            let refusal = PipeReply {
                error: Some("another copy".into()),
                asking: false,
            };
            Ok(Box::new(Closed(Cursor::new(
                line_of(&refusal).into_bytes(),
            ))))
        }
        fn open_argus(&self) {}
        fn leave(&self) {
            let _ = self.0.lock().unwrap().send(());
        }
    }

    #[test]
    fn a_refused_host_says_why_and_ends() {
        let (left, leaves) = mpsc::channel();
        let system = Arc::new(Refusing(Mutex::new(left)));
        assert_eq!(
            ask(&*system, &PipeRequest::Watch, &mut || {}),
            Err("another copy".to_owned())
        );
        let output = Mutex::new(Vec::new());
        // Returns instead of trying again, although the browser is still there.
        watch(&*system, &output, &AtomicBool::new(false));
        assert_eq!(leaves.try_iter().count(), 1);
        let mut output = Cursor::new(output.into_inner().unwrap());
        let message = read_message(&mut output).unwrap().unwrap();
        assert_eq!(
            String::from_utf8(message).unwrap(),
            r#"{"type":"state","connected":false,"agent":null,"problem":{"refused":"another copy"}}"#
        );
        assert!(read_message(&mut output).unwrap().is_none());
    }

    #[test]
    fn the_host_passes_state_and_requests_on() {
        let (requests, asked) = mpsc::channel();
        let system = Arc::new(Scripted {
            snapshot: told(&protected(), Some(&config())),
            requests: Mutex::new(requests),
        });
        let add = r#"{"type":"change_site","id":9,"change":{"old":null,"new":{"domain":"figma.com","subdomains":true,"exits":[{"ip":"198.51.100.24","country":"DE"}]}}}"#;
        let mut input = (add.len() as u32).to_ne_bytes().to_vec();
        input.extend_from_slice(add.as_bytes());

        let output = Output::default();
        run_host(Cursor::new(input), output.clone(), system).unwrap();
        let reply = r#"{"type":"reply","id":9,"error":null}"#.to_owned();
        let messages = output.wait_for(|messages| {
            messages.contains(&reply) && messages.iter().any(|m| m.contains(r#""connected":true"#))
        });
        assert!(messages.iter().any(|m| m.contains(r#""exit_known":true"#)));
        let asking = r#"{"type":"asking","id":9}"#;
        let place = |wanted: &str| messages.iter().position(|m| m == wanted);
        assert!(place(asking).unwrap() < place(&reply).unwrap());

        let asked: Vec<String> = asked.try_iter().collect();
        assert!(asked.contains(&"\"watch\"\n".to_owned()));
        assert!(
            asked.iter().any(|line| line
                .starts_with(r#"{"change_site":{"old":null,"new":{"domain":"figma.com""#)),
            "{asked:?}"
        );
    }

    #[derive(Clone, Default)]
    struct Output(Arc<Mutex<Vec<u8>>>);

    impl Output {
        /// The watch writes on a thread of its own.
        fn wait_for(&self, done: impl Fn(&[String]) -> bool) -> Vec<String> {
            for _ in 0..100 {
                let bytes = self.0.lock().unwrap().clone();
                let mut input = Cursor::new(bytes);
                let mut messages = Vec::new();
                while let Some(message) = read_message(&mut input).unwrap() {
                    messages.push(String::from_utf8(message).unwrap());
                }
                if done(&messages) {
                    return messages;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            panic!("the host did not write what was expected");
        }
    }

    impl Write for Output {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buffer);
            Ok(buffer.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
}
