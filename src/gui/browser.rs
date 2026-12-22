//! What the browser extension learns from the dashboard, and what it asks of it.
//!
//! The pipe of [`crate::windows_backend::serve_browsers`] answers on threads of its
//! own. The state is published here on every turn of the dashboard; a change of the
//! rules is handed to the dashboard, which saves it like any other change of the
//! settings, and first asks the user if it opens anything.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime};

use crate::browser::{Desk, Exit, Plan, SiteChange, Snapshot, snapshot, unix_seconds};
use crate::config::{Config, same_image};
use crate::supervisor::AgentState;

/// How long the extension waits for a rule to be saved, or for the user to be asked.
const PATIENCE: Duration = Duration::from_secs(10);
/// How long the user has to answer. Then the answer is no.
pub const TIME_TO_ANSWER: Duration = Duration::from_secs(120);
/// How long no further question is asked after the first refusal. Every further one in
/// a row doubles it.
const QUIET: Duration = Duration::from_secs(5);
const LONGEST_QUIET: Duration = Duration::from_secs(600);
/// So many earlier exits are remembered.
const MAX_SEEN: usize = 8;

/// A change of the rules that only the dashboard can carry out.
pub struct Ask {
    pub change: SiteChange,
    /// The program that asks, if it is known.
    pub browser: Option<PathBuf>,
    pub answers: Sender<Answer>,
}

pub enum Answer {
    /// The user is asked. Another answer follows.
    Asking,
    Done(Result<(), String>),
}

/// A change that waits for the word of the user.
pub struct Question {
    pub plan: Plan,
    /// The rules it was made for: the answer counts only while they are the same.
    pub before: Vec<crate::config::SiteRule>,
    pub browser: Option<PathBuf>,
    pub asked: Instant,
    pub answers: Sender<Answer>,
}

/// Keeps a program that asks again and again from wearing the user out.
#[derive(Debug, Default)]
pub struct Refusals {
    in_a_row: u32,
    last: Option<Instant>,
}

impl Refusals {
    pub fn add(&mut self) {
        self.in_a_row += 1;
        self.last = Some(Instant::now());
    }

    pub fn forget(&mut self) {
        *self = Self::default();
    }

    /// How long no question may be asked yet.
    pub fn quiet_for(&self) -> Option<Duration> {
        let factor = 1 << self.in_a_row.saturating_sub(1).min(10);
        let quiet = (QUIET * factor).min(LONGEST_QUIET);
        let left = quiet.checked_sub(self.last?.elapsed())?;
        (!left.is_zero()).then_some(left)
    }
}

pub struct Browsers {
    shared: Arc<Shared>,
    asks: Receiver<Ask>,
    /// The exit in use, and those before it with the time of their last use.
    current: Option<Exit>,
    seen: Vec<Exit>,
    /// Countries looked up for addresses. `None` where Argus does not know it.
    countries: Mutex<HashMap<IpAddr, Option<String>>>,
}

struct Shared {
    snapshot: RwLock<Option<Snapshot>>,
    /// Every executable of the protected apps.
    protected: RwLock<Vec<PathBuf>>,
    asks: Mutex<Sender<Ask>>,
    /// The browsers whose extension listens now, once for every connection.
    listening: Mutex<Vec<PathBuf>>,
    wake: Box<dyn Fn() + Send + Sync>,
}

impl Browsers {
    /// `wake` makes the dashboard take a turn, also while its window is hidden.
    pub fn new(wake: impl Fn() + Send + Sync + 'static) -> Self {
        let (send, asks) = mpsc::channel();
        let shared = Arc::new(Shared {
            snapshot: RwLock::new(None),
            protected: RwLock::new(Vec::new()),
            asks: Mutex::new(send),
            listening: Mutex::default(),
            wake: Box::new(wake),
        });
        Self {
            shared,
            asks,
            current: None,
            seen: Vec::new(),
            countries: Mutex::default(),
        }
    }

    /// Starts answering the extension.
    pub fn serve(&self) {
        #[cfg(windows)]
        crate::windows_backend::serve_browsers(self.shared.clone());
    }

    /// `country` is asked once for every address whose country the settings do not say.
    pub fn publish(
        &mut self,
        state: &AgentState,
        config: Option<&Config>,
        country: impl Fn(IpAddr) -> Option<String>,
    ) {
        self.remember_exit(state);
        let new = snapshot(state, config, &self.seen, |ip| {
            let mut countries = self
                .countries
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            countries.entry(ip).or_insert_with(|| country(ip)).clone()
        });
        let mut current = self
            .shared
            .snapshot
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if current.as_ref() != Some(&new) {
            *current = Some(new);
        }
        drop(current);
        let images: Vec<PathBuf> = config.map_or_else(Vec::new, |c| c.images().cloned().collect());
        let mut protected = self
            .shared
            .protected
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if *protected != images {
            *protected = images;
        }
    }

    /// Notes when an exit goes out of use.
    fn remember_exit(&mut self, state: &AgentState) {
        let now = state.exit.as_ref().map(|exit| Exit {
            ip: exit.ip,
            country: Some(exit.country.clone()),
            seen: None,
            app: false,
        });
        if now == self.current {
            return;
        }
        if let Some(mut old) = std::mem::replace(&mut self.current, now) {
            self.seen.retain(|exit| exit.ip != old.ip);
            old.seen = unix_seconds(SystemTime::now());
            self.seen.insert(0, old);
            self.seen.truncate(MAX_SEEN);
        }
    }

    /// Where Argus itself has found an exit to be, now or since it started.
    pub fn checked_country(&self, ip: IpAddr) -> Option<String> {
        let mut checked = self.current.iter().chain(&self.seen);
        checked.find(|exit| exit.ip == ip)?.country.clone()
    }

    /// The browsers whose extension listens now.
    pub fn connected(&self) -> Vec<PathBuf> {
        self.shared
            .listening
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// For the preview, which has no link to any browser.
    pub fn preview_connected(&self, browser: PathBuf) {
        self.shared.listening(&browser, true);
    }

    pub fn asks(&self) -> Vec<Ask> {
        self.asks.try_iter().collect()
    }
}

impl Desk for Shared {
    fn snapshot(&self) -> Option<Snapshot> {
        self.snapshot
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn change_site(
        &self,
        change: SiteChange,
        browser: Option<&Path>,
        asking: &mut dyn FnMut(),
    ) -> Result<(), String> {
        let (answers, answered) = mpsc::channel();
        let ask = Ask {
            change,
            browser: browser.map(Into::into),
            answers,
        };
        let sent = self
            .asks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .send(ask);
        if sent.is_err() {
            return Err(t!("the window of Argus has closed").into());
        }
        (self.wake)();
        let mut patience = PATIENCE;
        loop {
            match answered.recv_timeout(patience) {
                Ok(Answer::Done(result)) => return result,
                Ok(Answer::Asking) => {
                    asking();
                    patience = TIME_TO_ANSWER + PATIENCE;
                }
                Err(_) => return Err(t!("Argus did not answer in time").into()),
            }
        }
    }

    fn protects(&self, image: &Path) -> bool {
        self.protected
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|known| same_image(known, image))
    }

    fn listening(&self, browser: &Path, there: bool) {
        let mut listening = self
            .listening
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if there {
            listening.push(browser.to_owned());
        } else if let Some(index) = listening.iter().position(|b| same_image(b, browser)) {
            listening.remove(index);
        }
        drop(listening);
        (self.wake)();
    }

    fn off_here(&self, domain: &str, browser: &str) {
        log::warn!(
            "{}",
            tf!(
                "{domain} is no longer checked in {browser}: it opens there at any exit",
                domain,
                browser
            )
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geo_sync::ExitLocation;

    fn publish(browsers: &mut Browsers, state: &AgentState, config: Option<&Config>) {
        browsers.publish(state, config, |_| None);
    }

    #[test]
    fn a_change_reaches_the_dashboard_and_the_answers_come_back() {
        let browsers = Browsers::new(|| {});
        let desk = browsers.shared.clone();
        let asking = std::thread::spawn(move || {
            let change = SiteChange {
                old: Some("github.com".into()),
                new: None,
            };
            let mut asked = 0;
            let browser = Path::new(r"C:\chrome.exe");
            let result = desk.change_site(change, Some(browser), &mut || asked += 1);
            (asked, result)
        });
        let ask = loop {
            if let Some(ask) = browsers.asks().pop() {
                break ask;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(ask.change.old.as_deref(), Some("github.com"));
        assert_eq!(ask.browser.as_deref(), Some(Path::new(r"C:\chrome.exe")));
        ask.answers.send(Answer::Asking).unwrap();
        ask.answers.send(Answer::Done(Err("no".into()))).unwrap();
        assert_eq!(asking.join().unwrap(), (1, Err("no".into())));
    }

    #[test]
    fn every_refusal_in_a_row_keeps_questions_away_for_longer() {
        let mut refusals = Refusals::default();
        assert!(refusals.quiet_for().is_none());
        refusals.add();
        let first = refusals.quiet_for().unwrap();
        assert!(first <= QUIET);
        refusals.add();
        assert!(refusals.quiet_for().unwrap() > first);
        for _ in 0..100 {
            refusals.add();
        }
        assert!(refusals.quiet_for().unwrap() <= LONGEST_QUIET);
        refusals.last = Instant::now().checked_sub(LONGEST_QUIET);
        assert!(refusals.quiet_for().is_none());
        refusals.forget();
        assert!(refusals.quiet_for().is_none());
    }

    #[test]
    fn an_exit_is_remembered_with_the_time_it_went_out_of_use() {
        let mut browsers = Browsers::new(|| {});
        let at = |ip: &str| AgentState {
            exit: Some(ExitLocation {
                ip: ip.parse().unwrap(),
                country: "NL".into(),
                timezone: None,
            }),
            ..AgentState::stopped()
        };
        publish(&mut browsers, &at("203.0.113.7"), None);
        publish(&mut browsers, &at("203.0.113.7"), None);
        assert!(browsers.seen.is_empty());
        publish(&mut browsers, &at("198.51.100.24"), None);
        publish(&mut browsers, &at("203.0.113.7"), None);
        publish(&mut browsers, &AgentState::stopped(), None);
        let seen: Vec<_> = browsers.seen.iter().map(|e| e.ip.to_string()).collect();
        assert_eq!(seen, ["203.0.113.7", "198.51.100.24"]);
        assert!(browsers.seen.iter().all(|exit| exit.seen.is_some()));
        let country = |ip: &str| browsers.checked_country(ip.parse().unwrap());
        assert_eq!(country("203.0.113.7").as_deref(), Some("NL"));
        assert_eq!(country("192.0.2.1"), None);
    }

    #[test]
    fn the_country_of_an_address_is_looked_up_once() {
        let mut browsers = Browsers::new(|| {});
        let config = Config::parse(
            "[tunnel]\ninterface = 'wg0'\n[[site]]\ndomain = 'github.com'\nallowed_ips = [{ ip = '203.0.113.7' }]\n",
        )
        .unwrap();
        let asked = std::cell::Cell::new(0);
        for _ in 0..3 {
            browsers.publish(&AgentState::stopped(), Some(&config), |_| {
                asked.set(asked.get() + 1);
                Some("NL".into())
            });
        }
        assert_eq!(asked.get(), 1);
        let snapshot = browsers.shared.snapshot().unwrap();
        assert_eq!(snapshot.sites[0].exits[0].country.as_deref(), Some("NL"));
    }

    #[test]
    fn a_browser_counts_as_protected_if_an_app_covers_it() {
        let mut browsers = Browsers::new(|| {});
        let config = Config::parse(
            r#"
            [tunnel]
            interface = "wg0"
            [[app]]
            name = "Firefox"
            path = 'C:\Program Files\Mozilla Firefox\firefox.exe'
            "#,
        )
        .unwrap();
        publish(&mut browsers, &AgentState::stopped(), Some(&config));
        let desk = browsers.shared.clone();
        assert!(desk.protects(Path::new(r"c:\program files\mozilla firefox\FIREFOX.EXE")));
        assert!(!desk.protects(Path::new(
            r"C:\Program Files\Google\Chrome\Application\chrome.exe"
        )));
        publish(&mut browsers, &AgentState::stopped(), None);
        assert!(!desk.protects(Path::new(r"C:\Program Files\Mozilla Firefox\firefox.exe")));
    }

    #[test]
    fn a_browser_is_connected_until_its_last_window_is_gone() {
        let browsers = Browsers::new(|| {});
        let chrome = Path::new(r"C:\chrome.exe");
        browsers.shared.listening(chrome, true);
        browsers.shared.listening(chrome, true);
        browsers.shared.listening(chrome, false);
        assert_eq!(browsers.connected(), [chrome]);
        browsers.shared.listening(chrome, false);
        assert!(browsers.connected().is_empty());
    }

    #[test]
    fn nothing_is_told_before_the_first_turn() {
        let mut browsers = Browsers::new(|| {});
        assert!(browsers.shared.snapshot().is_none());
        publish(&mut browsers, &AgentState::stopped(), None);
        assert!(browsers.shared.snapshot().is_some());
    }
}
