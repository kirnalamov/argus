//! What the browser extension learns from the dashboard, and what it asks of it.
//!
//! The pipe of [`crate::windows_backend::serve_browsers`] answers on threads of its
//! own. The state is published here on every turn of the dashboard; a new rule is
//! handed to the dashboard, which saves it like any other change of the settings.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use crate::browser::{Desk, NewSite, Snapshot, snapshot};
use crate::config::{Config, same_image};
use crate::supervisor::AgentState;

/// How long the extension waits for a rule to be saved.
const PATIENCE: Duration = Duration::from_secs(10);

/// A request that only the dashboard can carry out.
pub enum Ask {
    AddSite(NewSite, Sender<Result<(), String>>),
}

pub struct Browsers {
    shared: Arc<Shared>,
    asks: Receiver<Ask>,
}

struct Shared {
    snapshot: RwLock<Option<Snapshot>>,
    /// Every executable of the protected apps.
    protected: RwLock<Vec<PathBuf>>,
    asks: Mutex<Sender<Ask>>,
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
            wake: Box::new(wake),
        });
        Self { shared, asks }
    }

    /// Starts answering the extension.
    pub fn serve(&self) {
        #[cfg(windows)]
        crate::windows_backend::serve_browsers(self.shared.clone());
    }

    pub fn publish(&self, state: &AgentState, config: Option<&Config>) {
        let new = snapshot(state, config);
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

    fn add_site(&self, site: NewSite) -> Result<(), String> {
        let (reply, replied) = mpsc::channel();
        let sent = self
            .asks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .send(Ask::AddSite(site, reply));
        if sent.is_err() {
            return Err(t!("the window of Argus has closed").into());
        }
        (self.wake)();
        replied
            .recv_timeout(PATIENCE)
            .unwrap_or_else(|_| Err(t!("Argus did not answer in time").into()))
    }

    fn protects(&self, image: &Path) -> bool {
        self.protected
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|known| same_image(known, image))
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
    use crate::browser::Exit;

    #[test]
    fn a_rule_reaches_the_dashboard_and_the_answer_comes_back() {
        let browsers = Browsers::new(|| {});
        let desk = browsers.shared.clone();
        let asking = std::thread::spawn(move || {
            desk.add_site(NewSite {
                domain: "github.com".into(),
                subdomains: true,
                exits: vec![Exit {
                    ip: "203.0.113.7".parse().unwrap(),
                    country: None,
                }],
            })
        });
        let ask = loop {
            if let Some(ask) = browsers.asks().pop() {
                break ask;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let Ask::AddSite(site, reply) = ask;
        assert_eq!(site.domain, "github.com");
        reply.send(Err("no".into())).unwrap();
        assert_eq!(asking.join().unwrap(), Err("no".into()));
    }

    #[test]
    fn a_browser_counts_as_protected_if_an_app_covers_it() {
        let browsers = Browsers::new(|| {});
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
        browsers.publish(&AgentState::stopped(), Some(&config));
        let desk = &browsers.shared;
        assert!(desk.protects(Path::new(r"c:\program files\mozilla firefox\FIREFOX.EXE")));
        assert!(!desk.protects(Path::new(
            r"C:\Program Files\Google\Chrome\Application\chrome.exe"
        )));
        browsers.publish(&AgentState::stopped(), None);
        assert!(!desk.protects(Path::new(r"C:\Program Files\Mozilla Firefox\firefox.exe")));
    }

    #[test]
    fn nothing_is_told_before_the_first_turn() {
        let browsers = Browsers::new(|| {});
        assert!(browsers.shared.snapshot().is_none());
        browsers.publish(&AgentState::stopped(), None);
        assert!(browsers.shared.snapshot().is_some());
    }
}
