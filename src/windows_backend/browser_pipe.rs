//! How the browser extension reaches Argus. See [`crate::browser`].
//!
//! The running Argus listens on a named pipe. A browser starts Argus.exe as the
//! extension's host; that copy asks the pipe and passes the answers on. Only Argus.exe
//! itself, run by the user of the desktop, gets an answer.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant};

use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
use windows_sys::Win32::System::Threading::{
    CREATE_BREAKAWAY_FROM_JOB, PROCESS_QUERY_LIMITED_INFORMATION,
};

use super::browser_host;
use super::pipe::{Connect, connect};
use super::process::{
    ancestor_images, desktop_user_sid, open_process, process_image, process_user,
};
use super::setup::is_argus;
use crate::backend::BackendError;
use crate::browser::host::Told;
use crate::browser::{
    self, BrowserSeen, Desk, Duplex, HostSystem, PipeReply, PipeRequest, Problem, Snapshot, line_of,
};
use crate::config::same_image;
use crate::lang::{self, Language};

const PIPE: &str = r"\\.\pipe\argus-browser";
/// A request is one short line.
const MAX_REQUEST: u64 = 64 * 1024;
/// How often a watch looks for changes.
const LOOK: Duration = Duration::from_millis(300);
/// An unchanged state is sent again so often, so that a gone host is noticed.
const AGAIN: Duration = Duration::from_secs(10);

/// Where requests go.
static DESK: Mutex<Option<Arc<dyn Desk>>> = Mutex::new(None);
static SERVER: Once = Once::new();
/// Refusals that are in the journal.
static TOLD: Told = Told::new();

/// Answers the browser extension from now on. The first call starts listening, and makes
/// the browsers start this very file as the host.
pub fn serve(desk: Arc<dyn Desk>) {
    *super::lock(&DESK) = Some(desk);
    SERVER.call_once(|| {
        browser_host::register_at_start();
        std::thread::spawn(|| {
            if let Err(error) = super::pipe::listen(PIPE, answer) {
                log::error!(
                    "{}",
                    tf!("the browser extension cannot reach Argus: {error}", error)
                );
            }
        });
    });
}

fn answer(pipe: OwnedHandle) {
    let pipe = File::from(pipe);
    let write = |reply: PipeReply| {
        let _ = (&pipe).write_all(line_of(&reply).as_bytes());
    };
    let reply = |error: Option<String>| {
        write(PipeReply {
            error,
            asking: false,
        });
    };
    let browser = match check_client(&pipe) {
        Ok(browser) => browser,
        Err(refusal) => {
            // Before the answer, so that the browser finds the right file next time.
            let text = refusal.explain(browser_host::register);
            if TOLD.is_new(&text) {
                log::warn!("{text}");
            }
            reply(Some(refusal.reason()));
            return;
        }
    };
    let Some(desk) = super::lock(&DESK).clone() else {
        return;
    };
    let mut line = String::new();
    if BufReader::new((&pipe).take(MAX_REQUEST))
        .read_line(&mut line)
        .is_err()
    {
        return;
    }
    match serde_json::from_str::<PipeRequest>(&line) {
        Ok(PipeRequest::Watch) => {
            if let Some(browser) = &browser {
                desk.listening(browser, true);
            }
            watch(&*desk, &pipe, browser.as_ref());
            if let Some(browser) = &browser {
                desk.listening(browser, false);
            }
        }
        Ok(PipeRequest::ChangeSite(change)) => {
            let mut asking = || {
                write(PipeReply {
                    error: None,
                    asking: true,
                });
            };
            let result = desk.change_site(change, browser.as_deref(), &mut asking);
            reply(result.err());
        }
        Ok(PipeRequest::OffHere { domain, browser }) => {
            desk.off_here(&domain, &browser);
            reply(None);
        }
        Err(error) => reply(Some(error.to_string())),
    }
}

/// Sends every new state until the host goes, with whether `browser` is protected.
fn watch(desk: &dyn Desk, mut pipe: &File, browser: Option<&PathBuf>) {
    let mut last: Option<Snapshot> = None;
    let mut sent = Instant::now();
    loop {
        if let Some(mut snapshot) = desk.snapshot() {
            snapshot.browser = browser.map(|image| BrowserSeen {
                name: image
                    .file_name()
                    .map_or_else(String::new, |name| name.to_string_lossy().into_owned()),
                protected: desk.protects(image),
            });
            if last.as_ref() == Some(&snapshot) && sent.elapsed() <= AGAIN {
                std::thread::sleep(LOOK);
                continue;
            }
            if pipe.write_all(line_of(&snapshot).as_bytes()).is_err() {
                return;
            }
            last = Some(snapshot);
            sent = Instant::now();
        }
        std::thread::sleep(LOOK);
    }
}

/// Why a client of the pipe gets no answer.
enum Refusal {
    /// The browser started an Argus that is not the running one, for example because it
    /// was registered before Argus was installed.
    OtherCopy(PathBuf),
    Other(String),
}

impl Refusal {
    /// For the host, which passes it on to the extension.
    fn reason(&self) -> String {
        match self {
            Self::OtherCopy(image) => tf!("{} is not the running Argus", image.display()),
            Self::Other(text) => text.clone(),
        }
    }

    /// For the journal. `register` corrects what the browsers start.
    fn explain(&self, register: impl FnOnce() -> Result<bool, BackendError>) -> String {
        match self {
            Self::OtherCopy(image) => match register() {
                Ok(_) => tf!(
                    "the browser started another copy of Argus for its extension, so the extension got no answer: {}. The browsers are now registered to start this Argus. If the extension does not connect by itself, reload it or restart the browser",
                    image.display()
                ),
                Err(error) => {
                    let image = image.display();
                    tf!(
                        "the browser started another copy of Argus for its extension, so the extension got no answer: {image}. Argus could not register itself with the browsers instead: {error}",
                        image,
                        error
                    )
                }
            },
            Self::Other(text) => tf!(
                "a program asked for the state of Argus in the name of the browser extension and was refused: {text}",
                text
            ),
        }
    }
}

impl From<String> for Refusal {
    fn from(text: String) -> Self {
        Self::Other(text)
    }
}

/// The host is Argus.exe itself, run by the user of the desktop. Returns the browser
/// that started it, if it can be found.
fn check_client(pipe: &File) -> Result<Option<PathBuf>, Refusal> {
    let mut pid = 0;
    // SAFETY: a connected pipe and a valid out pointer.
    if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &raw mut pid) } == 0 {
        return Err(std::io::Error::last_os_error().to_string().into());
    }
    let client = open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| tf!("process {pid} is gone", pid))?;
    let image = process_image(&client).map_err(|e| e.to_string())?;
    let own = std::env::current_exe().map_err(|e| e.to_string())?;
    if !same_image(&image, &own) {
        return Err(if is_argus(&image) {
            Refusal::OtherCopy(image)
        } else {
            tf!("{} is not Argus", image.display()).into()
        });
    }
    let user = process_user(&client).map_err(|e| e.to_string())?;
    if desktop_user_sid().is_ok_and(|desktop| desktop != user) {
        return Err(Refusal::Other(
            t!("the browser runs as another user").into(),
        ));
    }
    // Chromium: browser, cmd.exe, host. Firefox: browser, host.
    let ancestors = ancestor_images(pid, 3);
    Ok(browser::browser_of(&ancestors).cloned())
}

/// If a browser started this program as the host of the extension, passes messages
/// until the browser closes the connection, then exits. Otherwise returns.
pub fn run_if_browser_host() {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    if !browser::is_host_call(&args) {
        return;
    }
    lang::choose(Language::of_system());
    let result = browser::run_host(std::io::stdin(), std::io::stdout(), Arc::new(System));
    std::process::exit(i32::from(result.is_err()));
}

struct System;

impl HostSystem for System {
    fn connect(&self) -> Result<Box<dyn Duplex>, Problem> {
        match connect(PIPE) {
            Ok(pipe) => Ok(Box::new(File::from(pipe))),
            Err(Connect::NotRunning) => Err(Problem::NotRunning),
            Err(Connect::Untrusted) => Err(Problem::Untrusted),
            Err(Connect::Failed(error)) => Err(Problem::Failed(error.to_string())),
        }
    }

    /// A second Argus only shows the window of the first, or starts protecting.
    fn open_argus(&self) {
        let Ok(program) = std::env::current_exe() else {
            return;
        };
        // Browsers may end their hosts together with everything those started.
        let started = std::process::Command::new(&program)
            .creation_flags(CREATE_BREAKAWAY_FROM_JOB)
            .spawn();
        if started.is_err() {
            let _ = std::process::Command::new(&program).spawn();
        }
    }

    /// The main thread waits for the browser, which would keep this process for good.
    fn leave(&self) {
        std::process::exit(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_journal_names_the_other_copy_and_what_became_of_the_registration() {
        let copy = Refusal::OtherCopy(r"C:\Downloads\Argus.exe".into());
        let corrected = copy.explain(|| Ok(true));
        // Also if the start of Argus has corrected it before.
        assert_eq!(corrected, copy.explain(|| Ok(false)));
        assert!(corrected.contains(r"C:\Downloads\Argus.exe"));
        assert!(corrected.contains("now registered"));
        let failed = copy.explain(|| Err(BackendError::InvalidArgument("no access".into())));
        assert!(failed.contains("no access") && !failed.contains("now registered"));
        // Nothing is registered for a program that is no Argus.
        let other = Refusal::Other("other.exe".into());
        assert!(other.explain(|| unreachable!()).contains("other.exe"));
    }
}
