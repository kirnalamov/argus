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

use super::pipe::{Connect, connect};
use super::process::{
    ancestor_images, desktop_user_sid, open_process, process_image, process_user,
};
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

/// Answers the browser extension from now on. The first call starts listening.
pub fn serve(desk: Arc<dyn Desk>) {
    *super::lock(&DESK) = Some(desk);
    SERVER.call_once(|| {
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
    let reply = |error: Option<String>| {
        let _ = (&pipe).write_all(line_of(&PipeReply { error }).as_bytes());
    };
    let browser = match check_client(&pipe) {
        Ok(browser) => browser,
        Err(text) => {
            log::warn!(
                "{}",
                tf!(
                    "a program asked for the state of Argus in the name of the browser extension and was refused: {text}",
                    text
                )
            );
            reply(Some(text));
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
        Ok(PipeRequest::Watch) => watch(&*desk, &pipe, browser.as_ref()),
        Ok(PipeRequest::AddSite(site)) => reply(desk.add_site(site).err()),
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

/// The host is Argus.exe itself, run by the user of the desktop. Returns the browser
/// that started it, if it can be found.
fn check_client(pipe: &File) -> Result<Option<PathBuf>, String> {
    let mut pid = 0;
    // SAFETY: a connected pipe and a valid out pointer.
    if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &raw mut pid) } == 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let client = open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| tf!("process {pid} is gone", pid))?;
    let image = process_image(&client).map_err(|e| e.to_string())?;
    let own = std::env::current_exe().map_err(|e| e.to_string())?;
    if !same_image(&image, &own) {
        return Err(tf!("{} is not Argus", image.display()));
    }
    let user = process_user(&client).map_err(|e| e.to_string())?;
    if desktop_user_sid().is_ok_and(|desktop| desktop != user) {
        return Err(t!("the browser runs as another user").into());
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
}
