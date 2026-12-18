//! How a command typed in a terminal reaches Argus.
//!
//! Each command of a console program is a link to a copy of Argus itself (see
//! [`super::console`]). Started that way, Argus only asks the running one, over a
//! named pipe, to start the protected program: as a child of the command, in its
//! console, with its environment and its arguments. The command waits for the
//! program and passes on its exit code, so to the terminal nothing has changed.
//! Without a running Argus there is no program: the command says so and fails.

use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GetLastError, HANDLE,
    HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, LocalFree, SetHandleInformation, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    IsWellKnownSid, OWNER_SECURITY_INFORMATION, SECURITY_ATTRIBUTES, WinBuiltinAdministratorsSid,
    WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
    FILE_WRITE_DATA, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, READ_CONTROL, SECURITY_IDENTIFICATION,
    SECURITY_SQOS_PRESENT, SYNCHRONIZE,
};
use windows_sys::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetConsoleCtrlHandler,
};
use windows_sys::Win32::System::Environment::GetCommandLineW;
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    WaitNamedPipeW,
};
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, INFINITE, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    WaitForSingleObject,
};
use windows_sys::core::BOOL;

use super::console::is_command;
use super::process::{
    desktop_user_sid, is_elevated, open_process, process_created, process_image,
    process_is_elevated, process_user,
};
use super::wide;
use crate::backend::ConsoleLaunch;
use crate::lang::{self, Language};
use crate::supervisor::{ConsoleReply, ConsoleRequest, SupervisorHandle};

const PIPE: &str = r"\\.\pipe\argus-console";

/// A request must fit, environment included.
const MAX_REQUEST: u64 = 1 << 20;

/// What the command sends.
#[derive(Debug, Serialize, Deserialize)]
struct Request {
    raw_args: String,
    cwd: String,
    env: Vec<(String, String)>,
    stdio: [u64; 3],
}

/// What Argus answers, one line each.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Reply {
    Waiting(String),
    Started { handle: u64 },
    Failed(String),
}

// The server, in the running Argus.

/// Where requests go. Empty while no protection runs.
static TARGET: Mutex<Option<SupervisorHandle>> = Mutex::new(None);
static SERVER: Once = Once::new();

/// Passes the commands of console programs to `supervisor` from now on. The first
/// call starts listening.
pub fn serve(supervisor: SupervisorHandle) {
    *super::lock(&TARGET) = Some(supervisor);
    SERVER.call_once(|| {
        std::thread::spawn(|| {
            if let Err(error) = listen() {
                log::error!(
                    "{}",
                    tf!(
                        "commands typed in a terminal cannot reach Argus: {error}",
                        error
                    )
                );
            }
        });
    });
}

/// Commands fail until the next [`serve`].
pub fn stop_serving() {
    super::lock(&TARGET).take();
}

fn listen() -> std::io::Result<()> {
    let name = wide(PIPE);
    // Only administrators and the system may create it, any signed-in user may
    // read and write: not create further instances, which would take calls away.
    let rules = wide("O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x120083;;;IU)");
    let mut descriptor = null_mut();
    // SAFETY: a NUL-terminated string and a valid out pointer. The descriptor stays
    // allocated for as long as this server listens.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            rules.as_ptr(),
            SDDL_REVISION_1,
            &raw mut descriptor,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    // The first instance fails if somebody else already listens under this name.
    let mut first = FILE_FLAG_FIRST_PIPE_INSTANCE;
    loop {
        // SAFETY: valid name and attributes. The handle is owned from here on.
        let pipe = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | first,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                &raw const attributes,
            )
        };
        if pipe == INVALID_HANDLE_VALUE {
            let error = std::io::Error::last_os_error();
            // SAFETY: allocated by the conversion above.
            unsafe { LocalFree(descriptor) };
            return Err(error);
        }
        first = 0;
        // SAFETY: just created.
        let pipe = unsafe { OwnedHandle::from_raw_handle(pipe) };
        // SAFETY: a valid pipe; synchronous, so no OVERLAPPED.
        let connected = unsafe { ConnectNamedPipe(pipe.as_raw_handle(), null_mut()) } != 0
            || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
        if connected {
            std::thread::spawn(move || answer(pipe));
        }
    }
}

/// Serves one command until its program has started or it gave up.
fn answer(pipe: OwnedHandle) {
    let mut pipe = std::fs::File::from(pipe);
    let reply = |pipe: &mut std::fs::File, reply: &Reply| {
        let mut line = serde_json::to_string(reply).unwrap_or_default();
        line.push('\n');
        pipe.write_all(line.as_bytes())
    };
    match take_request(&pipe) {
        Ok((request, client)) => {
            let Some(supervisor) = super::lock(&TARGET).clone() else {
                let text =
                    t!("Argus is not protecting right now. Turn the protection on and try again");
                let _ = reply(&mut pipe, &Reply::Failed(text.into()));
                return;
            };
            let (send, replies) = mpsc::channel();
            let cancelled = Arc::new(AtomicBool::new(false));
            let started = supervisor.launch_console(ConsoleRequest {
                command: request.0,
                launch: request.1,
                reply: send,
                cancelled: cancelled.clone(),
            });
            if !started {
                let text =
                    t!("Argus is not protecting right now. Turn the protection on and try again");
                let _ = reply(&mut pipe, &Reply::Failed(text.into()));
                return;
            }
            loop {
                let answer = match replies.recv_timeout(Duration::from_millis(300)) {
                    Ok(ConsoleReply::Waiting(reason)) => Reply::Waiting(reason),
                    Ok(ConsoleReply::Started { handle, .. }) => Reply::Started {
                        handle: handle.unwrap_or_default(),
                    },
                    Ok(ConsoleReply::Failed(text)) => Reply::Failed(text),
                    Err(RecvTimeoutError::Timeout) => {
                        // SAFETY: a valid process handle with SYNCHRONIZE access.
                        if unsafe { WaitForSingleObject(client.as_raw_handle(), 0) }
                            == WAIT_OBJECT_0
                        {
                            cancelled.store(true, Ordering::Relaxed);
                            return;
                        }
                        continue;
                    }
                    Err(RecvTimeoutError::Disconnected) => Reply::Failed(
                        t!("Argus stopped protecting before the program could start").into(),
                    ),
                };
                let last = !matches!(answer, Reply::Waiting(_));
                if reply(&mut pipe, &answer).is_err() {
                    cancelled.store(true, Ordering::Relaxed);
                    return;
                }
                if last {
                    return;
                }
            }
        }
        Err(text) => {
            log::warn!(
                "{}",
                tf!("a command typed in a terminal was refused: {text}", text)
            );
            let _ = reply(&mut pipe, &Reply::Failed(text));
        }
    }
}

/// Reads the request and checks who sent it: one of the commands of Argus, run by
/// the user of the desktop without administrator rights.
fn take_request(pipe: &std::fs::File) -> Result<((String, ConsoleLaunch), OwnedHandle), String> {
    let mut pid = 0;
    // SAFETY: a connected pipe and a valid out pointer.
    if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &raw mut pid) } == 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
    // Open, the process keeps its id: everything below is about this one.
    let client = open_process(pid, access)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| tf!("process {pid} is gone", pid))?;
    let image = process_image(&client).map_err(|e| e.to_string())?;
    if !is_command(&image) {
        return Err(tf!("{} is not a command of Argus", image.display()));
    }
    if process_is_elevated(&client).map_err(|e| e.to_string())? {
        return Err(t!(
            "the command runs with administrator rights, so the program was not started"
        )
        .into());
    }
    let user = process_user(&client).map_err(|e| e.to_string())?;
    if desktop_user_sid().is_ok_and(|desktop| desktop != user) {
        return Err(t!("the command was typed by another user").into());
    }
    let created = process_created(&client).ok_or_else(|| tf!("process {pid} is gone", pid))?;
    let command = crate::console::command_name(&image.to_string_lossy());

    let mut line = String::new();
    BufReader::new(pipe.take(MAX_REQUEST))
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    let request: Request = serde_json::from_str(&line).map_err(|e| e.to_string())?;
    let launch = ConsoleLaunch {
        parent: pid,
        parent_created: created,
        stdio: request.stdio,
        environment: request.env,
        working_dir: request.cwd.into(),
        raw_args: request.raw_args,
    };
    Ok(((command, launch), client))
}

// The client, in the command.

static STARTED: AtomicBool = AtomicBool::new(false);

/// Ctrl+C ends the command while it waits. Once the program runs, the program
/// gets it, since they share the console, and the command waits on.
extern "system" fn on_ctrl(_: u32) -> BOOL {
    BOOL::from(STARTED.load(Ordering::Relaxed))
}

/// If this program was started as one of the commands of console programs, runs
/// the protected program and exits with its exit code. Otherwise returns.
pub fn run_if_command() {
    let Ok(program) = std::env::current_exe() else {
        return;
    };
    if !is_command(&program) {
        return;
    }
    lang::choose(Language::of_system());
    let command = crate::console::command_name(&program.to_string_lossy());
    let code = match run_command(&command) {
        Ok(code) => code,
        Err(text) => {
            eprintln!("Argus: {text}");
            1
        }
    };
    std::process::exit(code as i32);
}

fn run_command(command: &str) -> Result<u32, String> {
    if is_elevated().unwrap_or(false) {
        return Err(tf!(
            "“{command}” does not run in a terminal with administrator rights. Open a usual one",
            command
        ));
    }
    // SAFETY: a valid handler for the life of the process.
    unsafe { SetConsoleCtrlHandler(Some(on_ctrl), 1) };
    let pipe = connect().map_err(|error| match error {
        Connect::NotRunning => tf!(
            "Argus is not running, so “{command}” cannot start under its protection. Start Argus and try again",
            command
        ),
        Connect::Untrusted => t!("the program answering in the name of Argus is not Argus").into(),
        Connect::Failed(error) => error.to_string(),
    })?;
    let mut pipe = std::fs::File::from(pipe);

    let stdio = [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE].map(|which| {
        // SAFETY: no preconditions. An invalid handle is passed on as none.
        let handle = unsafe { GetStdHandle(which) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return 0;
        }
        // SAFETY: a valid handle of this process. The program inherits it.
        unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
        handle as u64
    });
    let request = Request {
        raw_args: own_arguments(),
        cwd: std::env::current_dir()
            .map(|dir| dir.to_string_lossy().into_owned())
            .map_err(|e| e.to_string())?,
        env: std::env::vars_os()
            .map(|(name, value)| {
                (
                    name.to_string_lossy().into_owned(),
                    value.to_string_lossy().into_owned(),
                )
            })
            .collect(),
        stdio,
    };
    let mut line = serde_json::to_string(&request).map_err(|e| e.to_string())?;
    line.push('\n');
    pipe.write_all(line.as_bytes()).map_err(|e| e.to_string())?;

    for line in BufReader::new(&pipe).lines() {
        let line = line.map_err(|_| {
            t!("Argus stopped protecting before the program could start").to_owned()
        })?;
        match serde_json::from_str::<Reply>(&line).map_err(|e| e.to_string())? {
            Reply::Waiting(reason) => {
                eprintln!(
                    "Argus: {}",
                    tf!(
                        "“{command}” starts as soon as it is safe ({reason}). Ctrl+C cancels",
                        command,
                        reason
                    )
                );
            }
            Reply::Started { handle } => {
                STARTED.store(true, Ordering::Relaxed);
                return wait_for(handle);
            }
            Reply::Failed(text) => return Err(text),
        }
    }
    Err(t!("Argus stopped protecting before the program could start").into())
}

fn wait_for(handle: u64) -> Result<u32, String> {
    if handle == 0 {
        return Ok(0);
    }
    // SAFETY: Argus made this handle for this process.
    let process = unsafe { OwnedHandle::from_raw_handle(handle as HANDLE) };
    let mut code = 0;
    // SAFETY: a valid handle with SYNCHRONIZE and query access.
    unsafe {
        WaitForSingleObject(process.as_raw_handle(), INFINITE);
        if GetExitCodeProcess(process.as_raw_handle(), &raw mut code) == 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
    }
    Ok(code)
}

enum Connect {
    NotRunning,
    Untrusted,
    Failed(std::io::Error),
}

fn connect() -> Result<OwnedHandle, Connect> {
    let name = wide(PIPE);
    // Reading and writing data, nothing that could create an instance.
    let access =
        FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;
    for _ in 0..10 {
        // SAFETY: a NUL-terminated name. The server may only identify, not act as us.
        let pipe = unsafe {
            CreateFileW(
                name.as_ptr(),
                access,
                0,
                null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                null_mut(),
            )
        };
        if pipe != INVALID_HANDLE_VALUE {
            // SAFETY: just opened.
            let pipe = unsafe { OwnedHandle::from_raw_handle(pipe) };
            if !belongs_to_administrators(&pipe) {
                return Err(Connect::Untrusted);
            }
            return Ok(pipe);
        }
        // SAFETY: no preconditions.
        match unsafe { GetLastError() } {
            ERROR_FILE_NOT_FOUND => return Err(Connect::NotRunning),
            // SAFETY: a NUL-terminated name.
            ERROR_PIPE_BUSY => unsafe {
                WaitNamedPipeW(name.as_ptr(), 2_000);
            },
            _ => return Err(Connect::Failed(std::io::Error::last_os_error())),
        }
    }
    Err(Connect::Failed(std::io::Error::from_raw_os_error(
        ERROR_PIPE_BUSY as i32,
    )))
}

/// Any program could listen under this name if Argus does not. The real one runs
/// with administrator rights, so the pipe belongs to them.
fn belongs_to_administrators(pipe: &OwnedHandle) -> bool {
    let mut owner = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: valid out pointers; `owner` points into the descriptor, which is freed
    // after its last use.
    unsafe {
        let code = GetSecurityInfo(
            pipe.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &raw mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &raw mut descriptor,
        );
        if code != 0 {
            return false;
        }
        let trusted = IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0
            || IsWellKnownSid(owner, WinLocalSystemSid) != 0;
        LocalFree(descriptor);
        trusted
    }
}

/// What follows the program in the command line of this process, as typed.
fn own_arguments() -> String {
    // SAFETY: the returned string lives as long as the process.
    let line = unsafe {
        let line = GetCommandLineW();
        let length = (0..).take_while(|i| *line.add(*i) != 0).count();
        OsString::from_wide(std::slice::from_raw_parts(line, length))
    };
    after_program(&line.to_string_lossy()).to_owned()
}

/// The program ends at the closing quote, or else at the first space or tab, the
/// way the C runtime reads it.
fn after_program(line: &str) -> &str {
    let rest = match line.strip_prefix('"') {
        Some(quoted) => quoted.split_once('"').map_or("", |(_, rest)| rest),
        None => line.find([' ', '\t']).map_or("", |end| &line[end..]),
    };
    rest.trim_start_matches([' ', '\t'])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_arguments_stay_as_typed() {
        assert_eq!(
            after_program(r#"gemini -p "say \"hi\"" x"#),
            r#"-p "say \"hi\"" x"#
        );
        assert_eq!(
            after_program(r#""C:\Program Files\x\gemini.exe"  --yolo"#),
            "--yolo"
        );
        assert_eq!(after_program(r#""C:\x y\gemini.exe""#), "");
        assert_eq!(after_program("gemini"), "");
        assert_eq!(after_program("gemini\t-v"), "-v");
    }

    #[test]
    fn replies_are_one_line_each() {
        for reply in [
            Reply::Waiting("the tunnel is down".into()),
            Reply::Started { handle: 0x1a4 },
            Reply::Failed("line one\nline two".into()),
        ] {
            let text = serde_json::to_string(&reply).unwrap();
            assert!(!text.contains('\n'));
            assert_eq!(serde_json::from_str::<Reply>(&text).unwrap(), reply);
        }
    }
}
