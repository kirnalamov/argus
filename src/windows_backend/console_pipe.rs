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
use std::time::{Duration, Instant};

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
    ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, GetConsoleProcessList, GetStdHandle,
    STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetConsoleCtrlHandler, SetConsoleMode,
};
use windows_sys::Win32::System::Environment::GetCommandLineW;
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    WaitNamedPipeW,
};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CreateProcessW, GetExitCodeProcess, INFINITE, PROCESS_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, STARTF_USESTDHANDLES, STARTUPINFOW,
    TerminateProcess, WaitForSingleObject,
};
use windows_sys::core::BOOL;

use super::console::is_command;
use super::process::{
    desktop_user_sid, is_elevated, open_process, process_created, process_image,
    process_is_elevated, process_user,
};
use super::wide;
use crate::backend::{ConsoleCreator, ConsoleLaunch, ConsoleOrder};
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
    /// Create the program suspended and answer with [`Answer::Suspended`].
    Create {
        program: String,
        command_line: String,
        working_dir: String,
    },
    Started {
        handle: u64,
    },
    Failed(String),
}

/// What the command sends after its request.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Answer {
    /// The program waits, created by the command, see [`Reply::Create`].
    Suspended { pid: u32, thread: u32 },
    /// The program could not be created.
    Failed(String),
    /// The program has ended.
    Ended { code: u32 },
}

/// How long the command may take to create the program.
const CREATE_TIMEOUT: Duration = Duration::from_secs(10);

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
            let command = request.0.clone();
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
                if matches!(answer, Reply::Started { .. }) {
                    note_the_end(&pipe, &command, Instant::now());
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

/// Waits for the command to say that the program ended, and puts it in the journal:
/// a program that ends at once leaves no other trace in Argus.
fn note_the_end(pipe: &std::fs::File, command: &str, started: Instant) {
    let Ok(Ok(Answer::Ended { code })) =
        read_line(pipe).map(|line| serde_json::from_str::<Answer>(&line))
    else {
        return;
    };
    let seconds = format!("{:.1}", started.elapsed().as_secs_f64());
    if code == 0 {
        log::info!(
            "{}",
            tf!("“{command}” ended after {seconds} s", command, seconds)
        );
    } else {
        log::warn!(
            "{}",
            tf!(
                "“{command}” ended with code {code} after {seconds} s",
                command,
                code,
                seconds
            )
        );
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
        creator: Some(creator(pipe)?),
    };
    Ok(((command, launch), client))
}

/// Asks the command over `pipe` to create the program.
fn creator(pipe: &std::fs::File) -> Result<ConsoleCreator, String> {
    let pipe = pipe.try_clone().map_err(|e| e.to_string())?;
    let pipe = Arc::new(pipe);
    Ok(ConsoleCreator(Arc::new(move |order: &ConsoleOrder| {
        let mut line = serde_json::to_string(&Reply::Create {
            program: order.program.to_string_lossy().into_owned(),
            command_line: order.command_line.clone(),
            working_dir: order.working_dir.to_string_lossy().into_owned(),
        })
        .map_err(|e| e.to_string())?;
        line.push('\n');
        (&*pipe)
            .write_all(line.as_bytes())
            .map_err(|e| e.to_string())?;
        // A command that does not answer must not hold up the agent.
        let (send, answer) = mpsc::channel();
        let reader = pipe.clone();
        std::thread::spawn(move || {
            let _ = send.send(read_line(&reader));
        });
        let line = answer
            .recv_timeout(CREATE_TIMEOUT)
            .map_err(|_| t!("the command did not start the program").to_owned())??;
        match serde_json::from_str::<Answer>(&line).map_err(|e| e.to_string())? {
            Answer::Suspended { pid, thread } => Ok((pid, thread)),
            Answer::Failed(text) => Err(text),
            Answer::Ended { .. } => Err(t!("the command did not start the program").into()),
        }
    })))
}

/// One line, read byte by byte so that nothing after it is taken.
fn read_line(mut pipe: &std::fs::File) -> Result<String, String> {
    let mut line = Vec::new();
    let mut byte = [0u8];
    while line.len() < MAX_REQUEST as usize {
        match pipe.read(&mut byte) {
            Ok(1) if byte[0] == b'\n' => return String::from_utf8(line).map_err(|e| e.to_string()),
            Ok(1) => line.push(byte[0]),
            Ok(_) => break,
            Err(error) => return Err(error.to_string()),
        }
    }
    Err(t!("Argus stopped protecting before the program could start").into())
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
        Ok(0) => 0,
        Ok(code) => {
            if alone_in_console() {
                say(
                    Tone::Bad,
                    &tf!("“{command}” ended with code {code}", command, code),
                );
            }
            code
        }
        Err(text) => {
            say(Tone::Bad, &text);
            1
        }
    };
    // Started from Run or by a double click, the command has a window of its own,
    // which would close at once and take the reason with it.
    if code != 0 && alone_in_console() {
        eprintln!("{}", t!("Press Enter to close this window"));
        let _ = std::io::stdin().read_line(&mut String::new());
    }
    std::process::exit(code as i32);
}

#[derive(Clone, Copy)]
enum Tone {
    Good,
    Waiting,
    Bad,
}

/// A line of Argus in the terminal, in colour where the terminal shows it, so that it
/// stands apart from what the program writes.
fn say(tone: Tone, text: &str) {
    let colour = match tone {
        Tone::Good => "32",
        Tone::Waiting => "33",
        Tone::Bad => "31",
    };
    match with_colours() {
        true => eprintln!("\x1b[1;{colour}mArgus:\x1b[0;{colour}m {text}\x1b[0m"),
        false => eprintln!("Argus: {text}"),
    }
}

/// Lets the console of stderr understand colour codes, which every terminal of
/// Windows 10 and later does. Not on a file or a pipe.
fn with_colours() -> bool {
    // SAFETY: no preconditions; any handle may be asked.
    let handle = unsafe { GetStdHandle(STD_ERROR_HANDLE) };
    let mut mode = 0;
    // SAFETY: a valid out pointer.
    if unsafe { GetConsoleMode(handle, &raw mut mode) } == 0 {
        return false;
    }
    mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0
        // SAFETY: a console handle, as GetConsoleMode has shown.
        || unsafe { SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) } != 0
}

/// Whether what the command writes reaches the screen, not a file or a pipe that a
/// script reads.
fn shows_on_screen() -> bool {
    let mut mode = 0;
    // SAFETY: a valid out pointer; any handle may be asked.
    unsafe { GetConsoleMode(GetStdHandle(STD_ERROR_HANDLE), &raw mut mode) != 0 }
}

/// Whether no other process shares the console, such as the shell of a terminal.
fn alone_in_console() -> bool {
    let mut processes = [0u32; 4];
    // SAFETY: a valid buffer of the given length.
    let count = unsafe { GetConsoleProcessList(processes.as_mut_ptr(), 4) };
    count == 1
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

    // Created here, the program shares the console of the terminal.
    let mut child: Option<Child> = None;
    for line in BufReader::new(&pipe).lines() {
        let line = line.map_err(|_| {
            t!("Argus stopped protecting before the program could start").to_owned()
        })?;
        match serde_json::from_str::<Reply>(&line).map_err(|e| e.to_string())? {
            Reply::Create {
                program,
                command_line,
                working_dir,
            } => {
                let created = match create_suspended(&program, &command_line, &working_dir) {
                    Ok(created) => {
                        // Before the program runs, so that its output comes after.
                        if shows_on_screen() {
                            say(
                                Tone::Good,
                                &tf!("“{command}” starts under the protection of Argus", command),
                            );
                        }
                        let answer = Answer::Suspended {
                            pid: created.pid,
                            thread: created.thread,
                        };
                        child = Some(created);
                        answer
                    }
                    Err(text) => Answer::Failed(text),
                };
                let mut answer = serde_json::to_string(&created).map_err(|e| e.to_string())?;
                answer.push('\n');
                (&pipe)
                    .write_all(answer.as_bytes())
                    .map_err(|e| e.to_string())?;
            }
            Reply::Waiting(reason) => {
                say(
                    Tone::Waiting,
                    &tf!(
                        "“{command}” starts as soon as it is safe ({reason}). Ctrl+C cancels",
                        command,
                        reason
                    ),
                );
            }
            Reply::Started { handle } => {
                STARTED.store(true, Ordering::Relaxed);
                if let Some(child) = child.take() {
                    child.keep();
                }
                let code = wait_for(handle)?;
                // For the journal of Argus. The terminal has the code already.
                if let Ok(mut line) = serde_json::to_string(&Answer::Ended { code }) {
                    line.push('\n');
                    let _ = (&pipe).write_all(line.as_bytes());
                }
                return Ok(code);
            }
            Reply::Failed(text) => return Err(text),
        }
    }
    Err(t!("Argus stopped protecting before the program could start").into())
}

/// A program the command created. Unless Argus lets it go, it never runs.
struct Child {
    pid: u32,
    thread: u32,
    process: OwnedHandle,
    kept: bool,
}

impl Child {
    fn keep(mut self) {
        self.kept = true;
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        if !self.kept {
            // SAFETY: a valid handle with full access, from CreateProcessW.
            unsafe { TerminateProcess(self.process.as_raw_handle(), 1) };
        }
    }
}

fn create_suspended(program: &str, command_line: &str, working_dir: &str) -> Result<Child, String> {
    if [program, command_line, working_dir]
        .iter()
        .any(|text| text.contains('\0'))
    {
        return Err(t!("an argument contains an invalid character").into());
    }
    let application = wide(std::path::Path::new(program));
    let mut line: Vec<u16> = command_line.encode_utf16().chain([0]).collect();
    let folder = wide(std::path::Path::new(working_dir));
    let mut startup = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        dwFlags: STARTF_USESTDHANDLES,
        ..Default::default()
    };
    // SAFETY: no preconditions. The handles were made inheritable before.
    unsafe {
        startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        startup.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
        startup.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    }
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: all strings are NUL-terminated, the command line is writable, and
    // every buffer outlives the call.
    let ok = unsafe {
        CreateProcessW(
            application.as_ptr(),
            line.as_mut_ptr(),
            null(),
            null(),
            1,
            CREATE_SUSPENDED,
            null(),
            folder.as_ptr(),
            &raw const startup,
            &raw mut info,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    // SAFETY: on success both handles are valid and ours to close. Argus resumes the
    // thread through a handle of its own.
    let process = unsafe {
        drop(OwnedHandle::from_raw_handle(info.hThread));
        OwnedHandle::from_raw_handle(info.hProcess)
    };
    Ok(Child {
        pid: info.dwProcessId,
        thread: info.dwThreadId,
        process,
        kept: false,
    })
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
            Reply::Create {
                program: r"C:\x y\tool.exe".into(),
                command_line: "\"C:\\x y\\tool.exe\" -p \"a\nb\"".into(),
                working_dir: r"C:\work".into(),
            },
            Reply::Started { handle: 0x1a4 },
            Reply::Failed("line one\nline two".into()),
        ] {
            let text = serde_json::to_string(&reply).unwrap();
            assert!(!text.contains('\n'));
            assert_eq!(serde_json::from_str::<Reply>(&text).unwrap(), reply);
        }
        for created in [
            Answer::Suspended { pid: 7, thread: 9 },
            Answer::Failed("no\nway".into()),
        ] {
            let text = serde_json::to_string(&created).unwrap();
            assert!(!text.contains('\n'));
            assert_eq!(serde_json::from_str::<Answer>(&text).unwrap(), created);
        }
    }

    /// The program gets the console of the command only if the command creates it.
    #[test]
    #[ignore = "starts cmd.exe, which opens a window when the tests have no console"]
    fn a_program_that_the_command_created_is_taken_over() {
        use crate::backend::{LaunchSpec, SecurityBackend};
        let cmd = std::path::PathBuf::from(std::env::var("ComSpec").unwrap());
        let creator = ConsoleCreator(Arc::new(|order: &ConsoleOrder| {
            let program = order.program.to_string_lossy();
            let folder = order.working_dir.to_string_lossy();
            let child = create_suspended(&program, &order.command_line, &folder)?;
            let ids = (child.pid, child.thread);
            child.keep();
            Ok(ids)
        }));
        let me = std::process::id();
        let spec = LaunchSpec {
            program: cmd,
            args: vec!["/c".into(), "exit".into(), "7".into()],
            working_dir: None,
            kill_with_agent: true,
            console: Some(ConsoleLaunch {
                parent: me,
                parent_created: super::super::creation_time(me).unwrap(),
                stdio: [0; 3],
                environment: Vec::new(),
                working_dir: std::env::temp_dir(),
                raw_args: String::new(),
                creator: Some(creator),
            }),
        };
        let backend = super::super::WindowsBackend::new(&std::env::temp_dir().join("argus-unused"));
        let process = backend.spawn_suspended(&spec).unwrap();
        let handle = process.parent_handle().unwrap();
        process.resume().unwrap();
        assert_eq!(wait_for(handle), Ok(7));
    }
}
