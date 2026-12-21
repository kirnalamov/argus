//! Tier 2 and 3: suspended launches and process-tree freezing.

use std::collections::{HashMap, HashSet, VecDeque};
use std::mem::{offset_of, size_of};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex, OnceLock};

use windows_sys::Win32::Foundation::{
    DuplicateHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA, ERROR_SUCCESS,
    FILETIME, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree, RtlNtStatusToDosError,
    STATUS_PROCESS_IS_TERMINATING, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, GetTokenInformation, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW,
    SE_DEBUG_NAME, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_DUPLICATE, TOKEN_ELEVATION,
    TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::IO::CreateIoCompletionPort;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT, JOBOBJECT_BASIC_PROCESS_ID_LIST,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectAssociateCompletionPortInformation,
    JobObjectBasicProcessIdList, JobObjectExtendedLimitInformation, QueryInformationJobObject,
    SetInformationJobObject,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NEW_CONSOLE, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
    GetProcessIdOfThread, GetProcessTimes, InitializeProcThreadAttributeList, IsProcessCritical,
    OpenProcess, OpenProcessToken, OpenThread, PROC_THREAD_ATTRIBUTE_JOB_LIST,
    PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, PROCESS_CREATE_PROCESS, PROCESS_DUP_HANDLE,
    PROCESS_INFORMATION, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA,
    PROCESS_SUSPEND_RESUME, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, QueryFullProcessImageNameW,
    ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW, THREAD_QUERY_LIMITED_INFORMATION,
    THREAD_SUSPEND_RESUME, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId};
use windows_sys::core::PCWSTR;

use super::events::{HOLD_KEY, JOB_KEY};
use super::{canonical_image, last_error, lock, os_error, wide};
use crate::backend::{
    BackendError, ConsoleCreator, ConsoleLaunch, ConsoleOrder, FreezeReport, LaunchSpec,
    PackageLaunch, ProcessId, Result, RunningProcess, SuspendedProcess,
};
use crate::config::fold_case;

// Undocumented but stable since Windows XP. They adjust every thread's suspend
// count in one call, which a SuspendThread loop cannot do without races.
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn NtSuspendProcess(process: HANDLE) -> i32;
    fn NtResumeProcess(process: HANDLE) -> i32;
    fn NtQueryInformationProcess(
        process: HANDLE,
        class: u32,
        information: *mut std::ffi::c_void,
        length: u32,
        returned: *mut u32,
    ) -> i32;
}

/// `ProcessCommandLineInformation`, available since Windows 8.1. It needs no more
/// than `PROCESS_QUERY_LIMITED_INFORMATION`.
const PROCESS_COMMAND_LINE: u32 = 60;

/// `UNICODE_STRING`.
#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum: u16,
    buffer: *const u16,
}

/// How long a process may take to finish its exit.
const EXIT_GRACE_MS: u32 = 500;

/// Passes over the process tree before giving up on one that keeps forking.
const MAX_FREEZE_PASSES: usize = 32;

#[derive(Default)]
pub struct ProcessControl {
    /// Processes we suspended. Suspend counts nest, so each must be resumed
    /// exactly once. The open handles also keep Windows from reusing the PIDs.
    frozen: Mutex<HashMap<ProcessId, OwnedHandle>>,
    jobs: Mutex<Vec<LaunchedJob>>,
    /// Where the job objects report new processes, once anybody listens.
    port: OnceLock<Arc<OwnedHandle>>,
    held: Arc<Held>,
}

/// New processes of console programs, paused from their first moment until the
/// filters cover their executables. Programs of the terminal often start helpers
/// that would otherwise have a moment online before Argus notices them.
#[derive(Default)]
pub struct Held(Mutex<HashMap<ProcessId, OwnedHandle>>);

impl Held {
    /// Pauses a process that has just joined a job. A second report of the same one
    /// changes nothing.
    pub fn hold(&self, pid: ProcessId) {
        let mut held = lock(&self.0);
        if held.contains_key(&pid) {
            return;
        }
        match open_to_suspend(pid) {
            Ok(Some(handle)) => {
                // SAFETY: the handle is open with PROCESS_SUSPEND_RESUME access.
                let status = unsafe { NtSuspendProcess(handle.as_raw_handle()) };
                if status >= 0 {
                    held.insert(pid, handle);
                } else if !has_exited(&handle) {
                    log::warn!("{}", nt_error(t!("pausing a new process"), status));
                }
            }
            Ok(None) => {}
            Err(error) => log::warn!("{error}"),
        }
    }

    /// Lets the held processes among `seen` go on. Suspension counts nest, so a
    /// process frozen meanwhile stays frozen.
    pub fn release(&self, seen: &[ProcessId]) {
        let mut held = lock(&self.0);
        let ready: Vec<_> = held
            .keys()
            .filter(|pid| seen.contains(pid))
            .copied()
            .collect();
        let ready = ready.into_iter().filter_map(|pid| held.remove_entry(&pid));
        resume_held(ready.collect());
    }

    pub fn release_all(&self) {
        resume_held(lock(&self.0).drain().collect());
    }
}

fn resume_held(processes: Vec<(ProcessId, OwnedHandle)>) {
    for (pid, handle) in processes {
        // SAFETY: the handle is open with PROCESS_SUSPEND_RESUME access.
        let status = unsafe { NtResumeProcess(handle.as_raw_handle()) };
        if status < 0 && !has_exited(&handle) {
            let error = nt_error(t!("unfreezing a process"), status);
            log::error!(
                "{}",
                tf!("could not unfreeze process {pid}: {error}", pid, error)
            );
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.release_all();
    }
}

/// The job object of a launched app. Descendants join it automatically, even
/// when an intermediate parent exits and breaks the parent-PID chain.
struct LaunchedJob {
    root: ProcessId,
    /// As written in the launch request.
    program: PathBuf,
    job: OwnedHandle,
}

impl ProcessControl {
    pub fn spawn_suspended(&self, spec: &LaunchSpec) -> Result<Box<dyn SuspendedProcess>> {
        let program = canonical_image(&spec.program)?;
        let job = create_job(spec.kill_with_agent)?;
        if let Some(port) = self.port.get() {
            let key = if spec.console.is_some() {
                HOLD_KEY
            } else {
                JOB_KEY
            };
            report_to(&job, port, key)?;
        }
        let process = create_process(&program, spec, &job)?;

        // Batch files and app aliases start some other executable, which the
        // filters for `program` would not cover. Returning drops and kills it.
        let actual = image_path(&process.process)?;
        if !same_path(&actual, &program) {
            return Err(BackendError::ImageMismatch {
                expected: program,
                actual,
            });
        }

        let mut jobs = lock(&self.jobs);
        jobs.retain(|j| !matches!(job_members(&j.job), Ok(members) if members.is_empty()));
        jobs.push(LaunchedJob {
            root: process.pid,
            program: spec.program.clone(),
            job,
        });
        Ok(Box::new(process))
    }

    /// Starts a Store app, see [`SecurityBackend::activate_package`].
    pub fn activate_package(&self, launch: &PackageLaunch) -> Result<ProcessId> {
        let job = create_job(launch.kill_with_agent)?;
        if let Some(port) = self.port.get() {
            report_to(&job, port, JOB_KEY)?;
        }
        let pid = super::package::activate(&launch.aumid, &join_arguments(&launch.args)?)?;
        let access = PROCESS_SET_QUOTA
            | PROCESS_TERMINATE
            | PROCESS_QUERY_LIMITED_INFORMATION
            | PROCESS_SYNCHRONIZE;
        let process = open_process(pid, access)?.ok_or(BackendError::NoSuchProcess(pid))?;
        // From here on, `Doomed` kills the process unless it is accepted.
        let doomed = Doomed(&process);
        let actual = image_path(&process)?;
        let is_covered =
            |image: &PathBuf| canonical_image(image).is_ok_and(|image| same_path(&image, &actual));
        if !launch.covered.iter().any(is_covered) {
            return Err(BackendError::ImageMismatch {
                expected: launch.covered.first().cloned().unwrap_or_default(),
                actual,
            });
        }
        // The system starts it for the signed-in user, but this is not guaranteed
        // for every kind of package.
        let token = open_token(process.as_raw_handle(), TOKEN_QUERY)?;
        if token_is_elevated(&token)? {
            return Err(BackendError::InvalidArgument(
                t!("the app started with administrator rights, so it was closed").into(),
            ));
        }
        doomed.accept();

        // SAFETY: both handles are valid, and the process handle has PROCESS_SET_QUOTA
        // and PROCESS_TERMINATE access.
        let joined =
            unsafe { AssignProcessToJobObject(job.as_raw_handle(), process.as_raw_handle()) };
        if joined == 0 {
            let error = last_error(t!("putting the app into a process group"));
            if launch.kill_with_agent {
                log::warn!(
                    "{}",
                    tf!(
                        "{}: the app will not close together with Argus if Argus crashes. {error}",
                        launch.aumid,
                        error
                    )
                );
            } else {
                log::debug!("{}: {error}", launch.aumid);
            }
            return Ok(pid);
        }
        let mut jobs = lock(&self.jobs);
        jobs.retain(|j| !matches!(job_members(&j.job), Ok(members) if members.is_empty()));
        jobs.push(LaunchedJob {
            root: pid,
            program: launch.covered.first().cloned().unwrap_or_default(),
            job,
        });
        Ok(pid)
    }

    /// The port that jobs of apps launched from now on report to.
    pub fn event_port(&self) -> Result<Arc<OwnedHandle>> {
        if let Some(port) = self.port.get() {
            return Ok(port.clone());
        }
        // SAFETY: creates a port that is not tied to any file.
        let raw = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, null_mut(), 0, 1) };
        let port = owned(raw).ok_or_else(|| last_error(t!("creating an event queue")))?;
        Ok(self.port.get_or_init(|| Arc::new(port)).clone())
    }

    pub fn find_running(&self, images: &[PathBuf]) -> Result<Vec<RunningProcess>> {
        // An image that no longer exists is compared as written, since a process
        // started from it may still be running.
        let images: Vec<_> = images
            .iter()
            .map(|p| (canonical_image(p).unwrap_or_else(|_| p.clone()), p))
            .collect();
        let processes = snapshot()?;
        let mut seen = HashSet::from([std::process::id()]);
        let mut found = Vec::new();
        for &(pid, _) in &processes {
            // Processes we may not even query cannot be matched by path.
            let Some(image) = image_of(pid).ok().flatten() else {
                continue;
            };
            if let Some((_, app)) = images.iter().find(|(i, _)| same_path(i, &image))
                && seen.insert(pid)
            {
                found.push(RunningProcess {
                    pid,
                    image: Some(image),
                    app: (*app).clone(),
                    parent: None,
                });
            }
        }

        let mut add = |found: &mut Vec<_>, pid, app: &Path| {
            if seen.insert(pid) {
                found.push(RunningProcess {
                    pid,
                    image: image_of(pid).ok().flatten(),
                    app: app.to_owned(),
                    parent: None,
                });
            }
        };
        for index in 0..found.len() {
            let RunningProcess { pid, app, .. } = found[index].clone();
            for target in collect_tree(pid, &processes, creation_time) {
                add(&mut found, target.pid, &app);
            }
        }
        for launched in lock(&self.jobs).iter() {
            for pid in job_members(&launched.job)? {
                add(&mut found, pid, &launched.program);
            }
        }
        // Only between processes of the list, which are related anyway: a number of a
        // parent that has ended may have been given to another process since.
        let listed: HashSet<ProcessId> = found.iter().map(|p| p.pid).collect();
        for process in &mut found {
            process.parent = processes
                .iter()
                .find(|(pid, _)| *pid == process.pid)
                .map(|&(_, parent)| parent)
                .filter(|parent| *parent != process.pid && listed.contains(parent));
        }
        Ok(found)
    }

    /// Kills the trees that were launched with `kill_with_agent`; for the others,
    /// closing the job has no effect.
    pub fn close_jobs(&self) {
        lock(&self.jobs).clear();
    }

    pub fn freeze_tree(&self, root: ProcessId) -> Result<FreezeReport> {
        let mut frozen = lock(&self.frozen);
        let mut report = FreezeReport::default();
        let mut failed = HashSet::new();
        let mut found_any = false;

        // A child can be created between the snapshot and its parent's suspension,
        // so repeat until a full pass finds nothing new.
        for _ in 0..MAX_FREEZE_PASSES {
            let targets = self.tree_members(root)?;
            found_any |= !targets.is_empty();
            let mut settled = true;
            for target in targets {
                if frozen.contains_key(&target.pid) || failed.contains(&target.pid) {
                    continue;
                }
                settled = false;
                match suspend(&target) {
                    Ok(Some(handle)) => {
                        frozen.insert(target.pid, handle);
                        report.frozen.push(target.pid);
                    }
                    // Already gone.
                    Ok(None) => {}
                    Err(error) => {
                        failed.insert(target.pid);
                        report.failed.push((target.pid, error));
                    }
                }
            }
            if settled {
                report.settled = true;
                break;
            }
        }

        if found_any {
            Ok(report)
        } else {
            Err(BackendError::NoSuchProcess(root))
        }
    }

    /// The processes that the event thread pauses.
    pub fn held(&self) -> Arc<Held> {
        self.held.clone()
    }

    pub fn release_held(&self, seen: &[ProcessId]) {
        self.held.release(seen);
    }

    pub fn thaw_all(&self) -> Vec<(ProcessId, BackendError)> {
        self.held.release_all();
        let mut failed = Vec::new();
        lock(&self.frozen).retain(|&pid, handle| {
            // SAFETY: the handle is open with PROCESS_SUSPEND_RESUME access.
            let status = unsafe { NtResumeProcess(handle.as_raw_handle()) };
            if status >= 0 || has_exited(handle) {
                return false;
            }
            failed.push((pid, nt_error(t!("unfreezing a process"), status)));
            true
        });
        failed
    }

    fn tree_members(&self, root: ProcessId) -> Result<Vec<Target>> {
        let mut targets = collect_tree(root, &snapshot()?, creation_time);
        for launched in lock(&self.jobs).iter().filter(|j| j.root == root) {
            for pid in job_members(&launched.job)? {
                if pid != std::process::id() && !targets.iter().any(|t| t.pid == pid) {
                    targets.push(Target {
                        pid,
                        created: creation_time(pid),
                    });
                }
            }
        }
        Ok(targets)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Target {
    pid: ProcessId,
    /// Tells a process apart from a later one that reuses its PID.
    created: Option<u64>,
}

/// Walks parent links breadth-first, so parents are frozen before they can
/// create more children.
///
/// Windows never updates a process's parent PID, which may by now belong to an
/// unrelated process. A real child cannot be older than its parent.
fn collect_tree(
    root: ProcessId,
    processes: &[(ProcessId, ProcessId)],
    created: impl Fn(ProcessId) -> Option<u64>,
) -> Vec<Target> {
    if !processes.iter().any(|&(pid, _)| pid == root) {
        return Vec::new();
    }
    let mut children: HashMap<ProcessId, Vec<ProcessId>> = HashMap::new();
    for &(pid, parent) in processes {
        children.entry(parent).or_default().push(pid);
    }

    // Never the idle or system process, nor the agent itself, which may have been
    // started from a protected terminal.
    let mut seen = HashSet::from([0, 4, std::process::id()]);
    let mut queue = VecDeque::from([Target {
        pid: root,
        created: created(root),
    }]);
    let mut tree = Vec::new();
    while let Some(parent) = queue.pop_front() {
        if !seen.insert(parent.pid) {
            continue;
        }
        tree.push(parent);
        for &pid in children.get(&parent.pid).into_iter().flatten() {
            let child = Target {
                pid,
                created: created(pid),
            };
            let older = matches!((child.created, parent.created), (Some(c), Some(p)) if c < p);
            if !older {
                queue.push_back(child);
            }
        }
    }
    tree
}

/// Returns `None` if there is no such process.
///
/// An app may bring a service that runs as the system, and those let administrators
/// look but not touch. The debug privilege opens them. Windows still keeps its own
/// protected processes closed.
fn open_to_suspend(pid: ProcessId) -> Result<Option<OwnedHandle>> {
    let access = PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
    let opened = open_process(pid, access);
    match &opened {
        Err(BackendError::Os { source, .. })
            if source.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) =>
        {
            // Without the privilege, the first refusal says more.
            with_privilege(SE_DEBUG_NAME, t!("freezing a process"), || {
                open_process(pid, access)
            })
            .or(opened)
        }
        _ => opened,
    }
}

/// Returns `None` if the process has already exited.
fn suspend(target: &Target) -> Result<Option<OwnedHandle>> {
    let Some(handle) = open_to_suspend(target.pid)? else {
        return Ok(None);
    };
    if has_exited(&handle) || (target.created.is_some() && created_at(&handle) != target.created) {
        return Ok(None);
    }
    let mut critical = 0;
    // SAFETY: valid handle and out pointer.
    if unsafe { IsProcessCritical(handle.as_raw_handle(), &raw mut critical) } == 0 {
        return Err(last_error(t!(
            "checking that the process does not belong to the system"
        )));
    }
    if critical != 0 {
        return Err(BackendError::InvalidArgument(
            t!("a system process must not be frozen").into(),
        ));
    }
    // SAFETY: the handle is open with PROCESS_SUSPEND_RESUME access.
    let status = unsafe { NtSuspendProcess(handle.as_raw_handle()) };
    if status == STATUS_PROCESS_IS_TERMINATING {
        // It runs no more code of its own, but takes a moment to be gone.
        // SAFETY: the handle is open with PROCESS_SYNCHRONIZE access.
        unsafe { WaitForSingleObject(handle.as_raw_handle(), EXIT_GRACE_MS) };
    }
    if status >= 0 {
        Ok(Some(handle))
    } else if has_exited(&handle) {
        Ok(None)
    } else {
        Err(nt_error(t!("freezing a process"), status))
    }
}

/// The executable of a running process, or `None` if it has exited.
pub fn image_of(pid: ProcessId) -> Result<Option<PathBuf>> {
    open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION)?
        .map(|handle| image_path(&handle))
        .transpose()
}

/// Kills a process on drop, unless it was accepted before.
struct Doomed<'a>(&'a OwnedHandle);

impl Doomed<'_> {
    fn accept(self) {
        std::mem::forget(self);
    }
}

impl Drop for Doomed<'_> {
    fn drop(&mut self) {
        // SAFETY: the handle has PROCESS_TERMINATE access.
        unsafe { TerminateProcess(self.0.as_raw_handle(), 1) };
    }
}

pub fn is_elevated() -> Result<bool> {
    // SAFETY: GetCurrentProcess returns a pseudo handle that is always valid.
    let token = open_token(unsafe { GetCurrentProcess() }, TOKEN_QUERY)?;
    token_is_elevated(&token)
}

/// The user that this program runs as, as `S-1-5-…`.
pub fn user_sid() -> Result<String> {
    // SAFETY: GetCurrentProcess returns a pseudo handle that is always valid.
    let token = open_token(unsafe { GetCurrentProcess() }, TOKEN_QUERY)?;
    token_user(&token)
}

/// The user signed in to the desktop. Usually the same as [`user_sid`], but Argus
/// may have got its administrator rights from another account.
pub fn desktop_user_sid() -> Result<String> {
    let shell = shell_process()?;
    let token = open_token(shell.as_raw_handle(), TOKEN_QUERY)?;
    token_user(&token)
}

/// Whether a process runs with administrator rights.
pub fn process_is_elevated(process: &OwnedHandle) -> Result<bool> {
    let token = open_token(process.as_raw_handle(), TOKEN_QUERY)?;
    token_is_elevated(&token)
}

/// The user that a process runs as, as `S-1-5-…`.
pub fn process_user(process: &OwnedHandle) -> Result<String> {
    token_user(&open_token(process.as_raw_handle(), TOKEN_QUERY)?)
}

/// The executable of an open process.
pub fn process_image(process: &OwnedHandle) -> Result<PathBuf> {
    image_path(process)
}

/// When an open process was created.
pub fn process_created(process: &OwnedHandle) -> Option<u64> {
    created_at(process)
}

fn token_user(token: &OwnedHandle) -> Result<String> {
    // Aligned for the structure at its start, with room for the longest SID.
    let mut buffer = [0_u64; 32];
    let mut size = 0;
    // SAFETY: the buffer has the given size. On success it starts with a TOKEN_USER
    // whose SID points into the same buffer. The string is copied, then freed.
    unsafe {
        let ok = GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            &raw mut size,
        );
        let mut text = null_mut();
        if ok == 0 || {
            let user = buffer.as_ptr().cast::<TOKEN_USER>();
            ConvertSidToStringSidW((*user).User.Sid, &raw mut text) == 0
        } {
            return Err(last_error(t!("reading the user name")));
        }
        let length = (0..).take_while(|i| *text.add(*i) != 0).count();
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
        LocalFree(text.cast());
        Ok(sid)
    }
}

fn token_is_elevated(token: &OwnedHandle) -> Result<bool> {
    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned = 0;
    // SAFETY: the buffer is a TOKEN_ELEVATION of the stated size.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            (&raw mut elevation).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &raw mut returned,
        )
    };
    if ok == 0 {
        return Err(last_error(t!("reading the rights of a process")));
    }
    Ok(elevation.TokenIsElevated != 0)
}

struct Suspended {
    pid: ProcessId,
    process: OwnedHandle,
    main_thread: OwnedHandle,
    resumed: bool,
    parent_handle: Option<u64>,
}

impl SuspendedProcess for Suspended {
    fn pid(&self) -> ProcessId {
        self.pid
    }

    fn parent_handle(&self) -> Option<u64> {
        self.parent_handle
    }

    fn resume(mut self: Box<Self>) -> Result<()> {
        // SAFETY: the thread handle from CreateProcessW has full access.
        if unsafe { ResumeThread(self.main_thread.as_raw_handle()) } == u32::MAX {
            return Err(last_error(t!("launching the app")));
        }
        self.resumed = true;
        Ok(())
    }
}

impl Drop for Suspended {
    fn drop(&mut self) {
        if !self.resumed {
            // SAFETY: the process handle from CreateProcessW has full access.
            unsafe { TerminateProcess(self.process.as_raw_handle(), 1) };
        }
    }
}

fn create_job(kill_on_close: bool) -> Result<OwnedHandle> {
    // SAFETY: null arguments request an unnamed job with default security.
    let raw = unsafe { CreateJobObjectW(null(), null()) };
    let job = owned(raw).ok_or_else(|| last_error(t!("creating a process group")))?;
    if kill_on_close {
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: the buffer is of the type and size this class expects.
        let ok = unsafe {
            SetInformationJobObject(
                job.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                size_of_val(&limits) as u32,
            )
        };
        if ok == 0 {
            return Err(last_error(t!("setting up a process group")));
        }
    }
    Ok(job)
}

/// Must be called before the first process joins, or its message is lost.
fn report_to(job: &OwnedHandle, port: &OwnedHandle, key: usize) -> Result<()> {
    let target = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
        CompletionKey: std::ptr::without_provenance_mut(key),
        CompletionPort: port.as_raw_handle(),
    };
    // SAFETY: the buffer is of the type and size this class expects.
    let ok = unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectAssociateCompletionPortInformation,
            (&raw const target).cast(),
            size_of_val(&target) as u32,
        )
    };
    if ok == 0 {
        return Err(last_error(t!("watching a process group")));
    }
    Ok(())
}

fn job_members(job: &OwnedHandle) -> Result<Vec<ProcessId>> {
    const HEADER: usize = offset_of!(JOBOBJECT_BASIC_PROCESS_ID_LIST, ProcessIdList);
    let mut capacity = 64;
    loop {
        // `usize` elements give the buffer the alignment the struct needs.
        let mut buffer = vec![0usize; HEADER / size_of::<usize>() + capacity];
        // SAFETY: the pointer and length describe `buffer`.
        let ok = unsafe {
            QueryInformationJobObject(
                job.as_raw_handle(),
                JobObjectBasicProcessIdList,
                buffer.as_mut_ptr().cast(),
                size_of_val(buffer.as_slice()) as u32,
                null_mut(),
            )
        };
        if ok == 0 {
            // SAFETY: no preconditions.
            if unsafe { GetLastError() } == ERROR_MORE_DATA {
                capacity *= 2;
                continue;
            }
            return Err(last_error(t!("reading a process group")));
        }
        // SAFETY: the call succeeded, so the header is initialized.
        let count = unsafe {
            (*buffer.as_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>()).NumberOfProcessIdsInList
        };
        return Ok(buffer[HEADER / size_of::<usize>()..][..count as usize]
            .iter()
            .map(|&pid| pid as ProcessId)
            .collect());
    }
}

/// Opens `cmd.exe` in a window of its own, as the user of the desktop, and runs
/// `command` in it. Nothing of Argus holds the window: it is the user's to close.
pub fn open_terminal(command: &Path) -> Result<()> {
    let system = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    let cmd = Path::new(&system).join("System32").join("cmd.exe");
    let application = wide(&cmd);
    // The outer quotes are for cmd, which takes off the first and the last.
    let line = format!("\"{}\" /k \"\"{}\"\"", cmd.display(), command.display());
    let mut command_line: Vec<u16> = line.encode_utf16().chain([0]).collect();
    let shell = if is_elevated()? {
        Some(shell_process()?)
    } else {
        None
    };
    let environment = shell.as_ref().map(Environment::of_process).transpose()?;
    let home = std::env::var_os("USERPROFILE").map(PathBuf::from);
    let working_dir = home.filter(|home| home.is_dir()).map(|home| wide(&home));

    let parent = shell.as_ref().map(|s| [s.as_raw_handle()]);
    let mut attributes = AttributeList::new(1)?;
    if let Some(parent) = &parent {
        attributes.set(PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, parent)?;
    }
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.lpAttributeList = attributes.as_ptr();
    let flags = CREATE_NEW_CONSOLE | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT;
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: all strings are NUL-terminated, the command line is writable, and
    // every buffer, including those the attributes refer to, outlives the call.
    let ok = unsafe {
        CreateProcessW(
            application.as_ptr(),
            command_line.as_mut_ptr(),
            null(),
            null(),
            0,
            flags,
            environment.as_ref().map_or(null(), Environment::as_ptr),
            working_dir.as_ref().map_or(null(), |d| d.as_ptr()),
            &raw const startup.StartupInfo,
            &raw mut info,
        )
    };
    if ok == 0 {
        return Err(last_error(t!("opening a terminal")));
    }
    // SAFETY: on success both handles are valid and ours to close.
    unsafe {
        drop(OwnedHandle::from_raw_handle(info.hProcess));
        drop(OwnedHandle::from_raw_handle(info.hThread));
    }
    Ok(())
}

/// Has the command create the program suspended, see [`ConsoleCreator`], and takes
/// it over: it must be a child of the command and run `program`.
fn created_by_command(
    program: &Path,
    command_line: &[u16],
    console: &ConsoleLaunch,
    creator: &ConsoleCreator,
    job: &OwnedHandle,
) -> Result<Suspended> {
    let parent = console_parent(console)?;
    let line = command_line.strip_suffix(&[0]).unwrap_or(command_line);
    let order = ConsoleOrder {
        program: program.to_owned(),
        command_line: String::from_utf16_lossy(line),
        working_dir: console.working_dir.clone(),
    };
    let (pid, tid) = (creator.0)(&order).map_err(BackendError::InvalidArgument)?;
    let access = PROCESS_SET_QUOTA
        | PROCESS_TERMINATE
        | PROCESS_QUERY_LIMITED_INFORMATION
        | PROCESS_SYNCHRONIZE;
    let process = open_process(pid, access)?.ok_or(BackendError::NoSuchProcess(pid))?;
    // From here on, `Doomed` kills the process unless it is accepted.
    let doomed = Doomed(&process);
    let is_child = snapshot()?
        .iter()
        .any(|&(child, parent)| child == pid && parent == console.parent);
    if !is_child {
        return Err(BackendError::InvalidArgument(tf!(
            "process {pid} was not started by the command",
            pid
        )));
    }
    // SAFETY: no preconditions; a null handle means failure.
    let raw = unsafe {
        OpenThread(
            THREAD_SUSPEND_RESUME | THREAD_QUERY_LIMITED_INFORMATION,
            0,
            tid,
        )
    };
    let main_thread = owned(raw).ok_or_else(|| last_error(t!("taking over the program")))?;
    // SAFETY: a valid thread handle with query access.
    if unsafe { GetProcessIdOfThread(main_thread.as_raw_handle()) } != pid {
        return Err(BackendError::InvalidArgument(tf!(
            "process {pid} was not started by the command",
            pid
        )));
    }
    // SAFETY: valid handles; the process is suspended, so nothing of it ran yet.
    if unsafe { AssignProcessToJobObject(job.as_raw_handle(), process.as_raw_handle()) } == 0 {
        return Err(last_error(t!("taking over the program")));
    }
    let parent_handle = Some(duplicate_for_waiting(&process, &parent)?);
    doomed.accept();
    Ok(Suspended {
        pid,
        process,
        main_thread,
        resumed: false,
        parent_handle,
    })
}

fn create_process(program: &Path, spec: &LaunchSpec, job: &OwnedHandle) -> Result<Suspended> {
    let application = wide(program);
    let mut command_line = command_line(program, &spec.args)?;
    let console = spec.console.as_ref();
    if let Some(console) = console {
        if console.raw_args.contains('\0') {
            return Err(BackendError::InvalidArgument(
                t!("an argument contains an invalid character").into(),
            ));
        }
        // As typed: programs parse their command line in different ways.
        let raw = console.raw_args.trim();
        if !raw.is_empty() {
            command_line.pop();
            command_line.push(u16::from(b' '));
            command_line.extend(raw.encode_utf16());
            command_line.push(0);
        }
    }
    if let Some(console) = console
        && let Some(creator) = &console.creator
    {
        return created_by_command(program, &command_line, console, creator, job);
    }
    let working_dir = match console {
        Some(console) => Some(wide(&console.working_dir)),
        None => spec.working_dir.as_ref().map(wide),
    };

    // The agent runs elevated but the app must not. With the desktop shell as its
    // parent, the app gets the signed-in user's normal token instead of ours. A
    // command typed in a terminal is the parent itself, and passes on its console.
    let shell = match console {
        Some(console) => Some(console_parent(console)?),
        None if is_elevated()? => Some(shell_process()?),
        None => None,
    };
    let environment = match console {
        Some(console) => Some(Environment::from_list(&console.environment)),
        None => shell.as_ref().map(Environment::of_process).transpose()?,
    };

    // These arrays must outlive `attributes`, which stores pointers to them.
    let job_list = [job.as_raw_handle()];
    let parent = shell.as_ref().map(|s| [s.as_raw_handle()]);
    let mut attributes = AttributeList::new(2)?;
    // Joining the job at creation leaves no moment in which the app is outside it.
    attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &job_list)?;
    if let Some(parent) = &parent {
        attributes.set(PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, parent)?;
    }

    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.lpAttributeList = attributes.as_ptr();
    // Console programs need their own console: with the shell as parent they
    // cannot attach to ours and would die with STATUS_DLL_INIT_FAILED.
    let mut flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT;
    if let Some(console) = console {
        // The handles are those of the parent, which made them inheritable.
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = console.stdio[0] as HANDLE;
        startup.StartupInfo.hStdOutput = console.stdio[1] as HANDLE;
        startup.StartupInfo.hStdError = console.stdio[2] as HANDLE;
    } else {
        flags |= CREATE_NEW_CONSOLE;
    }
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: all strings are NUL-terminated, the command line is writable, and
    // every buffer, including those the attributes refer to, outlives the call.
    let ok = unsafe {
        CreateProcessW(
            application.as_ptr(),
            command_line.as_mut_ptr(),
            null(),
            null(),
            // Inherited from the parent named in the attributes, not from us.
            i32::from(console.is_some()),
            flags,
            environment.as_ref().map_or(null(), Environment::as_ptr),
            working_dir.as_ref().map_or(null(), |d| d.as_ptr()),
            &raw const startup.StartupInfo,
            &raw mut info,
        )
    };
    if ok == 0 {
        return Err(last_error(&tf!("launching {}", program.display())));
    }
    // SAFETY: on success both handles are valid and ours to close.
    let (process, main_thread) = unsafe {
        (
            OwnedHandle::from_raw_handle(info.hProcess),
            OwnedHandle::from_raw_handle(info.hThread),
        )
    };
    let parent_handle = match (console, &shell) {
        (Some(_), Some(parent)) => Some(duplicate_for_waiting(&process, parent)?),
        _ => None,
    };
    Ok(Suspended {
        pid: info.dwProcessId,
        process,
        main_thread,
        resumed: false,
        parent_handle,
    })
}

/// The process of the command that the user typed, if it still is the same one.
fn console_parent(console: &ConsoleLaunch) -> Result<OwnedHandle> {
    let access = PROCESS_CREATE_PROCESS | PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION;
    let parent =
        open_process(console.parent, access)?.ok_or(BackendError::NoSuchProcess(console.parent))?;
    if created_at(&parent) != Some(console.parent_created) || has_exited(&parent) {
        return Err(BackendError::NoSuchProcess(console.parent));
    }
    if token_is_elevated(&open_token(parent.as_raw_handle(), TOKEN_QUERY)?)? {
        return Err(BackendError::InvalidArgument(
            t!("the command runs with administrator rights, so the program was not started").into(),
        ));
    }
    Ok(parent)
}

/// A handle in `parent` that lets it wait for `process` and read its exit code.
fn duplicate_for_waiting(process: &OwnedHandle, parent: &OwnedHandle) -> Result<u64> {
    let mut copy = null_mut();
    // SAFETY: valid handles; the copy belongs to `parent` from now on.
    let ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            process.as_raw_handle(),
            parent.as_raw_handle(),
            &raw mut copy,
            PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            0,
        )
    };
    if ok == 0 {
        return Err(last_error(t!("handing the program over to the terminal")));
    }
    Ok(copy as u64)
}

fn shell_process() -> Result<OwnedHandle> {
    let mut pid = 0;
    // SAFETY: a null window is allowed and leaves `pid` at zero.
    unsafe { GetWindowThreadProcessId(GetShellWindow(), &raw mut pid) };
    let access = PROCESS_CREATE_PROCESS | PROCESS_QUERY_LIMITED_INFORMATION;
    let shell = match pid {
        0 => None,
        _ => open_process(pid, access)?,
    };
    shell.ok_or(BackendError::Unsupported(t!(
        "launching without the Windows desktop: the app would get administrator rights"
    )))
}

/// An environment block for a new process.
enum Environment {
    /// The default environment of another process's user.
    System(*mut core::ffi::c_void),
    Own(Vec<u16>),
}

impl Environment {
    fn of_process(process: &OwnedHandle) -> Result<Self> {
        let token = open_token(process.as_raw_handle(), TOKEN_QUERY | TOKEN_DUPLICATE)?;
        let mut block = null_mut();
        // SAFETY: valid token and out pointer.
        if unsafe { CreateEnvironmentBlock(&raw mut block, token.as_raw_handle(), 0) } == 0 {
            return Err(last_error(t!("preparing the environment of the user")));
        }
        Ok(Self::System(block))
    }

    /// Windows expects the names sorted, without regard to case.
    fn from_list(variables: &[(String, String)]) -> Self {
        let mut sorted: Vec<_> = variables
            .iter()
            .filter(|(name, _)| {
                // Names like `=C:` start with `=`, but have no other.
                let rest = name.chars().skip(1);
                !name.is_empty() && !rest.clone().any(|c| c == '=' || c == '\0')
            })
            .filter(|(_, value)| !value.contains('\0'))
            .collect();
        sorted.sort_by_key(|(name, _)| name.to_uppercase());
        let mut block = Vec::new();
        for (name, value) in sorted {
            block.extend(format!("{name}={value}").encode_utf16());
            block.push(0);
        }
        if block.is_empty() {
            block.push(0);
        }
        block.push(0);
        Self::Own(block)
    }

    fn as_ptr(&self) -> *const core::ffi::c_void {
        match self {
            Self::System(block) => block.cast_const(),
            Self::Own(block) => block.as_ptr().cast(),
        }
    }
}

impl Drop for Environment {
    fn drop(&mut self) {
        if let Self::System(block) = self {
            // SAFETY: allocated by CreateEnvironmentBlock.
            unsafe { DestroyEnvironmentBlock(*block) };
        }
    }
}

struct AttributeList(Vec<usize>);

impl AttributeList {
    fn new(count: u32) -> Result<Self> {
        let mut size = 0;
        // SAFETY: a null list only queries the required size, "failing" by design.
        unsafe { InitializeProcThreadAttributeList(null_mut(), count, 0, &raw mut size) };
        let mut buffer = vec![0usize; size.div_ceil(size_of::<usize>())];
        // SAFETY: the buffer has at least `size` bytes.
        let ok = unsafe {
            InitializeProcThreadAttributeList(buffer.as_mut_ptr().cast(), count, 0, &raw mut size)
        };
        if ok == 0 {
            return Err(last_error(t!("preparing the process parameters")));
        }
        Ok(Self(buffer))
    }

    fn as_ptr(&mut self) -> *mut core::ffi::c_void {
        self.0.as_mut_ptr().cast()
    }

    /// The list keeps a pointer to `handles`, which must outlive its use.
    fn set(&mut self, attribute: u32, handles: &[HANDLE]) -> Result<()> {
        // SAFETY: the list is initialized and `handles` is a valid buffer.
        let ok = unsafe {
            UpdateProcThreadAttribute(
                self.as_ptr(),
                0,
                attribute as usize,
                handles.as_ptr().cast(),
                size_of_val(handles),
                null_mut(),
                null(),
            )
        };
        if ok == 0 {
            return Err(last_error(t!("setting the process parameters")));
        }
        Ok(())
    }
}

impl Drop for AttributeList {
    fn drop(&mut self) {
        // SAFETY: initialized in `new`.
        unsafe { DeleteProcThreadAttributeList(self.as_ptr()) };
    }
}

fn command_line(program: &Path, args: &[String]) -> Result<Vec<u16>> {
    if args.iter().any(|a| a.contains('\0')) {
        return Err(BackendError::InvalidArgument(
            t!("an argument contains an invalid character").into(),
        ));
    }
    // A path cannot contain quotes, so plain quoting is enough for the program.
    let mut line = vec![u16::from(b'"')];
    line.extend(wide(program));
    line.pop();
    line.push(u16::from(b'"'));
    for arg in args {
        line.push(u16::from(b' '));
        line.extend(quote(arg).encode_utf16());
    }
    line.push(0);
    Ok(line)
}

/// The arguments as one command line, without the program.
fn join_arguments(args: &[String]) -> Result<String> {
    if args.iter().any(|a| a.contains('\0')) {
        return Err(BackendError::InvalidArgument(
            t!("an argument contains an invalid character").into(),
        ));
    }
    let quoted: Vec<_> = args.iter().map(|arg| quote(arg)).collect();
    Ok(quoted.join(" "))
}

/// Quotes an argument the way `CommandLineToArgvW` and the C runtime parse it:
/// backslashes are literal unless they precede a quote.
fn quote(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\x0b', '"']) {
        return arg.to_owned();
    }
    let mut quoted = String::from('"');
    let mut backslashes = 0;
    for c in arg.chars() {
        if c == '"' {
            quoted.extend(std::iter::repeat_n('\\', backslashes + 1));
        }
        backslashes = if c == '\\' { backslashes + 1 } else { 0 };
        quoted.push(c);
    }
    quoted.extend(std::iter::repeat_n('\\', backslashes));
    quoted.push('"');
    quoted
}

/// All processes as `(pid, parent pid)`.
fn snapshot() -> Result<Vec<(ProcessId, ProcessId)>> {
    let entries = entries()?;
    Ok(entries
        .iter()
        .map(|entry| (entry.th32ProcessID, entry.th32ParentProcessID))
        .collect())
}

/// Ends every other process that runs `program`. Only for the hosts of the browser
/// extension, which have nothing to restore: a protecting Argus must be closed first.
pub fn end_others(program: &Path) -> Result<()> {
    let is_meant = |image: PathBuf| crate::config::same_image(&image, program);
    for (pid, _) in snapshot()? {
        if pid == 0
            || pid == std::process::id()
            || !image_of(pid).ok().flatten().is_some_and(is_meant)
        {
            continue;
        }
        let access = PROCESS_SYNCHRONIZE | PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION;
        let Some(process) = open_process(pid, access)? else {
            continue;
        };
        // The number may have passed to another process since.
        if !process_image(&process).is_ok_and(is_meant) {
            continue;
        }
        // SAFETY: the handle is open until the end of this round, with these rights.
        unsafe {
            TerminateProcess(process.as_raw_handle(), 0);
            WaitForSingleObject(process.as_raw_handle(), 5_000);
        }
    }
    Ok(())
}

/// The executables of the processes that started `pid`, nearest first, at most `depth`
/// of them. A parent that was created after its child holds a reused number, which
/// ends the chain, and so does one that cannot be read.
pub fn ancestor_images(pid: ProcessId, depth: usize) -> Vec<PathBuf> {
    let Ok(all) = snapshot() else {
        return Vec::new();
    };
    let created = |pid| {
        open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION)
            .ok()
            .flatten()
    };
    let mut images = Vec::new();
    let mut child_created = created(pid).as_ref().and_then(created_at);
    let mut child = pid;
    for _ in 0..depth {
        let Some(&(_, parent)) = all.iter().find(|(pid, _)| *pid == child) else {
            break;
        };
        let Some(handle) = (parent != 0).then(|| created(parent)).flatten() else {
            break;
        };
        let parent_created = created_at(&handle);
        if let (Some(parent), Some(child)) = (parent_created, child_created)
            && parent > child
        {
            break;
        }
        let Ok(image) = image_path(&handle) else {
            break;
        };
        images.push(image);
        child = parent;
        child_created = parent_created;
    }
    images
}

/// Processes of the interpreter `runtime` that run `script`.
pub fn running_script(runtime: &Path, script: &Path) -> Vec<ProcessId> {
    let Some(name) = runtime
        .file_name()
        .map(|name| fold_case(&name.to_string_lossy()))
    else {
        return Vec::new();
    };
    let Ok(entries) = entries() else {
        return Vec::new();
    };
    entries
        .iter()
        .filter(|entry| {
            let length = entry.szExeFile.iter().position(|&c| c == 0);
            let file = &entry.szExeFile[..length.unwrap_or(entry.szExeFile.len())];
            fold_case(&String::from_utf16_lossy(file)) == name
        })
        .map(|entry| entry.th32ProcessID)
        .filter(|&pid| {
            image_of(pid)
                .ok()
                .flatten()
                .is_some_and(|i| same_path(&i, runtime))
        })
        .filter(|&pid| command_line_of(pid).is_some_and(|line| mentions(&line, script)))
        .collect()
}

/// Whether a command line names `script`. Launchers write its path in many ways,
/// with doubled or forward slashes, so the last three parts of it are compared.
fn mentions(line: &str, script: &Path) -> bool {
    let tidy = |text: &str| {
        let text = fold_case(text).replace('/', "\\");
        let mut tidy = String::with_capacity(text.len());
        for c in text.chars() {
            if !(c == '\\' && tidy.ends_with('\\')) {
                tidy.push(c);
            }
        }
        tidy
    };
    let parts: Vec<String> = script
        .components()
        .filter_map(|part| match part {
            std::path::Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        return false;
    }
    let start = parts.len().saturating_sub(3);
    let tail = tidy(&parts[start..].join("\\"));
    tidy(line).contains(&tail)
}

/// The command line of a process, if it may be read.
fn command_line_of(pid: ProcessId) -> Option<String> {
    let process = open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION).ok()??;
    let mut needed = 0;
    // SAFETY: a query with no buffer only reports the size it needs.
    unsafe {
        NtQueryInformationProcess(
            process.as_raw_handle(),
            PROCESS_COMMAND_LINE,
            null_mut(),
            0,
            &raw mut needed,
        )
    };
    if (needed as usize) < size_of::<UnicodeString>() {
        return None;
    }
    // In pieces of eight bytes, which aligns it for the structure.
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
    let length = u32::try_from(buffer.len() * 8).ok()?;
    // SAFETY: `buffer` is writable for `length` bytes and suitably aligned.
    let status = unsafe {
        NtQueryInformationProcess(
            process.as_raw_handle(),
            PROCESS_COMMAND_LINE,
            buffer.as_mut_ptr().cast(),
            length,
            &raw mut needed,
        )
    };
    if status < 0 {
        return None;
    }
    // SAFETY: on success the buffer starts with the string, whose characters follow
    // it inside the same buffer.
    let text = unsafe {
        let string = &*buffer.as_ptr().cast::<UnicodeString>();
        if string.buffer.is_null() {
            return None;
        }
        std::slice::from_raw_parts(string.buffer, usize::from(string.length) / 2)
    };
    Some(String::from_utf16_lossy(text))
}

fn entries() -> Result<Vec<PROCESSENTRY32W>> {
    // SAFETY: no pointer arguments.
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    let snapshot = owned(raw).ok_or_else(|| last_error(t!("reading the list of processes")))?;
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut processes = Vec::new();
    // SAFETY: valid snapshot handle, and `dwSize` is set as required.
    let mut more = unsafe { Process32FirstW(snapshot.as_raw_handle(), &raw mut entry) };
    if more == 0 {
        return Err(last_error(t!("reading the list of processes")));
    }
    while more != 0 {
        processes.push(entry);
        // SAFETY: as above.
        more = unsafe { Process32NextW(snapshot.as_raw_handle(), &raw mut entry) };
    }
    Ok(processes)
}

/// Returns `None` if there is no such process.
pub fn open_process(pid: ProcessId, access: u32) -> Result<Option<OwnedHandle>> {
    // SAFETY: no pointer arguments.
    let raw = unsafe { OpenProcess(access, 0, pid) };
    if let Some(handle) = owned(raw) {
        return Ok(Some(handle));
    }
    // SAFETY: no preconditions.
    if unsafe { GetLastError() } == ERROR_INVALID_PARAMETER {
        return Ok(None);
    }
    Err(last_error(&tf!("opening process {pid}", pid)))
}

pub fn open_token(process: HANDLE, access: u32) -> Result<OwnedHandle> {
    let mut token = null_mut();
    // SAFETY: valid process handle and out pointer.
    if unsafe { OpenProcessToken(process, access, &raw mut token) } == 0 {
        return Err(last_error(t!("opening the rights of a process")));
    }
    // SAFETY: on success the token handle is valid and ours to close.
    Ok(unsafe { OwnedHandle::from_raw_handle(token) })
}

/// Accounts hold their privileges disabled, so one is switched on for just one call.
/// `needed_for` is what to tell the user if the account lacks it.
pub fn with_privilege<T>(
    name: PCWSTR,
    needed_for: &'static str,
    action: impl FnOnce() -> Result<T>,
) -> Result<T> {
    // SAFETY: GetCurrentProcess returns a pseudo handle that is always valid.
    let token = open_token(
        unsafe { GetCurrentProcess() },
        TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
    )?;
    let mut entry = LUID_AND_ATTRIBUTES::default();
    // SAFETY: callers pass one of the constant names. Valid out pointer.
    if unsafe { LookupPrivilegeValueW(null(), name, &raw mut entry.Luid) } == 0 {
        return Err(last_error(needed_for));
    }
    let adjust = |attributes| {
        let privileges = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Attributes: attributes,
                ..entry
            }],
        };
        // The call also "succeeds" when the account lacks the privilege; only the
        // last error tells.
        // SAFETY: valid token and a complete structure.
        unsafe {
            AdjustTokenPrivileges(
                token.as_raw_handle(),
                0,
                &raw const privileges,
                0,
                null_mut(),
                null_mut(),
            ) != 0
                && GetLastError() == ERROR_SUCCESS
        }
    };
    if !adjust(SE_PRIVILEGE_ENABLED) {
        return Err(BackendError::InsufficientPrivileges(needed_for));
    }
    let result = action();
    adjust(0);
    result
}

fn owned(raw: HANDLE) -> Option<OwnedHandle> {
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return None;
    }
    // SAFETY: callers pass a handle just returned to them by the OS.
    Some(unsafe { OwnedHandle::from_raw_handle(raw) })
}

pub fn creation_time(pid: ProcessId) -> Option<u64> {
    let handle = open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION).ok()??;
    created_at(&handle)
}

fn created_at(process: &OwnedHandle) -> Option<u64> {
    let [mut created, mut exited, mut kernel, mut user] = [FILETIME::default(); 4];
    // SAFETY: valid handle and out pointers.
    let ok = unsafe {
        GetProcessTimes(
            process.as_raw_handle(),
            &raw mut created,
            &raw mut exited,
            &raw mut kernel,
            &raw mut user,
        )
    };
    (ok != 0).then(|| u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime))
}

/// The handle needs `PROCESS_SYNCHRONIZE` access.
fn has_exited(process: &OwnedHandle) -> bool {
    // SAFETY: valid handle; a zero timeout only polls.
    unsafe { WaitForSingleObject(process.as_raw_handle(), 0) == WAIT_OBJECT_0 }
}

fn image_path(process: &OwnedHandle) -> Result<PathBuf> {
    let mut buffer = vec![0u16; 32_768];
    let mut length = buffer.len() as u32;
    // SAFETY: `length` is the buffer's capacity in characters.
    let ok = unsafe {
        QueryFullProcessImageNameW(
            process.as_raw_handle(),
            PROCESS_NAME_WIN32,
            buffer.as_mut_ptr(),
            &raw mut length,
        )
    };
    if ok == 0 {
        return Err(last_error(t!("reading the path of a program")));
    }
    Ok(String::from_utf16_lossy(&buffer[..length as usize]).into())
}

pub fn same_path(a: &Path, b: &Path) -> bool {
    fold_case(&a.to_string_lossy()) == fold_case(&b.to_string_lossy())
}

fn nt_error(context: &str, status: i32) -> BackendError {
    // SAFETY: no pointer arguments.
    os_error(context, unsafe { RtlNtStatusToDosError(status) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_that_a_browser_keeps_running_can_be_replaced() {
        use std::os::windows::process::CommandExt;
        let folder = tempfile::tempdir().unwrap();
        let system = std::env::var_os("SystemRoot").unwrap();
        let ping = Path::new(&system).join(r"System32\ping.exe");
        let program = folder.path().join("host.exe");
        std::fs::copy(ping, &program).unwrap();
        let mut host = std::process::Command::new(&program)
            .args(["-n", "60", "127.0.0.1"])
            .creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW)
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let fresh = folder.path().join("host.new");
        std::fs::write(&fresh, "new").unwrap();
        std::fs::rename(&fresh, &program).expect_err("Windows keeps a running file");
        // As Windows writes it: the temporary folder may have a short name.
        let image = image_of(host.id()).unwrap().unwrap();
        end_others(&image).unwrap();
        assert!(host.try_wait().unwrap().is_some());
        std::fs::rename(&fresh, &program).unwrap();
    }

    #[test]
    fn the_command_line_of_a_process_can_be_read() {
        let line = command_line_of(std::process::id()).unwrap();
        let own = std::env::current_exe().unwrap();
        assert!(mentions(&line, &own), "{line}");
    }

    #[test]
    fn a_script_is_found_in_command_lines_however_its_path_is_written() {
        let script =
            Path::new(r"C:\Users\a\AppData\Roaming\npm\node_modules\@openai\codex\bin\codex.js");
        assert!(mentions(
            r#""C:\Program Files\nodejs\node.exe"  "C:\Users\a\AppData\Roaming\npm\\node_modules\@openai\codex\bin\codex.js" exec"#,
            script
        ));
        assert!(mentions(
            "node c:/users/a/appdata/roaming/npm/node_modules/@OpenAI/codex/bin/codex.js",
            script
        ));
        assert!(!mentions(
            r"node C:\Users\a\AppData\Roaming\npm\node_modules\other\bin\codex.js",
            script
        ));
        assert!(!mentions("node", Path::new("")));
    }

    #[test]
    fn tree_walk_follows_descendants_only() {
        let processes = [(10, 1), (11, 10), (12, 11), (20, 1)];
        let pids: Vec<_> = collect_tree(10, &processes, |_| None)
            .iter()
            .map(|t| t.pid)
            .collect();
        assert_eq!(pids, [10, 11, 12]);
        assert!(collect_tree(99, &processes, |_| None).is_empty());
    }

    #[test]
    fn tree_walk_ignores_reused_parent_pids() {
        // 11 names 10 as its parent but is older, so its real parent was an
        // earlier process with the same PID.
        let created = |pid| Some(if pid == 11 { 5 } else { 50 });
        let tree = collect_tree(10, &[(10, 1), (11, 10), (12, 10)], created);
        let pids: Vec<_> = tree.iter().map(|t| t.pid).collect();
        assert_eq!(pids, [10, 12]);
    }

    #[test]
    fn tree_walk_excludes_the_agent_and_survives_cycles() {
        let me = std::process::id();
        let tree = collect_tree(10, &[(10, 11), (11, 10), (me, 10)], |_| None);
        assert!(tree.len() == 2 && tree.iter().all(|t| t.pid != me));
    }

    /// Only opens the process and never suspends it.
    #[test]
    fn administrators_reach_processes_of_the_system() {
        let is_winlogon = |pid: &ProcessId| {
            let image = image_of(*pid).ok().flatten();
            image.is_some_and(|image| image.ends_with("winlogon.exe"))
        };
        let mut pids = snapshot().unwrap().into_iter().map(|(pid, _)| pid);
        // Only administrators can see where it lies.
        let Some(pid) = pids.find(is_winlogon) else {
            assert!(!is_elevated().unwrap());
            return;
        };
        let opened = open_to_suspend(pid);
        assert_eq!(opened.is_ok(), is_elevated().unwrap(), "{opened:?}");
    }

    #[test]
    fn arguments_are_quoted_for_the_c_runtime() {
        assert_eq!(quote("plain"), "plain");
        assert_eq!(quote(""), r#""""#);
        assert_eq!(quote("a b"), r#""a b""#);
        assert_eq!(quote(r#"a"b"#), r#""a\"b""#);
        assert_eq!(quote(r"C:\a b\"), r#""C:\a b\\""#);
        assert_eq!(quote(r#"a\" b"#), r#""a\\\" b""#);
        assert!(command_line(Path::new("x"), &["a\0b".into()]).is_err());
    }

    #[test]
    fn arguments_of_a_store_app_become_one_line() {
        let args = ["--a".to_owned(), "b c".to_owned()];
        assert_eq!(join_arguments(&args).unwrap(), r#"--a "b c""#);
        assert_eq!(join_arguments(&[]).unwrap(), "");
        assert!(join_arguments(&["a\0".to_owned()]).is_err());
    }
}
