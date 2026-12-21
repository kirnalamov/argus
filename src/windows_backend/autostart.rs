//! Starting with Windows: a task of the Task Scheduler that runs Argus with
//! administrator rights when the user signs in, without a question each time.
//!
//! Whoever can replace the program of such a task gets those rights as well. So the
//! task never starts the file that the user happened to open, but a copy in a folder
//! that only administrators can change.

use std::path::{Path, PathBuf};

use windows::Win32::Foundation::{E_ACCESSDENIED, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoTaskMemFree,
    CoUninitialize,
};
use windows::Win32::System::TaskScheduler::{
    ITaskFolder, ITaskService, TASK_CREATE_OR_UPDATE, TASK_LOGON_INTERACTIVE_TOKEN, TaskScheduler,
};
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::UI::Shell::{FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, SHGetKnownFolderPath};
use windows::core::{BSTR, Error, GUID};

use super::process::{end_others, is_elevated, user_sid};
use super::{check_protected, create_protected_directory, setup};
use crate::backend::{BackendError, Result};
use crate::config::same_image;

const TASK: &str = "Argus";

/// Starts the dashboard in the tray, without its window.
pub const HIDDEN: &str = "--hidden";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Autostart {
    Off,
    On,
    /// Switched on, but the copy is another version than the one that runs.
    OtherVersion,
}

pub(super) fn failed(context: &str) -> impl Fn(Error) -> BackendError {
    let context = context.to_owned();
    move |error| {
        if error.code() == E_ACCESSDENIED {
            return BackendError::InsufficientPrivileges(t!("autostart"));
        }
        BackendError::Os {
            context: context.clone(),
            source: std::io::Error::other(error.message()),
        }
    }
}

pub(super) fn io_failed(context: String) -> impl FnOnce(std::io::Error) -> BackendError {
    move |source| BackendError::Os { context, source }
}

/// COM on this thread, until it is dropped. Interfaces must be gone by then.
pub struct Com(());

impl Drop for Com {
    fn drop(&mut self) {
        // SAFETY: balances the successful call in `com`.
        unsafe { CoUninitialize() };
    }
}

/// The thread must not have set up COM in another way.
pub fn com() -> Result<Com> {
    // SAFETY: no preconditions.
    let result = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    result.ok().map_err(failed(t!("preparing COM")))?;
    Ok(Com(()))
}

/// Runs `work` with the folder that holds the task.
fn with_folder<T>(work: impl FnOnce(&ITaskFolder) -> Result<T>) -> Result<T> {
    let failed = failed(t!("contacting the Task Scheduler"));
    let _com = com()?;
    // SAFETY: plain COM calls on this thread, which has been initialized.
    unsafe {
        let service: ITaskService =
            CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER).map_err(&failed)?;
        let none = VARIANT::default();
        service
            .Connect(&none, &none, &none, &none)
            .map_err(&failed)?;
        let folder = service.GetFolder(&BSTR::from("\\")).map_err(&failed)?;
        work(&folder)
    }
}

fn is_missing(error: &Error) -> bool {
    [ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND]
        .iter()
        .any(|code| error.code() == code.to_hresult())
}

/// The definition of the task, if there is one that is switched on.
pub(super) fn task() -> Result<Option<String>> {
    with_folder(|folder| {
        // SAFETY: plain COM calls.
        let read = unsafe {
            folder.GetTask(&BSTR::from(TASK)).and_then(|task| {
                Ok((
                    task.Enabled()?.as_bool(),
                    String::from_utf16_lossy(&task.Xml()?),
                ))
            })
        };
        match read {
            Ok((enabled, xml)) => Ok(enabled.then_some(xml)),
            Err(error) if is_missing(&error) => Ok(None),
            Err(error) => Err(failed(t!("reading the autostart task"))(error)),
        }
    })
}

/// Takes a moment: it compares the copy with the running program.
pub fn autostart() -> Result<Autostart> {
    let Some(program) = task()?.as_deref().and_then(command_of) else {
        return Ok(Autostart::Off);
    };
    let own = own_program()?;
    Ok(
        if same_image(&program, &own) || is_same_file(&program, &own) {
            Autostart::On
        } else {
            Autostart::OtherVersion
        },
    )
}

/// Switches it on, or brings the copy up to date. `file` is the configuration, if it
/// is not the usual one.
pub fn enable_autostart(file: Option<&Path>) -> Result<()> {
    if !is_elevated()? {
        return Err(BackendError::InsufficientPrivileges(t!("autostart")));
    }
    let program = installed_program()?;
    install(&own_program()?, &program, || Ok(()))?;
    setup::list_again(&program)?;
    create_task(&program, file)
}

/// Removes the task and the copy, unless that is running or was installed.
pub fn disable_autostart() -> Result<()> {
    delete_task()?;
    let copy = installed_program()?;
    if !setup::is_installed()
        && !same_image(&copy, &own_program()?)
        && std::fs::remove_file(&copy).is_ok()
    {
        // Only if nothing else is in there.
        let _ = copy.parent().map(std::fs::remove_dir);
    }
    Ok(())
}

pub(super) fn create_task(program: &Path, file: Option<&Path>) -> Result<()> {
    let xml = task_xml(program, file, &user_sid()?);
    with_folder(|folder| register(folder, &xml, TASK_CREATE_OR_UPDATE.0))
}

pub(super) fn delete_task() -> Result<()> {
    with_folder(|folder| {
        // SAFETY: a plain COM call.
        match unsafe { folder.DeleteTask(&BSTR::from(TASK), 0) } {
            Err(error) if !is_missing(&error) => {
                Err(failed(t!("deleting the autostart task"))(error))
            }
            _ => Ok(()),
        }
    })
}

fn register(folder: &ITaskFolder, xml: &str, flags: i32) -> Result<()> {
    let none = VARIANT::default();
    // SAFETY: plain COM calls.
    let registered = unsafe {
        folder.RegisterTask(
            &BSTR::from(TASK),
            &BSTR::from(xml),
            flags,
            &none,
            &none,
            TASK_LOGON_INTERACTIVE_TOKEN,
            &none,
        )
    };
    match registered {
        // A check alone succeeds without a task to return.
        Err(error) if error.code().is_err() => {
            Err(failed(t!("creating the autostart task"))(error))
        }
        _ => Ok(()),
    }
}

pub(super) fn own_program() -> Result<PathBuf> {
    std::env::current_exe().map_err(io_failed(t!("finding the file of Argus").into()))
}

/// Not from the environment, which any program of the user can change.
pub(super) fn known_folder(id: &GUID) -> Result<PathBuf> {
    // SAFETY: the returned string is copied before it is freed.
    let folder = unsafe {
        let text = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None)
            .map_err(failed(t!("finding a folder of Windows")))?;
        let folder = text.to_string();
        CoTaskMemFree(Some(text.0.cast()));
        folder.map_err(|e| BackendError::InvalidArgument(e.to_string()))?
    };
    Ok(folder.into())
}

pub(super) fn installed_program() -> Result<PathBuf> {
    let folder = known_folder(&FOLDERID_ProgramFiles)?;
    Ok(folder.join("Argus").join("Argus.exe"))
}

/// Copies the program to `target`, if it is not there yet. `before` runs when only the
/// exchange is left.
pub(super) fn install(
    own: &Path,
    target: &Path,
    before: impl FnOnce() -> Result<()>,
) -> Result<()> {
    if same_image(own, target) {
        return Ok(());
    }
    if let Some(folder) = target.parent() {
        create_protected_directory(folder)?;
    }
    check_protected(target)?;
    if !is_same_file(own, target) {
        let context = || tf!("copying Argus to {}", target.display());
        let fresh = target.with_extension("new");
        std::fs::copy(own, &fresh).map_err(io_failed(context()))?;
        // Browsers keep the old one running for the extension, and with that the file.
        // They start the new one by themselves.
        let exchanged = before()
            .and_then(|()| end_others(target))
            .and_then(|()| std::fs::rename(&fresh, target).map_err(io_failed(context())));
        if exchanged.is_err() {
            let _ = std::fs::remove_file(&fresh);
        }
        exchanged?;
    }
    Ok(())
}

fn is_same_file(a: &Path, b: &Path) -> bool {
    let size = |path: &Path| std::fs::metadata(path).map(|data| data.len()).ok();
    size(a).is_some() && size(a) == size(b) && std::fs::read(a).ok() == std::fs::read(b).ok()
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn unescape(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// The program that a task starts.
fn command_of(xml: &str) -> Option<PathBuf> {
    let (_, rest) = xml.split_once("<Command>")?;
    let (command, _) = rest.split_once("</Command>")?;
    let command = unescape(command.trim());
    Some(command.trim_matches('"').into())
}

/// The configuration that a task names, if it is not the usual one.
pub(super) fn file_of(xml: &str) -> Option<PathBuf> {
    let (_, rest) = xml.split_once("<Arguments>")?;
    let (arguments, _) = rest.split_once("</Arguments>")?;
    let arguments = unescape(arguments);
    let file = arguments.strip_prefix(HIDDEN)?.trim().trim_matches('"');
    (!file.is_empty()).then(|| file.into())
}

/// Without the limits that tasks have by default: on battery, after three days, and
/// with a low priority.
fn task_xml(program: &Path, file: Option<&Path>, user: &str) -> String {
    let program = escape(&program.display().to_string());
    // Windows file names cannot contain quotes.
    let file = file.map(|file| format!(" \"{}\"", file.display()));
    let arguments = escape(&format!("{HIDDEN}{}", file.unwrap_or_default()));
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Starts Argus when you sign in. Switch it off in the settings of Argus.</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>false</AllowHardTerminate>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>4</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{program}</Command>
      <Arguments>{arguments}</Arguments>
    </Exec>
  </Actions>
</Task>"#
    )
}

#[cfg(test)]
mod tests {
    use windows::Win32::System::TaskScheduler::TASK_VALIDATE_ONLY;

    use super::*;

    /// Only checks the definition. Nothing is registered.
    #[test]
    fn windows_accepts_the_task() {
        let program = Path::new(r"C:\Program Files\A & B\Argus.exe");
        let file = Path::new(r"C:\my settings\config.toml");
        let xml = task_xml(program, Some(file), &user_sid().unwrap());
        assert_eq!(command_of(&xml).as_deref(), Some(program));
        assert_eq!(file_of(&xml).as_deref(), Some(file));
        assert_eq!(file_of(&task_xml(program, None, "S-1-5-18")), None);
        assert!(xml.contains(r#"--hidden "C:\my settings\config.toml""#));
        with_folder(|folder| register(folder, &xml, TASK_VALIDATE_ONLY.0)).unwrap();
        let broken = xml.replace("LogonTrigger", "NoSuchTrigger");
        assert!(with_folder(|folder| register(folder, &broken, TASK_VALIDATE_ONLY.0)).is_err());
    }

    #[test]
    fn the_copy_lives_in_program_files() {
        let path = installed_program().unwrap();
        assert!(path.is_absolute() && path.ends_with(r"Argus\Argus.exe"));
    }

    #[test]
    fn an_exchange_that_fails_leaves_the_former_version() {
        // Then the target would belong to administrators, and be replaced.
        if is_elevated().unwrap() {
            return;
        }
        let folder = tempfile::tempdir().unwrap();
        let [own, target] = ["new.exe", "Argus.exe"].map(|name| folder.path().join(name));
        std::fs::write(&own, "new").unwrap();
        std::fs::write(&target, "old").unwrap();
        assert!(install(&own, &target, || panic!("too early")).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"old");
        assert!(install(&target, &target, || panic!("nothing to do")).is_ok());
    }

    #[test]
    fn files_are_compared_by_content() {
        let folder = tempfile::tempdir().unwrap();
        let [a, b, c] = ["a", "b", "c"].map(|name| folder.path().join(name));
        std::fs::write(&a, "one").unwrap();
        std::fs::write(&b, "one").unwrap();
        std::fs::write(&c, "two").unwrap();
        assert!(is_same_file(&a, &b) && !is_same_file(&a, &c));
        assert!(!is_same_file(&a, &folder.path().join("none")));
    }
}
