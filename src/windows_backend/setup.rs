//! Argus puts itself into Program Files, brings the copy there up to date and removes
//! it again. `Argus.exe` is its own installer, so there is one file to download.

use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use std::time::Duration;

use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance, IPersistFile};
use windows::Win32::UI::Shell::{
    FOLDERID_CommonPrograms, FOLDERID_LocalAppData, FOLDERID_ProgramData, FOLDERID_System,
    IShellLinkW, ShellLink,
};
use windows::core::{HSTRING, Interface};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, WAIT_OBJECT_0};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, SYNCHRONIZE, VS_FIXEDFILEINFO, VerQueryValueW,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_SZ, RegCloseKey, RegDeleteTreeW,
    RegOpenKeyExW, RegSetKeyValueW,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, PROCESS_TERMINATE, TerminateProcess, WaitForSingleObject,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    ENDSESSION_CLOSEAPP, FindWindowExW, GetWindowThreadProcessId, SMTO_NORMAL, SendMessageTimeoutW,
    WM_ENDSESSION,
};
use windows_sys::core::w;

use super::autostart::{
    self, HIDDEN, com, file_of, install, installed_program, io_failed, known_folder, own_program,
};
use super::process::{end_others, image_of, is_elevated, open_process};
use super::{check_protected, os_error, termination, wide};
use crate::backend::{BackendError, Result};
use crate::config::same_image;

/// The list of installed apps in the settings of Windows.
const LIST: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Argus";
const SHORTCUT: &str = "Argus.lnk";
const HOMEPAGE: &str = "https://github.com/kirnalamov/argus";

/// Opens the window that removes Argus.
pub const UNINSTALL: &str = "--uninstall";

pub use crate::update::Version;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Installed {
    pub version: Version,
    /// The running program is the installed one.
    pub is_this: bool,
}

pub fn own_version() -> Version {
    let mut parts = env!("CARGO_PKG_VERSION").split('.');
    [(); 3].map(|()| parts.next().and_then(|p| p.parse().ok()).unwrap_or(0))
}

/// The copy in Program Files, also if only the switch for autostart put it there.
pub fn installed() -> Result<Option<Installed>> {
    let program = installed_program()?;
    if !program.is_file() {
        return Ok(None);
    }
    Ok(Some(Installed {
        version: version_of(&program).unwrap_or_default(),
        is_this: same_image(&program, &own_program()?),
    }))
}

pub(super) fn version_of(program: &Path) -> Option<Version> {
    let name = wide(program);
    // SAFETY: the buffer has the size that Windows asks for, and the result points into
    // it. The structure is copied out before the buffer goes.
    unsafe {
        let size = GetFileVersionInfoSizeW(name.as_ptr(), null_mut());
        if size == 0 {
            return None;
        }
        let mut data = vec![0_u8; size as usize];
        if GetFileVersionInfoW(name.as_ptr(), 0, size, data.as_mut_ptr().cast()) == 0 {
            return None;
        }
        let (mut found, mut length) = (null_mut(), 0);
        let ok = VerQueryValueW(
            data.as_ptr().cast(),
            w!("\\"),
            &raw mut found,
            &raw mut length,
        );
        if ok == 0 || (length as usize) < size_of::<VS_FIXEDFILEINFO>() {
            return None;
        }
        let info = found.cast::<VS_FIXEDFILEINFO>().read_unaligned();
        let (high, low) = (info.dwProductVersionMS, info.dwProductVersionLS);
        Some([(high >> 16) as u16, high as u16, (low >> 16) as u16])
    }
}

pub(super) fn need_administrator() -> Result<()> {
    if is_elevated()? {
        Ok(())
    } else {
        Err(BackendError::InsufficientPrivileges(t!(
            "installing and removing Argus"
        )))
    }
}

/// Installs the running program, or replaces another version with it. Settings stay.
/// Returns whether Argus was running; then it runs again.
pub fn set_up(with_windows: bool) -> Result<bool> {
    need_administrator()?;
    // Argus may have been told to use other settings than the usual ones.
    let file = autostart::task()?.as_deref().and_then(file_of);
    let own = own_program()?;
    let program = installed_program()?;
    let mut was_running = false;
    let installed = install(&own, &program, || {
        was_running = close_running()?;
        Ok(())
    });
    let result = installed.and_then(|()| {
        super::extension::place_or_warn();
        make_shortcut(&shortcut()?, &program)?;
        list(HKEY_LOCAL_MACHINE, LIST, &program)?;
        if with_windows {
            autostart::create_task(&program, file.as_deref())
        } else {
            autostart::delete_task()
        }
    });
    // Also after an error: the former version still protects better than none.
    if was_running && program.is_file() {
        let started = start(&program, file.as_deref(), true);
        result?;
        started?;
    } else {
        result?;
    }
    Ok(was_running)
}

/// Starts the installed program, or brings up its window if it runs already. It gets the
/// rights of this one.
pub fn open_installed() -> Result<()> {
    let file = autostart::task()?.as_deref().and_then(file_of);
    start(&installed_program()?, file.as_deref(), false)
}

fn start(program: &Path, file: Option<&Path>, hidden: bool) -> Result<()> {
    let mut command = Command::new(program);
    command.args(hidden.then_some(HIDDEN)).args(file);
    if let Some(folder) = program.parent() {
        command.current_dir(folder);
    }
    let started = command.spawn();
    started
        .map(drop)
        .map_err(io_failed(tf!("starting {}", program.display())))
}

/// Removes everything that [`set_up`] made. The firewall rules that the user created stay.
///
/// A running program cannot delete its own file. If this is the installed one, call
/// [`remove_own_program`] at the very end.
pub fn remove(with_settings: bool) -> Result<()> {
    need_administrator()?;
    close_running()?;
    super::browser_host::unregister()?;
    super::extension::remove()?;
    // Argus may have been cut off earlier, with the time zone of the exit still set.
    crate::platform_backend()?.restore_environment()?;
    autostart::delete_task()?;
    delete_file(&shortcut()?)?;
    // Commands of console programs would fail without Argus, and their copies
    // would stay cut off.
    super::console::remove_commands()?;
    super::wfp::remove_guards()?;
    if with_settings {
        remove_settings()?;
    }
    let program = installed_program()?;
    // Browsers keep it running for the extension, and with that the file.
    end_others(&program)?;
    if !same_image(&program, &own_program()?) {
        delete_file(&program)?;
        // Only if nothing else is in there.
        let _ = program.parent().map(std::fs::remove_dir);
    }
    // Last, so that the user can try again after an error.
    unlist(HKEY_LOCAL_MACHINE, LIST)
}

fn remove_settings() -> Result<()> {
    let folder = known_folder(&FOLDERID_ProgramData)?.join("argus");
    if folder.is_dir() {
        check_protected(&folder)?;
        let failed = io_failed(tf!("deleting {}", folder.display()));
        std::fs::remove_dir_all(&folder).map_err(failed)?;
    }
    // Only which tips were seen is left there: the former time zone has been restored.
    let own = known_folder(&FOLDERID_LocalAppData)?.join("argus");
    let _ = std::fs::remove_file(own.join("tips.txt"));
    let _ = std::fs::remove_dir(own);
    Ok(())
}

/// A file may stay locked for a moment after its program has ended.
fn delete_file(file: &Path) -> Result<()> {
    let mut tries = 20;
    loop {
        tries -= 1;
        match std::fs::remove_file(file) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) if tries > 0 => std::thread::sleep(Duration::from_millis(250)),
            result => return result.map_err(io_failed(tf!("deleting {}", file.display()))),
        }
    }
}

/// Leaves the deletion to Windows' own command line, which outlives this program.
/// Nothing happens unless this is the installed one.
pub fn remove_own_program() -> Result<()> {
    need_administrator()?;
    let program = installed_program()?;
    if same_image(&program, &own_program()?) {
        delete_later(&program)?;
    }
    Ok(())
}

pub(super) fn delete_later(program: &Path) -> Result<()> {
    // Not from the environment, which any program of the user can change.
    let system = known_folder(&FOLDERID_System)?;
    let folder = program.parent().unwrap_or(program);
    // Once a second, for a minute. The folder goes only if it is empty.
    let script = format!(
        "\"(for /l %i in (1,1,60) do @if exist \"{0}\" (del /f /q \"{0}\" & \"{1}\" -n 2 127.0.0.1)) & rmdir \"{2}\"\"",
        program.display(),
        system.join("ping.exe").display(),
        folder.display(),
    );
    Command::new(system.join("cmd.exe"))
        .raw_arg("/d /s /c")
        .raw_arg(script)
        .current_dir(&system)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map(drop)
        .map_err(io_failed(tf!("deleting {}", program.display())))
}

/// Ends every other Argus the way Windows does when it shuts down: programs are resumed
/// and the settings of Windows restored. Version 0.1 understands this as well.
/// Returns whether there was one.
pub fn close_running() -> Result<bool> {
    close(|_, image| is_argus(image))
}

fn close(is_meant: impl Fn(u32, &Path) -> bool) -> Result<bool> {
    let mut windows = Vec::new();
    let mut window = null_mut();
    loop {
        // SAFETY: a NUL-terminated name, and null or a handle from the call before.
        window = unsafe { FindWindowExW(null_mut(), window, termination::CLASS, null()) };
        if window.is_null() {
            break;
        }
        windows.push(window);
    }
    let mut found = false;
    for window in windows {
        let mut pid = 0;
        // SAFETY: a valid out pointer. Windows checks the handle.
        unsafe { GetWindowThreadProcessId(window, &raw mut pid) };
        if pid == 0
            || pid == std::process::id()
            || !image_of(pid)?.is_some_and(|image| is_meant(pid, &image))
        {
            continue;
        }
        let Some(process) = open_process(pid, SYNCHRONIZE | PROCESS_TERMINATE)? else {
            continue;
        };
        found = true;
        let process = process.as_raw_handle();
        // SAFETY: the handle of the process is open until the end of this round.
        unsafe {
            let answered = SendMessageTimeoutW(
                window,
                WM_ENDSESSION,
                1,
                ENDSESSION_CLOSEAPP as isize,
                SMTO_NORMAL,
                30_000,
                null_mut(),
            );
            if WaitForSingleObject(process, 5_000) == WAIT_OBJECT_0 {
                continue;
            }
            // Ending it in the middle of that would leave programs frozen.
            if answered == 0 {
                return Err(BackendError::InvalidArgument(
                    t!("Argus does not close. Quit it with its icon in the tray and try again.")
                        .into(),
                ));
            }
            // It has restored everything, but version 0.1 stays open.
            TerminateProcess(process, 0);
            WaitForSingleObject(process, 5_000);
        }
    }
    Ok(found)
}

/// Whether a program is a copy of Argus by its name.
pub(super) fn is_argus(image: &Path) -> bool {
    let name = image.file_name().unwrap_or_default().to_string_lossy();
    let name = name.to_lowercase();
    name.starts_with("argus") && name.ends_with(".exe")
}

fn shortcut() -> Result<PathBuf> {
    Ok(known_folder(&FOLDERID_CommonPrograms)?.join(SHORTCUT))
}

fn make_shortcut(file: &Path, program: &Path) -> Result<()> {
    let failed = autostart::failed(t!("creating the entry in the Start menu"));
    let _com = com()?;
    // SAFETY: plain COM calls on this thread, which has been initialized.
    unsafe {
        let link: IShellLinkW =
            CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).map_err(&failed)?;
        link.SetPath(&HSTRING::from(program)).map_err(&failed)?;
        if let Some(folder) = program.parent() {
            link.SetWorkingDirectory(&HSTRING::from(folder))
                .map_err(&failed)?;
        }
        let saved: IPersistFile = link.cast().map_err(&failed)?;
        saved.Save(&HSTRING::from(file), true).map_err(&failed)
    }
}

/// Keeps the list of Windows right if the copy changes in another way.
pub(super) fn list_again(program: &Path) -> Result<()> {
    if is_installed() {
        list(HKEY_LOCAL_MACHINE, LIST, program)?;
    }
    Ok(())
}

/// Whether Argus was installed, and not only copied for starting with Windows.
pub(super) fn is_installed() -> bool {
    is_listed(HKEY_LOCAL_MACHINE, LIST)
}

fn is_listed(root: HKEY, key: &str) -> bool {
    let key = wide(key);
    let mut handle = null_mut();
    // SAFETY: a NUL-terminated path, and a handle that is closed right away.
    unsafe {
        let code = RegOpenKeyExW(root, key.as_ptr(), 0, KEY_READ, &raw mut handle);
        if code == ERROR_SUCCESS {
            RegCloseKey(handle);
        }
        code == ERROR_SUCCESS
    }
}

fn list(root: HKEY, key: &str, program: &Path) -> Result<()> {
    let key = wide(key);
    let set = |name: &str, kind: u32, data: &[u8]| {
        let name = wide(name);
        // SAFETY: NUL-terminated names, and the length of the data in bytes.
        let code = unsafe {
            RegSetKeyValueW(
                root,
                key.as_ptr(),
                name.as_ptr(),
                kind,
                data.as_ptr().cast(),
                data.len() as u32,
            )
        };
        match code {
            ERROR_SUCCESS => Ok(()),
            code => Err(os_error(t!("adding Argus to the installed apps"), code)),
        }
    };
    let folder = program.parent().unwrap_or(program).display().to_string();
    let program_text = program.display().to_string();
    for (name, text) in [
        ("DisplayName", "Argus"),
        ("DisplayVersion", env!("CARGO_PKG_VERSION")),
        ("DisplayIcon", &program_text),
        ("Publisher", "kirnalamov"),
        ("URLInfoAbout", HOMEPAGE),
        ("InstallLocation", &folder),
        (
            "UninstallString",
            &format!("\"{program_text}\" {UNINSTALL}"),
        ),
    ] {
        let bytes: Vec<u8> = wide(text).into_iter().flat_map(u16::to_le_bytes).collect();
        set(name, REG_SZ, &bytes)?;
    }
    let size = std::fs::metadata(program).map_or(0, |data| data.len() / 1024);
    for (name, number) in [
        ("EstimatedSize", size as u32),
        ("NoModify", 1),
        ("NoRepair", 1),
    ] {
        set(name, REG_DWORD, &number.to_le_bytes())?;
    }
    Ok(())
}

fn unlist(root: HKEY, key: &str) -> Result<()> {
    let key = wide(key);
    // SAFETY: a NUL-terminated path.
    match unsafe { RegDeleteTreeW(root, key.as_ptr()) } {
        ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => Ok(()),
        code => Err(os_error(t!("removing Argus from the installed apps"), code)),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER;

    use super::*;

    #[test]
    fn versions_are_read_and_compared() {
        let system = known_folder(&FOLDERID_System).unwrap();
        assert!(version_of(&system.join("kernel32.dll")).unwrap() >= [6, 1, 0]);
        assert_eq!(version_of(Path::new("Cargo.toml")), None);
        assert!(own_version() > [0, 1, 0]);
        assert!([0, 10, 0] > [0, 9, 9]);
    }

    #[test]
    fn only_argus_is_closed() {
        for (path, is) in [
            (r"C:\Program Files\Argus\Argus.exe", true),
            (r"C:\Downloads\argus (1).exe", true),
            (r"C:\argus\other.exe", false),
        ] {
            assert_eq!(is_argus(Path::new(path)), is, "{path}");
        }
    }

    const CLOSED: &str = "ARGUS_TEST_CLOSED";

    /// Not a test of its own: what [`a_running_argus_restores_everything_before_it_ends`]
    /// starts. Like version 0.1, it does not end by itself.
    #[test]
    fn helper_that_runs_until_it_is_closed() {
        if let Some(file) = std::env::var_os(CLOSED) {
            termination::on_termination(move || std::fs::write(&file, "restored").unwrap())
                .unwrap();
            std::thread::sleep(Duration::from_secs(60));
        }
    }

    #[test]
    fn a_running_argus_restores_everything_before_it_ends() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("closed");
        let mut child = Command::new(own_program().unwrap())
            .args(["--exact", "--test-threads=1"])
            .arg("windows_backend::setup::tests::helper_that_runs_until_it_is_closed")
            .env(CLOSED, &file)
            .stdout(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .unwrap();
        // Never the Argus that may really be running here.
        let is_child = |pid, _: &Path| pid == child.id();
        let start = Instant::now();
        while !close(is_child).unwrap() {
            assert!(start.elapsed() < Duration::from_secs(20));
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(std::fs::read(&file).unwrap(), b"restored");
        assert!(child.try_wait().unwrap().is_some());
        assert!(!close(|pid, _| pid == child.id()).unwrap());
    }

    /// In the part of the registry that belongs to the user, under another name.
    #[test]
    fn windows_lists_the_program_until_it_is_removed() {
        let key = r"SOFTWARE\argus-test-list";
        let program = own_program().unwrap();
        assert!(!is_listed(HKEY_CURRENT_USER, key));
        list(HKEY_CURRENT_USER, key, &program).unwrap();
        assert!(is_listed(HKEY_CURRENT_USER, key));
        unlist(HKEY_CURRENT_USER, key).unwrap();
        assert!(!is_listed(HKEY_CURRENT_USER, key));
        unlist(HKEY_CURRENT_USER, key).unwrap();
    }

    #[test]
    fn the_start_menu_gets_a_working_entry() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join(SHORTCUT);
        let program = own_program().unwrap();
        make_shortcut(&file, &program).unwrap();
        let _com = com().unwrap();
        // SAFETY: plain COM calls; the buffer knows its length.
        let folder = unsafe {
            let link: IShellLinkW =
                CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).unwrap();
            let saved: IPersistFile = link.cast().unwrap();
            saved
                .Load(&HSTRING::from(file.as_path()), Default::default())
                .unwrap();
            let mut path = [0; 1024];
            link.GetWorkingDirectory(&mut path).unwrap();
            super::super::from_wide(&path)
        };
        assert_eq!(Some(Path::new(&folder)), program.parent());
    }

    /// The file stays locked at first, like that of a running program.
    #[test]
    fn a_program_is_deleted_once_it_has_ended() {
        use std::os::windows::fs::OpenOptionsExt;

        let outer = tempfile::tempdir().unwrap();
        let folder = outer.path().join("with (a) space & more");
        std::fs::create_dir(&folder).unwrap();
        let program = folder.join("Argus.exe");
        std::fs::write(&program, "a program").unwrap();
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&program)
            .unwrap();
        delete_later(&program).unwrap();
        std::thread::sleep(Duration::from_millis(1500));
        assert!(program.exists());
        drop(lock);
        let start = Instant::now();
        while folder.exists() {
            assert!(start.elapsed() < Duration::from_secs(20));
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(outer.path().exists());
    }

    #[test]
    fn nothing_is_installed_without_the_rights() {
        if is_elevated().unwrap() {
            return; // Then it would really happen.
        }
        assert!(set_up(false).is_err() && remove(true).is_err() && remove_own_program().is_err());
    }
}
