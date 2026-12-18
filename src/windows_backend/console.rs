//! Console programs on Windows: the copies of interpreters, the commands that
//! terminals find, and the entry in the user's PATH that leads to them.
//!
//! Everything lives under `%ProgramData%\argus`, which only administrators can
//! change, so no other program can swap a copy or a command.

use std::ffi::OsString;
use std::fs;
use std::io::{self, Read};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_EXPAND_SZ, REG_SZ, RegCloseKey,
    RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE,
};
use windows_sys::core::w;

use super::elevation::{check_protected, create_protected_directory};
use super::process::same_path;
use super::{os_error, wide};
use crate::backend::{BackendError, Result};
use crate::config::{Config, ProtectedApp};
use crate::console::{Runtime, pyvenv_value, venv_packages};

/// The file that every command is a link to.
const COMMAND: &str = "argus-command.exe";

fn data_folder() -> Result<PathBuf> {
    let data = std::env::var_os("ProgramData").ok_or_else(|| {
        BackendError::InvalidArgument(t!("the variable ProgramData is not set").into())
    })?;
    Ok(PathBuf::from(data).join("argus"))
}

/// Where the copies of interpreters are, one folder per command.
pub fn copies_folder() -> Result<PathBuf> {
    Ok(data_folder()?.join("console"))
}

/// The folder that the PATH of the system leads to.
pub fn commands_folder() -> Result<PathBuf> {
    Ok(data_folder()?.join("bin"))
}

/// Whether `program` is one of the commands that Argus made.
pub fn is_command(program: &Path) -> bool {
    let (Ok(folder), Some(parent)) = (commands_folder(), program.parent()) else {
        return false;
    };
    same_path(parent, &folder)
}

fn io_failed(action: String) -> impl FnOnce(io::Error) -> BackendError {
    move |source| BackendError::Os {
        context: action,
        source,
    }
}

/// A folder under the protected one of Argus.
fn prepare_folder(folder: &Path) -> Result<()> {
    create_protected_directory(&data_folder()?)?;
    fs::create_dir_all(folder).map_err(io_failed(tf!("creating {}", folder.display())))?;
    check_protected(folder)
}

/// Makes the copy of `runtime` for `command`, or brings it up to date. Returns the
/// executable that the filters cover.
pub fn make_copy(command: &str, runtime: &Path, venv: Option<&Path>) -> Result<PathBuf> {
    let kind = runtime_of(runtime)?;
    let source = runtime.parent().ok_or_else(|| {
        BackendError::InvalidArgument(tf!("“{}” is not a full path", runtime.display()))
    })?;
    let name = runtime.file_name().unwrap_or_default();
    let folder = copies_folder()?.join(command);
    prepare_folder(&folder)?;
    // Python takes the folder above its own for its prefix, as in a virtual environment.
    let programs = if kind == Runtime::Python {
        folder.join("Scripts")
    } else {
        folder.clone()
    };
    fs::create_dir_all(&programs).map_err(io_failed(tf!("creating {}", programs.display())))?;

    let mut files = vec![name.to_owned()];
    if kind == Runtime::Python {
        // python.exe loads python3xx.dll and the C runtime from its own folder.
        let listing =
            fs::read_dir(source).map_err(io_failed(tf!("reading {}", source.display())))?;
        for entry in listing.flatten() {
            let file = entry.file_name();
            if Path::new(&file)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("dll"))
            {
                files.push(file);
            }
        }
    }
    for file in &files {
        refresh(&source.join(file), &programs.join(file))?;
    }
    if kind == Runtime::Python {
        write_python_settings(&folder, source, venv)?;
    }
    Ok(programs.join(name))
}

fn runtime_of(runtime: &Path) -> Result<Runtime> {
    crate::console::runtime_of(runtime).ok_or_else(|| {
        BackendError::InvalidArgument(tf!("Argus cannot make a copy of {}", runtime.display()))
    })
}

/// A copy of Python finds its library through `home`, like a virtual environment.
/// `folder` is the one above its `Scripts`.
fn write_python_settings(folder: &Path, home: &Path, venv: Option<&Path>) -> Result<()> {
    let mut settings = format!("home = {}\n", home.display());
    let packages = folder.join("Lib").join("site-packages");
    match venv {
        Some(venv) => {
            let file = venv.join("pyvenv.cfg");
            let text =
                fs::read_to_string(&file).map_err(io_failed(tf!("reading {}", file.display())))?;
            let system = pyvenv_value(&text, "include-system-site-packages").unwrap_or("false");
            settings.push_str(&format!("include-system-site-packages = {system}\n"));
            fs::create_dir_all(&packages)
                .map_err(io_failed(tf!("creating {}", packages.display())))?;
            // Python adds the folders named in a .pth file to its search path.
            let link = format!("{}\n", venv_packages(venv).display());
            write_if_changed(&packages.join("argus.pth"), link.as_bytes())?;
        }
        None => {
            settings.push_str("include-system-site-packages = true\n");
            let _ = fs::remove_file(packages.join("argus.pth"));
        }
    }
    write_if_changed(&folder.join("pyvenv.cfg"), settings.as_bytes())
}

fn write_if_changed(file: &Path, content: &[u8]) -> Result<()> {
    if fs::read(file).is_ok_and(|old| old == content) {
        return Ok(());
    }
    fs::write(file, content).map_err(io_failed(tf!("writing {}", file.display())))
}

/// Whether the copy is still the same as the interpreter it was made from.
pub fn copy_is_current(copy: &Path, runtime: &Path) -> Result<bool> {
    same_content(copy, runtime)
}

fn same_content(a: &Path, b: &Path) -> Result<bool> {
    let open =
        |file: &Path| fs::File::open(file).map_err(io_failed(tf!("reading {}", file.display())));
    let (mut a_file, mut b_file) = (open(a)?, open(b)?);
    let length = |file: &fs::File| file.metadata().map(|m| m.len()).ok();
    if length(&a_file) != length(&b_file) {
        return Ok(false);
    }
    let mut a_buffer = vec![0; 1 << 20];
    let mut b_buffer = vec![0; 1 << 20];
    loop {
        let read = a_file
            .read(&mut a_buffer)
            .map_err(io_failed(tf!("reading {}", a.display())))?;
        if read == 0 {
            return Ok(true);
        }
        b_file
            .read_exact(&mut b_buffer[..read])
            .map_err(io_failed(tf!("reading {}", b.display())))?;
        if a_buffer[..read] != b_buffer[..read] {
            return Ok(false);
        }
    }
}

/// Puts `source` at `target` unless it is there already. A running program keeps
/// its file, so the old one is moved aside first: that works even while it runs.
fn refresh(source: &Path, target: &Path) -> Result<()> {
    if target.is_file() && same_content(source, target)? {
        return Ok(());
    }
    let fresh = with_suffix(target, ".new");
    fs::copy(source, &fresh).map_err(io_failed(tf!("copying {}", source.display())))?;
    replace(&fresh, target)
}

/// Moves `fresh` to `target`, moving an old `target` aside.
fn replace(fresh: &Path, target: &Path) -> Result<()> {
    if target.exists() {
        let aside = aside_name(target);
        fs::rename(target, &aside).map_err(io_failed(tf!("replacing {}", target.display())))?;
        let _ = fs::remove_file(&aside);
    }
    fs::rename(fresh, target).map_err(io_failed(tf!("replacing {}", target.display())))?;
    remove_old_files(target.parent().unwrap_or(Path::new(".")));
    Ok(())
}

fn with_suffix(file: &Path, suffix: &str) -> PathBuf {
    let mut name = file.file_name().unwrap_or_default().to_owned();
    name.push(suffix);
    file.with_file_name(name)
}

fn aside_name(file: &Path) -> PathBuf {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|time| time.as_nanos())
        .unwrap_or_default();
    with_suffix(file, &format!(".old-{stamp}"))
}

/// Files moved aside earlier, once their programs have ended.
fn remove_old_files(folder: &Path) {
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        if entry.file_name().to_string_lossy().contains(".old-") {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Removes a file, or at least moves it aside if its program still runs.
fn remove_or_set_aside(file: &Path) {
    if fs::remove_file(file).is_err() {
        let _ = fs::rename(file, aside_name(file));
    }
}

/// Turns a program for the Windows desktop into one for the console, which a
/// terminal waits for and gives its console to. Returns false for something that is
/// not a program.
fn for_console(program: &mut [u8]) -> bool {
    const SUBSYSTEM: usize = 68;
    const CONSOLE: u16 = 3;
    let Some(header) = program.get(0x3c..0x40) else {
        return false;
    };
    let header = u32::from_le_bytes(header.try_into().unwrap_or_default()) as usize;
    if program.get(..2) != Some(b"MZ") || program.get(header..header + 4) != Some(b"PE\0\0") {
        return false;
    }
    // The optional header follows the signature and the 20 bytes of the file header.
    let field = header + 4 + 20 + SUBSYSTEM;
    match program.get_mut(field..field + 2) {
        Some(value) => {
            value.copy_from_slice(&CONSOLE.to_le_bytes());
            true
        }
        None => false,
    }
}

/// Makes `commands` the only ones in the commands folder.
pub fn set_commands(commands: &[String]) -> Result<()> {
    let folder = commands_folder()?;
    if commands.is_empty() && !folder.exists() {
        return Ok(());
    }
    prepare_folder(&folder)?;
    let program = std::env::current_exe().map_err(io_failed(t!("finding Argus itself").into()))?;
    let mut bytes = fs::read(&program).map_err(io_failed(tf!("reading {}", program.display())))?;
    if !for_console(&mut bytes) {
        return Err(BackendError::InvalidArgument(tf!(
            "{} is not a Windows program",
            program.display()
        )));
    }
    let base = folder.join(COMMAND);
    let renewed = !fs::read(&base).is_ok_and(|old| old == bytes);
    if renewed && !commands.is_empty() {
        let fresh = with_suffix(&base, ".new");
        fs::write(&fresh, &bytes).map_err(io_failed(tf!("writing {}", fresh.display())))?;
        replace(&fresh, &base)?;
    }
    let wanted: Vec<OsString> = commands.iter().map(|c| format!("{c}.exe").into()).collect();
    for command in &wanted {
        let link = folder.join(command);
        if link.exists() && !renewed {
            continue;
        }
        if link.exists() {
            remove_or_set_aside(&link);
        }
        // A link takes no room. It points to the file of this moment, so after an
        // update of Argus every link is made again.
        if fs::hard_link(&base, &link).is_err() {
            fs::copy(&base, &link).map_err(io_failed(tf!("writing {}", link.display())))?;
        }
    }
    for entry in fs::read_dir(&folder).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let is_wanted = wanted.iter().any(|w| w.eq_ignore_ascii_case(&name));
        if !is_wanted && (name != COMMAND || commands.is_empty()) {
            remove_or_set_aside(&entry.path());
        }
    }
    remove_old_files(&folder);
    Ok(())
}

const SYSTEM_ENVIRONMENT: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";

/// Puts the commands folder at the front of the PATH of the system, or takes it
/// out. Windows puts the PATH of the system before the user's, so there no program
/// installed for all users comes before a command of Argus.
pub fn set_path_entry(present: bool) -> Result<()> {
    let folder = commands_folder()?;
    if present {
        // Every process searches it first: only administrators may change it.
        check_protected(&data_folder()?)?;
        check_protected(&folder)?;
    }
    let key = Key::open_in(
        HKEY_LOCAL_MACHINE,
        SYSTEM_ENVIRONMENT,
        KEY_QUERY_VALUE | KEY_SET_VALUE,
    )?;
    let (old, kind) = key.read("Path")?;
    let Some(new) = with_entry(
        old.as_deref().unwrap_or(""),
        &folder.to_string_lossy(),
        present,
    ) else {
        return Ok(());
    };
    // The PATH of the system is never emptied.
    if new.is_empty() {
        return Ok(());
    }
    key.write("Path", &new, kind.unwrap_or(REG_EXPAND_SZ))?;
    drop(key);
    // Programs started from now on, such as new terminals, see the change.
    // SAFETY: the string is a static constant.
    unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            w!("Environment") as isize,
            SMTO_ABORTIFHUNG,
            1000,
            null_mut(),
        )
    };
    Ok(())
}

/// `path` with `entry` first, or without it. `None` if nothing changes.
fn with_entry(path: &str, entry: &str, present: bool) -> Option<String> {
    let same = |item: &str| {
        item.trim()
            .trim_end_matches('\\')
            .eq_ignore_ascii_case(entry.trim_end_matches('\\'))
    };
    let items: Vec<&str> = path.split(';').collect();
    let found = items.iter().any(|item| same(item));
    match (present, found) {
        (true, true) | (false, false) => None,
        (true, false) => Some(if path.trim().is_empty() {
            entry.to_owned()
        } else {
            format!("{entry};{path}")
        }),
        (false, true) => {
            let rest: Vec<&str> = items.into_iter().filter(|item| !same(item)).collect();
            Some(rest.join(";"))
        }
    }
}

struct Key(HKEY);

impl Key {
    fn open_in(root: HKEY, path: &str, access: u32) -> Result<Self> {
        let name = wide(path);
        let mut key = null_mut();
        // SAFETY: a NUL-terminated name and a valid out pointer.
        let code = unsafe { RegOpenKeyExW(root, name.as_ptr(), 0, access, &raw mut key) };
        if code != ERROR_SUCCESS {
            return Err(os_error(t!("opening the environment of the system"), code));
        }
        Ok(Self(key))
    }

    /// The text and its type, or `None` if the value does not exist.
    fn read(&self, name: &str) -> Result<(Option<String>, Option<u32>)> {
        let name = wide(name);
        let mut kind = 0;
        let mut size = 0;
        // SAFETY: valid pointers; a null buffer asks for the size.
        let code = unsafe {
            RegQueryValueExW(
                self.0,
                name.as_ptr(),
                null_mut(),
                &raw mut kind,
                null_mut(),
                &raw mut size,
            )
        };
        if code == ERROR_FILE_NOT_FOUND {
            return Ok((None, None));
        }
        if code != ERROR_SUCCESS {
            return Err(os_error(t!("reading the PATH of the system"), code));
        }
        let mut buffer = vec![0_u16; size as usize / 2 + 1];
        let mut size = (buffer.len() * 2) as u32;
        // SAFETY: the buffer has the given size in bytes.
        let code = unsafe {
            RegQueryValueExW(
                self.0,
                name.as_ptr(),
                null_mut(),
                &raw mut kind,
                buffer.as_mut_ptr().cast(),
                &raw mut size,
            )
        };
        if code != ERROR_SUCCESS {
            return Err(os_error(t!("reading the PATH of the system"), code));
        }
        if kind != REG_SZ && kind != REG_EXPAND_SZ {
            return Err(BackendError::InvalidArgument(
                t!("the PATH of the system is not text").into(),
            ));
        }
        let length = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
        let text = OsString::from_wide(&buffer[..length]);
        Ok((Some(text.to_string_lossy().into_owned()), Some(kind)))
    }

    fn write(&self, name: &str, value: &str, kind: u32) -> Result<()> {
        let name = wide(name);
        let data: Vec<u16> = std::ffi::OsStr::new(value)
            .encode_wide()
            .chain([0])
            .collect();
        // SAFETY: the data is a NUL-terminated wide string of the given size.
        let code = unsafe {
            RegSetValueExW(
                self.0,
                name.as_ptr(),
                0,
                kind,
                data.as_ptr().cast(),
                (data.len() * 2) as u32,
            )
        };
        if code != ERROR_SUCCESS {
            return Err(os_error(t!("changing the PATH of the system"), code));
        }
        Ok(())
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the key was opened by `open`.
        unsafe { RegCloseKey(self.0) };
    }
}

/// Brings copies, commands and PATH in line with the console programs of `config`.
/// Returns the copies, which must have no network while Argus is not running.
pub fn prepare(config: &Config) -> Result<Vec<PathBuf>> {
    let console: Vec<&ProtectedApp> = config.apps.iter().filter(|a| a.console.is_some()).collect();
    let mut copies = Vec::new();
    for app in &console {
        let Some(setup) = &app.console else { continue };
        let Some(runtime) = &setup.runtime else {
            continue;
        };
        match make_copy(&setup.command, runtime, setup.venv.as_deref()) {
            Ok(copy) => {
                if !same_path(&copy, &app.path) {
                    log::warn!(
                        "{}",
                        tf!(
                            "{}: the settings name {} instead of {}",
                            app.name,
                            app.path.display(),
                            copy.display()
                        )
                    );
                }
                copies.push(copy);
            }
            // The copy made earlier still works. A missing interpreter shows on the card.
            Err(error) => {
                log::warn!(
                    "{}",
                    tf!(
                        "{}: the copy of the interpreter could not be renewed: {error}",
                        app.name,
                        error
                    )
                );
                if app.path.is_file() {
                    copies.push(app.path.clone());
                }
            }
        }
    }
    // Copies of programs that are gone.
    if let Ok(folder) = copies_folder() {
        for entry in fs::read_dir(&folder).into_iter().flatten().flatten() {
            let name = entry.file_name().to_string_lossy().to_lowercase();
            let used = console.iter().any(|app| {
                app.console
                    .as_ref()
                    .is_some_and(|c| c.runtime.is_some() && c.command == name)
            });
            if !used {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
        // Only if empty.
        let _ = fs::remove_dir(&folder);
    }
    let commands: Vec<String> = console
        .iter()
        .filter_map(|app| app.console.as_ref())
        .filter(|c| c.in_terminal)
        .map(|c| c.command.clone())
        .collect();
    set_commands(&commands)?;
    set_path_entry(!commands.is_empty())?;
    if commands.is_empty() {
        let _ = commands_folder().map(fs::remove_dir);
    }
    Ok(copies)
}

/// Takes out everything that [`prepare`] put in, except the copies.
pub fn remove_commands() -> Result<()> {
    set_path_entry(false)?;
    set_commands(&[])?;
    if let Ok(folder) = commands_folder() {
        let _ = fs::remove_dir(folder);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_folder_goes_first_and_leaves_alone() {
        let entry = r"C:\ProgramData\argus\bin";
        assert_eq!(with_entry("", entry, true).as_deref(), Some(entry));
        let path = r"C:\Users\me\AppData\Roaming\npm;%USERPROFILE%\bin";
        let added = with_entry(path, entry, true).unwrap();
        assert_eq!(added, format!("{entry};{path}"));
        assert_eq!(with_entry(&added, entry, true), None);
        assert_eq!(
            with_entry(&added, &format!("{entry}\\"), false).as_deref(),
            Some(path)
        );
        assert_eq!(with_entry(path, entry, false), None);
        let other_case = r"c:\programdata\ARGUS\bin\;C:\x";
        assert_eq!(
            with_entry(other_case, entry, false).as_deref(),
            Some(r"C:\x")
        );
    }

    #[test]
    fn a_program_becomes_one_for_the_console() {
        let own = fs::read(std::env::current_exe().unwrap()).unwrap();
        let mut program = own.clone();
        assert!(for_console(&mut program));
        let header = u32::from_le_bytes(program[0x3c..0x40].try_into().unwrap()) as usize;
        let field = header + 24 + 68;
        assert_eq!(u16::from_le_bytes([program[field], program[field + 1]]), 3);
        let changed = own.iter().zip(&program).filter(|(a, b)| a != b).count();
        assert!(changed <= 2);
        assert!(!for_console(
            &mut b"not a program at all, but long enough to have a header field".to_vec()
        ));
    }

    #[test]
    fn copies_are_compared_by_content() {
        let folder = tempfile::tempdir().unwrap();
        let a = folder.path().join("a.exe");
        let b = folder.path().join("b.exe");
        fs::write(&a, vec![7_u8; 3 << 20]).unwrap();
        fs::write(&b, vec![7_u8; 3 << 20]).unwrap();
        assert!(same_content(&a, &b).unwrap());
        let mut changed = vec![7_u8; 3 << 20];
        changed[(3 << 20) - 1] = 8;
        fs::write(&b, changed).unwrap();
        assert!(!same_content(&a, &b).unwrap());
        refresh(&a, &b).unwrap();
        assert!(same_content(&a, &b).unwrap());
    }

    /// Runs the Python of this computer from a copy, as Argus would.
    #[test]
    fn a_copy_of_python_finds_its_library() {
        let Some(python) = crate::console::Search {
            path: &std::env::var_os("PATH").unwrap_or_default(),
            extensions: ".EXE",
            skip: &[],
        }
        .find("python")
        .filter(|p| !p.to_string_lossy().to_lowercase().contains("windowsapps")) else {
            return;
        };
        let folder = tempfile::tempdir().unwrap();
        let scripts = folder.path().join("Scripts");
        fs::create_dir(&scripts).unwrap();
        let source = python.parent().unwrap();
        for entry in fs::read_dir(source).unwrap().flatten() {
            let name = entry.file_name();
            let is_dll = Path::new(&name)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("dll"));
            if is_dll || name == "python.exe" {
                fs::copy(entry.path(), scripts.join(&name)).unwrap();
            }
        }
        // The packages of a virtual environment, as for a program installed by pipx.
        let venv = tempfile::tempdir().unwrap();
        let packages = venv_packages(venv.path());
        fs::create_dir_all(&packages).unwrap();
        fs::write(packages.join("argus_probe.py"), "VALUE = 42\n").unwrap();
        fs::write(
            venv.path().join("pyvenv.cfg"),
            "home = x\ninclude-system-site-packages = false\n",
        )
        .unwrap();
        write_python_settings(folder.path(), source, Some(venv.path())).unwrap();
        let output = std::process::Command::new(scripts.join("python.exe"))
            .args([
                "-c",
                "import socket, ssl, sys, argus_probe; print(sys.executable)",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let shown = String::from_utf8_lossy(&output.stdout);
        assert!(
            same_path(Path::new(shown.trim()), &scripts.join("python.exe")),
            "{shown}"
        );
    }
}
