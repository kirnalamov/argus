//! Makes the browsers start the running Argus as the host of the extension, and takes
//! that back when Argus is removed. See [`crate::browser::host`] for what is written.
//!
//! Argus runs with administrator rights, maybe those of another account, so the keys go
//! into the registry of the user of the desktop by its SID and not through
//! `HKEY_CURRENT_USER`. The manifests are in the folder of Argus that everyone can read
//! and only administrators can change: in a folder of the user, a link could lead the
//! write anywhere.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::Mutex;
use std::time::Duration;

use windows::Win32::UI::Shell::FOLDERID_ProgramData;
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS,
};
use windows_sys::Win32::System::Registry::{
    HKEY_USERS, REG_SZ, RRF_RT_REG_SZ, RegDeleteKeyW, RegEnumKeyExW, RegGetValueW, RegSetKeyValueW,
};

use super::autostart::{io_failed, known_folder, own_program};
use super::process::desktop_user_sid;
use super::{check_protected, create_protected_directory, os_error, wide};
use crate::backend::Result;
use crate::browser::host::{Family, keys_to_remove, repair};

/// The start of Argus and a refused host may both want to repair the registration.
static REPAIRING: Mutex<()> = Mutex::new(());

fn folder() -> Result<PathBuf> {
    Ok(known_folder(&FOLDERID_ProgramData)?
        .join("argus")
        .join("browser"))
}

/// Puts the extension into its folder and registers this Argus, on a thread of its own: it must never hold up the protection.
pub(super) fn register_at_start() {
    std::thread::spawn(|| {
        super::extension::place_or_warn();
        // Started with Windows, Argus may be there before the desktop is.
        let mut tries = 60;
        while tries > 0 && desktop_user_sid().is_err() {
            tries -= 1;
            std::thread::sleep(Duration::from_secs(2));
        }
        match register() {
            Ok(true) => log::info!(
                "{}",
                t!("the browsers now start this Argus for the browser extension")
            ),
            Ok(false) => {}
            Err(error) => log::warn!(
                "{}",
                tf!(
                    "the browser extension may not reach Argus, because it could not be registered with the browsers: {error}",
                    error
                )
            ),
        }
    });
}

/// Makes the browsers of the desktop's user start this very file. Returns whether
/// anything had to be written.
pub(super) fn register() -> Result<bool> {
    let _one_at_a_time = super::lock(&REPAIRING);
    let user = desktop_user_sid()?;
    let folder = folder()?;
    let needed = repair(
        &folder,
        &own_program()?,
        |key| read(&format!(r"{user}\{key}")),
        |file| fs::read_to_string(file).ok(),
    );
    if needed.is_empty() {
        return Ok(false);
    }
    for folder in folder.parent().into_iter().chain([folder.as_path()]) {
        create_protected_directory(folder)?;
    }
    for (file, text) in needed.manifests {
        fs::write(&file, text).map_err(io_failed(tf!("saving {}", file.display())))?;
    }
    // One browser that refuses does not keep the others from working.
    let mut result = Ok(true);
    for (key, manifest) in needed.keys {
        if let Err(error) = write(&format!(r"{user}\{key}"), &manifest) {
            result = Err(error);
        }
    }
    result
}

/// Takes the registration back from every user who is signed in. A key of somebody who
/// is not leads to a manifest that is gone, which browsers ignore.
pub(super) fn unregister() -> Result<()> {
    let _one_at_a_time = super::lock(&REPAIRING);
    for user in users() {
        for key in keys_to_remove(|key| read(&format!(r"{user}\{key}"))) {
            delete(&format!(r"{user}\{key}"))?;
        }
    }
    let folder = folder()?;
    if folder.is_dir() {
        check_protected(&folder)?;
        for family in Family::ALL {
            let file = folder.join(family.file());
            match fs::remove_file(&file) {
                Err(error) if error.kind() != ErrorKind::NotFound => {
                    return Err(io_failed(tf!("deleting {}", file.display()))(error));
                }
                _ => {}
            }
        }
        // Only if nothing else is in there.
        let _ = fs::remove_dir(&folder);
    }
    Ok(())
}

/// The SIDs of the people whose part of the registry is loaded.
fn users() -> Vec<String> {
    let mut users = Vec::new();
    for index in 0.. {
        let mut name = [0_u16; 256];
        let mut length = name.len() as u32;
        // SAFETY: the buffer has the given length in characters; the rest is not wanted.
        let code = unsafe {
            RegEnumKeyExW(
                HKEY_USERS,
                index,
                name.as_mut_ptr(),
                &raw mut length,
                null(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if code != ERROR_SUCCESS {
            debug_assert_eq!(code, ERROR_NO_MORE_ITEMS);
            break;
        }
        let name = String::from_utf16_lossy(&name[..length as usize]);
        if is_person(&name) {
            users.push(name);
        }
    }
    users
}

/// Local, domain and Entra accounts, without the services and the lists of classes.
fn is_person(sid: &str) -> bool {
    (sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-1-")) && !sid.ends_with("_Classes")
}

/// The default value of a key, if it is text.
fn read(key: &str) -> Option<String> {
    let key = wide(key);
    let mut text = [0_u16; 1024];
    let mut size = size_of_val(&text) as u32;
    // SAFETY: a NUL-terminated name, and a buffer of the given size in bytes.
    let code = unsafe {
        RegGetValueW(
            HKEY_USERS,
            key.as_ptr(),
            null(),
            RRF_RT_REG_SZ,
            null_mut(),
            text.as_mut_ptr().cast(),
            &raw mut size,
        )
    };
    if code != ERROR_SUCCESS {
        return None;
    }
    let end = text.iter().position(|unit| *unit == 0);
    Some(String::from_utf16_lossy(&text[..end.unwrap_or(text.len())]))
}

/// Sets the default value of a key, and creates the key if it is missing.
fn write(key: &str, manifest: &Path) -> Result<()> {
    let key = wide(key);
    let text = wide(manifest);
    // SAFETY: NUL-terminated texts, and the length of the data in bytes.
    let code = unsafe {
        RegSetKeyValueW(
            HKEY_USERS,
            key.as_ptr(),
            null(),
            REG_SZ,
            text.as_ptr().cast(),
            (text.len() * 2) as u32,
        )
    };
    match code {
        ERROR_SUCCESS => Ok(()),
        code => Err(os_error(t!("registering Argus with the browsers"), code)),
    }
}

/// Deletes a key that has no keys below it.
fn delete(key: &str) -> Result<()> {
    let key = wide(key);
    // SAFETY: a NUL-terminated name.
    match unsafe { RegDeleteKeyW(HKEY_USERS, key.as_ptr()) } {
        ERROR_SUCCESS | ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(()),
        code => Err(os_error(t!("removing Argus from the browsers"), code)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Nothing here writes: `register` and `unregister` change the real registry.

    #[test]
    fn only_people_have_browsers() {
        for (sid, is) in [
            ("S-1-5-21-1-2-3-1001", true),
            ("S-1-12-1-1-2-3-4", true),
            ("S-1-5-21-1-2-3-1001_Classes", false),
            ("S-1-5-18", false),
            (".DEFAULT", false),
        ] {
            assert_eq!(is_person(sid), is, "{sid}");
        }
    }

    #[test]
    fn values_are_read_from_the_registry_of_the_user() {
        let user = super::super::process::user_sid().unwrap();
        assert!(users().contains(&user));
        // Text that every user has, under a name; the default value there is missing.
        assert_eq!(read(&format!(r"{user}\Software\argus-missing")), None);
    }
}
