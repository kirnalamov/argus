//! Getting administrator rights, and a place that only administrators can change.

use std::ffi::OsStr;
use std::io;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_CANCELLED, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND,
    ERROR_SUCCESS, GetLastError, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    IsWellKnownSid, OWNER_SECURITY_INFORMATION, SECURITY_ATTRIBUTES, WinBuiltinAdministratorsSid,
    WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows_sys::core::w;

use super::{last_error, wide};
use crate::backend::{BackendError, Result};

/// Starts this program again with administrator rights, which makes Windows ask the
/// user. `file` is its only argument.
pub fn restart_elevated(file: &Path) -> Result<()> {
    // Windows file names cannot contain quotes.
    let mut argument = std::ffi::OsString::from("\"");
    argument.push(file);
    argument.push("\"");
    run_elevated(&argument)
}

/// Whether the user said no when Windows asked.
pub fn is_refusal(error: &BackendError) -> bool {
    matches!(error, BackendError::Os { source, .. }
        if source.raw_os_error() == Some(ERROR_CANCELLED as i32))
}

/// The same with a whole command line, in which quotes are up to the caller.
pub fn run_elevated(arguments: &OsStr) -> Result<()> {
    let failed = |source| BackendError::Os {
        context: t!("restarting as administrator").into(),
        source,
    };
    let program = wide(std::env::current_exe().map_err(failed)?);
    let arguments = wide(arguments);
    // SAFETY: NUL-terminated strings, and null where allowed.
    let result = unsafe {
        ShellExecuteW(
            null_mut(),
            w!("runas"),
            program.as_ptr(),
            arguments.as_ptr(),
            null(),
            SW_SHOWNORMAL,
        )
    };
    // By definition, values above 32 mean success.
    if result.addr() > 32 {
        Ok(())
    } else {
        Err(failed(io::Error::last_os_error()))
    }
}

/// Fails if `path` exists but belongs to a normal user. Its owner can always change
/// it, whatever its permissions say.
pub fn check_protected(path: &Path) -> Result<()> {
    let name = wide(path);
    let mut owner = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: a NUL-terminated string and valid out pointers.
    let code = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &raw mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &raw mut descriptor,
        )
    };
    match code {
        ERROR_SUCCESS => {}
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => return Ok(()),
        code => {
            let context = tf!("checking the owner of {}", path.display());
            return Err(super::os_error(&context, code));
        }
    }
    // SAFETY: `owner` points into the descriptor, which is freed afterwards.
    let trusted = unsafe {
        let trusted = IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0
            || IsWellKnownSid(owner, WinLocalSystemSid) != 0;
        LocalFree(descriptor);
        trusted
    };
    if trusted {
        Ok(())
    } else {
        Err(BackendError::InvalidArgument(tf!(
            "{} was not created by an administrator, so another program may have tampered with the settings. Delete this folder and set Argus up again",
            path.display()
        )))
    }
}

/// Creates a directory that everyone can read, but only administrators can change.
/// Fails if a normal user already created it.
pub fn create_protected_directory(directory: &Path) -> Result<()> {
    // Protected from inheritance. Full access for the system and administrators,
    // read and execute for users.
    let rules = w!("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)");
    let mut descriptor = null_mut();
    // SAFETY: a constant string and a valid out pointer.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            rules,
            SDDL_REVISION_1,
            &raw mut descriptor,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(last_error(t!("preparing the permissions of the folder")));
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let path = wide(directory);
    // SAFETY: valid pointers; the descriptor is freed only after its last use.
    let (ok, code) = unsafe {
        let ok = CreateDirectoryW(path.as_ptr(), &raw const attributes);
        let code = GetLastError();
        LocalFree(descriptor);
        (ok, code)
    };
    if ok != 0 {
        Ok(())
    } else if code == ERROR_ALREADY_EXISTS {
        check_protected(directory)
    } else {
        let context = tf!("creating {}", directory.display());
        Err(super::os_error(&context, code))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_administrators_files_are_trusted() {
        let data = std::env::var_os("ProgramData").unwrap();
        check_protected(Path::new(&data)).unwrap();
        check_protected(Path::new(&data).join("argus-missing").as_path()).unwrap();
        if super::super::process::is_elevated().unwrap() {
            return;
        }
        let parent = tempfile::tempdir().unwrap();
        check_protected(parent.path()).unwrap_err();
        create_protected_directory(parent.path()).unwrap_err();
    }

    #[test]
    #[ignore = "needs administrator rights"]
    fn protected_directories_can_be_created_and_kept() {
        let parent = tempfile::tempdir().unwrap();
        let directory = parent.path().join("argus");
        create_protected_directory(&directory).unwrap();
        create_protected_directory(&directory).unwrap();
        assert!(directory.read_dir().unwrap().next().is_none());
    }
}
