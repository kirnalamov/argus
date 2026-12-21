//! Named pipes through which programs of the user reach the running Argus: the
//! commands of console programs and the browser extension.
//!
//! The running Argus has administrator rights, so its pipes belong to the
//! administrators. A client checks that, since any program could listen under the
//! same name while Argus does not.

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GetLastError,
    INVALID_HANDLE_VALUE, LocalFree,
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
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, WaitNamedPipeW,
};

use super::wide;

/// Accepts clients of the pipe `name` for as long as the process runs, each on a
/// thread of its own. Returns only if the pipe cannot be made, for example because
/// another program already listens under this name.
pub(super) fn listen(name: &str, serve: fn(OwnedHandle)) -> std::io::Result<()> {
    let name = wide(name);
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
            std::thread::spawn(move || serve(pipe));
        }
    }
}

/// Why a client did not get through.
pub(super) enum Connect {
    NotRunning,
    Untrusted,
    Failed(std::io::Error),
}

/// Opens the pipe `name` of the running Argus.
pub(super) fn connect(name: &str) -> Result<OwnedHandle, Connect> {
    let name = wide(name);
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

/// Any program could listen under the name if Argus does not. The real one runs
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
