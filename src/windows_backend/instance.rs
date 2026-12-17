//! One Argus per user: a second start only brings the window of the first one up.

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, GetLastError, HANDLE, LocalFree, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    IsWellKnownSid, OWNER_SECURITY_INFORMATION, SECURITY_ATTRIBUTES, WinBuiltinAdministratorsSid,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, EVENT_MODIFY_STATE, INFINITE, OpenEventW, SetEvent, WaitForSingleObject,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{ASFW_ANY, AllowSetForegroundWindow};
use windows_sys::core::{PCWSTR, w};

use super::process::is_elevated;

const READ_CONTROL: u32 = 0x0002_0000;

/// Two names, so that the one with administrator rights can take over from the other.
const ELEVATED: PCWSTR = w!("Local\\Argus.Running.Administrator");
const NORMAL: PCWSTR = w!("Local\\Argus.Running");

pub enum Instance {
    /// This is the only one. `None` if it cannot be called by others.
    First(Option<Calls>),
    /// Another one runs and has been asked to show its window.
    Second,
}

/// The calls of later starts.
pub struct Calls(OwnedHandle);

impl Calls {
    /// Calls `show` for each of them, on a thread of its own.
    pub fn listen(self, show: impl Fn() + Send + 'static) {
        std::thread::spawn(move || {
            // SAFETY: the event stays open as long as this thread runs.
            while unsafe { WaitForSingleObject(self.0.as_raw_handle(), INFINITE) } == WAIT_OBJECT_0
            {
                show();
            }
        });
    }
}

pub fn claim_instance() -> Instance {
    claim(ELEVATED, NORMAL, is_elevated().unwrap_or(false))
}

fn claim(elevated: PCWSTR, normal: PCWSTR, is_elevated: bool) -> Instance {
    if call(elevated, true) || (!is_elevated && call(normal, false)) {
        return Instance::Second;
    }
    Instance::First(if is_elevated {
        // Everyone may call it, but only administrators own it.
        create(
            elevated,
            w!("O:BAD:(A;;GA;;;BA)(A;;GA;;;SY)(A;;0x120002;;;WD)S:(ML;;NW;;;ME)"),
        )
    } else {
        create(normal, w!("D:(A;;GA;;;OW)(A;;GA;;;BA)"))
    })
}

/// Whether there is such an event. Any program could make one to keep Argus from
/// starting, so the one of an administrator has to belong to administrators.
fn call(name: PCWSTR, by_administrator: bool) -> bool {
    // SAFETY: a NUL-terminated name. The handle is owned from here on.
    let event = unsafe {
        let event = OpenEventW(EVENT_MODIFY_STATE | READ_CONTROL, 0, name);
        if event.is_null() {
            return false;
        }
        OwnedHandle::from_raw_handle(event)
    };
    if by_administrator && !belongs_to_administrators(event.as_raw_handle()) {
        return false;
    }
    // SAFETY: a valid event. The user has just started this program, so it may pass on
    // the right to come to the front.
    unsafe {
        AllowSetForegroundWindow(ASFW_ANY);
        SetEvent(event.as_raw_handle()) != 0
    }
}

fn belongs_to_administrators(object: HANDLE) -> bool {
    let mut owner = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: valid out pointers; `owner` points into the descriptor, which is freed
    // after its last use.
    unsafe {
        let code = GetSecurityInfo(
            object,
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
        let trusted = IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0;
        LocalFree(descriptor);
        trusted
    }
}

fn create(name: PCWSTR, rules: PCWSTR) -> Option<Calls> {
    let mut descriptor = null_mut();
    // SAFETY: NUL-terminated strings and valid out pointers. The descriptor is freed
    // after its last use, and the handle is owned from then on.
    unsafe {
        let ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(
            rules,
            SDDL_REVISION_1,
            &raw mut descriptor,
            null_mut(),
        );
        if ok == 0 {
            return None;
        }
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let event = CreateEventW(&raw const attributes, 0, 0, name);
        let existed = GetLastError() == ERROR_ALREADY_EXISTS;
        LocalFree(descriptor);
        if event.is_null() {
            return None;
        }
        let event = OwnedHandle::from_raw_handle(event);
        (!existed).then_some(Calls(event))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_second_start_calls_the_first() {
        let names = (
            w!("Local\\Argus.Test.Administrator"),
            w!("Local\\Argus.Test"),
        );
        let Instance::First(Some(calls)) = claim(names.0, names.1, false) else {
            panic!("the first start");
        };
        let (send, calls_seen) = mpsc::channel();
        calls.listen(move || send.send(()).unwrap());
        assert!(matches!(claim(names.0, names.1, false), Instance::Second));
        calls_seen.recv_timeout(Duration::from_secs(5)).unwrap();
    }

    #[test]
    fn an_event_of_a_normal_program_does_not_stop_the_administrator() {
        if is_elevated().unwrap() {
            return; // Then the event belongs to administrators.
        }
        let name = w!("Local\\Argus.Test.Squatter");
        let _event = create(name, w!("D:(A;;GA;;;WD)")).unwrap();
        assert!(!call(name, true) && call(name, false));
    }
}
