//! Callbacks for interface, address and route changes, and for processes that a
//! launched app starts.

use std::ffi::c_void;
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
    MIB_UNICASTIPADDRESS_ROW, NotifyIpInterfaceChange, NotifyRouteChange2,
    NotifyUnicastIpAddressChange,
};
use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;
use windows_sys::Win32::System::IO::{
    GetQueuedCompletionStatus, OVERLAPPED, PostQueuedCompletionStatus,
};
use windows_sys::Win32::System::SystemServices::JOB_OBJECT_MSG_NEW_PROCESS;
use windows_sys::Win32::System::Threading::INFINITE;

use super::process::Held;
use super::{last_error, os_error};
use crate::backend::{BackendError, BackendEvent, Notify, ProcessId, Result};

/// The key under which job objects report to the completion port.
pub const JOB_KEY: usize = 1;
const STOP_KEY: usize = 2;
/// The same for jobs whose new processes are held until the filters cover them.
pub const HOLD_KEY: usize = 3;

pub struct Watch {
    // Dropped in this order: both stop calling `_notify` before it is freed.
    _network: Registrations,
    _processes: ProcessWatch,
    _notify: Arc<Notify>,
}

impl Watch {
    /// `port` receives the messages of all job objects.
    pub fn new(notify: Notify, port: Arc<OwnedHandle>, held: Arc<Held>) -> Result<Self> {
        let notify = Arc::new(notify);
        Ok(Self {
            _network: Registrations::new(&notify)?,
            _processes: ProcessWatch::new(notify.clone(), port, held)?,
            _notify: notify,
        })
    }
}

struct Registrations(Vec<HANDLE>);

// SAFETY: the handles are identifiers that any thread may cancel.
unsafe impl Send for Registrations {}

impl Registrations {
    fn new(notify: &Arc<Notify>) -> Result<Self> {
        // `Watch` keeps the target alive until after the registrations are gone.
        let context: *const c_void = Arc::as_ptr(notify).cast();
        let mut this = Self(Vec::new());
        let mut register = |call: &dyn Fn(*mut HANDLE) -> u32| {
            let mut handle = null_mut();
            let status = call(&raw mut handle);
            if status != ERROR_SUCCESS {
                return Err(os_error(t!("watching the network"), status));
            }
            this.0.push(handle);
            Ok(())
        };
        // Without an initial notification, a change between the caller's first look
        // at the network and this call would go unnoticed.
        // SAFETY (all three): the callbacks match the expected signatures, and
        // `context` outlives the registration.
        register(&|handle| unsafe {
            NotifyIpInterfaceChange(AF_UNSPEC, Some(interface_changed), context, 1, handle)
        })?;
        register(&|handle| unsafe {
            NotifyRouteChange2(AF_UNSPEC, Some(route_changed), context, 0, handle)
        })?;
        register(&|handle| unsafe {
            NotifyUnicastIpAddressChange(AF_UNSPEC, Some(address_changed), context, 0, handle)
        })?;
        Ok(this)
    }
}

impl Drop for Registrations {
    fn drop(&mut self) {
        for &handle in &self.0 {
            // Waits for running callbacks to return.
            // SAFETY: a live registration, cancelled only here.
            let status = unsafe { CancelMibChangeNotify2(handle) };
            if status != ERROR_SUCCESS {
                log::warn!(
                    "{}",
                    tf!(
                        "could not stop watching the network: {}",
                        format!("{status:#x}")
                    )
                );
            }
        }
    }
}

/// # Safety
/// `context` must be the pointer passed at registration.
unsafe fn report(context: *const c_void) {
    // SAFETY: `Watch` keeps the target alive while callbacks can run.
    let notify = unsafe { &*context.cast::<Notify>() };
    notify(BackendEvent::NetworkChanged);
}

unsafe extern "system" fn interface_changed(
    context: *const c_void,
    _: *const MIB_IPINTERFACE_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: called with our own context.
    unsafe { report(context) }
}

unsafe extern "system" fn route_changed(
    context: *const c_void,
    _: *const MIB_IPFORWARD_ROW2,
    _: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: called with our own context.
    unsafe { report(context) }
}

unsafe extern "system" fn address_changed(
    context: *const c_void,
    _: *const MIB_UNICASTIPADDRESS_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: called with our own context.
    unsafe { report(context) }
}

struct ProcessWatch {
    port: Arc<OwnedHandle>,
    thread: Option<JoinHandle<()>>,
}

impl ProcessWatch {
    fn new(notify: Arc<Notify>, port: Arc<OwnedHandle>, held: Arc<Held>) -> Result<Self> {
        let source = port.clone();
        let thread = thread::Builder::new()
            .name("process-events".into())
            .spawn(move || {
                while let Some((key, message, detail)) = next_message(&source) {
                    match key {
                        STOP_KEY => break,
                        JOB_KEY if message == JOB_OBJECT_MSG_NEW_PROCESS => {
                            notify(BackendEvent::ProcessStarted);
                        }
                        HOLD_KEY if message == JOB_OBJECT_MSG_NEW_PROCESS => {
                            // Before anything else: the process runs meanwhile.
                            held.hold(detail as ProcessId);
                            notify(BackendEvent::ProcessStarted);
                        }
                        _ => {}
                    }
                }
            })
            .map_err(|source| BackendError::Os {
                context: t!("starting to watch processes").into(),
                source,
            })?;
        Ok(Self {
            port,
            thread: Some(thread),
        })
    }
}

impl Drop for ProcessWatch {
    fn drop(&mut self) {
        // SAFETY: a live completion port and no overlapped structure.
        let posted =
            unsafe { PostQueuedCompletionStatus(self.port.as_raw_handle(), 0, STOP_KEY, null()) };
        if posted == 0 {
            log::warn!("{}", last_error(t!("stopping to watch processes")));
        } else if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Waits for a message: its key, its kind and, for jobs, the process id. `None` if
/// the port is unusable.
fn next_message(port: &OwnedHandle) -> Option<(usize, u32, usize)> {
    let mut message = 0;
    let mut key = 0;
    // For job messages this is a process ID and not a pointer.
    let mut detail: *mut OVERLAPPED = null_mut();
    // SAFETY: valid out pointers.
    let ok = unsafe {
        GetQueuedCompletionStatus(
            port.as_raw_handle(),
            &raw mut message,
            &raw mut key,
            &raw mut detail,
            INFINITE,
        )
    };
    (ok != 0).then_some((key, message, detail.addr()))
}
