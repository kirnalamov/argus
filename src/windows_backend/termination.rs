//! Runs cleanup when Windows ends the process from outside: Ctrl+C, closing the
//! console, logging off or shutting down.

use std::ptr::{null, null_mut};
use std::sync::{Once, OnceLock, mpsc};
use std::thread;

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, MSG, RegisterClassW,
    WM_ENDSESSION, WM_QUERYENDSESSION, WNDCLASSW, WS_OVERLAPPED,
};
use windows_sys::core::{PCWSTR, w};

use super::last_error;
use crate::backend::{BackendError, Result};

pub const CLASS: PCWSTR = w!("argus.termination");

static CLEANUP: OnceLock<Box<dyn Fn() + Send + Sync>> = OnceLock::new();

/// Registers `cleanup` to run once before the process is ended. Can be called only
/// once per process.
///
/// A forced kill, a crash or a power cut cannot be intercepted by anyone. For those,
/// see `SecurityBackend::restore_environment`.
pub fn on_termination(cleanup: impl Fn() + Send + Sync + 'static) -> Result<()> {
    CLEANUP.set(Box::new(cleanup)).map_err(|_| {
        BackendError::InvalidArgument(t!("the actions on termination are already set").into())
    })?;

    // SAFETY: the handler has the required signature and lives forever.
    if unsafe { SetConsoleCtrlHandler(Some(console_event), 1) } == 0 {
        return Err(last_error(t!("preparing for the console to close")));
    }

    // Programs with a user interface get no console event on logoff, only window
    // messages. Message-only windows do not receive those, so this has to be a
    // regular window that is never shown.
    let (ready, created) = mpsc::channel();
    thread::Builder::new()
        .name("termination".into())
        .spawn(move || {
            let result = create_window();
            let running = result.is_ok();
            let _ = ready.send(result);
            if running {
                pump_messages();
            }
        })
        .map_err(|source| BackendError::Os {
            context: t!("preparing for Windows to shut down").into(),
            source,
        })?;
    created.recv().expect("the thread always reports back")
}

fn run_cleanup() {
    static DONE: Once = Once::new();
    // A second event waits here until the first one's cleanup has finished.
    DONE.call_once(|| {
        if let Some(cleanup) = CLEANUP.get() {
            cleanup();
        }
    });
}

unsafe extern "system" fn console_event(_event: u32) -> i32 {
    run_cleanup();
    // Not handled: lets the default handler end the process.
    0
}

unsafe extern "system" fn window_event(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match message {
        // Agrees to end the session. Cleaning up already now would be too early,
        // because another program can still cancel the shutdown.
        WM_QUERYENDSESSION => 1,
        WM_ENDSESSION => {
            if wparam != 0 {
                run_cleanup();
            }
            0
        }
        // SAFETY: forwards the arguments Windows passed in.
        _ => unsafe { DefWindowProcW(window, message, wparam, lparam) },
    }
}

fn create_window() -> Result<()> {
    // SAFETY: constant strings, a valid class structure and null where allowed.
    unsafe {
        let instance = GetModuleHandleW(null());
        let class = WNDCLASSW {
            lpfnWndProc: Some(window_event),
            hInstance: instance,
            lpszClassName: CLASS,
            ..Default::default()
        };
        if RegisterClassW(&raw const class) == 0 {
            return Err(last_error(t!("preparing for Windows to shut down")));
        }
        let window = CreateWindowExW(
            0,
            CLASS,
            CLASS,
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            instance,
            null(),
        );
        if window.is_null() {
            return Err(last_error(t!("preparing for Windows to shut down")));
        }
    }
    Ok(())
}

fn pump_messages() {
    let mut message = MSG::default();
    // SAFETY: valid message buffer. The result is -1 on errors.
    unsafe {
        while GetMessageW(&raw mut message, null_mut(), 0, 0) > 0 {
            DispatchMessageW(&raw const message);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowExW, GetWindowThreadProcessId, SendMessageW,
    };

    /// The window of this process. An Argus that runs at the same time has one, too.
    fn own_window() -> HWND {
        let mut window = null_mut();
        loop {
            let mut process = 0;
            // SAFETY: a constant class name, and a valid out pointer.
            unsafe {
                window = FindWindowExW(null_mut(), window, CLASS, null());
                assert!(!window.is_null());
                GetWindowThreadProcessId(window, &raw mut process);
            }
            if process == std::process::id() {
                return window;
            }
        }
    }

    /// One test, because the registration is global to the process.
    #[test]
    fn cleanup_runs_once_when_the_session_really_ends() {
        static RUNS: AtomicU32 = AtomicU32::new(0);
        on_termination(|| {
            RUNS.fetch_add(1, Ordering::SeqCst);
        })
        .unwrap();
        assert!(on_termination(|| {}).is_err());

        // SAFETY: messages without pointers.
        unsafe {
            let window = own_window();
            assert_eq!(SendMessageW(window, WM_QUERYENDSESSION, 0, 0), 1);
            // The shutdown was cancelled.
            SendMessageW(window, WM_ENDSESSION, 0, 0);
            assert_eq!(RUNS.load(Ordering::SeqCst), 0);
            SendMessageW(window, WM_ENDSESSION, 1, 0);
            assert_eq!(RUNS.load(Ordering::SeqCst), 1);
            assert_eq!(console_event(0), 0);
            assert_eq!(RUNS.load(Ordering::SeqCst), 1);
        }
    }
}
