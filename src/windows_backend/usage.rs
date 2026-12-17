//! Which program moves how much through an adapter. Windows reports every transfer of
//! its network stack to a tracing session; this adds up the sizes and keeps neither the
//! addresses nor the contents. Needs administrator rights.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::ptr::null;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS};
use windows_sys::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
    EVENT_RECORD, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, EnableTraceEx2, OpenTraceW, PROCESS_TRACE_MODE_EVENT_RECORD,
    PROCESS_TRACE_MODE_REAL_TIME, PROCESSTRACE_HANDLE, ProcessTrace, StartTraceW,
    TRACE_LEVEL_INFORMATION, WNODE_FLAG_TRACED_GUID,
};
use windows_sys::core::GUID;

use super::{lock, os_error, process, wide};
use crate::backend::Result;

const SESSION: &str = "Argus Network Usage";
/// Microsoft-Windows-Kernel-Network.
const PROVIDER: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);
const IPV4_AND_IPV6: u64 = 0x10 | 0x20;

/// Bytes received and sent.
pub type Bytes = (u64, u64);

#[derive(Default)]
struct Counted {
    /// Only transfers from or to these count.
    addresses: Vec<IpAddr>,
    by_process: HashMap<u32, (Option<PathBuf>, Bytes)>,
}

pub struct UsageMeter {
    session: CONTROLTRACE_HANDLE,
    trace: PROCESSTRACE_HANDLE,
    /// The tracing thread reads this through a plain pointer until it has ended.
    counted: Arc<Mutex<Counted>>,
    worker: Option<JoinHandle<()>>,
}

/// The settings of the session, with the room for its name that Windows wants behind.
#[repr(C)]
struct Properties {
    head: EVENT_TRACE_PROPERTIES,
    name: [u16; 64],
}

impl Properties {
    fn new() -> Self {
        let mut head = EVENT_TRACE_PROPERTIES::default();
        head.Wnode.BufferSize = size_of::<Self>() as u32;
        head.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        head.Wnode.ClientContext = 1;
        head.BufferSize = 64;
        head.MinimumBuffers = 8;
        head.MaximumBuffers = 64;
        head.FlushTimer = 1;
        head.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        head.LoggerNameOffset = std::mem::offset_of!(Self, name) as u32;
        Self {
            head,
            name: [0; 64],
        }
    }
}

impl UsageMeter {
    pub fn start() -> Result<Self> {
        let failed = |code| os_error(t!("counting the traffic of programs"), code);
        let mut name = wide(SESSION);
        let mut session = CONTROLTRACE_HANDLE::default();
        let mut start = || {
            let mut properties = Properties::new();
            // SAFETY: the structure has the size it names, with room for the name. The
            // pointer is derived from all of it, not from its first field.
            unsafe {
                StartTraceW(
                    &raw mut session,
                    name.as_ptr(),
                    (&raw mut properties).cast(),
                )
            }
        };
        let mut code = start();
        if code == ERROR_ALREADY_EXISTS {
            // Left over by a crash: sessions outlive their program.
            stop(CONTROLTRACE_HANDLE::default(), &name);
            code = start();
        }
        if code != ERROR_SUCCESS {
            return Err(failed(code));
        }
        // SAFETY: a session that was just started, and a constant.
        let code = unsafe {
            EnableTraceEx2(
                session,
                &PROVIDER,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_INFORMATION as u8,
                IPV4_AND_IPV6,
                0,
                0,
                null(),
            )
        };
        if code != ERROR_SUCCESS {
            stop(session, &name);
            return Err(failed(code));
        }
        let counted = Arc::new(Mutex::new(Counted::default()));
        let mut source = EVENT_TRACE_LOGFILEW {
            LoggerName: name.as_mut_ptr(),
            Context: Arc::as_ptr(&counted).cast_mut().cast(),
            ..EVENT_TRACE_LOGFILEW::default()
        };
        source.Anonymous1.ProcessTraceMode =
            PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        source.Anonymous2.EventRecordCallback = Some(on_event);
        // SAFETY: the name outlives the call, and the context the trace: `drop` waits for
        // the thread that uses it.
        let trace = unsafe { OpenTraceW(&raw mut source) };
        let worker = std::thread::Builder::new()
            .name("usage".into())
            .spawn(move || {
                // SAFETY: an open trace. Returns once the session has ended.
                unsafe { ProcessTrace(&raw const trace, 1, null(), null()) };
            });
        Ok(Self {
            session,
            trace,
            counted,
            worker: worker.ok(),
        })
    }

    /// What every program has moved since the last call, and from now on only through
    /// these addresses. `None` is a program that could not be named.
    pub fn take(&self, addresses: Vec<IpAddr>) -> Vec<(Option<PathBuf>, Bytes)> {
        let mut counted = lock(&self.counted);
        counted.addresses = addresses;
        std::mem::take(&mut counted.by_process)
            .into_values()
            .collect()
    }
}

impl Drop for UsageMeter {
    fn drop(&mut self) {
        stop(self.session, &wide(SESSION));
        // SAFETY: opened in `start`, and closed only here.
        unsafe { CloseTrace(self.trace) };
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn stop(session: CONTROLTRACE_HANDLE, name: &[u16]) {
    let mut properties = Properties::new();
    // SAFETY: a NUL-terminated name, and the structure has the size it names.
    unsafe {
        ControlTraceW(
            session,
            name.as_ptr(),
            (&raw mut properties).cast(),
            EVENT_TRACE_CONTROL_STOP,
        )
    };
}

unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    // SAFETY: Windows passes a valid record with the context from `start`, which lives
    // until the trace is over, and data of the given length.
    let (counted, id, data) = unsafe {
        let record = &*record;
        if record.EventHeader.ProviderId.data1 != PROVIDER.data1 || record.UserData.is_null() {
            return;
        }
        let length = record.UserDataLength.into();
        (
            &*record.UserContext.cast::<Mutex<Counted>>(),
            record.EventHeader.EventDescriptor.Id,
            std::slice::from_raw_parts(record.UserData.cast::<u8>(), length),
        )
    };
    let Some(transfer) = Transfer::read(id, data) else {
        return;
    };
    let mut counted = lock(counted);
    let addresses = &counted.addresses;
    if !transfer.ends.iter().any(|end| addresses.contains(end)) {
        return;
    }
    let (_, bytes) = counted
        .by_process
        .entry(transfer.process)
        // At once, because the process may be gone in a moment.
        .or_insert_with(|| (process::image_of(transfer.process).ok().flatten(), (0, 0)));
    if transfer.is_received {
        bytes.0 += u64::from(transfer.size);
    } else {
        bytes.1 += u64::from(transfer.size);
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Transfer {
    process: u32,
    size: u32,
    is_received: bool,
    ends: [IpAddr; 2],
}

impl Transfer {
    /// All of these events begin with the process, the size and both addresses.
    fn read(id: u16, data: &[u8]) -> Option<Self> {
        let (is_received, is_v6) = match id {
            10 | 42 => (false, false),
            11 | 43 => (true, false),
            26 | 58 => (false, true),
            27 | 59 => (true, true),
            _ => return None,
        };
        let number = |at: usize| Some(u32::from_le_bytes(*data.get(at..)?.first_chunk()?));
        let address = |index: usize| -> Option<IpAddr> {
            Some(if is_v6 {
                let bytes: &[u8; 16] = data.get(8 + 16 * index..)?.first_chunk()?;
                Ipv6Addr::from(*bytes).into()
            } else {
                let bytes: &[u8; 4] = data.get(8 + 4 * index..)?.first_chunk()?;
                Ipv4Addr::from(*bytes).into()
            })
        };
        Some(Self {
            process: number(0)?,
            size: number(4)?,
            is_received,
            ends: [address(0)?, address(1)?],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfers_are_read_as_windows_describes_them() {
        let mut data = Vec::new();
        data.extend(4321_u32.to_le_bytes());
        data.extend(1500_u32.to_le_bytes());
        data.extend([1, 1, 1, 1, 10, 0, 0, 2]);
        data.extend([0; 12]);
        let transfer = Transfer::read(11, &data).unwrap();
        assert_eq!((transfer.process, transfer.size), (4321, 1500));
        assert!(transfer.is_received);
        assert_eq!(transfer.ends[1], IpAddr::from([10, 0, 0, 2]));
        assert!(!Transfer::read(42, &data).unwrap().is_received);
        // Retransmissions and connections are no transfers, and short data no reason
        // to read further.
        assert_eq!(Transfer::read(14, &data), None);
        assert_eq!(Transfer::read(27, &data), None);
        assert_eq!(Transfer::read(10, &data[..12]), None);
    }

    /// Needs administrator rights: cargo test --lib usage -- --ignored
    #[test]
    #[ignore = "starts a tracing session"]
    fn own_transfers_are_counted() {
        use std::io::{Read, Write};
        let meter = UsageMeter::start().unwrap();
        meter.take(vec![Ipv4Addr::LOCALHOST.into()]);
        std::thread::sleep(std::time::Duration::from_secs(1));
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
        let (mut other, _) = server.accept().unwrap();
        client.write_all(&[1; 50_000]).unwrap();
        other.read_exact(&mut [0; 50_000]).unwrap();
        std::thread::sleep(std::time::Duration::from_secs(3));
        let own = std::env::current_exe().unwrap();
        let used = meter.take(Vec::new());
        let mut named = used.iter();
        let bytes = named.find(|(image, _)| image.as_deref() == Some(&own));
        let (_, (received, sent)) = bytes.unwrap();
        assert!(*received >= 50_000 && *sent >= 50_000, "{used:?}");
        // Stopping must not hang.
        drop(meter);
    }
}
