//! Finds which processes are listening on a local TCP address.

use std::mem::offset_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

use super::os_error;
use crate::backend::{ProcessId, Result};

/// Every process that could receive a connection to `target`.
pub fn owners(target: SocketAddr) -> Result<Vec<ProcessId>> {
    let v4 = table::<MIB_TCPROW_OWNER_PID>(AF_INET, offset_of!(MIB_TCPTABLE_OWNER_PID, table))?
        .into_iter()
        .map(|row| {
            // The address is stored in network byte order.
            let ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
            (IpAddr::V4(ip), row.dwLocalPort, row.dwOwningPid)
        });
    let v6 = table::<MIB_TCP6ROW_OWNER_PID>(AF_INET6, offset_of!(MIB_TCP6TABLE_OWNER_PID, table))?
        .into_iter()
        .map(|row| {
            let ip = Ipv6Addr::from(row.ucLocalAddr);
            (IpAddr::V6(ip), row.dwLocalPort, row.dwOwningPid)
        });
    let mut owners: Vec<_> = v4
        .chain(v6)
        // The port is in network byte order in the low 16 bits.
        .filter(|&(ip, port, _)| {
            u16::from_be(port as u16) == target.port() && serves(ip, target.ip())
        })
        .map(|(_, _, pid)| pid)
        .collect();
    owners.sort_unstable();
    owners.dedup();
    Ok(owners)
}

/// A socket bound to `::` may also accept IPv4. The table does not say whether it
/// does, so it is counted.
fn serves(bound: IpAddr, target: IpAddr) -> bool {
    bound == target
        || bound == IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        || (target.is_ipv4() && bound == IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

/// Reads a listener table: a `u32` row count, then the rows at `rows_at`.
fn table<Row: Copy>(family: u16, rows_at: usize) -> Result<Vec<Row>> {
    let mut size = 0u32;
    loop {
        // `u32` elements give the buffer the alignment the rows need.
        let mut buffer = vec![0u32; (size as usize).div_ceil(size_of::<u32>())];
        // SAFETY: `size` never exceeds the buffer's size in bytes.
        let status = unsafe {
            GetExtendedTcpTable(
                buffer.as_mut_ptr().cast(),
                &raw mut size,
                0,
                family.into(),
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        match status {
            // The table can grow between two calls, so this may repeat.
            ERROR_INSUFFICIENT_BUFFER => {}
            ERROR_SUCCESS if buffer.is_empty() => return Ok(Vec::new()),
            ERROR_SUCCESS => {
                const { assert!(align_of::<Row>() <= align_of::<u32>()) };
                // SAFETY: the system wrote that many rows at this offset.
                return Ok(unsafe {
                    let rows = buffer.as_ptr().byte_add(rows_at).cast::<Row>();
                    std::slice::from_raw_parts(rows, buffer[0] as usize).to_vec()
                });
            }
            code => return Err(os_error(t!("reading the list of open ports"), code)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn finds_the_owner_of_a_port() {
        let me = [std::process::id()];
        for (bind, target) in [("127.0.0.1:0", "127.0.0.1"), ("[::1]:0", "::1")] {
            let socket = TcpListener::bind(bind).unwrap();
            let port = socket.local_addr().unwrap().port();
            let target = SocketAddr::new(target.parse().unwrap(), port);
            assert_eq!(owners(target).unwrap(), me, "{bind}");
            drop(socket);
            assert!(owners(target).unwrap().is_empty(), "{bind}");
        }
    }

    /// Not tested with real sockets: listening on all interfaces makes Windows
    /// Firewall ask the user and add rules for the test program.
    #[test]
    fn wildcard_listeners_count() {
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        assert!(serves(ip("0.0.0.0"), ip("127.0.0.1")));
        assert!(serves(ip("::"), ip("127.0.0.1")));
        assert!(serves(ip("::"), ip("::1")));
        assert!(!serves(ip("0.0.0.0"), ip("::1")));
    }

    #[test]
    fn another_loopback_address_does_not_count() {
        let socket = TcpListener::bind("127.0.0.2:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        assert!(
            owners(SocketAddr::new([127, 0, 0, 1].into(), port))
                .unwrap()
                .is_empty()
        );
    }
}
