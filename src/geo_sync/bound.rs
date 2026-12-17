//! An HTTP client whose sockets are pinned to one network interface.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use socket2::{Domain, Socket, Type};
use ureq::config::Config;
use ureq::unversioned::resolver::DefaultResolver;
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, LazyBuffers, NextTimeout, RustlsConnector, Transport,
};
use ureq::{Agent, Error, Timeout};

use super::Latency;
use crate::backend::TunnelInterface;

pub(super) fn agent(config: Config, tunnel: TunnelInterface, latency: Latency) -> Agent {
    let connector = BoundConnector(tunnel, latency).chain(RustlsConnector::default());
    Agent::with_parts(config, connector, DefaultResolver::default())
}

#[derive(Debug)]
struct BoundConnector(TunnelInterface, Latency);

impl Connector for BoundConnector {
    type Out = BoundTransport;

    fn connect(
        &self,
        details: &ConnectionDetails,
        _: Option<()>,
    ) -> Result<Option<BoundTransport>, Error> {
        let timeout = time_left(details.timeout);
        let mut last = io::Error::from(io::ErrorKind::HostUnreachable);
        for address in &details.addrs {
            match connect(&self.0, *address, timeout) {
                Ok(stream) => {
                    return Ok(Some(BoundTransport {
                        stream,
                        sent: None,
                        answered: false,
                        latency: self.1.clone(),
                        buffers: LazyBuffers::new(
                            details.config.input_buffer_size(),
                            details.config.output_buffer_size(),
                        ),
                    }));
                }
                Err(error) => last = error,
            }
        }
        Err(last.into())
    }
}

pub(super) fn connect(
    tunnel: &TunnelInterface,
    address: SocketAddr,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let socket = Socket::new(Domain::for_address(address), Type::STREAM, None)?;
    pin(&socket, tunnel, address.is_ipv6())?;
    socket.connect_timeout(&address.into(), timeout)?;
    Ok(socket.into())
}

#[cfg(windows)]
fn pin(socket: &Socket, tunnel: &TunnelInterface, ipv6: bool) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceLuidToIndex;
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::Networking::WinSock::{
        IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, setsockopt,
    };

    let luid = NET_LUID_LH { Value: tunnel.id };
    let mut index = 0;
    // SAFETY: valid in and out pointers.
    let status = unsafe { ConvertInterfaceLuidToIndex(&raw const luid, &raw mut index) };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let (level, option, value) = if ipv6 {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, index)
    } else {
        // Only the IPv4 option takes the index in network byte order.
        (IPPROTO_IP, IP_UNICAST_IF, index.to_be())
    };
    // SAFETY: valid socket, and a 4-byte option value.
    let result = unsafe {
        setsockopt(
            socket.as_raw_socket() as _,
            level as _,
            option as _,
            (&raw const value).cast(),
            size_of::<u32>() as i32,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
fn pin(socket: &Socket, tunnel: &TunnelInterface, _ipv6: bool) -> io::Result<()> {
    socket.bind_device(Some(tunnel.name.as_bytes()))
}

#[cfg(target_os = "macos")]
fn pin(socket: &Socket, tunnel: &TunnelInterface, ipv6: bool) -> io::Result<()> {
    let index = u32::try_from(tunnel.id)
        .ok()
        .and_then(std::num::NonZeroU32::new)
        .ok_or(io::ErrorKind::InvalidInput)?;
    if ipv6 {
        socket.bind_device_by_index_v6(Some(index))
    } else {
        socket.bind_device_by_index_v4(Some(index))
    }
}

/// Opening a connection tells nothing about the distance, because many VPN clients
/// accept it themselves. The first answer does. Later ones may have been on their way
/// already when something was sent.
struct BoundTransport {
    stream: TcpStream,
    /// When the first request went out, and `None` once it was answered.
    sent: Option<Instant>,
    answered: bool,
    latency: Latency,
    buffers: LazyBuffers,
}

impl std::fmt::Debug for BoundTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.stream.fmt(f)
    }
}

impl Transport for BoundTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), Error> {
        self.stream.set_write_timeout(Some(time_left(timeout)))?;
        let output = &self.buffers.output()[..amount];
        self.stream.write_all(output).map_err(timed_out)?;
        if !self.answered {
            self.sent = Some(Instant::now());
        }
        Ok(())
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, Error> {
        self.stream.set_read_timeout(Some(time_left(timeout)))?;
        let count = self
            .stream
            .read(self.buffers.input_append_buf())
            .map_err(timed_out)?;
        if count > 0
            && let Some(sent) = self.sent.take()
        {
            self.answered = true;
            self.latency.record(sent.elapsed());
        }
        self.buffers.input_appended(count);
        Ok(count > 0)
    }

    /// Connections are never pooled, so none is ever offered for reuse.
    fn is_open(&mut self) -> bool {
        false
    }
}

fn time_left(timeout: NextTimeout) -> Duration {
    timeout.not_zero().map_or(super::TIMEOUT, |left| *left)
}

fn timed_out(error: io::Error) -> Error {
    match error.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Error::Timeout(Timeout::Global),
        _ => error.into(),
    }
}
