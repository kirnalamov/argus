//! Installs real WFP filters, so it needs an elevated terminal:
//!
//!     cargo test --test windows_firewall -- --ignored --test-threads=1
//!
//! The rules target this test's own executable, apart from one brief check that
//! blocks DNS system-wide. All of them live in a dynamic WFP session and vanish
//! when the test process ends, however it ends.
#![cfg(windows)]

use std::fs;
use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::time::Duration;

use argus::backend::{
    BackendError, FilterPolicy, ImageRules, LaunchSpec, LocalProxy, SecurePath, SecurityBackend,
    TunnelInterface,
};
use argus::windows_backend::WindowsBackend;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceIndexToLuid, GetBestInterface,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;

/// TEST-NET-1 is never routed, so nobody ever receives these attempts.
const REMOTE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

/// These tests never change the environment, so the state directory stays unused.
fn backend() -> WindowsBackend {
    WindowsBackend::new(&std::env::temp_dir().join("argus-test-unused"))
}

/// WFP refuses a blocked TCP connection immediately. Without a block the attempt
/// times out, or succeeds if a VPN client answers for every address.
fn blocked(port: u16) -> bool {
    match TcpStream::connect_timeout(&(REMOTE, port).into(), Duration::from_secs(1)) {
        Ok(_) => false,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => true,
        Err(e) if e.kind() == ErrorKind::TimedOut => false,
        Err(e) => panic!("no usable default route: {e}"),
    }
}

/// Sends a real DNS query to 1.1.1.1. Blocked UDP is dropped without an error, so
/// only a missing reply shows it.
fn ask_dns(socket: &UdpSocket) -> io::Result<usize> {
    let query =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    socket.send_to(query, "1.1.1.1:53")?;
    socket.recv(&mut [0; 512])
}

fn udp_socket() -> UdpSocket {
    UdpSocket::bind("0.0.0.0:0").unwrap()
}

/// The interface that really carries traffic, which stands in for the tunnel.
fn default_interface() -> TunnelInterface {
    let mut index = 0;
    let mut luid = NET_LUID_LH::default();
    unsafe {
        let status = GetBestInterface(u32::from_ne_bytes(REMOTE.octets()), &raw mut index);
        assert_eq!(status, 0, "no default route");
        assert_eq!(ConvertInterfaceIndexToLuid(index, &raw mut luid), 0);
        TunnelInterface {
            name: "default".into(),
            id: luid.Value,
        }
    }
}

fn is_running(backend: &WindowsBackend, pid: u32) -> bool {
    let cmd = [r"C:\Windows\System32\cmd.exe".into()];
    let running = backend.find_running(&cmd).unwrap();
    running.iter().any(|p| p.pid == pid)
}

/// This test's own executable.
fn me(online: bool, allow_loopback: bool) -> Vec<ImageRules> {
    vec![ImageRules {
        image: std::env::current_exe().unwrap(),
        online,
        allow_loopback,
    }]
}

fn policy(tunnel: Option<TunnelInterface>) -> FilterPolicy {
    FilterPolicy {
        images: me(true, true),
        path: tunnel.map(SecurePath::Tunnel),
        guard_dns: false,
    }
}

#[test]
#[ignore = "needs administrator rights"]
fn traffic_is_confined_to_the_bound_interface() {
    let backend = backend();
    backend.preflight().unwrap();
    assert!(!blocked(9), "already blocked before any rules");

    backend.apply_filters(&policy(None)).unwrap();
    assert!(blocked(9), "no tunnel must mean no network");

    let real = default_interface();
    backend.apply_filters(&policy(Some(real.clone()))).unwrap();
    assert!(!blocked(9), "the bound interface must work");

    let other = TunnelInterface {
        id: real.id ^ (1 << 30),
        ..real.clone()
    };
    backend.apply_filters(&policy(Some(other))).unwrap();
    assert!(blocked(9), "any other interface must be blocked");

    let locked = FilterPolicy {
        images: me(false, true),
        ..policy(Some(real))
    };
    backend.apply_filters(&locked).unwrap();
    assert!(blocked(9), "lock mode must block the tunnel too");

    backend.remove_filters().unwrap();
    assert!(!blocked(9), "rules must be gone after removal");
}

#[test]
#[ignore = "needs administrator rights"]
fn a_missing_file_leaves_the_other_rules_in_force() {
    let backend = backend();
    backend.apply_filters(&policy(None)).unwrap();
    let mut gone = policy(None);
    gone.images.push(ImageRules {
        image: r"C:\does\not\exist.exe".into(),
        online: true,
        allow_loopback: true,
    });
    backend.apply_filters(&gone).unwrap();
    assert!(blocked(9) && backend.filters_active().unwrap());
    backend.remove_filters().unwrap();
    assert!(!backend.filters_active().unwrap());
}

#[test]
#[ignore = "needs administrator rights"]
fn closed_connections_are_reported_with_their_address() {
    let backend = backend();
    backend.apply_filters(&policy(None)).unwrap();
    backend.closed();
    assert!(blocked(443));
    let remote = (REMOTE, 443).into();
    let mut reported = Vec::new();
    for _ in 0..50 {
        reported.extend(backend.closed());
        if reported.iter().any(|closed| closed.remote == Some(remote)) {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    backend.remove_filters().unwrap();
    let closed = reported.iter().find(|closed| closed.remote == Some(remote));
    let closed = closed.unwrap_or_else(|| {
        panic!(
            "not reported: {reported:?}. Does WFP collect events? netsh wfp show options netevents"
        )
    });
    assert_eq!(closed.image, std::env::current_exe().unwrap());
    assert!(!closed.lookup);
}

#[test]
#[ignore = "needs administrator rights"]
fn loopback_follows_the_setting() {
    let backend = backend();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let reachable = || TcpStream::connect_timeout(&address, Duration::from_secs(2)).is_ok();

    backend.apply_filters(&policy(None)).unwrap();
    assert!(reachable());
    let strict = FilterPolicy {
        images: me(true, false),
        ..policy(None)
    };
    backend.apply_filters(&strict).unwrap();
    assert!(!reachable());
}

#[test]
#[ignore = "needs administrator rights"]
fn proxy_mode_permits_only_the_proxy_port() {
    let backend = backend();
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    let reachable = |listener: &TcpListener| {
        let address = listener.local_addr().unwrap();
        TcpStream::connect_timeout(&address, Duration::from_secs(2)).is_ok()
    };
    let through = |process: &str| FilterPolicy {
        path: Some(SecurePath::Proxy(LocalProxy {
            endpoint: format!("socks5://{}", proxy.local_addr().unwrap())
                .parse()
                .unwrap(),
            process: process.into(),
        })),
        images: me(true, false),
        ..policy(None)
    };

    // This test plays both the protected app and the proxy.
    let me = std::env::current_exe().unwrap();
    let me = me.to_str().unwrap();
    backend.apply_filters(&through(me)).unwrap();
    // A blocked app may not accept connections either, not even as the proxy, so
    // only the connecting side can be checked with a single process.
    assert!(!reachable(&other), "reached a port that is not the proxy");
    assert!(blocked(9), "reached the network directly");

    // An unprotected client reaches the port only if the right process serves it.
    let unprotected = |policy| FilterPolicy {
        images: vec![],
        ..policy
    };
    backend.apply_filters(&unprotected(through(me))).unwrap();
    assert!(reachable(&proxy) && reachable(&other));
    let wrong = through(r"C:\Windows\System32\cmd.exe");
    backend.apply_filters(&unprotected(wrong)).unwrap();
    assert!(!reachable(&proxy) && reachable(&other));
}

#[test]
#[ignore = "needs administrator rights and internet access"]
fn dns_guard_applies_to_unprotected_processes() {
    let backend = backend();
    let argus = FilterPolicy {
        images: vec![],
        guard_dns: true,
        ..policy(None)
    };
    backend.apply_filters(&argus).unwrap();
    assert!(blocked(53) && blocked(853));
    assert!(!blocked(54));
    assert!(ask_dns(&udp_socket()).is_err());
}

/// Sockets already in use before the rules existed must be cut off as well.
#[test]
#[ignore = "needs administrator rights and internet access"]
fn udp_is_cut_off_on_new_and_existing_sockets() {
    let existing = udp_socket();
    ask_dns(&existing).expect("no DNS reply even without rules");

    let backend = backend();
    backend.apply_filters(&policy(None)).unwrap();
    assert!(ask_dns(&existing).is_err(), "an existing flow kept working");
    assert!(
        ask_dns(&udp_socket()).is_err(),
        "a new flow was let through"
    );

    backend
        .apply_filters(&policy(Some(default_interface())))
        .unwrap();
    ask_dns(&udp_socket()).expect("the bound interface must carry UDP");
}

#[test]
#[ignore = "needs administrator rights"]
fn a_second_instance_is_detected() {
    let first = backend();
    first.apply_filters(&policy(None)).unwrap();
    let second = backend().apply_filters(&policy(None));
    assert!(matches!(second, Err(BackendError::AlreadyRunning)));
    drop(first);
    backend().apply_filters(&policy(None)).unwrap();
}

#[test]
#[ignore = "needs administrator rights"]
fn launched_apps_do_not_inherit_admin_rights() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("groups.txt");
    let backend = backend();
    let process = backend
        .spawn_suspended(&LaunchSpec {
            program: r"C:\Windows\System32\cmd.exe".into(),
            args: vec!["/c".into(), format!("whoami /groups >{}", file.display())],
            working_dir: None,
            kill_with_agent: true,
            console: None,
        })
        .unwrap();
    let pid = process.pid();
    process.resume().unwrap();
    while is_running(&backend, pid) {
        std::thread::sleep(Duration::from_millis(50));
    }
    let groups = fs::read(&file).unwrap();
    let groups = String::from_utf8_lossy(&groups);
    assert!(
        groups.contains("S-1-16-8192"),
        "not medium integrity: {groups}"
    );
}
