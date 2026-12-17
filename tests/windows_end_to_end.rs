//! Runs the real agent on a real tunnel, with nothing simulated. Needs an elevated
//! terminal, a connected VPN, and two settings:
//!
//!     $env:ARGUS_TUNNEL = 'wg0'          # the VPN's adapter
//!     $env:ARGUS_ROUTER = '192.168.1.1'  # reachable without the VPN
//!     cargo test --test windows_end_to_end -- --ignored --nocapture
//!
//! Only a copy of this test is confined, apart from DNS outside the tunnel, which is
//! blocked for all programs meanwhile. The time zone and region follow the tunnel's
//! exit and are restored. The VPN itself is left alone.
#![cfg(windows)]

use std::fs;
use std::io::{ErrorKind, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::{Duration, Instant};

use argus::backend::SecurePath;
use argus::config::{Config, ExitRule, OnWrongExit, SavedIp, SecureRoute, TunnelSelector};
use argus::supervisor::{self, AppRun, Status};
use windows_sys::Win32::Globalization::{GEOCLASS_NATION, GetUserGeoID};
use windows_sys::Win32::System::Time::{
    DYNAMIC_TIME_ZONE_INFORMATION, GetDynamicTimeZoneInformation,
};

const ROUND: Duration = Duration::from_millis(500);

/// Whether a connection outside the tunnel is refused by the rules. Aims at the
/// router, because many VPN clients already block everything beyond it themselves.
fn bypass_is_blocked(router: Ipv4Addr, port: u16) -> bool {
    match TcpStream::connect_timeout(&(router, port).into(), Duration::from_secs(2)) {
        Ok(_) => false,
        Err(e) => e.kind() == ErrorKind::PermissionDenied,
    }
}

fn try_tunnel() -> &'static str {
    let server = SocketAddr::from(([1, 1, 1, 1], 443));
    match TcpStream::connect_timeout(&server, Duration::from_secs(3)) {
        Ok(_) => "works",
        Err(e) if e.kind() == ErrorKind::PermissionDenied => "blocked",
        Err(_) => "fails",
    }
}

/// The app being guarded. Does nothing unless `router.txt` lies next to it.
#[test]
#[ignore = "started by the other test"]
fn probe() {
    let directory = std::env::current_exe().unwrap().with_file_name("");
    let Ok(router) = fs::read_to_string(directory.join("router.txt")) else {
        return;
    };
    let router = router.trim().parse().unwrap();
    let mut log = fs::File::create(directory.join("probe.log")).unwrap();
    // Ends by itself in case the agent fails to end it.
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(300) {
        let tunnel = try_tunnel();
        let bypass = if bypass_is_blocked(router, 9) {
            "blocked"
        } else {
            "LEAK"
        };
        writeln!(log, "tunnel {tunnel}, bypass {bypass}").unwrap();
        sleep(ROUND);
    }
}

fn environment() -> (String, u8, i32) {
    let mut info = DYNAMIC_TIME_ZONE_INFORMATION::default();
    let region = unsafe {
        GetDynamicTimeZoneInformation(&raw mut info);
        GetUserGeoID(GEOCLASS_NATION)
    };
    let key = String::from_utf16_lossy(&info.TimeZoneKeyName);
    let key = key.split('\0').next().unwrap().to_owned();
    (key, info.DynamicDaylightTimeDisabled, region)
}

struct Log(PathBuf);

impl Log {
    fn lines(&self) -> Vec<String> {
        let text = fs::read_to_string(&self.0).unwrap_or_default();
        text.lines().map(str::to_owned).collect()
    }

    /// Waits for a round that began after this call and went as `expected`.
    fn wait_for(&self, expected: &str) {
        // The round under way may have begun before.
        let old = self.lines().len() + 1;
        wait_for(expected, || {
            self.lines().iter().skip(old).any(|line| line == expected)
        });
    }
}

fn wait_for(what: &str, condition: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        sleep(Duration::from_millis(50));
    }
}

const OPEN: &str = "tunnel works, bypass blocked";

#[test]
#[ignore = "needs administrator rights and a connected VPN"]
fn the_whole_agent_on_a_real_tunnel() {
    let tunnel = std::env::var("ARGUS_TUNNEL").expect("ARGUS_TUNNEL is not set");
    let router = std::env::var("ARGUS_ROUTER").expect("ARGUS_ROUTER is not set");
    let router: Ipv4Addr = router.parse().unwrap();

    let dir = tempfile::tempdir().unwrap();
    // The path as Windows reports it, without short names.
    let dir = dir.path().canonicalize().unwrap();
    let dir = Path::new(dir.to_str().unwrap().trim_start_matches(r"\\?\"));
    let app = dir.join("argus-probe.exe");
    fs::copy(std::env::current_exe().unwrap(), &app).unwrap();
    fs::write(dir.join("router.txt"), router.to_string()).unwrap();
    let log = Log(dir.join("probe.log"));
    let config = Config::parse(&format!(
        "[tunnel]\ninterface='{tunnel}'\n[policy]\non_agent_exit='terminate'\n[geo_sync]\n\
         [[app]]\nname='probe'\npath='{}'\nargs=['probe', '--exact', '--ignored']",
        app.display()
    ))
    .unwrap();

    let before = environment();
    // Some VPN clients block direct DNS themselves, which hides our own rule.
    let dns = [53, 853]
        .into_iter()
        .find(|&p| !bypass_is_blocked(router, p));
    if dns.is_none() {
        eprintln!("NOT CHECKED: the DNS rule, since direct DNS is already blocked");
    }
    let dns_is_blocked = || dns.map(|port| bypass_is_blocked(router, port));
    assert!(!bypass_is_blocked(router, 9), "already blocked");

    argus::activity::init(true);
    let backend = argus::platform_backend().unwrap().into();
    let handle = supervisor::start(backend, config.clone(), Box::new(|| {})).unwrap();
    // Cleans up also if an assertion fails.
    struct Stop(supervisor::SupervisorHandle);
    impl Drop for Stop {
        fn drop(&mut self) {
            self.0.stop();
        }
    }
    let _stop = Stop(handle.clone());
    let status = |wanted: Status| {
        wait_for(&format!("{wanted:?}"), || handle.state().status == wanted);
    };
    let run = |wanted| {
        wait_for(&format!("{wanted:?}"), || {
            handle.state().apps[0].run == wanted
        });
    };

    eprintln!("--- protected");
    handle.launch("probe");
    status(Status::Protected);
    let state = handle.state();
    assert!(matches!(state.path, Some(SecurePath::Tunnel(t)) if t.name == tunnel));
    let exit = state.exit.expect("the exit was not detected");
    assert_ne!(exit.ip, IpAddr::V4(router));
    let zone = state.synced.expect("nothing was synced");
    assert_eq!(zone.windows_zone(), Some(environment().0.as_str()));
    run(AppRun::Running);
    log.wait_for(OPEN);
    assert_ne!(dns_is_blocked(), Some(false), "direct DNS must be blocked");
    assert!(
        !bypass_is_blocked(router, 9),
        "other programs were affected"
    );

    eprintln!("--- kill switch");
    let mut locked = config.clone();
    locked.policy.lock_mode = true;
    handle.reload(locked).unwrap();
    status(Status::Locked);
    log.wait_for("tunnel blocked, bypass blocked");
    handle.reload(config.clone()).unwrap();
    status(Status::Protected);
    log.wait_for(OPEN);

    eprintln!("--- tunnel lost");
    let mut lost = config.clone();
    lost.route = SecureRoute::Tunnel(TunnelSelector::Name("argus-no-such-adapter".into()));
    handle.reload(lost).unwrap();
    run(AppRun::Frozen);
    assert!(matches!(handle.state().status, Status::PathDown(_)));
    let rounds = log.lines().len();
    sleep(ROUND * 8);
    assert_eq!(log.lines().len(), rounds, "kept running without a tunnel");
    assert_ne!(
        dns_is_blocked(),
        Some(true),
        "the VPN client must be able to find its server"
    );
    handle.reload(config.clone()).unwrap();
    status(Status::Protected);
    log.wait_for(OPEN);

    eprintln!("--- another exit than the app may use");
    let only = |ip: IpAddr, reaction| {
        let mut changed = config.clone();
        changed.apps[0].exit_rule = ExitRule::Ips;
        changed.apps[0].allowed_ips = vec![SavedIp {
            ip,
            name: String::new(),
            country: None,
        }];
        changed.apps[0].on_wrong_exit = reaction;
        handle.reload(changed).unwrap();
    };
    let elsewhere = IpAddr::from([203, 0, 113, 7]);
    only(elsewhere, OnWrongExit::Freeze);
    run(AppRun::Frozen);
    let rounds = log.lines().len();
    sleep(ROUND * 8);
    assert_eq!(log.lines().len(), rounds, "kept running at a wrong exit");
    only(elsewhere, OnWrongExit::Offline);
    run(AppRun::Running);
    log.wait_for("tunnel blocked, bypass blocked");
    only(exit.ip, OnWrongExit::Freeze);
    run(AppRun::Running);
    log.wait_for(OPEN);

    // Up to here the app must never have had a way around the tunnel.
    let leaks = |log: &Log| log.lines().iter().filter(|l| l.contains("LEAK")).count();
    assert_eq!(leaks(&log), 0, "{:#?}", log.lines());

    // This also proves that the app would have noticed a leak.
    eprintln!("--- paused");
    handle.pause();
    status(Status::Paused);
    log.wait_for("tunnel works, bypass LEAK");
    handle.resume();
    status(Status::Protected);
    log.wait_for(OPEN);

    eprintln!("--- stopped");
    handle.stop();
    assert_eq!(handle.state().status, Status::Stopped);
    sleep(ROUND * 2);
    let rounds = log.lines().len();
    sleep(ROUND * 8);
    assert_eq!(log.lines().len(), rounds, "the app survived the agent");
    assert_ne!(dns_is_blocked(), Some(true), "rules were left behind");
    assert_eq!(environment(), before);
}
