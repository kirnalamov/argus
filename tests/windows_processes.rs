//! Launches and freezes real processes. Needs no administrator rights.
#![cfg(windows)]

use std::fs;
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::{Duration, Instant};

use argus::backend::{
    BackendError, BackendEvent, FilterPolicy, ImageRules, LaunchSpec, RunningProcess,
    SecurityBackend,
};
use argus::windows_backend::WindowsBackend;
use tempfile::TempDir;

const CMD: &str = r"C:\Windows\System32\cmd.exe";

/// These tests never change the environment, so the state directory stays unused.
fn backend() -> WindowsBackend {
    WindowsBackend::new(&std::env::temp_dir().join("argus-test-unused"))
}

fn is_running(backend: &WindowsBackend, pid: u32) -> bool {
    let running = backend.find_running(&[CMD.into()]).unwrap();
    running.iter().any(|p| p.pid == pid)
}

fn cmd(script: String, kill_with_agent: bool) -> LaunchSpec {
    LaunchSpec {
        program: CMD.into(),
        args: vec!["/c".into(), script],
        working_dir: None,
        kill_with_agent,
    }
}

/// Writes a batch file that appends to `file` forever, as a visible sign of life,
/// and returns its path.
fn ticker(file: &Path) -> String {
    let script = file.with_file_name("ticker.bat");
    let body = format!(
        "@echo off\r\n:loop\r\necho x>>\"{}\"\r\nping -n 1 127.0.0.1 >nul\r\ngoto loop\r\n",
        file.display()
    );
    fs::write(&script, body).unwrap();
    script.display().to_string()
}

fn size(file: &Path) -> u64 {
    fs::metadata(file).map_or(0, |m| m.len())
}

fn grows(file: &Path) -> bool {
    let before = size(file);
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if size(file) > before {
            return true;
        }
        sleep(Duration::from_millis(20));
    }
    false
}

fn stays_still(file: &Path) -> bool {
    let before = size(file);
    sleep(Duration::from_millis(700));
    size(file) == before
}

fn temp_file() -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("out.txt");
    (dir, file)
}

#[test]
fn launched_app_runs_only_after_resume() {
    let (_dir, file) = temp_file();
    let backend = backend();
    let process = backend.spawn_suspended(&cmd(ticker(&file), true)).unwrap();
    sleep(Duration::from_millis(500));
    assert!(!file.exists(), "ran while suspended");
    process.resume().unwrap();
    assert!(grows(&file));
}

#[test]
fn dropping_a_suspended_app_kills_it() {
    let (_dir, file) = temp_file();
    let backend = backend();
    let process = backend.spawn_suspended(&cmd(ticker(&file), false)).unwrap();
    let pid = process.pid();
    let running = || is_running(&backend, pid);
    assert!(running());
    drop(process);
    sleep(Duration::from_millis(300));
    assert!(!running());
    assert!(!file.exists());
}

#[test]
fn batch_files_are_refused() {
    let (dir, file) = temp_file();
    let script = dir.path().join("app.bat");
    fs::write(&script, format!("echo x>{}", file.display())).unwrap();
    let spec = LaunchSpec {
        program: script,
        args: vec![],
        working_dir: None,
        kill_with_agent: false,
    };
    let result = backend().spawn_suspended(&spec);
    assert!(matches!(result, Err(BackendError::ImageMismatch { .. })));
    sleep(Duration::from_millis(300));
    assert!(!file.exists());
}

#[test]
fn freezing_covers_children_and_is_idempotent() {
    let (_dir, file) = temp_file();
    let backend = backend();
    let script = format!("{CMD} /c {}", ticker(&file));
    let process = backend.spawn_suspended(&cmd(script, true)).unwrap();
    let pid = process.pid();
    process.resume().unwrap();
    assert!(grows(&file));

    let report = backend.freeze_tree(pid).unwrap();
    assert!(report.is_complete(), "{report:?}");
    assert!(report.frozen.len() >= 2, "{report:?}");
    assert!(stays_still(&file));

    // A second freeze must not add a suspend count that thawing would miss.
    assert!(backend.freeze_tree(pid).unwrap().frozen.is_empty());
    assert!(backend.thaw_all().is_empty());
    assert!(grows(&file));
}

#[test]
fn orphaned_grandchildren_are_still_frozen() {
    let (_dir, file) = temp_file();
    let backend = backend();
    // `start` detaches the ticker and the launched process itself exits, so only
    // the job object still links the two.
    let script = format!("start /b {CMD} /c {}", ticker(&file));
    let process = backend.spawn_suspended(&cmd(script, true)).unwrap();
    let pid = process.pid();
    process.resume().unwrap();
    assert!(grows(&file));
    while is_running(&backend, pid) {
        sleep(Duration::from_millis(50));
    }

    let report = backend.freeze_tree(pid).unwrap();
    assert!(report.is_complete(), "{report:?}");
    assert!(stays_still(&file));
}

#[test]
fn children_are_found_and_reported() {
    let (_dir, file) = temp_file();
    let backend = backend();
    let (sender, events) = std::sync::mpsc::channel();
    let watch = backend
        .watch(Box::new(move |event| {
            let _ = sender.send(event);
        }))
        .unwrap();
    // Sent once right after registering.
    let wait = Duration::from_secs(5);
    assert_eq!(events.recv_timeout(wait), Ok(BackendEvent::NetworkChanged));

    let process = backend.spawn_suspended(&cmd(ticker(&file), true)).unwrap();
    process.resume().unwrap();
    while events.recv_timeout(wait).unwrap() != BackendEvent::ProcessStarted {}
    assert!(grows(&file));

    // The ticker keeps starting ping.exe, which no configuration mentions.
    let deadline = Instant::now() + wait;
    let is_ping = |p: &RunningProcess| {
        p.app == Path::new(CMD) && p.image.as_ref().is_some_and(|i| i.ends_with("PING.EXE"))
    };
    while !backend.find_running(&[]).unwrap().iter().any(is_ping) {
        assert!(Instant::now() < deadline, "ping.exe was never found");
    }

    drop(watch);
    while events.try_recv().is_ok() {}
    assert!(events.recv_timeout(Duration::from_millis(500)).is_err());
}

#[test]
fn backend_exit_releases_or_kills_as_configured() {
    for kill in [false, true] {
        let (_dir, file) = temp_file();
        let backend = backend();
        let process = backend.spawn_suspended(&cmd(ticker(&file), kill)).unwrap();
        let pid = process.pid();
        process.resume().unwrap();
        assert!(grows(&file));
        backend.freeze_tree(pid).unwrap();

        drop(backend);
        if kill {
            assert!(stays_still(&file), "survived the agent");
        } else {
            assert!(grows(&file), "was left frozen");
            let _ = std::process::Command::new("taskkill")
                .args(["/t", "/f", "/pid", &pid.to_string()])
                .output();
        }
    }
}

#[test]
fn freezing_an_unknown_process_is_an_error() {
    let result = backend().freeze_tree(u32::MAX - 3);
    assert!(matches!(result, Err(BackendError::NoSuchProcess(_))));
}

#[test]
fn filtering_without_admin_rights_is_reported() {
    let backend = backend();
    if backend.preflight().is_ok() {
        return; // Elevated: covered by windows_firewall.rs.
    }
    let policy = FilterPolicy {
        images: vec![ImageRules {
            image: CMD.into(),
            online: false,
            allow_loopback: true,
        }],
        path: None,
        guard_dns: false,
    };
    let result = backend.apply_filters(&policy);
    assert!(
        matches!(result, Err(BackendError::InsufficientPrivileges(_))),
        "{result:?}"
    );
}
