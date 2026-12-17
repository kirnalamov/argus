//! Runs the supervisor on real processes and real change events. Only what needs
//! administrator rights or changes the system is simulated: the filters, the
//! tunnel, and the time zone and region.
#![cfg(windows)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::sleep;
use std::time::{Duration, Instant};

use argus::backend::*;
use argus::config::{Config, SecureRoute};
use argus::geo_sync::ExitLocation;
use argus::supervisor::{self, AppRun, Status};
use argus::windows_backend::WindowsBackend;

struct HalfReal {
    real: WindowsBackend,
    tunnel_up: AtomicBool,
    filters: Mutex<Option<FilterPolicy>>,
}

impl SecurityBackend for HalfReal {
    fn name(&self) -> &'static str {
        "half-real"
    }
    fn preflight(&self) -> Result<()> {
        Ok(())
    }
    fn find_path(&self, _: &SecureRoute) -> Result<Option<SecurePath>> {
        Ok(self.tunnel_up.load(Ordering::SeqCst).then(|| {
            SecurePath::Tunnel(TunnelInterface {
                name: "test".into(),
                id: 1,
            })
        }))
    }
    fn path_revision(&self, path: &SecurePath) -> Result<u64> {
        self.real.path_revision(path)
    }
    fn tunnel_candidates(&self) -> Result<Vec<String>> {
        self.real.tunnel_candidates()
    }
    fn apply_filters(&self, policy: &FilterPolicy) -> Result<()> {
        *self.filters.lock().unwrap() = Some(policy.clone());
        Ok(())
    }
    fn remove_filters(&self) -> Result<()> {
        *self.filters.lock().unwrap() = None;
        Ok(())
    }
    fn filters_active(&self) -> Result<bool> {
        Ok(self.filters.lock().unwrap().is_some())
    }
    fn spawn_suspended(&self, spec: &LaunchSpec) -> Result<Box<dyn SuspendedProcess>> {
        self.real.spawn_suspended(spec)
    }
    fn watch(&self, notify: Notify) -> Result<Subscription> {
        self.real.watch(notify)
    }
    fn find_running(&self, images: &[PathBuf]) -> Result<Vec<RunningProcess>> {
        self.real.find_running(images)
    }
    fn freeze_tree(&self, root: ProcessId) -> Result<FreezeReport> {
        self.real.freeze_tree(root)
    }
    fn thaw_all(&self) -> Vec<(ProcessId, BackendError)> {
        self.real.thaw_all()
    }
    fn snapshot_environment(&self) -> Result<()> {
        Ok(())
    }
    fn sync_environment(&self, _: &ExitLocation) -> Result<()> {
        Ok(())
    }
    fn restore_environment(&self) -> Result<()> {
        Ok(())
    }
    fn shutdown(&self) -> Result<()> {
        self.real.shutdown()?;
        self.remove_filters()
    }
}

fn wait_for(what: &str, condition: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        sleep(Duration::from_millis(20));
    }
}

fn size(file: &Path) -> u64 {
    fs::metadata(file).map_or(0, |m| m.len())
}

#[test]
fn an_app_is_launched_frozen_resumed_and_killed() {
    let dir = tempfile::tempdir().unwrap();
    // A copy, so that no other command prompt on this machine is affected.
    let shell = dir.path().join("guarded.exe");
    fs::copy(r"C:\Windows\System32\cmd.exe", &shell).unwrap();
    let output = dir.path().join("out.txt");
    let script = dir.path().join("ticker.bat");
    fs::write(
        &script,
        format!(
            "@echo off\r\n:loop\r\necho x>>\"{}\"\r\nping -n 1 127.0.0.1 >nul\r\ngoto loop\r\n",
            output.display()
        ),
    )
    .unwrap();
    let config = Config::parse(&format!(
        "[tunnel]\ninterface='test'\n[policy]\non_agent_exit='terminate'\n\
         [[app]]\nname='ticker'\npath='{}'\nargs=['/c', '{}']",
        shell.display(),
        script.display()
    ))
    .unwrap();

    let backend = Arc::new(HalfReal {
        real: WindowsBackend::new(dir.path()),
        tunnel_up: AtomicBool::new(false),
        filters: Mutex::default(),
    });
    let handle = supervisor::start(backend.clone(), config, Box::new(|| {})).unwrap();
    let run = || handle.state().apps[0].run;
    let grows = || {
        let before = size(&output);
        wait_for("a sign of life", || size(&output) > before);
    };

    handle.launch("ticker");
    sleep(Duration::from_millis(500));
    assert!(!output.exists(), "started without a tunnel");

    backend.tunnel_up.store(true, Ordering::SeqCst);
    wait_for("the launch", || run() == AppRun::Running);
    grows();

    // ping.exe is not in the configuration, but its start is reported at once.
    let covers_ping = |image: &PathBuf| image.ends_with("PING.EXE");
    wait_for("rules for the child", || {
        let filters = backend.filters.lock().unwrap();
        filters
            .as_ref()
            .unwrap()
            .images
            .iter()
            .any(|i| covers_ping(&i.image))
    });

    backend.tunnel_up.store(false, Ordering::SeqCst);
    wait_for("the freeze", || run() == AppRun::Frozen);
    assert!(matches!(handle.state().status, Status::PathDown(_)));
    let before = size(&output);
    sleep(Duration::from_millis(700));
    assert_eq!(size(&output), before, "kept running without a tunnel");

    backend.tunnel_up.store(true, Ordering::SeqCst);
    wait_for("the thaw", || run() == AppRun::Running);
    grows();

    handle.stop();
    assert_eq!(handle.state().status, Status::Stopped);
    let before = size(&output);
    sleep(Duration::from_millis(700));
    assert_eq!(size(&output), before, "survived the agent");
}
