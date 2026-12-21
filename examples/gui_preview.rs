//! Shows the dashboard for working on its looks. Finding the tunnel or proxy and
//! its exit is real. Everything that would change the system is simulated, so
//! nothing is protected. The firewall page shows the real rules, but its changes stay
//! in memory.
//!
//!     cargo run --features gui --example gui_preview -- <config.toml>
//!
//! While it runs, files next to the configuration change the simulation:
//! `tunnel-down` takes the tunnel away and `app-running` starts the first app.
//!
//! `ARGUS_SHOTS=<folder>` saves a picture on F12, `ARGUS_PREVIEW_HEIGHT` makes the
//! window taller. With `ARGUS_PREVIEW_TAB` (`apps`,
//! `firewall`, `journal`, `settings`) the window opens on that tab, `ARGUS_PREVIEW_PICK`
//! selects an app or searches the firewall for it, `ARGUS_PREVIEW_PROGRAM` opens the
//! firewall page of a program, and a picture is taken by itself.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use argus::backend::*;
use argus::config::SecureRoute;
use argus::geo_sync::ExitLocation;

struct Preview {
    real: Box<dyn SecurityBackend>,
    directory: PathBuf,
    filters: Mutex<bool>,
    frozen: Mutex<HashSet<ProcessId>>,
}

impl Preview {
    fn has(&self, name: &str) -> bool {
        self.directory.join(name).exists()
    }
}

struct Pretend;

impl SuspendedProcess for Pretend {
    fn pid(&self) -> ProcessId {
        1
    }
    fn resume(self: Box<Self>) -> Result<()> {
        Ok(())
    }
}

impl SecurityBackend for Preview {
    fn name(&self) -> &'static str {
        "preview"
    }
    fn preflight(&self) -> Result<()> {
        if self.has("not-admin") {
            return Err(BackendError::InsufficientPrivileges(argus::t!(
                "protecting apps"
            )));
        }
        Ok(())
    }
    fn find_path(&self, route: &SecureRoute) -> Result<Option<SecurePath>> {
        if self.has("tunnel-down") {
            return Ok(None);
        }
        self.real.find_path(route)
    }
    fn path_revision(&self, _: &SecurePath) -> Result<u64> {
        Ok(0)
    }
    fn tunnel_candidates(&self) -> Result<Vec<String>> {
        self.real.tunnel_candidates()
    }
    fn apply_filters(&self, _: &FilterPolicy) -> Result<()> {
        *self.filters.lock().unwrap() = true;
        Ok(())
    }
    fn remove_filters(&self) -> Result<()> {
        *self.filters.lock().unwrap() = false;
        Ok(())
    }
    fn filters_active(&self) -> Result<bool> {
        Ok(*self.filters.lock().unwrap())
    }
    fn spawn_suspended(&self, _: &LaunchSpec) -> Result<Box<dyn SuspendedProcess>> {
        Ok(Box::new(Pretend))
    }
    fn watch(&self, _: Notify) -> Result<Subscription> {
        Ok(Box::new(()))
    }
    fn find_running(&self, images: &[PathBuf]) -> Result<Vec<RunningProcess>> {
        let app = images.first().filter(|_| self.has("app-running"));
        Ok(app
            .into_iter()
            .flat_map(|app| {
                let process = |pid, parent, image: PathBuf| RunningProcess {
                    pid,
                    image: Some(image),
                    app: app.clone(),
                    parent,
                };
                let helper = app.with_file_name("crashpad_handler.exe");
                [
                    process(1, None, app.clone()),
                    process(2, Some(1), r"C:\Windows\System32\cmd.exe".into()),
                    process(3, Some(2), r"C:\Windows\System32\conhost.exe".into()),
                    process(4, Some(1), helper),
                ]
            })
            .collect())
    }
    fn freeze_tree(&self, root: ProcessId) -> Result<FreezeReport> {
        self.frozen.lock().unwrap().insert(root);
        Ok(FreezeReport {
            frozen: vec![root],
            failed: vec![],
            settled: true,
        })
    }
    fn thaw_all(&self) -> Vec<(ProcessId, BackendError)> {
        self.frozen.lock().unwrap().clear();
        vec![]
    }
    fn snapshot_environment(&self) -> Result<()> {
        Ok(())
    }
    fn sync_environment(&self, _: &ExitLocation) -> Result<()> {
        Ok(())
    }
    fn own_environment(&self) -> Option<OwnEnvironment> {
        self.real.own_environment()
    }
    fn restore_environment(&self) -> Result<()> {
        Ok(())
    }
    fn shutdown(&self) -> Result<()> {
        self.remove_filters()
    }
}

fn main() {
    argus::activity::init(true);
    let start = argus::gui::Start::from_args(std::env::args_os().skip(1));
    let file = std::path::absolute(start.file.expect("a configuration file")).unwrap();
    let backend = Arc::new(Preview {
        real: argus::platform_backend().unwrap(),
        directory: file.parent().unwrap().to_owned(),
        filters: Mutex::default(),
        frozen: Mutex::default(),
    });
    // With ARGUS_SHOTS set to a folder, F12 saves a picture of the window there.
    let screenshot = std::env::var_os("ARGUS_SHOTS").map(|folder| {
        let folder = PathBuf::from(folder);
        let count = std::sync::atomic::AtomicUsize::new(0);
        let save: argus::gui::OnScreenshot = Arc::new(move |image| {
            let number = count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let file = folder.join(format!("shot-{number}.png"));
            let [width, height] = image.resolution();
            let writer = std::io::BufWriter::new(std::fs::File::create(&file).unwrap());
            let mut encoder = png::Encoder::new(writer, width as u32, height as u32);
            encoder.set_color(png::ColorType::Rgba);
            encoder.set_depth(png::BitDepth::Eight);
            let pixels: Vec<u8> = image.pixels().iter().flat_map(|c| c.to_array()).collect();
            encoder
                .write_header()
                .unwrap()
                .write_image_data(&pixels)
                .unwrap();
            eprintln!("saved {}", file.display());
        });
        save
    });
    argus::gui::run_preview(backend, file, start.hidden, screenshot).unwrap();
}
