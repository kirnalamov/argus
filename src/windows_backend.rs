//! Windows enforcement backend.

mod autostart;
mod browser_host;
mod browser_pipe;
mod clock;
pub mod console;
mod console_pipe;
mod elevation;
mod environment;
mod events;
mod extension;
mod instance;
mod listener;
mod network;
mod package;
mod pipe;
mod process;
mod setup;
mod termination;
mod update;
mod usage;
mod wfp;

pub use autostart::{Autostart, HIDDEN, autostart, com, disable_autostart, enable_autostart};
pub use browser_pipe::{run_if_browser_host, serve as serve_browsers};
pub use clock::clock_in;
pub use console_pipe::{
    run_if_command, serve as serve_console, stop_serving as stop_serving_console,
};
pub use elevation::{
    check_protected, create_protected_directory, is_refusal, restart_elevated, run_elevated,
};
pub use extension::extension_folder;
pub use instance::{Calls, Instance, claim_instance};
pub use network::{address_of, addresses_of, is_physical, traffic_of};
pub use package::{installed_package, package_executable};
pub use process::{creation_time, is_elevated};
pub use setup::{
    Installed, UNINSTALL, Version, close_running, installed, open_installed, own_version, remove,
    remove_own_program, set_up,
};
pub use termination::on_termination;
pub use update::{is_staged_update, open_in_browser, remove_staged_update, stage_update};
pub use usage::UsageMeter;
pub use wfp::remove_guards as remove_console_guards;

use std::ffi::OsStr;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::{Mutex, MutexGuard, PoisonError};

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIfTable2, IF_TYPE_IEEE80211, IF_TYPE_SOFTWARE_LOOPBACK, MIB_IF_ROW2,
    MIB_IF_TABLE2,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;

use crate::backend::{
    BackendError, FilterPolicy, FreezeReport, LaunchSpec, LocalProxy, Notify, OwnEnvironment,
    PackageLaunch, ProcessId, Result, RunningProcess, SecurePath, SecurityBackend, Subscription,
    SuspendedProcess, TunnelInterface,
};
use crate::config::{HomeRegion, ProxyConfig, SecureRoute, TunnelSelector, known_tunnel};
use crate::geo_sync::{ExitLocation, proxy};

pub struct WindowsBackend {
    firewall: Mutex<wfp::Firewall>,
    processes: process::ProcessControl,
    environment: environment::EnvironmentSync<environment::WindowsSettings>,
    state_dir: PathBuf,
}

impl WindowsBackend {
    /// `state_dir` holds what is needed to undo changes after a crash. It must be
    /// the same on every run.
    pub fn new(state_dir: &Path) -> Self {
        Self {
            firewall: Mutex::default(),
            processes: process::ProcessControl::default(),
            environment: environment::EnvironmentSync::new(
                environment::WindowsSettings,
                state_dir.join(ENVIRONMENT_FILE),
            ),
            state_dir: state_dir.to_owned(),
        }
    }

    /// Takes over what the program left behind if it crashed under its former name,
    /// `guard`.
    fn adopt_former_state(&self) {
        let former = self
            .state_dir
            .with_file_name("guard")
            .join(ENVIRONMENT_FILE);
        let current = self.state_dir.join(ENVIRONMENT_FILE);
        if current.exists() || !former.is_file() {
            return;
        }
        let moved = std::fs::create_dir_all(&self.state_dir)
            .and_then(|()| std::fs::rename(&former, &current));
        if let Err(error) = moved {
            log::warn!(
                "{}",
                tf!("could not move {}: {error}", former.display(), error)
            );
        }
    }
}

const ENVIRONMENT_FILE: &str = "environment.toml";

impl SecurityBackend for WindowsBackend {
    fn name(&self) -> &'static str {
        "windows-wfp"
    }

    fn preflight(&self) -> Result<()> {
        if process::is_elevated()? {
            Ok(())
        } else {
            Err(BackendError::InsufficientPrivileges(t!("protecting apps")))
        }
    }

    fn find_path(&self, route: &SecureRoute) -> Result<Option<SecurePath>> {
        Ok(match route {
            SecureRoute::Tunnel(selector) => {
                select_tunnel(selector, &interfaces()?)?.map(SecurePath::Tunnel)
            }
            SecureRoute::Proxy(config) => find_proxy(config)?.map(SecurePath::Proxy),
        })
    }

    fn path_revision(&self, path: &SecurePath) -> Result<u64> {
        match path {
            SecurePath::Tunnel(tunnel) => network::tunnel_revision(tunnel.id),
            // Proxy clients commonly restart to switch servers.
            SecurePath::Proxy(proxy) => {
                let mut hasher = DefaultHasher::new();
                for pid in listener::owners(proxy.endpoint.address)? {
                    (pid, process::creation_time(pid)).hash(&mut hasher);
                }
                Ok(hasher.finish())
            }
        }
    }

    fn tunnel_candidates(&self) -> Result<Vec<String>> {
        let in_use = network::addressed_interfaces()?;
        let mut names: Vec<_> = interfaces()?
            .into_iter()
            .filter(|i| i.up && !i.unsafe_as_tunnel && in_use.contains(&i.luid))
            .map(|i| i.name)
            .collect();
        names.sort();
        Ok(names)
    }

    fn prepare_console(&self, config: &crate::config::Config) -> Result<()> {
        let copies = console::prepare(config)?;
        wfp::guard_images(&copies)
    }

    fn apply_filters(&self, policy: &FilterPolicy) -> Result<()> {
        lock(&self.firewall).apply(policy)
    }

    fn remove_filters(&self) -> Result<()> {
        lock(&self.firewall).remove();
        Ok(())
    }

    fn hand_over(&self) -> Result<()> {
        lock(&self.firewall).hand_over()
    }

    fn take_over(&self) -> Result<()> {
        wfp::take_over()
    }

    fn closed(&self) -> Vec<crate::backend::ClosedConnection> {
        lock(&self.firewall).closed()
    }

    fn filters_active(&self) -> Result<bool> {
        lock(&self.firewall).is_active()
    }

    fn spawn_suspended(&self, spec: &LaunchSpec) -> Result<Box<dyn SuspendedProcess>> {
        self.processes.spawn_suspended(spec)
    }

    fn open_terminal(&self, command: &str) -> Result<()> {
        let program = console::commands_folder()?.join(format!("{command}.exe"));
        if !program.is_file() {
            return Err(BackendError::InvalidArgument(tf!(
                "the command “{command}” is not set up yet",
                command
            )));
        }
        process::open_terminal(&program)
    }

    fn activate_package(&self, launch: &PackageLaunch) -> Result<ProcessId> {
        self.processes.activate_package(launch)
    }

    fn watch(&self, notify: Notify) -> Result<Subscription> {
        let port = self.processes.event_port()?;
        Ok(Box::new(events::Watch::new(
            notify,
            port,
            self.processes.held(),
        )?))
    }

    fn find_running(&self, images: &[PathBuf]) -> Result<Vec<RunningProcess>> {
        self.processes.find_running(images)
    }

    fn running_script(&self, runtime: &Path, script: &Path) -> Vec<ProcessId> {
        process::running_script(runtime, script)
    }

    fn freeze_tree(&self, root: ProcessId) -> Result<FreezeReport> {
        self.processes.freeze_tree(root)
    }

    fn thaw_all(&self) -> Vec<(ProcessId, BackendError)> {
        self.processes.thaw_all()
    }

    fn release_held(&self, seen: &[ProcessId]) {
        self.processes.release_held(seen);
    }

    fn snapshot_environment(&self) -> Result<()> {
        self.environment.snapshot()
    }

    fn sync_environment(&self, exit: &ExitLocation) -> Result<()> {
        self.environment.sync(exit)
    }

    fn set_home(&self, home: Option<&HomeRegion>) {
        self.environment.set_home(home);
    }

    fn own_environment(&self) -> Option<OwnEnvironment> {
        self.environment.own().ok()
    }

    fn restore_environment(&self) -> Result<()> {
        self.adopt_former_state();
        self.environment.restore()
    }

    fn shutdown(&self) -> Result<()> {
        // The order matters. Apps marked to die with the agent are killed first
        // so they never run again, and the rest are resumed while the filters
        // still confine them. The environment comes last because, unlike the
        // rest, it can also be restored on the next start.
        self.processes.close_jobs();
        let thawed = match self.thaw_all().into_iter().next() {
            None => Ok(()),
            Some((pid, error)) => {
                log::error!(
                    "{}",
                    tf!("could not unfreeze process {pid}: {error}", pid, error)
                );
                Err(error)
            }
        };
        let removed = self.remove_filters();
        let restored = self.environment.restore_own();
        thawed.and(removed).and(restored)
    }
}

impl Drop for WindowsBackend {
    fn drop(&mut self) {
        if let Err(error) = self.shutdown() {
            log::error!(
                "{}",
                tf!("not everything could be restored: {error}", error)
            );
        }
    }
}

/// The configured proxy if it is running, or `None` if nothing serves its port.
fn find_proxy(config: &ProxyConfig) -> Result<Option<LocalProxy>> {
    let endpoint = match config.url {
        Some(endpoint) => endpoint,
        None => match proxy::system_proxy()? {
            Some(endpoint) => endpoint,
            None => return Ok(None),
        },
    };
    let owners = listener::owners(endpoint.address)?;
    if owners.is_empty() {
        return Ok(None);
    }
    let expected = canonical_image(&config.process)?;
    // Several programs can share a port by binding it differently, and then the
    // system decides who gets a connection. So all of them have to be the proxy.
    for pid in owners {
        let Some(owner) = process::image_of(pid)? else {
            return Ok(None);
        };
        if !process::same_path(&owner, &expected) {
            return Err(BackendError::ProxyImpostor {
                port: endpoint.address.port(),
                owner,
            });
        }
    }
    Ok(Some(LocalProxy {
        endpoint,
        process: expected,
    }))
}

struct Interface {
    name: String,
    /// What the driver calls itself.
    description: String,
    luid: u64,
    up: bool,
    /// Backed by hardware, or loopback. Traffic there is not tunnelled.
    unsafe_as_tunnel: bool,
}

fn select_tunnel(
    selector: &TunnelSelector,
    interfaces: &[Interface],
) -> Result<Option<TunnelInterface>> {
    let mut matching: Vec<_> = interfaces
        .iter()
        .filter(|i| selector.matches(&i.name, &i.description))
        .collect();
    if *selector == TunnelSelector::Auto {
        // Nobody chose these, so others than tunnels are no mistake, and only the best
        // of the active ones counts.
        matching.retain(|i| i.up && !i.unsafe_as_tunnel);
        let rank = |i: &Interface| known_tunnel(&i.name, &i.description);
        let best = matching.iter().filter_map(|i| rank(i)).min();
        matching.retain(|i| rank(i) == best);
    }
    // Checked even for interfaces that are down: a setting that could ever
    // select Wi-Fi as "the tunnel" is wrong now, not only once Wi-Fi connects.
    if let Some(physical) = matching.iter().find(|i| i.unsafe_as_tunnel) {
        return Err(BackendError::NotATunnel(physical.name.clone()));
    }
    let active: Vec<_> = matching.into_iter().filter(|i| i.up).collect();
    match active.as_slice() {
        [] => Ok(None),
        [tunnel] => Ok(Some(TunnelInterface {
            name: tunnel.name.clone(),
            id: tunnel.luid,
        })),
        several => Err(BackendError::AmbiguousTunnel(
            several.iter().map(|i| i.name.clone()).collect(),
        )),
    }
}

fn interfaces() -> Result<Vec<Interface>> {
    let mut table: *mut MIB_IF_TABLE2 = null_mut();
    // SAFETY: `table` is a valid out pointer.
    let status = unsafe { GetIfTable2(&raw mut table) };
    if status != ERROR_SUCCESS {
        return Err(os_error(t!("reading the list of network adapters"), status));
    }
    // SAFETY: on success the table holds `NumEntries` rows. The row pointer is
    // derived from the whole allocation, not from the one-element array field.
    let interfaces = unsafe {
        let rows = (&raw const (*table).Table).cast::<MIB_IF_ROW2>();
        std::slice::from_raw_parts(rows, (*table).NumEntries as usize)
            .iter()
            .filter_map(interface_from_row)
            .collect()
    };
    // SAFETY: allocated by GetIfTable2, and no longer referenced.
    unsafe { FreeMibTable(table.cast()) };
    Ok(interfaces)
}

fn interface_from_row(row: &MIB_IF_ROW2) -> Option<Interface> {
    const HARDWARE: u8 = 1 << 0;
    const FILTER: u8 = 1 << 1;
    const CONNECTOR_PRESENT: u8 = 1 << 2;

    let flags = row.InterfaceAndOperStatusFlags._bitfield;
    // NDIS filter modules show up as extra rows named after their adapter, such
    // as "wg0-QoS Packet Scheduler-0000", and would look like duplicates.
    if flags & FILTER != 0 {
        return None;
    }
    Some(Interface {
        name: from_wide(&row.Alias),
        description: from_wide(&row.Description),
        // SAFETY: every bit pattern of the LUID union is a valid u64.
        luid: unsafe { row.InterfaceLuid.Value },
        up: row.OperStatus == IfOperStatusUp,
        unsafe_as_tunnel: flags & (HARDWARE | CONNECTOR_PRESENT) != 0
            || matches!(row.Type, IF_TYPE_IEEE80211 | IF_TYPE_SOFTWARE_LOOPBACK),
    })
}

/// Locks even if another thread panicked while holding the lock: cleanup has to
/// go ahead, and all guarded state is consistent between statements.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn os_error(context: &str, code: u32) -> BackendError {
    BackendError::Os {
        context: context.to_owned(),
        source: io::Error::from_raw_os_error(code as i32),
    }
}

fn last_error(context: &str) -> BackendError {
    BackendError::Os {
        context: context.to_owned(),
        source: io::Error::last_os_error(),
    }
}

/// NUL-terminated UTF-16.
fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain([0]).collect()
}

fn from_wide(buffer: &[u16]) -> String {
    let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..end])
}

/// Resolves links and returns a plain Win32 path, without the `\\?\` prefix that
/// `fs::canonicalize` adds.
fn canonical_image(path: &Path) -> Result<PathBuf> {
    let resolved = path.canonicalize().map_err(|source| BackendError::Os {
        context: tf!("finding the file {}", path.display()),
        source,
    })?;
    let Some(text) = resolved.to_str() else {
        return Ok(resolved);
    };
    Ok(if let Some(share) = text.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{share}").into()
    } else {
        text.strip_prefix(r"\\?\").unwrap_or(text).into()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn interface(name: &str, up: bool, unsafe_as_tunnel: bool) -> Interface {
        Interface {
            name: name.into(),
            description: String::new(),
            luid: name.len() as u64,
            up,
            unsafe_as_tunnel,
        }
    }

    #[test]
    fn picks_the_single_active_tunnel() {
        let rows = [
            interface("Ethernet", true, true),
            interface("wg0", true, false),
            interface("wg1", false, false),
        ];
        let selector = TunnelSelector::Prefix("wg".into());
        let tunnel = select_tunnel(&selector, &rows).unwrap().unwrap();
        assert_eq!(tunnel.name, "wg0");
        let down = TunnelSelector::Name("wg1".into());
        assert!(select_tunnel(&down, &rows).unwrap().is_none());
    }

    #[test]
    fn finds_the_best_known_tunnel_by_itself() {
        let select = |rows: &[Interface]| {
            let found = select_tunnel(&TunnelSelector::Auto, rows);
            found.map(|tunnel| tunnel.map(|tunnel| tunnel.name))
        };
        let mut rows = vec![
            interface("Ethernet", true, true),
            // Cannot be told from a tunnel by its name, but it is hardware.
            interface("wg-card", true, true),
            interface("Tailscale", true, false),
            interface("Virtual switch", true, false),
        ];
        assert_eq!(select(&rows).unwrap().as_deref(), Some("Tailscale"));
        rows.push(interface("tun_incy", false, false));
        assert_eq!(select(&rows).unwrap().as_deref(), Some("Tailscale"));
        rows.last_mut().unwrap().up = true;
        assert_eq!(select(&rows).unwrap().as_deref(), Some("tun_incy"));
        // Equally good ones are not guessed between.
        rows.truncate(4);
        rows.extend([interface("wg0", true, false), interface("wg1", true, false)]);
        assert!(matches!(
            select(&rows),
            Err(BackendError::AmbiguousTunnel(_))
        ));
        rows.truncate(2);
        assert_eq!(select(&rows).unwrap(), None);
    }

    #[test]
    fn refuses_physical_and_ambiguous_interfaces() {
        let rows = [
            interface("Wi-Fi", false, true),
            interface("wg0", true, false),
            interface("wg1", true, false),
        ];
        let select = |prefix: &str| select_tunnel(&TunnelSelector::Prefix(prefix.into()), &rows);
        assert!(matches!(select("w"), Err(BackendError::NotATunnel(_))));
        assert!(matches!(
            select("wg"),
            Err(BackendError::AmbiguousTunnel(_))
        ));
    }

    #[test]
    fn proxy_must_be_the_expected_process() {
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("socks5://{}", socket.local_addr().unwrap());
        let config = |process: PathBuf| ProxyConfig {
            url: Some(url.parse().unwrap()),
            process,
        };
        let me = std::env::current_exe().unwrap();
        let found = find_proxy(&config(me.clone())).unwrap().unwrap();
        assert!(process::same_path(
            &found.process,
            &canonical_image(&me).unwrap()
        ));

        let other = config(r"C:\Windows\System32\cmd.exe".into());
        let result = find_proxy(&other);
        assert!(matches!(result, Err(BackendError::ProxyImpostor { .. })));

        drop(socket);
        assert!(find_proxy(&config(me)).unwrap().is_none());
    }

    #[test]
    fn lists_real_interfaces_and_refuses_loopback() {
        let rows = interfaces().unwrap();
        let loopback = rows.iter().find(|i| i.name.contains("Loopback"));
        assert!(loopback.is_some_and(|i| i.unsafe_as_tunnel));
        assert!(!rows.iter().any(|i| i.name.contains("-0000")));
    }

    #[test]
    fn canonical_paths_have_no_verbatim_prefix() {
        let exe = canonical_image(&std::env::current_exe().unwrap()).unwrap();
        assert!(!exe.to_str().unwrap().starts_with(r"\\?\"));
        assert!(canonical_image(Path::new(r"C:\does\not\exist.exe")).is_err());
    }
}
