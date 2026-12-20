//! Tier 1: Windows Filtering Platform rules.
//!
//! [`plan`] turns a policy into plain data and [`Engine`] hands that to the
//! kernel, so the rules themselves can be tested without administrator rights.

use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex, PoisonError};

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INVALID_HANDLE, ERROR_SUCCESS, FWP_E_ALREADY_EXISTS,
    FWP_E_FILTER_NOT_FOUND, FWP_E_PROVIDER_NOT_FOUND, FWP_E_SESSION_ABORTED,
    FWP_E_SUBLAYER_NOT_FOUND, HANDLE,
};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::System::Rpc::{
    RPC_C_AUTHN_WINNT, RPC_S_CALL_FAILED, RPC_S_SERVER_UNAVAILABLE,
};
use windows_sys::core::GUID;

use super::{canonical_image, os_error, wide};
use crate::backend::{
    BackendError, ClosedConnection, FilterPolicy, ImageRules, LocalProxy, Result, SecurePath,
};
use crate::config::same_image;

/// Lives as long as the running agent, so a second one finds it and stops.
const PROVIDER_KEY: GUID = GUID::from_u128(0x5f0c1d2e_8a37_4b61_9c54_2e7d90ab31f6);
/// Stay until Argus is removed. Every filter lives in this sublayer: the persistent
/// blocks have the lowest weight there, so the rules of the running agent override
/// them, but nothing in another sublayer can.
const PERSISTENT_PROVIDER_KEY: GUID = GUID::from_u128(0x0d6b4f8e_3c21_4a7e_b9d5_81e2f4a6c039);
const PERSISTENT_SUBLAYER_KEY: GUID = GUID::from_u128(0x7e2a91c5_d84f_4b36_a0e7_5c19b3d8f262);
/// Blocks that keep the protected apps offline while Argus is replaced by a newer
/// version. They stay until the next start of Argus or of Windows.
const HANDOVER_PROVIDER_KEY: GUID = GUID::from_u128(0x3a9d5e71_6b0c_4f28_8e14_c7d2a0f95b43);

/// Plain DNS and DNS over TLS.
const DNS_PORTS: [u16; 2] = [53, 853];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layer {
    ConnectV4,
    ConnectV6,
    AcceptV4,
    AcceptV6,
}

impl Layer {
    /// ALE "connect" covers the first outbound packet of any flow, including UDP,
    /// ICMP and raw sockets. "Accept" covers inbound flows, whose replies would
    /// otherwise leave through the physical interface.
    const ALL: [Self; 4] = [
        Self::ConnectV4,
        Self::ConnectV6,
        Self::AcceptV4,
        Self::AcceptV6,
    ];
    const OUTBOUND: [Self; 2] = [Self::ConnectV4, Self::ConnectV6];

    /// The connect and accept layers that see traffic to `address`.
    fn for_family(address: SocketAddr) -> (Self, Self) {
        if address.is_ipv4() {
            (Self::ConnectV4, Self::AcceptV4)
        } else {
            (Self::ConnectV6, Self::AcceptV6)
        }
    }

    fn key(self) -> GUID {
        match self {
            Self::ConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            Self::ConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            Self::AcceptV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            Self::AcceptV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        }
    }
}

/// Conditions on different fields are ANDed by WFP.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Condition {
    App(PathBuf),
    LocalInterface(u64),
    Loopback,
    LocalPort(u16),
    RemotePort(u16),
    /// In host byte order, as WFP expects.
    RemoteV4(u32),
    RemoteV6([u8; 16]),
}

impl Condition {
    fn remote_address(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(ip) => Self::RemoteV4(ip.to_bits()),
            IpAddr::V6(ip) => Self::RemoteV6(ip.octets()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Permit,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Filter {
    layer: Layer,
    action: Action,
    /// 0 to 15. Within our sublayer the heaviest matching filter decides.
    weight: u8,
    conditions: Vec<Condition>,
}

impl Filter {
    /// The executable whose outbound connections this filter closes, and whether
    /// they are name lookups.
    fn closes(&self) -> Option<(&Path, bool)> {
        if self.action != Action::Block || !Layer::OUTBOUND.contains(&self.layer) {
            return None;
        }
        let image = self
            .conditions
            .iter()
            .find_map(|condition| match condition {
                Condition::App(image) => Some(image.as_path()),
                _ => None,
            })?;
        let lookup = self.conditions.iter().any(
            |condition| matches!(condition, Condition::RemotePort(port) if DNS_PORTS.contains(port)),
        );
        Some((image, lookup))
    }
}

/// Per-app rules outweigh the system-wide ones. Otherwise the DNS permit would let
/// a protected app out in lock mode.
mod weight {
    pub const APP_LOCK: u8 = 15;
    pub const APP_PERMIT: u8 = 14;
    pub const APP_BLOCK: u8 = 12;
    pub const SYSTEM_PERMIT: u8 = 8;
    pub const SYSTEM_BLOCK: u8 = 4;
    /// The persistent blocks, for when no agent runs.
    pub const GUARD: u8 = 1;
}

fn plan(policy: &FilterPolicy) -> Vec<Filter> {
    use Action::{Block, Permit};
    use Condition::{App, LocalInterface, LocalPort, Loopback, RemotePort};

    let mut filters = Vec::new();
    let mut add = |layer, action, weight, conditions: &[Condition]| {
        filters.push(Filter {
            layer,
            action,
            weight,
            conditions: conditions.to_vec(),
        });
    };

    for rules in &policy.images {
        let app = || App(rules.image.clone());
        for layer in Layer::ALL {
            add(layer, Block, weight::APP_BLOCK, &[app()]);
            if rules.allow_loopback {
                add(layer, Permit, weight::APP_PERMIT, &[app(), Loopback]);
            }
            if let Some(SecurePath::Tunnel(tunnel)) = &policy.path
                && rules.online
            {
                let on_tunnel = LocalInterface(tunnel.id);
                add(layer, Permit, weight::APP_PERMIT, &[app(), on_tunnel]);
            }
        }
        if let Some(SecurePath::Proxy(proxy)) = &policy.path {
            let address = proxy.endpoint.address;
            let (connect, _) = Layer::for_family(address);
            let to_proxy = [
                app(),
                Loopback,
                Condition::remote_address(address.ip()),
                RemotePort(address.port()),
            ];
            if rules.online {
                add(connect, Permit, weight::APP_PERMIT, &to_proxy);
            } else {
                // With `allow_loopback` the proxy would otherwise stay reachable.
                add(connect, Block, weight::APP_LOCK, &to_proxy);
            }
            // A resolver on this machine would look names up outside the proxy, so
            // this holds even with `allow_loopback`.
            for layer in Layer::OUTBOUND {
                for port in DNS_PORTS {
                    if port != address.port() {
                        add(layer, Block, weight::APP_LOCK, &[app(), RemotePort(port)]);
                    }
                }
            }
        }
    }

    // Only the proxy itself may answer on its port. Any other program could
    // otherwise open it while the proxy is down and relay traffic unprotected.
    if let Some(SecurePath::Proxy(proxy)) = &policy.path {
        let port = LocalPort(proxy.endpoint.address.port());
        let (_, accept) = Layer::for_family(proxy.endpoint.address);
        let itself = App(proxy.process.clone());
        add(
            accept,
            Block,
            weight::SYSTEM_BLOCK,
            &[Loopback, port.clone()],
        );
        add(
            accept,
            Permit,
            weight::SYSTEM_PERMIT,
            &[itself, Loopback, port],
        );
    }

    if policy.guard_dns {
        for layer in Layer::OUTBOUND {
            for port in DNS_PORTS {
                let dns = RemotePort(port);
                add(
                    layer,
                    Block,
                    weight::SYSTEM_BLOCK,
                    std::slice::from_ref(&dns),
                );
                // A resolver on this machine is unaffected; its own upstream
                // queries are still subject to the rules above.
                add(
                    layer,
                    Permit,
                    weight::SYSTEM_PERMIT,
                    &[dns.clone(), Loopback],
                );
                let exempt = match &policy.path {
                    Some(SecurePath::Tunnel(tunnel)) => LocalInterface(tunnel.id),
                    Some(SecurePath::Proxy(proxy)) => App(proxy.process.clone()),
                    None => continue,
                };
                add(layer, Permit, weight::SYSTEM_PERMIT, &[dns, exempt]);
            }
        }
    }
    filters
}

/// The persistent blocks for `images`.
fn guard_plan(images: &[PathBuf]) -> Vec<Filter> {
    let block = |image: &PathBuf| {
        Layer::ALL.map(|layer| Filter {
            layer,
            action: Action::Block,
            weight: weight::GUARD,
            conditions: vec![Condition::App(image.clone())],
        })
    };
    images.iter().flat_map(block).collect()
}

/// Applies policies, reopening the WFP session if the filtering service restarts.
#[derive(Default)]
pub struct Firewall {
    engine: Option<Engine>,
    watched: Arc<Mutex<Watched>>,
    /// The executables of the policy applied last, as the kernel sees them.
    images: Vec<PathBuf>,
}

/// What WFP reports about the filters, kept until the supervisor takes it.
#[derive(Default)]
struct Watched {
    /// The filters that close outbound connections of protected executables, by
    /// id: the executable as the policy named it, and whether lookups are closed.
    filters: HashMap<u64, (PathBuf, bool)>,
    closed: Vec<ClosedConnection>,
}

/// The supervisor takes them every few seconds. More would only repeat the same.
const KEPT: usize = 200;

impl Firewall {
    pub fn apply(&mut self, policy: &FilterPolicy) -> Result<()> {
        // Canonical paths make links and junctions resolve to the image path the
        // kernel sees. A missing file is left out: nothing can run from it, and one
        // program that was updated or removed must not leave all the others open.
        let original_images: Vec<PathBuf> = policy
            .images
            .iter()
            .map(|rules| rules.image.clone())
            .collect();
        let policy = FilterPolicy {
            images: canonical_rules(&policy.images)?,
            path: match &policy.path {
                Some(SecurePath::Proxy(proxy)) => Some(SecurePath::Proxy(LocalProxy {
                    process: canonical_image(&proxy.process)?,
                    ..proxy.clone()
                })),
                path => path.clone(),
            },
            ..policy.clone()
        };
        let named: Vec<(PathBuf, PathBuf)> = original_images
            .iter()
            .filter_map(|image| Some((canonical_image(image).ok()?, image.clone())))
            .collect();
        let filters = plan(&policy);
        let images = policy.images.iter().map(|rules| rules.image.clone());
        let images: Vec<PathBuf> = images.collect();

        if let Some(engine) = &mut self.engine {
            match engine.replace(&filters) {
                Err(error) if session_lost(&error) => {
                    log::warn!(
                        "{}",
                        tf!(
                            "the connection to the Windows filtering service was lost, connecting again: {error}",
                            error
                        )
                    );
                    self.engine = None;
                }
                Err(error) => return Err(error),
                Ok(()) => {
                    self.watch(&filters, &named);
                    self.images = images;
                    return Ok(());
                }
            }
        }
        let mut engine = Engine::open()?;
        engine.replace(&filters)?;
        engine.subscribe(&self.watched);
        self.engine = Some(engine);
        self.watch(&filters, &named);
        self.images = images;
        Ok(())
    }

    /// Lets the reports of WFP name the executables as the policy did.
    fn watch(&self, filters: &[Filter], named: &[(PathBuf, PathBuf)]) {
        let Some(engine) = &self.engine else {
            return;
        };
        let name = |image: &Path| {
            let known = named
                .iter()
                .find(|(canonical, _)| same_image(canonical, image));
            known.map_or_else(|| image.to_path_buf(), |(_, name)| name.clone())
        };
        let filters = engine.filter_ids.iter().zip(filters);
        let filters = filters.filter_map(|(id, filter)| {
            let (image, lookup) = filter.closes()?;
            Some((*id, (name(image), lookup)))
        });
        lock_watched(&self.watched).filters = filters.collect();
    }

    /// Connections closed since the last call.
    pub fn closed(&self) -> Vec<ClosedConnection> {
        std::mem::take(&mut lock_watched(&self.watched).closed)
    }

    /// Whether the filters applied last are still in place.
    pub fn is_active(&self) -> Result<bool> {
        let Some(engine) = &self.engine else {
            return Ok(false);
        };
        let Some(&id) = engine.filter_ids.first() else {
            return Ok(true);
        };
        let mut filter = null_mut();
        // SAFETY: a live engine handle and a valid out pointer.
        let status = unsafe { FwpmFilterGetById0(engine.handle, id, &raw mut filter) };
        if status == FWP_E_FILTER_NOT_FOUND as u32 {
            return Ok(false);
        }
        match check(t!("checking a network rule"), status) {
            Ok(()) => {
                // SAFETY: allocated by the call above, and no longer referenced.
                unsafe { FwpmFreeMemory0((&raw mut filter).cast()) };
                Ok(true)
            }
            Err(error) if session_lost(&error) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Closing a dynamic session makes the kernel delete everything it added.
    pub fn remove(&mut self) {
        self.engine = None;
        self.images.clear();
        lock_watched(&self.watched).filters.clear();
    }

    /// Blocks every connection of the protected executables until Argus starts
    /// again, or Windows does. The running agent's rules still decide until then.
    pub fn hand_over(&self) -> Result<()> {
        if self.images.is_empty() {
            return Ok(());
        }
        let engine = Engine::open_persistent()?;
        engine.ensure_persistent_objects()?;
        engine.hand_over(&self.images)
    }
}

/// Takes out what [`Firewall::hand_over`] left. Done once the rules of a newly
/// started agent are in force.
pub fn take_over() -> Result<()> {
    Engine::open_persistent()?.take_over()
}

/// Blocks every connection of `images` whether or not Argus runs, until the next
/// call or [`remove_guards`]. For the copies of interpreters, which nothing else
/// may use. Missing files are left out.
pub fn guard_images(images: &[PathBuf]) -> Result<()> {
    let mut canonical: Vec<PathBuf> = Vec::new();
    for image in images {
        match canonical_image(image) {
            Ok(image) if !canonical.iter().any(|known| same_image(known, &image)) => {
                canonical.push(image);
            }
            Ok(_) => {}
            Err(error) => log::warn!("{}: {error}", image.display()),
        }
    }
    let engine = Engine::open_persistent()?;
    engine.ensure_persistent_objects()?;
    engine.guard(&canonical)
}

/// Takes out everything that stays after Argus has stopped.
pub fn remove_guards() -> Result<()> {
    Engine::open_persistent()?.remove_persistent()
}

/// Two apps can share an executable, under different names even. Combining their
/// filters would let the more generous rules win.
fn canonical_rules(rules: &[ImageRules]) -> Result<Vec<ImageRules>> {
    let mut result: Vec<ImageRules> = Vec::new();
    for rules in rules {
        let image = match canonical_image(&rules.image) {
            Ok(image) => image,
            Err(BackendError::Os { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                log::debug!("{} is gone, so it gets no filters", rules.image.display());
                continue;
            }
            Err(error) => return Err(error),
        };
        match result.iter_mut().find(|r| same_image(&r.image, &image)) {
            Some(known) => {
                known.online &= rules.online;
                known.allow_loopback &= rules.allow_loopback;
            }
            None => result.push(ImageRules {
                image,
                ..rules.clone()
            }),
        }
    }
    Ok(result)
}

fn session_lost(error: &BackendError) -> bool {
    const LOST: [u32; 4] = [
        ERROR_INVALID_HANDLE,
        FWP_E_SESSION_ABORTED as u32,
        RPC_S_CALL_FAILED as u32,
        RPC_S_SERVER_UNAVAILABLE as u32,
    ];
    matches!(error, BackendError::Os { source, .. }
        if source.raw_os_error().is_some_and(|code| LOST.contains(&(code as u32))))
}

struct Engine {
    handle: HANDLE,
    filter_ids: Vec<u64>,
    /// The subscription to reports of closed connections, and what it fills.
    reports: Option<(HANDLE, Arc<Mutex<Watched>>)>,
}

// SAFETY: a WFP engine handle is an RPC context handle that is not tied to the
// thread that opened it.
unsafe impl Send for Engine {}

impl Drop for Engine {
    fn drop(&mut self) {
        if let Some((reports, _)) = self.reports.take() {
            // SAFETY: a subscription of this live engine. No callback runs after it.
            unsafe { FwpmNetEventUnsubscribe0(self.handle, reports) };
        }
        // SAFETY: `handle` came from FwpmEngineOpen0 and is closed only here.
        let status = unsafe { FwpmEngineClose0(self.handle) };
        if status != ERROR_SUCCESS {
            log::error!("FwpmEngineClose0 failed: {status:#x}");
        }
    }
}

impl Engine {
    /// A session whose filters the kernel deletes when it closes.
    fn open() -> Result<Self> {
        Self::open_persistent()?.ensure_persistent_objects()?;
        let engine = Self::connect(FWPM_SESSION_FLAG_DYNAMIC)?;
        let transaction = Transaction::begin(engine.handle)?;
        let mut name = wide("Argus");
        let mut provider = FWPM_PROVIDER0 {
            providerKey: PROVIDER_KEY,
            ..Default::default()
        };
        provider.displayData.name = name.as_mut_ptr();
        // SAFETY: `provider` and the name it points to outlive the call.
        check(t!("preparing the network rules"), unsafe {
            FwpmProviderAdd0(engine.handle, &raw const provider, null_mut())
        })?;
        transaction.commit()?;
        Ok(engine)
    }

    /// A session whose persistent objects stay after it closes.
    fn open_persistent() -> Result<Self> {
        Self::connect(0)
    }

    fn connect(flags: u32) -> Result<Self> {
        let mut name = wide("Argus");
        let mut session = FWPM_SESSION0 {
            flags,
            txnWaitTimeoutInMSec: 5_000,
            ..Default::default()
        };
        session.displayData.name = name.as_mut_ptr();
        let mut handle = null_mut();
        // SAFETY: all pointers are valid for the duration of the call.
        check(t!("connecting to the Windows filtering service"), unsafe {
            FwpmEngineOpen0(
                null(),
                RPC_C_AUTHN_WINNT,
                null(),
                &raw const session,
                &raw mut handle,
            )
        })?;
        Ok(Self {
            handle,
            filter_ids: Vec::new(),
            reports: None,
        })
    }

    /// Asks WFP to report the connections that filters close. Without it Argus
    /// only cannot say why an app has no network, so a failure is not an error.
    fn subscribe(&mut self, watched: &Arc<Mutex<Watched>>) {
        let mut template = FWPM_NET_EVENT_ENUM_TEMPLATE0::default();
        let subscription = FWPM_NET_EVENT_SUBSCRIPTION0 {
            enumTemplate: &raw mut template,
            ..Default::default()
        };
        let mut reports = null_mut();
        // SAFETY: the structures outlive the call. `watched` stays alive in `self`
        // until the subscription ends in `drop`.
        let status = unsafe {
            FwpmNetEventSubscribe0(
                self.handle,
                &raw const subscription,
                Some(on_report),
                Arc::as_ptr(watched).cast(),
                &raw mut reports,
            )
        };
        if status == ERROR_SUCCESS {
            self.reports = Some((reports, watched.clone()));
        } else {
            log::debug!("FwpmNetEventSubscribe0 failed: {status:#x}");
        }
    }

    /// The persistent provider and sublayer, unless an earlier run made them.
    fn ensure_persistent_objects(&self) -> Result<()> {
        let transaction = Transaction::begin(self.handle)?;
        let mut name = wide("Argus");
        let mut provider = FWPM_PROVIDER0 {
            providerKey: PERSISTENT_PROVIDER_KEY,
            flags: FWPM_PROVIDER_FLAG_PERSISTENT,
            ..Default::default()
        };
        provider.displayData.name = name.as_mut_ptr();
        // SAFETY: `provider` and the name it points to outlive the call.
        let status = unsafe { FwpmProviderAdd0(self.handle, &raw const provider, null_mut()) };
        if status != FWP_E_ALREADY_EXISTS as u32 {
            check(t!("preparing the network rules"), status)?;
        }
        let mut provider_key = PERSISTENT_PROVIDER_KEY;
        let mut sublayer = FWPM_SUBLAYER0 {
            subLayerKey: PERSISTENT_SUBLAYER_KEY,
            providerKey: &raw mut provider_key,
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
            weight: u16::MAX,
            ..Default::default()
        };
        sublayer.displayData.name = name.as_mut_ptr();
        // SAFETY: `sublayer` and everything it points to outlive the call.
        let status = unsafe { FwpmSubLayerAdd0(self.handle, &raw const sublayer, null_mut()) };
        if status != FWP_E_ALREADY_EXISTS as u32 {
            check(t!("preparing the network rules"), status)?;
        }
        transaction.commit()
    }

    /// The persistent filters, found by their provider.
    fn persistent_filters(&self) -> Result<Vec<u64>> {
        self.filters_of(&PERSISTENT_PROVIDER_KEY)
    }

    /// The filters of a provider.
    fn filters_of(&self, provider: &GUID) -> Result<Vec<u64>> {
        let mut enumeration = null_mut();
        // SAFETY: a live engine handle; a null template lists every filter.
        check(t!("reading the network rules"), unsafe {
            FwpmFilterCreateEnumHandle0(self.handle, null(), &raw mut enumeration)
        })?;
        let mut ids = Vec::new();
        let result = loop {
            let mut entries = null_mut();
            let mut count = 0;
            // SAFETY: the enumeration handle is live; the entries are freed below.
            let status = unsafe {
                FwpmFilterEnum0(
                    self.handle,
                    enumeration,
                    256,
                    &raw mut entries,
                    &raw mut count,
                )
            };
            if let Err(error) = check(t!("reading the network rules"), status) {
                break Err(error);
            }
            // SAFETY: on success `entries` holds `count` filter pointers.
            unsafe {
                for index in 0..count as usize {
                    let filter = &**entries.add(index);
                    if !filter.providerKey.is_null() && same_guid(&*filter.providerKey, provider) {
                        ids.push(filter.filterId);
                    }
                }
                if !entries.is_null() {
                    FwpmFreeMemory0((&raw mut entries).cast());
                }
            }
            if count < 256 {
                break Ok(ids);
            }
        };
        // SAFETY: created above and destroyed once.
        unsafe { FwpmFilterDestroyEnumHandle0(self.handle, enumeration) };
        result
    }

    /// Replaces the persistent blocks with ones for `images`.
    fn guard(&self, images: &[PathBuf]) -> Result<()> {
        let filters = guard_plan(images);
        let app_ids = images
            .iter()
            .map(|image| Ok((image.as_path(), AppId::from_path(image)?)))
            .collect::<Result<HashMap<_, _>>>()?;
        let old = self.persistent_filters()?;
        let transaction = Transaction::begin(self.handle)?;
        for id in old {
            // SAFETY: plain call on a live engine handle.
            let status = unsafe { FwpmFilterDeleteById0(self.handle, id) };
            if status != FWP_E_FILTER_NOT_FOUND as u32 {
                check("deleting a WFP filter", status)?;
            }
        }
        for filter in &filters {
            self.add_with(
                filter,
                &app_ids,
                PERSISTENT_PROVIDER_KEY,
                FWPM_FILTER_FLAG_PERSISTENT,
            )?;
        }
        transaction.commit()
    }

    /// Replaces the blocks of a handover with ones for `images`. Neither they nor
    /// their provider are persistent, so a restart of Windows ends them too.
    fn hand_over(&self, images: &[PathBuf]) -> Result<()> {
        let filters = guard_plan(images);
        let app_ids = images
            .iter()
            .map(|image| Ok((image.as_path(), AppId::from_path(image)?)))
            .collect::<Result<HashMap<_, _>>>()?;
        let old = self.filters_of(&HANDOVER_PROVIDER_KEY)?;
        let transaction = Transaction::begin(self.handle)?;
        let mut name = wide("Argus: update");
        let mut provider = FWPM_PROVIDER0 {
            providerKey: HANDOVER_PROVIDER_KEY,
            ..Default::default()
        };
        provider.displayData.name = name.as_mut_ptr();
        // SAFETY: `provider` and the name it points to outlive the call.
        let status = unsafe { FwpmProviderAdd0(self.handle, &raw const provider, null_mut()) };
        if status != FWP_E_ALREADY_EXISTS as u32 {
            check(t!("preparing the network rules"), status)?;
        }
        self.delete_filters(&old)?;
        for filter in &filters {
            self.add_with(filter, &app_ids, HANDOVER_PROVIDER_KEY, 0)?;
        }
        transaction.commit()
    }

    /// Deletes the blocks of a handover and their provider.
    fn take_over(&self) -> Result<()> {
        let old = self.filters_of(&HANDOVER_PROVIDER_KEY)?;
        let transaction = Transaction::begin(self.handle)?;
        self.delete_filters(&old)?;
        // SAFETY: plain call on a live engine handle with a static key.
        let status = unsafe { FwpmProviderDeleteByKey0(self.handle, &HANDOVER_PROVIDER_KEY) };
        if status != FWP_E_PROVIDER_NOT_FOUND as u32 {
            check(t!("removing the network rules"), status)?;
        }
        transaction.commit()
    }

    fn delete_filters(&self, ids: &[u64]) -> Result<()> {
        for &id in ids {
            // SAFETY: plain call on a live engine handle.
            let status = unsafe { FwpmFilterDeleteById0(self.handle, id) };
            if status != FWP_E_FILTER_NOT_FOUND as u32 {
                check("deleting a WFP filter", status)?;
            }
        }
        Ok(())
    }

    /// Deletes every persistent object of Argus, and the blocks of a handover,
    /// which live in its sublayer.
    fn remove_persistent(&self) -> Result<()> {
        self.take_over()?;
        let old = self.persistent_filters()?;
        let transaction = Transaction::begin(self.handle)?;
        for id in old {
            // SAFETY: plain call on a live engine handle.
            let status = unsafe { FwpmFilterDeleteById0(self.handle, id) };
            if status != FWP_E_FILTER_NOT_FOUND as u32 {
                check("deleting a WFP filter", status)?;
            }
        }
        // SAFETY: plain calls on a live engine handle with static keys.
        let statuses = unsafe {
            [
                FwpmSubLayerDeleteByKey0(self.handle, &PERSISTENT_SUBLAYER_KEY),
                FwpmProviderDeleteByKey0(self.handle, &PERSISTENT_PROVIDER_KEY),
            ]
        };
        for status in statuses {
            let missing = [
                FWP_E_SUBLAYER_NOT_FOUND as u32,
                FWP_E_PROVIDER_NOT_FOUND as u32,
            ];
            if !missing.contains(&status) {
                check(t!("removing the network rules"), status)?;
            }
        }
        transaction.commit()
    }

    /// Swaps all filters in one transaction, so there is no moment without rules.
    fn replace(&mut self, filters: &[Filter]) -> Result<()> {
        let mut app_ids = HashMap::new();
        for filter in filters {
            for condition in &filter.conditions {
                if let Condition::App(image) = condition
                    && !app_ids.contains_key(image.as_path())
                {
                    app_ids.insert(image.as_path(), AppId::from_path(image)?);
                }
            }
        }

        let transaction = Transaction::begin(self.handle)?;
        for id in &self.filter_ids {
            // SAFETY: plain call on a live engine handle.
            let status = unsafe { FwpmFilterDeleteById0(self.handle, *id) };
            if status != FWP_E_FILTER_NOT_FOUND as u32 {
                check("deleting a WFP filter", status)?;
            }
        }
        let new_ids = filters
            .iter()
            .map(|filter| self.add(filter, &app_ids))
            .collect::<Result<Vec<_>>>()?;
        transaction.commit()?;
        self.filter_ids = new_ids;
        Ok(())
    }

    fn add(&self, filter: &Filter, app_ids: &HashMap<&Path, AppId>) -> Result<u64> {
        self.add_with(filter, app_ids, PROVIDER_KEY, 0)
    }

    fn add_with(
        &self,
        filter: &Filter,
        app_ids: &HashMap<&Path, AppId>,
        provider: GUID,
        flags: u32,
    ) -> Result<u64> {
        let mut conditions: Vec<_> = filter
            .conditions
            .iter()
            .map(|condition| raw_condition(condition, app_ids))
            .collect();
        let mut name = wide(match filter.action {
            Action::Permit => "Argus: permit",
            Action::Block => "Argus: block",
        });
        let mut provider_key = provider;

        let mut raw = FWPM_FILTER0 {
            providerKey: &raw mut provider_key,
            layerKey: filter.layer.key(),
            subLayerKey: PERSISTENT_SUBLAYER_KEY,
            flags,
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            ..Default::default()
        };
        raw.displayData.name = name.as_mut_ptr();
        raw.weight.r#type = FWP_UINT8;
        raw.weight.Anonymous.uint8 = filter.weight;
        match filter.action {
            // A "soft" permit: other firewalls can still block the traffic.
            Action::Permit => raw.action.r#type = FWP_ACTION_PERMIT,
            // Clearing the action right makes the block final, so no permit in
            // another sublayer can override it.
            Action::Block => {
                raw.action.r#type = FWP_ACTION_BLOCK;
                raw.flags |= FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
            }
        }

        let mut id = 0;
        // SAFETY: `raw` points to `name`, `provider_key`, `conditions` and, through
        // those, to `filter` and `app_ids`. All of them outlive the call.
        check("adding a WFP filter", unsafe {
            FwpmFilterAdd0(self.handle, &raw const raw, null_mut(), &raw mut id)
        })?;
        Ok(id)
    }
}

fn same_guid(a: &GUID, b: &GUID) -> bool {
    (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4)
}

/// The result borrows from its arguments through raw pointers.
fn raw_condition(condition: &Condition, app_ids: &HashMap<&Path, AppId>) -> FWPM_FILTER_CONDITION0 {
    let mut raw = FWPM_FILTER_CONDITION0 {
        matchType: FWP_MATCH_EQUAL,
        ..Default::default()
    };
    let value = &mut raw.conditionValue;
    match condition {
        Condition::App(image) => {
            raw.fieldKey = FWPM_CONDITION_ALE_APP_ID;
            value.r#type = FWP_BYTE_BLOB_TYPE;
            value.Anonymous.byteBlob = app_ids[image.as_path()].0;
        }
        Condition::LocalInterface(luid) => {
            raw.fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
            value.r#type = FWP_UINT64;
            // WFP only reads through this pointer.
            value.Anonymous.uint64 = std::ptr::from_ref(luid).cast_mut();
        }
        Condition::Loopback => {
            raw.fieldKey = FWPM_CONDITION_FLAGS;
            raw.matchType = FWP_MATCH_FLAGS_ALL_SET;
            value.r#type = FWP_UINT32;
            value.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
        }
        Condition::LocalPort(port) => {
            raw.fieldKey = FWPM_CONDITION_IP_LOCAL_PORT;
            value.r#type = FWP_UINT16;
            value.Anonymous.uint16 = *port;
        }
        Condition::RemotePort(port) => {
            raw.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
            value.r#type = FWP_UINT16;
            value.Anonymous.uint16 = *port;
        }
        Condition::RemoteV4(address) => {
            raw.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            value.r#type = FWP_UINT32;
            value.Anonymous.uint32 = *address;
        }
        Condition::RemoteV6(address) => {
            raw.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            value.r#type = FWP_BYTE_ARRAY16_TYPE;
            // WFP only reads through this pointer.
            value.Anonymous.byteArray16 = std::ptr::from_ref(address).cast_mut().cast();
        }
    }
    raw
}

/// Aborts on drop unless committed.
struct Transaction(HANDLE);

impl Transaction {
    fn begin(engine: HANDLE) -> Result<Self> {
        // SAFETY: plain call on a live engine handle.
        check("starting a WFP transaction", unsafe {
            FwpmTransactionBegin0(engine, 0)
        })?;
        Ok(Self(engine))
    }

    fn commit(self) -> Result<()> {
        // SAFETY: plain call on a live engine handle.
        check("committing WFP changes", unsafe {
            FwpmTransactionCommit0(self.0)
        })?;
        std::mem::forget(self);
        Ok(())
    }
}

impl Drop for Transaction {
    fn drop(&mut self) {
        // SAFETY: plain call on a live engine handle.
        unsafe { FwpmTransactionAbort0(self.0) };
    }
}

fn lock_watched(watched: &Mutex<Watched>) -> std::sync::MutexGuard<'_, Watched> {
    watched.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Called by WFP on a thread of its own for every event it collects.
unsafe extern "system" fn on_report(context: *mut c_void, event: *const FWPM_NET_EVENT1) {
    // SAFETY: `context` is the `Mutex<Watched>` given to FwpmNetEventSubscribe0,
    // alive until the subscription ends, and `event` is valid during the call.
    let (watched, event) = unsafe { (&*context.cast::<Mutex<Watched>>(), &*event) };
    if event.r#type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP {
        return;
    }
    // SAFETY: the type says which member of the union is set.
    let drop = unsafe { event.Anonymous.classifyDrop };
    if drop.is_null() {
        return;
    }
    // SAFETY: checked for null, and valid during the call.
    let filter = unsafe { (*drop).filterId };
    let mut watched = lock_watched(watched);
    let Some((image, lookup)) = watched.filters.get(&filter).cloned() else {
        return;
    };
    if watched.closed.len() < KEPT {
        watched.closed.push(ClosedConnection {
            image,
            remote: remote_of(&event.header),
            lookup,
        });
    }
}

fn remote_of(header: &FWPM_NET_EVENT_HEADER1) -> Option<SocketAddr> {
    let has = |flag| header.flags & flag != 0;
    if !has(FWPM_NET_EVENT_FLAG_IP_VERSION_SET) || !has(FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET) {
        return None;
    }
    let ip = match header.ipVersion {
        FWP_IP_VERSION_V4 => {
            // SAFETY: the IP version says that this member of the union is set.
            let bits = unsafe { header.Anonymous2.remoteAddrV4 };
            IpAddr::V4(Ipv4Addr::from_bits(bits))
        }
        FWP_IP_VERSION_V6 => {
            // SAFETY: the IP version says that this member of the union is set.
            let bytes = unsafe { header.Anonymous2.remoteAddrV6.byteArray16 };
            IpAddr::from(bytes)
        }
        _ => return None,
    };
    let port = if has(FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET) {
        header.remotePort
    } else {
        0
    };
    Some(SocketAddr::new(ip, port))
}

/// WFP's identifier for an executable: its lowercase NT device path.
struct AppId(*mut FWP_BYTE_BLOB);

impl AppId {
    fn from_path(image: &Path) -> Result<Self> {
        let path = wide(image);
        let mut blob = null_mut();
        // SAFETY: `path` is NUL-terminated and `blob` is a valid out pointer.
        let status = unsafe { FwpmGetAppIdFromFileName0(path.as_ptr(), &raw mut blob) };
        check(&tf!("finding the file {}", image.display()), status)?;
        Ok(Self(blob))
    }
}

impl Drop for AppId {
    fn drop(&mut self) {
        // SAFETY: the blob was allocated by FwpmGetAppIdFromFileName0.
        unsafe { FwpmFreeMemory0((&raw mut self.0).cast()) };
    }
}

fn check(context: &str, status: u32) -> Result<()> {
    match status {
        ERROR_SUCCESS => Ok(()),
        ERROR_ACCESS_DENIED => Err(BackendError::InsufficientPrivileges(t!("network rules"))),
        _ if status == FWP_E_ALREADY_EXISTS as u32 => Err(BackendError::AlreadyRunning),
        _ => Err(os_error(context, status)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::TunnelInterface;

    #[test]
    fn the_filter_system_knows_the_programs_of_a_store_app() {
        let family = "Microsoft.WindowsCalculator_8wekyb3d8bbwe";
        let Some(folder) = super::super::installed_package(family) else {
            return;
        };
        let exe = folder.root.join("CalculatorApp.exe");
        // Does not need elevation, unlike installing a filter.
        AppId::from_path(&exe).unwrap();
    }

    const APP: &str = r"C:\app.exe";
    const OTHER: &str = r"C:\other.exe";
    const PROXY: &str = r"C:\xray.exe";
    const PROXY_PORT: u16 = 10808;
    const TUNNEL: u64 = 7;
    const ETHERNET: u64 = 1;

    struct Flow {
        app: &'static str,
        interface: u64,
        loopback: bool,
        port: u16,
    }

    fn flow(app: &'static str, interface: u64, port: u16) -> Flow {
        Flow {
            app,
            interface,
            loopback: false,
            port,
        }
    }

    fn app(online: bool, allow_loopback: bool) -> ImageRules {
        ImageRules {
            image: APP.into(),
            online,
            allow_loopback,
        }
    }

    fn policy() -> FilterPolicy {
        FilterPolicy {
            images: vec![app(true, true)],
            path: Some(SecurePath::Tunnel(TunnelInterface {
                name: "wg0".into(),
                id: TUNNEL,
            })),
            guard_dns: true,
        }
    }

    fn proxy_policy() -> FilterPolicy {
        FilterPolicy {
            path: Some(SecurePath::Proxy(LocalProxy {
                endpoint: "socks5://127.0.0.1:10808".parse().unwrap(),
                process: PROXY.into(),
            })),
            images: vec![app(true, false)],
            guard_dns: false,
        }
    }

    #[test]
    fn closed_connections_are_traced_to_outbound_blocks_of_apps() {
        let closing = |policy: &FilterPolicy| -> Vec<(PathBuf, bool)> {
            let plan = plan(policy);
            let closes = plan.iter().filter_map(Filter::closes);
            closes
                .map(|(image, lookup)| (image.to_owned(), lookup))
                .collect()
        };
        // Its block on both connect layers. Inbound refusals are no failures of it.
        assert_eq!(
            closing(&policy()),
            [(APP.into(), false), (APP.into(), false)]
        );
        let proxy = closing(&proxy_policy());
        assert!(proxy.iter().all(|(image, _)| *image == Path::new(APP)));
        assert!(proxy.iter().any(|(_, lookup)| *lookup), "{proxy:?}");
    }

    /// `port` is the remote port on connect layers and the local one on accept.
    fn local_flow(app: &'static str, port: u16) -> Flow {
        Flow {
            loopback: true,
            ..flow(app, 0, port)
        }
    }

    /// Evaluates a plan the way WFP does within one sublayer: the heaviest match
    /// wins, and no match means the traffic is not ours to judge.
    fn decide(policy: &FilterPolicy, layer: Layer, flow: &Flow) -> Action {
        decide_among(&plan(policy), layer, flow)
    }

    fn decide_among(filters: &[Filter], layer: Layer, flow: &Flow) -> Action {
        filters
            .iter()
            .filter(|f| f.layer == layer)
            .filter(|f| {
                f.conditions.iter().all(|c| match c {
                    Condition::App(image) => image == Path::new(flow.app),
                    Condition::LocalInterface(id) => *id == flow.interface,
                    Condition::Loopback => flow.loopback,
                    Condition::RemotePort(port) => {
                        Layer::OUTBOUND.contains(&layer) && *port == flow.port
                    }
                    Condition::LocalPort(port) => {
                        !Layer::OUTBOUND.contains(&layer) && *port == flow.port
                    }
                    // Test flows on loopback all go to 127.0.0.1.
                    Condition::RemoteV4(ip) => flow.loopback && *ip == 0x7f00_0001,
                    Condition::RemoteV6(_) => false,
                })
            })
            .max_by_key(|f| f.weight)
            .map_or(Action::Permit, |f| f.action)
    }

    #[test]
    fn the_persistent_block_yields_only_to_a_running_agent() {
        let guards = guard_plan(&[APP.into()]);
        let mut both = plan(&policy());
        both.extend(guards.clone());
        let through_tunnel = flow(APP, TUNNEL, 443);
        assert_eq!(
            decide_among(&both, Layer::ConnectV4, &through_tunnel),
            Action::Permit
        );
        assert_eq!(
            decide_among(&both, Layer::ConnectV4, &flow(APP, ETHERNET, 443)),
            Action::Block
        );
        // Without an agent, nothing gets through, not even to the tunnel.
        for layer in Layer::ALL {
            assert_eq!(decide_among(&guards, layer, &through_tunnel), Action::Block);
            assert_eq!(
                decide_among(&guards, layer, &local_flow(APP, 80)),
                Action::Block
            );
            assert_eq!(
                decide_among(&guards, layer, &flow(OTHER, ETHERNET, 443)),
                Action::Permit
            );
        }
    }

    #[test]
    fn protected_app_may_use_only_the_tunnel() {
        for layer in Layer::ALL {
            let decide = |flow| decide(&policy(), layer, &flow);
            assert_eq!(decide(flow(APP, TUNNEL, 443)), Action::Permit);
            assert_eq!(decide(flow(APP, ETHERNET, 443)), Action::Block);
            assert_eq!(decide(flow(APP, ETHERNET, 53)), Action::Block);
            assert_eq!(decide(flow(OTHER, ETHERNET, 443)), Action::Permit);
        }
    }

    #[test]
    fn no_tunnel_means_no_network() {
        let policy = FilterPolicy {
            path: None,
            ..policy()
        };
        for layer in Layer::ALL {
            for interface in [TUNNEL, ETHERNET] {
                let action = decide(&policy, layer, &flow(APP, interface, 443));
                assert_eq!(action, Action::Block);
            }
        }
    }

    #[test]
    fn lock_mode_blocks_the_tunnel_including_dns() {
        let policy = FilterPolicy {
            images: vec![app(false, true)],
            ..policy()
        };
        for port in [443, 53] {
            let action = decide(&policy, Layer::ConnectV4, &flow(APP, TUNNEL, port));
            assert_eq!(action, Action::Block);
        }
        // The VPN's own DNS keeps working for everything else.
        let action = decide(&policy, Layer::ConnectV4, &flow(OTHER, TUNNEL, 53));
        assert_eq!(action, Action::Permit);
    }

    #[test]
    fn dns_guard_covers_every_process() {
        for layer in Layer::OUTBOUND {
            for port in DNS_PORTS {
                let decide = |flow| decide(&policy(), layer, &flow);
                assert_eq!(decide(flow(OTHER, ETHERNET, port)), Action::Block);
                assert_eq!(decide(flow(OTHER, TUNNEL, port)), Action::Permit);
            }
        }
    }

    #[test]
    fn loopback_follows_the_setting() {
        let local = local_flow(APP, 8080);
        assert_eq!(decide(&policy(), Layer::ConnectV4, &local), Action::Permit);
        let strict = FilterPolicy {
            images: vec![app(true, false)],
            ..policy()
        };
        assert_eq!(decide(&strict, Layer::ConnectV4, &local), Action::Block);
    }

    #[test]
    fn proxy_mode_blocks_dns_even_on_loopback() {
        let policy = FilterPolicy {
            images: vec![app(true, true)],
            ..proxy_policy()
        };
        for port in DNS_PORTS {
            for dns in [flow(APP, ETHERNET, port), local_flow(APP, port)] {
                assert_eq!(decide(&policy, Layer::ConnectV4, &dns), Action::Block);
            }
            // Other programs have no proxy to ask.
            let other = flow(OTHER, ETHERNET, port);
            assert_eq!(decide(&policy, Layer::ConnectV4, &other), Action::Permit);
        }
        let proxy = local_flow(APP, PROXY_PORT);
        assert_eq!(decide(&policy, Layer::ConnectV4, &proxy), Action::Permit);
    }

    #[test]
    fn proxy_mode_permits_only_the_proxy_port() {
        let decide = |flow| decide(&proxy_policy(), Layer::ConnectV4, &flow);
        assert_eq!(decide(local_flow(APP, PROXY_PORT)), Action::Permit);
        assert_eq!(decide(local_flow(APP, 8080)), Action::Block);
        assert_eq!(decide(flow(APP, ETHERNET, 443)), Action::Block);
        // The same port number on another machine is not the proxy.
        assert_eq!(decide(flow(APP, ETHERNET, PROXY_PORT)), Action::Block);
        assert_eq!(decide(flow(PROXY, ETHERNET, 443)), Action::Permit);
        assert_eq!(decide(flow(OTHER, ETHERNET, 53)), Action::Permit);
    }

    #[test]
    fn only_the_proxy_process_may_serve_its_port() {
        let decide = |flow| decide(&proxy_policy(), Layer::AcceptV4, &flow);
        assert_eq!(decide(local_flow(PROXY, PROXY_PORT)), Action::Permit);
        assert_eq!(decide(local_flow(OTHER, PROXY_PORT)), Action::Block);
        assert_eq!(decide(local_flow(OTHER, 8080)), Action::Permit);
    }

    #[test]
    fn lock_mode_blocks_the_proxy_even_with_loopback_allowed() {
        let policy = FilterPolicy {
            images: vec![app(false, true)],
            ..proxy_policy()
        };
        let decide = |flow| decide(&policy, Layer::ConnectV4, &flow);
        assert_eq!(decide(local_flow(APP, PROXY_PORT)), Action::Block);
        assert_eq!(decide(local_flow(APP, 8080)), Action::Permit);
    }

    #[test]
    fn dns_guard_exempts_only_the_proxy() {
        let policy = FilterPolicy {
            guard_dns: true,
            ..proxy_policy()
        };
        let decide = |flow| decide(&policy, Layer::ConnectV4, &flow);
        assert_eq!(decide(flow(PROXY, ETHERNET, 53)), Action::Permit);
        assert_eq!(decide(flow(OTHER, ETHERNET, 53)), Action::Block);
    }

    #[test]
    fn rules_of_one_app_do_not_affect_another() {
        let other = ImageRules {
            image: OTHER.into(),
            ..app(false, false)
        };
        let policy = FilterPolicy {
            images: vec![app(true, true), other],
            ..policy()
        };
        let decide = |flow| decide(&policy, Layer::ConnectV4, &flow);
        assert_eq!(decide(flow(APP, TUNNEL, 443)), Action::Permit);
        assert_eq!(decide(flow(OTHER, TUNNEL, 443)), Action::Block);
        assert_eq!(decide(local_flow(OTHER, 8080)), Action::Block);
    }

    #[test]
    fn a_shared_executable_gets_the_strictest_rules() {
        let image = std::env::current_exe().unwrap();
        let shared = |online, allow_loopback| ImageRules {
            image: image.clone(),
            online,
            allow_loopback,
        };
        let rules = canonical_rules(&[shared(true, false), shared(false, true)]).unwrap();
        assert_eq!(rules.len(), 1);
        assert!(!rules[0].online && !rules[0].allow_loopback);
    }

    #[test]
    fn a_missing_executable_does_not_stop_the_others() {
        let rules = |image: PathBuf| ImageRules {
            image,
            online: true,
            allow_loopback: false,
        };
        let gone = rules(r"C:\argus-test\2.1.347\gone.exe".into());
        let here = rules(std::env::current_exe().unwrap());
        let found = canonical_rules(&[gone, here]).unwrap();
        assert_eq!(found.len(), 1);
        assert!(same_image(
            &found[0].image,
            &canonical_image(&std::env::current_exe().unwrap()).unwrap()
        ));
    }

    #[test]
    fn app_id_is_the_nt_device_path() {
        let exe = canonical_image(&std::env::current_exe().unwrap()).unwrap();
        let id = AppId::from_path(&exe).unwrap();
        // SAFETY: the blob holds `size` bytes of UTF-16.
        let text = unsafe {
            let blob = &*id.0;
            let units = std::slice::from_raw_parts(blob.data.cast::<u16>(), blob.size as usize / 2);
            String::from_utf16_lossy(units)
        };
        let text = text.trim_end_matches('\0');
        assert!(text.starts_with(r"\device\harddiskvolume"), "{text}");
        let tail = exe.to_str().unwrap()[2..].to_lowercase();
        assert!(text.ends_with(&tail), "{text}");
    }
}
