//! `config.toml` parsing and validation.
//!
//! Parsing is strict: an unknown key or a dubious value is an error. In a
//! security tool a silently ignored typo means an application the user believes
//! is protected, but is not.

mod package;
mod save;
mod site;
mod versioned;

pub use site::{SiteRule, normalize_domain, rule_for};
pub use versioned::{FirewallApp, Home, is_other_version, may_still_start, newer_version};

pub use package::{
    PackageFolder, executables as package_executables, family_of, newest as newest_package,
    validate_aumid,
};

use std::fs;
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::geo_sync::proxy::ProxyEndpoint;
use crate::geo_sync::{self, ExitLocation};
use crate::lang::Language;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{}", tf!("could not read {}: {}", .path.display(), .source))]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{}", tf!("could not write {}: {}", .path.display(), .source))]
    Write {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{}", tf!("mistake in the settings: {}", .0))]
    Parse(#[from] toml::de::Error),
    #[error("{}", tf!("mistake in the settings: {}", .0))]
    Invalid(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub route: SecureRoute,
    pub policy: PolicyConfig,
    pub geo_sync: Option<GeoSyncConfig>,
    pub verification: Option<VerificationConfig>,
    /// The user's own region. `None` stands for whatever Windows was set to.
    pub home: Option<HomeRegion>,
    pub desktop: DesktopConfig,
    pub apps: Vec<ProtectedApp>,
    /// Rules of Windows Defender Firewall that follow updates.
    pub firewall: Vec<FirewallApp>,
    /// Sites that the browser extension opens only at certain exits.
    pub sites: Vec<SiteRule>,
}

/// The file as written, before defaults that depend on other settings.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    tunnel: Option<TunnelSelector>,
    proxy: Option<ProxyConfig>,
    #[serde(default)]
    policy: RawPolicy,
    geo_sync: Option<GeoSyncConfig>,
    verification: Option<VerificationConfig>,
    home: Option<HomeRegion>,
    #[serde(default)]
    desktop: DesktopConfig,
    #[serde(default, rename = "app")]
    apps: Vec<ProtectedApp>,
    #[serde(default)]
    firewall: Vec<FirewallApp>,
    #[serde(default, rename = "site")]
    sites: Vec<SiteRule>,
}

/// How protected apps reach the internet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecureRoute {
    Tunnel(TunnelSelector),
    Proxy(ProxyConfig),
}

/// A proxy client running on this machine, such as xray or sing-box.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    /// Read from the system proxy settings if absent.
    pub url: Option<ProxyEndpoint>,
    /// Absolute path of the proxy client. Required, because any program could
    /// open the port while the real proxy is not running.
    pub process: PathBuf,
}

/// How to recognise the secure tunnel among the network interfaces.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawTunnel")]
pub enum TunnelSelector {
    /// Any of the [`KNOWN_TUNNELS`]. The first one in that order wins.
    Auto,
    /// The interface name must match exactly.
    Name(String),
    /// The interface name must start with this, for clients that number their
    /// adapters.
    Prefix(String),
}

/// What the adapters of common clients are called. Either their name or the description
/// of their driver starts like this. The most specific ones come first; an adapter that
/// often runs next to the real tunnel comes last.
pub const KNOWN_TUNNELS: [&str; 21] = [
    "tun_incy",
    "tun",
    "happ_tun",
    "Happ",
    "xray_tun",
    "singbox_tun",
    "wintun",
    "wg",
    "WireGuard Tunnel",
    "amnezia0",
    "AmneziaVPN",
    "amn0",
    "Meta",
    "Clash",
    "Mihomo",
    "OpenVPN TAP-Windows6",
    "OpenVPN Data Channel Offload",
    "ProtonVPN TUN",
    "ProtonVPN",
    "CloudflareWARP",
    "Tailscale",
];

/// The place in [`KNOWN_TUNNELS`], by which the best one is chosen.
pub fn known_tunnel(name: &str, description: &str) -> Option<usize> {
    let texts = [name, description].map(fold_case);
    KNOWN_TUNNELS.iter().position(|known| {
        let known = fold_case(known);
        texts.iter().any(|text| text.starts_with(&known))
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTunnel {
    #[serde(default)]
    auto: bool,
    interface: Option<String>,
    interface_prefix: Option<String>,
}

impl TryFrom<RawTunnel> for TunnelSelector {
    type Error = String;

    fn try_from(raw: RawTunnel) -> Result<Self, String> {
        let (selector, text) = match (raw.auto, raw.interface, raw.interface_prefix) {
            (true, None, None) => return Ok(Self::Auto),
            (false, Some(name), None) => (Self::Name(name.clone()), name),
            (false, None, Some(prefix)) => (Self::Prefix(prefix.clone()), prefix),
            _ => {
                return Err(t!(
                    "give only one of these: `auto = true`, `interface` or `interface_prefix`"
                )
                .into());
            }
        };
        // An empty prefix would match every interface, including the physical one.
        if text.trim().is_empty() {
            return Err(t!("the name of the tunnel adapter is missing").into());
        }
        Ok(selector)
    }
}

impl TunnelSelector {
    /// `description` is that of the driver, as far as it is known.
    pub fn matches(&self, interface: &str, description: &str) -> bool {
        match self {
            Self::Auto => known_tunnel(interface, description).is_some(),
            Self::Name(name) => fold_case(interface) == fold_case(name),
            Self::Prefix(prefix) => fold_case(interface).starts_with(&fold_case(prefix)),
        }
    }
}

/// Interface names and paths are case-insensitive on Windows only. This uses
/// full Unicode folding because localized Windows has non-ASCII adapter names.
pub(crate) fn fold_case(text: &str) -> String {
    if cfg!(windows) {
        text.to_lowercase()
    } else {
        text.to_owned()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyConfig {
    /// Deny protected apps all non-loopback traffic, even through the tunnel.
    pub lock_mode: bool,
    /// Let protected apps reach services on this machine. Loopback traffic
    /// never leaves the host itself, but a local proxy could relay it. Off by
    /// default in proxy mode, which then permits only the proxy's own port.
    pub allow_loopback: bool,
    /// Block DNS outside the tunnel for *all* processes while the tunnel is up.
    /// Off by default in proxy mode, where everything else on the machine still
    /// needs the normal network; only the proxy itself would be exempt.
    /// The OS resolver sends lookups on behalf of apps, so a per-app rule alone
    /// does not stop DNS leaks.
    pub guard_dns: bool,
    pub on_agent_exit: OnAgentExit,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct RawPolicy {
    lock_mode: bool,
    allow_loopback: Option<bool>,
    guard_dns: Option<bool>,
    on_agent_exit: OnAgentExit,
}

impl RawPolicy {
    fn resolve(self, route: &SecureRoute) -> PolicyConfig {
        let tunnel = matches!(route, SecureRoute::Tunnel(_));
        PolicyConfig {
            lock_mode: self.lock_mode,
            allow_loopback: self.allow_loopback.unwrap_or(tunnel),
            guard_dns: self.guard_dns.unwrap_or(tunnel),
            on_agent_exit: self.on_agent_exit,
        }
    }
}

/// What happens to apps the agent launched when the agent itself goes away.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnAgentExit {
    #[default]
    /// Resume them and remove all rules. They are then *unprotected*.
    Release,
    /// Kill them. The OS enforces this even if the agent crashes, so launched
    /// apps can never outlive their protection.
    Terminate,
}

/// Detection of the exit location, and syncing the system to it. Without this
/// section the agent contacts nothing and leaves the system settings alone.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct GeoSyncConfig {
    /// A GeoLite2 or DB-IP `.mmdb` file, ideally a City edition. Without one, the
    /// country comes from the echo service.
    pub database: Option<PathBuf>,
    /// Services that report the caller's public address, tried in order. They are
    /// contacted only through the tunnel or proxy.
    pub ip_echo: Vec<String>,
}

impl Default for GeoSyncConfig {
    fn default() -> Self {
        Self {
            database: None,
            ip_echo: vec![
                // Needs no DNS lookup, and also reports the country.
                "https://1.1.1.1/cdn-cgi/trace".into(),
                // These know the city and its time zone.
                "https://ipinfo.io/json".into(),
                "https://get.geojs.io/v1/ip/geo.json".into(),
                "https://ipwho.is/".into(),
            ],
        }
    }
}

impl GeoSyncConfig {
    fn validate(&self) -> Result<(), String> {
        if self.ip_echo.is_empty() {
            return Err(t!("the list geo_sync.ip_echo must not be empty").into());
        }
        if self.ip_echo.iter().any(|url| !url.starts_with("https://")) {
            return Err(t!("the addresses in geo_sync.ip_echo must start with https://").into());
        }
        if self.database.as_ref().is_some_and(|p| !p.is_absolute()) {
            return Err(t!("give the full path of the database geo_sync.database").into());
        }
        Ok(())
    }
}

/// Where the user really is. Windows gets this time zone and region back when
/// protection ends, and the clock on the desktop shows this time.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomeRegion {
    /// ISO 3166-1 alpha-2 code.
    pub country: String,
    /// IANA name, such as `Europe/Moscow`.
    pub timezone: String,
}

impl HomeRegion {
    fn validate(&self) -> Result<(), String> {
        validate_country(&self.country)?;
        if geo_sync::geo_id(&self.country).is_none() {
            return Err(tf!(
                "Windows does not know the country home.country “{}”",
                self.country
            ));
        }
        if geo_sync::windows_zone(&self.timezone).is_none() {
            return Err(tf!(
                "Windows does not know the time zone home.timezone “{}”",
                self.timezone
            ));
        }
        Ok(())
    }
}

/// What the dashboard shows outside its window.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DesktopConfig {
    /// The language of every text. The one of the system if absent.
    pub language: Option<Language>,
    /// The user's own time on the screen.
    pub clock: bool,
    /// Above every program, rather than on the desktop below them.
    pub clock_on_top: bool,
    /// In percent.
    pub clock_size: u16,
    /// How far from the left and from the top, in thousandths of the free room, so
    /// that it fits any screen. `None` is the corner above the clock of Windows.
    pub clock_place: Option<[u16; 2]>,
    /// The name that Windows gives a screen, such as `\\.\DISPLAY2`. The main one if
    /// absent or not connected.
    pub clock_screen: Option<String>,
    /// A short notice once everything fits a new exit region.
    pub notify: bool,
    /// In percent.
    pub notify_size: u16,
    /// Asks GitHub once a day whether there is a newer Argus.
    pub check_updates: bool,
}

impl DesktopConfig {
    pub const CLOCK_SIZES: RangeInclusive<u16> = 50..=250;
    pub const NOTIFY_SIZES: RangeInclusive<u16> = 70..=180;

    fn validate(&self) -> Result<(), String> {
        for (key, size, allowed) in [
            ("clock_size", self.clock_size, Self::CLOCK_SIZES),
            ("notify_size", self.notify_size, Self::NOTIFY_SIZES),
        ] {
            if !allowed.contains(&size) {
                return Err(tf!(
                    "desktop.{key} must be between {} and {}",
                    allowed.start(),
                    allowed.end(),
                    key
                ));
            }
        }
        let is_inside = |place: &[u16; 2]| place.iter().all(|part| *part <= 1000);
        if !self.clock_place.as_ref().is_none_or(is_inside) {
            return Err(t!("the numbers in desktop.clock_place must be between 0 and 1000").into());
        }
        Ok(())
    }
}

impl Default for DesktopConfig {
    fn default() -> Self {
        Self {
            language: None,
            clock: true,
            clock_on_top: true,
            clock_size: 100,
            clock_place: None,
            clock_screen: None,
            notify: true,
            notify_size: 100,
            check_updates: true,
        }
    }
}

/// Background check of the tunnel's exit address. There is deliberately no
/// default URL: the agent contacts no external service the user did not name.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationConfig {
    pub url: String,
    /// ISO 3166-1 alpha-2 code, e.g. `NL`.
    pub expected_country: Option<String>,
    pub expected_asn: Option<u32>,
    #[serde(default = "default_interval")]
    pub interval_secs: u64,
}

fn default_interval() -> u64 {
    30
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedApp {
    pub name: String,
    /// Absolute path of the executable. Packet filters identify a process by
    /// its image path, so a bare process name cannot be protected before launch.
    pub path: PathBuf,
    #[serde(default)]
    pub args: Vec<String>,
    pub working_dir: Option<PathBuf>,
    /// Further executables the app starts (updaters, renderers, crash
    /// reporters). Each distinct image needs its own packet filter.
    #[serde(default)]
    pub helpers: Vec<PathBuf>,
    /// For a Microsoft Store app, its AUMID: `PackageFamilyName!AppId`. `path` is then
    /// the main program in the folder of the installed version, which changes with
    /// every update. The rules cover every executable in that folder.
    pub package: Option<String>,
    /// Computed from the installed package, so neither saved nor compared.
    #[serde(skip)]
    followed: package::Followed,

    /// Which exits the app may use. The lists below are kept while another rule is
    /// selected, so that switching back does not lose them.
    #[serde(default)]
    pub exit_rule: ExitRule,
    #[serde(default)]
    pub allowed_ips: Vec<SavedIp>,
    /// ISO 3166-1 alpha-2 code, e.g. `NL`.
    pub allowed_country: Option<String>,
    #[serde(default)]
    pub on_wrong_exit: OnWrongExit,

    /// Like `policy.lock_mode`, for this app alone.
    #[serde(default)]
    pub lock_mode: bool,
    /// These override `policy` if set.
    pub allow_loopback: Option<bool>,
    pub on_agent_exit: Option<OnAgentExit>,

    /// Set for a program that is started by a command in a terminal.
    pub console: Option<ConsoleApp>,
}

/// A program of the terminal. `path` is the executable that really runs: the
/// program itself, or a copy of its interpreter that Argus keeps for it alone.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleApp {
    /// What is typed in the terminal, in lower case and without an extension.
    pub command: String,
    /// The interpreter that `path` is a copy of. `None` for a program of its own.
    pub runtime: Option<PathBuf>,
    /// The Python virtual environment whose packages the program uses.
    pub venv: Option<PathBuf>,
    /// Whether the command in a terminal starts the protected program.
    #[serde(default = "yes")]
    pub in_terminal: bool,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExitRule {
    /// Any exit of the tunnel or proxy.
    #[default]
    Any,
    /// Only `allowed_ips`. An empty list allows nothing.
    Ips,
    /// Only `allowed_country`.
    Country,
}

/// What to do with an app while the exit is not one it may use. Either way it has no
/// network.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnWrongExit {
    #[default]
    Freeze,
    Offline,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedIp {
    pub ip: IpAddr,
    #[serde(default)]
    pub name: String,
    /// Where the address was when it was saved. Only for display.
    pub country: Option<String>,
}

impl ProtectedApp {
    /// An app with the default rules.
    pub fn new(name: String, path: PathBuf) -> Self {
        Self {
            name,
            path,
            args: Vec::new(),
            working_dir: None,
            helpers: Vec::new(),
            package: None,
            followed: package::Followed::default(),
            exit_rule: ExitRule::Any,
            allowed_ips: Vec::new(),
            allowed_country: None,
            on_wrong_exit: OnWrongExit::Freeze,
            lock_mode: false,
            allow_loopback: None,
            on_agent_exit: None,
            console: None,
        }
    }

    /// Covers another executable, unless it already is.
    pub fn add_helper(&mut self, image: PathBuf) {
        if !self.images().any(|known| same_image(known, &image)) {
            self.helpers.push(image);
        }
    }

    /// Whether the app may use this exit. An unknown one satisfies no rule.
    pub fn allows(&self, exit: Option<&ExitLocation>) -> bool {
        match self.exit_rule {
            ExitRule::Any => true,
            ExitRule::Ips => {
                exit.is_some_and(|exit| self.allowed_ips.iter().any(|saved| saved.ip == exit.ip))
            }
            ExitRule::Country => {
                exit.is_some_and(|exit| self.allowed_country.as_ref() == Some(&exit.country))
            }
        }
    }

    fn validate(&self) -> Result<(), String> {
        for image in self.images() {
            validate_image(image)?;
        }
        if let Some(package) = &self.package {
            validate_aumid(package)?;
        }
        if let Some(console) = &self.console {
            if self.package.is_some() {
                return Err(
                    t!("an app from the Microsoft Store cannot be a console program").into(),
                );
            }
            if !crate::console::is_valid_command(&console.command) {
                return Err(tf!(
                    "“{}” cannot be the name of a command: use only Latin letters, digits, “-”, “_” and “.”",
                    console.command
                ));
            }
            for path in console.runtime.iter().chain(&console.venv) {
                if !path.is_absolute() {
                    return Err(tf!("“{}” is not a full path", path.display()));
                }
            }
        }
        for saved in &self.allowed_ips {
            if let Some(country) = &saved.country {
                validate_country(country)?;
            }
        }
        match &self.allowed_country {
            Some(country) => validate_country(country),
            None if self.exit_rule == ExitRule::Country => {
                Err(t!("the rule `country` needs `allowed_country`").into())
            }
            None => Ok(()),
        }
    }

    pub fn images(&self) -> impl Iterator<Item = &PathBuf> {
        let computed = self.followed.images();
        std::iter::once(&self.path)
            .chain(&self.helpers)
            .chain(computed)
    }

    /// Some installers, such as those of Discord and GitHub Desktop, put every
    /// version into a folder of its own. Switches to the newest one, and keeps
    /// covering the older ones that still exist. Store apps are followed through their
    /// package. Returns whether anything changed.
    fn follow_updates(&mut self) -> bool {
        if self.package.is_some() {
            return self.follow_package(&package::installed);
        }
        let squirrel = self.follow_squirrel();
        self.follow_versions() | squirrel
    }

    fn follow_squirrel(&mut self) -> bool {
        let versions = versions(&self.path);
        let Some(newest) = versions.last() else {
            return false;
        };
        let is_version = |image: &Path| {
            image.file_name() == newest.file_name()
                && version(image).is_some()
                && image.ancestors().nth(2) == newest.ancestors().nth(2)
        };
        let mut helpers = self.helpers.clone();
        helpers.retain(|helper| !is_version(helper));
        helpers.extend(versions.iter().rev().skip(1).cloned());
        let changed = self.path != *newest || self.helpers != helpers;
        self.path.clone_from(newest);
        self.helpers = helpers;
        changed
    }

    /// Many programs keep each version in a folder of its own, such as
    /// `claude-code\2.1.347\…\claude.exe` or `releases\0.179.0-x86_64…\codex.exe`,
    /// and delete the old one after an update. The newest version gets covered too,
    /// and takes the place of a file that is gone. A program that still exists is
    /// never replaced: covering more is safe, launching something else is not.
    fn follow_versions(&mut self) -> bool {
        let mut changed = false;
        let images: Vec<PathBuf> = std::iter::once(&self.path)
            .chain(&self.helpers)
            .cloned()
            .collect();
        for image in images {
            let Some(newest) = newest_version(&image) else {
                continue;
            };
            let gone = !image.is_file();
            if image == self.path {
                if gone {
                    self.path.clone_from(&newest);
                    self.helpers.retain(|helper| !same_image(helper, &newest));
                    changed = true;
                    continue;
                }
            } else if gone {
                self.helpers.retain(|helper| *helper != image);
                changed = true;
            }
            if !self.images().any(|known| same_image(known, &newest)) {
                self.helpers.push(newest);
                changed = true;
            }
        }
        changed
    }
}

/// The numbers of a folder named like a version, and what follows them:
/// `2.1.347`, `0.179.0-x86_64-pc-windows-msvc` or `app-1.0.9`.
fn folder_version(name: &str) -> Option<(Vec<u32>, &str)> {
    let name = name.strip_prefix("app-").unwrap_or(name);
    let end = name
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(name.len());
    let (numbers, suffix) = name.split_at(end);
    if !(suffix.is_empty() || suffix.starts_with(['-', '+', '_'])) {
        return None;
    }
    let numbers: Vec<u32> = numbers
        .split('.')
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    (numbers.len() >= 2).then_some((numbers, suffix))
}

/// The newest installed version of `image`, if it lies in a folder of a version and
/// a newer one, or the same one, can be found.
fn newest_version(image: &Path) -> Option<PathBuf> {
    // A version folder is near the program, never a drive or a user's folder.
    const DEEPEST: usize = 4;
    let parts: Vec<_> = image.components().collect();
    let (at, version, suffix) = (1..parts.len().saturating_sub(1))
        .rev()
        .take(DEEPEST)
        .find_map(|at| {
            let name = parts[at].as_os_str().to_str()?;
            let (version, suffix) = folder_version(name)?;
            Some((at, version, suffix.to_owned()))
        })?;
    let root: PathBuf = parts[..at].iter().collect();
    let rest: Vec<_> = parts[at + 1..]
        .iter()
        .map(|part| part.as_os_str())
        .collect();
    let mut found: Vec<(Vec<u32>, PathBuf)> = fs::read_dir(&root)
        .ok()?
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name();
            let (numbers, end) = folder_version(name.to_str()?)?;
            if end != suffix || numbers < version {
                return None;
            }
            Some((numbers, find_below(&entry.path(), &rest)?))
        })
        .collect();
    found.sort();
    found.pop().map(|(_, image)| image)
}

/// `rest` below `folder`. A folder of a build in between, such as `e269f208bade`,
/// may have another name in another version.
fn find_below(folder: &Path, rest: &[&std::ffi::OsStr]) -> Option<PathBuf> {
    match rest {
        [] => None,
        [file] => Some(folder.join(file)).filter(|image| image.is_file()),
        [next, more @ ..] => {
            let same = folder.join(next);
            if let Some(image) = find_below(&same, more) {
                return Some(image);
            }
            let mut others: Vec<PathBuf> = fs::read_dir(folder)
                .ok()?
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| *path != same && path.is_dir())
                .collect();
            others.sort();
            others.iter().find_map(|other| find_below(other, more))
        }
    }
}

/// `[1, 0, 9]` for `...\app-1.0.9\program.exe`.
fn version(image: &Path) -> Option<Vec<u32>> {
    let folder = image.parent()?.file_name()?.to_str()?;
    let numbers = folder.strip_prefix("app-")?.split('.');
    numbers.map(|number| number.parse().ok()).collect()
}

/// The same program in all installed versions, the newest one last.
fn versions(image: &Path) -> Vec<PathBuf> {
    let (Some(file), Some(root)) = (image.file_name(), image.ancestors().nth(2)) else {
        return Vec::new();
    };
    if version(image).is_none() || !root.join("Update.exe").is_file() {
        return Vec::new();
    }
    let folders = std::fs::read_dir(root).into_iter().flatten().flatten();
    let mut images: Vec<_> = folders
        .map(|folder| folder.path().join(file))
        .filter(|image| version(image).is_some() && image.is_file())
        .collect();
    images.sort_by_cached_key(|image| version(image));
    images
}

/// Images that host the desktop or unrelated services. Freezing one hangs the
/// session, and nearly every process is a descendant of one of them.
const FORBIDDEN_IMAGES: &[&str] = &[
    "conhost.exe",
    "csrss.exe",
    "dwm.exe",
    "explorer.exe",
    "lsass.exe",
    "services.exe",
    "smss.exe",
    "svchost.exe",
    "wininit.exe",
    "winlogon.exe",
    "systemd",
    "launchd",
];

pub(crate) fn is_system_image(image: &Path) -> bool {
    image.file_name().is_some_and(|name| {
        let name = name.to_string_lossy().to_lowercase();
        FORBIDDEN_IMAGES.contains(&name.as_str())
    })
}

pub(crate) fn same_image(a: &Path, b: &Path) -> bool {
    fold_case(&a.to_string_lossy()) == fold_case(&b.to_string_lossy())
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_owned(),
            source,
        })?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let raw: RawConfig = toml::from_str(text)?;
        let route = match (raw.tunnel, raw.proxy) {
            (Some(tunnel), None) => SecureRoute::Tunnel(tunnel),
            (None, Some(proxy)) => SecureRoute::Proxy(proxy),
            _ => {
                return Err(ConfigError::Invalid(
                    t!("give only one of these: [tunnel] or [proxy]").into(),
                ));
            }
        };
        let mut config = Self {
            policy: raw.policy.resolve(&route),
            route,
            geo_sync: raw.geo_sync,
            verification: raw.verification,
            home: raw.home,
            desktop: raw.desktop,
            apps: raw.apps,
            firewall: raw.firewall,
            sites: raw.sites,
        };
        for app in &mut config.apps {
            for helper in std::mem::take(&mut app.helpers) {
                app.add_helper(helper);
            }
        }
        config.validate().map_err(ConfigError::Invalid)?;
        Ok(config)
    }

    /// A configuration without any apps, and with the recommended settings.
    pub fn with_defaults(route: SecureRoute) -> Self {
        Self {
            policy: RawPolicy::default().resolve(&route),
            route,
            geo_sync: Some(GeoSyncConfig::default()),
            verification: None,
            home: None,
            desktop: DesktopConfig::default(),
            apps: Vec::new(),
            firewall: Vec::new(),
            sites: Vec::new(),
        }
    }

    pub fn allow_loopback(&self, app: &ProtectedApp) -> bool {
        app.allow_loopback.unwrap_or(self.policy.allow_loopback)
    }

    pub fn on_agent_exit(&self, app: &ProtectedApp) -> OnAgentExit {
        app.on_agent_exit.unwrap_or(self.policy.on_agent_exit)
    }

    /// Whether any app may use only certain exits, so that the exit must be known.
    pub fn has_exit_rules(&self) -> bool {
        self.apps.iter().any(|app| app.exit_rule != ExitRule::Any)
    }

    /// See [`ProtectedApp::follow_updates`].
    pub fn follow_updates(&mut self) -> bool {
        let apps = self.apps.iter_mut();
        apps.map(ProtectedApp::follow_updates)
            .filter(|changed| *changed)
            .count()
            > 0
    }

    /// Every executable that needs packet filters.
    pub fn images(&self) -> impl Iterator<Item = &PathBuf> {
        self.apps.iter().flat_map(ProtectedApp::images)
    }

    fn validate(&self) -> Result<(), String> {
        for (index, app) in self.apps.iter().enumerate() {
            if app.name.trim().is_empty() {
                return Err(tf!("app no. {} has an empty name", index + 1));
            }
            if self.apps[..index].iter().any(|a| a.name == app.name) {
                return Err(tf!("the name “{}” is used twice", app.name));
            }
            app.validate()
                .map_err(|e| tf!("app “{}”: {e}", app.name, e))?;
            if let Some(console) = &app.console {
                let earlier = self.apps[..index].iter().filter_map(|a| a.console.as_ref());
                if earlier.clone().any(|c| c.command == console.command) {
                    return Err(tf!("the command “{}” is used twice", console.command));
                }
            }
        }
        if let SecureRoute::Proxy(proxy) = &self.route {
            let process = &proxy.process;
            validate_image(process).map_err(|e| tf!("proxy: {e}", e))?;
            // Blocking the proxy itself would cut off every app behind it.
            if self.images().any(|image| same_image(image, process)) {
                return Err(t!("the program of the proxy cannot be protected as well").into());
            }
        }
        if let Some(geo_sync) = &self.geo_sync {
            geo_sync.validate()?;
        }
        if let Some(verification) = &self.verification {
            verification.validate()?;
        }
        if let Some(home) = &self.home {
            home.validate()?;
        }
        for (index, site) in self.sites.iter().enumerate() {
            site.validate()?;
            if self.sites[..index].iter().any(|s| s.domain == site.domain) {
                return Err(tf!("the site “{}” has two rules", site.domain));
            }
        }
        self.desktop.validate()
    }
}

fn validate_image(image: &Path) -> Result<(), String> {
    if !image.is_absolute() {
        return Err(tf!("“{}” is not a full path", image.display()));
    }
    let Some(name) = image.file_name() else {
        return Err(tf!("the path “{}” has no file name", image.display()));
    };
    if is_system_image(image) {
        return Err(tf!(
            "“{}” is a part of Windows and cannot be protected",
            name.display()
        ));
    }
    Ok(())
}

fn validate_country(country: &str) -> Result<(), String> {
    if country.len() == 2 && country.bytes().all(|b| b.is_ascii_uppercase()) {
        Ok(())
    } else {
        Err(tf!(
            "the country code `{country}` must be two capital letters, such as NL",
            country
        ))
    }
}

impl VerificationConfig {
    fn validate(&self) -> Result<(), String> {
        if !self.url.starts_with("https://") {
            return Err(t!("the address of the checking service must start with https://").into());
        }
        if self.expected_country.is_none() && self.expected_asn.is_none() {
            return Err(t!("to check the exit, give a country or a network number (ASN)").into());
        }
        if let Some(country) = &self.expected_country {
            validate_country(country)?;
        }
        if self.interval_secs == 0 {
            return Err(t!("the interval between checks must be at least 1 second").into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    const APP: &str = r"C:\Apps\browser.exe";
    #[cfg(not(windows))]
    const APP: &str = "/opt/browser";

    #[test]
    fn updated_apps_are_found_in_their_new_folder() {
        let root = tempfile::tempdir().unwrap();
        let install = |version: &str| {
            let folder = root.path().join(version);
            fs::create_dir(&folder).unwrap();
            let image = folder.join("app.exe");
            fs::write(&image, "").unwrap();
            image
        };
        let old = install("app-1.0.9");
        install("app-broken");
        let mut app = ProtectedApp::new("a".into(), old.clone());
        assert!(!app.follow_updates(), "not such an installer");
        fs::write(root.path().join("Update.exe"), "").unwrap();
        assert!(!app.follow_updates());

        app.helpers.push(APP.into());
        let new = install("app-1.0.10");
        assert!(app.follow_updates() && !app.follow_updates());
        assert_eq!(app.path, new);
        assert_eq!(app.helpers, [APP.into(), old.clone()]);

        fs::remove_dir_all(old.parent().unwrap()).unwrap();
        assert!(app.follow_updates());
        assert_eq!(app.helpers, [PathBuf::from(APP)]);
        // Uninstalled: the entry stays as it is, and is reported as missing.
        fs::remove_dir_all(new.parent().unwrap()).unwrap();
        assert!(!app.follow_updates());
        assert_eq!(app.path, new);
    }

    #[test]
    fn folders_of_versions_are_recognised() {
        assert_eq!(folder_version("2.1.347"), Some((vec![2, 1, 347], "")));
        assert_eq!(
            folder_version("0.179.0-x86_64-pc-windows-msvc"),
            Some((vec![0, 179, 0], "-x86_64-pc-windows-msvc"))
        );
        assert_eq!(folder_version("app-1.0.9"), Some((vec![1, 0, 9], "")));
        for name in [
            "7-Zip",
            "Python3.12",
            "bin",
            "1",
            "1.",
            "2.1.x",
            "e269f208bade",
        ] {
            assert_eq!(folder_version(name), None, "{name}");
        }
    }

    #[test]
    fn a_program_that_moved_to_a_new_version_is_followed() {
        let root = tempfile::tempdir().unwrap();
        let install = |version: &str, build: &str| {
            let folder = root.path().join("claude-code").join(version).join(build);
            fs::create_dir_all(&folder).unwrap();
            let image = folder.join("claude.exe");
            fs::write(&image, "").unwrap();
            image
        };
        let old = install("2.1.347", "e269f208bade");
        let mut app = ProtectedApp::new("a".into(), APP.into());
        app.add_helper(old.clone());
        assert!(!app.follow_updates(), "nothing newer");

        // Installed next to the old one: both are covered.
        let new = install("2.1.400", "0f1e2d3c4b5a");
        assert!(app.follow_updates() && !app.follow_updates());
        assert_eq!(app.helpers, [old.clone(), new.clone()]);

        // The old one deleted: it leaves the list, and the program stays as it was.
        fs::remove_dir_all(old.parent().unwrap().parent().unwrap()).unwrap();
        assert!(app.follow_updates());
        assert_eq!(app.helpers, std::slice::from_ref(&new));
        assert_eq!(app.path, PathBuf::from(APP));

        // A program that is gone itself takes the place of the newest version.
        let gone = root
            .path()
            .join("claude-code")
            .join("2.0.1")
            .join("x")
            .join("claude.exe");
        let mut app = ProtectedApp::new("b".into(), gone);
        assert!(app.follow_updates());
        assert_eq!(app.path, new);
        assert!(app.helpers.is_empty());
    }

    fn with_app(path: &str) -> String {
        format!("[tunnel]\ninterface = 'wg0'\n[[app]]\nname = 'a'\npath = '{path}'\n")
    }

    fn error(text: &str) -> String {
        Config::parse(text).unwrap_err().to_string()
    }

    #[test]
    fn minimal_config_gets_safe_defaults() {
        let config = Config::parse(&with_app(APP)).unwrap();
        let wg0 = TunnelSelector::Name("wg0".into());
        assert_eq!(config.route, SecureRoute::Tunnel(wg0));
        assert!(config.policy.guard_dns && config.policy.allow_loopback);
        assert!(config.geo_sync.is_none());
        assert_eq!(config.policy.on_agent_exit, OnAgentExit::Release);
        assert!(config.verification.is_none());
    }

    #[test]
    fn a_helper_is_listed_only_once() {
        let helper = Path::new(APP).with_file_name("helper.exe");
        let name = helper.display();
        let text = with_app(APP) + &format!("helpers = ['{name}', '{APP}', '{name}']");
        let mut app = Config::parse(&text).unwrap().apps.remove(0);
        assert_eq!(app.helpers, std::slice::from_ref(&helper));
        app.add_helper(helper);
        assert_eq!(app.helpers.len(), 1);
    }

    #[cfg(windows)]
    #[test]
    fn shipped_example_is_valid() {
        let config = Config::parse(include_str!("../config.example.toml")).unwrap();
        assert!(!config.apps.is_empty());
    }

    #[test]
    fn typos_are_rejected_rather_than_ignored() {
        assert!(error("[tunnel]\ninterface='wg0'\n[policy]\ngaurd_dns=true").contains("gaurd_dns"));
        assert!(error("[tunnel]\ninterfaces='wg0'").contains("interfaces"));
    }

    #[test]
    fn tunnel_needs_exactly_one_nonempty_selector() {
        for body in [
            "",
            "interface='a'\ninterface_prefix='b'",
            "interface_prefix=' '",
            "auto=false",
            "auto=true\ninterface='a'",
        ] {
            assert!(
                Config::parse(&format!("[tunnel]\n{body}")).is_err(),
                "{body}"
            );
        }
    }

    #[test]
    fn selector_matching() {
        let name = TunnelSelector::Name("wg0".into());
        assert!(name.matches("wg0", "") && !name.matches("wg01", ""));
        let prefix = TunnelSelector::Prefix("wg".into());
        assert!(prefix.matches("wg7", "") && !prefix.matches("eth0", "wg"));
        if cfg!(windows) {
            assert!(TunnelSelector::Name("TÜNNEL".into()).matches("tünnel", ""));
        }
    }

    #[test]
    fn tunnels_of_common_clients_are_known() {
        let config = Config::parse("[tunnel]\nauto = true").unwrap();
        let auto = SecureRoute::Tunnel(TunnelSelector::Auto);
        assert_eq!(config.route, auto);
        assert!(config.policy.guard_dns);
        let rank = |name: &str| known_tunnel(name, "Some Adapter").unwrap_or(usize::MAX);
        assert!(rank("tun_incy") < rank("tun0") && rank("wg0") < rank("Tailscale"));
        if cfg!(windows) {
            assert_eq!(rank("meta"), rank("Meta"));
        }
        assert!(rank("happ_tun") < rank("wintun") && rank("xray_tun") < rank("Clash"));
        // The name says nothing, but the driver does.
        assert!(known_tunnel("Office", "WireGuard Tunnel #2").is_some());
        for other in ["Wi-Fi", "Ethernet 3", "Loopback Pseudo-Interface 1"] {
            assert_eq!(known_tunnel(other, "VirtualBox Host-Only"), None, "{other}");
        }
    }

    #[test]
    fn unsafe_images_are_rejected() {
        assert!(error(&with_app("browser.exe")).contains("full path"));
        let shell = Path::new(APP).with_file_name("Explorer.EXE");
        assert!(error(&with_app(shell.to_str().unwrap())).contains("a part of Windows"));
    }

    #[test]
    fn a_store_app_needs_a_valid_aumid() {
        let with_package = |package: &str| format!("{}package = '{package}'\n", with_app(APP));
        let config = Config::parse(&with_package("Vendor.App_8wekyb3d8bbwe!App")).unwrap();
        let package = config.apps[0].package.as_deref();
        assert_eq!(package, Some("Vendor.App_8wekyb3d8bbwe!App"));
        assert!(
            Config::parse(&with_app(APP)).unwrap().apps[0]
                .package
                .is_none()
        );
        assert!(error(&with_package("Vendor.App_8wekyb3d8bbwe")).contains("Store"));
        assert!(error(&with_package("a_b!c!d")).contains("Store"));
        assert!(error(&with_package("!App")).contains("Store"));
    }

    #[test]
    fn duplicate_names_are_rejected() {
        let text = format!("{}[[app]]\nname='a'\npath='{APP}'\n", with_app(APP));
        assert!(error(&text).contains("twice"));
    }

    #[test]
    fn proxy_mode_tightens_the_defaults() {
        let proxy = Path::new(APP).with_file_name("xray.exe");
        let proxy = proxy.to_str().unwrap();
        let parse = |extra: &str| {
            Config::parse(&format!(
                "[proxy]\nurl='socks5://127.0.0.1:10808'\nprocess='{proxy}'\n{extra}"
            ))
        };
        let config = parse("").unwrap();
        assert!(!config.policy.allow_loopback && !config.policy.guard_dns);
        let config = parse("[policy]\nallow_loopback=true").unwrap();
        assert!(config.policy.allow_loopback);

        let itself = format!("[[app]]\nname='p'\npath='{proxy}'");
        assert!(
            parse(&itself)
                .unwrap_err()
                .to_string()
                .contains("program of the proxy")
        );
        assert!(parse("[tunnel]\ninterface='wg0'").is_err());
        assert!(error("[policy]").contains("only one"));
        assert!(error("[proxy]\nurl='socks5://127.0.0.1:1'").contains("process"));
        let remote = format!("[proxy]\nurl='socks5://10.0.0.1:1'\nprocess='{proxy}'");
        assert!(error(&remote).contains("not on this computer"));
    }

    #[test]
    fn geo_sync_is_validated() {
        let parse =
            |body: &str| Config::parse(&format!("[tunnel]\ninterface='wg0'\n[geo_sync]\n{body}"));
        let config = parse("").unwrap();
        assert!(!config.geo_sync.unwrap().ip_echo.is_empty());
        assert!(parse("ip_echo=[]").is_err());
        assert!(parse("ip_echo=['http://x.test']").is_err());
        assert!(parse("database='geo.mmdb'").is_err());
    }

    #[test]
    fn the_own_region_must_be_known_to_windows() {
        let home = |country: &str, zone: &str| {
            Config::parse(&format!(
                "[tunnel]\ninterface='wg0'\n[home]\ncountry='{country}'\ntimezone='{zone}'"
            ))
        };
        let config = home("RU", "Europe/Moscow").unwrap();
        assert_eq!(config.home.unwrap().country, "RU");
        assert_eq!(config.desktop, DesktopConfig::default());
        assert!(home("ru", "Europe/Moscow").is_err());
        assert!(home("QQ", "Europe/Moscow").is_err());
        assert!(home("RU", "Europe/Nowhere").is_err());
    }

    #[test]
    fn the_clock_stays_within_bounds() {
        let parse =
            |body: &str| Config::parse(&format!("[tunnel]\ninterface='wg0'\n[desktop]\n{body}"));
        let desktop = parse("clock_size=150\nclock_place=[0, 1000]")
            .unwrap()
            .desktop;
        assert_eq!(desktop.clock_place, Some([0, 1000]));
        assert!(desktop.clock && desktop.clock_on_top);
        for bad in [
            "clock_size=10",
            "notify_size=999",
            "clock_place=[0, 1001]",
            "clock_place=[5]",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn verification_is_validated() {
        let check = |body: &str| {
            Config::parse(&format!(
                "[tunnel]\ninterface='wg0'\n[verification]\n{body}"
            ))
        };
        assert!(check("url='https://x.test'\nexpected_asn=1").is_ok());
        assert!(check("url='http://x.test'\nexpected_asn=1").is_err());
        assert!(check("url='https://x.test'").is_err());
        assert!(check("url='https://x.test'\nexpected_country='nl'").is_err());
        assert!(check("url='https://x.test'\nexpected_asn=1\ninterval_secs=0").is_err());
    }
}
