//! Finds out where traffic leaves the tunnel or proxy, and which time zone and
//! region match that place.
//!
//! No machine can know its own public address, so this has to ask an IP echo
//! service *through* the secure path. Turning the address into a location is done
//! offline if a GeoLite2 or DB-IP database is available.

mod bound;
mod names;
mod places;
pub mod proxy;
mod tables;

use std::borrow::Cow;
use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::Value;
use tzf_rs::EmbeddedFinder;
use ureq::{Agent, Proxy, ProxyProtocol};

use crate::backend::SecurePath;
use crate::config::GeoSyncConfig;
use crate::lang;
use proxy::{ProxyEndpoint, ProxyScheme};

/// For one service.
const TIMEOUT: Duration = Duration::from_secs(7);
/// No further service is asked after this time.
const ENOUGH: Duration = Duration::from_secs(10);
/// Echo replies are a few hundred bytes; anything bigger is not one.
const MAX_REPLY: u64 = 16 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum GeoError {
    #[error("{}", tf!("no service for finding the IP answered through the tunnel: {}", .0))]
    NoAnswer(String),
    #[error("{}", tf!("the country of the address {} is unknown", .0))]
    UnknownCountry(IpAddr),
    #[error("{}", tf!("could not open the address database: {}", .0))]
    Database(String),
}

/// Where traffic leaves the secure path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitLocation {
    pub ip: IpAddr,
    /// ISO 3166-1 alpha-2 code.
    pub country: String,
    /// IANA name. `None` if only the country is known and it spans several zones,
    /// because a guess would often be wrong.
    pub timezone: Option<String>,
}

impl ExitLocation {
    /// The Windows name of the time zone.
    pub fn windows_zone(&self) -> Option<&'static str> {
        windows_zone(self.timezone.as_deref()?)
    }

    /// The Windows GeoID of the country.
    pub fn geo_id(&self) -> Option<i32> {
        geo_id(&self.country)
    }
}

/// The Windows name of an IANA time zone.
pub fn windows_zone(timezone: &str) -> Option<&'static str> {
    find(tables::WINDOWS_ZONES, timezone)
}

/// The Windows GeoID of a country.
pub fn geo_id(country: &str) -> Option<i32> {
    find(tables::GEO_IDS, country)
}

/// The country with this Windows GeoID.
pub fn country_of_geo_id(geo_id: i32) -> Option<&'static str> {
    let mut countries = tables::GEO_IDS.iter();
    countries
        .find(|(_, id)| *id == geo_id)
        .map(|(code, _)| *code)
}

/// The city a time zone is named after.
pub fn city_name(timezone: &str) -> Option<&'static str> {
    let city = find(places::CITIES, timezone);
    city.filter(|city| *city != "Unknown City").map(lang::text)
}

/// One time zone for every clock that is in use in a country.
pub fn zones_of(country: &str) -> Vec<&'static str> {
    match find(places::SEVERAL_ZONES, country) {
        Some(zones) => zones.to_vec(),
        None => find(tables::COUNTRY_ZONES, country).into_iter().collect(),
    }
}

/// The time zone of `country` that Windows calls `windows_name`, or any other one.
pub fn zone_named(windows_name: &str, country: Option<&str>) -> Option<&'static str> {
    let fits = |zone: &&str| windows_zone(zone) == Some(windows_name);
    let own = country.map(zones_of).unwrap_or_default();
    own.into_iter().find(fits).or_else(|| {
        let mut zones = tables::WINDOWS_ZONES.iter().map(|(zone, _)| *zone);
        zones.find(fits)
    })
}

/// The quickest answer during a check, in milliseconds.
#[derive(Debug, Clone)]
struct Latency(Arc<AtomicU32>);

impl Latency {
    const NONE: u32 = u32::MAX;

    fn new() -> Self {
        Self(Arc::new(AtomicU32::new(Self::NONE)))
    }

    fn reset(&self) {
        self.0.store(Self::NONE, Ordering::Relaxed);
    }

    fn record(&self, time: Duration) {
        let time = u32::try_from(time.as_millis()).unwrap_or(Self::NONE);
        self.0.fetch_min(time.max(1), Ordering::Relaxed);
    }

    fn get(&self) -> Option<u32> {
        Some(self.0.load(Ordering::Relaxed)).filter(|time| *time != Self::NONE)
    }
}

/// The text for the tray menu.
impl fmt::Display for ExitLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let timezone = self.timezone.as_deref().unwrap_or(t!("time zone unknown"));
        write!(f, "{} · {} · {timezone}", self.country, self.ip)
    }
}

/// The tables are sorted by key.
fn find<T: Copy>(table: &[(&str, T)], key: &str) -> Option<T> {
    let index = table.binary_search_by_key(&key, |(k, _)| k).ok()?;
    Some(table[index].1)
}

pub struct ExitLocator {
    database: Option<Database>,
    echo_urls: Vec<String>,
    /// The last exit with a known time zone, to ask for that only once.
    last: Mutex<Option<ExitLocation>>,
    latency: Latency,
}

impl ExitLocator {
    pub fn new(config: &GeoSyncConfig) -> Result<Self, GeoError> {
        Ok(Self {
            database: Database::open(config.database.as_ref())?,
            echo_urls: config.ip_echo.clone(),
            last: Mutex::default(),
            latency: Latency::new(),
        })
    }

    /// Asks the echo services in turn until the country and the time zone are known.
    /// The first one only knows the country, which is enough for most. Every request
    /// either goes through `path` or fails.
    pub fn locate(&self, path: &SecurePath) -> Result<ExitLocation, GeoError> {
        self.latency.reset();
        let agent = agent(path, self.latency.clone());
        let start = Instant::now();
        let mut best: Option<ExitLocation> = None;
        let mut unknown = None;
        let mut errors = Vec::new();
        for url in &self.echo_urls {
            if start.elapsed() > ENOUGH {
                break;
            }
            let found = match ask(&agent, url) {
                Ok(echo) => self.resolve(&echo),
                Err(error) => {
                    errors.push(format!("{url}: {error}"));
                    continue;
                }
            };
            let found = match found {
                Ok(found) => found,
                Err(error) => {
                    unknown = Some(error);
                    continue;
                }
            };
            let exit = best.get_or_insert_with(|| found.clone());
            // Services can disagree. The zone of another country would be wrong.
            if exit.country == found.country {
                exit.timezone = found.timezone.or_else(|| self.remembered_zone(exit));
            }
            if exit.timezone.is_some() {
                *self.last.lock().unwrap_or_else(PoisonError::into_inner) = Some(exit.clone());
                break;
            }
        }
        best.ok_or_else(|| unknown.unwrap_or_else(|| GeoError::NoAnswer(errors.join("; "))))
    }

    /// How long the exit took to answer last time, in milliseconds. Unknown for a
    /// proxy, which answers on this machine.
    pub fn latency(&self) -> Option<u32> {
        self.latency.get()
    }

    fn remembered_zone(&self, exit: &ExitLocation) -> Option<String> {
        let last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        let last = last.as_ref()?;
        let same = last.ip == exit.ip && last.country == exit.country;
        same.then(|| last.timezone.clone()).flatten()
    }

    /// The country of any address, if a database is available.
    pub fn country(&self, ip: IpAddr) -> Option<String> {
        let record = self.database.as_ref()?.lookup(ip).ok()?;
        let country = record.country.iso_code?;
        find(tables::GEO_IDS, &country).map(|_| country)
    }

    fn resolve(&self, echo: &Echo) -> Result<ExitLocation, GeoError> {
        let record = match &self.database {
            Some(database) => database.lookup(echo.ip)?,
            None => Record::default(),
        };
        let country = [record.country.iso_code.as_ref(), echo.country.as_ref()]
            .into_iter()
            .flatten()
            // Drops placeholders such as Cloudflare's "XX" and "T1" (Tor).
            .find(|code| find(tables::GEO_IDS, code).is_some())
            .ok_or(GeoError::UnknownCountry(echo.ip))?;
        let reported = echo.timezone.clone();
        let timezone = record
            .location
            .timezone()
            .or(reported.filter(|_| echo.country.as_ref() == Some(country)))
            .or_else(|| find(tables::COUNTRY_ZONES, country).map(str::to_owned));
        Ok(ExitLocation {
            ip: echo.ip,
            country: country.clone(),
            timezone,
        })
    }
}

/// The parts of a GeoLite2 or DB-IP record that matter here. Country-only
/// databases simply lack `location`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Record {
    country: RecordCountry,
    location: RecordLocation,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RecordCountry {
    iso_code: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RecordLocation {
    latitude: Option<f64>,
    longitude: Option<f64>,
    /// GeoLite2 City only.
    time_zone: Option<String>,
}

impl RecordLocation {
    fn timezone(&self) -> Option<String> {
        static FINDER: LazyLock<EmbeddedFinder> = LazyLock::new(EmbeddedFinder::new);

        if self.time_zone.is_some() {
            return self.time_zone.clone();
        }
        let name = FINDER.get_tz_name(self.longitude?, self.latitude?);
        // Open sea yields "Etc/GMT+3" and the like, which nobody's clock uses.
        (!name.is_empty() && !name.starts_with("Etc/")).then(|| name.to_owned())
    }
}

struct Database(maxminddb::Reader<Cow<'static, [u8]>>);

impl Database {
    /// A configured file takes precedence over one compiled in.
    fn open(path: Option<&PathBuf>) -> Result<Option<Self>, GeoError> {
        #[cfg(feature = "embed-geo-db")]
        let embedded: Option<&'static [u8]> = Some(include_bytes!(env!("ARGUS_GEO_DB")));
        #[cfg(not(feature = "embed-geo-db"))]
        let embedded: Option<&'static [u8]> = None;

        let data: Cow<'static, [u8]> = match (path, embedded) {
            (Some(path), _) => std::fs::read(path)
                .map_err(|e| GeoError::Database(format!("{}: {e}", path.display())))?
                .into(),
            (None, Some(embedded)) => embedded.into(),
            (None, None) => return Ok(None),
        };
        maxminddb::Reader::from_source(data)
            .map(|reader| Some(Self(reader)))
            .map_err(|e| GeoError::Database(e.to_string()))
    }

    /// An address missing from the database yields an empty record.
    fn lookup(&self, ip: IpAddr) -> Result<Record, GeoError> {
        self.0
            .lookup(ip)
            .and_then(|result| result.decode::<Record>())
            .map(Option::unwrap_or_default)
            .map_err(|e| GeoError::Database(e.to_string()))
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Echo {
    ip: IpAddr,
    country: Option<String>,
    timezone: Option<String>,
}

impl Echo {
    /// Understands a bare address, the `key=value` lines of Cloudflare's
    /// `/cdn-cgi/trace`, and the JSON of common services.
    fn parse(text: &str) -> Option<Self> {
        let reply = parse_reply(text);
        let ip = reply.get("ip").and_then(Value::as_str);
        let ip: IpAddr = ip.unwrap_or(text.trim()).parse().ok()?;
        is_public(ip).then(|| Self {
            ip,
            country: country_of(&reply).map(str::to_uppercase),
            timezone: timezone_of(&reply).map(str::to_owned),
        })
    }
}

/// Reads JSON, or the `key=value` lines of Cloudflare's `/cdn-cgi/trace`.
pub(crate) fn parse_reply(reply: &str) -> Value {
    serde_json::from_str(reply).unwrap_or_else(|_| {
        reply
            .lines()
            .filter_map(|line| line.split_once('='))
            .map(|(key, value)| (key.trim().to_owned(), Value::from(value.trim())))
            .collect::<serde_json::Map<_, _>>()
            .into()
    })
}

/// The field names that common services use. `country` can also hold a full name,
/// so only two letters count.
pub(crate) fn country_of(reply: &Value) -> Option<&str> {
    [
        "country_code",
        "country_iso",
        "countryCode",
        "country",
        "loc",
    ]
    .iter()
    .filter_map(|key| reply.get(key)?.as_str())
    .find(|value| value.len() == 2 && value.bytes().all(|b| b.is_ascii_alphabetic()))
}

/// Only names that Windows has a time zone for.
fn timezone_of(reply: &Value) -> Option<&str> {
    let zone = reply.get("timezone").or_else(|| reply.get("time_zone"))?;
    let name = zone.get("id").unwrap_or(zone).as_str()?;
    find(tables::WINDOWS_ZONES, name).map(|_| name)
}

/// A private address in the reply means something other than the internet
/// answered, such as a captive portal.
fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            let carrier_nat = a == 100 && (64..128).contains(&b);
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_documentation()
                || carrier_nat)
        }
        // Global unicast is 2000::/3.
        IpAddr::V6(ip) => ip.segments()[0] & 0xe000 == 0x2000,
    }
}

fn ask(agent: &Agent, url: &str) -> Result<Echo, String> {
    let text = get(agent, url)?;
    Echo::parse(&text).ok_or_else(|| t!("the answer has no IP address").into())
}

/// Requests `url` through `path`, or fails.
pub(crate) fn fetch(path: &SecurePath, url: &str) -> Result<String, String> {
    get(&agent(path, Latency::new()), url)
}

fn get(agent: &Agent, url: &str) -> Result<String, String> {
    agent
        .get(url)
        .call()
        .and_then(|mut reply| {
            reply
                .body_mut()
                .with_config()
                .limit(MAX_REPLY)
                .read_to_string()
        })
        .map_err(|e| e.to_string())
}

/// An HTTP client that can reach the internet only through `path`.
fn agent(path: &SecurePath, latency: Latency) -> Agent {
    let config = Agent::config_builder()
        .timeout_global(Some(TIMEOUT))
        .max_redirects(0)
        // A reused connection could outlive a switch to another exit server.
        .max_idle_connections(0);
    match path {
        // `None` overrides any proxy set in the environment.
        SecurePath::Tunnel(tunnel) => {
            bound::agent(config.proxy(None).build(), tunnel.clone(), latency)
        }
        SecurePath::Proxy(proxy) => config
            .proxy(Some(client_proxy(proxy.endpoint)))
            .build()
            .into(),
    }
}

fn client_proxy(endpoint: ProxyEndpoint) -> Proxy {
    let protocol = match endpoint.scheme {
        ProxyScheme::Http => ProxyProtocol::Http,
        ProxyScheme::Socks5 => ProxyProtocol::Socks5h,
    };
    let host = match endpoint.address.ip() {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("[{ip}]"),
    };
    Proxy::builder(protocol)
        .host(&host)
        .port(endpoint.address.port())
        // Names go to the proxy; resolving them here would leak a DNS lookup.
        .resolve_target(false)
        .build()
        .expect("an IP address and port form a valid proxy address")
}

/// Every country that Windows knows as a region.
pub fn countries() -> impl Iterator<Item = &'static str> {
    tables::GEO_IDS.iter().map(|(code, _)| *code)
}

/// The name of a country in the language of the dashboard, or else its code.
pub fn country_name(code: &str) -> String {
    let name = find(names::NAMES, code).map(lang::text);
    name.unwrap_or(code).to_owned()
}

#[cfg(test)]
mod tests;
