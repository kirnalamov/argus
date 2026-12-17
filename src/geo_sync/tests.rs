use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;

use super::*;
use crate::backend::LocalProxy;

/// Builds a database that returns the same record for every IPv4 address: a
/// search tree with one node, whose branches both point to the record.
fn database(country: &str, location: &[(&'static str, Value)]) -> Vec<u8> {
    let mut bytes = Vec::new();
    // Records are 24 bits: node count, plus the 16-byte separator, plus offset 0.
    bytes.extend([0, 0, 17, 0, 0, 17]);
    bytes.extend([0; 16]);
    Value::Map(vec![
        ("country", Value::Map(vec![("iso_code", text(country))])),
        ("location", Value::Map(location.to_vec())),
    ])
    .encode(&mut bytes);
    bytes.extend(b"\xAB\xCD\xEFMaxMind.com");
    Value::Map(vec![
        ("binary_format_major_version", Value::U16(2)),
        ("binary_format_minor_version", Value::U16(0)),
        ("build_epoch", Value::U64(1)),
        ("database_type", text("Test")),
        ("description", Value::Map(vec![])),
        ("ip_version", Value::U16(4)),
        ("languages", Value::Array),
        ("node_count", Value::U32(1)),
        ("record_size", Value::U16(24)),
    ])
    .encode(&mut bytes);
    bytes
}

#[derive(Clone)]
enum Value {
    Text(String),
    Double(f64),
    U16(u16),
    U32(u32),
    U64(u64),
    Map(Vec<(&'static str, Value)>),
    Array,
}

fn text(value: &str) -> Value {
    Value::Text(value.into())
}

impl Value {
    fn encode(&self, out: &mut Vec<u8>) {
        // The control byte holds the type in the top 3 bits and the size below.
        // Types above 7 are written as 0, with the type minus 7 in the next byte.
        match self {
            Self::Text(value) => {
                assert!(value.len() < 29);
                out.push(2 << 5 | value.len() as u8);
                out.extend(value.as_bytes());
            }
            Self::Double(value) => {
                out.push(3 << 5 | 8);
                out.extend(value.to_be_bytes());
            }
            Self::U16(value) => {
                out.push(5 << 5 | 2);
                out.extend(value.to_be_bytes());
            }
            Self::U32(value) => {
                out.push(6 << 5 | 4);
                out.extend(value.to_be_bytes());
            }
            Self::U64(value) => {
                out.extend([8, 9 - 7]);
                out.extend(value.to_be_bytes());
            }
            Self::Map(entries) => {
                out.push(7 << 5 | entries.len() as u8);
                for (key, value) in entries {
                    text(key).encode(out);
                    value.encode(out);
                }
            }
            Self::Array => out.extend([0, 11 - 7]),
        }
    }
}

fn locator(database: Option<Vec<u8>>, echo_urls: Vec<String>) -> ExitLocator {
    let database = database.map(|bytes| {
        let source: Cow<'static, [u8]> = bytes.into();
        Database(maxminddb::Reader::from_source(source).unwrap())
    });
    ExitLocator {
        database,
        echo_urls,
        last: Mutex::default(),
        latency: Latency::new(),
    }
}

fn resolve(database: Option<Vec<u8>>, reply: &str) -> Result<ExitLocation, GeoError> {
    locator(database, vec![]).resolve(&Echo::parse(reply).unwrap())
}

#[test]
fn tables_are_sorted_and_consistent() {
    assert!(places::CITIES.is_sorted_by(|a, b| a.0 < b.0));
    assert!(places::SEVERAL_ZONES.is_sorted_by(|a, b| a.0 < b.0));
    for (country, _) in tables::GEO_IDS {
        let zones = zones_of(country);
        // Two uninhabited islands, and Kosovo, which IANA has no zone for.
        assert!(
            !zones.is_empty() || ["BV", "HM", "XK"].contains(country),
            "{country}"
        );
        assert!(zones.iter().all(|zone| windows_zone(zone).is_some()));
    }
    assert_eq!(city_name("Europe/Amsterdam"), Some("Amsterdam"));
    assert_eq!(
        zone_named("Russian Standard Time", Some("RU")),
        Some("Europe/Moscow")
    );
    assert_eq!(country_of_geo_id(203), Some("RU"));
    assert!(tables::WINDOWS_ZONES.is_sorted_by(|a, b| a.0 < b.0));
    assert!(tables::GEO_IDS.is_sorted_by(|a, b| a.0 < b.0));
    let codes = |index: usize| (tables::GEO_IDS[index].0, names::NAMES[index].0);
    assert_eq!(tables::GEO_IDS.len(), names::NAMES.len());
    assert!((0..names::NAMES.len()).map(codes).all(|(a, b)| a == b));
    assert_eq!(country_name("NL"), "Netherlands");
    assert_eq!(country_name("??"), "??");
    assert!(tables::COUNTRY_ZONES.is_sorted_by(|a, b| a.0 < b.0));
    for (country, zone) in tables::COUNTRY_ZONES {
        assert!(find(tables::GEO_IDS, country).is_some(), "{country}");
        assert!(find(tables::WINDOWS_ZONES, zone).is_some(), "{zone}");
    }
}

#[test]
fn every_zone_the_finder_can_return_has_a_windows_name() {
    let finder = EmbeddedFinder::new();
    let missing: Vec<_> = finder
        .timezonenames()
        .into_iter()
        .filter(|zone| find(tables::WINDOWS_ZONES, zone).is_none())
        .collect();
    // A research station with two hours of daylight saving, unlike any other.
    assert_eq!(missing, ["Antarctica/Troll"]);
}

#[test]
fn echo_replies() {
    let trace = "fl=1\nh=1.1.1.1\nip=9.9.9.9\nts=1.2\nloc=CH\ntls=TLSv1.3\n";
    let echo = Echo::parse(trace).unwrap();
    assert_eq!(echo.ip.to_string(), "9.9.9.9");
    assert_eq!(echo.country.as_deref(), Some("CH"));
    assert_eq!(Echo::parse(" 2606:4700::1111\n").unwrap().country, None);
    for reply in ["<html>Log in</html>", "192.168.1.1", "ip=100.64.0.1", ""] {
        assert_eq!(Echo::parse(reply), None, "{reply}");
    }

    for reply in [
        r#"{"ip":"9.9.9.9","country":"US","loc":"34.05,-118.24","timezone":"America/Los_Angeles"}"#,
        r#"{"ip":"9.9.9.9","country":"United States","country_code":"US","timezone":{"id":"America/Los_Angeles"}}"#,
        r#"{"ip":"9.9.9.9","country_iso":"US","time_zone":"America/Los_Angeles"}"#,
    ] {
        let exit = resolve(None, reply).unwrap();
        assert_eq!(
            exit.windows_zone(),
            Some("Pacific Standard Time"),
            "{reply}"
        );
        assert_eq!(exit.geo_id(), Some(244));
    }
    let odd = r#"{"ip":"9.9.9.9","country":"US","timezone":"Mars/Olympus"}"#;
    assert_eq!(Echo::parse(odd).unwrap().timezone, None);
}

#[test]
fn location_comes_from_the_best_source() {
    let coordinates = |latitude, longitude| {
        [
            ("latitude", Value::Double(latitude)),
            ("longitude", Value::Double(longitude)),
        ]
    };

    // DB-IP has coordinates only, and beats the echo service's country.
    let chicago = database("US", &coordinates(41.88, -87.63));
    let exit = resolve(Some(chicago), "ip=9.9.9.9\nloc=DE").unwrap();
    assert_eq!(exit.timezone.as_deref(), Some("America/Chicago"));
    assert_eq!(exit.windows_zone(), Some("Central Standard Time"));
    assert_eq!(exit.geo_id(), Some(244));

    // GeoLite2 names the zone itself.
    let named = database("US", &[("time_zone", text("America/Denver"))]);
    let exit = resolve(Some(named), "9.9.9.9").unwrap();
    assert_eq!(exit.windows_zone(), Some("Mountain Standard Time"));

    // Without a database, or with a country-only one, the country may suffice.
    let exit = resolve(None, "ip=9.9.9.9\nloc=NL").unwrap();
    assert_eq!(exit.to_string(), "NL · 9.9.9.9 · Europe/Amsterdam");
    let exit = resolve(Some(database("JP", &[])), "9.9.9.9").unwrap();
    assert_eq!(exit.timezone.as_deref(), Some("Asia/Tokyo"));
    let exit = resolve(None, "ip=9.9.9.9\nloc=US").unwrap();
    assert_eq!(exit.timezone, None);

    for reply in ["9.9.9.9", "ip=9.9.9.9\nloc=T1"] {
        assert!(matches!(
            resolve(None, reply),
            Err(GeoError::UnknownCountry(_))
        ));
    }
}

fn read_head(stream: &TcpStream) -> String {
    let mut reader = BufReader::new(stream);
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") && reader.read_line(&mut head).unwrap() > 0 {}
    head
}

const TRACE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 18\r\n\r\nip=9.9.9.9\nloc=NL\n";

fn locate_through(scheme: &str, address: SocketAddr) -> Result<ExitLocation, GeoError> {
    let path = SecurePath::Proxy(LocalProxy {
        endpoint: format!("{scheme}://{address}").parse().unwrap(),
        process: PathBuf::new(),
    });
    // The name does not exist, so this works only if the proxy resolves it.
    locator(None, vec!["http://echo.invalid/trace".into()]).locate(&path)
}

#[test]
fn socks_proxy_gets_the_unresolved_name() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = server.local_addr().unwrap();
    let (sender, requested) = mpsc::channel();
    thread::spawn(move || {
        let (mut stream, _) = server.accept().unwrap();
        let mut greeting = [0; 2];
        stream.read_exact(&mut greeting).unwrap();
        stream
            .read_exact(&mut vec![0; greeting[1] as usize])
            .unwrap();
        stream.write_all(&[5, 0]).unwrap();
        // Version, command, reserved, address type 3 (name), name length.
        let mut request = [0; 5];
        stream.read_exact(&mut request).unwrap();
        assert_eq!(request[3], 3, "the name was resolved locally");
        let mut name = vec![0; request[4] as usize + 2];
        stream.read_exact(&mut name).unwrap();
        stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        read_head(&stream);
        stream.write_all(TRACE).unwrap();
        name.truncate(name.len() - 2);
        sender.send(String::from_utf8(name).unwrap()).unwrap();
    });
    let exit = locate_through("socks5", address).unwrap();
    assert_eq!(exit.country, "NL");
    assert_eq!(requested.recv().unwrap(), "echo.invalid");
}

#[test]
fn http_proxy_gets_the_unresolved_name() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = server.local_addr().unwrap();
    let (sender, requested) = mpsc::channel();
    thread::spawn(move || {
        let (mut stream, _) = server.accept().unwrap();
        let mut head = read_head(&stream);
        sender.send(head.clone()).unwrap();
        if head.starts_with("CONNECT") {
            stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
            head = read_head(&stream);
        }
        assert!(head.starts_with("GET"));
        stream.write_all(TRACE).unwrap();
    });
    let exit = locate_through("http", address).unwrap();
    assert_eq!(exit.timezone.as_deref(), Some("Europe/Amsterdam"));
    assert!(requested.recv().unwrap().contains("echo.invalid"));
}

#[test]
fn a_dead_proxy_is_an_error_and_never_bypassed() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = server.local_addr().unwrap();
    // Before the port of the proxy is free again, or the target could get it.
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    target.set_nonblocking(true).unwrap();
    drop(server);

    let path = SecurePath::Proxy(LocalProxy {
        endpoint: format!("socks5://{proxy}").parse().unwrap(),
        process: PathBuf::new(),
    });
    let url = format!("http://{}/", target.local_addr().unwrap());
    let result = locator(None, vec![url]).locate(&path);
    assert!(matches!(result, Err(GeoError::NoAnswer(_))));
    assert!(target.accept().is_err(), "connected directly");
}

#[cfg(windows)]
mod bound_to_interface {
    use super::*;
    use crate::backend::TunnelInterface;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceIndexToLuid, GetBestInterface,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;

    /// The interface that Windows would use to reach an address.
    fn interface_for(address: [u8; 4]) -> TunnelInterface {
        let (mut index, mut luid) = (0, NET_LUID_LH::default());
        unsafe {
            let address = u32::from_ne_bytes(address);
            assert_eq!(GetBestInterface(address, &raw mut index), 0);
            assert_eq!(ConvertInterfaceIndexToLuid(index, &raw mut luid), 0);
            TunnelInterface {
                name: "test".into(),
                id: luid.Value,
            }
        }
    }

    #[test]
    fn requests_work_through_the_bound_interface() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", server.local_addr().unwrap());
        thread::spawn(move || {
            let (mut stream, _) = server.accept().unwrap();
            read_head(&stream);
            stream.write_all(TRACE).unwrap();
        });
        let path = SecurePath::Tunnel(interface_for([127, 0, 0, 1]));
        let exit = locator(None, vec![url]).locate(&path).unwrap();
        assert_eq!(exit.country, "NL");
    }

    /// Answers one request after the other, and counts them.
    fn serve(
        replies: Vec<&'static str>,
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", server.local_addr().unwrap());
        let count = std::sync::Arc::<std::sync::atomic::AtomicUsize>::default();
        let counter = count.clone();
        thread::spawn(move || {
            for reply in replies {
                let (mut stream, _) = server.accept().unwrap();
                read_head(&stream);
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let length = reply.len();
                let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {length}\r\n\r\n");
                stream.write_all((head + reply).as_bytes()).unwrap();
            }
        });
        (url, count)
    }

    #[test]
    fn countries_with_several_zones_need_the_city() {
        let path = SecurePath::Tunnel(interface_for([127, 0, 0, 1]));
        let (trace, _) = serve(vec!["ip=9.9.9.9\nloc=US\n"; 2]);
        let (wrong, _) = serve(vec![
            r#"{"ip":"9.9.9.9","country":"CA","timezone":"America/Toronto"}"#,
        ]);
        let (city, asked) = serve(vec![
            r#"{"ip":"9.9.9.9","country":"US","timezone":"America/Denver"}"#,
        ]);
        let locator = locator(None, vec![trace, wrong, city]);
        for _ in 0..2 {
            let exit = locator.locate(&path).unwrap();
            assert_eq!(exit.to_string(), "US · 9.9.9.9 · America/Denver");
        }
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn a_service_without_the_country_is_not_the_last_word() {
        let path = SecurePath::Tunnel(interface_for([127, 0, 0, 1]));
        let (bare, _) = serve(vec!["9.9.9.9"; 2]);
        let (trace, _) = serve(vec!["ip=9.9.9.9\nloc=NL\n"]);
        let exit = locator(None, vec![bare.clone(), trace]).locate(&path);
        assert_eq!(exit.unwrap().country, "NL");
        let exit = locator(None, vec![bare]).locate(&path);
        assert!(matches!(exit, Err(GeoError::UnknownCountry(_))));
    }

    /// Bound to loopback, an address on the internet must be unreachable, although
    /// the normal route to it works.
    #[test]
    fn requests_never_fall_back_to_the_default_route() {
        let loopback = interface_for([127, 0, 0, 1]);
        let timeout = Duration::from_secs(2);
        let target = "1.1.1.1:443".parse().unwrap();
        assert!(bound::connect(&loopback, target, timeout).is_err());
    }

    #[test]
    fn a_vanished_interface_is_an_error() {
        let mut gone = interface_for([127, 0, 0, 1]);
        gone.id ^= 1 << 40;
        let target = "127.0.0.1:1".parse().unwrap();
        assert!(bound::connect(&gone, target, Duration::from_secs(2)).is_err());
    }
}

/// Compares every table entry with current IANA rules, one day per month for a
/// year. Run it after changing the table.
#[cfg(windows)]
#[test]
#[ignore = "depends on the time zone updates installed on this machine"]
fn zone_offsets_match_iana() {
    use std::collections::HashMap;
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::Time::{
        DYNAMIC_TIME_ZONE_INFORMATION, EnumDynamicTimeZoneInformation,
        SystemTimeToTzSpecificLocalTimeEx,
    };

    let mut windows = HashMap::new();
    let mut info = DYNAMIC_TIME_ZONE_INFORMATION::default();
    for index in 0.. {
        if unsafe { EnumDynamicTimeZoneInformation(index, &raw mut info) } != 0 {
            break;
        }
        let key = String::from_utf16_lossy(&info.TimeZoneKeyName);
        windows.insert(key.split('\0').next().unwrap().to_owned(), info);
    }

    let iana = jiff::tz::TimeZoneDatabase::bundled();
    let year: i32 = jiff::Timestamp::now().to_string()[..4].parse().unwrap();
    let mut wrong = Vec::new();
    for (name, key) in tables::WINDOWS_ZONES {
        let zone = iana.get(name).unwrap();
        for month in 1..=12 {
            let noon: jiff::Timestamp = format!("{}-{month:02}-15T12:00:00Z", year + 1)
                .parse()
                .unwrap();
            let expected = zone.to_offset(noon).seconds() / 60;

            let utc = SYSTEMTIME {
                wYear: (year + 1) as u16,
                wMonth: month,
                wDay: 15,
                wHour: 12,
                ..Default::default()
            };
            let mut local = SYSTEMTIME::default();
            let converted = unsafe {
                SystemTimeToTzSpecificLocalTimeEx(
                    &raw const windows[*key],
                    &raw const utc,
                    &raw mut local,
                )
            };
            assert_ne!(converted, 0);
            let actual = (i32::from(local.wDay) - 15) * 1440
                + (i32::from(local.wHour) - 12) * 60
                + i32::from(local.wMinute);
            if actual != expected {
                wrong.push(format!("{name}: month {month}, {actual} not {expected}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
