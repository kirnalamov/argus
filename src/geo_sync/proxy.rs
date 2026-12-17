//! Local proxy addresses, and finding the one the system is set to use.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;

use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyScheme {
    Http,
    Socks5,
}

/// A proxy on this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct ProxyEndpoint {
    pub scheme: ProxyScheme,
    pub address: SocketAddr,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProxyError {
    #[error("{}", tf!("“{}” is not the address of a proxy. Example: socks5://127.0.0.1:10808", .0))]
    Malformed(String),
    /// Traffic to another machine would cross the physical network.
    #[error("{}", tf!("the proxy “{}” is not on this computer", .0))]
    NotLocal(String),
    #[error("{}", t!("the system uses a script to configure its proxy. Enter the address of the proxy by hand"))]
    AutoConfig,
    #[error("{}", tf!("could not read the proxy settings of the system: {}", .0))]
    Settings(String),
}

impl fmt::Display for ProxyEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = match self.scheme {
            ProxyScheme::Http => "http",
            ProxyScheme::Socks5 => "socks5",
        };
        write!(f, "{scheme}://{}", self.address)
    }
}

impl FromStr for ProxyEndpoint {
    type Err = ProxyError;

    /// Without a scheme the proxy is taken to be HTTP, as in system settings.
    fn from_str(text: &str) -> Result<Self, ProxyError> {
        let malformed = || ProxyError::Malformed(text.to_owned());
        let (scheme, rest) = text.trim().split_once("://").unwrap_or(("http", text));
        let scheme = match scheme.to_ascii_lowercase().as_str() {
            "http" | "https" => ProxyScheme::Http,
            "socks" | "socks5" | "socks5h" => ProxyScheme::Socks5,
            _ => return Err(malformed()),
        };
        let rest = rest.trim().trim_end_matches('/');
        let (host, port) = rest.rsplit_once(':').ok_or_else(malformed)?;
        let port = port
            .parse()
            .ok()
            .filter(|&p| p != 0)
            .ok_or_else(malformed)?;
        let ip = if host.eq_ignore_ascii_case("localhost") {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            let bare = host.trim_start_matches('[').trim_end_matches(']');
            // A name may resolve to anything, so it does not count as local.
            bare.parse()
                .map_err(|_| ProxyError::NotLocal(rest.to_owned()))?
        };
        if !ip.is_loopback() {
            return Err(ProxyError::NotLocal(rest.to_owned()));
        }
        Ok(Self {
            scheme,
            address: SocketAddr::new(ip, port),
        })
    }
}

impl TryFrom<String> for ProxyEndpoint {
    type Error = ProxyError;

    fn try_from(text: String) -> Result<Self, ProxyError> {
        text.parse()
    }
}

/// The proxy in the current user's system settings, or `None` if there is none.
#[cfg(windows)]
pub fn system_proxy() -> Result<Option<ProxyEndpoint>, ProxyError> {
    parse_internet_settings(
        registry::dword("ProxyEnable")? == Some(1),
        registry::string("ProxyServer")?.as_deref(),
        registry::string("AutoConfigURL")?.as_deref(),
    )
}

/// The proxy in the current user's system settings, or `None` if there is none.
#[cfg(target_os = "macos")]
pub fn system_proxy() -> Result<Option<ProxyEndpoint>, ProxyError> {
    // scutil prints the proxy dictionary of SCDynamicStore.
    let output = std::process::Command::new("/usr/sbin/scutil")
        .arg("--proxy")
        .output()
        .map_err(|e| ProxyError::Settings(e.to_string()))?;
    parse_scutil(&String::from_utf8_lossy(&output.stdout))
}

/// The proxy in the current user's system settings, or `None` if there is none.
#[cfg(target_os = "linux")]
pub fn system_proxy() -> Result<Option<ProxyEndpoint>, ProxyError> {
    if let Some(proxy) = parse_environment(|name| std::env::var(name).ok())? {
        return Ok(Some(proxy));
    }
    parse_gsettings(|schema, key| {
        // Systems without GNOME have no such command, and thus no such proxy.
        let output = std::process::Command::new("gsettings")
            .args(["get", schema, key])
            .output()
            .ok()?;
        let text = String::from_utf8(output.stdout).ok()?;
        Some(text.trim().trim_matches('\'').to_owned())
    })
}

/// `ProxyServer` is either one address for everything or a list such as
/// `http=127.0.0.1:1;https=127.0.0.1:2;socks=127.0.0.1:3`.
#[cfg(any(windows, test))]
fn parse_internet_settings(
    enabled: bool,
    server: Option<&str>,
    auto_config: Option<&str>,
) -> Result<Option<ProxyEndpoint>, ProxyError> {
    // With both set, Windows prefers the script.
    if auto_config.is_some_and(|url| !url.trim().is_empty()) {
        return Err(ProxyError::AutoConfig);
    }
    let Some(server) = server.map(str::trim).filter(|s| enabled && !s.is_empty()) else {
        return Ok(None);
    };
    if !server.contains('=') {
        return server.parse().map(Some);
    }
    for wanted in ["https", "http", "socks"] {
        for entry in server.split(';') {
            if let Some((kind, address)) = entry.split_once('=')
                && kind.trim().eq_ignore_ascii_case(wanted)
            {
                if wanted == "socks" && !address.contains("://") {
                    return format!("socks5://{}", address.trim()).parse().map(Some);
                }
                return address.parse().map(Some);
            }
        }
    }
    Ok(None)
}

#[cfg(any(target_os = "macos", test))]
fn parse_scutil(text: &str) -> Result<Option<ProxyEndpoint>, ProxyError> {
    let value = |key: &str| {
        text.lines()
            .filter_map(|line| line.split_once(" : "))
            .find(|(k, _)| k.trim() == key)
            .map(|(_, v)| v.trim())
    };
    if value("ProxyAutoConfigEnable") == Some("1") {
        return Err(ProxyError::AutoConfig);
    }
    for (kind, scheme) in [("SOCKS", "socks5"), ("HTTPS", "http"), ("HTTP", "http")] {
        if value(&format!("{kind}Enable")) == Some("1")
            && let Some(host) = value(&format!("{kind}Proxy"))
            && let Some(port) = value(&format!("{kind}Port"))
        {
            return format!("{scheme}://{host}:{port}").parse().map(Some);
        }
    }
    Ok(None)
}

#[cfg(any(target_os = "linux", test))]
fn parse_environment(
    variable: impl Fn(&str) -> Option<String>,
) -> Result<Option<ProxyEndpoint>, ProxyError> {
    for name in ["ALL_PROXY", "HTTPS_PROXY", "HTTP_PROXY"] {
        let value = variable(name).or_else(|| variable(&name.to_ascii_lowercase()));
        if let Some(value) = value.filter(|v| !v.trim().is_empty()) {
            return value.parse().map(Some);
        }
    }
    Ok(None)
}

#[cfg(any(target_os = "linux", test))]
fn parse_gsettings(
    get: impl Fn(&str, &str) -> Option<String>,
) -> Result<Option<ProxyEndpoint>, ProxyError> {
    match get("org.gnome.system.proxy", "mode").as_deref() {
        Some("manual") => {}
        Some("auto") => return Err(ProxyError::AutoConfig),
        _ => return Ok(None),
    }
    for (kind, scheme) in [("socks", "socks5"), ("https", "http"), ("http", "http")] {
        let schema = format!("org.gnome.system.proxy.{kind}");
        if let Some(host) = get(&schema, "host").filter(|h| !h.is_empty())
            && let Some(port) = get(&schema, "port").filter(|p| p != "0")
        {
            return format!("{scheme}://{host}:{port}").parse().map(Some);
        }
    }
    Ok(None)
}

#[cfg(windows)]
mod registry {
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY_CURRENT_USER, REG_ROUTINE_FLAGS, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegGetValueW,
    };
    use windows_sys::core::w;

    use super::ProxyError;

    pub fn dword(name: &str) -> Result<Option<u32>, ProxyError> {
        let mut value = [0u32];
        Ok(read(name, RRF_RT_REG_DWORD, &mut value)?.map(|_| value[0]))
    }

    pub fn string(name: &str) -> Result<Option<String>, ProxyError> {
        let mut buffer = vec![0u16; 4096];
        Ok(read(name, RRF_RT_REG_SZ, &mut buffer)?.map(|bytes| {
            let text = String::from_utf16_lossy(&buffer[..bytes / 2]);
            text.trim_end_matches('\0').to_owned()
        }))
    }

    /// Returns the number of bytes read, or `None` if the value does not exist.
    fn read<T>(
        name: &str,
        kind: REG_ROUTINE_FLAGS,
        buffer: &mut [T],
    ) -> Result<Option<usize>, ProxyError> {
        let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
        let mut size = size_of_val(buffer) as u32;
        // SAFETY: NUL-terminated names, and `size` is the buffer's size in bytes.
        let status = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                w!(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"),
                name.as_ptr(),
                kind,
                null_mut(),
                buffer.as_mut_ptr().cast(),
                &raw mut size,
            )
        };
        match status {
            ERROR_SUCCESS => Ok(Some(size as usize)),
            ERROR_FILE_NOT_FOUND => Ok(None),
            code => Err(ProxyError::Settings(
                std::io::Error::from_raw_os_error(code as i32).to_string(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint(text: &str) -> ProxyEndpoint {
        text.parse().unwrap()
    }

    #[test]
    fn parses_local_addresses() {
        let proxy = endpoint("socks5://127.0.0.1:10808");
        assert_eq!(proxy.scheme, ProxyScheme::Socks5);
        assert_eq!(proxy.address.to_string(), "127.0.0.1:10808");
        assert_eq!(
            endpoint("localhost:8080"),
            endpoint("http://127.0.0.1:8080/")
        );
        assert_eq!(endpoint("[::1]:1080").address.to_string(), "[::1]:1080");
    }

    #[test]
    fn refuses_remote_and_malformed_addresses() {
        for text in [
            "socks5://10.0.0.5:1080",
            "proxy.corp:8080",
            "0.0.0.0:1080",
            "u:p@127.0.0.1:1080",
        ] {
            let error = text.parse::<ProxyEndpoint>().unwrap_err();
            assert!(matches!(error, ProxyError::NotLocal(_)), "{text}");
        }
        for text in ["", "127.0.0.1", "127.0.0.1:0", "ftp://127.0.0.1:21"] {
            let error = text.parse::<ProxyEndpoint>().unwrap_err();
            assert!(matches!(error, ProxyError::Malformed(_)), "{text}");
        }
    }

    #[test]
    fn windows_settings() {
        let parse = |server| parse_internet_settings(true, Some(server), None);
        assert_eq!(
            parse("127.0.0.1:10809").unwrap(),
            Some(endpoint("http://127.0.0.1:10809"))
        );
        assert_eq!(
            parse("socks=127.0.0.1:3;http=127.0.0.1:1;https=127.0.0.1:2").unwrap(),
            Some(endpoint("http://127.0.0.1:2"))
        );
        assert_eq!(
            parse("socks=127.0.0.1:3").unwrap(),
            Some(endpoint("socks5://127.0.0.1:3"))
        );
        // The address stays in the registry when the proxy is switched off.
        let off = parse_internet_settings(false, Some("127.0.0.1:1"), None);
        assert_eq!(off.unwrap(), None);
        let script = parse_internet_settings(false, None, Some("http://x/proxy.pac"));
        assert_eq!(script, Err(ProxyError::AutoConfig));
    }

    #[test]
    fn macos_settings() {
        let text = "<dictionary> {\n  HTTPEnable : 0\n  HTTPPort : 8080\n  \
            HTTPProxy : 127.0.0.1\n  SOCKSEnable : 1\n  SOCKSPort : 10808\n  \
            SOCKSProxy : 127.0.0.1\n}\n";
        let expected = Some(endpoint("socks5://127.0.0.1:10808"));
        assert_eq!(parse_scutil(text).unwrap(), expected);
        assert_eq!(parse_scutil("<dictionary> {\n}\n").unwrap(), None);
    }

    #[test]
    fn linux_settings() {
        let environment = |name: &str| match name {
            "all_proxy" => Some("socks5h://127.0.0.1:1080".into()),
            "HTTP_PROXY" => Some("http://127.0.0.1:8080".into()),
            _ => None,
        };
        assert_eq!(
            parse_environment(environment).unwrap(),
            Some(endpoint("socks5://127.0.0.1:1080"))
        );
        let gnome = |schema: &str, key: &str| {
            let value = match (schema, key) {
                (_, "mode") => "manual",
                ("org.gnome.system.proxy.http", "host") => "localhost",
                ("org.gnome.system.proxy.http", "port") => "8080",
                (_, "port") => "0",
                _ => "",
            };
            Some(value.to_owned())
        };
        assert_eq!(
            parse_gsettings(gnome).unwrap(),
            Some(endpoint("http://127.0.0.1:8080"))
        );
        assert_eq!(parse_gsettings(|_, _| None).unwrap(), None);
    }
}
