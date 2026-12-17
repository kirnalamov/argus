//! The connection settings while the user is still typing.

use std::path::PathBuf;

use crate::config::{
    Config, GeoSyncConfig, ProxyConfig, SecureRoute, TunnelSelector, VerificationConfig,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Tunnel,
    Proxy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Draft {
    pub mode: Mode,
    /// Argus finds the adapter by itself.
    pub auto: bool,
    pub interface: String,
    pub is_prefix: bool,
    pub system_proxy: bool,
    pub proxy_url: String,
    pub proxy_process: String,

    pub geo_sync: bool,
    pub database: String,
    ip_echo: Vec<String>,

    pub verify: bool,
    pub verify_url: String,
    pub country: String,
    pub asn: String,
    pub interval: String,
}

impl Default for Draft {
    fn default() -> Self {
        Self {
            mode: Mode::Tunnel,
            auto: true,
            interface: String::new(),
            is_prefix: false,
            system_proxy: false,
            proxy_url: "socks5://127.0.0.1:10808".into(),
            proxy_process: String::new(),
            geo_sync: true,
            database: String::new(),
            ip_echo: GeoSyncConfig::default().ip_echo,
            verify: false,
            verify_url: "https://1.1.1.1/cdn-cgi/trace".into(),
            country: String::new(),
            asn: String::new(),
            interval: "30".into(),
        }
    }
}

impl Draft {
    pub fn new(config: &Config) -> Self {
        let mut draft = Self::default();
        match &config.route {
            SecureRoute::Tunnel(selector) => {
                draft.mode = Mode::Tunnel;
                draft.auto = *selector == TunnelSelector::Auto;
                draft.is_prefix = matches!(selector, TunnelSelector::Prefix(_));
                if let TunnelSelector::Name(text) | TunnelSelector::Prefix(text) = selector {
                    draft.interface.clone_from(text);
                }
            }
            SecureRoute::Proxy(proxy) => {
                draft.mode = Mode::Proxy;
                draft.system_proxy = proxy.url.is_none();
                if let Some(url) = proxy.url {
                    draft.proxy_url = url.to_string();
                }
                draft.proxy_process = proxy.process.display().to_string();
            }
        }
        draft.geo_sync = config.geo_sync.is_some();
        if let Some(geo_sync) = &config.geo_sync {
            if let Some(database) = &geo_sync.database {
                draft.database = database.display().to_string();
            }
            draft.ip_echo.clone_from(&geo_sync.ip_echo);
        }
        draft.verify = config.verification.is_some();
        if let Some(rules) = &config.verification {
            draft.verify_url.clone_from(&rules.url);
            draft.country = rules.expected_country.clone().unwrap_or_default();
            draft.asn = rules.expected_asn.map_or(String::new(), |n| n.to_string());
            draft.interval = rules.interval_secs.to_string();
        }
        draft
    }

    /// `base` supplies everything that is not part of the draft.
    pub fn build(&self, base: Option<&Config>) -> Result<Config, String> {
        let route = match self.mode {
            Mode::Tunnel if self.auto => SecureRoute::Tunnel(TunnelSelector::Auto),
            Mode::Tunnel => {
                let name = self.interface.trim();
                if name.is_empty() {
                    return Err(t!("Choose the tunnel adapter first.").into());
                }
                SecureRoute::Tunnel(if self.is_prefix {
                    TunnelSelector::Prefix(name.into())
                } else {
                    TunnelSelector::Name(name.into())
                })
            }
            Mode::Proxy => {
                let process = self.proxy_process.trim();
                if process.is_empty() {
                    return Err(t!("Choose the program of the proxy first.").into());
                }
                let url = if self.system_proxy {
                    None
                } else {
                    let url = self.proxy_url.trim().parse();
                    Some(url.map_err(|e| tf!("Address of the proxy: {e}", e))?)
                };
                SecureRoute::Proxy(ProxyConfig {
                    url,
                    process: process.into(),
                })
            }
        };

        let mut config = match base {
            Some(base) => base.clone(),
            None => Config::with_defaults(route.clone()),
        };
        let mode_changed = matches!(config.route, SecureRoute::Tunnel(_))
            != matches!(route, SecureRoute::Tunnel(_));
        if mode_changed {
            // What is safe for a tunnel would cut off DNS for the whole computer in
            // proxy mode, and the other way round it would leak.
            let defaults = Config::with_defaults(route.clone()).policy;
            config.policy.guard_dns = defaults.guard_dns;
            config.policy.allow_loopback = defaults.allow_loopback;
        }
        config.route = route;
        config.geo_sync = self.geo_sync.then(|| GeoSyncConfig {
            database: optional(&self.database).map(PathBuf::from),
            ip_echo: self.ip_echo.clone(),
        });
        config.verification = if self.verify {
            Some(self.rules()?)
        } else {
            None
        };
        Ok(config)
    }

    fn rules(&self) -> Result<VerificationConfig, String> {
        let asn = optional(&self.asn)
            .map(|text| {
                let digits = text.trim_start_matches(['A', 'S', 'a', 's']);
                digits.parse()
            })
            .transpose()
            .map_err(|_| t!("A network number looks like this: 64500 or AS64500."))?;
        let interval_secs = self.interval.trim().parse();
        Ok(VerificationConfig {
            url: self.verify_url.trim().into(),
            expected_country: optional(&self.country).map(str::to_uppercase),
            expected_asn: asn,
            interval_secs: interval_secs
                .map_err(|_| t!("The interval must be a number of seconds."))?,
        })
    }
}

fn optional(text: &str) -> Option<&str> {
    Some(text.trim()).filter(|text| !text.is_empty())
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn parse(text: &str) -> Config {
        Config::parse(text).unwrap()
    }

    #[test]
    fn unchanged_drafts_give_the_same_configuration() {
        for text in [
            include_str!("../../config.example.toml"),
            "[tunnel]\ninterface_prefix='Proton'",
            "[tunnel]\nauto=true",
            "[proxy]\nprocess='C:\\xray.exe'\n[geo_sync]\ndatabase='C:\\a.mmdb'\nip_echo=['https://x.test']",
            "[proxy]\nurl='http://127.0.0.1:8080'\nprocess='C:\\xray.exe'\n[verification]\nurl='https://x.test'\nexpected_country='NL'\nexpected_asn=5\ninterval_secs=90",
        ] {
            let config = parse(text);
            assert_eq!(Draft::new(&config).build(Some(&config)), Ok(config));
        }
    }

    #[test]
    fn switching_the_mode_resets_mode_specific_rules_only() {
        let config = parse("[tunnel]\ninterface='wg0'\n[policy]\nlock_mode=true");
        let mut draft = Draft::new(&config);
        draft.mode = Mode::Proxy;
        assert!(draft.build(Some(&config)).is_err(), "no program chosen");
        draft.proxy_process = r"C:\xray.exe".into();
        let proxy = draft.build(Some(&config)).unwrap();
        assert!(!proxy.policy.guard_dns && !proxy.policy.allow_loopback);
        assert!(proxy.policy.lock_mode);
        let back = Draft::new(&config).build(Some(&proxy)).unwrap();
        assert!(back.policy.guard_dns && back.policy.allow_loopback);
    }

    #[test]
    fn the_tunnel_is_found_by_itself_until_one_is_chosen() {
        let mut draft = Draft::default();
        let auto = SecureRoute::Tunnel(TunnelSelector::Auto);
        assert_eq!(draft.build(None).unwrap().route, auto);
        draft.auto = false;
        assert!(draft.build(None).is_err(), "no adapter chosen");
        draft.interface = "wg0".into();
        let chosen = SecureRoute::Tunnel(TunnelSelector::Name("wg0".into()));
        assert_eq!(draft.build(None).unwrap().route, chosen);
    }

    #[test]
    fn typed_text_is_checked() {
        let mut draft = Draft {
            interface: "wg0".into(),
            verify: true,
            country: " nl ".into(),
            asn: "as64500".into(),
            ..Draft::default()
        };
        let rules = draft.build(None).unwrap().verification.unwrap();
        assert_eq!(rules.expected_country.as_deref(), Some("NL"));
        assert_eq!(rules.expected_asn, Some(64500));
        draft.asn = "Example Ltd".into();
        assert!(draft.build(None).is_err());
    }
}
