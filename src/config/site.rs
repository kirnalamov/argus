//! Rules for web sites, which the browser extension of Argus enforces: a site opens
//! only while the exit is one of those it allows.

use std::net::IpAddr;

use serde::Deserialize;

use super::{SavedIp, validate_country};

/// One `[[site]]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteRule {
    /// A host name in lower case, such as `github.com`. Names in other scripts are
    /// written the way browsers send them: `xn--...`.
    pub domain: String,
    /// Whether the rule also covers every name below `domain`.
    #[serde(default = "yes")]
    pub subdomains: bool,
    /// The exits at which the site opens. Without any, and without a country, it stays
    /// closed.
    #[serde(default)]
    pub allowed_ips: Vec<SavedIp>,
    /// Countries at whose exits the site opens too, whatever the address.
    #[serde(default)]
    pub allowed_countries: Vec<String>,
}

fn yes() -> bool {
    true
}

impl SiteRule {
    pub fn new(domain: String, subdomains: bool, allowed_ips: Vec<SavedIp>) -> Self {
        Self {
            domain,
            subdomains,
            allowed_ips,
            allowed_countries: Vec::new(),
        }
    }

    /// Whether the rule covers a host name, given in lower case.
    pub fn covers(&self, host: &str) -> bool {
        host == self.domain
            || (self.subdomains
                && host
                    .strip_suffix(self.domain.as_str())
                    .is_some_and(|rest| rest.ends_with('.')))
    }

    /// Whether the site may open at this exit. `country` is where Argus has found the
    /// exit to be; an unknown country fits none.
    pub fn allows(&self, exit: IpAddr, country: Option<&str>) -> bool {
        self.allowed_ips.iter().any(|saved| saved.ip == exit)
            || country.is_some_and(|country| self.allows_country(country))
    }

    /// Whether the site may open at every exit in a country.
    pub fn allows_country(&self, country: &str) -> bool {
        self.allowed_countries.iter().any(|c| c == country)
    }

    pub(super) fn validate(&self) -> Result<(), String> {
        validate_domain(&self.domain)?;
        for saved in &self.allowed_ips {
            if let Some(country) = &saved.country {
                validate_country(country)?;
            }
        }
        for country in &self.allowed_countries {
            validate_country(country)?;
        }
        Ok(())
    }
}

/// The rule that decides about a host: the most specific one, if several cover it.
pub fn rule_for<'a>(sites: &'a [SiteRule], host: &str) -> Option<&'a SiteRule> {
    let covering = sites.iter().filter(|rule| rule.covers(host));
    covering.max_by_key(|rule| rule.domain.len())
}

/// What a user typed or a browser sent, as a host name the way rules store it:
/// `https://App.Slack.com/client` becomes `app.slack.com`.
pub fn normalize_domain(text: &str) -> Result<String, String> {
    let text = text.trim();
    let text = text.split_once("://").map_or(text, |(_, rest)| rest);
    let host = text.split(['/', '?', '#']).next().unwrap_or_default();
    let host = host.rsplit_once('@').map_or(host, |(_, host)| host);
    let host = host.split(':').next().unwrap_or_default();
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    validate_domain(&host)?;
    Ok(host)
}

fn validate_domain(domain: &str) -> Result<(), String> {
    if domain.is_empty() {
        return Err(t!("a site needs a domain, such as github.com").into());
    }
    if !domain.is_ascii() {
        return Err(tf!(
            "“{}”: write a name in another script the way browsers do, starting with xn--",
            domain
        ));
    }
    let label_is_valid = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if domain.len() > 253 || !domain.split('.').all(label_is_valid) {
        return Err(tf!(
            "“{}” is not a domain: use lower-case Latin letters, digits, “-” and dots",
            domain
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(domain: &str, subdomains: bool) -> SiteRule {
        SiteRule::new(domain.into(), subdomains, Vec::new())
    }

    #[test]
    fn a_rule_covers_its_subdomains_only_if_asked() {
        let all = rule("slack.com", true);
        assert!(all.covers("slack.com"));
        assert!(all.covers("app.slack.com"));
        assert!(!all.covers("notslack.com"));
        assert!(!all.covers("slack.com.example"));
        let one = rule("app.slack.com", false);
        assert!(one.covers("app.slack.com"));
        assert!(!one.covers("files.app.slack.com"));
        assert!(!one.covers("slack.com"));
    }

    #[test]
    fn what_a_user_types_becomes_a_host_name() {
        assert_eq!(
            normalize_domain(" https://App.Slack.com:443/client?x=1 ").unwrap(),
            "app.slack.com"
        );
        assert_eq!(normalize_domain("user@github.com.").unwrap(), "github.com");
        assert_eq!(normalize_domain("localhost").unwrap(), "localhost");
        assert!(normalize_domain("").is_err());
        assert!(normalize_domain("пример.рф").is_err());
        assert!(normalize_domain("bad_name.com").is_err());
        assert!(normalize_domain("-x.com").is_err());
        assert!(normalize_domain("a..b").is_err());
    }

    #[test]
    fn a_site_opens_only_at_its_exits() {
        let mut site = rule("github.com", true);
        let exit: IpAddr = "203.0.113.7".parse().unwrap();
        assert!(!site.allows(exit, None));
        site.allowed_ips.push(SavedIp {
            ip: exit,
            name: String::new(),
            country: Some("NL".into()),
        });
        assert!(site.allows(exit, None));
        assert!(!site.allows("198.51.100.24".parse().unwrap(), None));
        // The country saved with an address is only there to be shown.
        assert!(!site.allows("198.51.100.24".parse().unwrap(), Some("NL")));
    }

    #[test]
    fn a_site_opens_at_any_exit_in_its_countries_once_the_country_is_known() {
        let mut site = rule("github.com", true);
        site.allowed_countries.push("NL".into());
        let exit: IpAddr = "203.0.113.7".parse().unwrap();
        assert!(site.allows(exit, Some("NL")));
        assert!(!site.allows(exit, Some("DE")));
        assert!(!site.allows(exit, None));
        assert!(site.validate().is_ok());
        site.allowed_countries.push("Germany".into());
        assert!(site.validate().is_err());
    }
}
