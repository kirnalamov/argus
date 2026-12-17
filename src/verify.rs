//! Decides whether a tunnel or proxy may be used, by looking at where it exits.

use std::time::Duration;

use serde_json::Value;

use crate::backend::SecurePath;
use crate::config::{Config, GeoSyncConfig, VerificationConfig};
use crate::geo_sync::{self, ExitLocation, ExitLocator, GeoError, country_of, parse_reply};

/// How often to look when `[verification]` does not say. Proxy clients can switch
/// servers without any sign on this machine.
const DEFAULT_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CheckError {
    /// Says nothing about the exit: the service may be down, or the network slow.
    #[error("{}", tf!("the exit could not be checked: {}", .0))]
    Unanswered(String),
    /// Nobody answers at all, so the path probably does not work.
    #[error("{}", tf!("no connection through the tunnel: {}", .0))]
    Unreachable(String),
    /// The exit is known, and it is the wrong one.
    #[error("{}", tf!("wrong exit: {}", .0))]
    Rejected(String),
}

/// Separate from [`ExitVerifier`] so that the supervisor can be tested offline.
pub trait ExitCheck: Send + Sync {
    /// Returns where the exit is, if the configuration needs to know. May take
    /// seconds.
    fn check(&self, path: &SecurePath) -> Result<Option<ExitLocation>, CheckError>;
    fn interval(&self) -> Duration;

    /// How long the exit took to answer during the last check, in milliseconds.
    fn latency(&self) -> Option<u32> {
        None
    }
}

pub struct ExitVerifier {
    locator: Option<ExitLocator>,
    rules: Option<VerificationConfig>,
}

impl ExitVerifier {
    /// `None` if the configuration asks for no check at all.
    pub fn new(config: &Config) -> Result<Option<Self>, GeoError> {
        let locator = match &config.geo_sync {
            Some(geo_sync) => Some(ExitLocator::new(geo_sync)?),
            None if config.has_exit_rules() => Some(ExitLocator::new(&GeoSyncConfig::default())?),
            None if config.verification.is_none() => return Ok(None),
            None => None,
        };
        Ok(Some(Self {
            locator,
            rules: config.verification.clone(),
        }))
    }
}

impl ExitCheck for ExitVerifier {
    fn check(&self, path: &SecurePath) -> Result<Option<ExitLocation>, CheckError> {
        let exit = match &self.locator {
            Some(locator) => Some(locator.locate(path).map_err(|error| match error {
                GeoError::NoAnswer(_) => CheckError::Unreachable(error.to_string()),
                _ => CheckError::Unanswered(error.to_string()),
            })?),
            None => None,
        };
        if let Some(rules) = &self.rules {
            let reply = geo_sync::fetch(path, &rules.url).map_err(|error| {
                // If others have answered, only this service is at fault.
                if exit.is_some() {
                    CheckError::Unanswered(error)
                } else {
                    CheckError::Unreachable(error)
                }
            })?;
            judge(rules, &reply)?;
        }
        Ok(exit)
    }

    fn interval(&self) -> Duration {
        self.rules.as_ref().map_or(DEFAULT_INTERVAL, |rules| {
            Duration::from_secs(rules.interval_secs)
        })
    }

    fn latency(&self) -> Option<u32> {
        self.locator.as_ref()?.latency()
    }
}

fn judge(rules: &VerificationConfig, reply: &str) -> Result<(), CheckError> {
    let unreadable = |what| CheckError::Unanswered(tf!("the answer lacks this: {what}", what));
    let reply = parse_reply(reply);
    if let Some(expected) = &rules.expected_country {
        let actual = country_of(&reply).ok_or_else(|| unreadable(t!("country")))?;
        if !actual.eq_ignore_ascii_case(expected) {
            return Err(CheckError::Rejected(tf!(
                "country {actual} instead of {expected}",
                actual,
                expected
            )));
        }
    }
    if let Some(expected) = rules.expected_asn {
        let actual = asn(&reply).ok_or_else(|| unreadable(t!("network (ASN)")))?;
        if actual != expected {
            return Err(CheckError::Rejected(tf!(
                "network AS{actual} instead of AS{expected}",
                actual,
                expected
            )));
        }
    }
    Ok(())
}

/// Accepts `64500`, `"64500"`, `"AS64500"` and `"AS64500 Example Ltd"`.
fn asn(reply: &Value) -> Option<u32> {
    let direct = ["asn", "as", "org"].iter().filter_map(|key| reply.get(key));
    let nested = reply.get("connection").and_then(|c| c.get("asn"));
    direct.chain(nested).find_map(|value| match value {
        Value::Number(number) => number.as_u64()?.try_into().ok(),
        Value::String(text) => {
            let first = text.split_whitespace().next()?;
            first.strip_prefix("AS").unwrap_or(first).parse().ok()
        }
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn judge_with(country: Option<&str>, asn: Option<u32>, reply: &str) -> Result<(), CheckError> {
        let rules = VerificationConfig {
            url: String::new(),
            expected_country: country.map(str::to_owned),
            expected_asn: asn,
            interval_secs: 30,
        };
        judge(&rules, reply)
    }

    #[test]
    fn common_services_are_understood() {
        for reply in [
            r#"{"ip":"9.9.9.9","country":"NL","org":"AS64500 Example Ltd"}"#,
            r#"{"country":"Netherlands","country_iso":"NL","asn":"AS64500"}"#,
            r#"{"country":"Netherlands","country_code":"NL","asn":64500}"#,
            r#"{"country_code":"NL","connection":{"asn":64500}}"#,
            r#"{"country":"Netherlands","countryCode":"NL","as":"AS64500 Example"}"#,
        ] {
            assert_eq!(
                judge_with(Some("NL"), Some(64500), reply),
                Ok(()),
                "{reply}"
            );
            for (country, asn) in [(Some("DE"), None), (None, Some(1)), (Some("NL"), Some(1))] {
                let result = judge_with(country, asn, reply);
                assert!(matches!(result, Err(CheckError::Rejected(_))), "{reply}");
            }
        }
        assert_eq!(judge_with(Some("NL"), None, "ip=9.9.9.9\nloc=NL\n"), Ok(()));
    }

    #[test]
    fn a_reply_without_the_answer_is_no_verdict() {
        for reply in ["", "<html>", "{}", "[]", r#"{"error":"rate limited"}"#] {
            for (country, asn) in [(Some("NL"), None), (None, Some(1))] {
                let result = judge_with(country, asn, reply);
                assert!(matches!(result, Err(CheckError::Unanswered(_))), "{reply}");
            }
        }
    }
}
