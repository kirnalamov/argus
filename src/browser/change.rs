//! What the extension changes in the rules for sites. Any program of the user can ask
//! in its name, so a change that opens anything takes the user's word in the window of
//! Argus, which runs with administrator rights; one that only closes more does not.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use super::NewSite;
use crate::config::{SiteRule, rule_for};

/// A new rule, another one in place of an old one, or a deletion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteChange {
    /// The domain of the rule that is edited or deleted, `None` for a new rule.
    pub old: Option<String>,
    /// The rule there is to be, `None` to delete the old one.
    pub new: Option<NewSite>,
}

/// What a [`SiteChange`] would do to the rules there are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub before: Option<SiteRule>,
    pub after: Option<SiteRule>,
    /// Every rule afterwards.
    pub sites: Vec<SiteRule>,
    /// Some address would open at an exit at which it stays closed now.
    pub widens: bool,
}

impl Plan {
    /// The site it is about: for a rule that moves to another domain, the old one.
    pub fn domain(&self) -> &str {
        let rule = self.before.as_ref().or(self.after.as_ref());
        rule.map_or("", |rule| &rule.domain)
    }
}

impl SiteChange {
    /// `country` is what Argus itself knows of an address. It counts more than what the
    /// request says, and only it can show that an address lies in an allowed country.
    pub fn plan(
        &self,
        sites: &[SiteRule],
        country: impl Fn(IpAddr) -> Option<String>,
    ) -> Result<Plan, String> {
        let mut after = self.new.as_ref().map(NewSite::to_rule).transpose()?;
        let find = |domain: &str| sites.iter().position(|rule| rule.domain == domain);
        let place = match (&self.old, &after) {
            (Some(old), _) => {
                Some(find(old).ok_or_else(|| tf!("there is no rule for {} anymore", old))?)
            }
            (None, Some(new)) => find(&new.domain),
            (None, None) => None,
        };
        let before = place.map(|place| sites[place].clone());
        if let Some(after) = &mut after {
            if find(&after.domain).is_some_and(|other| Some(other) != place) {
                return Err(tf!("there is already a rule for {}", after.domain));
            }
            let known = before.as_ref().map_or(&[][..], |rule| &rule.allowed_ips);
            for saved in &mut after.allowed_ips {
                let old = known.iter().find(|old| old.ip == saved.ip);
                if let Some(old) = old {
                    saved.name.clone_from(&old.name);
                }
                saved.country = country(saved.ip)
                    .or_else(|| old.and_then(|old| old.country.clone()))
                    .or_else(|| saved.country.take());
            }
        }
        let mut all = sites.to_vec();
        match (place, &after) {
            (Some(place), Some(rule)) => all[place] = rule.clone(),
            (Some(place), None) => drop(all.remove(place)),
            (None, Some(rule)) => all.push(rule.clone()),
            (None, None) => {}
        }
        Ok(Plan {
            widens: widens(sites, &all, &country),
            before,
            after,
            sites: all,
        })
    }
}

/// Whether any host could open at an exit at which it is closed now. Between the domains
/// that rules name, all hosts are alike: it is enough to look at each domain and at one
/// name below it that no rule mentions.
fn widens(
    before: &[SiteRule],
    after: &[SiteRule],
    country: &impl Fn(IpAddr) -> Option<String>,
) -> bool {
    before.iter().chain(after).any(|rule| {
        let below = format!("*.{}", rule.domain);
        [rule.domain.as_str(), &below]
            .into_iter()
            .any(|host| opens_more(rule_for(before, host), rule_for(after, host), country))
    })
}

fn opens_more(
    before: Option<&SiteRule>,
    after: Option<&SiteRule>,
    country: &impl Fn(IpAddr) -> Option<String>,
) -> bool {
    let Some(before) = before else {
        // Open at every exit already.
        return false;
    };
    let Some(after) = after else {
        return true;
    };
    let new_exit = |ip| !before.allows(ip, None) && !before.allows(ip, country(ip).as_deref());
    let mut countries = after.allowed_countries.iter();
    after.allowed_ips.iter().any(|saved| new_exit(saved.ip))
        || countries.any(|country| !before.allows_country(country))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser::Exit;
    use crate::config::SavedIp;

    const HERE: &str = "203.0.113.7";
    const THERE: &str = "198.51.100.24";

    fn rule(domain: &str, subdomains: bool, exits: &[&str]) -> SiteRule {
        let saved = |ip: &&str| SavedIp {
            ip: ip.parse().unwrap(),
            name: String::new(),
            country: None,
        };
        SiteRule::new(domain.into(), subdomains, exits.iter().map(saved).collect())
    }

    fn sites() -> Vec<SiteRule> {
        vec![
            rule("github.com", true, &[HERE]),
            rule("app.slack.com", false, &[HERE, THERE]),
        ]
    }

    fn new(domain: &str, subdomains: bool, exits: &[&str]) -> Option<NewSite> {
        let exit = |ip: &&str| Exit {
            ip: ip.parse().unwrap(),
            country: None,
            seen: None,
            app: false,
        };
        Some(NewSite {
            domain: domain.into(),
            subdomains,
            exits: exits.iter().map(exit).collect(),
            countries: Vec::new(),
        })
    }

    fn plan(old: Option<&str>, new: Option<NewSite>) -> Result<Plan, String> {
        let old = old.map(Into::into);
        SiteChange { old, new }.plan(&sites(), |_| None)
    }

    #[test]
    fn a_change_that_only_closes_more_needs_no_confirmation() {
        for (old, new) in [
            (None, new("figma.com", true, &[THERE])),
            // One of two exits less.
            (Some("app.slack.com"), new("app.slack.com", false, &[HERE])),
            // Now also for the names below it.
            (Some("app.slack.com"), new("app.slack.com", true, &[HERE])),
            // Below a rule that allows the same.
            (None, new("gist.github.com", false, &[HERE])),
            // Nothing changes at all.
            (Some("github.com"), new("github.com", true, &[HERE])),
        ] {
            let plan = plan(old, new.clone()).unwrap();
            assert!(!plan.widens, "{old:?} {new:?}");
        }
    }

    #[test]
    fn a_change_that_opens_anything_needs_confirmation() {
        for (old, new) in [
            // Deleted: open at any exit.
            (Some("github.com"), None),
            // Another exit, also instead of the old one.
            (Some("github.com"), new("github.com", true, &[HERE, THERE])),
            (Some("github.com"), new("github.com", true, &[THERE])),
            // The same as a new rule for a domain that has one.
            (None, new("github.com", true, &[THERE])),
            // Its subdomains left out.
            (Some("github.com"), new("github.com", false, &[HERE])),
            // Below a rule that does not allow this exit.
            (None, new("gist.github.com", true, &[THERE])),
            // Moved to another site.
            (Some("github.com"), new("gitlab.com", true, &[HERE])),
        ] {
            let plan = plan(old, new.clone()).unwrap();
            assert!(plan.widens, "{old:?} {new:?}");
        }
    }

    #[test]
    fn deleting_the_narrower_of_two_rules_opens_only_what_the_wider_allows() {
        let wide = rule("slack.com", true, &[HERE]);
        let delete = SiteChange {
            old: Some("app.slack.com".into()),
            new: None,
        };
        let same = [wide.clone(), rule("app.slack.com", true, &[HERE])];
        assert!(!delete.plan(&same, |_| None).unwrap().widens);
        let other = [wide, rule("app.slack.com", true, &[THERE])];
        assert!(delete.plan(&other, |_| None).unwrap().widens);
    }

    #[test]
    fn a_country_is_wider_than_an_address_in_it() {
        let site = |exits: &[&str], countries: &[&str]| NewSite {
            countries: countries.iter().map(|&c| c.into()).collect(),
            ..new("github.com", true, exits).unwrap()
        };
        // Argus knows where HERE is. Nothing is known about THERE.
        let country = |ip: IpAddr| (ip.to_string() == HERE).then(|| "NL".to_owned());
        let widens = |before: NewSite, after: NewSite| {
            let change = SiteChange {
                old: Some("github.com".into()),
                new: Some(after),
            };
            let sites = [before.to_rule().unwrap()];
            change.plan(&sites, country).unwrap().widens
        };
        assert!(widens(site(&[HERE], &[]), site(&[], &["NL"])));
        assert!(widens(site(&[HERE], &[]), site(&[HERE], &["NL"])));
        assert!(widens(site(&[], &["NL"]), site(&[], &["NL", "DE"])));
        assert!(!widens(site(&[], &["NL", "DE"]), site(&[], &["NL"])));
        assert!(!widens(site(&[], &["NL"]), site(&[HERE], &[])));
        assert!(!widens(site(&[HERE], &["NL"]), site(&[HERE], &[])));
        // In another country than the allowed one, or nobody knows where.
        assert!(widens(site(&[], &["DE"]), site(&[HERE], &[])));
        assert!(widens(site(&[], &["NL"]), site(&[THERE], &[])));
        // Whatever the request says about it.
        let mut claims = site(&[THERE], &[]);
        claims.exits[0].country = Some("NL".into());
        assert!(widens(site(&[], &["NL"]), claims));
    }

    #[test]
    fn a_rule_keeps_its_place_and_the_names_of_its_exits() {
        let mut sites = sites();
        sites[0].allowed_ips[0].name = "Home".into();
        let change = SiteChange {
            old: Some("github.com".into()),
            new: new("github.com", true, &[THERE, HERE]),
        };
        let country = |ip: IpAddr| (ip.to_string() == THERE).then(|| "DE".to_owned());
        let plan = change.plan(&sites, country).unwrap();
        let domains: Vec<_> = plan.sites.iter().map(|rule| &rule.domain).collect();
        assert_eq!(domains, ["github.com", "app.slack.com"]);
        let exits = &plan.sites[0].allowed_ips;
        assert_eq!(exits[0].country.as_deref(), Some("DE"));
        assert_eq!(exits[1].name, "Home");
        assert_eq!(plan.domain(), "github.com");
    }

    #[test]
    fn a_change_of_a_rule_that_is_gone_or_in_the_way_is_refused() {
        assert!(plan(Some("figma.com"), None).is_err());
        assert!(plan(Some("figma.com"), new("figma.com", true, &[HERE])).is_err());
        assert!(plan(Some("github.com"), new("app.slack.com", true, &[HERE])).is_err());
        assert!(plan(Some("github.com"), new("github.com", true, &[])).is_err());
    }
}
