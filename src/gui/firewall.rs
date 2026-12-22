//! The rules of Windows Defender Firewall: what they are, and how they are read.
//! Reading needs no administrator rights. Changing them is in [`engine`].

mod access;
#[cfg(windows)]
mod com;
mod engine;
mod explain;
mod follow;
mod form;
mod groups;
mod original;
mod preset;

pub use access::*;
pub use engine::*;
pub use explain::*;
pub use follow::*;
pub use form::*;
pub use groups::*;
pub use original::*;
pub use preset::*;

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::same_image;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Direction {
    Inbound,
    Outbound,
}

/// Whom a rule is limited to, besides a program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Scope {
    Normal,
    /// The short name of a Windows service, or `*` for all of them.
    Service(String),
    /// The identifier of a Store app. The name of the rule says which one.
    Store(String),
    /// Certain user accounts.
    Users,
}

/// Everything about a rule that Argus reads. Writing compares all of it, so that a
/// rule that has changed in the meantime is never overwritten by mistake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Rule {
    /// As shown, with resource names such as `@{...}` looked up.
    pub name: String,
    /// As stored. Only this identifies the rule to Windows.
    pub raw_name: String,
    pub description: String,
    pub grouping: String,
    /// `None` if the rule is not limited to one program.
    pub program: Option<PathBuf>,
    /// The program does not exist on disk, so the rule has no effect.
    pub missing: bool,
    pub scope: Scope,
    pub direction: Direction,
    pub allow: bool,
    pub enabled: bool,
    /// IANA number. `None` means any.
    pub protocol: Option<u8>,
    pub local_ports: String,
    pub remote_ports: String,
    pub local_addresses: String,
    pub remote_addresses: String,
    /// `All`, or some of `Lan`, `Wireless` and `RemoteAccess`.
    pub interface_types: String,
    pub icmp: String,
    pub edge_traversal: bool,
    /// Bit set of [`Profile::bit`].
    pub profiles: i32,
    /// Delivered by group policy, which overrides anything done here.
    pub policy: bool,
}

pub const DOMAIN: i32 = 1;
pub const PRIVATE: i32 = 2;
pub const PUBLIC: i32 = 4;
pub const ALL_PROFILES: i32 = 7;

impl Default for Rule {
    fn default() -> Self {
        Self {
            name: String::new(),
            raw_name: String::new(),
            description: String::new(),
            grouping: String::new(),
            program: None,
            missing: false,
            scope: Scope::Normal,
            direction: Direction::Outbound,
            allow: true,
            enabled: true,
            protocol: None,
            local_ports: "*".into(),
            remote_ports: "*".into(),
            local_addresses: "*".into(),
            remote_addresses: "*".into(),
            interface_types: "All".into(),
            icmp: String::new(),
            edge_traversal: false,
            profiles: ALL_PROFILES,
            policy: false,
        }
    }
}

/// The network categories of Windows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub bit: i32,
    pub active: bool,
    pub enabled: bool,
    pub inbound_allowed: bool,
    pub outbound_allowed: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Firewall {
    pub profiles: Vec<Profile>,
    pub rules: Vec<Rule>,
}

/// What Windows Defender Firewall does with connections that a program opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outbound {
    Allowed,
    /// Only to some ports or addresses.
    Limited,
    /// Nothing allows it, and that is required here.
    NoRule,
    /// A rule blocks it, at least partly.
    Blocked,
}

impl Rule {
    /// Applies only to a certain Windows service, Store app or user account.
    pub fn is_special(&self) -> bool {
        self.scope != Scope::Normal
    }

    /// The ports on the other computer for outbound rules, on this one for inbound
    /// ones. `*` means any.
    pub fn ports(&self) -> &str {
        match self.direction {
            Direction::Outbound => &self.remote_ports,
            Direction::Inbound => &self.local_ports,
        }
    }

    /// Covers every kind of network adapter.
    pub fn all_adapters(&self) -> bool {
        matches!(&self.interface_types[..], "All" | "*" | "")
    }

    /// Whether this is the same rule as `other`, as far as is known. What is only
    /// worked out from the disk is left aside.
    pub fn is_same(&self, other: &Rule) -> bool {
        let same = |rule: &Rule| Rule {
            missing: false,
            ..rule.clone()
        };
        same(self) == same(other)
    }

    /// Whether a rule for one program stops every TCP port, on every adapter.
    fn blocks_everywhere(&self) -> bool {
        matches!(self.protocol, None | Some(6)) && self.ports() == "*" && self.all_adapters()
    }

    /// Whether the rule covers TCP connections to any port and address. `local` is
    /// the address that they come from.
    fn is_unlimited(&self, local: Option<IpAddr>) -> bool {
        matches!(self.protocol, None | Some(6))
            && self.ports() == "*"
            && self.all_adapters()
            && covers(&self.local_addresses, local)
            && self.remote_addresses == "*"
    }
}

/// Whether a list like `10.0.0.0/255.0.0.0,192.0.2.1-192.0.2.9` contains an address.
fn covers(list: &str, address: Option<IpAddr>) -> bool {
    let number = |text: &str| match text.trim().parse().ok()? {
        IpAddr::V4(ip) => Some(u32::from(ip)),
        IpAddr::V6(_) => None,
    };
    let Some(IpAddr::V4(address)) = address else {
        return list == "*";
    };
    let address = u32::from(address);
    list.split(',').any(|part| {
        let within = if let Some((network, mask)) = part.split_once('/') {
            let mask = number(mask).or_else(|| {
                let bits: u32 = mask.trim().parse().ok().filter(|bits| *bits <= 32)?;
                Some(u32::MAX.checked_shl(32 - bits).unwrap_or(0))
            });
            number(network)
                .zip(mask)
                .map(|(network, mask)| address & mask == network & mask)
        } else if let Some((first, last)) = part.split_once('-') {
            let range = number(first).zip(number(last));
            range.map(|(first, last)| (first..=last).contains(&address))
        } else {
            number(part).map(|single| single == address)
        };
        part.trim() == "*" || within == Some(true)
    })
}

impl Firewall {
    /// The set of rules that holds a program back, whoever has made it.
    pub fn preset_of(&self, program: &Path) -> Option<Preset> {
        if let Some((preset, _)) = detect(argus_rules(&self.rules, program)) {
            return Some(preset);
        }
        let mut rules = rules_of(&self.rules, program);
        rules
            .any(|rule| rule.enabled && is_tunnel_guard(rule))
            .then_some(Preset::TunnelOnly)
    }

    /// `local` is the address of the tunnel, because some VPN clients allow traffic
    /// only from there.
    pub fn outbound(&self, program: &Path, local: Option<IpAddr>) -> Outbound {
        let active: Vec<_> = self
            .profiles
            .iter()
            .filter(|p| p.active && p.enabled)
            .collect();
        let verdicts = active.iter().map(|profile| {
            let mut rules = self.rules.iter().filter(|rule| {
                rule.enabled
                    && !rule.is_special()
                    && rule.direction == Direction::Outbound
                    && rule.profiles & profile.bit != 0
                    && rule.program.as_ref().is_none_or(|p| same_image(p, program))
            });
            let is_own = |rule: &Rule| rule.program.is_some();
            let mut blocks = rules.clone().filter(|rule| !rule.allow);
            // Rules for all programs that block a few ports or addresses are usual,
            // and say nothing about this one.
            if blocks
                .clone()
                .any(|r| r.is_unlimited(local) || is_own(r) && r.blocks_everywhere())
            {
                Outbound::Blocked
            } else if blocks.any(is_own) {
                Outbound::Limited
            } else if profile.outbound_allowed
                || rules.clone().any(|r| r.allow && r.is_unlimited(local))
            {
                Outbound::Allowed
            } else if rules.any(is_own) {
                Outbound::Limited
            } else {
                Outbound::NoRule
            }
        });
        // Several networks can be active at once. The worst verdict matters.
        verdicts
            .max_by_key(|v| *v as u8)
            .unwrap_or(Outbound::Allowed)
    }
}

/// Takes about 100 ms. Needs a thread on which COM is initialized.
#[cfg(windows)]
pub fn read() -> Result<Firewall, String> {
    com::read()
}

#[cfg(not(windows))]
pub fn read() -> Result<Firewall, String> {
    Err(t!("reading the rules is only available on Windows so far").into())
}

/// Deletes every rule that was made here. Needs a thread on which COM is initialized.
#[cfg(windows)]
pub fn delete_own_rules() -> Result<(), String> {
    let is_own = |rule: &Rule| rule.grouping == ARGUS_GROUP && access(rule) == Access::Full;
    let rules = read()?.rules.into_iter().filter(is_own);
    let ops: Vec<_> = rules.map(Op::Delete).collect();
    let mut live = com::ComRules::open()?;
    perform(&mut live, &ops).map_err(|error| error.to_string())
}

/// The firewall of this computer.
pub fn real_store() -> Box<dyn Store> {
    #[cfg(windows)]
    {
        Box::new(com::ComStore)
    }
    #[cfg(not(windows))]
    {
        Box::new(MemoryStore::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP: &str = r"C:\app.exe";

    fn rule(program: Option<&str>, allow: bool) -> Rule {
        Rule {
            name: "rule".into(),
            program: program.map(Into::into),
            allow,
            profiles: i32::MAX,
            ..Rule::default()
        }
    }

    fn firewall(outbound_allowed: bool, rules: Vec<Rule>) -> Firewall {
        Firewall {
            profiles: vec![Profile {
                bit: 4,
                active: true,
                enabled: true,
                inbound_allowed: false,
                outbound_allowed,
            }],
            rules,
        }
    }

    #[test]
    fn rules_decide_about_outbound_connections() {
        let verdict = |default, rules| firewall(default, rules).outbound(Path::new(APP), None);
        assert_eq!(verdict(true, vec![]), Outbound::Allowed);
        assert_eq!(verdict(false, vec![]), Outbound::NoRule);
        let own = rule(Some(r"c:\APP.exe"), true);
        assert_eq!(verdict(false, vec![own.clone()]), Outbound::Allowed);
        assert_eq!(verdict(false, vec![rule(None, true)]), Outbound::Allowed);
        let other = rule(Some(r"C:\other.exe"), true);
        assert_eq!(verdict(false, vec![other]), Outbound::NoRule);
        // A block wins over everything else.
        let block = rule(Some(APP), false);
        assert_eq!(verdict(true, vec![own.clone(), block]), Outbound::Blocked);

        for change in [
            |r: &mut Rule| r.enabled = false,
            |r: &mut Rule| r.direction = Direction::Inbound,
            |r: &mut Rule| r.profiles = 1,
            |r: &mut Rule| r.scope = Scope::Users,
        ] {
            let mut rule = own.clone();
            change(&mut rule);
            assert_eq!(verdict(false, vec![rule]), Outbound::NoRule);
        }
        let mut limited = own;
        limited.remote_ports = "443".into();
        assert_eq!(verdict(false, vec![limited]), Outbound::Limited);
    }

    #[test]
    fn rules_for_the_address_of_the_tunnel_count() {
        let mut vpn = rule(None, true);
        vpn.local_addresses = "198.18.0.0/255.255.0.0".into();
        let firewall = firewall(false, vec![vpn]);
        let verdict = |local: &str| firewall.outbound(Path::new(APP), local.parse().ok());
        assert_eq!(verdict("198.18.0.1"), Outbound::Allowed);
        assert_eq!(verdict("192.168.1.5"), Outbound::NoRule);
        assert_eq!(verdict(""), Outbound::NoRule);

        let address = Some("10.1.2.3".parse().unwrap());
        for list in [
            "*",
            "10.1.2.3",
            "10.0.0.0/8",
            "0.0.0.0/0",
            "1.1.1.1, 10.1.2.0-10.1.2.9",
        ] {
            assert!(covers(list, address), "{list}");
        }
        for list in [
            "",
            "LocalSubnet",
            "10.1.2.4",
            "10.0.0.0/24",
            "10.0.0.0/99",
            "::/0",
        ] {
            assert!(!covers(list, address), "{list}");
        }
    }

    #[test]
    fn a_few_blocked_ports_do_not_matter() {
        let mut smb = rule(None, false);
        smb.remote_ports = "445".into();
        let verdict = |rules| firewall(true, rules).outbound(Path::new(APP), None);
        assert_eq!(verdict(vec![smb]), Outbound::Allowed);
        assert_eq!(verdict(vec![rule(None, false)]), Outbound::Blocked);
        let mut direct = rule(Some(APP), false);
        direct.interface_types = "Lan".into();
        assert_eq!(verdict(vec![direct]), Outbound::Limited);
        // So does a block of the program's web ports alone.
        let mut web = rule(Some(APP), false);
        web.protocol = Some(6);
        web.remote_ports = "80,443".into();
        assert_eq!(verdict(vec![web]), Outbound::Limited);
    }

    #[test]
    fn a_switched_off_firewall_allows_everything() {
        let mut off = firewall(false, vec![rule(Some(APP), false)]);
        off.profiles[0].enabled = false;
        assert_eq!(off.outbound(Path::new(APP), None), Outbound::Allowed);
    }

    #[cfg(windows)]
    #[test]
    fn the_rules_of_this_machine_can_be_read() {
        let firewall = crate::gui::loader::on_com_thread(read).unwrap();
        assert_eq!(firewall.profiles.len(), 3);
        assert!(firewall.rules.iter().any(|r| r.program.is_some()));
        assert!(firewall.rules.iter().any(|r| r.is_special()));
        assert!(firewall.rules.iter().all(|r| !r.name.starts_with('@')));
    }
}
