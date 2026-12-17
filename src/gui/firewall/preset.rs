//! Ready-made sets of rules for one program. A block always beats an allow in Windows
//! Defender Firewall, so each set is made of blocks for everything that is not wanted.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::Path;

use super::{
    ALL_PROFILES, ARGUS_GROUP, Direction, Firewall, Op, Rule, argus_rules, description,
    is_vpn_rule, rule_name,
};
use crate::lang::plural;

/// Every address but those of this computer itself. Includes the home network.
pub const EXTERNAL: &str = "0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255,2000::/3";

/// The addresses that are reached through a provider: no private, link-local or
/// multicast ones.
pub const INTERNET: &str = "0.0.0.0-9.255.255.255,11.0.0.0-126.255.255.255,\
    128.0.0.0-169.253.255.255,169.255.0.0-172.15.255.255,172.32.0.0-192.167.255.255,\
    192.169.0.0-223.255.255.255,2000::/3";

/// Cable and Wi-Fi. A virtual tunnel adapter is neither.
pub const PHYSICAL: &str = "Lan,Wireless";

const NOT_WEB: &str = "1-79,81-442,444-65535";
const WEB: &str = "80,443";
const TCP: u8 = 6;
const UDP: u8 = 17;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preset {
    /// A kill switch: no way out except the tunnel.
    TunnelOnly,
    WebOnly,
    LocalOnly,
    FullBlock,
    Custom,
}

impl Preset {
    pub const ALL: [Self; 5] = [
        Self::TunnelOnly,
        Self::WebOnly,
        Self::LocalOnly,
        Self::FullBlock,
        Self::Custom,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Self::TunnelOnly => t!("Only through the tunnel"),
            Self::WebOnly => t!("Only websites"),
            Self::LocalOnly => t!("Only the local network"),
            Self::FullBlock => t!("Block completely"),
            Self::Custom => t!("Custom"),
        }
    }

    pub fn hint(self) -> &'static str {
        match self {
            Self::TunnelOnly => t!("Kill switch: no tunnel, no network"),
            Self::WebOnly => t!("Ports 80 and 443, the rest is closed"),
            Self::LocalOnly => t!("Printer and NAS work, the internet does not"),
            Self::FullBlock => t!("No network at all"),
            Self::Custom => t!("Ports, addresses and adapters by hand"),
        }
    }

    /// For the list of rules.
    pub fn tag(self) -> Option<&'static str> {
        match self {
            Self::TunnelOnly => Some(t!("Tunnel only")),
            Self::WebOnly => Some(t!("Only websites")),
            Self::LocalOnly => Some(t!("Only the local network")),
            Self::FullBlock => Some(t!("No network")),
            Self::Custom => None,
        }
    }

    /// What will happen, in plain words. `who` is the subject of the first sentence,
    /// in the plural if there are `many`.
    pub fn summary(self, who: &str, many: bool, localhost: bool) -> Vec<String> {
        let can = plural(if many { 2 } else { 1 }, "can|can");
        let mut lines = match self {
            Self::TunnelOnly => vec![
                tf!("{who} {can} access the internet only through the tunnel.", who, can),
                t!("If the tunnel drops, the direct way over cable and Wi-Fi stays closed. Devices on the home network cannot be reached directly either.")
                    .into(),
            ],
            Self::WebOnly => vec![
                tf!("{who} {can} only open websites: ports 80 and 443, TCP and UDP.", who, can),
                t!("Everything else is closed. This preset does not need the tunnel: without it, websites open directly.")
                    .into(),
            ],
            Self::LocalOnly => vec![
                tf!("{who} {can} only talk to devices on the local network.", who, can),
                t!("There is no way to the internet, not even through the tunnel.").into(),
            ],
            Self::FullBlock => vec![tf!("{who} {can}not use the network at all.", who, can)],
            Self::Custom => Vec::new(),
        };
        if self != Self::Custom {
            lines.push(if localhost || self == Self::TunnelOnly {
                t!("Connections inside the computer (127.0.0.1) are allowed: a local proxy will work.")
                    .into()
            } else {
                t!("Connections inside the computer (127.0.0.1) are blocked as well.").into()
            });
        }
        lines
    }

    /// The blocks that make up the set. Without `localhost`, they also cover this
    /// computer itself.
    fn blocks(self, localhost: bool) -> Vec<Shape> {
        let everywhere = if localhost { EXTERNAL } else { "*" };
        let block = |direction, addresses| Shape {
            direction,
            allow: false,
            protocol: None,
            ports: "*",
            addresses,
            adapters: "All",
        };
        let both = |addresses| {
            vec![
                block(Direction::Outbound, addresses),
                block(Direction::Inbound, addresses),
            ]
        };
        match self {
            Self::TunnelOnly => both(EXTERNAL)
                .into_iter()
                .map(|shape| Shape {
                    adapters: PHYSICAL,
                    ..shape
                })
                .collect(),
            Self::WebOnly => {
                let ports = |protocol| Shape {
                    protocol: Some(protocol),
                    ports: NOT_WEB,
                    ..block(Direction::Outbound, everywhere)
                };
                vec![
                    ports(TCP),
                    ports(UDP),
                    block(Direction::Inbound, everywhere),
                ]
            }
            Self::LocalOnly => both(INTERNET),
            Self::FullBlock => both(everywhere),
            Self::Custom => Vec::new(),
        }
    }

    /// What has to be allowed where Windows stops everything without a rule. None of
    /// it may open a way past the kill switch of a VPN client.
    fn allows(self, defaults: Defaults) -> Vec<Shape> {
        let allow = |protocol, ports, addresses| Shape {
            direction: Direction::Outbound,
            allow: true,
            protocol,
            ports,
            addresses,
            adapters: "All",
        };
        match self {
            _ if !defaults.blocks_outbound => Vec::new(),
            Self::LocalOnly => vec![allow(None, "*", "LocalSubnet")],
            _ if defaults.has_vpn_rules => Vec::new(),
            Self::TunnelOnly => vec![allow(None, "*", "*")],
            Self::WebOnly => vec![allow(Some(TCP), WEB, "*"), allow(Some(UDP), WEB, "*")],
            Self::FullBlock | Self::Custom => Vec::new(),
        }
    }
}

/// What Windows does with traffic that no rule of the program mentions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Defaults {
    pub blocks_outbound: bool,
    pub has_vpn_rules: bool,
}

impl Defaults {
    pub fn of(firewall: &Firewall) -> Self {
        let mut active = firewall.profiles.iter().filter(|p| p.active && p.enabled);
        Self {
            blocks_outbound: active.any(|profile| !profile.outbound_allowed),
            has_vpn_rules: firewall.rules.iter().any(is_vpn_rule),
        }
    }
}

/// What matters about a rule of a set.
#[derive(Debug, Clone, Copy)]
struct Shape {
    direction: Direction,
    allow: bool,
    protocol: Option<u8>,
    ports: &'static str,
    addresses: &'static str,
    adapters: &'static str,
}

impl Shape {
    /// Whether an existing rule does just this.
    fn fits(&self, rule: &Rule) -> bool {
        let far_ports = match rule.direction {
            Direction::Outbound => &rule.local_ports,
            Direction::Inbound => &rule.remote_ports,
        };
        rule.direction == self.direction
            && rule.allow == self.allow
            && rule.protocol == self.protocol
            && same_ports(rule.ports(), self.ports)
            && far_ports == "*"
            && rule.local_addresses == "*"
            && same_addresses(&rule.remote_addresses, self.addresses)
            && adapters(&rule.interface_types) == adapters(self.adapters)
            && rule.profiles & ALL_PROFILES == ALL_PROFILES
    }

    /// The name tells the rules of a set apart.
    fn name(&self, program: &str) -> String {
        let kind = match self.protocol {
            Some(TCP) => ", TCP",
            Some(UDP) => ", UDP",
            _ => "",
        };
        let allow = if self.allow { t!(", allow") } else { "" };
        format!("{}{kind}{allow}", rule_name(program, self.direction))
    }

    fn rule(&self, program: &Path, name: &str) -> Rule {
        let (local_ports, remote_ports) = match self.direction {
            Direction::Outbound => ("*", self.ports),
            Direction::Inbound => (self.ports, "*"),
        };
        Rule {
            name: self.name(name),
            raw_name: self.name(name),
            description: description().into(),
            grouping: ARGUS_GROUP.into(),
            program: Some(program.to_owned()),
            direction: self.direction,
            allow: self.allow,
            protocol: self.protocol,
            local_ports: local_ports.into(),
            remote_ports: remote_ports.into(),
            remote_addresses: self.addresses.into(),
            interface_types: self.adapters.into(),
            ..Rule::default()
        }
    }
}

/// `None` stands for every adapter.
fn adapters(types: &str) -> Option<BTreeSet<String>> {
    let names: BTreeSet<_> = types
        .split(',')
        .map(|name| name.trim().to_lowercase())
        .filter(|name| !name.is_empty())
        .collect();
    let is_all = names.is_empty() || names.contains("all") || names.contains("*");
    (!is_all).then_some(names)
}

pub fn is_physical(types: &str) -> bool {
    adapters(types) == adapters(PHYSICAL)
}

/// Sorted ranges without gaps or overlaps between neighbours. IPv4 comes as the
/// mapped range of IPv6, which no real address uses.
type Ranges = Vec<(u128, u128)>;

fn merged(mut ranges: Ranges) -> Ranges {
    ranges.sort_unstable();
    let mut merged: Ranges = Vec::new();
    for (first, last) in ranges {
        match merged.last_mut() {
            Some((_, end)) if first <= end.saturating_add(1) => *end = last.max(*end),
            _ => merged.push((first, last)),
        }
    }
    merged
}

fn same_ports(a: &str, b: &str) -> bool {
    let ranges = |list: &str| -> Option<Ranges> {
        let items = list.split(',').map(str::trim).filter(|i| !i.is_empty());
        let parsed = items.map(|item| {
            let (first, last) = item.split_once('-').unwrap_or((item, item));
            // Port 0 is never used.
            Some((first.parse().ok()?, last.parse().ok()?)).map(|(a, b): (u128, _)| (a.max(1), b))
        });
        parsed.collect::<Option<Ranges>>().map(merged)
    };
    a == b || ranges(a).is_some_and(|a| Some(a) == ranges(b))
}

/// The ports that the preset for websites closes.
pub fn is_all_but_web(ports: &str) -> bool {
    same_ports(ports, NOT_WEB)
}

/// `None` if a part is a name such as `LocalSubnet`.
fn address_ranges(list: &str) -> Option<Ranges> {
    let number = |text: &str| match text.trim().parse().ok()? {
        IpAddr::V4(ip) => Some((ip.to_ipv6_mapped().to_bits(), 32)),
        IpAddr::V6(ip) => Some((ip.to_bits(), 128)),
    };
    let items = list.split(',').map(str::trim).filter(|i| !i.is_empty());
    let parsed = items.map(|item| {
        if let Some((first, last)) = item.split_once('-') {
            return Some((number(first)?.0, number(last)?.0));
        }
        let Some((network, suffix)) = item.split_once('/') else {
            return number(item).map(|(ip, _)| (ip, ip));
        };
        let (start, size) = number(network)?;
        let bits: u32 = match suffix.trim().parse() {
            Ok(bits) => bits,
            Err(_) => match suffix.trim().parse().ok()? {
                IpAddr::V4(mask) => u32::from(mask).leading_ones(),
                IpAddr::V6(_) => return None,
            },
        };
        let host = size.max(bits) - bits;
        let mask = u128::MAX.checked_shl(host).unwrap_or(0);
        Some((start & mask, start | !mask))
    });
    parsed.collect::<Option<Ranges>>().map(merged)
}

/// Windows writes the same addresses differently than they were given.
pub fn same_addresses(a: &str, b: &str) -> bool {
    let is_word = |list: &str| address_ranges(list).is_none();
    if is_word(a) || is_word(b) {
        return a.trim().eq_ignore_ascii_case(b.trim());
    }
    address_ranges(a) == address_ranges(b)
}

/// Whether a list leaves no address out that `part` has.
fn includes(list: &str, part: &str) -> bool {
    if list.trim() == "*" {
        return true;
    }
    let (Some(list), Some(part)) = (address_ranges(list), address_ranges(part)) else {
        return false;
    };
    part.iter().all(|(first, last)| {
        list.iter()
            .any(|(start, end)| start <= first && last <= end)
    })
}

/// Whether a rule, by whomever, keeps a program from going out past the tunnel.
pub fn is_tunnel_guard(rule: &Rule) -> bool {
    !rule.allow
        && rule.direction == Direction::Outbound
        && rule.protocol.is_none()
        && rule.ports() == "*"
        && is_physical(&rule.interface_types)
        && rule.local_addresses == "*"
        && includes(&rule.remote_addresses, EXTERNAL)
        && rule.profiles & ALL_PROFILES == ALL_PROFILES
}

/// The guard that a setting "only through the tunnel" adds to other rules.
pub fn tunnel_guard(program: &Path, name: &str) -> Rule {
    let rule = Preset::TunnelOnly.blocks(true)[0].rule(program, name);
    let title = tf!("{}, past the tunnel", rule.name);
    Rule {
        name: title.clone(),
        raw_name: title,
        ..rule
    }
}

/// Which set the rules of a program are, and whether this computer itself stays
/// within reach. `None` if they are something else.
pub fn detect<'a>(rules: impl Iterator<Item = &'a Rule>) -> Option<(Preset, bool)> {
    let rules: Vec<&Rule> = rules.collect();
    let blocks: Vec<&&Rule> = rules.iter().filter(|rule| !rule.allow).collect();
    if blocks.is_empty() || rules.iter().any(|rule| !rule.enabled) {
        return None;
    }
    let defaults = Defaults {
        blocks_outbound: true,
        has_vpn_rules: false,
    };
    for preset in Preset::ALL {
        for localhost in [true, false] {
            let wanted = preset.blocks(localhost);
            let allows = preset.allows(defaults);
            let is_whole = wanted.len() == blocks.len()
                && wanted
                    .iter()
                    .all(|shape| blocks.iter().any(|rule| shape.fits(rule)));
            let mut others = rules.iter().filter(|rule| rule.allow);
            if is_whole && others.all(|rule| allows.iter().any(|shape| shape.fits(rule))) {
                return Some((preset, localhost));
            }
        }
    }
    None
}

/// The changes that leave exactly the rules of a set for one program. Only rules of
/// Argus are touched.
pub fn plan_preset(
    rules: &[Rule],
    program: &Path,
    name: &str,
    preset: Preset,
    localhost: bool,
    defaults: Defaults,
) -> Vec<Op> {
    let mut existing: Vec<&Rule> = argus_rules(rules, program).collect();
    let mut wanted = preset.blocks(localhost);
    wanted.extend(preset.allows(defaults));
    let mut ops = Vec::new();
    // What is right already stays as it is, at most switched on again.
    wanted.retain(|shape| {
        let Some(index) = existing.iter().position(|rule| shape.fits(rule)) else {
            return true;
        };
        let old = existing.remove(index);
        if !old.enabled {
            ops.push(Op::Enable {
                rule: old.clone(),
                on: true,
            });
        }
        false
    });
    for shape in wanted {
        let new = shape.rule(program, name);
        let is_alike = |rule: &&Rule| rule.direction == shape.direction;
        match existing.iter().position(is_alike) {
            Some(index) => ops.push(Op::Update {
                old: existing.remove(index).clone(),
                new,
            }),
            None => ops.push(Op::Create(new)),
        }
    }
    ops.extend(existing.into_iter().cloned().map(Op::Delete));
    ops
}

/// Removes every rule of Argus for a program.
pub fn plan_removal(rules: &[Rule], program: &Path) -> Vec<Op> {
    argus_rules(rules, program)
        .cloned()
        .map(Op::Delete)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::firewall::{Memory, perform};

    const APP: &str = r"C:\app\a.exe";

    fn apply(memory: &mut Memory, preset: Preset, localhost: bool, defaults: Defaults) -> usize {
        let app = Path::new(APP);
        let ops = plan_preset(&memory.snapshot(), app, "App", preset, localhost, defaults);
        perform(memory, &ops).unwrap();
        ops.len()
    }

    #[test]
    fn addresses_are_compared_by_what_they_cover() {
        // As Windows gives them back.
        assert!(same_addresses(
            "2000::/3,0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255",
            EXTERNAL
        ));
        assert!(same_addresses("127.0.0.0/255.0.0.0", "127.0.0.0/8"));
        assert!(same_addresses("10.0.0.0/8", "10.0.0.0-10.255.255.255"));
        assert!(!same_addresses(EXTERNAL, INTERNET));
        assert!(!same_addresses("*", EXTERNAL) && same_addresses("*", "*"));
        assert!(!same_addresses("LocalSubnet", "*"));
        assert!(includes("*", EXTERNAL) && includes(EXTERNAL, INTERNET));
        assert!(!includes(INTERNET, EXTERNAL) && !includes("LocalSubnet", EXTERNAL));
        assert!(same_ports("0-79, 81-442,444-65535", NOT_WEB));
        assert!(!same_ports("80,443", NOT_WEB) && !same_ports("RPC", "*"));
    }

    /// Whether the ranges leave exactly the right addresses open.
    #[test]
    fn the_address_lists_have_no_holes() {
        let covers = |list: &str, ip: &str| includes(list, ip);
        for (ip, external, internet) in [
            ("127.0.0.1", false, false),
            ("127.255.255.255", false, false),
            ("126.255.255.255", true, true),
            ("8.8.8.8", true, true),
            ("10.1.2.3", true, false),
            ("169.254.1.1", true, false),
            ("172.15.255.255", true, true),
            ("172.16.0.1", true, false),
            ("172.31.255.255", true, false),
            ("172.32.0.0", true, true),
            ("192.168.1.5", true, false),
            ("192.169.0.0", true, true),
            ("224.0.0.251", true, false),
            ("2606:4700::1111", true, true),
            ("::1", false, false),
            ("fe80::1", false, false),
        ] {
            assert_eq!(covers(EXTERNAL, ip), external, "{ip}");
            assert_eq!(covers(INTERNET, ip), internet, "{ip}");
        }
    }

    #[test]
    fn every_preset_is_recognized_again() {
        let strict = Defaults {
            blocks_outbound: true,
            has_vpn_rules: false,
        };
        for defaults in [Defaults::default(), strict] {
            let mut memory = Memory::new(Vec::new());
            for preset in &Preset::ALL[..4] {
                for localhost in [true, false] {
                    apply(&mut memory, *preset, localhost, defaults);
                    let rules = memory.snapshot();
                    let (found, local) = detect(rules.iter()).unwrap();
                    assert_eq!(found, *preset);
                    let has_choice = matches!(preset, Preset::WebOnly | Preset::FullBlock);
                    assert!(!has_choice || local == localhost);
                    // Nothing is left to do the second time.
                    assert_eq!(apply(&mut memory, *preset, localhost, defaults), 0);
                }
            }
        }
    }

    #[test]
    fn the_kill_switch_spares_the_tunnel_and_this_computer() {
        let mut memory = Memory::new(Vec::new());
        assert_eq!(
            apply(&mut memory, Preset::TunnelOnly, false, Defaults::default()),
            2
        );
        for rule in memory.snapshot() {
            assert!(!rule.allow && rule.enabled);
            assert_eq!(rule.interface_types, PHYSICAL);
            assert_eq!(rule.remote_addresses, EXTERNAL);
            assert_eq!(
                is_tunnel_guard(&rule),
                rule.direction == Direction::Outbound
            );
        }
    }

    #[test]
    fn allows_never_open_a_way_past_the_vpn() {
        let strict = Defaults {
            blocks_outbound: true,
            has_vpn_rules: true,
        };
        for preset in Preset::ALL {
            for shape in preset.allows(strict) {
                assert_eq!(shape.addresses, "LocalSubnet", "{preset:?}");
            }
        }
    }

    #[test]
    fn a_switched_off_set_is_switched_on_and_foreign_rules_stay() {
        let mut memory = Memory::new(vec![Rule {
            raw_name: "foreign".into(),
            program: Some(APP.into()),
            ..Rule::default()
        }]);
        apply(&mut memory, Preset::FullBlock, true, Defaults::default());
        let rule = memory.snapshot().pop().unwrap();
        perform(&mut memory, &[Op::Enable { rule, on: false }]).unwrap();
        let own = |memory: &Memory| -> Vec<Rule> {
            let rules = memory.snapshot();
            let own = rules.into_iter().filter(|r| r.grouping == ARGUS_GROUP);
            own.collect()
        };
        assert_eq!(detect(own(&memory).iter()), None);
        assert_eq!(
            apply(&mut memory, Preset::FullBlock, true, Defaults::default()),
            1
        );
        assert!(detect(own(&memory).iter()).is_some());
        let removal = plan_removal(&memory.snapshot(), Path::new(APP));
        perform(&mut memory, &removal).unwrap();
        assert_eq!(memory.snapshot().len(), 1);
    }
}
