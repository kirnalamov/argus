//! From the plain choices of the editor to rules, and the checks on the way.

use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use super::{
    ALL_PROFILES, ARGUS_GROUP, Access, Direction, EXTERNAL, Op, PHYSICAL, PRIVATE, PUBLIC, Rule,
    access, is_physical, is_tunnel_guard, is_vpn_rule, rules_of, same_addresses, tunnel_guard,
};
use crate::config::same_image;

pub fn description() -> &'static str {
    t!("Created in Argus. Change or delete this rule on the “Firewall” page of Argus.")
}

/// What to do with the connections of one direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    Allow,
    Block,
    Unset,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortsKind {
    Any,
    Web,
    Custom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressKind {
    Any,
    Home,
    Custom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkKind {
    Everywhere,
    Private,
    Public,
    /// Whatever the rule had, if no choice here says it.
    Keep,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdaptersKind {
    All,
    /// Cable and Wi-Fi.
    Physical,
    /// No way out but the tunnel. Windows cannot name a virtual adapter in a rule that
    /// outlives it, so this is a second rule that blocks the physical ones.
    Tunnel,
    /// Whatever the rule had, if no choice here says it.
    Keep,
}

/// The optional part of the editor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub ports: PortsKind,
    pub proto: Proto,
    pub custom_ports: String,
    pub addresses: AddressKind,
    pub custom_addresses: String,
    pub networks: NetworkKind,
    pub kept_profiles: i32,
    pub adapters: AdaptersKind,
    pub kept_adapters: String,
    /// A block of any address spares this computer itself.
    pub localhost: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            ports: PortsKind::Any,
            proto: Proto::Tcp,
            custom_ports: String::new(),
            addresses: AddressKind::Any,
            custom_addresses: String::new(),
            networks: NetworkKind::Everywhere,
            kept_profiles: ALL_PROFILES,
            adapters: AdaptersKind::All,
            kept_adapters: String::new(),
            localhost: true,
        }
    }
}

impl Settings {
    /// What an existing rule says, in the words of the editor.
    pub fn of(rule: &Rule) -> Self {
        let mut settings = Self::default();
        match (rule.protocol, rule.ports()) {
            (None, "*") => {}
            (Some(6), "80,443") => settings.ports = PortsKind::Web,
            (protocol, ports) => {
                settings.ports = PortsKind::Custom;
                settings.proto = if protocol == Some(17) {
                    Proto::Udp
                } else {
                    Proto::Tcp
                };
                settings.custom_ports = if ports == "*" {
                    all_ports().to_owned()
                } else {
                    ports.to_owned()
                };
            }
        }
        match &rule.remote_addresses[..] {
            "*" => settings.localhost = rule.allow,
            list if !rule.allow && same_addresses(list, EXTERNAL) => {}
            "LocalSubnet" => settings.addresses = AddressKind::Home,
            list => {
                settings.addresses = AddressKind::Custom;
                settings.custom_addresses = list.to_owned();
            }
        }
        settings.networks = match rule.profiles {
            // Windows also has a value with every bit set.
            all if all & ALL_PROFILES == ALL_PROFILES => NetworkKind::Everywhere,
            PRIVATE => NetworkKind::Private,
            PUBLIC => NetworkKind::Public,
            other => {
                settings.kept_profiles = other;
                NetworkKind::Keep
            }
        };
        settings.adapters = match &rule.interface_types {
            _ if rule.all_adapters() => AdaptersKind::All,
            types if is_physical(types) => AdaptersKind::Physical,
            other => {
                settings.kept_adapters.clone_from(other);
                AdaptersKind::Keep
            }
        };
        settings
    }

    /// Puts the choices into the rule, which allows or blocks already. Says what is
    /// wrong if they cannot be.
    pub fn apply(&self, rule: &mut Rule) -> Result<(), String> {
        let (protocol, ports) = match self.ports {
            PortsKind::Any => (None, "*".to_owned()),
            PortsKind::Web => (Some(6), "80,443".to_owned()),
            PortsKind::Custom => {
                let protocol = if self.proto == Proto::Udp { 17 } else { 6 };
                (Some(protocol), check_ports(&self.custom_ports)?)
            }
        };
        if rule.protocol != protocol {
            rule.local_ports = "*".into();
            rule.remote_ports = "*".into();
        }
        // Otherwise the ports on the other side stay, since dropping them would
        // widen the rule without a word.
        rule.protocol = protocol;
        match rule.direction {
            Direction::Outbound => rule.remote_ports = ports,
            Direction::Inbound => rule.local_ports = ports,
        }
        let old_addresses = std::mem::take(&mut rule.remote_addresses);
        rule.remote_addresses = match self.addresses {
            AddressKind::Any if self.localhost && !rule.allow => EXTERNAL.to_owned(),
            AddressKind::Any => "*".to_owned(),
            AddressKind::Home => "LocalSubnet".to_owned(),
            AddressKind::Custom => check_addresses(&self.custom_addresses)?,
        };
        // Windows writes the same list in its own way. That is no change.
        if same_addresses(&old_addresses, &rule.remote_addresses) {
            rule.remote_addresses = old_addresses;
        }
        match self.adapters {
            AdaptersKind::All | AdaptersKind::Tunnel if rule.all_adapters() => {}
            AdaptersKind::All | AdaptersKind::Tunnel => rule.interface_types = "All".into(),
            AdaptersKind::Physical if is_physical(&rule.interface_types) => {}
            AdaptersKind::Physical => rule.interface_types = PHYSICAL.into(),
            AdaptersKind::Keep => rule.interface_types.clone_from(&self.kept_adapters),
        }
        rule.profiles = match self.networks {
            NetworkKind::Everywhere if rule.profiles & ALL_PROFILES == ALL_PROFILES => {
                rule.profiles
            }
            NetworkKind::Everywhere => ALL_PROFILES,
            NetworkKind::Private => PRIVATE,
            NetworkKind::Public => PUBLIC,
            NetworkKind::Keep => self.kept_profiles,
        };
        Ok(())
    }
}

/// How the editor says `*`.
fn all_ports() -> &'static str {
    t!("all")
}

/// Names that Windows uses in place of port numbers.
const PORT_WORDS: [&str; 7] = [
    "RPC",
    "RPC-EPMap",
    "IPHTTPS",
    "Teredo",
    "Ply2Disc",
    "mDNS",
    "CORTANA_OUT",
];

/// A list such as `80, 443, 5000-5010`, in the form that Windows takes.
pub fn check_ports(text: &str) -> Result<String, String> {
    let items: Vec<&str> = text
        .split([',', ';', ' '])
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .collect();
    if items.is_empty() {
        return Err(t!("Enter ports, for example 80, 443 or 5000-5010. Or write: all.").into());
    }
    if let [item] = items[..]
        && (item == "*" || ["all", all_ports()].contains(&&item.to_lowercase()[..]))
    {
        return Ok("*".into());
    }
    let bad = |item: &str| {
        tf!(
            "“{item}” does not look like a port. A port is a number from 1 to 65535, and several ports are separated by commas: 80, 443 or 5000-5010.",
            item
        )
    };
    let port = |text: &str| text.parse::<u16>().ok().filter(|port| *port > 0);
    for item in &items {
        if PORT_WORDS
            .iter()
            .any(|word| word.eq_ignore_ascii_case(item))
        {
            continue;
        }
        let fits = match item.split_once('-') {
            Some((first, last)) => {
                matches!((port(first), port(last)), (Some(a), Some(b)) if a <= b)
            }
            None => port(item).is_some(),
        };
        if !fits {
            return Err(bad(item));
        }
    }
    if items.len() > 100 {
        return Err(t!("Too many ports. Enter a range, for example 5000-5100.").into());
    }
    Ok(items.join(","))
}

/// Names that Windows uses in place of addresses.
const ADDRESS_WORDS: [&str; 10] = [
    "LocalSubnet",
    "LocalSubnet4",
    "LocalSubnet6",
    "DefaultGateway",
    "DNS",
    "DHCP",
    "WINS",
    "Internet",
    "Intranet",
    "RmtIntranet",
];

/// A list of addresses, ranges and networks, in the form that Windows takes.
pub fn check_addresses(text: &str) -> Result<String, String> {
    let items: Vec<&str> = text
        .split([',', ';', ' '])
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .collect();
    if items.is_empty() {
        return Err(t!("Enter addresses, for example 192.168.1.5 or 192.168.1.0/24.").into());
    }
    let mut checked = Vec::new();
    for item in items {
        let bad = || {
            tf!(
                "“{item}” does not look like an address. Examples: 192.168.1.5, 192.168.1.1-192.168.1.50, 192.168.1.0/24.",
                item
            )
        };
        let word = ADDRESS_WORDS
            .into_iter()
            .find(|word| word.eq_ignore_ascii_case(item));
        if let Some(word) = word {
            checked.push(word.to_owned());
        } else if is_address(item) {
            checked.push(item.to_owned());
        } else {
            return Err(bad());
        }
    }
    Ok(checked.join(","))
}

fn is_address(item: &str) -> bool {
    let ip = |text: &str| text.parse::<IpAddr>().ok();
    if let Some((first, last)) = item.split_once('-') {
        return match (ip(first), ip(last)) {
            (Some(IpAddr::V4(a)), Some(IpAddr::V4(b))) => a <= b,
            (Some(IpAddr::V6(a)), Some(IpAddr::V6(b))) => a <= b,
            _ => false,
        };
    }
    let Some((network, suffix)) = item.split_once('/') else {
        return ip(item).is_some();
    };
    match ip(network) {
        Some(IpAddr::V4(_)) => {
            let mask = suffix.parse::<Ipv4Addr>().map(u32::from);
            suffix.parse::<u8>().is_ok_and(|bits| bits <= 32)
                || mask.is_ok_and(|mask| mask.leading_ones() + mask.trailing_zeros() == 32)
        }
        Some(IpAddr::V6(_)) => suffix.parse::<u8>().is_ok_and(|bits| bits <= 128),
        None => false,
    }
}

pub fn rule_name(program: &str, direction: Direction) -> String {
    // Windows separates the fields of a stored rule with it, and refuses it in names.
    let program = program.replace('|', " ");
    match direction {
        Direction::Outbound => tf!("{program}: internet access", program),
        Direction::Inbound => tf!("{program}: incoming connections", program),
    }
}

/// A rule as the editor makes it.
pub fn new_rule(
    program: &Path,
    name: &str,
    direction: Direction,
    allow: bool,
    settings: &Settings,
) -> Result<Rule, String> {
    let mut rule = Rule {
        name: rule_name(name, direction),
        raw_name: rule_name(name, direction),
        description: description().into(),
        grouping: ARGUS_GROUP.into(),
        program: Some(program.to_owned()),
        direction,
        allow,
        ..Rule::default()
    };
    settings.apply(&mut rule)?;
    Ok(rule)
}

/// The rules of Argus for one program.
pub fn argus_rules<'a>(rules: &'a [Rule], program: &'a Path) -> impl Iterator<Item = &'a Rule> {
    rules_of(rules, program)
        .filter(|rule| rule.grouping == ARGUS_GROUP && access(rule) == Access::Full)
}

/// What the choices of the editor mean for the existing rules of Argus: new ones,
/// changes, and removals. Afterwards there is one rule per direction at most, and the
/// guard that keeps the program in the tunnel if that is wanted.
pub fn plan_program(
    rules: &[Rule],
    program: &Path,
    name: &str,
    choices: [(Direction, Choice); 2],
    settings: &Settings,
) -> Result<Vec<Op>, String> {
    let mut ops = Vec::new();
    for (direction, choice) in choices {
        let allow = choice == Choice::Allow;
        let mut others: Vec<&Rule> = argus_rules(rules, program)
            .filter(|rule| rule.direction == direction)
            .collect();
        if settings.adapters == AdaptersKind::Tunnel && direction == Direction::Outbound && allow {
            let guard = others.iter().position(|rule| is_tunnel_guard(rule));
            match guard.map(|index| others.remove(index)) {
                None => ops.push(Op::Create(tunnel_guard(program, name))),
                Some(guard) if !guard.enabled => ops.push(Op::Enable {
                    rule: guard.clone(),
                    on: true,
                }),
                Some(_) => {}
            }
        }
        let mut others = others.into_iter();
        let existing = others.next();
        match (existing, choice) {
            (None, Choice::Unset) => {}
            (None, _) => ops.push(Op::Create(new_rule(
                program, name, direction, allow, settings,
            )?)),
            (Some(old), Choice::Unset) => ops.push(Op::Delete(old.clone())),
            (Some(old), _) => {
                let mut new = old.clone();
                new.allow = allow;
                settings.apply(&mut new)?;
                // Choosing what the program may do means that it takes effect.
                new.enabled = true;
                if !new.is_same(old) {
                    ops.push(Op::Update {
                        old: old.clone(),
                        new,
                    });
                }
            }
        }
        ops.extend(others.cloned().map(Op::Delete));
    }
    Ok(ops)
}

/// One existing rule, changed by the choices.
pub fn plan_rule(old: &Rule, allow: bool, settings: &Settings) -> Result<Vec<Op>, String> {
    let mut new = old.clone();
    new.allow = allow;
    settings.apply(&mut new)?;
    Ok(if new.is_same(old) {
        Vec::new()
    } else {
        vec![Op::Update {
            old: old.clone(),
            new,
        }]
    })
}

/// What tells the VPN client and Argus itself from other programs.
#[derive(Debug, Clone, Default)]
pub struct Hints {
    programs: Vec<PathBuf>,
    words: Vec<String>,
    own: Option<PathBuf>,
}

/// Parts of an adapter's name that say nothing about whose it is.
const COMMON_WORDS: [&str; 13] = [
    "wintun",
    "tunnel",
    "wireguard",
    "openvpn",
    "virtual",
    "adapter",
    "local",
    "ethernet",
    "loopback",
    "connection",
    "area",
    "network",
    "wireless",
];

impl Hints {
    /// `interface` is the tunnel adapter of the settings. The rules of the VPN
    /// client's kill switch point at its programs.
    pub fn new(rules: &[Rule], interface: Option<&str>, own: Option<PathBuf>) -> Self {
        let kill_switch = rules.iter().filter(|rule| is_vpn_rule(rule));
        let mut programs: Vec<PathBuf> = kill_switch
            .clone()
            .filter_map(|rule| rule.program.clone())
            .collect();
        programs.dedup();
        let mut words: Vec<String> = interface
            .unwrap_or_default()
            .to_lowercase()
            .split(|c: char| !c.is_alphanumeric())
            .filter(|word| word.len() >= 4 && !COMMON_WORDS.contains(word))
            .map(str::to_owned)
            .collect();
        for rule in kill_switch {
            let name = rule.raw_name.to_lowercase();
            let prefix = name.split("killswitch").next().unwrap_or_default();
            if prefix.len() >= 3 {
                words.push(prefix.to_owned());
            }
        }
        words.sort();
        words.dedup();
        Self {
            programs,
            words,
            own,
        }
    }

    pub fn is_vpn(&self, program: &Path) -> bool {
        let path = program.to_string_lossy().to_lowercase();
        self.programs.iter().any(|known| same_image(known, program))
            || self.words.iter().any(|word| path.contains(word.as_str()))
    }

    pub fn is_own(&self, program: &Path) -> bool {
        self.own
            .as_ref()
            .is_some_and(|own| same_image(own, program))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Risk {
    Vpn,
    Argus,
    Everything,
}

impl Risk {
    pub fn text(self) -> &'static str {
        match self {
            Self::Vpn => {
                t!(
                    "This rule cuts off your tunnel client. The tunnel may stop working, and the protection of your apps with it."
                )
            }
            Self::Argus => {
                t!(
                    "This rule cuts off Argus itself. It will not be able to find out your exit to the internet."
                )
            }
            Self::Everything => {
                t!(
                    "This rule cuts off all programs at once, the tunnel client included. Argus does not create such rules."
                )
            }
        }
    }
}

/// What a rule would break if it were in force.
pub fn risks(rule: &Rule, hints: &Hints) -> Vec<Risk> {
    if rule.allow || !rule.enabled {
        return Vec::new();
    }
    let mut found = Vec::new();
    match &rule.program {
        Some(program) if hints.is_vpn(program) => found.push(Risk::Vpn),
        Some(program) if hints.is_own(program) => found.push(Risk::Argus),
        None if !rule.is_special() && rule.ports() == "*" && rule.remote_addresses == "*" => {
            found.push(Risk::Everything);
        }
        _ => {}
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP: &str = r"C:\Apps\app.exe";

    fn rule(direction: Direction) -> Rule {
        Rule {
            program: Some(APP.into()),
            direction,
            ..Rule::default()
        }
    }

    fn plan(rules: &[Rule], out: Choice, inn: Choice, settings: &Settings) -> Vec<Op> {
        let choices = [(Direction::Outbound, out), (Direction::Inbound, inn)];
        plan_program(rules, Path::new(APP), "App", choices, settings).unwrap()
    }

    #[test]
    fn ports_are_checked_and_cleaned() {
        assert_eq!(check_ports("80, 443").unwrap(), "80,443");
        assert_eq!(check_ports(" 5000-5010 ; 53 ").unwrap(), "5000-5010,53");
        assert_eq!(check_ports("65535").unwrap(), "65535");
        for bad in [
            "", "  ", "0", "65536", "80-", "9-3", "abc", "80,x", "-5", "1.5",
        ] {
            assert!(check_ports(bad).is_err(), "{bad}");
        }
        let text = check_ports("http").unwrap_err();
        assert!(text.contains("“http”"), "{text}");
        let many = (1..=101)
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(",");
        assert!(check_ports(&many).is_err());
    }

    #[test]
    fn addresses_are_checked_and_cleaned() {
        let good = [
            ("192.168.1.5", "192.168.1.5"),
            ("10.0.0.0/8, 192.0.2.1", "10.0.0.0/8,192.0.2.1"),
            ("10.0.0.0/255.0.0.0", "10.0.0.0/255.0.0.0"),
            ("192.0.2.1-192.0.2.9", "192.0.2.1-192.0.2.9"),
            ("localsubnet", "LocalSubnet"),
            ("fe80::1", "fe80::1"),
            ("fe80::/10", "fe80::/10"),
        ];
        for (text, expected) in good {
            assert_eq!(check_addresses(text).unwrap(), expected);
        }
        for bad in [
            "",
            "300.1.1.1",
            "10.0.0.0/33",
            "10.0.0.0/255.0.255.0",
            "192.0.2.9-192.0.2.1",
            "host.example",
            "10.0.0.1-fe80::1",
            "fe80::/129",
        ] {
            assert!(check_addresses(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn choices_become_a_rule_and_back() {
        let settings = Settings {
            ports: PortsKind::Custom,
            proto: Proto::Udp,
            custom_ports: "5000-5010".into(),
            addresses: AddressKind::Home,
            networks: NetworkKind::Private,
            ..Settings::default()
        };
        let out = new_rule(Path::new(APP), "App", Direction::Outbound, true, &settings).unwrap();
        assert_eq!(out.name, "App: internet access");
        assert_eq!(out.grouping, ARGUS_GROUP);
        assert_eq!(out.description, description());
        assert_eq!(
            (out.protocol, &out.remote_ports[..], &out.local_ports[..]),
            (Some(17), "5000-5010", "*")
        );
        assert_eq!(
            (&out.remote_addresses[..], out.profiles),
            ("LocalSubnet", PRIVATE)
        );
        assert_eq!(Settings::of(&out), settings);

        let inn = new_rule(Path::new(APP), "App", Direction::Inbound, false, &settings).unwrap();
        assert_eq!(inn.name, "App: incoming connections");
        assert_eq!(
            (&inn.local_ports[..], &inn.remote_ports[..]),
            ("5000-5010", "*")
        );
        assert!(!inn.allow);
    }

    #[test]
    fn presets_stay_presets() {
        let web = Settings {
            ports: PortsKind::Web,
            networks: NetworkKind::Public,
            ..Settings::default()
        };
        let made = new_rule(Path::new(APP), "App", Direction::Outbound, true, &web).unwrap();
        assert_eq!((made.protocol, &made.remote_ports[..]), (Some(6), "80,443"));
        assert_eq!(Settings::of(&made), web);
        let any = Settings::default();
        let made = new_rule(Path::new(APP), "App", Direction::Outbound, true, &any).unwrap();
        assert_eq!(
            (made.protocol, &made.remote_ports[..], made.profiles),
            (None, "*", ALL_PROFILES)
        );
        assert_eq!(Settings::of(&made), any);
    }

    #[test]
    fn rules_made_by_windows_can_be_edited_without_becoming_wider() {
        // What the question of Windows whether to allow access makes: TCP, any port.
        let asked = Rule {
            protocol: Some(6),
            profiles: i32::MAX,
            ..rule(Direction::Inbound)
        };
        let settings = Settings::of(&asked);
        assert_eq!(settings.networks, NetworkKind::Everywhere);
        assert_eq!(plan_rule(&asked, true, &settings).unwrap(), Vec::new());
        let ops = plan_rule(&asked, false, &settings).unwrap();
        // A block leaves this computer itself alone, unless the user wants otherwise.
        let blocked = Rule {
            allow: false,
            remote_addresses: EXTERNAL.into(),
            ..asked.clone()
        };
        let expected = Op::Update {
            old: asked,
            new: blocked,
        };
        assert_eq!(ops, vec![expected]);

        for (local, remote) in [("RPC", "*"), ("5353", "5353"), ("80", "1024-65535")] {
            let odd = Rule {
                protocol: Some(17),
                local_ports: local.into(),
                remote_ports: remote.into(),
                ..rule(Direction::Inbound)
            };
            let ops = plan_rule(&odd, true, &Settings::of(&odd)).unwrap();
            assert_eq!(ops, Vec::new(), "{local} {remote}");
        }
    }

    #[test]
    fn a_choice_switches_a_disabled_rule_on() {
        let settings = Settings::default();
        let direction = Direction::Outbound;
        let mut old = new_rule(Path::new(APP), "A|b", direction, true, &settings).unwrap();
        assert_eq!(old.raw_name, "A b: internet access");
        old.enabled = false;
        let ops = plan(&[old], Choice::Allow, Choice::Unset, &settings);
        assert!(matches!(&ops[..], [Op::Update { new, .. }] if new.enabled));
    }

    #[test]
    fn unusual_networks_are_kept() {
        let odd = Rule {
            profiles: PRIVATE | DOMAIN_BIT,
            ..rule(Direction::Outbound)
        };
        let settings = Settings::of(&odd);
        assert_eq!(settings.networks, NetworkKind::Keep);
        let mut copy = odd.clone();
        settings.apply(&mut copy).unwrap();
        assert_eq!(copy.profiles, odd.profiles);
    }

    const DOMAIN_BIT: i32 = 1;

    #[test]
    fn bad_input_is_reported_in_plain_words() {
        let settings = Settings {
            ports: PortsKind::Custom,
            custom_ports: "80,".into(),
            ..Settings::default()
        };
        assert!(new_rule(Path::new(APP), "App", Direction::Outbound, true, &settings).is_ok());
        let empty = Settings {
            ports: PortsKind::Custom,
            ..Settings::default()
        };
        let error = new_rule(Path::new(APP), "App", Direction::Outbound, true, &empty).unwrap_err();
        assert!(error.starts_with("Enter ports"), "{error}");
    }

    #[test]
    fn a_program_gets_new_rules_changes_and_removals() {
        let settings = Settings::default();
        let ops = plan(&[], Choice::Allow, Choice::Block, &settings);
        assert_eq!(ops.len(), 2);
        assert!(matches!(&ops[0], Op::Create(r) if r.allow && r.direction == Direction::Outbound));
        assert!(matches!(&ops[1], Op::Create(r) if !r.allow && r.direction == Direction::Inbound));
        assert!(plan(&[], Choice::Unset, Choice::Unset, &settings).is_empty());

        let Op::Create(out) = ops[0].clone() else {
            panic!()
        };
        // The same choices change nothing.
        assert!(
            plan(
                std::slice::from_ref(&out),
                Choice::Allow,
                Choice::Unset,
                &settings
            )
            .is_empty()
        );
        let ops = plan(
            std::slice::from_ref(&out),
            Choice::Block,
            Choice::Unset,
            &settings,
        );
        assert!(matches!(&ops[..], [Op::Update { old, new }] if old.allow && !new.allow));
        let ops = plan(
            std::slice::from_ref(&out),
            Choice::Unset,
            Choice::Unset,
            &settings,
        );
        assert!(matches!(&ops[..], [Op::Delete(r)] if *r == out));
    }

    #[test]
    fn only_through_the_tunnel_takes_a_second_rule() {
        let settings = Settings {
            adapters: AdaptersKind::Tunnel,
            ..Settings::default()
        };
        let ops = plan(&[], Choice::Allow, Choice::Unset, &settings);
        let [Op::Create(guard), Op::Create(allow)] = &ops[..] else {
            panic!("{ops:?}");
        };
        assert!(is_tunnel_guard(guard) && guard.raw_name != allow.raw_name);
        assert!(allow.allow && allow.all_adapters());
        let rules = [allow.clone(), guard.clone()];
        assert!(plan(&rules, Choice::Allow, Choice::Unset, &settings).is_empty());
        // Back to every adapter: only the guard goes.
        let back = plan(&rules, Choice::Allow, Choice::Unset, &Settings::default());
        assert_eq!(back, [Op::Delete(guard.clone())]);
    }

    #[test]
    fn only_rules_of_argus_for_this_program_are_touched() {
        let foreign = Rule {
            grouping: String::new(),
            ..rule(Direction::Outbound)
        };
        let other = Rule {
            grouping: ARGUS_GROUP.into(),
            program: Some(r"C:\other.exe".into()),
            ..rule(Direction::Outbound)
        };
        let rules = [foreign, other];
        let ops = plan(&rules, Choice::Unset, Choice::Unset, &Settings::default());
        assert!(ops.is_empty());
        let ops = plan(&rules, Choice::Allow, Choice::Unset, &Settings::default());
        assert!(matches!(&ops[..], [Op::Create(_)]));
    }

    #[test]
    fn a_single_rule_is_changed_in_place() {
        let old = Rule {
            grouping: ARGUS_GROUP.into(),
            ..rule(Direction::Inbound)
        };
        let settings = Settings {
            ports: PortsKind::Web,
            ..Settings::default()
        };
        let ops = plan_rule(&old, false, &settings).unwrap();
        let [Op::Update { old: before, new }] = &ops[..] else {
            panic!()
        };
        assert_eq!(before, &old);
        assert_eq!(
            (&new.local_ports[..], new.protocol, new.allow),
            ("80,443", Some(6), false)
        );
        assert_eq!(new.name, old.name);
        assert!(
            plan_rule(&old, true, &Settings::of(&old))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn blocking_the_vpn_or_everything_is_a_risk() {
        let kill = Rule {
            raw_name: "IncyKillSwitchOut".into(),
            program: Some(r"C:\Program Files\Incy\incy.exe".into()),
            ..rule(Direction::Outbound)
        };
        let hints = Hints::new(
            &[kill],
            Some("tun_incy"),
            Some(r"C:\Argus\argus-gui.exe".into()),
        );
        let block = |program: Option<&str>| Rule {
            allow: false,
            program: program.map(PathBuf::from),
            ..rule(Direction::Outbound)
        };
        assert_eq!(
            risks(&block(Some(r"C:\Program Files\Incy\incy.exe")), &hints),
            [Risk::Vpn]
        );
        // The adapter's name alone is enough, too.
        assert_eq!(
            risks(&block(Some(r"D:\Tools\IncyService.exe")), &hints),
            [Risk::Vpn]
        );
        assert_eq!(
            risks(&block(Some(r"c:\argus\ARGUS-GUI.exe")), &hints),
            [Risk::Argus]
        );
        assert_eq!(risks(&block(None), &hints), [Risk::Everything]);
        assert!(risks(&block(Some(APP)), &hints).is_empty());
        let allow = Rule {
            allow: true,
            ..block(None)
        };
        assert!(risks(&allow, &hints).is_empty());
        let off = Rule {
            enabled: false,
            ..block(None)
        };
        assert!(risks(&off, &hints).is_empty());
        let few_ports = Rule {
            remote_ports: "25".into(),
            protocol: Some(6),
            ..block(None)
        };
        assert!(risks(&few_ports, &hints).is_empty());
        for risk in [Risk::Vpn, Risk::Argus, Risk::Everything] {
            assert!(risk.text().ends_with('.'));
        }
    }

    #[test]
    fn plain_adapter_names_hint_at_nothing() {
        let hints = Hints::new(&[], Some("Wintun Local Area Connection"), None);
        assert!(hints.words.is_empty(), "{:?}", hints.words);
        assert!(!hints.is_vpn(Path::new(r"C:\anything\tunnel.exe")));
    }
}
