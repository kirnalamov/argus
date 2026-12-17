//! One plain sentence for a rule. Nothing here reads the system, so it is
//! tested on its own.

use std::net::Ipv4Addr;

use super::{
    ALL_PROFILES, DOMAIN, Direction, EXTERNAL, INTERNET, PRIVATE, PUBLIC, Rule, Scope,
    is_all_but_web, same_addresses,
};
use crate::lang::plural;

/// For example "Allows Firefox to connect to websites (TCP, ports 80 and 443) on
/// any network". `program` is the name of the rule's program, as people know it.
pub fn sentence(rule: &Rule, program: &str) -> String {
    let verb = if rule.allow {
        t!("Allows")
    } else {
        t!("Forbids")
    };
    let mut text = tf!(
        "{verb} {} to {}",
        subject(rule, program),
        action(rule),
        verb
    );
    text.push_str(&addresses(rule));
    let details = details(rule);
    if !details.is_empty() {
        text.push_str(&format!(" ({details})"));
    }
    text.push_str(&adapters(&rule.interface_types, rule.allow));
    text.push(' ');
    text.push_str(&networks(rule.profiles));
    if !rule.enabled {
        text.push_str(t!(" (switched off)"));
    }
    text
}

/// Whom the rule is about. In Russian, in the dative case.
fn subject(rule: &Rule, program: &str) -> String {
    match &rule.scope {
        Scope::Service(name) if name == "*" => t!("all Windows services").into(),
        Scope::Service(name) => tf!("the service “{}”", service_name(name)),
        Scope::Store(_) => tf!("the app “{}”", rule.name),
        Scope::Users if rule.program.is_some() => {
            tf!("{program} (for certain users only)", program)
        }
        Scope::Users => t!("programs of certain users").into(),
        Scope::Normal if rule.program.is_some() => program.to_owned(),
        Scope::Normal => t!("all programs").into(),
    }
}

/// How Windows names its services, in words.
pub fn service_name(name: &str) -> String {
    let known = match name.to_lowercase().as_str() {
        "dnscache" => t!("DNS Client"),
        "dhcp" => t!("DHCP Client"),
        "wuauserv" => t!("Windows Update"),
        "bits" => t!("Background Intelligent Transfer Service"),
        "w32time" => t!("Windows Time"),
        "lanmanserver" => t!("Server (file sharing)"),
        "lanmanworkstation" => t!("Workstation (access to shared folders)"),
        "spooler" => t!("Print Spooler"),
        "ssdpsrv" => t!("SSDP Discovery"),
        "upnphost" => t!("UPnP Device Host"),
        "fdrespub" => t!("Function Discovery Resource Publication"),
        "remoteregistry" => t!("Remote Registry"),
        "termservice" => t!("Remote Desktop Services"),
        "iphlpsvc" => t!("IP Helper"),
        "mpssvc" => t!("Windows Firewall"),
        "eventlog" => t!("Windows Event Log"),
        "rpcss" => t!("Remote Procedure Call (RPC)"),
        "netlogon" => t!("Netlogon"),
        _ => return name.to_owned(),
    };
    known.to_owned()
}

fn is_icmp(rule: &Rule) -> bool {
    matches!(rule.protocol, Some(1 | 58))
}

fn is_echo(rule: &Rule) -> bool {
    rule.icmp
        .split(',')
        .any(|kind| matches!(kind.split(':').next().map(str::trim), Some("8" | "128")))
}

/// Any address, or all but this computer itself, or the whole internet.
fn is_wide(rule: &Rule) -> bool {
    let list = &rule.remote_addresses;
    list == "*" || same_addresses(list, EXTERNAL) || same_addresses(list, INTERNET)
}

/// What the rule lets a program do, or stops it from doing.
fn action(rule: &Rule) -> String {
    let inbound = rule.direction == Direction::Inbound;
    if is_icmp(rule) {
        let what = if is_echo(rule) {
            "ping"
        } else {
            t!("ICMP service messages")
        };
        let verb = if inbound { t!("accept") } else { t!("send") };
        return format!("{verb} {what}");
    }
    let ports = rule.ports();
    if ports == "*" {
        return match (inbound, is_wide(rule)) {
            (true, _) => t!("accept incoming connections").into(),
            (false, true) => t!("access the internet").into(),
            (false, false) => t!("connect").into(),
        };
    }
    if is_all_but_web(ports) {
        return if inbound {
            t!("accept connections on all ports except 80 and 443")
        } else {
            t!("connect to everything except websites")
        }
        .into();
    }
    match numbers(ports).and_then(|ports| purpose(inbound, &ports)) {
        Some(purpose) => purpose.into(),
        None if inbound => t!("accept incoming connections on the given ports").into(),
        None => t!("connect on the given ports").into(),
    }
}

/// The items of a list of ports or addresses. Windows leaves a comma after the
/// names of some special ports, such as `RPC,`.
fn items(list: &str) -> Vec<&str> {
    list.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .collect()
}

/// The port numbers, if the text is a plain list of them.
fn numbers(ports: &str) -> Option<Vec<u16>> {
    let mut list: Vec<u16> = items(ports)
        .into_iter()
        .map(|port| port.parse().ok())
        .collect::<Option<_>>()?;
    list.sort_unstable();
    list.dedup();
    Some(list)
}

fn purpose(inbound: bool, ports: &[u16]) -> Option<&'static str> {
    let only = |allowed: &[u16]| ports.iter().all(|port| allowed.contains(port));
    Some(match (inbound, ports) {
        (false, _) if only(&[80, 443]) => t!("connect to websites"),
        (true, _) if only(&[80, 443]) => t!("accept requests to a website on this computer"),
        (false, [53]) => t!("query DNS servers"),
        (false, [853]) => t!("query DNS servers over a secure channel"),
        (true, [53]) => t!("answer DNS queries"),
        (false, _) if only(&[25, 465, 587]) => t!("send mail"),
        (true, _) if only(&[25, 465, 587]) => t!("accept mail"),
        (false, _) if only(&[110, 143, 993, 995]) => t!("receive mail"),
        (false, [22]) => t!("connect by SSH"),
        (true, [22]) => t!("accept connections by SSH"),
        (false, [21]) => t!("connect by FTP"),
        (true, [21]) => t!("accept connections by FTP"),
        (false, [3389]) => t!("connect to remote desktops"),
        (true, [3389]) => t!("accept remote desktop connections"),
        (false, _) if only(&[139, 445]) => t!("connect to shared folders"),
        (true, _) if only(&[137, 138, 139, 445]) => t!("accept file sharing"),
        (false, [123]) => t!("synchronize the time"),
        (true, [123]) => t!("answer time requests"),
        (false, [1900]) => t!("look for devices on the network (UPnP)"),
        (true, [1900]) => t!("answer searches for devices (UPnP)"),
        (false, [5353]) => t!("look for devices on the network (mDNS)"),
        (true, [5353]) => t!("answer searches for devices (mDNS)"),
        (_, _) if only(&[67, 68]) => t!("get a network address (DHCP)"),
        (true, _) if only(&[5985, 5986]) => t!("accept remote management (WinRM)"),
        _ => return None,
    })
}

/// Who may be on the other end, with a space in front, or nothing.
fn addresses(rule: &Rule) -> String {
    let inbound = rule.direction == Direction::Inbound;
    let list = rule.remote_addresses.trim();
    match list {
        "*" | "" if inbound => t!(" from any device").into(),
        "*" | "" => String::new(),
        _ if same_addresses(list, EXTERNAL) && inbound => t!(" from other computers").into(),
        _ if same_addresses(list, EXTERNAL) => String::new(),
        _ if same_addresses(list, INTERNET) && inbound => t!(" from the internet").into(),
        _ if same_addresses(list, INTERNET) => t!(", but not to the local network").into(),
        "LocalSubnet" if inbound => t!(" only from the local network").into(),
        "LocalSubnet" => t!(" only on the local network").into(),
        _ => {
            let items = items(list);
            let named: Vec<String> = items.iter().map(|item| address(item)).collect();
            let all_words = items.iter().all(|item| keyword(item).is_some());
            let kind = match (all_words, items.len()) {
                (true, _) => ":",
                (false, 1) => t!(" address"),
                (false, _) => t!(" addresses"),
            };
            tf!(" only for{kind} {}", join(&named), kind)
        }
    }
}

fn keyword(item: &str) -> Option<&'static str> {
    Some(match item.to_lowercase().as_str() {
        "localsubnet" => t!("local network"),
        "defaultgateway" => t!("default gateway"),
        "dns" => t!("DNS servers"),
        "dhcp" => t!("DHCP servers"),
        "wins" => t!("WINS servers"),
        "intranet" => t!("intranet"),
        "internet" => t!("internet"),
        _ => return None,
    })
}

/// One item of an address list, in the shortest form.
fn address(item: &str) -> String {
    if let Some(word) = keyword(item) {
        return word.into();
    }
    if let Some((first, last)) = item.split_once('-')
        && first == last
    {
        return first.to_owned();
    }
    match item.split_once('/') {
        Some((network, mask)) => match mask.parse::<Ipv4Addr>() {
            Ok(mask) if u32::from(mask).leading_ones() + u32::from(mask).trailing_zeros() == 32 => {
                format!("{network}/{}", u32::from(mask).leading_ones())
            }
            _ => item.to_owned(),
        },
        None => item.to_owned(),
    }
}

/// "a", "a and b", "a, b and c". Long lists are cut.
fn join(items: &[String]) -> String {
    const SHOWN: usize = 4;
    match items {
        [] => String::new(),
        [one] => one.clone(),
        _ if items.len() > SHOWN => {
            tf!(
                "{} and {} more",
                items[..SHOWN].join(", "),
                items.len() - SHOWN
            )
        }
        [first @ .., last] => tf!("{} and {last}", first.join(", "), last),
    }
}

pub fn protocol_name(protocol: Option<u8>) -> String {
    match protocol {
        None => t!("any").into(),
        Some(1) => "ICMP".into(),
        Some(2) => "IGMP".into(),
        Some(6) => "TCP".into(),
        Some(17) => "UDP".into(),
        Some(58) => "ICMPv6".into(),
        Some(number) => tf!("protocol {number}", number),
    }
}

/// The protocol and the ports, such as `TCP 445` or `TCP, ports 80 and 443`.
fn details(rule: &Rule) -> String {
    let protocol = rule.protocol.map(|_| protocol_name(rule.protocol));
    let (near, far) = match rule.direction {
        Direction::Outbound => (&rule.remote_ports, &rule.local_ports),
        Direction::Inbound => (&rule.local_ports, &rule.remote_ports),
    };
    let mut parts = Vec::new();
    match port_words(near) {
        Some(_) if is_all_but_web(near) => parts.extend(protocol),
        None => parts.extend(protocol),
        Some((words, true)) => parts.extend(
            [protocol, Some(tf!("ports {words}", words))]
                .into_iter()
                .flatten(),
        ),
        Some((words, false)) => parts.push(match protocol {
            Some(protocol) => format!("{protocol} {words}"),
            None => tf!("port {words}", words),
        }),
    }
    if let Some((words, many)) = port_words(far) {
        let owner = match (rule.direction, many) {
            (Direction::Outbound, false) => t!("from its port"),
            (Direction::Outbound, true) => t!("from its ports"),
            (Direction::Inbound, false) => t!("sender port"),
            (Direction::Inbound, true) => t!("sender ports"),
        };
        parts.push(format!("{owner} {words}"));
    }
    parts.join(", ")
}

/// The ports as words, and whether there is more than one. `None` for any port.
fn port_words(ports: &str) -> Option<(String, bool)> {
    let ports = ports.trim();
    if matches!(ports, "*" | "") {
        return None;
    }
    let items: Vec<String> = items(ports).into_iter().map(str::to_owned).collect();
    let many = items.len() > 1 || items.first().is_some_and(|item| item.contains('-'));
    Some((join(&items), many))
}

/// "on any network", "only on private networks"...
fn networks(profiles: i32) -> String {
    if profiles & ALL_PROFILES == ALL_PROFILES {
        return t!("on any network").into();
    }
    let names: Vec<String> = [
        (PRIVATE, plural(2, "private|private")),
        (PUBLIC, plural(2, "public|public")),
        (DOMAIN, plural(2, "domain|domain")),
    ]
    .into_iter()
    .filter(|(bit, _)| profiles & bit != 0)
    .map(|(_, name)| name.to_owned())
    .collect();
    if names.is_empty() {
        return t!("on no network").into();
    }
    tf!("only on {} networks", join(&names))
}

/// " only over the wired network and Wi-Fi", or nothing if any adapter will do. A block
/// leaves out the "only", which would turn its meaning around.
fn adapters(types: &str, allow: bool) -> String {
    let known = [
        ("lan", t!("the wired network")),
        ("wireless", "Wi-Fi"),
        ("remoteaccess", t!("remote access")),
    ];
    let wanted: Vec<String> = known
        .iter()
        .filter(|(key, _)| types.split(',').any(|t| t.trim().eq_ignore_ascii_case(key)))
        .map(|(_, name)| (*name).to_owned())
        .collect();
    if wanted.is_empty() || wanted.len() == known.len() {
        return String::new();
    }
    let only = if allow { t!(" only") } else { "" };
    tf!("{only} over {}", join(&wanted), only)
}

/// For the details of a rule: "Private (home), public".
pub fn profile_names(profiles: i32) -> String {
    if profiles & ALL_PROFILES == ALL_PROFILES {
        return t!("All").into();
    }
    let names: Vec<&str> = [
        (PRIVATE, t!("private (home)")),
        (PUBLIC, t!("public")),
        (DOMAIN, t!("domain")),
    ]
    .into_iter()
    .filter(|(bit, _)| profiles & bit != 0)
    .map(|(_, name)| name)
    .collect();
    let text = if names.is_empty() {
        t!("none").to_owned()
    } else {
        names.join(", ")
    };
    let mut letters = text.chars();
    letters
        .next()
        .into_iter()
        .flat_map(char::to_uppercase)
        .chain(letters)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(direction: Direction, allow: bool) -> Rule {
        Rule {
            direction,
            allow,
            program: Some(r"C:\App\app.exe".into()),
            ..Rule::default()
        }
    }

    fn web() -> Rule {
        Rule {
            protocol: Some(6),
            remote_ports: "80,443".into(),
            ..rule(Direction::Outbound, true)
        }
    }

    fn say(rule: &Rule) -> String {
        sentence(rule, "Firefox")
    }

    #[test]
    fn the_examples_read_as_asked() {
        assert_eq!(
            say(&web()),
            "Allows Firefox to connect to websites (TCP, ports 80 and 443) on any network"
        );
        let smb = Rule {
            program: None,
            protocol: Some(6),
            local_ports: "445".into(),
            ..rule(Direction::Inbound, false)
        };
        assert_eq!(
            say(&smb),
            "Forbids all programs to accept file sharing from any device (TCP 445) on any network"
        );
    }

    #[test]
    fn direction_and_action_change_the_verbs() {
        let any_out = rule(Direction::Outbound, true);
        assert_eq!(
            say(&any_out),
            "Allows Firefox to access the internet on any network"
        );
        let any_in = rule(Direction::Inbound, false);
        assert_eq!(
            say(&any_in),
            "Forbids Firefox to accept incoming connections from any device on any network"
        );
    }

    #[test]
    fn well_known_ports_get_their_purpose() {
        let cases = [
            (
                Direction::Outbound,
                6,
                "443",
                "connect to websites (TCP 443)",
            ),
            (Direction::Outbound, 6, "80", "connect to websites (TCP 80)"),
            (Direction::Outbound, 17, "53", "query DNS servers (UDP 53)"),
            (Direction::Outbound, 6, "22", "connect by SSH (TCP 22)"),
            (Direction::Outbound, 6, "25", "send mail (TCP 25)"),
            (
                Direction::Outbound,
                6,
                "3389",
                "connect to remote desktops (TCP 3389)",
            ),
            (
                Direction::Outbound,
                6,
                "445",
                "connect to shared folders (TCP 445)",
            ),
            (
                Direction::Outbound,
                17,
                "123",
                "synchronize the time (UDP 123)",
            ),
            (
                Direction::Outbound,
                17,
                "1900",
                "look for devices on the network (UPnP) (UDP 1900)",
            ),
            (
                Direction::Outbound,
                17,
                "5353",
                "look for devices on the network (mDNS) (UDP 5353)",
            ),
            (
                Direction::Inbound,
                6,
                "445",
                "accept file sharing from any device (TCP 445)",
            ),
            (
                Direction::Inbound,
                6,
                "3389",
                "accept remote desktop connections from any device (TCP 3389)",
            ),
            (
                Direction::Inbound,
                6,
                "22",
                "accept connections by SSH from any device (TCP 22)",
            ),
            (
                Direction::Inbound,
                17,
                "1900",
                "answer searches for devices (UPnP) from any device (UDP 1900)",
            ),
            (
                Direction::Inbound,
                17,
                "5353",
                "answer searches for devices (mDNS) from any device (UDP 5353)",
            ),
        ];
        for (direction, protocol, port, expected) in cases {
            let mut rule = rule(direction, true);
            rule.protocol = Some(protocol);
            match direction {
                Direction::Outbound => rule.remote_ports = port.into(),
                Direction::Inbound => rule.local_ports = port.into(),
            }
            let text = say(&rule);
            assert_eq!(
                text,
                format!("Allows Firefox to {expected} on any network"),
                "{port}"
            );
        }
    }

    #[test]
    fn unknown_ports_are_listed_without_a_purpose() {
        let mut rule = rule(Direction::Outbound, true);
        rule.protocol = Some(6);
        rule.remote_ports = "8080,9000-9010".into();
        assert_eq!(
            say(&rule),
            "Allows Firefox to connect on the given ports (TCP, ports 8080 and 9000-9010) on any network"
        );
        rule.remote_ports = "1,2,3,4,5,6".into();
        assert!(
            say(&rule).contains("ports 1, 2, 3, 4 and 2 more"),
            "{}",
            say(&rule)
        );
        // Windows leaves a comma behind some names of special ports.
        rule.remote_ports = "RPC,".into();
        assert!(say(&rule).contains("(TCP RPC)"), "{}", say(&rule));
        rule.remote_ports = "80,443,".into();
        assert!(
            say(&rule).contains("to websites (TCP, ports 80 and 443)"),
            "{}",
            say(&rule)
        );
    }

    #[test]
    fn protocols_are_named() {
        assert_eq!(protocol_name(None), "any");
        assert_eq!(protocol_name(Some(6)), "TCP");
        assert_eq!(protocol_name(Some(17)), "UDP");
        assert_eq!(protocol_name(Some(1)), "ICMP");
        assert_eq!(protocol_name(Some(58)), "ICMPv6");
        assert_eq!(protocol_name(Some(99)), "protocol 99");
        let udp = Rule {
            protocol: Some(17),
            ..rule(Direction::Outbound, true)
        };
        assert_eq!(
            say(&udp),
            "Allows Firefox to access the internet (UDP) on any network"
        );
    }

    #[test]
    fn ping_is_said_as_ping() {
        let ping = Rule {
            protocol: Some(1),
            icmp: "8:*".into(),
            ..rule(Direction::Inbound, true)
        };
        assert_eq!(
            say(&ping),
            "Allows Firefox to accept ping from any device (ICMP) on any network"
        );
        let other = Rule {
            protocol: Some(58),
            icmp: "135:*".into(),
            ..rule(Direction::Outbound, true)
        };
        assert!(say(&other).contains("send ICMP service messages (ICMPv6)"));
    }

    #[test]
    fn addresses_are_told_apart() {
        let mut rule = web();
        let cases = [
            (
                "LocalSubnet",
                "connect to websites only on the local network (TCP",
            ),
            (
                "10.1.2.3",
                "connect to websites only for address 10.1.2.3 (TCP",
            ),
            (
                "10.1.2.3-10.1.2.9",
                "only for address 10.1.2.3-10.1.2.9 (TCP",
            ),
            ("10.0.0.0/255.0.0.0", "only for address 10.0.0.0/8 (TCP"),
            (
                "10.0.0.0/8,192.0.2.1",
                "only for addresses 10.0.0.0/8 and 192.0.2.1 (TCP",
            ),
            (
                "DefaultGateway,DNS",
                "only for: default gateway and DNS servers (TCP",
            ),
        ];
        for (list, expected) in cases {
            rule.remote_addresses = list.into();
            assert!(say(&rule).contains(expected), "{list}: {}", say(&rule));
        }
        // A mask that has gaps is shown as it is.
        rule.remote_addresses = "ff02::1-ff02::1".into();
        assert!(
            say(&rule).contains("only for address ff02::1 ("),
            "{}",
            say(&rule)
        );
        rule.remote_addresses = "10.0.0.0/255.0.255.0".into();
        assert!(say(&rule).contains("10.0.0.0/255.0.255.0"));
        rule.direction = Direction::Inbound;
        rule.remote_addresses = "LocalSubnet".into();
        rule.local_ports = "80".into();
        rule.remote_ports = "*".into();
        assert!(
            say(&rule).contains("only from the local network"),
            "{}",
            say(&rule)
        );
    }

    #[test]
    fn many_addresses_are_cut() {
        let mut rule = web();
        rule.remote_addresses = "10.0.0.1,10.0.0.2,10.0.0.3,10.0.0.4,10.0.0.5,10.0.0.6".into();
        assert!(say(&rule).contains("10.0.0.1, 10.0.0.2, 10.0.0.3, 10.0.0.4 and 2 more"));
    }

    #[test]
    fn networks_use_plain_words() {
        let mut rule = web();
        let cases = [
            (ALL_PROFILES, "on any network"),
            (-1, "on any network"),
            (PRIVATE, "only on private networks"),
            (PUBLIC, "only on public networks"),
            (DOMAIN, "only on domain networks"),
            (PRIVATE | DOMAIN, "only on private and domain networks"),
            (PRIVATE | PUBLIC, "only on private and public networks"),
            (PUBLIC | DOMAIN, "only on public and domain networks"),
            (0, "on no network"),
        ];
        for (profiles, expected) in cases {
            rule.profiles = profiles;
            assert!(say(&rule).ends_with(expected), "{profiles}: {}", say(&rule));
        }
        assert_eq!(profile_names(ALL_PROFILES), "All");
        assert_eq!(profile_names(PRIVATE | PUBLIC), "Private (home), public");
    }

    #[test]
    fn adapters_limit_the_sentence() {
        let mut rule = web();
        let cases = [
            ("All", ""),
            ("Lan,Wireless,RemoteAccess", ""),
            ("Wireless", " only over Wi-Fi"),
            ("RemoteAccess", " only over remote access"),
            ("Lan,Wireless", " only over the wired network and Wi-Fi"),
            (
                "Lan,RemoteAccess",
                " only over the wired network and remote access",
            ),
        ];
        for (types, expected) in cases {
            rule.interface_types = types.into();
            let text = say(&rule);
            let tail = text.strip_suffix(" on any network").unwrap();
            assert!(
                tail.ends_with(&format!("80 and 443){expected}")),
                "{types}: {text}"
            );
        }
        let block = Rule {
            allow: false,
            interface_types: "Lan,Wireless".into(),
            ..web()
        };
        assert!(say(&block).contains(" over the wired network and Wi-Fi"));
        assert!(!say(&block).contains("only over"));
    }

    #[test]
    fn disabled_rules_say_so() {
        let mut rule = web();
        rule.enabled = false;
        assert!(say(&rule).ends_with("on any network (switched off)"));
    }

    #[test]
    fn special_rules_name_their_subject() {
        let service = Rule {
            program: Some(r"C:\Windows\System32\svchost.exe".into()),
            scope: Scope::Service("Dnscache".into()),
            protocol: Some(17),
            remote_ports: "53".into(),
            ..rule(Direction::Outbound, true)
        };
        assert_eq!(
            say(&service),
            "Allows the service “DNS Client” to query DNS servers (UDP 53) on any network"
        );
        let unknown = Rule {
            scope: Scope::Service("MyService".into()),
            ..service.clone()
        };
        assert!(say(&unknown).starts_with("Allows the service “MyService” to "));
        let every = Rule {
            scope: Scope::Service("*".into()),
            ..service
        };
        assert!(say(&every).starts_with("Allows all Windows services to "));

        let store = Rule {
            name: "Calculator".into(),
            program: None,
            scope: Scope::Store("S-1-15-2-1".into()),
            ..rule(Direction::Outbound, false)
        };
        assert!(say(&store).starts_with("Forbids the app “Calculator” to access the internet"));
        let users = Rule {
            program: None,
            scope: Scope::Users,
            ..rule(Direction::Outbound, true)
        };
        assert!(say(&users).starts_with("Allows programs of certain users to "));
    }

    #[test]
    fn ports_on_the_near_side_are_mentioned() {
        let mut rule = web();
        rule.local_ports = "5000".into();
        assert!(
            say(&rule).contains("(TCP, ports 80 and 443, from its port 5000)"),
            "{}",
            say(&rule)
        );
        let mut inbound = rule.clone();
        inbound.direction = Direction::Inbound;
        inbound.local_ports = "80".into();
        inbound.remote_ports = "5000".into();
        assert!(
            say(&inbound).contains("sender port 5000"),
            "{}",
            say(&inbound)
        );
    }
}
