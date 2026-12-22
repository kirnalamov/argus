//! What a program may do on the network, in the words of people rather than of rules:
//! the answer shown for each program, the four choices that change it, and how a change
//! is taken back.

use std::net::IpAddr;
use std::path::Path;

use super::{
    ARGUS_GROUP, Access, Defaults, Direction, Firewall, Op, Outbound, Preset, Rule, Settings,
    access, argus_rules, is_tunnel_guard, is_vpn_rule, new_rule, plan_preset, rules_of,
};

/// What a person can choose for a program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Allowance {
    /// Online as usual.
    Free,
    /// Only through the tunnel, also while Argus is closed: the second lock.
    Tunnel,
    /// The local network, not the internet.
    Local,
    /// No network at all.
    Blocked,
}

impl Allowance {
    pub const ALL: [Self; 4] = [Self::Free, Self::Tunnel, Self::Local, Self::Blocked];

    pub fn title(self) -> &'static str {
        match self {
            Self::Free => t!("No limits"),
            Self::Tunnel => t!("Only through the tunnel"),
            Self::Local => t!("Only the local network"),
            Self::Blocked => t!("Block the internet"),
        }
    }

    pub fn hint(self) -> &'static str {
        match self {
            Self::Free => t!("Goes online as usual"),
            Self::Tunnel => {
                t!("Without the tunnel there is no network, even while Argus is closed")
            }
            Self::Local => t!("The printer and shared folders work, the internet does not"),
            Self::Blocked => t!("No network at all, neither through the tunnel nor directly"),
        }
    }
}

/// What a program may do now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Online,
    /// The rule "Only through the tunnel" of Argus.
    TunnelLock,
    /// The tunnel client lets every program out, but only through the tunnel.
    ByTunnelClient,
    Local,
    Web,
    Blocked,
    /// Windows wants a rule for every program, and none allows this one.
    NoPermission,
    /// Only some ports or addresses.
    Limited,
}

impl Verdict {
    pub fn text(self) -> &'static str {
        match self {
            Self::Online => t!("Goes online"),
            Self::TunnelLock => t!("Only through the tunnel"),
            Self::ByTunnelClient => t!("Goes online only through the tunnel"),
            Self::Local => t!("Only the local network"),
            Self::Web => t!("Only websites"),
            Self::Blocked => t!("Internet blocked"),
            Self::NoPermission => t!("No permission, stays offline"),
            Self::Limited => t!("Special rules"),
        }
    }

    /// The choice that it is, if it is one of them.
    pub fn allowance(self) -> Option<Allowance> {
        match self {
            Self::Online => Some(Allowance::Free),
            // None of the four: the rules are the tunnel client's, not the program's.
            Self::ByTunnelClient => None,
            Self::TunnelLock => Some(Allowance::Tunnel),
            Self::Local => Some(Allowance::Local),
            Self::Blocked => Some(Allowance::Blocked),
            Self::Web | Self::NoPermission | Self::Limited => None,
        }
    }

    /// Windows keeps the program in the tunnel by itself, whether Argus runs or not.
    pub fn is_locked(self) -> bool {
        matches!(self, Self::TunnelLock | Self::ByTunnelClient)
    }

    pub fn is_offline(self) -> bool {
        matches!(self, Self::Blocked | Self::NoPermission)
    }
}

/// `tunnel` is the address of the tunnel while it is up.
pub fn verdict(firewall: &Firewall, program: &Path, tunnel: Option<IpAddr>) -> Verdict {
    match firewall.preset_of(program) {
        Some(Preset::TunnelOnly) => return Verdict::TunnelLock,
        Some(Preset::LocalOnly) => return Verdict::Local,
        Some(Preset::WebOnly) => return Verdict::Web,
        Some(Preset::FullBlock) => return Verdict::Blocked,
        Some(Preset::Custom) | None => {}
    }
    let outbound = firewall.outbound(program, None);
    let by_tunnel = matches!(outbound, Outbound::NoRule | Outbound::Limited)
        && tunnel.is_some()
        && firewall.outbound(program, tunnel) == Outbound::Allowed;
    match outbound {
        _ if by_tunnel => Verdict::ByTunnelClient,
        Outbound::Allowed => Verdict::Online,
        Outbound::Limited => Verdict::Limited,
        Outbound::NoRule => Verdict::NoPermission,
        Outbound::Blocked => Verdict::Blocked,
    }
}

/// Whether other devices may open connections to the program.
pub fn takes_connections(firewall: &Firewall, program: &Path) -> bool {
    let inbound = || {
        rules_of(&firewall.rules, program)
            .filter(|rule| rule.enabled && rule.direction == Direction::Inbound)
    };
    inbound().any(|rule| rule.allow) && !inbound().any(|rule| !rule.allow)
}

/// The rules of others that block the program, and that may be switched off.
pub fn foreign_blocks<'a>(
    rules: &'a [Rule],
    program: &'a Path,
    direction: Direction,
) -> impl Iterator<Item = &'a Rule> {
    rules_of(rules, program).filter(move |rule| {
        rule.enabled
            && !rule.allow
            && rule.direction == direction
            && rule.grouping != ARGUS_GROUP
            && access(rule) == Access::Full
            && !is_vpn_rule(rule)
    })
}

/// The rules of others that a choice switches off, because they stand in its way. One
/// that keeps the program in the tunnel does not stand in the way of doing just that.
pub fn lifted<'a>(
    rules: &'a [Rule],
    program: &'a Path,
    allowance: Allowance,
) -> impl Iterator<Item = &'a Rule> {
    foreign_blocks(rules, program, Direction::Outbound).filter(move |rule| match allowance {
        Allowance::Blocked => false,
        Allowance::Tunnel => !is_tunnel_guard(rule),
        Allowance::Free | Allowance::Local => true,
    })
}

/// Blocks that cannot be switched off from here, as those of a group policy.
pub fn fixed_blocks<'a>(rules: &'a [Rule], program: &'a Path) -> impl Iterator<Item = &'a Rule> {
    rules_of(rules, program).filter(|rule| {
        rule.enabled
            && !rule.allow
            && rule.direction == Direction::Outbound
            && access(rule) != Access::Full
    })
}

/// The changes that give the program what was chosen. `inbound` matters for
/// [`Allowance::Free`] only: the other choices close incoming connections too.
pub fn plan_allowance(
    rules: &[Rule],
    program: &Path,
    name: &str,
    allowance: Allowance,
    inbound: bool,
    defaults: Defaults,
) -> Result<Vec<Op>, String> {
    let preset = match allowance {
        Allowance::Free => return plan_free(rules, program, name, inbound, defaults),
        Allowance::Tunnel => Preset::TunnelOnly,
        Allowance::Local => Preset::LocalOnly,
        Allowance::Blocked => Preset::FullBlock,
    };
    let mut ops = plan_preset(rules, program, name, preset, false, defaults);
    ops.extend(lifted(rules, program, allowance).map(|rule| Op::Enable {
        rule: rule.clone(),
        on: false,
    }));
    Ok(ops)
}

fn plan_free(
    rules: &[Rule],
    program: &Path,
    name: &str,
    inbound: bool,
    defaults: Defaults,
) -> Result<Vec<Op>, String> {
    let settings = Settings::default();
    let is_inbound_allow = |rule: &Rule| rule.direction == Direction::Inbound && rule.allow;
    let mut ops = Vec::new();
    let mut kept_inbound = false;
    for rule in argus_rules(rules, program) {
        if inbound && is_inbound_allow(rule) && !kept_inbound {
            kept_inbound = true;
            if !rule.enabled {
                ops.push(Op::Enable {
                    rule: rule.clone(),
                    on: true,
                });
            }
        } else {
            ops.push(Op::Delete(rule.clone()));
        }
    }
    let foreign = |direction: Direction, allow: bool| {
        rules_of(rules, program).filter(move |rule| {
            rule.direction == direction
                && rule.allow == allow
                && rule.grouping != ARGUS_GROUP
                && access(rule) == Access::Full
        })
    };
    let allowed_out = foreign(Direction::Outbound, true).any(|rule| rule.enabled);
    if defaults.blocks_outbound && !defaults.has_vpn_rules && !allowed_out {
        let rule = new_rule(program, name, Direction::Outbound, true, &settings)?;
        ops.push(Op::Create(rule));
    }
    ops.extend(
        foreign_blocks(rules, program, Direction::Outbound).map(|rule| Op::Enable {
            rule: rule.clone(),
            on: false,
        }),
    );
    if inbound {
        ops.extend(
            foreign_blocks(rules, program, Direction::Inbound).map(|rule| Op::Enable {
                rule: rule.clone(),
                on: false,
            }),
        );
        let open = kept_inbound || foreign(Direction::Inbound, true).any(|rule| rule.enabled);
        if !open {
            match foreign(Direction::Inbound, true).next() {
                Some(rule) => ops.push(Op::Enable {
                    rule: rule.clone(),
                    on: true,
                }),
                None => ops.push(Op::Create(new_rule(
                    program,
                    name,
                    Direction::Inbound,
                    true,
                    &settings,
                )?)),
            }
        }
    } else {
        ops.extend(
            foreign(Direction::Inbound, true)
                .filter(|rule| rule.enabled)
                .map(|rule| Op::Enable {
                    rule: rule.clone(),
                    on: false,
                }),
        );
    }
    Ok(ops)
}

/// The changes that take `done` back, given the rules as they are now. `None` if a
/// change cannot be taken back, or one of its rules is gone.
pub fn undo(done: &[Op], now: &[Rule]) -> Option<Vec<Op>> {
    let mut back = Vec::new();
    for op in done.iter().rev() {
        back.push(match op {
            Op::Create(rule) | Op::Recreate(rule) => Op::Delete(current(now, rule)?.clone()),
            Op::Delete(rule) if rule.grouping == ARGUS_GROUP => Op::Create(rule.clone()),
            Op::Delete(rule) => Op::Recreate(rule.clone()),
            Op::Enable { rule, on } => {
                let changed = Rule {
                    enabled: *on,
                    ..rule.clone()
                };
                Op::Enable {
                    rule: current(now, &changed)?.clone(),
                    on: !on,
                }
            }
            Op::Update { old, new } => Op::Update {
                old: current(now, new)?.clone(),
                new: old.clone(),
            },
            Op::Move { .. } | Op::Copy { .. } => return None,
        });
    }
    Some(back)
}

/// The rule as Windows keeps it now. Windows may fill in what was left out, so a rule
/// that is not found as it was written is found by its name, program and direction.
pub(super) fn current<'a>(now: &'a [Rule], wanted: &Rule) -> Option<&'a Rule> {
    now.iter().find(|rule| rule.is_same(wanted)).or_else(|| {
        let mut alike = now.iter().filter(|rule| {
            rule.raw_name == wanted.raw_name
                && rule.direction == wanted.direction
                && rule.program == wanted.program
                && rule.allow == wanted.allow
                && rule.enabled == wanted.enabled
        });
        let first = alike.next()?;
        alike.next().is_none().then_some(first)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::firewall::{Memory, PHYSICAL, Profile, perform};

    const APP: &str = r"C:\app\a.exe";

    fn foreign(direction: Direction, allow: bool) -> Rule {
        Rule {
            raw_name: format!("installer {direction:?} {allow}"),
            name: format!("installer {direction:?} {allow}"),
            program: Some(APP.into()),
            direction,
            allow,
            enabled: true,
            profiles: i32::MAX,
            ..Rule::default()
        }
    }

    fn firewall(blocks_outbound: bool, rules: Vec<Rule>) -> Firewall {
        Firewall {
            profiles: vec![Profile {
                bit: 4,
                active: true,
                enabled: true,
                inbound_allowed: false,
                outbound_allowed: !blocks_outbound,
            }],
            rules,
        }
    }

    fn strict() -> Defaults {
        Defaults {
            blocks_outbound: true,
            has_vpn_rules: false,
        }
    }

    fn apply(rules: Vec<Rule>, allowance: Allowance, inbound: bool) -> (Vec<Rule>, Vec<Op>) {
        let ops =
            plan_allowance(&rules, Path::new(APP), "App", allowance, inbound, strict()).unwrap();
        let mut memory = Memory::new(rules);
        perform(&mut memory, &ops).unwrap();
        (memory.snapshot(), ops)
    }

    #[test]
    fn each_choice_is_what_the_program_shows_afterwards() {
        let program = Path::new(APP);
        for allowance in Allowance::ALL {
            let (rules, _) = apply(vec![], allowance, false);
            let shown = verdict(&firewall(true, rules), program, None);
            assert_eq!(shown.allowance(), Some(allowance), "{allowance:?}");
        }
    }

    #[test]
    fn a_program_without_a_rule_has_no_permission_where_windows_asks_for_one() {
        let program = Path::new(APP);
        assert_eq!(
            verdict(&firewall(true, vec![]), program, None),
            Verdict::NoPermission
        );
        assert_eq!(
            verdict(&firewall(false, vec![]), program, None),
            Verdict::Online
        );
        let blocked = firewall(false, vec![foreign(Direction::Outbound, false)]);
        assert_eq!(verdict(&blocked, program, None), Verdict::Blocked);
    }

    #[test]
    fn allowing_switches_off_the_block_of_an_installer() {
        let block = foreign(Direction::Outbound, false);
        let (rules, _) = apply(vec![block.clone()], Allowance::Free, false);

        let program = Path::new(APP);
        assert_eq!(
            verdict(&firewall(true, rules.clone()), program, None),
            Verdict::Online
        );
        // Switched off, not deleted: it can be switched on again.
        assert!(
            rules
                .iter()
                .any(|r| r.raw_name == block.raw_name && !r.enabled)
        );
    }

    #[test]
    fn a_rule_of_others_that_keeps_the_program_in_the_tunnel_stays() {
        let guard = Rule {
            interface_types: PHYSICAL.into(),
            ..foreign(Direction::Outbound, false)
        };
        let is_on = |rules: &[Rule]| rules.iter().any(|rule| rule.is_same(&guard));
        let (rules, _) = apply(vec![guard.clone()], Allowance::Tunnel, false);
        assert!(is_on(&rules));
        let (rules, _) = apply(vec![guard.clone()], Allowance::Free, false);
        assert!(!is_on(&rules));
    }

    #[test]
    fn incoming_connections_follow_the_switch() {
        let program = Path::new(APP);
        let (rules, _) = apply(vec![], Allowance::Free, true);
        assert!(takes_connections(&firewall(true, rules.clone()), program));

        let (rules, _) = apply(rules, Allowance::Free, false);
        assert!(!takes_connections(&firewall(true, rules.clone()), program));
        let (rules, _) = apply(rules, Allowance::Free, true);
        assert!(takes_connections(&firewall(true, rules), program));
    }

    #[test]
    fn a_change_can_be_taken_back() {
        let before = vec![
            foreign(Direction::Outbound, false),
            foreign(Direction::Inbound, true),
        ];
        for allowance in Allowance::ALL {
            let (after, ops) = apply(before.clone(), allowance, false);
            let back = undo(&ops, &after).unwrap();
            let mut memory = Memory::new(after);
            perform(&mut memory, &back).unwrap();
            let restored = memory.snapshot();
            assert_eq!(restored.len(), before.len(), "{allowance:?}");
            for rule in &before {
                assert!(restored.iter().any(|r| r.is_same(rule)), "{allowance:?}");
            }
        }
    }
}
