//! Changing rules. The logic works on small traits, so that it is tested against
//! rules in memory. The real thing is [`super::com`].

use std::cell::{Cell, RefCell};
use std::fmt;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use super::{Direction, Firewall, Profile, Rule, Scope};
use crate::config::{is_other_version, same_image};

/// The grouping of every rule made here, and the way to recognize it.
pub const ARGUS_GROUP: &str = "Argus";

/// What a failed write says when Windows refuses for lack of rights.
pub fn denied() -> &'static str {
    t!("no administrator rights")
}

/// The kill switch of the VPN client names its rules like this.
const VPN_PREFIX: &str = "incykillswitch";

/// One property of a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Prop {
    Name(String),
    Description(String),
    Grouping(String),
    Program(String),
    Protocol(Option<u8>),
    LocalPorts(String),
    RemotePorts(String),
    LocalAddresses(String),
    RemoteAddresses(String),
    InterfaceTypes(String),
    Profiles(i32),
    Direction(Direction),
    EdgeTraversal(bool),
    Allow(bool),
    Enabled(bool),
}

/// A rule that exists in the firewall.
pub trait Live {
    /// What the rule is now. `None` if it cannot be read.
    fn rule(&self) -> Option<Rule>;
    /// Takes effect at once.
    fn set(&mut self, prop: &Prop) -> Result<(), String>;
}

pub trait Rules {
    type Item: Live;
    /// The rules as they are now.
    fn items(&mut self) -> Result<Vec<Self::Item>, String>;
    fn add(&mut self, rule: &Rule) -> Result<(), String>;
    /// Removes every rule with this name.
    fn remove_named(&mut self, name: &str) -> Result<(), String>;
    /// A name that no rule has.
    fn unique_name(&mut self) -> String;
}

/// The properties for a new rule, in the order that Windows accepts.
pub fn creation(rule: &Rule) -> Vec<Prop> {
    let mut props = vec![
        Prop::Name(rule.raw_name.clone()),
        Prop::Description(rule.description.clone()),
        Prop::Grouping(rule.grouping.clone()),
    ];
    props.extend(
        rule.program
            .iter()
            .map(|path| Prop::Program(path.display().to_string())),
    );
    props.push(Prop::Protocol(rule.protocol));
    if rule.local_ports != "*" {
        props.push(Prop::LocalPorts(rule.local_ports.clone()));
    }
    if rule.remote_ports != "*" {
        props.push(Prop::RemotePorts(rule.remote_ports.clone()));
    }
    props.extend([
        Prop::LocalAddresses(rule.local_addresses.clone()),
        Prop::RemoteAddresses(rule.remote_addresses.clone()),
        Prop::InterfaceTypes(rule.interface_types.clone()),
        Prop::Profiles(rule.profiles),
        Prop::Direction(rule.direction),
    ]);
    if rule.edge_traversal {
        props.push(Prop::EdgeTraversal(true));
    }
    props.extend([Prop::Allow(rule.allow), Prop::Enabled(rule.enabled)]);
    props
}

/// What may be done with a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Full,
    /// Switching on and off only, for this reason.
    SwitchOnly(&'static str),
    Locked(&'static str),
}

pub fn is_vpn_rule(rule: &Rule) -> bool {
    rule.raw_name.to_lowercase().starts_with(VPN_PREFIX)
}

pub fn access(rule: &Rule) -> Access {
    if is_vpn_rule(rule) {
        Access::Locked(t!(
            "This rule belongs to the kill switch of your tunnel client. The client needs it to prevent leaks, so Argus does not change it."
        ))
    } else if rule.policy {
        Access::Locked(t!(
            "The rule was set by a group policy or a network administrator. Windows does not let it be changed on this computer."
        ))
    } else if rule.grouping.starts_with('@') {
        Access::SwitchOnly(t!(
            "This rule belongs to Windows itself. It can only be switched on or off."
        ))
    } else if rule.is_special() {
        Access::SwitchOnly(t!(
            "The rule is for a service, a Store app or a certain user. It can only be switched on or off."
        ))
    } else if rule.program.is_none() {
        Access::SwitchOnly(t!(
            "The rule covers all programs at once. Changing it here would be risky, so it can only be switched on or off."
        ))
    } else if !matches!(rule.protocol, None | Some(6 | 17)) {
        Access::SwitchOnly(t!(
            "The rule is for a special protocol. It can only be switched on or off."
        ))
    } else {
        Access::Full
    }
}

/// Who most likely made a rule, in one sentence. Windows does not record it, so this
/// is told from the group, the name and the kind of the rule.
/// A rule of Windows itself or of one of its components, which the user hardly ever
/// needs to see. Rules of tunnel clients, of Argus and of administrators are not.
pub fn is_windows_own(rule: &Rule) -> bool {
    rule.grouping.starts_with('@') && !is_vpn_rule(rule) && !rule.policy
}

pub fn origin(rule: &Rule) -> &'static str {
    if is_vpn_rule(rule) {
        t!("Made by your tunnel client: it is part of its protection against leaks.")
    } else if rule.grouping == ARGUS_GROUP {
        t!("Made in Argus.")
    } else if rule.policy {
        t!("Set by a group policy or a network administrator.")
    } else if rule.grouping.starts_with('@') {
        t!("Comes with Windows or with one of its components.")
    } else if matches!(rule.scope, Scope::Store(_)) {
        t!("Added by an app from the Microsoft Store when it was installed.")
    } else if rule.direction == Direction::Inbound && rule.allow && rule.grouping.is_empty() {
        t!(
            "Most likely made when Windows asked whether to let the program on the network, the first time it was started."
        )
    } else {
        t!("Added by a program when it was installed, or by hand.")
    }
}

/// One change. Every rule that it names is searched again when it is carried out.
// Changes are few and short-lived, so the size of the largest does not matter.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    Create(Rule),
    Enable {
        rule: Rule,
        on: bool,
    },
    Update {
        old: Rule,
        new: Rule,
    },
    Delete(Rule),
    /// Puts back a rule that Argus did not make, but deleted.
    Recreate(Rule),
    /// The same program is in another folder since its last update.
    Move {
        rule: Rule,
        program: PathBuf,
    },
    /// Like `Move`, but the old rule stays.
    Copy {
        rule: Rule,
        program: PathBuf,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteError {
    /// The rule is no longer what was shown.
    Changed,
    /// Not allowed here, for this reason.
    Forbidden(String),
    Denied,
    Failed(String),
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Changed => f.write_str(t!("The rule has changed, refresh the list.")),
            Self::Forbidden(reason) => f.write_str(reason),
            Self::Denied => f.write_str(t!(
                "This needs administrator rights. Restart Argus as administrator."
            )),
            Self::Failed(reason) => {
                write!(f, "{}", tf!("Windows could not do this: {reason}.", reason))
            }
        }
    }
}

impl WriteError {
    fn from_text(text: String) -> Self {
        if text == denied() {
            Self::Denied
        } else {
            Self::Failed(text.trim_end_matches('.').to_owned())
        }
    }
}

/// Whether the ports are possible for the protocol.
fn ports_fit(rule: &Rule) -> bool {
    matches!(rule.protocol, Some(6 | 17)) || (rule.local_ports == "*" && rule.remote_ports == "*")
}

impl Op {
    /// Whatever the buttons of the page offer, the engine allows only this.
    fn check(&self) -> Result<(), WriteError> {
        let forbid = |text: &str| Err(WriteError::Forbidden(text.to_owned()));
        match self {
            Self::Create(rule) => {
                if rule.grouping != ARGUS_GROUP || rule.program.is_none() {
                    return forbid(t!("Argus only creates rules for a single program."));
                }
                if rule.scope != Scope::Normal || rule.raw_name.is_empty() {
                    return forbid(t!("The rule has no name, or is of a special kind."));
                }
                if !ports_fit(rule) {
                    return forbid(t!("Ports are only possible for TCP and UDP."));
                }
            }
            Self::Enable { rule, .. } => {
                if let Access::Locked(reason) = access(rule) {
                    return forbid(reason);
                }
            }
            Self::Update { old, new } => {
                if let Access::Locked(reason) | Access::SwitchOnly(reason) = access(old) {
                    return forbid(reason);
                }
                if old.program != new.program || old.scope != new.scope || new.policy {
                    return forbid(t!(
                        "The program of a rule cannot be changed. Create a new rule."
                    ));
                }
                if !ports_fit(new) {
                    return forbid(t!("Ports are only possible for TCP and UDP."));
                }
            }
            Self::Delete(rule) => {
                if let Access::Locked(reason) | Access::SwitchOnly(reason) = access(rule) {
                    return forbid(reason);
                }
            }
            Self::Recreate(rule) => {
                if let Access::Locked(reason) | Access::SwitchOnly(reason) = access(rule) {
                    return forbid(reason);
                }
                if rule.raw_name.is_empty() {
                    return forbid(t!("The rule has no name, or is of a special kind."));
                }
                if !ports_fit(rule) {
                    return forbid(t!("Ports are only possible for TCP and UDP."));
                }
            }
            Self::Move { rule, program } | Self::Copy { rule, program } => {
                if let Access::Locked(reason) | Access::SwitchOnly(reason) = access(rule) {
                    return forbid(reason);
                }
                let old = rule.program.as_deref();
                if !old.is_some_and(|old| is_other_version(old, program)) {
                    return forbid(t!("This is not a new version of the same program."));
                }
            }
        }
        Ok(())
    }

    fn target(&self) -> Option<&Rule> {
        match self {
            Self::Create(_) | Self::Recreate(_) => None,
            Self::Enable { rule, .. }
            | Self::Delete(rule)
            | Self::Move { rule, .. }
            | Self::Copy { rule, .. } => Some(rule),
            Self::Update { old, .. } => Some(old),
        }
    }
}

/// The changes that turn `from` into `to`, in an order that Windows accepts: a
/// protocol without ports cannot keep any, and setting a protocol forgets them.
pub fn plan(from: &Rule, to: &Rule) -> Vec<Prop> {
    let mut props = Vec::new();
    fn put(props: &mut Vec<Prop>, changed: bool, prop: Prop) {
        if changed {
            props.push(prop);
        }
    }
    put(
        &mut props,
        from.raw_name != to.raw_name,
        Prop::Name(to.raw_name.clone()),
    );
    put(
        &mut props,
        from.description != to.description,
        Prop::Description(to.description.clone()),
    );
    put(
        &mut props,
        from.grouping != to.grouping,
        Prop::Grouping(to.grouping.clone()),
    );
    put(
        &mut props,
        from.direction != to.direction,
        Prop::Direction(to.direction),
    );
    put(&mut props, from.allow != to.allow, Prop::Allow(to.allow));
    put(
        &mut props,
        from.profiles != to.profiles,
        Prop::Profiles(to.profiles),
    );
    put(
        &mut props,
        from.local_addresses != to.local_addresses,
        Prop::LocalAddresses(to.local_addresses.clone()),
    );
    put(
        &mut props,
        from.remote_addresses != to.remote_addresses,
        Prop::RemoteAddresses(to.remote_addresses.clone()),
    );
    put(
        &mut props,
        from.interface_types != to.interface_types,
        Prop::InterfaceTypes(to.interface_types.clone()),
    );
    let with_ports = matches!(to.protocol, Some(6 | 17));
    if from.protocol != to.protocol && !with_ports {
        put(
            &mut props,
            from.local_ports != "*",
            Prop::LocalPorts("*".into()),
        );
        put(
            &mut props,
            from.remote_ports != "*",
            Prop::RemotePorts("*".into()),
        );
        props.push(Prop::Protocol(to.protocol));
    } else if from.protocol != to.protocol {
        props.push(Prop::Protocol(to.protocol));
        // Whatever Windows does with the old ports now, these are the right ones.
        props.push(Prop::LocalPorts(to.local_ports.clone()));
        props.push(Prop::RemotePorts(to.remote_ports.clone()));
    } else {
        put(
            &mut props,
            from.local_ports != to.local_ports,
            Prop::LocalPorts(to.local_ports.clone()),
        );
        put(
            &mut props,
            from.remote_ports != to.remote_ports,
            Prop::RemotePorts(to.remote_ports.clone()),
        );
    }
    // Last, so that a rule that fails halfway is not switched on.
    put(
        &mut props,
        from.enabled != to.enabled,
        Prop::Enabled(to.enabled),
    );
    props
}

/// Carries out all changes, or none of them if one cannot be found.
pub fn perform<R: Rules>(rules: &mut R, ops: &[Op]) -> Result<(), WriteError> {
    for op in ops {
        op.check()?;
    }
    for target in ops.iter().filter_map(Op::target) {
        find(rules, target)?;
    }
    for (number, op) in ops.iter().enumerate() {
        run(rules, op).map_err(|error| match error {
            WriteError::Failed(reason) if number > 0 => WriteError::Failed(tf!(
                "{reason}. Some changes were already saved, refresh the list and check them",
                reason
            )),
            other => other,
        })?;
    }
    Ok(())
}

fn find<R: Rules>(rules: &mut R, target: &Rule) -> Result<R::Item, WriteError> {
    let items = rules.items().map_err(WriteError::from_text)?;
    // Rules that are equal in everything that is known are interchangeable.
    let mut found = items
        .into_iter()
        .filter(|item| item.rule().is_some_and(|rule| rule.is_same(target)));
    found.next().ok_or(WriteError::Changed)
}

fn run<R: Rules>(rules: &mut R, op: &Op) -> Result<(), WriteError> {
    match op {
        Op::Create(rule) | Op::Recreate(rule) => rules.add(rule).map_err(WriteError::from_text),
        Op::Enable { rule, on } => {
            let mut item = find(rules, rule)?;
            item.set(&Prop::Enabled(*on)).map_err(WriteError::from_text)
        }
        Op::Update { old, new } => {
            let mut item = find(rules, old)?;
            for prop in plan(old, new) {
                let Err(error) = item.set(&prop) else {
                    continue;
                };
                let restored = restore(&mut item, old);
                return Err(match WriteError::from_text(error) {
                    WriteError::Failed(text) if restored => WriteError::Failed(tf!(
                        "{text}. The former values of the rule are back",
                        text
                    )),
                    WriteError::Failed(text) => WriteError::Failed(tf!(
                        "{text}. The rule was left half changed, check it",
                        text
                    )),
                    other => other,
                });
            }
            Ok(())
        }
        Op::Move { rule, program } => {
            let mut item = find(rules, rule)?;
            item.set(&Prop::Program(program.display().to_string()))
                .map_err(WriteError::from_text)
        }
        Op::Copy { rule, program } => {
            find(rules, rule)?;
            let copy = Rule {
                program: Some(program.clone()),
                missing: false,
                ..rule.clone()
            };
            rules.add(&copy).map_err(WriteError::from_text)
        }
        Op::Delete(rule) => {
            let mut item = find(rules, rule)?;
            // Windows removes by name, and names are not unique. A name of its own
            // makes sure that only this one goes.
            let temporary = rules.unique_name();
            item.set(&Prop::Name(temporary.clone()))
                .map_err(WriteError::from_text)?;
            rules.remove_named(&temporary).map_err(|error| {
                let _ = item.set(&Prop::Name(rule.raw_name.clone()));
                WriteError::from_text(error)
            })
        }
    }
}

/// Puts the old values back. Whether it worked.
fn restore<L: Live>(item: &mut L, old: &Rule) -> bool {
    let Some(now) = item.rule() else {
        return false;
    };
    plan(&now, old).iter().all(|prop| item.set(prop).is_ok())
}

/// Reads and writes the rules, on the thread that owns them.
pub trait Store {
    fn read(&mut self) -> Result<Firewall, String>;
    fn write(&mut self, ops: &[Op]) -> Result<(), String>;
}

/// The rules for one program, from the whole list.
pub fn rules_of<'a>(rules: &'a [Rule], program: &'a Path) -> impl Iterator<Item = &'a Rule> {
    rules.iter().filter(move |rule| {
        !rule.is_special()
            && rule
                .program
                .as_ref()
                .is_some_and(|path| same_image(path, program))
    })
}

/// Rules in memory, with the manners of Windows. They stand in for the real firewall
/// in tests and in the preview.
#[derive(Clone)]
pub struct Memory {
    state: Rc<State>,
}

#[derive(Default)]
struct State {
    rules: RefCell<Vec<Rule>>,
    counter: Cell<u32>,
    /// Calls to `set` that still work. After that, they fail.
    sets_left: Cell<Option<usize>>,
    fail_remove: Cell<bool>,
}

pub struct MemoryItem {
    state: Rc<State>,
    index: usize,
}

impl Memory {
    pub fn new(rules: Vec<Rule>) -> Self {
        let state = State {
            rules: RefCell::new(rules),
            ..State::default()
        };
        Self {
            state: Rc::new(state),
        }
    }

    pub fn snapshot(&self) -> Vec<Rule> {
        self.state.rules.borrow().clone()
    }
}

impl Live for MemoryItem {
    fn rule(&self) -> Option<Rule> {
        self.state.rules.borrow().get(self.index).cloned()
    }

    fn set(&mut self, prop: &Prop) -> Result<(), String> {
        if let Some(left) = self.state.sets_left.get() {
            if left == 0 {
                return Err(t!("it did not work").into());
            }
            self.state.sets_left.set(Some(left - 1));
        }
        let mut rules = self.state.rules.borrow_mut();
        let rule = rules
            .get_mut(self.index)
            .ok_or(t!("the rule no longer exists"))?;
        apply(rule, prop)
    }
}

/// Changes a rule the way Windows does, including what it refuses.
fn apply(rule: &mut Rule, prop: &Prop) -> Result<(), String> {
    let with_ports = matches!(rule.protocol, Some(6 | 17));
    match prop {
        Prop::Name(name) => {
            rule.raw_name.clone_from(name);
            rule.name.clone_from(name);
        }
        Prop::Description(text) => rule.description.clone_from(text),
        Prop::Grouping(text) => rule.grouping.clone_from(text),
        Prop::Program(path) => rule.program = Some(path.into()),
        Prop::Protocol(protocol) => {
            rule.protocol = *protocol;
            rule.local_ports = "*".into();
            rule.remote_ports = "*".into();
        }
        Prop::LocalPorts(ports) | Prop::RemotePorts(ports) => {
            if !with_ports && ports != "*" {
                return Err(t!("ports are only possible for TCP and UDP").into());
            }
            if matches!(prop, Prop::LocalPorts(_)) {
                rule.local_ports.clone_from(ports);
            } else {
                rule.remote_ports.clone_from(ports);
            }
        }
        Prop::LocalAddresses(list) => rule.local_addresses.clone_from(list),
        Prop::RemoteAddresses(list) => rule.remote_addresses.clone_from(list),
        Prop::InterfaceTypes(kinds) => rule.interface_types.clone_from(kinds),
        Prop::Profiles(bits) => rule.profiles = *bits,
        Prop::Direction(direction) => rule.direction = *direction,
        Prop::EdgeTraversal(on) => rule.edge_traversal = *on,
        Prop::Allow(allow) => rule.allow = *allow,
        Prop::Enabled(on) => rule.enabled = *on,
    }
    Ok(())
}

impl Rules for Memory {
    type Item = MemoryItem;

    fn items(&mut self) -> Result<Vec<MemoryItem>, String> {
        let count = self.state.rules.borrow().len();
        Ok((0..count)
            .map(|index| MemoryItem {
                state: self.state.clone(),
                index,
            })
            .collect())
    }

    fn add(&mut self, rule: &Rule) -> Result<(), String> {
        let index = {
            let mut rules = self.state.rules.borrow_mut();
            rules.push(Rule::default());
            rules.len() - 1
        };
        let mut item = MemoryItem {
            state: self.state.clone(),
            index,
        };
        let result = creation(rule).iter().try_for_each(|prop| item.set(prop));
        if result.is_err() {
            self.state.rules.borrow_mut().pop();
        }
        result
    }

    fn remove_named(&mut self, name: &str) -> Result<(), String> {
        if self.state.fail_remove.get() {
            return Err(t!("refused").into());
        }
        self.state
            .rules
            .borrow_mut()
            .retain(|rule| rule.raw_name != name);
        Ok(())
    }

    fn unique_name(&mut self) -> String {
        let number = self.state.counter.get() + 1;
        self.state.counter.set(number);
        format!("{{temporary-{number}}}")
    }
}

/// The preview's firewall: the real one is read once, and every change stays here.
#[derive(Default)]
pub struct MemoryStore {
    profiles: Vec<Profile>,
    memory: Option<Memory>,
}

impl Store for MemoryStore {
    fn read(&mut self) -> Result<Firewall, String> {
        if self.memory.is_none() {
            let real = super::read()?;
            self.profiles = real.profiles;
            self.memory = Some(Memory::new(real.rules));
        }
        let memory = self.memory.as_ref();
        let mut rules = memory.map(Memory::snapshot).unwrap_or_default();
        rules.sort_by_cached_key(|rule| rule.name.to_lowercase());
        Ok(Firewall {
            profiles: self.profiles.clone(),
            rules,
        })
    }

    fn write(&mut self, ops: &[Op]) -> Result<(), String> {
        self.read()?;
        let memory = self.memory.as_mut().ok_or(t!("no rules"))?;
        perform(memory, ops).map_err(|error| error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(name: &str, direction: Direction) -> Rule {
        Rule {
            name: name.into(),
            raw_name: name.into(),
            program: Some(r"C:\app\a.exe".into()),
            direction,
            ..Rule::default()
        }
    }

    fn own(name: &str) -> Rule {
        Rule {
            grouping: ARGUS_GROUP.into(),
            protocol: Some(6),
            remote_ports: "443".into(),
            ..rule(name, Direction::Outbound)
        }
    }

    fn names(memory: &Memory) -> Vec<(String, Direction)> {
        let rules = memory.snapshot();
        rules
            .into_iter()
            .map(|r| (r.raw_name, r.direction))
            .collect()
    }

    fn forbidden(memory: &mut Memory, op: Op) -> bool {
        matches!(perform(memory, &[op]), Err(WriteError::Forbidden(_)))
    }

    #[test]
    fn deleting_takes_only_the_chosen_rule_among_equal_names() {
        let out = rule("3000", Direction::Outbound);
        let inn = rule("3000", Direction::Inbound);
        let other = rule("x", Direction::Inbound);
        let mut memory = Memory::new(vec![out, inn.clone(), other]);
        perform(&mut memory, &[Op::Delete(inn)]).unwrap();
        let left = [
            ("3000".to_owned(), Direction::Outbound),
            ("x".to_owned(), Direction::Inbound),
        ];
        assert_eq!(names(&memory), left);
    }

    #[test]
    fn a_failed_removal_gives_the_name_back() {
        let one = rule("a", Direction::Outbound);
        let mut memory = Memory::new(vec![one.clone()]);
        memory.state.fail_remove.set(true);
        let error = perform(&mut memory, &[Op::Delete(one.clone())]).unwrap_err();
        assert!(matches!(error, WriteError::Failed(_)), "{error:?}");
        assert!(memory.snapshot()[0].is_same(&one));
    }

    #[test]
    fn a_changed_rule_is_refused_before_anything_is_written() {
        let one = rule("a", Direction::Outbound);
        let stale = Rule {
            enabled: false,
            ..one.clone()
        };
        let mut memory = Memory::new(vec![one.clone()]);
        let ops = [
            Op::Create(own("new")),
            Op::Enable {
                rule: stale,
                on: true,
            },
        ];
        assert_eq!(perform(&mut memory, &ops), Err(WriteError::Changed));
        assert_eq!(memory.snapshot(), [one]);
        let text = WriteError::Changed.to_string();
        assert_eq!(text, "The rule has changed, refresh the list.");
    }

    #[test]
    fn a_missing_flag_does_not_make_a_rule_look_changed() {
        let one = rule("a", Direction::Outbound);
        let on_disk = Rule {
            missing: true,
            ..one.clone()
        };
        let mut memory = Memory::new(vec![on_disk]);
        perform(
            &mut memory,
            &[Op::Enable {
                rule: one,
                on: false,
            }],
        )
        .unwrap();
        assert!(!memory.snapshot()[0].enabled);
    }

    #[test]
    fn rules_of_others_are_not_edited_or_deleted() {
        let vpn = Rule {
            raw_name: "IncyKillSwitch allow".into(),
            ..rule("k", Direction::Outbound)
        };
        let policy = Rule {
            policy: true,
            ..rule("p", Direction::Outbound)
        };
        let windows = Rule {
            grouping: "@FirewallAPI.dll,-1".into(),
            ..rule("w", Direction::Inbound)
        };
        let service = Rule {
            scope: Scope::Service("dnscache".into()),
            ..rule("s", Direction::Outbound)
        };
        let all = Rule {
            program: None,
            ..rule("all", Direction::Outbound)
        };
        let odd = Rule {
            protocol: Some(1),
            ..rule("icmp", Direction::Inbound)
        };
        let locked = [vpn, policy];
        let limited = [windows, service, all, odd];
        let mut memory = Memory::new(locked.iter().chain(&limited).cloned().collect());
        let before = memory.snapshot();
        let blocked = |rule: &Rule| Rule {
            allow: false,
            ..rule.clone()
        };
        for rule in &locked {
            assert!(forbidden(&mut memory, Op::Delete(rule.clone())));
            let off = Op::Enable {
                rule: rule.clone(),
                on: false,
            };
            assert!(forbidden(&mut memory, off));
            let update = Op::Update {
                old: rule.clone(),
                new: blocked(rule),
            };
            assert!(forbidden(&mut memory, update));
        }
        for rule in &limited {
            assert!(forbidden(&mut memory, Op::Delete(rule.clone())));
            let update = Op::Update {
                old: rule.clone(),
                new: blocked(rule),
            };
            assert!(forbidden(&mut memory, update));
            let off = Op::Enable {
                rule: rule.clone(),
                on: false,
            };
            perform(&mut memory, &[off]).unwrap();
        }
        let after = memory.snapshot();
        assert_eq!(after[..2], before[..2]);
        assert!(after[2..].iter().all(|rule| !rule.enabled));
    }

    #[test]
    fn access_explains_itself() {
        assert_eq!(access(&own("a")), Access::Full);
        let vpn = Rule {
            raw_name: "incykillswitch".into(),
            ..own("a")
        };
        assert!(matches!(access(&vpn), Access::Locked(_)));
        let all = Rule {
            program: None,
            ..own("a")
        };
        assert!(matches!(access(&all), Access::SwitchOnly(_)));
    }

    #[test]
    fn the_origin_of_a_rule_is_told_from_its_group_and_kind() {
        assert_eq!(origin(&own("a")), t!("Made in Argus."));
        let windows = Rule {
            grouping: "@FirewallAPI.dll,-28502".into(),
            ..own("a")
        };
        assert_eq!(
            origin(&windows),
            t!("Comes with Windows or with one of its components.")
        );
        let asked = Rule {
            grouping: String::new(),
            allow: true,
            ..rule("a", Direction::Inbound)
        };
        assert!(origin(&asked).starts_with("Most likely"));
        let installed = Rule {
            grouping: "Steam".into(),
            ..own("a")
        };
        assert_eq!(
            origin(&installed),
            t!("Added by a program when it was installed, or by hand.")
        );
    }

    #[test]
    fn new_rules_must_be_for_one_program_and_marked() {
        let mut memory = Memory::new(vec![]);
        let plain = Rule {
            grouping: String::new(),
            ..own("n")
        };
        let all = Rule {
            program: None,
            allow: false,
            ..own("n")
        };
        let bad_ports = Rule {
            protocol: None,
            ..own("n")
        };
        for bad in [plain, all, bad_ports] {
            assert!(forbidden(&mut memory, Op::Create(bad)));
        }
        let good = own("n");
        perform(&mut memory, &[Op::Create(good.clone())]).unwrap();
        let made = &memory.snapshot()[0];
        assert!(made.is_same(&good), "{made:?}");
    }

    #[test]
    fn changing_the_protocol_keeps_the_order_that_windows_wants() {
        let old = own("a");
        for (protocol, ports) in [(Some(17), "53"), (None, "*"), (Some(6), "80,443")] {
            let new = Rule {
                protocol,
                remote_ports: ports.into(),
                ..old.clone()
            };
            let mut memory = Memory::new(vec![old.clone()]);
            let update = Op::Update {
                old: old.clone(),
                new: new.clone(),
            };
            perform(&mut memory, &[update]).unwrap();
            assert!(memory.snapshot()[0].is_same(&new), "{protocol:?}");
        }
        // Ports that the protocol cannot have never get as far as Windows.
        let bad = Rule {
            protocol: None,
            ..old.clone()
        };
        let mut memory = Memory::new(vec![old.clone()]);
        assert!(forbidden(&mut memory, Op::Update { old, new: bad }));
    }

    #[test]
    fn plan_orders_ports_and_protocol() {
        let tcp = own("a");
        let any = Rule {
            protocol: None,
            remote_ports: "*".into(),
            ..tcp.clone()
        };
        let clear = [Prop::RemotePorts("*".into()), Prop::Protocol(None)];
        assert_eq!(plan(&tcp, &any), clear);
        let udp = Rule {
            protocol: Some(17),
            ..tcp.clone()
        };
        let again = [
            Prop::Protocol(Some(17)),
            Prop::LocalPorts("*".into()),
            Prop::RemotePorts("443".into()),
        ];
        assert_eq!(plan(&tcp, &udp), again);
        assert!(plan(&tcp, &tcp).is_empty());
        let off = Rule {
            enabled: false,
            allow: false,
            ..tcp.clone()
        };
        assert_eq!(plan(&tcp, &off), [Prop::Allow(false), Prop::Enabled(false)]);
    }

    #[test]
    fn a_failure_that_also_blocks_restoring_says_so() {
        let old = own("a");
        let new = Rule {
            allow: false,
            profiles: 2,
            description: "d".into(),
            ..old.clone()
        };
        let mut memory = Memory::new(vec![old.clone()]);
        // Two changes work, the third fails, and so does every attempt to go back.
        memory.state.sets_left.set(Some(2));
        let update = Op::Update { old, new };
        let Err(WriteError::Failed(text)) = perform(&mut memory, &[update]) else {
            panic!()
        };
        assert!(text.contains("half changed"), "{text}");
    }

    /// A rule that refuses its third change, and works again after that.
    struct Flaky(Memory, Rc<Cell<usize>>);
    struct FlakyItem(MemoryItem, Rc<Cell<usize>>);

    impl Live for FlakyItem {
        fn rule(&self) -> Option<Rule> {
            self.0.rule()
        }
        fn set(&mut self, prop: &Prop) -> Result<(), String> {
            self.1.set(self.1.get() + 1);
            if self.1.get() == 3 {
                return Err("failure".into());
            }
            self.0.set(prop)
        }
    }

    impl Rules for Flaky {
        type Item = FlakyItem;
        fn items(&mut self) -> Result<Vec<FlakyItem>, String> {
            let items = self.0.items()?;
            Ok(items
                .into_iter()
                .map(|item| FlakyItem(item, self.1.clone()))
                .collect())
        }
        fn add(&mut self, rule: &Rule) -> Result<(), String> {
            self.0.add(rule)
        }
        fn remove_named(&mut self, name: &str) -> Result<(), String> {
            self.0.remove_named(name)
        }
        fn unique_name(&mut self) -> String {
            self.0.unique_name()
        }
    }

    #[test]
    fn a_failure_halfway_restores_the_old_values() {
        let old = own("a");
        let new = Rule {
            allow: false,
            profiles: 2,
            description: "d".into(),
            ..old.clone()
        };
        let mut flaky = Flaky(Memory::new(vec![old.clone()]), Rc::default());
        let update = Op::Update {
            old: old.clone(),
            new,
        };
        let Err(WriteError::Failed(text)) = perform(&mut flaky, &[update]) else {
            panic!()
        };
        assert!(text.contains("are back"), "{text}");
        assert!(flaky.0.snapshot()[0].is_same(&old));
    }

    #[test]
    fn lack_of_rights_is_recognized() {
        assert_eq!(WriteError::from_text(denied().into()), WriteError::Denied);
    }

    #[test]
    fn rules_of_a_program_are_found_by_its_path() {
        let rules = vec![
            rule("a", Direction::Outbound),
            Rule {
                program: Some(r"C:\other.exe".into()),
                ..rule("b", Direction::Outbound)
            },
            Rule {
                scope: Scope::Users,
                ..rule("c", Direction::Outbound)
            },
        ];
        let found: Vec<_> = rules_of(&rules, Path::new(r"c:\APP\a.exe")).collect();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].raw_name, "a");
    }
}
