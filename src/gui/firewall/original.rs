//! What the rules were before Argus changed them. Its own rules are told by their
//! group. What it did to rules of others is written down here, so that it can be put
//! back later, also after a restart.

use std::path::Path;

use serde::{Deserialize, Serialize};

use super::{ARGUS_GROUP, Access, Op, Rule, access, current};
use crate::config::same_image;

/// The name of the file with these notes, next to the settings.
pub const ORIGINALS: &str = "firewall-before.json";

/// A rule that Argus did not make, but changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Changed {
    before: Rule,
    /// What Argus made of it. `None` if it was deleted.
    now: Option<Rule>,
}

impl Changed {
    /// Whether the rules are as this says.
    fn holds(&self, rules: &[Rule]) -> bool {
        match &self.now {
            Some(now) => current(rules, now).is_some(),
            None => !rules.iter().any(|rule| rule.is_same(&self.before)),
        }
    }
}

/// The rules of others that Argus changed, each as it was before the first change.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Originals {
    changed: Vec<Changed>,
}

/// How to get back to the rules from before Argus.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Restoring {
    pub ops: Vec<Op>,
    /// Rules of Argus that go.
    pub own: usize,
    /// Rules of others that become what they were.
    pub others: usize,
    /// Rules that somebody else has changed or deleted since. They stay as they are.
    pub lost: usize,
}

impl Originals {
    /// What is known once these changes, asked for by the user, are made.
    pub fn after(&self, ops: &[Op]) -> Self {
        let mut next = self.clone();
        for op in ops {
            match op {
                Op::Create(_) => {}
                Op::Enable { rule, on } => next.change(
                    rule,
                    Some(Rule {
                        enabled: *on,
                        ..rule.clone()
                    }),
                ),
                Op::Update { old, new } => next.change(old, Some(new.clone())),
                Op::Delete(rule) => next.change(rule, None),
                Op::Recreate(rule) => {
                    let deleted = |known: &Changed| known.now.is_none();
                    let is_it = |known: &Changed| known.before.is_same(rule);
                    let exact = next.changed.iter().position(|k| deleted(k) && is_it(k));
                    if let Some(index) = exact {
                        next.changed.remove(index);
                    }
                }
                Op::Move { .. } | Op::Copy { .. } => next.follow(op),
            }
        }
        next
    }

    /// The same for changes that only keep up with an update of the program. They are
    /// not worth taking back: the old version is gone.
    pub fn after_update(&self, ops: &[Op]) -> Self {
        let mut next = self.clone();
        for op in ops {
            next.follow(op);
        }
        next
    }

    fn position(&self, rule: &Rule) -> Option<usize> {
        self.changed.iter().position(|known| {
            let now = known.now.as_ref();
            now.is_some_and(|now| now.is_same(rule))
        })
    }

    fn change(&mut self, from: &Rule, to: Option<Rule>) {
        if from.grouping == ARGUS_GROUP {
            return;
        }
        let index = self.position(from).unwrap_or_else(|| {
            self.changed.push(Changed {
                before: from.clone(),
                now: None,
            });
            self.changed.len() - 1
        });
        let known = &mut self.changed[index];
        known.now = to;
        if known
            .now
            .as_ref()
            .is_some_and(|now| now.is_same(&known.before))
        {
            self.changed.remove(index);
        }
    }

    fn follow(&mut self, op: &Op) {
        let (Op::Move { rule, .. } | Op::Copy { rule, .. } | Op::Delete(rule)) = op else {
            return;
        };
        let Some(index) = self.position(rule) else {
            return;
        };
        let moved = |known: &Changed, program: &Path| {
            let there = |rule: &Rule| Rule {
                program: Some(program.to_owned()),
                missing: false,
                ..rule.clone()
            };
            Changed {
                before: there(&known.before),
                now: known.now.as_ref().map(there),
            }
        };
        match op {
            Op::Move { program, .. } => {
                self.changed[index] = moved(&self.changed[index], program);
            }
            Op::Copy { program, .. } => {
                let copy = moved(&self.changed[index], program);
                self.changed.push(copy);
            }
            _ => {
                self.changed.remove(index);
            }
        }
    }

    /// Takes over how Windows has written the rules down.
    pub fn settled(mut self, rules: &[Rule]) -> Self {
        for known in &mut self.changed {
            if let Some(rule) = known.now.as_ref().and_then(|now| current(rules, now)) {
                known.now = Some(rule.clone());
            }
        }
        self
    }

    /// What is true after changes that failed, perhaps halfway: of what was known
    /// before and what was to come, that which the rules show.
    pub fn after_failure(self, earlier: &Self, rules: &[Rule]) -> Self {
        let mut kept: Vec<Changed> = Vec::new();
        for known in self.changed.into_iter().chain(earlier.changed.clone()) {
            if known.holds(rules) && !kept.iter().any(|k| k.before.is_same(&known.before)) {
                kept.push(known);
            }
        }
        Self { changed: kept }.settled(rules)
    }

    /// How to get back to the rules from before Argus, for these programs, or for
    /// every rule. The rules of others come first: a block returns before the rule of
    /// Argus that did its work is gone.
    pub fn restore(&self, rules: &[Rule], programs: Option<&[&Path]>) -> Restoring {
        let concerns = |rule: &Rule| {
            programs.is_none_or(|programs| {
                let program = rule.program.as_deref();
                program.is_some_and(|p| programs.iter().any(|wanted| same_image(wanted, p)))
            })
        };
        let mut plan = Restoring::default();
        for known in self.changed.iter().filter(|known| concerns(&known.before)) {
            let before = &known.before;
            let op = match &known.now {
                None if rules.iter().any(|rule| rule.is_same(before)) => continue,
                None => Op::Recreate(before.clone()),
                Some(now) => {
                    let Some(live) = current(rules, now) else {
                        if !rules.iter().any(|rule| rule.is_same(before)) {
                            plan.lost += 1;
                        }
                        continue;
                    };
                    let only_switched = Rule {
                        enabled: before.enabled,
                        ..live.clone()
                    };
                    if only_switched.is_same(before) {
                        Op::Enable {
                            rule: live.clone(),
                            on: before.enabled,
                        }
                    } else {
                        Op::Update {
                            old: live.clone(),
                            new: before.clone(),
                        }
                    }
                }
            };
            plan.others += 1;
            plan.ops.push(op);
        }
        for rule in rules {
            if rule.grouping == ARGUS_GROUP && access(rule) == Access::Full && concerns(rule) {
                plan.own += 1;
                plan.ops.push(Op::Delete(rule.clone()));
            }
        }
        plan
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::firewall::{
        Allowance, Defaults, Direction, Memory, perform, plan_allowance, undo,
    };

    const APP: &str = r"C:\app\a.exe";
    const OTHER: &str = r"C:\other\b.exe";

    fn foreign(program: &str, direction: Direction, allow: bool) -> Rule {
        Rule {
            raw_name: format!("installer {direction:?} {allow}"),
            name: format!("installer {direction:?} {allow}"),
            program: Some(program.into()),
            direction,
            allow,
            ..Rule::default()
        }
    }

    fn start() -> Vec<Rule> {
        vec![
            foreign(APP, Direction::Outbound, false),
            foreign(APP, Direction::Inbound, true),
            foreign(OTHER, Direction::Outbound, false),
        ]
    }

    /// A firewall with the notes that belong to it.
    struct Desk {
        memory: Memory,
        originals: Originals,
    }

    impl Desk {
        fn new(rules: Vec<Rule>) -> Self {
            Self {
                memory: Memory::new(rules),
                originals: Originals::default(),
            }
        }

        fn write(&mut self, ops: &[Op]) {
            perform(&mut self.memory, ops).unwrap();
            let rules = self.memory.snapshot();
            self.originals = self.originals.after(ops).settled(&rules);
        }

        fn choose(&mut self, program: &str, allowance: Allowance) {
            let defaults = Defaults {
                blocks_outbound: true,
                has_vpn_rules: false,
            };
            let rules = self.memory.snapshot();
            let path = Path::new(program);
            let ops = plan_allowance(&rules, path, "App", allowance, false, defaults).unwrap();
            self.write(&ops);
        }

        fn restore(&mut self, programs: Option<&[&Path]>) -> Restoring {
            let plan = self.originals.restore(&self.memory.snapshot(), programs);
            self.write(&plan.ops);
            plan
        }

        fn is(&self, wanted: &[Rule]) -> bool {
            let rules = self.memory.snapshot();
            rules.len() == wanted.len() && wanted.iter().all(|w| rules.iter().any(|r| r.is_same(w)))
        }
    }

    #[test]
    fn many_changes_later_the_rules_can_be_as_they_were_before_argus() {
        let mut desk = Desk::new(start());
        for allowance in Allowance::ALL.into_iter().chain(Allowance::ALL) {
            desk.choose(APP, allowance);
            desk.choose(OTHER, allowance);
        }
        // Survives a restart.
        let text = serde_json::to_string(&desk.originals).unwrap();
        desk.originals = serde_json::from_str(&text).unwrap();

        desk.restore(None);
        assert!(desk.is(&start()), "{:#?}", desk.memory.snapshot());
        assert_eq!(desk.originals, Originals::default());
        assert_eq!(desk.restore(None), Restoring::default());
    }

    #[test]
    fn restoring_one_program_leaves_the_others_alone() {
        let mut desk = Desk::new(start());
        desk.choose(APP, Allowance::Free);
        desk.choose(OTHER, Allowance::Free);
        let other = |desk: &Desk| -> Vec<Rule> {
            let rules = desk.memory.snapshot().into_iter();
            rules
                .filter(|r| r.program.as_deref() == Some(Path::new(OTHER)))
                .collect()
        };
        let before = other(&desk);

        desk.restore(Some(&[Path::new(APP)]));
        assert_eq!(other(&desk), before);
        desk.restore(Some(&[Path::new(OTHER)]));
        assert!(desk.is(&start()));
    }

    #[test]
    fn a_deleted_and_an_edited_rule_come_back_and_restoring_can_be_undone() {
        let mut desk = Desk::new(start());
        let rules = start();
        let edited = Rule {
            remote_addresses: "192.0.2.1".into(),
            enabled: false,
            ..rules[0].clone()
        };
        desk.write(&[
            Op::Update {
                old: rules[0].clone(),
                new: edited,
            },
            Op::Delete(rules[1].clone()),
        ]);
        let changed = desk.memory.snapshot();

        let plan = desk.restore(None);
        assert_eq!((plan.own, plan.others, plan.lost), (0, 2, 0));
        assert!(desk.is(&start()));

        let back = undo(&plan.ops, &desk.memory.snapshot()).unwrap();
        desk.write(&back);
        assert!(desk.is(&changed));
        desk.restore(None);
        assert!(desk.is(&start()));
    }

    #[test]
    fn a_rule_that_somebody_else_changed_since_is_left_alone() {
        let mut desk = Desk::new(start());
        let block = start()[0].clone();
        desk.write(&[Op::Enable {
            rule: block.clone(),
            on: false,
        }]);
        let mut rules = desk.memory.snapshot();
        rules.retain(|rule| rule.raw_name != block.raw_name || rule.program != block.program);
        desk.memory = Memory::new(rules.clone());

        let plan = desk.restore(None);
        assert_eq!((plan.ops.len(), plan.lost), (0, 1));
        assert!(desk.is(&rules));
    }

    #[test]
    fn an_update_of_the_program_takes_the_notes_along() {
        let mut desk = Desk::new(start());
        let block = start()[0].clone();
        desk.write(&[Op::Enable {
            rule: block.clone(),
            on: false,
        }]);
        let off = Rule {
            enabled: false,
            ..block.clone()
        };
        let new = std::path::PathBuf::from(r"C:\app-2\a.exe");
        let there = |rule: &Rule| Rule {
            program: Some(new.clone()),
            ..rule.clone()
        };
        let copied = desk.originals.after_update(&[Op::Copy {
            rule: off.clone(),
            program: new.clone(),
        }]);
        let originals = copied.after_update(&[Op::Delete(off.clone())]);
        let moved = desk.originals.after_update(&[Op::Move {
            rule: off.clone(),
            program: new.clone(),
        }]);
        assert_eq!(originals, moved);

        let plan = moved.restore(&[there(&off)], None);
        let wanted = Op::Enable {
            rule: there(&off),
            on: true,
        };
        assert_eq!(plan.ops, [wanted]);
        // Clearing up after an old version is no change that anyone made.
        let nothing = Originals::default().after_update(&[Op::Delete(block)]);
        assert_eq!(nothing, Originals::default());
    }

    #[test]
    fn a_change_that_failed_is_not_noted() {
        let rules = start();
        let first = Op::Enable {
            rule: rules[0].clone(),
            on: false,
        };
        let known = Originals::default().after(std::slice::from_ref(&first));
        let mut after_first = rules.clone();
        after_first[0].enabled = false;

        // The second change did not happen, the first one did.
        let planned = known.after(&[Op::Delete(rules[1].clone())]);
        assert_eq!(planned.after_failure(&known, &after_first), known);
        // Of two changes, only the first happened.
        let both = Originals::default().after(&[first, Op::Delete(rules[1].clone())]);
        let kept = both.after_failure(&Originals::default(), &after_first);
        assert_eq!(kept, known);
        // The way back did not happen.
        let back = known.after(&known.restore(&after_first, None).ops);
        assert_eq!(back, Originals::default());
        assert_eq!(back.after_failure(&known, &after_first), known);
    }
}
