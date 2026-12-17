//! Keeps rules on the right path after a program was updated into a new folder.

use std::path::{Path, PathBuf};

use super::{ARGUS_GROUP, Access, Op, Rule, access, program_name};
use crate::config::{FirewallApp, Home, same_image};

/// Where a program is now. `None` if it has not moved.
pub type Locate<'a> = &'a dyn Fn(&Path) -> Option<PathBuf>;

/// The changes for one app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppUpdate {
    pub name: String,
    pub ops: Vec<Op>,
}

/// Rules made here are always kept up to date, others only if the user wants that.
pub fn is_followed(rule: &Rule, apps: &[FirewallApp]) -> bool {
    let Some(program) = &rule.program else {
        return false;
    };
    access(rule) == Access::Full
        && (rule.grouping == ARGUS_GROUP || apps.iter().any(|app| app.covers(program)))
}

/// The rules that name the folder of an older version, by index, with the path that
/// is right now.
pub fn outdated(rules: &[Rule], locate: Locate<'_>) -> Vec<(usize, PathBuf)> {
    let mut found = Vec::new();
    for (index, rule) in rules.iter().enumerate() {
        if access(rule) == Access::Full
            && let Some(new) = rule.program.as_deref().and_then(locate)
        {
            found.push((index, new));
        }
    }
    found
}

/// What has to be done. A process of the older version may still run, and stays under
/// its rule until it ends. Also says whether there are such processes.
pub fn plan_updates(
    rules: &[Rule],
    apps: &[FirewallApp],
    locate: Locate<'_>,
    runs: &dyn Fn(&Path) -> bool,
) -> (Vec<AppUpdate>, bool) {
    let mut updates: Vec<(Home, AppUpdate)> = Vec::new();
    let mut made: Vec<Rule> = Vec::new();
    let mut must_wait = false;
    for (index, new) in outdated(rules, locate) {
        let rule = &rules[index];
        let Some(old) = rule.program.as_deref().filter(|_| is_followed(rule, apps)) else {
            continue;
        };
        let moved = Rule {
            program: Some(new.clone()),
            missing: false,
            ..rule.clone()
        };
        let mut others = rules.iter().chain(&made);
        let exists = others.any(|other| other.is_same(&moved));
        let still_runs = runs(old);
        must_wait |= still_runs;
        let op = match (still_runs, exists) {
            (true, true) => continue,
            (true, false) => Op::Copy {
                rule: rule.clone(),
                program: new,
            },
            (false, true) => Op::Delete(rule.clone()),
            (false, false) => Op::Move {
                rule: rule.clone(),
                program: new,
            },
        };
        made.push(moved);
        let Some((home, relative)) = Home::of(old) else {
            continue;
        };
        let at = updates.iter().position(|(known, _)| known.is_same(&home));
        let at = at.unwrap_or_else(|| {
            let known = apps.iter().find(|app| app.home.is_same(&home));
            let name = known.map(|app| app.name.clone());
            let update = AppUpdate {
                name: name.unwrap_or_else(|| program_name(&relative, None)),
                ops: Vec::new(),
            };
            updates.push((home, update));
            updates.len() - 1
        });
        updates[at].1.ops.push(op);
    }
    let updates = updates.into_iter().map(|(_, update)| update).collect();
    (updates, must_wait)
}

/// What belongs into the settings for these rules: every followed program, by the
/// package or folder that stays the same. `name_of` says what a program is called.
pub fn followed_apps(
    rules: &[Rule],
    apps: &[FirewallApp],
    name_of: impl Fn(&Path) -> String,
) -> Vec<FirewallApp> {
    let mut found: Vec<FirewallApp> = Vec::new();
    for rule in rules.iter().filter(|rule| is_followed(rule, apps)) {
        let Some((home, relative)) = rule.program.as_deref().and_then(Home::of) else {
            continue;
        };
        let at = found.iter().position(|app| app.home.is_same(&home));
        let at = at.unwrap_or_else(|| {
            let known = apps.iter().find(|app| app.home.is_same(&home));
            let program = rule.program.as_deref().unwrap_or(&relative);
            let name = known.map_or_else(|| name_of(program), |app| app.name.clone());
            found.push(FirewallApp {
                name,
                home: known.map_or(home, |app| app.home.clone()),
                programs: Vec::new(),
            });
            found.len() - 1
        });
        let programs = &mut found[at].programs;
        if !programs.iter().any(|known| same_image(known, &relative)) {
            programs.push(relative);
        }
    }
    for app in &mut found {
        app.programs.sort();
    }
    found.sort_by_cached_key(|app| app.name.to_lowercase());
    found
}

/// The same list with another program, called `name` if its app is new here.
pub fn with_program(mut apps: Vec<FirewallApp>, program: &Path, name: &str) -> Vec<FirewallApp> {
    let Some((home, relative)) = Home::of(program) else {
        return apps;
    };
    if apps.iter().any(|app| app.covers(program)) {
        return apps;
    }
    match apps.iter_mut().find(|app| app.home.is_same(&home)) {
        Some(app) => app.programs.push(relative),
        None => apps.push(FirewallApp {
            name: name.to_owned(),
            home,
            programs: vec![relative],
        }),
    }
    apps
}

pub fn without_program(mut apps: Vec<FirewallApp>, program: &Path) -> Vec<FirewallApp> {
    if let Some((home, relative)) = Home::of(program) {
        for app in apps.iter_mut().filter(|app| app.home.is_same(&home)) {
            app.programs.retain(|known| !same_image(known, &relative));
        }
        apps.retain(|app| !app.programs.is_empty());
    }
    apps
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::gui::firewall::{Direction, Memory, perform};

    fn path(version: &str, file: &str) -> PathBuf {
        let folder = format!(r"C:\Program Files\WindowsApps\Vendor.App_{version}_x64__abc");
        Path::new(&folder).join("app").join(file)
    }

    fn rule(version: &str, file: &str, grouping: &str) -> Rule {
        Rule {
            name: format!("Block {file}"),
            raw_name: format!("Block {file}"),
            grouping: grouping.into(),
            program: Some(path(version, file)),
            allow: false,
            interface_types: "Lan,Wireless".into(),
            edge_traversal: file == "edge.exe",
            direction: if file == "edge.exe" {
                Direction::Inbound
            } else {
                Direction::Outbound
            },
            ..Rule::default()
        }
    }

    /// Version 2 is installed.
    fn locate(old: &Path) -> Option<PathBuf> {
        let (_, relative) = Home::of(old)?;
        let new = path("2.0.0.0", relative.file_name()?.to_str()?);
        (new != old).then_some(new)
    }

    fn app(files: &[&str]) -> FirewallApp {
        FirewallApp {
            name: "App".into(),
            home: Home::Package("Vendor.App_abc".into()),
            programs: files.iter().map(|f| Path::new("app").join(f)).collect(),
        }
    }

    fn update(memory: &mut Memory, apps: &[FirewallApp], runs: bool) -> (usize, bool) {
        let rules = memory.snapshot();
        let (updates, waits) = plan_updates(&rules, apps, &locate, &|_| runs);
        for update in &updates {
            perform(memory, &update.ops).unwrap();
        }
        (updates.len(), waits)
    }

    #[test]
    fn every_followed_rule_moves_to_the_new_version() {
        let mut memory = Memory::new(vec![
            rule("1.0.0.0", "main.exe", ARGUS_GROUP),
            rule("1.0.0.0", "worker.exe", ""),
            rule("1.0.0.0", "foreign.exe", ""),
            Rule {
                raw_name: "IncyKillSwitch-1".into(),
                ..rule("1.0.0.0", "worker.exe", "")
            },
        ]);
        let before = memory.snapshot();
        assert_eq!(
            update(&mut memory, &[app(&["worker.exe"])], false),
            (1, false)
        );
        let after = memory.snapshot();
        assert_eq!(after[0].program, Some(path("2.0.0.0", "main.exe")));
        assert_eq!(after[1].program, Some(path("2.0.0.0", "worker.exe")));
        // Nothing but the path changes, and nobody asked for the others.
        assert_eq!(after[1].interface_types, "Lan,Wireless");
        assert_eq!(after[2..], before[2..]);
        assert_eq!(
            update(&mut memory, &[app(&["worker.exe"])], false),
            (0, false)
        );
    }

    #[test]
    fn a_running_old_version_keeps_its_rule_until_it_ends() {
        let mut memory = Memory::new(vec![rule("1.0.0.0", "edge.exe", ARGUS_GROUP)]);
        assert_eq!(update(&mut memory, &[], true), (1, true));
        let programs = |memory: &Memory| -> Vec<_> {
            let rules = memory.snapshot();
            rules.into_iter().filter_map(|rule| rule.program).collect()
        };
        let both = [path("1.0.0.0", "edge.exe"), path("2.0.0.0", "edge.exe")];
        assert_eq!(programs(&memory), both);
        // Not once more while it runs.
        assert_eq!(update(&mut memory, &[], true), (0, true));
        assert_eq!(update(&mut memory, &[], false), (1, false));
        assert_eq!(programs(&memory), both[1..]);
    }

    #[test]
    fn the_settings_name_what_stays_the_same() {
        let rules = [
            rule("1.0.0.0", "main.exe", ARGUS_GROUP),
            rule("1.0.0.0", "main.exe", ARGUS_GROUP),
            rule("2.0.0.0", "worker.exe", ARGUS_GROUP),
            rule("2.0.0.0", "foreign.exe", ""),
        ];
        let apps = followed_apps(&rules, &[], |_| "App".into());
        assert_eq!(apps, [app(&["main.exe", "worker.exe"])]);
        assert_eq!(followed_apps(&rules, &apps, |_| "?".into()), apps);
        let more = with_program(apps.clone(), &path("1.0.0.0", "foreign.exe"), "?");
        assert_eq!(more[0].programs.len(), 3);
        assert_eq!(without_program(more, &path("2.0.0.0", "foreign.exe")), apps);
        // Forgotten with the last rule.
        assert!(followed_apps(&rules[3..], &apps, |_| "?".into()).is_empty());
    }
}
