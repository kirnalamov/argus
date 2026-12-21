//! The rules sorted by who they are for, and the plain words around them.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use super::{Outbound, Rule, Scope};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Program,
    AllPrograms,
    Services,
    Stores,
    Users,
}

impl Kind {
    /// The title of a group that is no single program.
    pub fn title(self) -> &'static str {
        match self {
            Self::Program => "",
            Self::AllPrograms => t!("All programs"),
            Self::Services => t!("Windows services"),
            Self::Stores => t!("Apps from the Microsoft Store"),
            Self::Users => t!("Certain users"),
        }
    }

    pub fn hint(self) -> &'static str {
        match self {
            Self::Program => "",
            Self::AllPrograms => t!("Rules that name no program and concern all of them"),
            Self::Services => t!("Background services of the system: DNS, updates, sharing"),
            Self::Stores => t!("Windows apps that are installed from the store"),
            Self::Users => t!("Rules for programs of certain accounts"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub kind: Kind,
    /// Tells one group from another while the page is open.
    pub key: String,
    pub name: String,
    pub program: Option<PathBuf>,
    /// The program of the group is gone from the disk.
    pub missing: bool,
    /// Indices into the list of rules.
    pub rules: Vec<usize>,
}

/// The rules that `keep` accepts, by index and rule, one group per program, then the groups of rules
/// that are not about one program. `name_of` says what a program is called.
pub fn group_rules(
    rules: &[Rule],
    keep: impl Fn(usize, &Rule) -> bool,
    name_of: impl Fn(&Path) -> String,
) -> Vec<Group> {
    let mut groups: Vec<Group> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for (number, rule) in rules
        .iter()
        .enumerate()
        .filter(|(number, rule)| keep(*number, rule))
    {
        let (kind, program) = match (&rule.scope, &rule.program) {
            (Scope::Service(_), _) => (Kind::Services, None),
            (Scope::Store(_), _) => (Kind::Stores, None),
            (Scope::Users, _) => (Kind::Users, None),
            (Scope::Normal, None) => (Kind::AllPrograms, None),
            (Scope::Normal, Some(path)) => (Kind::Program, Some(path)),
        };
        let key = match program {
            Some(path) => path.to_string_lossy().to_lowercase(),
            None => kind.title().to_owned(),
        };
        let at = *index.entry(key.clone()).or_insert_with(|| {
            groups.push(Group {
                kind,
                key,
                name: program.map_or_else(|| kind.title().to_owned(), |path| name_of(path)),
                program: program.cloned(),
                missing: rule.missing,
                rules: Vec::new(),
            });
            groups.len() - 1
        });
        groups[at].rules.push(number);
    }
    // Programs by name, then the others in a fixed order.
    groups.sort_by_cached_key(|group| {
        (
            group.kind != Kind::Program,
            group.kind as u8,
            group.name.to_lowercase(),
        )
    });
    groups
}

/// What people call a program: the name that the Start menu gives it, else the
/// name of the file in a readable form.
pub fn program_name(path: &Path, catalog: Option<&str>) -> String {
    if let Some(name) = catalog.filter(|name| !name.is_empty()) {
        return name.to_owned();
    }
    let file = path.file_name().map_or_else(
        || path.to_string_lossy().into_owned(),
        |name| name.to_string_lossy().into_owned(),
    );
    let stem = file
        .strip_suffix(".exe")
        .or(file.strip_suffix(".EXE"))
        .unwrap_or(&file);
    let known = match stem.to_lowercase().as_str() {
        "system" => t!("Windows system"),
        "svchost" => t!("Host for Windows services (svchost)"),
        "lsass" => t!("Local security authority (lsass)"),
        "spoolsv" => t!("Print spooler (spoolsv)"),
        "services" => t!("Windows service manager"),
        "msedge" => "Microsoft Edge",
        "chrome" => "Google Chrome",
        "onedrive" => "OneDrive",
        "firefox" => "Firefox",
        _ => "",
    };
    if !known.is_empty() {
        return known.to_owned();
    }
    let mut letters = stem.chars();
    let first = letters.next().into_iter().flat_map(char::to_uppercase);
    first.chain(letters).collect()
}

/// The answer in a few words, for the row of a program.
pub fn verdict_text(verdict: Outbound) -> &'static str {
    match verdict {
        Outbound::Allowed => t!("Can access the internet"),
        Outbound::Limited => t!("Only some of the ports"),
        Outbound::NoRule => t!("No rule: network closed"),
        Outbound::Blocked => t!("Blocked"),
    }
}

/// The names of the networks that are active now.
pub fn profile_title(bit: i32) -> &'static str {
    match bit {
        1 => t!("domain"),
        2 => t!("private (home)"),
        _ => t!("public"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(program: Option<&str>, scope: Scope) -> Rule {
        Rule {
            program: program.map(Into::into),
            scope,
            ..Rule::default()
        }
    }

    fn name_of(path: &Path) -> String {
        program_name(path, None)
    }

    #[test]
    fn rules_are_grouped_by_program_and_kind() {
        let rules = vec![
            rule(Some(r"C:\B\b.exe"), Scope::Normal),
            rule(None, Scope::Normal),
            rule(Some(r"C:\A\a.exe"), Scope::Normal),
            rule(Some(r"c:\b\B.EXE"), Scope::Normal),
            rule(
                Some(r"C:\Windows\svchost.exe"),
                Scope::Service("dnscache".into()),
            ),
            rule(None, Scope::Store("S-1".into())),
            rule(None, Scope::Users),
            rule(Some(r"C:\skipped.exe"), Scope::Normal),
        ];
        let keep = |_: usize, rule: &Rule| {
            rule.program
                .as_ref()
                .is_none_or(|p| !p.ends_with("skipped.exe"))
        };
        let groups = group_rules(&rules, keep, name_of);
        let summary: Vec<_> = groups
            .iter()
            .map(|group| (group.name.as_str(), group.rules.clone()))
            .collect();
        assert_eq!(
            summary,
            [
                ("A", vec![2]),
                ("B", vec![0, 3]),
                ("All programs", vec![1]),
                ("Windows services", vec![4]),
                ("Apps from the Microsoft Store", vec![5]),
                ("Certain users", vec![6]),
            ]
        );
        assert_eq!(groups[0].kind, Kind::Program);
        assert!(groups[2].program.is_none());
    }

    #[test]
    fn programs_get_readable_names() {
        let name = |path: &str, catalog| program_name(Path::new(path), catalog);
        assert_eq!(name(r"C:\x\firefox.exe", None), "Firefox");
        assert_eq!(
            name(r"C:\x\firefox.exe", Some("Mozilla Firefox")),
            "Mozilla Firefox"
        );
        assert_eq!(name(r"C:\x\MSEDGE.EXE", None), "Microsoft Edge");
        assert_eq!(name("System", None), "Windows system");
        assert_eq!(
            name(r"C:\Windows\System32\svchost.exe", None),
            "Host for Windows services (svchost)"
        );
        assert_eq!(name(r"C:\x\my_tool.exe", None), "My_tool");
        assert_eq!(name(r"C:\x\tool.exe", Some("")), "Tool");
    }

    #[test]
    fn verdicts_use_the_words_of_the_design() {
        assert_eq!(verdict_text(Outbound::Allowed), "Can access the internet");
        assert_eq!(verdict_text(Outbound::Blocked), "Blocked");
        assert_eq!(verdict_text(Outbound::NoRule), "No rule: network closed");
        assert_eq!(verdict_text(Outbound::Limited), "Only some of the ports");
    }
}
