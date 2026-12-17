//! Programs whose folder changes with every version, and the rules of Windows
//! Defender Firewall that have to follow them. Such a rule names one full path, so
//! after an update it silently stops doing anything.

use std::path::{Component, Path, PathBuf};

use serde::Deserialize;

use super::package::{family_of_full_name, installed};
use super::{fold_case, same_image};

/// What stays the same about such a program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Home {
    /// The family name of a package from the Store.
    Package(String),
    /// The folder that holds one folder per version: `app-1.2.3` next to the
    /// `Update.exe` that installs them, or `120.0.1.2` next to the program that
    /// starts the newest one, as browsers do it.
    Folder(PathBuf),
}

/// The programs of one app whose firewall rules are kept up to date.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawFirewallApp")]
pub struct FirewallApp {
    pub name: String,
    pub home: Home,
    /// Relative to the folder of the installed version.
    pub programs: Vec<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFirewallApp {
    name: String,
    package: Option<String>,
    folder: Option<PathBuf>,
    programs: Vec<PathBuf>,
}

impl TryFrom<RawFirewallApp> for FirewallApp {
    type Error = String;

    fn try_from(raw: RawFirewallApp) -> Result<Self, String> {
        let fail = |text: &str| Err(tf!("firewall rules for “{}”: {text}", raw.name, text));
        let home = match (raw.package, raw.folder) {
            (Some(family), None) if is_family(&family) => Home::Package(family),
            (None, Some(folder)) if folder.is_absolute() => Home::Folder(folder),
            _ => return fail(t!("give `package`, or a full path in `folder`")),
        };
        let is_inside = |path: &PathBuf| {
            let mut parts = path.components();
            path.file_name().is_some() && parts.all(|part| matches!(part, Component::Normal(_)))
        };
        if raw.programs.is_empty() || !raw.programs.iter().all(is_inside) {
            return fail(t!(
                "`programs` needs paths inside the folder of the program"
            ));
        }
        Ok(Self {
            name: raw.name,
            home,
            programs: raw.programs,
        })
    }
}

/// `Name_publisherid`.
fn is_family(text: &str) -> bool {
    let plain = |text: &str| {
        let allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-');
        !text.is_empty() && text.chars().all(allowed)
    };
    text.split_once('_')
        .is_some_and(|(name, publisher)| plain(name) && plain(publisher))
}

impl Home {
    /// The home of a program, and its place inside the folder of a version. The
    /// version itself need not exist any more.
    pub fn of(program: &Path) -> Option<(Self, PathBuf)> {
        program.ancestors().skip(1).find_map(|folder| {
            let name = folder.file_name()?.to_str()?;
            let parent = folder.parent()?;
            let home = if parent.file_name().is_some_and(is_store) {
                Self::Package(family_of_full_name(name)?)
            } else {
                number(name)?;
                let is_home = if name.starts_with("app-") {
                    parent.join("Update.exe").is_file()
                } else {
                    has_program(parent)
                };
                if !is_home {
                    return None;
                }
                Self::Folder(parent.to_owned())
            };
            let relative = program.strip_prefix(folder).ok()?;
            Some((home, relative.to_owned()))
        })
    }

    /// The folders of the installed versions, the newest one first.
    fn versions(&self) -> Vec<PathBuf> {
        match self {
            Self::Package(family) => installed(family).map(|now| now.root).into_iter().collect(),
            Self::Folder(folder) => {
                let entries = std::fs::read_dir(folder).into_iter().flatten().flatten();
                let mut found: Vec<_> = entries
                    .filter_map(|entry| Some((number(entry.file_name().to_str()?)?, entry.path())))
                    .collect();
                found.sort();
                found.into_iter().rev().map(|(_, path)| path).collect()
            }
        }
    }

    /// The folder of the newest version. `None` if there is none or the system cannot
    /// say.
    pub fn current(&self) -> Option<PathBuf> {
        self.versions().into_iter().next()
    }

    /// Where one of its programs is in the newest version that has it.
    pub fn locate(&self, relative: &Path) -> Option<PathBuf> {
        let mut paths = self.versions().into_iter().map(|v| v.join(relative));
        paths.find(|path| path.is_file())
    }

    pub fn is_same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Package(a), Self::Package(b)) => fold_case(a) == fold_case(b),
            (Self::Folder(a), Self::Folder(b)) => same_image(a, b),
            _ => false,
        }
    }
}

fn is_store(folder: &std::ffi::OsStr) -> bool {
    folder.eq_ignore_ascii_case("WindowsApps")
}

/// `[1, 0, 9]` for `app-1.0.9`, and `[120, 0, 1, 2]` for `120.0.1.2`.
fn number(folder: &str) -> Option<Vec<u32>> {
    let squirrel = folder.strip_prefix("app-");
    let parts = squirrel.unwrap_or(folder).split('.');
    let number: Vec<u32> = parts.map(|part| part.parse().ok()).collect::<Option<_>>()?;
    (squirrel.is_some() || number.len() == 4).then_some(number)
}

fn has_program(folder: &Path) -> bool {
    let entries = std::fs::read_dir(folder).into_iter().flatten().flatten();
    let mut names = entries.map(|entry| PathBuf::from(entry.file_name()));
    names.any(|name| {
        name.extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
    })
}

/// Whether the file of an older version can still be started: a browser unpacks the
/// new version long before it switches to it.
pub fn may_still_start(program: &Path) -> bool {
    matches!(Home::of(program), Some((Home::Folder(_), _))) && program.is_file()
}

/// Whether two paths are one program in different versions.
pub fn is_other_version(a: &Path, b: &Path) -> bool {
    match (Home::of(a), Home::of(b)) {
        (Some((home, relative)), Some((other, same))) => {
            home.is_same(&other) && same_image(&relative, &same) && !same_image(a, b)
        }
        _ => false,
    }
}

/// Where a program has moved with an update. `None` if it is still the newest one,
/// or if nothing replaces it.
pub fn newer_version(program: &Path) -> Option<PathBuf> {
    let (home, relative) = Home::of(program)?;
    let now = home.locate(&relative)?;
    (!same_image(&now, program)).then_some(now)
}

impl FirewallApp {
    pub fn covers(&self, program: &Path) -> bool {
        Home::of(program).is_some_and(|(home, relative)| {
            self.home.is_same(&home) && self.programs.iter().any(|p| same_image(p, &relative))
        })
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn a_store_path_is_split_without_looking_at_the_disk() {
        let old = r"C:\Program Files\WindowsApps\Vendor.App_1.0.0.0_x64__abc\app\resources\svc.exe";
        let (home, relative) = Home::of(Path::new(old)).unwrap();
        assert_eq!(home, Home::Package("Vendor.App_abc".into()));
        assert_eq!(relative, Path::new(r"app\resources\svc.exe"));
        let new = old.replace("1.0.0.0", "1.2.0.0");
        assert!(is_other_version(Path::new(old), Path::new(&new)));
        assert!(!is_other_version(Path::new(old), Path::new(old)));
        for other in [
            new.replace("svc", "main"),
            new.replace("abc", "xyz"),
            new.replace("WindowsApps", "Apps"),
        ] {
            assert!(
                !is_other_version(Path::new(old), Path::new(&other)),
                "{other}"
            );
        }
    }

    #[test]
    fn browsers_keep_their_versions_next_to_the_program() {
        let root = tempfile::tempdir().unwrap();
        let install = |version: &str| {
            let file = root.path().join(version).join("helper.exe");
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(&file, "").unwrap();
            file
        };
        let (old, new) = (install("99.0.1.2"), install("120.0.1.2"));
        install("2024.5");
        assert_eq!(newer_version(&old), None, "no program next to it");
        std::fs::write(root.path().join("browser.exe"), "").unwrap();
        assert_eq!(newer_version(&old), Some(new.clone()));
        assert_eq!(newer_version(&new), None);
        assert!(may_still_start(&old));
        std::fs::remove_file(&old).unwrap();
        assert!(!may_still_start(&old));
        assert_eq!(newer_version(&old), Some(new));
        assert_eq!(Home::of(&root.path().join("browser.exe")), None);
    }

    #[test]
    fn the_newest_version_that_has_the_program_counts() {
        let root = tempfile::tempdir().unwrap();
        let install = |version: &str, file: &str| {
            let file = root.path().join(version).join("bin").join(file);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(&file, "").unwrap();
            file
        };
        let old = install("app-1.0.9", "a.exe");
        let new = install("app-1.0.10", "a.exe");
        install("app-1.1.0", "other.exe");
        assert_eq!(newer_version(&old), None, "no such installer");
        std::fs::write(root.path().join("Update.exe"), "").unwrap();
        assert_eq!(newer_version(&old), Some(new.clone()));
        assert_eq!(newer_version(&new), None);
        assert!(is_other_version(&old, &new));
        std::fs::remove_dir_all(root.path().join("app-1.0.9")).unwrap();
        assert_eq!(newer_version(&old), Some(new));
    }
}
