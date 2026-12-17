//! Microsoft Store (MSIX) apps. Their folder, `...\WindowsApps\Name_1.2.3.0_x64__id\`,
//! changes with every update, so the app is identified by its AUMID,
//! `PackageFamilyName!AppId`, and the rules cover the whole folder of the current
//! version.

use std::fs;
use std::path::{Path, PathBuf};

use super::{ProtectedApp, fold_case, same_image};

/// Where the current version of a package is installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageFolder {
    /// `Name_1.2.3.0_x64__publisherid`. It changes when the version does.
    pub full_name: String,
    pub root: PathBuf,
}

/// Keeps a scan of a huge or hostile folder bounded.
const MAX_DEPTH: usize = 8;
const MAX_FOLDERS: usize = 5000;
const MAX_IMAGES: usize = 512;

/// What is computed from the installed package. It is never written to
/// `config.toml`, and two configurations that differ only in this are equal.
#[derive(Debug, Clone, Default)]
pub struct Followed {
    current: Option<PackageFolder>,
    /// Every executable of `current`.
    images: Vec<PathBuf>,
    /// Older versions, which stay covered while they exist, since a process started
    /// from one may still be running after an update.
    retired: Vec<Retired>,
}

#[derive(Debug, Clone)]
struct Retired {
    root: PathBuf,
    images: Vec<PathBuf>,
}

impl PartialEq for Followed {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for Followed {}

impl Followed {
    pub(super) fn images(&self) -> impl Iterator<Item = &PathBuf> {
        let retired = self.retired.iter().flat_map(|old| &old.images);
        self.images.iter().chain(retired)
    }
}

/// Checks the form `PackageFamilyName!AppId`, for example
/// `Microsoft.WindowsCalculator_8wekyb3d8bbwe!App`.
pub fn validate_aumid(aumid: &str) -> Result<(), String> {
    let invalid = || {
        tf!(
            "“{aumid}” does not look like the identifier of a Store app",
            aumid
        )
    };
    let Some((family, app)) = aumid.split_once('!') else {
        return Err(invalid());
    };
    let plain = |text: &str| {
        !text.is_empty()
            && text
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    };
    let (name, publisher) = family.split_once('_').unwrap_or_default();
    let is_family = plain(name) && plain(publisher) && !publisher.contains('_');
    if aumid.len() > 256 || !is_family || !plain(app) {
        return Err(invalid());
    }
    Ok(())
}

/// `Microsoft.WindowsCalculator_8wekyb3d8bbwe` for the example above.
pub fn family_of(aumid: &str) -> Option<&str> {
    aumid.split_once('!').map(|(family, _)| family)
}

/// The family of a full name such as `Name_1.2.3.0_x64__publisherid`.
pub(super) fn family_of_full_name(full_name: &str) -> Option<String> {
    let parts: Vec<_> = full_name.split('_').collect();
    match parts.as_slice() {
        [name, _, _, _, publisher] if !name.is_empty() => Some(format!("{name}_{publisher}")),
        _ => None,
    }
}

/// The newest of the main packages of one family. Resource packages, which hold
/// languages or scales and have no executables, are ignored.
pub fn newest(full_names: &[String]) -> Option<&String> {
    let version = |name: &str| -> Vec<u32> {
        let text = name.split('_').nth(1).unwrap_or_default();
        text.split('.').map(|n| n.parse().unwrap_or(0)).collect()
    };
    let is_main = |name: &&String| name.split('_').nth(3).is_some_and(str::is_empty);
    full_names
        .iter()
        .filter(is_main)
        .max_by_key(|name| version(name))
}

/// The folder of the package that `path` lies in, and the rest of the path.
fn split_package_path(path: &Path, family: &str) -> Option<(PathBuf, PathBuf)> {
    path.ancestors().find_map(|folder| {
        let name = folder.file_name()?.to_str()?;
        let found = family_of_full_name(name)?;
        (fold_case(&found) == fold_case(family)).then_some(())?;
        Some((
            folder.to_owned(),
            path.strip_prefix(folder).ok()?.to_owned(),
        ))
    })
}

/// Every `.exe` in the folder, sorted.
pub fn executables(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![(root.to_owned(), 0)];
    let mut folders = 0;
    while let Some((folder, depth)) = pending.pop() {
        folders += 1;
        if folders > MAX_FOLDERS || found.len() >= MAX_IMAGES {
            log::warn!(
                "{}",
                tf!(
                    "{} has too many files, not all of them were looked at",
                    root.display()
                )
            );
            break;
        }
        let Ok(entries) = fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() && depth < MAX_DEPTH {
                pending.push((path, depth + 1));
            } else if kind.is_file() && has_exe_extension(&path) {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

fn has_exe_extension(path: &Path) -> bool {
    path.extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"))
}

impl ProtectedApp {
    /// For an app from the Store: switches `path` into the folder of the installed
    /// version, and covers every executable there. The folder is scanned only when
    /// the version changes. Returns whether the covered images changed.
    pub(super) fn follow_package(
        &mut self,
        resolve: &dyn Fn(&str) -> Option<PackageFolder>,
    ) -> bool {
        let Some(family) = self.package.as_deref().and_then(family_of) else {
            return false;
        };
        let forgot = self.followed.forget_removed();
        let Some(folder) = resolve(family) else {
            // Uninstalled, or not readable now: nothing to switch to.
            return forgot;
        };
        if self.followed.current.as_ref() == Some(&folder) {
            return forgot;
        }

        let family = family.to_owned();
        if let Some(old) = self.followed.current.take() {
            let images = std::mem::take(&mut self.followed.images);
            self.followed.retired.push(Retired {
                root: old.root,
                images,
            });
        }
        let mut images = executables(&folder.root);
        if let Some((root, relative)) = split_package_path(&self.path, &family)
            && root != folder.root
        {
            let moved = folder.root.join(relative);
            if moved.is_file() {
                // The old version of the main program may still be running.
                let old = std::mem::replace(&mut self.path, moved);
                self.followed.retire_image(&root, old);
            }
        }
        images.retain(|image| !same_image(image, &self.path));
        // One file that Windows does not let us open would make every filter fail, for
        // the other apps too.
        images.retain(|image| {
            let readable = image.canonicalize().is_ok();
            if !readable {
                log::warn!(
                    "{}",
                    tf!(
                        "{} cannot be opened, the rules do not cover it",
                        image.display()
                    )
                );
            }
            readable
        });
        self.followed.images = images;
        self.followed.current = Some(folder);
        // The old version may be gone already, and a missing file fails every apply.
        self.followed.forget_removed();
        true
    }
}

impl Followed {
    /// Drops old versions that were deleted. Returns whether anything went.
    fn forget_removed(&mut self) -> bool {
        let before = self
            .retired
            .iter()
            .map(|old| old.images.len())
            .sum::<usize>();
        self.retired.retain(|old| old.root.is_dir());
        for old in &mut self.retired {
            old.images.retain(|image| image.is_file());
        }
        self.retired.retain(|old| !old.images.is_empty());
        before
            != self
                .retired
                .iter()
                .map(|old| old.images.len())
                .sum::<usize>()
    }

    fn retire_image(&mut self, root: &Path, image: PathBuf) {
        match self.retired.iter_mut().find(|old| old.root == root) {
            Some(old) => old.images.push(image),
            None => self.retired.push(Retired {
                root: root.to_owned(),
                images: vec![image],
            }),
        }
    }
}

/// The installed version of a package family, or `None` if there is none or the
/// system cannot say.
pub(super) fn installed(family: &str) -> Option<PackageFolder> {
    #[cfg(windows)]
    return crate::windows_backend::installed_package(family);
    #[cfg(not(windows))]
    {
        let _ = family;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AUMID: &str = "Vendor.App_8wekyb3d8bbwe!App";

    fn folder(root: &Path, version: &str) -> PathBuf {
        let name = format!("Vendor.App_{version}_x64__8wekyb3d8bbwe");
        let folder = root.join(name);
        fs::create_dir_all(folder.join("bin")).unwrap();
        fs::write(folder.join("app.exe"), "").unwrap();
        fs::write(folder.join("bin").join("helper.EXE"), "").unwrap();
        fs::write(folder.join("readme.txt"), "").unwrap();
        folder
    }

    fn resolver(root: &Path) -> impl Fn(&str) -> Option<PackageFolder> {
        let root = root.to_owned();
        move |family| {
            assert_eq!(family, "Vendor.App_8wekyb3d8bbwe");
            let mut names: Vec<String> = fs::read_dir(&root)
                .unwrap()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            let name = newest(&names)?.clone();
            Some(PackageFolder {
                root: root.join(&name),
                full_name: name,
            })
        }
    }

    #[test]
    fn aumids_are_validated() {
        assert!(validate_aumid(AUMID).is_ok());
        assert!(validate_aumid("A-b.c_x1!My.App_1").is_ok());
        for bad in [
            "",
            "!",
            "Vendor.App_8wekyb3d8bbwe",
            "Vendor.App_8wekyb3d8bbwe!",
            "!App",
            "Vendor.App!App",
            "_pub!App",
            "Name_!App",
            "a_b!c!d",
            "a_b_c!App",
            "a b_c!App",
            r"a\b_c!App",
            "a_b!Ap p",
            "a_b!Äpp",
        ] {
            assert!(validate_aumid(bad).is_err(), "{bad}");
        }
        assert_eq!(family_of(AUMID), Some("Vendor.App_8wekyb3d8bbwe"));
    }

    #[test]
    fn the_newest_main_package_wins() {
        let names: Vec<String> = [
            "A_1.9.0.0_x64__p",
            "A_1.10.0.0_x64__p",
            "A_9.0.0.0_neutral_split.scale-200_p",
            "A_1.2.0.0_x86__p",
        ]
        .map(String::from)
        .into();
        assert_eq!(newest(&names).unwrap(), "A_1.10.0.0_x64__p");
        assert!(newest(&[]).is_none());
        assert_eq!(
            family_of_full_name("A_1.9.0.0_x64__p").as_deref(),
            Some("A_p")
        );
    }

    #[test]
    fn an_update_moves_the_app_and_covers_the_new_folder() {
        let root = tempfile::tempdir().unwrap();
        let old = folder(root.path(), "1.0.0.0");
        let mut app = ProtectedApp::new("a".into(), old.join("app.exe"));
        app.package = Some(AUMID.into());
        let resolve = resolver(root.path());

        // The first look scans the folder, later ones do not.
        assert!(app.follow_package(&resolve));
        assert!(!app.follow_package(&resolve));
        assert_eq!(app.path, old.join("app.exe"));
        let images: Vec<_> = app.images().cloned().collect();
        assert_eq!(
            images,
            [old.join("app.exe"), old.join("bin").join("helper.EXE")]
        );
        fs::write(old.join("late.exe"), "").unwrap();
        assert!(!app.follow_package(&resolve), "cached by the full name");
        assert_eq!(app.images().count(), 2);

        let new = folder(root.path(), "1.1.0.0");
        assert!(app.follow_package(&resolve) && !app.follow_package(&resolve));
        assert_eq!(app.path, new.join("app.exe"));
        let images: Vec<_> = app.images().cloned().collect();
        assert!(images.contains(&new.join("bin").join("helper.EXE")));
        assert!(
            images.contains(&old.join("app.exe")),
            "old one may still run"
        );
        assert_eq!(images.len(), 4);

        // An update that deletes files, then the whole old folder.
        fs::remove_file(old.join("bin").join("helper.EXE")).unwrap();
        assert!(app.follow_package(&resolve));
        assert_eq!(app.images().count(), 3);
        fs::remove_dir_all(&old).unwrap();
        assert!(app.follow_package(&resolve));
        assert_eq!(app.images().count(), 2);
        assert!(app.images().all(|image| image.starts_with(&new)));
    }

    #[test]
    fn an_app_updated_while_argus_was_off_moves_at_once() {
        let root = tempfile::tempdir().unwrap();
        let old = folder(root.path(), "1.0.0.0");
        let mut app = ProtectedApp::new("a".into(), old.join("app.exe"));
        app.package = Some(AUMID.into());
        fs::remove_dir_all(&old).unwrap();
        let new = folder(root.path(), "2.0.0.0");
        assert!(app.follow_package(&resolver(root.path())));
        assert_eq!(app.path, new.join("app.exe"));
        // Nothing of the vanished version is left to make filters fail.
        assert!(app.images().all(|image| image.is_file()));
        assert_eq!(app.images().count(), 2);
    }

    #[test]
    fn computed_images_are_neither_saved_nor_compared() {
        let root = tempfile::tempdir().unwrap();
        let folder = folder(root.path(), "1.0.0.0");
        let plain = ProtectedApp::new("a".into(), folder.join("app.exe"));
        let mut followed = plain.clone();
        followed.package = Some(AUMID.into());
        let mut other = followed.clone();
        other.follow_package(&resolver(root.path()));
        assert_ne!(plain, followed);
        assert_eq!(followed, other);
        assert!(other.helpers.is_empty());
    }

    #[test]
    fn an_uninstalled_package_is_left_alone() {
        let root = tempfile::tempdir().unwrap();
        let path = root
            .path()
            .join("Vendor.App_1.0.0.0_x64__8wekyb3d8bbwe/app.exe");
        let mut app = ProtectedApp::new("a".into(), path.clone());
        app.package = Some(AUMID.into());
        assert!(!app.follow_package(&|_| None));
        assert_eq!(app.path, path);
        assert_eq!(app.images().count(), 1);
        // Not a Store app at all.
        app.package = None;
        assert!(!app.follow_package(&|_| panic!("not asked")));
    }

    #[cfg(windows)]
    #[test]
    fn a_package_path_is_split_at_its_folder() {
        let path = Path::new(
            r"C:\Program Files\WindowsApps\Vendor.App_1.0.0.0_x64__8wekyb3d8bbwe\bin\app.exe",
        );
        let (root, rest) = split_package_path(path, "Vendor.App_8wekyb3d8bbwe").unwrap();
        assert!(root.ends_with("Vendor.App_1.0.0.0_x64__8wekyb3d8bbwe"));
        assert_eq!(rest, Path::new("bin").join("app.exe"));
        assert!(split_package_path(path, "Other.App_8wekyb3d8bbwe").is_none());
    }
}
