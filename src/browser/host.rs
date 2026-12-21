//! Which file the browsers start as the host of the extension.
//!
//! A browser finds the host through a key under `HKEY_CURRENT_USER` that names a
//! manifest, and the manifest names the program. Argus answers only its own file, so
//! the running Argus keeps both in line with itself. What to change is decided here;
//! [`crate::windows_backend`] reads and writes.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use serde_json::json;

use super::{CHROMIUM_ORIGIN, FIREFOX_ID, HOST_NAME};

/// The kinds of manifest: they differ in how they name the extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Chromium,
    Firefox,
}

impl Family {
    pub const ALL: [Self; 2] = [Self::Chromium, Self::Firefox];

    /// The name of its manifest in the folder of Argus.
    pub fn file(self) -> &'static str {
        match self {
            Self::Chromium => "chromium.json",
            Self::Firefox => "firefox.json",
        }
    }

    fn manifest(self, program: &Path) -> String {
        let mut manifest = json!({
            "name": HOST_NAME,
            "description": "Argus",
            "path": program.to_string_lossy(),
            "type": "stdio",
        });
        match self {
            Self::Chromium => manifest["allowed_origins"] = json!([CHROMIUM_ORIGIN]),
            Self::Firefox => manifest["allowed_extensions"] = json!([FIREFOX_ID]),
        }
        format!("{manifest:#}\n")
    }
}

/// Where each browser looks, below the part of the registry that belongs to the user.
/// They look there before `HKEY_LOCAL_MACHINE`, so a stale key there would win.
pub const KEYS: [(&str, Family); 5] = [
    (
        r"Software\Google\Chrome\NativeMessagingHosts\argus.browser",
        Family::Chromium,
    ),
    (
        r"Software\Microsoft\Edge\NativeMessagingHosts\argus.browser",
        Family::Chromium,
    ),
    (
        r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\argus.browser",
        Family::Chromium,
    ),
    (
        r"Software\Chromium\NativeMessagingHosts\argus.browser",
        Family::Chromium,
    ),
    (
        r"Software\Mozilla\NativeMessagingHosts\argus.browser",
        Family::Firefox,
    ),
];

/// What has to be written, manifests first. Empty if everything is right already.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Repair {
    pub manifests: Vec<(PathBuf, String)>,
    pub keys: Vec<(&'static str, PathBuf)>,
}

impl Repair {
    pub fn is_empty(&self) -> bool {
        self.manifests.is_empty() && self.keys.is_empty()
    }
}

/// What makes every browser start `program`, with the manifests in `folder`.
/// `key` reads the manifest that a key names, `file` the text of a manifest.
pub fn repair(
    folder: &Path,
    program: &Path,
    key: impl Fn(&str) -> Option<String>,
    file: impl Fn(&Path) -> Option<String>,
) -> Repair {
    let manifests = Family::ALL
        .into_iter()
        .map(|family| (folder.join(family.file()), family.manifest(program)))
        .filter(|(path, text)| file(path).as_ref() != Some(text))
        .collect();
    let keys = KEYS
        .into_iter()
        .map(|(name, family)| (name, folder.join(family.file())))
        .filter(|(name, path)| {
            !key(name).is_some_and(|value| crate::config::same_image(Path::new(&value), path))
        })
        .collect();
    Repair { manifests, keys }
}

/// The keys to delete with Argus: those that name a manifest of Argus, here or in the
/// folder of the user, where a script put them before Argus registered itself. Any other
/// belongs to somebody else.
pub fn keys_to_remove(key: impl Fn(&str) -> Option<String>) -> Vec<&'static str> {
    KEYS.into_iter()
        .filter(|(name, family)| {
            let own = format!(r"\argus\browser\{}", family.file());
            key(name).is_some_and(|value| value.to_lowercase().ends_with(&own))
        })
        .map(|(name, _)| name)
        .collect()
}

/// Texts that the journal has already: a browser may ask again every few seconds.
#[derive(Default)]
pub struct Told(Mutex<Vec<String>>);

impl Told {
    /// Any program may ask, so the list has an end.
    const MOST: usize = 50;

    pub const fn new() -> Self {
        Self(Mutex::new(Vec::new()))
    }

    /// Whether `text` is new, and belongs into the journal.
    pub fn is_new(&self, text: &str) -> bool {
        let mut told = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if told.len() >= Self::MOST || told.iter().any(|old| old == text) {
            return false;
        }
        told.push(text.to_owned());
        true
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    const FOLDER: &str = r"C:\ProgramData\argus\browser";
    const INSTALLED: &str = r"C:\Program Files\Argus\Argus.exe";

    /// A registry and a disk in memory. The tests never touch the real ones.
    #[derive(Default)]
    struct Computer {
        keys: HashMap<String, String>,
        files: HashMap<PathBuf, String>,
    }

    impl Computer {
        fn repair(&self, program: &str) -> Repair {
            repair(
                Path::new(FOLDER),
                Path::new(program),
                |name| self.keys.get(name).cloned(),
                |path| self.files.get(path).cloned(),
            )
        }

        fn carry_out(&mut self, repair: Repair) {
            self.files.extend(repair.manifests);
            for (name, path) in repair.keys {
                self.keys.insert(name.into(), path.display().to_string());
            }
        }
    }

    #[test]
    fn the_first_start_registers_every_browser_and_the_next_writes_nothing() {
        let mut computer = Computer::default();
        let first = computer.repair(INSTALLED);
        assert_eq!((first.manifests.len(), first.keys.len()), (2, 5));
        computer.carry_out(first);
        assert!(computer.repair(INSTALLED).is_empty());

        let read = |name: &str| -> serde_json::Value {
            serde_json::from_str(&computer.files[&Path::new(FOLDER).join(name)]).unwrap()
        };
        let chromium = read("chromium.json");
        assert_eq!(chromium["name"], "argus.browser");
        assert_eq!(chromium["path"], INSTALLED);
        assert_eq!(chromium["type"], "stdio");
        assert_eq!(
            chromium["allowed_origins"][0],
            "chrome-extension://jeemkeomifchlmkidbpoabilmknopjmm/"
        );
        assert_eq!(chromium["allowed_extensions"], serde_json::Value::Null);
        assert_eq!(read("firefox.json")["allowed_extensions"][0], FIREFOX_ID);
        for (name, family) in KEYS {
            assert!(name.ends_with(&format!(r"\{HOST_NAME}")));
            assert!(computer.keys[name].ends_with(family.file()));
        }
    }

    #[test]
    fn a_registration_left_by_the_former_script_is_repaired() {
        let mut computer = Computer::default();
        computer.carry_out(computer.repair(INSTALLED));
        let chrome = KEYS[0].0;
        let left = r"C:\Users\me\AppData\Local\Argus\browser\chromium.json";
        computer.keys.insert(chrome.into(), left.into());
        let repair = computer.repair(INSTALLED);
        assert!(repair.manifests.is_empty());
        let own = Path::new(FOLDER).join("chromium.json");
        assert_eq!(repair.keys, [(chrome, own)]);
    }

    #[test]
    fn another_argus_takes_the_registration_over() {
        let mut computer = Computer::default();
        computer.carry_out(computer.repair(r"C:\Downloads\Argus.exe"));
        let repair = computer.repair(INSTALLED);
        assert_eq!((repair.manifests.len(), repair.keys.len()), (2, 0));
    }

    #[test]
    fn only_the_keys_of_argus_are_removed() {
        let values = HashMap::from([
            (KEYS[0].0, r"C:\ProgramData\argus\browser\chromium.json"),
            (
                KEYS[1].0,
                r"C:\Users\me\AppData\Local\Argus\browser\chromium.json",
            ),
            (KEYS[2].0, r"C:\other\browser\chromium.json"),
            (KEYS[4].0, r"C:\PROGRAMDATA\Argus\browser\FIREFOX.json"),
        ]);
        let removed = keys_to_remove(|name| values.get(name).map(|&value| value.into()));
        assert_eq!(removed, [KEYS[0].0, KEYS[1].0, KEYS[4].0]);
    }

    #[test]
    fn the_same_refusal_is_told_once() {
        let told = Told::new();
        assert!(told.is_new("a"));
        assert!(!told.is_new("a"));
        assert!(told.is_new("b"));
        let new = (0..1000).filter(|n| told.is_new(&n.to_string())).count();
        assert_eq!(new, Told::MOST - 2);
    }
}
