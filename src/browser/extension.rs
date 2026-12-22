//! The browser extension, built into Argus. Argus puts it into a folder from which the
//! browsers load it, so that it needs no download and always fits the running version.

use std::borrow::Cow;
use std::path::Path;
use std::{fs, io};

macro_rules! files {
    ($($name:literal),* $(,)?) => {
        &[$(($name, include_bytes!(concat!("../../extension/", $name)))),*]
    };
}

/// All but the instructions and the tests.
const FILES: &[(&str, &[u8])] = files![
    "_locales/en/messages.json",
    "_locales/ru/messages.json",
    "background.js",
    "blocked.css",
    "blocked.html",
    "blocked.js",
    "common.js",
    "demo.js",
    "fonts/Geologica-Light.ttf",
    "fonts/Geologica-Medium.ttf",
    "fonts/Geologica-OFL.txt",
    "fonts/GolosText-OFL.txt",
    "fonts/GolosText-Regular.ttf",
    "fonts/GolosText-SemiBold.ttf",
    "images/eye.png",
    "images/flags.png",
    "images/head.webp",
    "images/icon128-grey.png",
    "images/icon128.png",
    "images/icon16.png",
    "images/icon32.png",
    "images/icon48.png",
    "manifest.json",
    "notice.js",
    "popup.html",
    "popup.js",
    "style.css",
];

/// The file that Firefox asks for, and the last that is written.
pub const MANIFEST: &str = "manifest.json";

/// Brings the extension in `folder`, which must exist, up to date. Returns whether
/// anything had to be written.
pub fn place(folder: &Path) -> io::Result<bool> {
    let mut changed = false;
    let (manifest, others): (Vec<_>, Vec<_>) = FILES.iter().partition(|file| file.0 == MANIFEST);
    for &(name, contents) in others.into_iter().chain(manifest) {
        let contents = if name == MANIFEST {
            Cow::Owned(with_version(contents))
        } else {
            Cow::Borrowed(contents)
        };
        let file = folder.join(name);
        if fs::read(&file).is_ok_and(|old| old == *contents) {
            continue;
        }
        if let Some(parent) = file.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&file, &contents)?;
        changed = true;
    }
    Ok(changed)
}

/// The manifest with the version of Argus. Browsers keep the background script of an
/// extension until its version changes.
fn with_version(manifest: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(manifest);
    let key = "\"version\": \"";
    let Some((before, rest)) = text.split_once(key) else {
        return manifest.to_vec();
    };
    let after = rest.split_once('"').map_or("", |(_, after)| after);
    format!("{before}{key}{}\"{after}", env!("CARGO_PKG_VERSION")).into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(folder: &Path, below: &str, names: &mut Vec<String>) {
        for entry in fs::read_dir(folder).unwrap() {
            let entry = entry.unwrap();
            let name = format!("{below}{}", entry.file_name().to_str().unwrap());
            if entry.file_type().unwrap().is_dir() {
                self::names(&entry.path(), &format!("{name}/"), names);
            } else {
                names.push(name);
            }
        }
    }

    #[test]
    fn every_file_of_the_extension_is_built_in() {
        let mut found = Vec::new();
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("extension");
        names(&source, "", &mut found);
        found.retain(|name| name != "README.md" && !name.starts_with("test/"));
        found.sort();
        let built_in: Vec<_> = FILES.iter().map(|file| file.0).collect();
        assert_eq!(found, built_in);
    }

    #[test]
    fn the_extension_is_written_once_and_repaired() {
        let folder = tempfile::tempdir().unwrap();
        assert!(place(folder.path()).unwrap());
        assert!(!place(folder.path()).unwrap());
        fs::write(folder.path().join("popup.js"), "old").unwrap();
        assert!(place(folder.path()).unwrap());

        let manifest = fs::read(folder.path().join(MANIFEST)).unwrap();
        let manifest: serde_json::Value = serde_json::from_slice(&manifest).unwrap();
        assert_eq!(manifest["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(manifest["manifest_version"], 3);
        let mut written = Vec::new();
        names(folder.path(), "", &mut written);
        assert_eq!(written.len(), FILES.len());
    }
}
