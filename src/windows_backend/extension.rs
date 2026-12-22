//! Puts the browser extension where the browsers can load it. Everyone can read the
//! folder, and only administrators can change it: no program of the user can slip other
//! code into the browser there.

use std::path::{Path, PathBuf};

use windows::Win32::UI::Shell::FOLDERID_ProgramData;

use super::autostart::{installed_program, io_failed, known_folder};
use super::{check_protected, create_protected_directory};
use crate::backend::Result;
use crate::browser::extension;

const NAME: &str = "extension";

/// Next to the installed Argus.
fn installed() -> Result<PathBuf> {
    Ok(installed_program()?.with_file_name(NAME))
}

/// For an Argus that runs without being installed.
fn portable() -> Result<PathBuf> {
    Ok(known_folder(&FOLDERID_ProgramData)?
        .join("argus")
        .join(NAME))
}

/// The folder that the browsers should load.
pub fn extension_folder() -> Result<PathBuf> {
    if installed_program()?.is_file() {
        installed()
    } else {
        portable()
    }
}

/// Writes this version of the extension. A browser may still use the other folder, from
/// before Argus was installed, so that one is kept up to date too.
pub(super) fn place() -> Result<()> {
    let wanted = extension_folder()?;
    for folder in [installed()?, portable()?] {
        if folder != wanted && !folder.is_dir() {
            continue;
        }
        for folder in folder.parent().into_iter().chain([folder.as_path()]) {
            create_protected_directory(folder)?;
        }
        extension::place(&folder).map_err(io_failed(tf!("saving {}", folder.display())))?;
    }
    Ok(())
}

/// Never fails: Argus protects without it, too.
pub(super) fn place_or_warn() {
    if let Err(error) = place() {
        let text = tf!(
            "the browser extension could not be put into its folder: {error}",
            error
        );
        log::warn!("{text}");
    }
}

pub(super) fn remove() -> Result<()> {
    remove_folder(&installed()?)?;
    remove_folder(&portable()?)
}

fn remove_folder(folder: &Path) -> Result<()> {
    if folder.is_dir() {
        check_protected(folder)?;
        std::fs::remove_dir_all(folder).map_err(io_failed(tf!("deleting {}", folder.display())))?;
    }
    Ok(())
}
