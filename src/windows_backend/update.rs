//! Puts a downloaded and checked update where only administrators can change it. From
//! there it installs itself, as `Argus.exe` does when it is started from anywhere.

use std::path::{Path, PathBuf};
use std::process::Command;

use windows::Win32::UI::Shell::{FOLDERID_ProgramData, FOLDERID_Windows};

use super::autostart::{io_failed, known_folder, own_program};
use super::create_protected_directory;
use super::setup::{Version, delete_later, need_administrator, version_of};
use crate::backend::{BackendError, Result};

/// Not the temporary folder of the user: any program of theirs could change the file
/// there between the check and the start with administrator rights.
fn folder() -> Result<PathBuf> {
    Ok(known_folder(&FOLDERID_ProgramData)?
        .join("argus")
        .join("update"))
}

/// Saves `program`, which must already have been checked, and returns where it is.
/// Fails unless it is the version that the release names.
pub fn stage_update(program: &[u8], version: Version) -> Result<PathBuf> {
    need_administrator()?;
    let folder = folder()?;
    for folder in folder.parent().into_iter().chain([folder.as_path()]) {
        create_protected_directory(folder)?;
    }
    let file = folder.join(crate::update::PROGRAM);
    let failed = || io_failed(tf!("saving {}", file.display()));
    match std::fs::remove_file(&file) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(failed()(error));
        }
        _ => {}
    }
    std::fs::write(&file, program).map_err(failed())?;
    let found = version_of(&file);
    if found != Some(version) {
        let _ = std::fs::remove_file(&file);
        let found = found.map_or_else(|| "?".to_owned(), crate::update::written);
        let expected = crate::update::written(version);
        return Err(BackendError::InvalidArgument(tf!(
            "the downloaded program has version {found} instead of {expected}",
            found,
            expected
        )));
    }
    Ok(file)
}

/// Whether this program is an update that was saved by [`stage_update`].
pub fn is_staged_update() -> bool {
    let (Ok(own), Ok(folder)) = (own_program(), folder()) else {
        return false;
    };
    own.parent()
        .is_some_and(|parent| is_same_folder(parent, &folder))
}

fn is_same_folder(a: &Path, b: &Path) -> bool {
    let text = |path: &Path| path.to_string_lossy().trim_end_matches('\\').to_lowercase();
    text(a) == text(b)
}

/// Leaves the deletion of this update to Windows, once it has installed itself.
pub fn remove_staged_update() -> Result<()> {
    if is_staged_update() {
        delete_later(&own_program()?)?;
    }
    Ok(())
}

/// Opens a page in the browser of the user. Explorer hands it to the shell that is
/// already running, so the browser does not get the administrator rights of Argus.
pub fn open_in_browser(url: &str) -> Result<()> {
    let explorer = known_folder(&FOLDERID_Windows)?.join("explorer.exe");
    Command::new(explorer)
        .arg(url)
        .spawn()
        .map(drop)
        .map_err(io_failed(tf!("opening {}", url)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_folder_of_updates_is_recognized() {
        let folder = folder().unwrap();
        assert!(folder.ends_with(r"argus\update"));
        assert!(is_same_folder(
            &folder,
            Path::new(&folder.to_string_lossy().to_uppercase())
        ));
        assert!(!is_same_folder(&folder, folder.parent().unwrap()));
        // Tests run from the build folder.
        assert!(!is_staged_update());
    }
}
