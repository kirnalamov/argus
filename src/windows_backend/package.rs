//! Microsoft Store (MSIX) packages: where the installed version lives, which program
//! an app starts, and how to start it.

use std::io;
use std::path::PathBuf;

use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, RPC_E_CHANGED_MODE};
use windows::Win32::Storage::Packaging::Appx::{
    AppxFactory, GetPackagePathByFullName, GetPackagesByPackageFamily, IAppxFactory,
};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, CLSCTX_LOCAL_SERVER, COINIT_MULTITHREADED, CoCreateInstance,
    CoInitializeEx, CoTaskMemFree, CoUninitialize, IStream, STGM_READ,
};
use windows::Win32::UI::Shell::{
    AO_NONE, ApplicationActivationManager, IApplicationActivationManager, SHCreateStreamOnFileEx,
};
use windows::core::{HSTRING, PWSTR, w};

use crate::backend::{BackendError, ProcessId, Result};
use crate::config::{PackageFolder, family_of};

/// The installed version of a package family for the current user, or `None` if
/// there is none or Windows cannot say.
pub fn installed_package(family: &str) -> Option<PackageFolder> {
    let names = full_names(family)?;
    let full_name = crate::config::newest_package(&names)?.clone();
    let root = package_path(&full_name)?;
    Some(PackageFolder { full_name, root })
}

fn full_names(family: &str) -> Option<Vec<String>> {
    let family = HSTRING::from(family);
    let (mut count, mut length) = (0, 0);
    // SAFETY: with no buffers this only reports the sizes needed.
    let status =
        unsafe { GetPackagesByPackageFamily(&family, &raw mut count, None, &raw mut length, None) };
    if status == ERROR_SUCCESS {
        return Some(Vec::new());
    }
    if status != ERROR_INSUFFICIENT_BUFFER {
        return None;
    }
    let mut names = vec![PWSTR::null(); count as usize];
    let mut buffer = vec![0u16; length as usize];
    // SAFETY: the arrays have the sizes just reported, and the names point into
    // `buffer`, which outlives their use below.
    let status = unsafe {
        GetPackagesByPackageFamily(
            &family,
            &raw mut count,
            Some(names.as_mut_ptr()),
            &raw mut length,
            Some(PWSTR(buffer.as_mut_ptr())),
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    // SAFETY: each name is a NUL-terminated string inside `buffer`.
    let names = names.iter().take(count as usize);
    names.map(|name| unsafe { name.to_string().ok() }).collect()
}

fn package_path(full_name: &str) -> Option<PathBuf> {
    let full_name = HSTRING::from(full_name);
    let mut length = 0;
    // SAFETY: with no buffer this only reports the size needed.
    let status = unsafe { GetPackagePathByFullName(&full_name, &raw mut length, None) };
    if status != ERROR_INSUFFICIENT_BUFFER {
        return None;
    }
    let mut buffer = vec![0u16; length as usize];
    // SAFETY: `buffer` has the size just reported.
    let status = unsafe {
        GetPackagePathByFullName(
            &full_name,
            &raw mut length,
            Some(PWSTR(buffer.as_mut_ptr())),
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    Some(String::from_utf16_lossy(&buffer[..end]).into())
}

/// Keeps COM initialized on this thread for a while. It is also fine if the thread
/// already has COM in another mode.
struct Com(bool);

impl Com {
    fn enter() -> Self {
        // SAFETY: no pointer arguments. Each success is paired with one release.
        let result = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        Self(result.is_ok() && result != RPC_E_CHANGED_MODE)
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        if self.0 {
            // SAFETY: paired with the successful CoInitializeEx in `enter`.
            unsafe { CoUninitialize() };
        }
    }
}

/// The main program of a Store app, if it has one of its own. Hosted web apps,
/// system components and framework packages have none, or one that is not a file of
/// the package. Needs COM on this thread.
pub fn package_executable(aumid: &str) -> Option<PathBuf> {
    let family = family_of(aumid)?;
    let folder = installed_package(family)?;
    let manifest = folder.root.join("AppxManifest.xml");
    // SAFETY: plain COM calls on interfaces that stay alive for the whole block, and
    // strings returned by the manifest reader that are freed once.
    let name = unsafe {
        let stream: IStream = SHCreateStreamOnFileEx(
            &HSTRING::from(manifest.as_os_str()),
            STGM_READ.0,
            0,
            false,
            None,
        )
        .ok()?;
        let factory: IAppxFactory =
            CoCreateInstance(&AppxFactory, None, CLSCTX_INPROC_SERVER).ok()?;
        let reader = factory.CreateManifestReader(&stream).ok()?;
        let framework = reader.GetProperties().ok()?.GetBoolValue(w!("Framework"));
        if framework.is_ok_and(|framework| framework.as_bool()) {
            return None;
        }
        let apps = reader.GetApplications().ok()?;
        let mut found = None;
        while apps.GetHasCurrent().ok()?.as_bool() {
            let app = apps.GetCurrent().ok()?;
            let id = take(app.GetAppUserModelId().ok()?);
            if id.eq_ignore_ascii_case(aumid) {
                found = app
                    .GetStringValue(w!("Executable"))
                    .ok()
                    .map(|name| take(name));
                break;
            }
            let _ = apps.MoveNext().ok()?;
        }
        found?
    };
    // A relative path inside the package, with an `.exe` that really is there.
    let image = folder.root.join(name.replace('/', "\\"));
    let is_exe = image
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"));
    (is_exe && !name.contains("..") && image.is_file()).then_some(image)
}

/// Copies a string that the system allocated, and frees it.
///
/// # Safety
/// `text` must be a NUL-terminated string from `CoTaskMemAlloc`, not used again.
unsafe fn take(text: PWSTR) -> String {
    // SAFETY: as promised by the caller.
    unsafe {
        let result = text.to_string().unwrap_or_default();
        CoTaskMemFree(Some(text.as_ptr().cast()));
        result
    }
}

/// Starts a Store app. It runs from the moment this returns, so the filters must be
/// in force before. Returns the process that hosts it.
pub fn activate(aumid: &str, arguments: &str) -> Result<ProcessId> {
    let _com = Com::enter();
    let fail = |context: &str, error: windows::core::Error| BackendError::Os {
        context: context.into(),
        source: io::Error::other(error.message()),
    };
    // SAFETY: plain COM calls with valid strings.
    unsafe {
        let manager: IApplicationActivationManager =
            CoCreateInstance(&ApplicationActivationManager, None, CLSCTX_LOCAL_SERVER)
                .map_err(|e| fail(t!("preparing to launch an app from the Microsoft Store"), e))?;
        manager
            .ActivateApplication(&HSTRING::from(aumid), &HSTRING::from(arguments), AO_NONE)
            .map_err(|e| fail(&tf!("launching {aumid}", aumid), e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::PackageLaunch;
    use crate::windows_backend::canonical_image;

    const CALCULATOR: &str = "Microsoft.WindowsCalculator_8wekyb3d8bbwe";

    /// The Calculator is part of Windows 11, but may be absent on a stripped system.
    fn calculator() -> Option<PackageFolder> {
        let folder = installed_package(CALCULATOR);
        if folder.is_none() {
            eprintln!("the Calculator is not installed, test skipped");
        }
        folder
    }

    #[test]
    fn a_package_is_found_and_its_main_program_read_from_the_manifest() {
        let Some(folder) = calculator() else { return };
        assert!(folder.root.is_dir());
        assert!(folder.full_name.starts_with("Microsoft.WindowsCalculator_"));
        let _com = Com::enter();
        let exe = package_executable(&format!("{CALCULATOR}!App")).unwrap();
        assert!(exe.starts_with(&folder.root) && exe.is_file());
        assert!(package_executable(&format!("{CALCULATOR}!Nothing")).is_none());
        assert!(installed_package("No.Such_8wekyb3d8bbwe").is_none());
    }

    #[test]
    fn the_checks_on_paths_accept_a_package_folder_without_elevation() {
        let Some(folder) = calculator() else { return };
        let _com = Com::enter();
        let exe = package_executable(&format!("{CALCULATOR}!App")).unwrap();
        assert!(exe.canonicalize().is_ok());
        assert_eq!(canonical_image(&exe).unwrap(), exe);
        let images = crate::config::package_executables(&folder.root);
        assert!(images.contains(&exe));
        assert!(images.iter().all(|image| image.is_file()));
    }

    /// Starts the Calculator unelevated, as a person would, and closes it again.
    /// Run it by hand: `cargo test --lib a_store_app_is_activated -- --ignored`.
    #[test]
    #[ignore = "starts the Calculator and closes that instance"]
    fn a_store_app_is_activated_and_closed_with_its_job() {
        let Some(folder) = calculator() else { return };
        let aumid = format!("{CALCULATOR}!App");
        let launch = PackageLaunch {
            aumid: aumid.clone(),
            args: Vec::new(),
            kill_with_agent: true,
            covered: crate::config::package_executables(&folder.root),
        };
        let control = super::super::process::ProcessControl::default();
        let pid = control.activate_package(&launch).unwrap();
        let image = super::super::process::image_of(pid).unwrap().unwrap();
        eprintln!("activated: pid {pid}, {}", image.display());
        let running = control.find_running(&launch.covered).unwrap();
        eprintln!(
            "found by the rules: {:?}",
            running.iter().map(|p| p.pid).collect::<Vec<_>>()
        );
        assert!(running.iter().any(|p| p.pid == pid));

        // Dropping the control closes the job object, which kills what is in it.
        drop(control);
        for _ in 0..30 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            if super::super::process::image_of(pid).unwrap().is_none() {
                return;
            }
        }
        // Not in the job: close only this process by hand, and fail.
        let _ = std::process::Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/F"])
            .output();
        panic!("the app was not in the job object");
    }
}
