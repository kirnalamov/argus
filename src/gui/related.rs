//! Finds the other programs of an app: its services, workers and updaters. A firewall
//! rule covers one file only, so each of them needs its own.

use std::path::{Path, PathBuf};

use crate::config::{Home, package_executables, same_image};

/// More than this is hardly one app. Then only the important ones are suggested.
const MANY: usize = 40;

/// What a program is for, judged by its name and by the list of services.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    Main,
    Service,
    Worker,
    Other,
    Update,
    Reports,
    Removal,
}

impl Part {
    pub fn title(self) -> &'static str {
        match self {
            Self::Main => t!("main program"),
            Self::Service => t!("service"),
            Self::Worker => t!("background process"),
            Self::Update => t!("setup and updates"),
            Self::Reports => t!("error reports"),
            Self::Removal => t!("uninstaller"),
            Self::Other => "",
        }
    }

    fn of(path: &Path, services: &[PathBuf]) -> Self {
        if services.iter().any(|service| same_image(service, path)) {
            return Self::Service;
        }
        let name = path.file_stem().unwrap_or_default().to_string_lossy();
        let name = name.to_lowercase();
        let has = |words: &[&str]| words.iter().any(|word| name.contains(word));
        match () {
            () if has(&["unins"]) => Self::Removal,
            () if has(&["crash", "report", "dump"]) => Self::Reports,
            () if has(&["updat", "setup", "install", "squirrel"]) => Self::Update,
            () if has(&["svc", "service", "daemon"]) => Self::Service,
            () if has(&["worker", "helper", "agent", "host", "background", "broker"]) => {
                Self::Worker
            }
            () => Self::Other,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Related {
    pub path: PathBuf,
    /// Within the folder of the app.
    pub relative: PathBuf,
    pub part: Part,
    /// Rules for it are a good idea.
    pub suggested: bool,
}

/// All programs of the app that `program` belongs to, itself first. Only itself if
/// its folder says nothing about the app.
pub fn find(program: &Path) -> Vec<Related> {
    let root = folder_of(program, &shared_folders());
    let found = root.as_deref().map(package_executables);
    list(
        program,
        root.as_deref(),
        found.unwrap_or_default(),
        &services(),
    )
}

fn list(
    program: &Path,
    root: Option<&Path>,
    mut found: Vec<PathBuf>,
    services: &[PathBuf],
) -> Vec<Related> {
    found.retain(|path| !same_image(path, program));
    let many = found.len() > MANY;
    let mut list: Vec<Related> = found
        .into_iter()
        .map(|path| {
            let part = Part::of(&path, services);
            Related {
                relative: relative(&path, root),
                suggested: part != Part::Removal && (!many || part == Part::Service),
                part,
                path,
            }
        })
        .collect();
    list.sort_by_cached_key(|one| (one.part as u8, one.relative.clone()));
    list.insert(
        0,
        Related {
            path: program.to_owned(),
            relative: relative(program, root),
            part: Part::Main,
            suggested: true,
        },
    );
    list
}

fn relative(path: &Path, root: Option<&Path>) -> PathBuf {
    let inside = root.and_then(|root| path.strip_prefix(root).ok());
    let name = path.file_name().map(Path::new);
    inside.or(name).unwrap_or(path).to_owned()
}

/// Folders inside an app that hold its programs.
const INNER: [&str; 11] = [
    "app",
    "application",
    "bin",
    "bin64",
    "current",
    "resources",
    "services",
    "win64",
    "win-x64",
    "x64",
    "x86",
];

/// The folder that belongs to the app alone.
fn folder_of(program: &Path, shared: &[PathBuf]) -> Option<PathBuf> {
    if let Some((_, relative)) = Home::of(program) {
        let depth = relative.components().count();
        return program.ancestors().nth(depth).map(Path::to_owned);
    }
    let mut folder = program.parent()?;
    let is_shared = |folder: &Path| {
        folder.parent().is_none() || shared.iter().any(|known| same_image(known, folder))
    };
    let is_inner = |folder: &Path| {
        let name = folder.file_name().unwrap_or_default().to_string_lossy();
        INNER.iter().any(|inner| name.eq_ignore_ascii_case(inner))
    };
    while is_inner(folder) {
        match folder.parent() {
            Some(parent) if !is_shared(parent) => folder = parent,
            _ => break,
        }
    }
    (!is_shared(folder) && !is_system(folder)).then(|| folder.to_owned())
}

fn is_system(folder: &Path) -> bool {
    let windows = std::env::var_os("SystemRoot").map(PathBuf::from);
    windows.is_some_and(|windows| folder.ancestors().any(|part| same_image(part, &windows)))
}

/// Folders where the programs of many apps lie side by side.
fn shared_folders() -> Vec<PathBuf> {
    let from = |name: &str| std::env::var_os(name).map(PathBuf::from);
    let mut folders: Vec<PathBuf> = [
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "CommonProgramFiles",
        "CommonProgramFiles(x86)",
        "ProgramData",
        "APPDATA",
        "LOCALAPPDATA",
        "TEMP",
        "PUBLIC",
        "USERPROFILE",
    ]
    .into_iter()
    .filter_map(from)
    .collect();
    if let Some(local) = from("LOCALAPPDATA") {
        folders.push(local.join("Programs"));
        folders.push(local.join("Microsoft").join("WindowsApps"));
    }
    if let Some(profile) = from("USERPROFILE") {
        for name in ["Desktop", "Documents", "Downloads", "OneDrive"] {
            folders.push(profile.join(name));
        }
        folders.extend(profile.parent().map(Path::to_owned));
    }
    folders
}

/// The programs of all services of Windows.
#[cfg(windows)]
fn services() -> Vec<PathBuf> {
    use std::ptr::null_mut;
    use windows_sys::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, KEY_READ, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ, RegCloseKey,
        RegEnumKeyExW, RegGetValueW, RegOpenKeyExW,
    };

    let wide = |text: &str| -> Vec<u16> { text.encode_utf16().chain([0]).collect() };
    let path = wide(r"SYSTEM\CurrentControlSet\Services");
    let value = wide("ImagePath");
    let mut images = Vec::new();
    let mut key = null_mut();
    // SAFETY: NUL-terminated names, and every length is the size of its buffer, in
    // elements or bytes as the function wants. The key is closed at the end.
    unsafe {
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, KEY_READ, &raw mut key) != 0 {
            return images;
        }
        for index in 0.. {
            let mut name = [0_u16; 257];
            let mut length = name.len() as u32;
            let status = RegEnumKeyExW(
                key,
                index,
                name.as_mut_ptr(),
                &raw mut length,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            );
            if status != 0 {
                break;
            }
            let mut text = [0_u16; 1024];
            let mut size = size_of_val(&text) as u32;
            let status = RegGetValueW(
                key,
                name.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
                null_mut(),
                text.as_mut_ptr().cast(),
                &raw mut size,
            );
            if status == 0 {
                let end = text.iter().position(|unit| *unit == 0);
                let text = String::from_utf16_lossy(&text[..end.unwrap_or(text.len())]);
                images.extend(image_of(&text));
            }
        }
        RegCloseKey(key);
    }
    images
}

#[cfg(not(windows))]
fn services() -> Vec<PathBuf> {
    Vec::new()
}

/// The program in a command line such as `"C:\a b\svc.exe" --run`.
fn image_of(command: &str) -> Option<PathBuf> {
    let command = command.trim();
    let image = if let Some(rest) = command.strip_prefix('"') {
        rest.split('"').next()?
    } else {
        let end = command.to_ascii_lowercase().find(".exe")?;
        &command[..end + 4]
    };
    image.contains(':').then(|| image.into())
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn the_folder_of_an_app_is_found_but_never_a_shared_one() {
        let shared: Vec<PathBuf> = [r"C:\Program Files", r"C:\Users\me\Downloads"]
            .map(Into::into)
            .into();
        let folder = |path: &str| folder_of(Path::new(path), &shared);
        let app = Some(PathBuf::from(r"C:\Program Files\App"));
        assert_eq!(folder(r"C:\Program Files\App\a.exe"), app);
        assert_eq!(folder(r"C:\Program Files\App\bin\x64\a.exe"), app);
        assert_eq!(folder(r"C:\Program Files\a.exe"), None);
        assert_eq!(folder(r"C:\Users\me\downloads\a.exe"), None);
        assert_eq!(folder(r"C:\a.exe"), None);
        assert_eq!(folder(r"C:\Windows\System32\a.exe"), None);
        let package = r"C:\Program Files\WindowsApps\Vendor.App_1.0.0.0_x64__abc";
        assert_eq!(
            folder(&format!(r"{package}\app\resources\svc.exe")),
            Some(package.into())
        );
    }

    #[test]
    fn parts_are_told_apart() {
        let root = Path::new(r"C:\App");
        let files = [
            r"C:\App\unins000.exe",
            r"C:\App\resources\cowork-svc.exe",
            r"C:\App\main.exe",
            r"C:\App\registered.exe",
            r"C:\App\crashpad_handler.exe",
        ];
        let services = [image_of(r#""C:\App\Registered.exe" --service"#).unwrap()];
        let found = files.map(Into::into).into();
        let list = list(Path::new(r"C:\App\main.exe"), Some(root), found, &services);
        let parts: Vec<_> = list.iter().map(|one| one.part).collect();
        use Part::{Main, Removal, Reports, Service};
        assert_eq!(parts, [Main, Service, Service, Reports, Removal]);
        assert_eq!(list[2].relative, Path::new(r"resources\cowork-svc.exe"));
        assert!(list[..4].iter().all(|one| one.suggested) && !list[4].suggested);
    }

    #[test]
    fn service_commands_are_understood() {
        assert_eq!(
            image_of(r"C:\Windows\system32\svchost.exe -k netsvcs"),
            Some(r"C:\Windows\system32\svchost.exe".into())
        );
        assert_eq!(image_of(r"\SystemRoot\System32\drivers\a.sys"), None);
        assert!(!services().is_empty());
    }
}
