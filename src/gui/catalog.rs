//! The programs installed on this machine, as the Start menu knows them.

use std::path::PathBuf;

#[cfg(windows)]
use crate::config::validate_aumid;
#[cfg(windows)]
use crate::windows_backend::package_executable;

/// A program that can be protected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    pub name: String,
    pub path: PathBuf,
    pub args: Vec<String>,
    /// For a Microsoft Store app, its AUMID. `path` is then its main program in the
    /// folder of the version installed now.
    pub package: Option<String>,
    /// What [`read_icon`] needs.
    pub icon: String,
}

/// Square, with premultiplied alpha.
pub struct Icon {
    pub size: usize,
    pub rgba: Vec<u8>,
}

/// Large enough for a scaling of 200 %.
#[cfg(windows)]
const ICON_SIZE: i32 = 64;

/// Sorted by name. Needs a thread on which COM is initialized.
#[cfg(windows)]
pub fn read() -> Result<Vec<Program>, String> {
    use windows::Win32::Storage::EnhancedStorage::{
        PKEY_Link_Arguments, PKEY_Link_TargetParsingPath,
    };
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{
        BHID_EnumItems, IEnumShellItems, IShellItem, IShellItem2, SHCreateItemFromParsingName,
        SIGDN_NORMALDISPLAY, SIGDN_PARENTRELATIVEPARSING,
    };
    use windows::core::{Interface, PWSTR, w};

    // SAFETY: the shell returned this string, and gives up ownership of it.
    let take = |text: PWSTR| unsafe {
        let result = text.to_string().unwrap_or_default();
        CoTaskMemFree(Some(text.as_ptr().cast()));
        result
    };
    // SAFETY: plain COM calls on interfaces that stay alive for the whole function.
    let items = unsafe {
        (|| {
            let folder: IShellItem = SHCreateItemFromParsingName(w!("shell:AppsFolder"), None)?;
            let list: IEnumShellItems = folder.BindToHandler(None, &BHID_EnumItems)?;
            let mut found = Vec::new();
            loop {
                let mut slot = [None];
                // Reports the end of the list as an empty slot.
                let _ = list.Next(&mut slot, None);
                let [Some(item)] = slot else { break };
                let item: IShellItem2 = item.cast()?;
                let id = take(item.GetDisplayName(SIGDN_PARENTRELATIVEPARSING)?);
                let name = take(item.GetDisplayName(SIGDN_NORMALDISPLAY)?);
                let icon = format!(r"shell:AppsFolder\{id}");
                // Store apps have no target, only an identifier with a `!`.
                if validate_aumid(&id).is_ok() {
                    let package = Some(id.clone());
                    let path = package_executable(&id);
                    found.extend(path.map(|path| Program {
                        name,
                        path,
                        args: Vec::new(),
                        package,
                        icon,
                    }));
                    continue;
                }
                // Web links have no target either.
                let Ok(path) = item.GetString(&PKEY_Link_TargetParsingPath) else {
                    continue;
                };
                found.push(Program {
                    name,
                    path: take(path).into(),
                    args: item
                        .GetString(&PKEY_Link_Arguments)
                        .map(|args| split_arguments(&take(args)))
                        .unwrap_or_default(),
                    package: None,
                    icon,
                });
            }
            windows::core::Result::Ok(found)
        })()
    };
    let mut programs = items.map_err(|e| e.message())?;
    programs.retain(is_useful);
    programs.sort_by_cached_key(|p| (p.name.to_lowercase(), p.path.clone()));
    programs.dedup_by(|a, b| a.name == b.name && a.path == b.path && a.args == b.args);
    Ok(programs)
}

/// The icon of a program from the catalog, or of a file given by its full path.
#[cfg(windows)]
pub fn read_icon(source: &str) -> Option<Icon> {
    let icon = read_icon_of_size(source, ICON_SIZE)?;
    // Windows puts an icon that has no large version into a white frame.
    if is_framed(&icon) {
        return read_icon_of_size(source, 32).or(Some(icon));
    }
    Some(icon)
}

/// Whether the outermost pixels are a faint line with nothing inside of it.
#[cfg(windows)]
fn is_framed(icon: &Icon) -> bool {
    let pixel = |x: usize, y: usize| &icon.rgba[(y * icon.size + x) * 4..][..4];
    let last = icon.size - 1;
    let line = pixel(1, 0);
    (1..255).contains(&line[3])
        && (1..last).all(|i| {
            [pixel(i, 0), pixel(i, last), pixel(0, i), pixel(last, i)]
                .iter()
                .all(|other| *other == line)
                && (i < 3 || i > last - 3 || pixel(i, 3)[3] == 0 && pixel(3, i)[3] == 0)
        })
}

#[cfg(windows)]
fn read_icon_of_size(source: &str, edge: i32) -> Option<Icon> {
    use windows::Win32::Foundation::SIZE;
    use windows::Win32::Graphics::Gdi::{
        BI_RGB, BITMAPINFO, BITMAPINFOHEADER, DIB_RGB_COLORS, DeleteObject, GetDC, GetDIBits,
        ReleaseDC,
    };
    use windows::Win32::UI::Shell::{
        IShellItemImageFactory, SHCreateItemFromParsingName, SIIGBF_ICONONLY,
    };
    use windows::core::HSTRING;

    let size = edge as usize;
    let mut pixels = vec![0_u8; size * size * 4];
    let mut info = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: edge,
            // Negative: the first row is the top one.
            biHeight: -edge,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..Default::default()
        },
        ..Default::default()
    };
    // SAFETY: `pixels` has room for exactly the size that `info` asks for, and every
    // handle is released once.
    let rows = unsafe {
        let item: IShellItemImageFactory =
            SHCreateItemFromParsingName(&HSTRING::from(source), None).ok()?;
        let extent = SIZE { cx: edge, cy: edge };
        let bitmap = item.GetImage(extent, SIIGBF_ICONONLY).ok()?;
        let screen = GetDC(None);
        let rows = GetDIBits(
            screen,
            bitmap,
            0,
            edge as u32,
            Some(pixels.as_mut_ptr().cast()),
            &raw mut info,
            DIB_RGB_COLORS,
        );
        ReleaseDC(None, screen);
        let _ = DeleteObject(bitmap.into());
        rows
    };
    if rows != edge {
        return None;
    }
    // Old icons come without any transparency.
    let opaque = pixels.as_chunks::<4>().0.iter().all(|pixel| pixel[3] == 0);
    for pixel in pixels.as_chunks_mut::<4>().0 {
        pixel.swap(0, 2);
        if opaque {
            pixel[3] = 255;
        }
    }
    Some(Icon { size, rgba: pixels })
}

#[cfg(not(windows))]
pub fn read() -> Result<Vec<Program>, String> {
    Err(t!("the list of programs is only available on Windows so far").into())
}

#[cfg(not(windows))]
pub fn read_icon(_: &str) -> Option<Icon> {
    None
}

/// Leaves out what is no app of its own: parts of Windows, consoles opened with a
/// script, and uninstallers.
#[cfg(windows)]
fn is_useful(program: &Program) -> bool {
    let path = program.path.to_string_lossy().to_lowercase();
    let windows = std::env::var("SystemRoot")
        .unwrap_or_default()
        .to_lowercase();
    let file = path.rsplit('\\').next().unwrap_or_default();
    let name = program.name.to_lowercase();
    path.ends_with(".exe")
        && program.path.is_absolute()
        && !path.starts_with(&format!(r"{windows}\"))
        && !file.starts_with("unins")
        && !["uninstall", "удалить ", "удаление "]
            .iter()
            .any(|word| name.starts_with(word))
        && program.path.is_file()
}

#[cfg(windows)]
fn split_arguments(text: &str) -> Vec<String> {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::UI::Shell::CommandLineToArgvW;
    use windows::core::HSTRING;

    // The function treats the first word as the program.
    let line = HSTRING::from(format!("x {text}"));
    let mut count = 0;
    // SAFETY: on success the function returns `count` valid strings in one block,
    // which is freed after they are copied.
    unsafe {
        let words = CommandLineToArgvW(&line, &raw mut count);
        if words.is_null() {
            return Vec::new();
        }
        let list = std::slice::from_raw_parts(words, count as usize);
        let args = list[1..].iter().map(|word| word.to_string());
        let args = args.filter_map(Result::ok).collect();
        LocalFree(Some(HLOCAL(words.cast())));
        args
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn arguments_of_shortcuts_are_split() {
        let expected = ["--a=b", r"C:\My Files\x.bat", "c"];
        let args = split_arguments(r#"--a=b  "C:\My Files\x.bat" c"#);
        assert_eq!(args, expected);
        assert!(split_arguments("").is_empty());
    }

    #[test]
    fn store_apps_come_with_their_own_program_and_icon() {
        let (programs, icons) = crate::gui::loader::on_com_thread(|| {
            let programs = read().unwrap();
            let store = programs.iter().filter(|p| p.package.is_some());
            let icons: Vec<_> = store.map(|p| read_icon(&p.icon)).collect();
            (programs, icons)
        });
        let store: Vec<_> = programs.iter().filter(|p| p.package.is_some()).collect();
        for (program, icon) in store.iter().zip(&icons) {
            eprintln!(
                "{} | {} | {} | icon {}",
                program.name,
                program.package.as_deref().unwrap(),
                program.path.display(),
                icon.as_ref().map_or("none".into(), |i| format!(
                    "{} px, {} visible",
                    i.size,
                    i.rgba
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .filter(|p| p[3] != 0)
                        .count()
                ))
            );
        }
        // Without Store apps the check is empty, which is fine.
        for program in &store {
            assert!(program.path.is_file() && program.args.is_empty());
            assert!(program.icon.starts_with("shell:AppsFolder\\"));
            assert!(
                !program
                    .path
                    .starts_with(std::env::var("SystemRoot").unwrap())
            );
        }
    }

    #[test]
    fn the_start_menu_of_this_machine_can_be_read() {
        let (programs, icon) = crate::gui::loader::on_com_thread(|| {
            let programs = read().unwrap();
            let first = programs.iter().find_map(|p| read_icon(&p.icon));
            let exe = std::env::current_exe().unwrap();
            (programs, first.or_else(|| read_icon(exe.to_str().unwrap())))
        });
        assert!(
            programs
                .iter()
                .all(|p| p.path.is_file() && !p.name.is_empty())
        );
        let icon = icon.unwrap();
        assert_eq!(icon.rgba.len(), icon.size * icon.size * 4);
        assert!(
            icon.rgba
                .as_chunks::<4>()
                .0
                .iter()
                .any(|pixel| pixel[3] != 0)
        );
    }
}
