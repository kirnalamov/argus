//! The programs installed on this machine, as the Start menu knows them.

use std::path::{Path, PathBuf};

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

/// Where the icon of a console program is looked for, as a key for [`read_icon`]:
/// the program, unless it is an interpreter, and the files among its arguments.
pub fn console_icon_key(program: &Path, args: &[String], interpreter: bool) -> String {
    let mut key = String::from(CONSOLE_ICON);
    if !interpreter {
        key += &program.display().to_string();
    }
    for arg in args {
        key.push('\n');
        key += arg;
    }
    key
}

const CONSOLE_ICON: &str = "console:";

/// The icon of a program from the catalog, or of a file given by its full path.
#[cfg(windows)]
pub fn read_icon(source: &str) -> Option<Icon> {
    if let Some(key) = source.strip_prefix(CONSOLE_ICON) {
        return read_console_icon(key);
    }
    let icon = read_icon_of_size(source, ICON_SIZE)?;
    // Windows puts an icon that has no large version into a white frame.
    if is_framed(&icon) {
        return read_icon_of_size(source, 32).or(Some(icon));
    }
    Some(icon)
}

/// Console programs seldom have an icon of their own, and Windows then gives the
/// same plain one to all of them. Their own icon is taken if they have one, else a
/// picture that lies in the folder of the program or of its package. Without either,
/// the dashboard draws the sign of a terminal.
#[cfg(windows)]
fn read_console_icon(key: &str) -> Option<Icon> {
    let mut parts = key.split('\n');
    let program = parts.next().filter(|p| !p.is_empty()).map(Path::new);
    if let Some(program) = program
        && has_own_icon(program)
    {
        return read_icon(&program.display().to_string());
    }
    // A script in a package: its folder and those above it, up to the package.
    let script = parts
        .map(Path::new)
        .find(|arg| arg.is_absolute() && arg.is_file());
    if let Some(script) = script {
        // Above the package lie folders of other things, so without a package only the
        // folder of the script counts.
        let folders: Vec<&Path> = script.ancestors().skip(1).take(4).collect();
        let root = folders.iter().position(|folder| is_package_root(folder));
        let mine = root.map_or(1, |root| root + 1);
        return folders.into_iter().take(mine).find_map(picture_in);
    }
    picture_in(program?.parent()?)
}

/// The folder holds the description of a package of Node.js or Python.
#[cfg(windows)]
fn is_package_root(folder: &Path) -> bool {
    ["package.json", "pyproject.toml", "setup.py"]
        .iter()
        .any(|name| folder.join(name).is_file())
}

/// Whether the file carries an icon. Without one, Windows shows a plain one.
#[cfg(windows)]
fn has_own_icon(program: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{
        EnumResourceNamesW, LOAD_LIBRARY_AS_DATAFILE, LOAD_LIBRARY_AS_IMAGE_RESOURCE,
        LoadLibraryExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::RT_GROUP_ICON;

    unsafe extern "system" fn found(
        _: windows_sys::Win32::Foundation::HMODULE,
        _: windows_sys::core::PCWSTR,
        _: windows_sys::core::PCWSTR,
        seen: isize,
    ) -> windows_sys::core::BOOL {
        // SAFETY: `seen` is the address of the `bool` below, alive during the call.
        unsafe { *(seen as *mut bool) = true };
        // Stops at the first.
        0
    }

    let wide: Vec<u16> = program.as_os_str().encode_wide().chain([0]).collect();
    let mut seen = false;
    // SAFETY: the name ends with a zero, the file is only mapped as data, and it is
    // freed once.
    unsafe {
        let module = LoadLibraryExW(
            wide.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE,
        );
        if module.is_null() {
            return false;
        }
        EnumResourceNamesW(module, RT_GROUP_ICON, Some(found), (&raw mut seen) as isize);
        FreeLibrary(module);
    }
    seen
}

/// An icon file or a picture of the program in the folder or in its `assets`,
/// `icons` or `resources`.
#[cfg(windows)]
fn picture_in(folder: &Path) -> Option<Icon> {
    const NAMES: [&str; 5] = ["icon", "logo", "app", "favicon", "appicon"];
    let mut best: Option<(u8, PathBuf)> = None;
    let places = std::iter::once(folder.to_owned())
        .chain(["assets", "icons", "resources"].map(|name| folder.join(name)));
    for place in places {
        let Ok(entries) = std::fs::read_dir(&place) else {
            continue;
        };
        for entry in entries.flatten().take(500) {
            let path = entry.path();
            let name = path
                .file_stem()
                .unwrap_or_default()
                .to_string_lossy()
                .to_lowercase();
            let named = NAMES.iter().any(|known| {
                name == *known
                    || name.starts_with(&format!("{known}-"))
                    || name.starts_with(&format!("{known}_"))
            });
            let extension = path
                .extension()
                .unwrap_or_default()
                .to_string_lossy()
                .to_lowercase();
            let rank = match (extension.as_str(), named) {
                ("ico", true) => 0,
                ("ico", false) => 1,
                ("png", true) => 2,
                _ => continue,
            };
            if best.as_ref().is_none_or(|(old, _)| rank < *old) && path.is_file() {
                best = Some((rank, path));
            }
        }
    }
    let (rank, path) = best?;
    if rank < 2 {
        // Windows shows an icon file as the picture in it.
        read_icon(&path.display().to_string())
    } else {
        read_png(&path)
    }
}

/// A picture, fitted into a square of [`ICON_SIZE`].
#[cfg(windows)]
fn read_png(path: &Path) -> Option<Icon> {
    const LARGEST: u64 = 4 << 20;
    if std::fs::metadata(path).ok()?.len() > LARGEST {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    let mut decoder = png::Decoder::new(std::io::Cursor::new(bytes));
    decoder.set_transformations(
        png::Transformations::normalize_to_color8() | png::Transformations::ALPHA,
    );
    let mut reader = decoder.read_info().ok()?;
    let mut buffer = vec![0; reader.output_buffer_size()?];
    let frame = reader.next_frame(&mut buffer).ok()?;
    let (width, height) = (frame.width as usize, frame.height as usize);
    let channels = match frame.color_type {
        png::ColorType::Rgba => 4,
        png::ColorType::GrayscaleAlpha => 2,
        _ => return None,
    };
    if width == 0 || height == 0 || width > 2048 || height > 2048 {
        return None;
    }
    let pixel = |x: usize, y: usize| -> [u8; 4] {
        let at = y * frame.line_size + x * channels;
        let p = &buffer[at..at + channels];
        if channels == 4 {
            [p[0], p[1], p[2], p[3]]
        } else {
            [p[0], p[0], p[0], p[1]]
        }
    };
    let size = ICON_SIZE as usize;
    let scale = width.max(height) as f32 / size as f32;
    let (left, top) = (
        (size as f32 - width as f32 / scale) / 2.0,
        (size as f32 - height as f32 / scale) / 2.0,
    );
    let mut rgba = vec![0_u8; size * size * 4];
    for y in 0..size {
        for x in 0..size {
            // The average of the pixels that fall into this one.
            let x0 = (x as f32 - left) * scale;
            let y0 = (y as f32 - top) * scale;
            if x0 < 0.0 || y0 < 0.0 || x0 >= width as f32 || y0 >= height as f32 {
                continue;
            }
            let (x0, y0) = (x0 as usize, y0 as usize);
            let step = (scale.ceil() as usize).max(1);
            let mut sum = [0_u32; 4];
            let mut count = 0;
            for sy in y0..(y0 + step).min(height) {
                for sx in x0..(x0 + step).min(width) {
                    let [r, g, b, a] = pixel(sx, sy);
                    let a32 = u32::from(a);
                    sum[0] += u32::from(r) * a32 / 255;
                    sum[1] += u32::from(g) * a32 / 255;
                    sum[2] += u32::from(b) * a32 / 255;
                    sum[3] += a32;
                    count += 1;
                }
            }
            let at = (y * size + x) * 4;
            for (channel, total) in sum.iter().enumerate() {
                rgba[at + channel] = (total / count) as u8;
            }
        }
    }
    Some(Icon { size, rgba })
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

    #[test]
    fn a_console_program_takes_the_picture_of_its_package() {
        let package = tempfile::tempdir().unwrap();
        std::fs::write(package.path().join("package.json"), "{}").unwrap();
        std::fs::create_dir(package.path().join("assets")).unwrap();
        std::fs::create_dir(package.path().join("bin")).unwrap();
        let script = package.path().join("bin").join("tool.js");
        std::fs::write(&script, "").unwrap();
        let file = std::fs::File::create(package.path().join("assets").join("icon.png")).unwrap();
        let mut encoder = png::Encoder::new(file, 8, 4);
        encoder.set_color(png::ColorType::Rgba);
        let red = [255, 0, 0, 255].repeat(32);
        encoder
            .write_header()
            .unwrap()
            .write_image_data(&red)
            .unwrap();
        let args = [script.display().to_string()];

        let key = console_icon_key(Path::new(r"C:\node.exe"), &args, true);
        let icon = read_icon(&key).unwrap();

        assert_eq!(icon.size, ICON_SIZE as usize);
        let middle = (icon.size / 2 * icon.size + icon.size / 2) * 4;
        assert_eq!(icon.rgba[middle..middle + 4], [255, 0, 0, 255]);
        // Wider than high: the picture sits in the middle of the square.
        assert_eq!(icon.rgba[3], 0);
    }

    #[test]
    fn a_console_program_without_any_picture_has_no_icon() {
        // A picture of something else, above the folder of the program.
        let above = tempfile::tempdir().unwrap();
        let notepad = Path::new(&std::env::var_os("SystemRoot").unwrap()).join("notepad.exe");
        std::fs::copy(notepad, above.path().join("other.ico")).unwrap();
        let folder = above.path().join("tool");
        std::fs::create_dir(&folder).unwrap();
        let script = folder.join("tool.js");
        std::fs::write(&script, "").unwrap();
        let args = [script.display().to_string()];

        assert!(read_icon(&console_icon_key(Path::new("node.exe"), &args, true)).is_none());
    }

    #[test]
    fn a_program_with_an_icon_is_told_from_a_file_without_one() {
        let windows = std::env::var_os("SystemRoot").unwrap();
        let notepad = Path::new(&windows).join("notepad.exe");
        let folder = tempfile::tempdir().unwrap();
        let text = folder.path().join("plain.exe");
        std::fs::write(&text, "not a program").unwrap();

        assert!(has_own_icon(&notepad));
        assert!(!has_own_icon(&text));
    }
}
