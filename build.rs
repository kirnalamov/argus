//! Gives the programs an icon and a version that Windows can show.

use std::path::Path;

/// The kinds of resources, as Windows numbers them.
const RT_ICON: u16 = 3;
const RT_GROUP_ICON: u16 = 14;
const RT_VERSION: u16 = 16;

const ICON: &str = "assets/argus.ico";

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={ICON}");
    // The linker of Microsoft takes a compiled resource file as it is.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        let directory = std::env::var("OUT_DIR").expect("set by cargo");
        let file = Path::new(&directory).join("argus.res");
        let icon = std::fs::read(ICON).expect("the icon");
        std::fs::write(&file, resources(&icon)).expect("a writable build folder");
        println!("cargo:rustc-link-arg-bins={}", file.display());
    }
}

fn resources(icon: &[u8]) -> Vec<u8> {
    // Marks the file as one for 32 and 64 bits.
    let mut file = resource(0, 0, &[]);
    // An .ico file has a list of pictures with their places in the file. As a resource,
    // the list names their numbers instead.
    let word = |at: usize| u16::from_le_bytes([icon[at], icon[at + 1]]);
    let long = |at: usize| usize::from(word(at)) | usize::from(word(at + 2)) << 16;
    let count = word(4);
    let mut list = icon[..6].to_vec();
    for number in 0..count {
        let entry = 6 + usize::from(number) * 16;
        let (size, place) = (long(entry + 8), long(entry + 12));
        file.extend(resource(RT_ICON, number + 1, &icon[place..place + size]));
        list.extend(&icon[entry..entry + 12]);
        list.extend((number + 1).to_le_bytes());
    }
    file.extend(resource(RT_GROUP_ICON, 1, &list));
    file.extend(resource(RT_VERSION, 1, &version()));
    file
}

/// One entry of a .res file.
fn resource(kind: u16, name: u16, data: &[u8]) -> Vec<u8> {
    const HEADER: u32 = 32;
    const RUSSIAN: u16 = 0x0419;
    let mut entry = Vec::new();
    entry.extend((data.len() as u32).to_le_bytes());
    entry.extend(HEADER.to_le_bytes());
    for id in [kind, name] {
        entry.extend([0xff, 0xff]);
        entry.extend(id.to_le_bytes());
    }
    let is_marker = kind == 0;
    entry.extend(0_u32.to_le_bytes());
    // Movable, pure and discardable, as resource compilers write it.
    entry.extend(if is_marker { 0 } else { 0x1030_u16 }.to_le_bytes());
    entry.extend(if is_marker { 0 } else { RUSSIAN }.to_le_bytes());
    entry.extend([0; 8]);
    entry.extend(data);
    pad(&mut entry);
    entry
}

fn pad(data: &mut Vec<u8>) {
    data.resize(data.len().next_multiple_of(4), 0);
}

/// What the properties of the file show.
fn version() -> Vec<u8> {
    let part = |name: &str| -> u16 {
        let value = std::env::var(format!("CARGO_PKG_VERSION_{name}"));
        value.ok().and_then(|v| v.parse().ok()).unwrap_or(0)
    };
    let (major, minor, patch) = (part("MAJOR"), part("MINOR"), part("PATCH"));
    let high = u32::from(major) << 16 | u32::from(minor);
    let low = u32::from(patch) << 16;
    let fixed: Vec<u8> = [
        0xfeef_04bd, // The signature.
        0x0001_0000,
        high,
        low,
        high,
        low,
        0x3f,
        0,
        0x0004_0004, // For Windows NT.
        1,           // A program.
        0,
        0,
        0,
    ]
    .iter()
    .flat_map(|value: &u32| value.to_le_bytes())
    .collect();

    let text = format!("{major}.{minor}.{patch}");
    let strings: Vec<Vec<u8>> = [
        ("FileDescription", "Argus"),
        ("ProductName", "Argus"),
        ("FileVersion", &text),
        ("ProductVersion", &text),
    ]
    .iter()
    .map(|(name, value)| {
        let value: Vec<u8> = utf16(value);
        block(name, 1, value.len() / 2, &value, &[])
    })
    .collect();
    // Russian, in UTF-16.
    let table = block("041904B0", 1, 0, &[], &strings);
    let info = block("StringFileInfo", 1, 0, &[], &[table]);
    let translation = block("Translation", 0, 4, &[0x19, 0x04, 0xb0, 0x04], &[]);
    let languages = block("VarFileInfo", 1, 0, &[], &[translation]);
    let length = fixed.len();
    block("VS_VERSION_INFO", 0, length, &fixed, &[info, languages])
}

fn utf16(text: &str) -> Vec<u8> {
    let units = text.encode_utf16().chain([0]);
    units.flat_map(u16::to_le_bytes).collect()
}

/// The building block of version information. `length` counts letters in text.
fn block(name: &str, kind: u16, length: usize, value: &[u8], children: &[Vec<u8>]) -> Vec<u8> {
    let mut block = vec![0, 0];
    block.extend((length as u16).to_le_bytes());
    block.extend(kind.to_le_bytes());
    block.extend(utf16(name));
    pad(&mut block);
    block.extend(value);
    for child in children {
        pad(&mut block);
        block.extend(child);
    }
    let size = block.len() as u16;
    block[..2].copy_from_slice(&size.to_le_bytes());
    block
}
