//! The fonts of the dashboard, built into the program: Geologica for headings and
//! Golos Text for the rest.

use std::path::PathBuf;
use std::sync::Arc;

use eframe::egui::{Context, FontData, FontDefinitions, FontFamily};

pub const SEMIBOLD: &str = "semibold";
pub const LIGHT: &str = "light";
pub const HEADING: &str = "heading";

macro_rules! font {
    ($file:literal) => {
        include_bytes!(concat!("../../assets/fonts/", $file))
    };
}

/// The fonts of what lies on the desktop, as the dashboard has them.
#[cfg(windows)]
pub const ON_DESKTOP: [&[u8]; 3] = [
    font!("Geologica-Light.ttf"),
    font!("GolosText-Regular.ttf"),
    font!("GolosText-SemiBold.ttf"),
];

pub fn set(ctx: &Context) {
    ctx.set_fonts(definitions());
}

/// Signs that a font lacks come from Windows, and then from the fonts of egui.
fn definitions() -> FontDefinitions {
    let mut fonts = FontDefinitions::default();
    let mut add = |name: &str, data: FontData| {
        fonts.font_data.insert(name.to_owned(), Arc::new(data));
    };
    add(
        "text",
        FontData::from_static(font!("GolosText-Regular.ttf")),
    );
    add(
        SEMIBOLD,
        FontData::from_static(font!("GolosText-SemiBold.ttf")),
    );
    add(
        HEADING,
        FontData::from_static(font!("Geologica-Medium.ttf")),
    );
    add(LIGHT, FontData::from_static(font!("Geologica-Light.ttf")));
    let windows = std::env::var_os("SystemRoot").map(PathBuf::from);
    let mut add_installed = |name: &str, file: &str| {
        let path = windows.as_ref()?.join("Fonts").join(file);
        add(name, FontData::from_owned(std::fs::read(path).ok()?));
        Some(name.to_owned())
    };
    let segoe = add_installed("segoe", "segoeui.ttf");
    let consolas = add_installed("consolas", "consola.ttf");

    let mut others = fonts.families[&FontFamily::Proportional].clone();
    others.splice(0..0, segoe);
    for (family, name) in [
        (FontFamily::Proportional, "text"),
        (FontFamily::Name(SEMIBOLD.into()), SEMIBOLD),
        (FontFamily::Name(HEADING.into()), HEADING),
        (FontFamily::Name(LIGHT.into()), LIGHT),
    ] {
        let mut list = others.clone();
        list.insert(0, name.to_owned());
        fonts.families.insert(family, list);
    }
    let monospace = fonts.families.entry(FontFamily::Monospace).or_default();
    monospace.splice(0..0, consolas);
    fonts
}

#[cfg(test)]
mod tests {
    use eframe::egui::{Color32, FontId, RawInput};

    use super::*;

    #[test]
    fn each_family_has_its_own_letters() {
        let ctx = Context::default();
        set(&ctx);
        let mut widths = Vec::new();
        let mut output = ctx.run_ui(RawInput::default(), |ui| {
            let names = [SEMIBOLD, HEADING, LIGHT].map(|name| FontFamily::Name(name.into()));
            widths = [FontFamily::Proportional]
                .into_iter()
                .chain(names)
                .map(|family| {
                    let text = "Protection is on".to_owned();
                    let font = FontId::new(40.0, family);
                    let galley = ui.painter().layout_no_wrap(text, font, Color32::WHITE);
                    galley.size().x.round() as i32
                })
                .collect();
        });
        output.textures_delta.clear();
        widths.sort_unstable();
        widths.dedup();
        assert_eq!(widths.len(), 4, "{widths:?}");
    }
}
