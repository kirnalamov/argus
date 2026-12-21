//! Colors, fonts, pictures and the small controls that all pages share.

use std::collections::HashMap;

use eframe::egui::{
    self, Align2, Button, Color32, ColorImage, FontFamily, FontId, Frame, Margin, Rect, Response,
    RichText, Role, Sense, Slider, Stroke, TextEdit, TextStyle, TextureHandle, TextureOptions,
    Theme, Ui, Vec2, WidgetInfo, pos2, vec2,
};

use super::catalog::Icon;
use super::fonts::{self, HEADING, LIGHT, SEMIBOLD};
use crate::config::ProtectedApp;

pub const BACKGROUND: Color32 = Color32::from_rgb(0x0c, 0x0e, 0x0d);
pub const PANEL: Color32 = Color32::from_rgb(0x17, 0x1a, 0x19);
pub const SELECTED: Color32 = Color32::from_rgb(0x20, 0x22, 0x21);
pub const LINE: Color32 = Color32::from_rgb(0x23, 0x25, 0x24);
pub const STRONG_LINE: Color32 = Color32::from_rgb(0x39, 0x3b, 0x39);
/// The chosen one of several options.
const CHOSEN: Color32 = Color32::from_rgb(0x33, 0x37, 0x2f);
pub const TEXT: Color32 = Color32::from_rgb(0xec, 0xe8, 0xde);
pub const BRIGHT: Color32 = Color32::from_rgb(0xff, 0xfd, 0xf6);
pub const SOFT: Color32 = Color32::from_rgb(0xc9, 0xc5, 0xba);
pub const MUTED: Color32 = Color32::from_rgb(0xaa, 0xa6, 0x9b);
/// The bone color of the logo.
pub const ACCENT: Color32 = TEXT;
pub const SWITCH_ON: Color32 = Color32::from_rgb(0x1f, 0x9f, 0x6c);
pub const SWITCH_OFF: Color32 = Color32::from_rgb(0x47, 0x4b, 0x49);
const INPUT: Color32 = Color32::from_rgb(0x10, 0x13, 0x12);
pub const GREEN: Color32 = Color32::from_rgb(0x46, 0xcf, 0x95);
pub const AMBER: Color32 = Color32::from_rgb(0xf0, 0xb6, 0x4e);
pub const RED: Color32 = Color32::from_rgb(0xff, 0x8b, 0x73);

pub fn apply(ctx: &egui::Context) {
    fonts::set(ctx);
    ctx.set_theme(Theme::Dark);
    ctx.style_mut_of(Theme::Dark, |style| {
        style.spacing.item_spacing = vec2(8.0, 8.0);
        style.spacing.button_padding = vec2(18.0, 10.0);
        style.spacing.interact_size.y = 40.0;
        style.spacing.combo_height = 320.0;
        for (text_style, size) in [
            (TextStyle::Body, 14.5),
            (TextStyle::Button, 14.5),
            (TextStyle::Small, 13.0),
            (TextStyle::Heading, 34.0),
        ] {
            let font = FontId::proportional(size);
            style.text_styles.insert(text_style, font);
        }
        let font = FontId::monospace(13.5);
        style.text_styles.insert(TextStyle::Monospace, font);

        let visuals = &mut style.visuals;
        visuals.panel_fill = BACKGROUND;
        visuals.window_fill = PANEL;
        visuals.window_stroke = Stroke::new(1.0, STRONG_LINE);
        visuals.extreme_bg_color = INPUT;
        visuals.text_edit_bg_color = Some(INPUT);
        visuals.weak_text_color = Some(MUTED);
        visuals.hyperlink_color = ACCENT;
        visuals.selection.bg_fill = SWITCH_ON.gamma_multiply(0.55);
        visuals.menu_corner_radius = 14.into();
        visuals.selection.stroke = Stroke::new(1.0, TEXT);
        visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT);
        visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, LINE);
        for (widget, fill, line) in [
            (&mut visuals.widgets.inactive, SELECTED, STRONG_LINE),
            (&mut visuals.widgets.hovered, LINE, SWITCH_OFF),
            (&mut visuals.widgets.active, STRONG_LINE, ACCENT),
            (&mut visuals.widgets.open, LINE, SWITCH_OFF),
        ] {
            widget.bg_fill = fill;
            widget.weak_bg_fill = fill;
            widget.bg_stroke = Stroke::new(1.0, line);
            widget.fg_stroke = Stroke::new(1.0, TEXT);
            widget.corner_radius = 14.into();
            widget.expansion = 0.0;
        }
    });
}

pub fn semibold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name(SEMIBOLD.into()))
}

/// For big letters.
pub fn light(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name(LIGHT.into()))
}

/// For headings.
fn medium(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name(HEADING.into()))
}

/// The name of a page.
pub fn title(text: impl Into<String>) -> RichText {
    RichText::new(text).font(light(34.0)).color(TEXT)
}

pub fn heading(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text).font(medium(size)).color(TEXT)
}

pub fn muted(text: impl Into<String>) -> RichText {
    RichText::new(text).small().color(MUTED)
}

pub fn card(ui: &mut Ui, contents: impl FnOnce(&mut Ui)) {
    Frame::new()
        .fill(PANEL)
        .stroke(Stroke::new(1.0, LINE))
        .corner_radius(18)
        .inner_margin(Margin::symmetric(22, 18))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            contents(ui);
        });
    ui.add_space(6.0);
}

pub fn notice(ui: &mut Ui, color: Color32, contents: impl FnOnce(&mut Ui)) {
    Frame::new()
        .fill(color.gamma_multiply(0.10))
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.55)))
        .corner_radius(18)
        .inner_margin(Margin::symmetric(20, 13))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            contents(ui);
        });
    ui.add_space(6.0);
}

pub fn separator(ui: &mut Ui) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 1.0), Sense::hover());
    ui.painter().rect_filled(rect, 0, LINE);
}

pub fn primary(text: &str) -> Button<'static> {
    let text = RichText::new(text).color(BACKGROUND).font(semibold(14.5));
    Button::new(text)
        .fill(ACCENT)
        .stroke(Stroke::NONE)
        .corner_radius(24)
}

/// Any other button.
pub fn quiet(text: impl Into<RichText>) -> Button<'static> {
    Button::new(text.into())
        .fill(PANEL)
        .stroke(Stroke::new(1.0, STRONG_LINE))
        .corner_radius(24)
}

pub fn link(ui: &mut Ui, text: &str) -> Response {
    let text = RichText::new(text).color(ACCENT).underline();
    let link = ui.add(Button::new(text).frame(false));
    link.on_hover_cursor(egui::CursorIcon::PointingHand)
}

pub fn dot(ui: &mut Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(vec2(9.0, 9.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), 4.5, color);
}

pub fn search(ui: &mut Ui, text: &mut String, hint: &str, width: f32) {
    ui.add(
        TextEdit::singleline(text)
            .hint_text(RichText::new(hint).color(MUTED))
            .margin(Margin::symmetric(16, 12))
            .desired_width(width),
    );
}

/// `label` is for screen readers.
pub fn switch(ui: &mut Ui, on: &mut bool, label: &str) -> Response {
    let (rect, mut response) = ui.allocate_exact_size(vec2(42.0, 24.0), Sense::click());
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    let enabled = ui.is_enabled();
    response.widget_info(|| WidgetInfo::selected(Role::CheckBox, enabled, *on, label));
    let position = ui.ctx().animate_bool(response.id, *on);
    let painter = ui.painter();
    let fill = if *on { SWITCH_ON } else { SWITCH_OFF };
    painter.rect_filled(rect, 12, fill);
    if response.has_focus() {
        let stroke = Stroke::new(2.0, ACCENT);
        painter.rect_stroke(rect.expand(2.0), 14, stroke, egui::StrokeKind::Outside);
    }
    let x = egui::lerp(rect.left() + 12.0..=rect.right() - 12.0, position);
    painter.circle_filled(pos2(x, rect.center().y), 9.0, BRIGHT);
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// A title with an explanation below, and the switch at the right edge.
pub fn switch_row(ui: &mut Ui, title: &str, hint: &str, on: &mut bool) -> bool {
    row(
        ui,
        |ui| {
            ui.label(title);
            if !hint.is_empty() {
                ui.label(muted(hint));
            }
        },
        |ui| switch(ui, on, title).changed(),
    )
}

/// Settings that belong to the switch above them.
pub fn nested<R>(ui: &mut Ui, contents: impl FnOnce(&mut Ui) -> R) -> R {
    let frame = Frame::new()
        .fill(INPUT)
        .stroke(Stroke::new(1.0, LINE))
        .corner_radius(14)
        .inner_margin(Margin::symmetric(16, 14));
    frame
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            contents(ui)
        })
        .inner
}

/// A size in percent. Returns whether the user has settled on a new one.
pub fn slider_row(
    ui: &mut Ui,
    title: &str,
    percent: &mut u16,
    range: std::ops::RangeInclusive<u16>,
) -> bool {
    ui.horizontal(|ui| {
        ui.allocate_ui(vec2(160.0, 24.0), |ui| {
            ui.set_width(160.0);
            ui.label(title);
        });
        let visuals = &mut ui.style_mut().visuals;
        visuals.selection.bg_fill = SWITCH_ON;
        for widget in [
            &mut visuals.widgets.inactive,
            &mut visuals.widgets.hovered,
            &mut visuals.widgets.active,
        ] {
            widget.bg_fill = SWITCH_OFF;
            widget.fg_stroke = Stroke::new(1.0, BRIGHT);
        }
        ui.spacing_mut().interact_size.y = 24.0;
        ui.spacing_mut().slider_width = (ui.available_width() - 80.0).clamp(80.0, 320.0);
        let slider = Slider::new(percent, range)
            .step_by(5.0)
            .show_value(false)
            .trailing_fill(true);
        let response = ui.add(slider);
        ui.label(RichText::new(format!("{percent} %")).color(SOFT));
        // Not while it is still being dragged.
        response.drag_stopped() || response.changed() && !response.dragged()
    })
    .inner
}

/// Wrapping text on the left and a control on the right.
pub fn row<R>(ui: &mut Ui, left: impl FnOnce(&mut Ui), right: impl FnOnce(&mut Ui) -> R) -> R {
    ui.horizontal(|ui| {
        // The control comes first, so that the text knows how much room is left.
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let result = right(ui);
            ui.add_space(8.0);
            let layout = egui::Layout::top_down(egui::Align::Min);
            ui.with_layout(layout, |ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                left(ui);
            });
            result
        })
        .inner
    })
    .inner
}

/// Mutually exclusive options next to each other.
pub fn segments<T: Copy + PartialEq>(ui: &mut Ui, options: &[(T, &str)], value: &mut T) -> bool {
    let mut changed = false;
    let frame = Frame::new()
        .fill(INPUT)
        .stroke(Stroke::new(1.0, LINE))
        .corner_radius(23)
        .inner_margin(Margin::same(3));
    frame.show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 3.0;
            let mut options = options.to_vec();
            if ui.layout().prefer_right_to_left() {
                options.reverse();
            }
            for (option, name) in &options {
                let selected = option == value;
                let color = if selected { TEXT } else { MUTED };
                let fill = if selected {
                    CHOSEN
                } else {
                    Color32::TRANSPARENT
                };
                let button = Button::new(RichText::new(*name).color(color))
                    .fill(fill)
                    .stroke(Stroke::NONE)
                    .corner_radius(20)
                    .selected(false);
                if ui.add(button).clicked() && !selected {
                    *value = *option;
                    changed = true;
                }
            }
        });
    });
    changed
}

/// Cuts off what does not fit, and shows the whole text on hovering.
pub fn cell(ui: &Ui, rect: Rect, text: &str, font: FontId, color: Color32) {
    let mut job = egui::text::LayoutJob::simple_singleline(text.to_owned(), font, color);
    job.wrap = egui::text::TextWrapping::truncate_at_width(rect.width());
    let galley = ui.painter().layout_job(job);
    let position = pos2(rect.left(), rect.center().y - galley.size().y / 2.0);
    ui.painter().galley(position, galley, color);
}

/// A round light that fades out towards its edge.
pub fn glow(painter: &egui::Painter, center: egui::Pos2, radius: Vec2, color: Color32) {
    const SPOKES: u32 = 48;
    const RINGS: u32 = 10;
    let mut mesh = egui::Mesh::default();
    mesh.colored_vertex(center, color);
    for ring in 1..=RINGS {
        let out = ring as f32 / RINGS as f32;
        let color = color.gamma_multiply((1.0 - out) * (1.0 - out) * (1.0 + 2.0 * out));
        for spoke in 0..SPOKES {
            let angle = std::f32::consts::TAU * spoke as f32 / SPOKES as f32;
            mesh.colored_vertex(center + egui::Vec2::angled(angle) * radius * out, color);
            let next = (spoke + 1) % SPOKES;
            let outer = 1 + (ring - 1) * SPOKES;
            if ring == 1 {
                mesh.add_triangle(0, outer + spoke, outer + next);
            } else {
                let inner = outer - SPOKES;
                mesh.add_triangle(inner + spoke, outer + spoke, outer + next);
                mesh.add_triangle(inner + spoke, outer + next, inner + next);
            }
        }
    }
    painter.add(egui::Shape::mesh(mesh));
}

/// A rectangle whose color changes from one edge to the opposite one.
pub fn fade(painter: &egui::Painter, rect: Rect, start: Color32, end: Color32, down: bool) {
    let mut mesh = egui::Mesh::default();
    let corners = [
        (rect.left_top(), start),
        (rect.right_top(), if down { start } else { end }),
        (rect.right_bottom(), end),
        (rect.left_bottom(), if down { end } else { start }),
    ];
    for (corner, color) in corners {
        mesh.colored_vertex(corner, color);
    }
    mesh.add_triangle(0, 1, 2);
    mesh.add_triangle(0, 2, 3);
    painter.add(egui::Shape::mesh(mesh));
}

/// Textures, created when they are first shown.
#[derive(Default)]
pub struct Pictures {
    flags: Option<TextureHandle>,
    eye: Option<TextureHandle>,
    icons: HashMap<String, TextureHandle>,
}

/// Width by height of one flag on the sheet, and the number per row.
const FLAG: Vec2 = vec2(72.0, 52.0);
const FLAGS_PER_ROW: usize = 16;
pub const FLAG_SHEET: &[u8] = include_bytes!("../../assets/flags.png");
const FLAG_CODES: &str = include_str!("../../assets/flags.txt");

/// The place of a flag on the sheet.
pub fn flag_part(country: &str) -> Option<Rect> {
    let index = FLAG_CODES.split_whitespace().position(|c| c == country)?;
    let (column, row) = (index % FLAGS_PER_ROW, index / FLAGS_PER_ROW);
    let cell = vec2(column as f32, row as f32);
    // Half a pixel less on each side, or the neighbors would shine through.
    Some(Rect::from_min_size((cell * FLAG).to_pos2(), FLAG).shrink(0.5))
}

impl Pictures {
    /// Draws nothing for an unknown country, but takes up the same room.
    pub fn flag(&mut self, ui: &mut Ui, country: Option<&str>, height: f32) -> Response {
        let size = vec2(height * FLAG.x / FLAG.y, height);
        let (rect, response) = ui.allocate_exact_size(size, Sense::hover());
        let Some(country) = country else {
            let dash = FontId::proportional(height);
            let painter = ui.painter();
            painter.text(rect.center(), Align2::CENTER_CENTER, "–", dash, MUTED);
            return response.on_hover_text(t!("Unknown country"));
        };
        self.paint_flag(ui, rect, country);
        response.on_hover_text(crate::geo_sync::country_name(country))
    }

    pub fn paint_flag(&mut self, ui: &Ui, rect: Rect, country: &str) {
        self.paint_flag_on(ui.painter(), rect, country);
    }

    pub fn paint_flag_on(&mut self, painter: &egui::Painter, rect: Rect, country: &str) {
        let Some(part) = flag_part(country) else {
            // Better the code than nothing.
            let font = FontId::proportional(rect.height() * 0.8);
            painter.text(rect.center(), Align2::CENTER_CENTER, country, font, MUTED);
            return;
        };
        let texture = self.flags.get_or_insert_with(|| {
            let image = eframe::icon_data::from_png_bytes(FLAG_SHEET).expect("a valid picture");
            let size = [image.width as usize, image.height as usize];
            let image = ColorImage::from_rgba_unmultiplied(size, &image.rgba);
            painter.ctx().load_texture("flags", image, smooth())
        });
        let sheet = texture.resolution_vec2();
        let uv = Rect::from_min_max(
            pos2(part.min.x / sheet.x, part.min.y / sheet.y),
            pos2(part.max.x / sheet.x, part.max.y / sheet.y),
        );
        painter.image(texture.id(), rect, uv, Color32::WHITE);
    }

    /// The eye that the notices show, with round corners.
    pub fn paint_eye(&mut self, painter: &egui::Painter, rect: Rect) {
        let texture = self.eye.get_or_insert_with(|| {
            let png = include_bytes!("../../assets/argus/eye.png");
            let image = eframe::icon_data::from_png_bytes(png).expect("a valid picture");
            let size = [image.width as usize, image.height as usize];
            let image = ColorImage::from_rgba_unmultiplied(size, &image.rgba);
            painter.ctx().load_texture("eye", image, smooth())
        });
        painter.rect_filled(rect, 13, Color32::from_rgb(0x0a, 0x0b, 0x0b));
        let uv = Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0));
        painter.image(texture.id(), rect, uv, Color32::WHITE);
    }

    pub fn add_icon(&mut self, ctx: &egui::Context, source: String, icon: &Icon) {
        let image = ColorImage::from_rgba_premultiplied([icon.size, icon.size], &icon.rgba);
        let texture = ctx.load_texture(&source, image, smooth());
        self.icons.insert(source, texture);
    }

    /// Draws the first letter until there is an icon.
    /// The icon of an app: its own, or for a console program without one the sign of
    /// a terminal, else its first letter.
    pub fn paint_app_icon(&self, ui: &Ui, rect: Rect, source: &str, app: &ProtectedApp) {
        if app.console.is_some() && !self.icons.contains_key(source) {
            paint_console_icon(ui, rect);
        } else {
            self.paint_icon(ui, rect, source, &app.name);
        }
    }

    pub fn has_icon(&self, source: &str) -> bool {
        self.icons.contains_key(source)
    }

    pub fn paint_icon(&self, ui: &Ui, rect: Rect, source: &str, name: &str) {
        if let Some(texture) = self.icons.get(source) {
            let uv = Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0));
            ui.painter().image(texture.id(), rect, uv, Color32::WHITE);
            return;
        }
        let painter = ui.painter();
        painter.rect_filled(rect, rect.width() * 0.22, STRONG_LINE);
        let letter: String = name.chars().take(1).flat_map(char::to_uppercase).collect();
        let font = semibold(rect.height() * 0.5);
        painter.text(rect.center(), Align2::CENTER_CENTER, letter, font, TEXT);
    }
}

/// The sign of console programs: a prompt on a dark tile.
pub fn paint_console_icon(ui: &Ui, rect: Rect) {
    let painter = ui.painter();
    painter.rect_filled(rect, rect.width() * 0.27, SELECTED);
    let font = FontId::monospace(rect.height() * 0.38);
    painter.text(rect.center(), Align2::CENTER_CENTER, ">_", font, GREEN);
}

pub fn smooth() -> TextureOptions {
    TextureOptions::LINEAR.with_mipmap_mode(Some(egui::TextureFilter::Linear))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_flag_sheet_matches_its_list() {
        let png = include_bytes!("../../assets/flags.png");
        let sheet = eframe::icon_data::from_png_bytes(png).unwrap();
        let count = FLAG_CODES.split_whitespace().count();
        assert_eq!(sheet.width as usize, FLAG.x as usize * FLAGS_PER_ROW);
        let rows = count.div_ceil(FLAGS_PER_ROW);
        assert_eq!(sheet.height as usize, FLAG.y as usize * rows);

        let has_flag = |code: &&str| FLAG_CODES.split_whitespace().any(|c| c == *code);
        let missing: Vec<_> = crate::geo_sync::countries()
            .filter(|code| !has_flag(code))
            .collect();
        assert!(missing.is_empty(), "{missing:?}");
    }
}
