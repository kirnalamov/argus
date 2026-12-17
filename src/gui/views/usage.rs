//! The chart of the overview, split by program.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use eframe::egui::{self, Align2, Color32, FontId, Painter, Rect, Shape, Stroke, Ui, pos2, vec2};

use super::overview::{Axis, Range, TipRow, grid, number, round_up, size, soften, tip};
use crate::config::{Home, same_image};
use crate::gui::Dashboard;
use crate::gui::theme::{self, MUTED, SOFT, TEXT};
use crate::gui::traffic::History;

/// Told apart by people who see colors differently as well. Checked against the
/// background of the chart, in this order.
const COLORS: [Color32; 5] = [
    Color32::from_rgb(0x26, 0xb0, 0x7a),
    Color32::from_rgb(0x9c, 0x88, 0xd6),
    Color32::from_rgb(0xb9, 0x8d, 0x3c),
    Color32::from_rgb(0x4f, 0x90, 0xcc),
    Color32::from_rgb(0xc9, 0x6b, 0x6b),
];
const REST: Color32 = Color32::from_rgb(0x8c, 0x88, 0x7d);
/// Reading a month of numbers for every frame would be a waste.
const FRESH: Duration = Duration::from_secs(1);

/// A program keeps its color as long as it is shown.
type Colors = [Option<String>; COLORS.len()];

#[derive(Default)]
pub struct UsageUi {
    colors: Colors,
    shown: Option<(Instant, Range, Layers)>,
}

struct Layer {
    name: String,
    color: Color32,
    /// One for each point in time.
    values: Vec<f32>,
    bytes: u64,
}

struct Layers {
    axis: Axis,
    /// From the bottom to the top.
    layers: Vec<Layer>,
}

impl Dashboard {
    /// What a program belongs to: the app of Argus that covers it, or its own name.
    fn usage_name(&self, path: &Path) -> String {
        let config = self.controller.config();
        let mut apps = config.into_iter().flat_map(|config| &config.apps);
        let home = Home::of(path).map(|(home, _)| home);
        let covering = apps.find(|app| {
            let is_family = || match (&home, Home::of(&app.path)) {
                (Some(home), Some((other, _))) => home.is_same(&other),
                _ => false,
            };
            let mut files = std::iter::once(&app.path).chain(&app.helpers);
            files.any(|file| same_image(file, path)) || is_family()
        });
        match covering {
            Some(app) => app.name.clone(),
            None => self.loader.program_name(path),
        }
    }

    pub(super) fn usage_chart(
        &mut self,
        ui: &Ui,
        painter: &Painter,
        plot: Rect,
        range: Range,
        now: u64,
    ) {
        let shown = self.usage_ui.shown.as_ref();
        if !shown.is_some_and(|(at, of, _)| *of == range && at.elapsed() < FRESH) {
            let mut names: HashMap<PathBuf, String> = HashMap::new();
            let name_of = |path: &Path| {
                let name = names.entry(path.to_owned());
                name.or_insert_with(|| self.usage_name(path)).clone()
            };
            let mut colors = self.usage_ui.colors.clone();
            let layers = Layers::new(&self.traffic.history(), range, now, &mut colors, name_of);
            self.usage_ui.colors = colors;
            self.usage_ui.shown = Some((Instant::now(), range, layers));
        }
        let Some((_, _, layers)) = &self.usage_ui.shown else {
            return;
        };
        if layers.layers.is_empty() {
            let text = if self.traffic.history().counts_programs {
                t!("Nothing here yet: counting by app has only just begun")
            } else {
                t!("Counting by app needs administrator rights")
            };
            let font = FontId::proportional(14.0);
            painter.text(plot.center(), Align2::CENTER_CENTER, text, font, MUTED);
            return;
        }
        draw(ui, painter, plot, layers);
    }
}

impl Layers {
    fn new(
        history: &History,
        range: Range,
        now: u64,
        colors: &mut Colors,
        mut name_of: impl FnMut(&Path) -> String,
    ) -> Self {
        let axis = Axis::new(range, now);
        let count = axis.spans.len();
        let mut programs: BTreeMap<String, (u64, Vec<f32>)> = BTreeMap::new();
        let mut rest = (0, vec![0.0; count]);
        for (index, (start, end)) in axis.spans.iter().enumerate() {
            for (path, bytes) in history.programs_between(range == Range::Hour, *start, *end) {
                let (sum, values) = match path {
                    Some(path) => programs
                        .entry(name_of(path))
                        .or_insert_with(|| (0, vec![0.0; count])),
                    None => &mut rest,
                };
                *sum += bytes;
                values[index] += axis.value(bytes, index);
            }
        }
        let mut sorted: Vec<_> = programs.into_iter().collect();
        sorted.sort_by_key(|(_, (bytes, _))| std::cmp::Reverse(*bytes));
        for (_, (bytes, values)) in sorted.split_off(sorted.len().min(COLORS.len())) {
            rest.0 += bytes;
            rest.1.iter_mut().zip(values).for_each(|(a, b)| *a += b);
        }
        for color in colors.iter_mut() {
            let is_shown = |name: &String| sorted.iter().any(|(shown, _)| shown == name);
            *color = color.take().filter(is_shown);
        }
        for (name, _) in &sorted {
            if !colors.iter().flatten().any(|known| known == name)
                && let Some(free) = colors.iter_mut().find(|color| color.is_none())
            {
                *free = Some(name.clone());
            }
        }
        let mut layers = Vec::new();
        for (name, color) in colors.iter().zip(COLORS) {
            let mut shown = sorted.iter();
            if let Some(found) = shown.position(|(shown, _)| Some(shown) == name.as_ref()) {
                let (name, (bytes, values)) = sorted.swap_remove(found);
                layers.push(Layer {
                    name,
                    color,
                    values,
                    bytes,
                });
            }
        }
        if rest.0 > 0 {
            layers.push(Layer {
                name: t!("Others").into(),
                color: REST,
                values: rest.1,
                bytes: rest.0,
            });
        }
        Self { axis, layers }
    }
}

fn draw(ui: &Ui, painter: &Painter, plot: Rect, data: &Layers) {
    let floor = plot.bottom() - 52.0;
    let upper = Rect::from_min_max(plot.min + vec2(0.0, 8.0), pos2(plot.right(), floor));
    let last = data.axis.spans.len() - 1;
    let total = |index: usize| -> f32 { data.layers.iter().map(|l| l.values[index]).sum() };
    let top = round_up((0..=last).map(total).fold(0.0, f32::max));
    let x = |index: usize| egui::lerp(plot.left()..=plot.right(), index as f32 / last as f32);
    let numbers = grid(painter, upper, top, data.axis.unit);

    let mut sums = vec![0.0; last + 1];
    let bottom: Vec<_> = (0..=last).map(|index| pos2(x(index), floor)).collect();
    let mut lower = soften(&bottom);
    for layer in &data.layers {
        let points: Vec<_> = (0..=last)
            .map(|index| {
                sums[index] += layer.values[index];
                pos2(x(index), floor - sums[index] / top * upper.height())
            })
            .collect();
        let curve = soften(&points);
        let mut mesh = egui::Mesh::default();
        for (number, (high, low)) in curve.iter().zip(&lower).enumerate() {
            // Fades like the chart of all programs together.
            mesh.colored_vertex(*high, layer.color.gamma_multiply(0.36));
            mesh.colored_vertex(*low, layer.color.gamma_multiply(0.07));
            if number > 0 {
                let corner = number as u32 * 2;
                mesh.add_triangle(corner - 2, corner - 1, corner);
                mesh.add_triangle(corner - 1, corner, corner + 1);
            }
        }
        painter.add(Shape::mesh(mesh));
        // Where a program is silent, its line would hide the one below.
        let line = Stroke::new(1.8, layer.color);
        let pairs: Vec<_> = curve.iter().zip(&lower).collect();
        for part in pairs.split(|(high, low)| low.y - high.y < 0.4) {
            if part.len() > 1 {
                let points = part.iter().map(|(high, _)| **high).collect();
                painter.add(Shape::line(points, line));
            }
        }
        lower = curve;
    }
    numbers(painter);
    legend(ui, painter, plot, floor + 8.0, &data.layers);

    let area = Rect::from_min_max(plot.min, pos2(plot.right(), floor));
    let pointer = ui.ctx().pointer_hover_pos();
    let Some(pointer) = pointer.filter(|p| area.contains(*p) && ui.rect_contains_pointer(area))
    else {
        return;
    };
    let share = (pointer.x - plot.left()) / plot.width();
    let index = ((share * last as f32).round() as usize).min(last);
    let line = Stroke::new(1.0, TEXT.gamma_multiply(0.5));
    painter.vline(x(index), upper.y_range(), line);
    let in_unit = |value: f32| format!("{} {}", number(value), data.axis.unit);
    let mut rows = vec![TipRow {
        dot: None,
        name: data.axis.times[index].clone(),
        value: in_unit(total(index)),
    }];
    // In the order in which they lie on top of each other.
    let used = data.layers.iter().rev().filter(|l| l.values[index] > 0.0);
    rows.extend(used.map(|layer| TipRow {
        dot: Some(layer.color),
        name: layer.name.clone(),
        value: in_unit(layer.values[index]),
    }));
    tip(painter, x(index), share, upper.top() - 14.0, &rows);
}

/// Two rows of three names, each with its color and amount.
fn legend(ui: &Ui, painter: &Painter, plot: Rect, top: f32, layers: &[Layer]) {
    let width = plot.width() / 3.0;
    let font = FontId::proportional(12.5);
    for (number, layer) in layers.iter().enumerate() {
        let (column, line) = (number % 3, number / 3);
        let corner = pos2(
            plot.left() + width * column as f32,
            top + 21.0 * line as f32,
        );
        let gap = if column == 2 { 0.0 } else { 18.0 };
        let row = Rect::from_min_size(corner, vec2(width - gap, 20.0));
        let dot = pos2(row.left() + 5.0, row.center().y);
        painter.circle_filled(dot, 4.0, layer.color);
        let (amount, unit) = size(layer.bytes);
        let amount = painter.text(
            row.right_center(),
            Align2::RIGHT_CENTER,
            format!("{amount} {unit}"),
            font.clone(),
            MUTED,
        );
        let name = Rect::from_min_max(
            pos2(row.left() + 16.0, row.top()),
            pos2(amount.left() - 8.0, row.bottom()),
        );
        theme::cell(ui, name, &layer.name, font.clone(), SOFT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::clock;

    #[test]
    fn the_largest_programs_get_a_color_and_keep_it() {
        let now = clock::unix();
        let mut history = History::default();
        let names = ["a", "b", "c", "d", "e", "f"];
        for (name, megabytes) in names.into_iter().zip([70, 60, 50, 40, 30, 5]) {
            history.add_program(now, Some(Path::new(name)), megabytes * 1_000_000);
        }
        let mut colors = Colors::default();
        let mut show = |history: &History| {
            let name_of = |path: &Path| path.display().to_string();
            Layers::new(history, Range::Hour, now, &mut colors, name_of).layers
        };
        let before = show(&history);
        assert_eq!(before.len(), 6);
        assert_eq!(before[5].bytes, 5_000_000);
        // Another one grows: it takes the place of the smallest, the others stay.
        history.add_program(now, Some(Path::new("f")), 100_000_000);
        let after = show(&history);
        let shown: Vec<_> = after.iter().map(|layer| &layer.name[..]).collect();
        assert_eq!(shown, ["a", "b", "c", "d", "f", "Others"]);
        for (old, new) in before.iter().zip(&after) {
            assert_eq!(old.color, new.color);
        }
    }

    #[test]
    fn the_pointer_shows_what_each_program_used() {
        let now = clock::unix();
        let mut history = History::default();
        history.add_program(now, Some(Path::new("browser")), 90_000_000);
        history.add_program(now, None, 10_000_000);
        let name_of = |path: &Path| path.display().to_string();
        let layers = Layers::new(&history, Range::Hour, now, &mut Colors::default(), name_of);
        let texts = |pointer: egui::Pos2| {
            let ctx = egui::Context::default();
            let mut found = Vec::new();
            // The first frame only tells egui what lies where.
            for _ in 0..2 {
                let input = egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(700.0, 300.0))),
                    events: vec![egui::Event::PointerMoved(pointer)],
                    ..Default::default()
                };
                let mut output = ctx.run_ui(input, |ui| {
                    let plot = Rect::from_min_size(pos2(50.0, 50.0), vec2(600.0, 160.0));
                    draw(ui, ui.painter(), plot, &layers);
                });
                output.textures_delta.clear();
                found = output
                    .shapes
                    .iter()
                    .filter_map(|shape| match &shape.shape {
                        Shape::Text(text) => Some(text.galley.text().to_owned()),
                        _ => None,
                    })
                    .collect();
            }
            found
        };
        let count = |texts: &[String], name: &str| texts.iter().filter(|t| *t == name).count();
        // In the legend, and over the latest minute in the box as well.
        let away = texts(pos2(10.0, 10.0));
        assert_eq!(count(&away, "browser"), 1, "{away:?}");
        let over = texts(pos2(649.0, 100.0));
        assert_eq!(count(&over, "browser"), 2, "{over:?}");
        assert_eq!(count(&over, "Others"), 2, "{over:?}");
    }
}
