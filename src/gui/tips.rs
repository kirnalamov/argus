//! Cards that tell what Argus can do, and where. They lie one after the other in the same
//! place: all of them at the first start and from the settings, and after an update only
//! those that are new since the cards were last seen.

use std::path::{Path, PathBuf};
use std::time::Instant;

use eframe::egui::{
    self, Align2, Color32, Context, FontId, Frame, Id, Key, Modal, Painter, Pos2, Rect, RichText,
    Sense, Shape, Stroke, StrokeKind, Ui, Vec2, pos2, vec2,
};

use super::theme::{
    self, AMBER, BACKGROUND, GREEN, LINE, MUTED, PANEL, Pictures, RED, SELECTED, SOFT, STRONG_LINE,
    TEXT,
};
use super::{Tab, head, views};

type Version = [u16; 3];

/// Whoever saw only cards older than this sees all of them again.
const ALL_CHANGED: Version = [0, 2, 0];

const SIZE: Vec2 = vec2(720.0, 500.0);
const PICTURE: f32 = 236.0;
const SIDE: f32 = 36.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Topic {
    Argus,
    Tunnel,
    Programs,
    Console,
    Exits,
    Browsers,
    Power,
    CutOff,
    Clock,
    Firewall,
    Traffic,
    Update,
}

const TOPICS: [Topic; 12] = [
    Topic::Argus,
    Topic::Tunnel,
    Topic::Programs,
    Topic::Console,
    Topic::Exits,
    Topic::Browsers,
    Topic::Power,
    Topic::CutOff,
    Topic::Clock,
    Topic::Firewall,
    Topic::Traffic,
    Topic::Update,
];

impl Topic {
    /// The version that added the card, or last changed what it tells.
    fn changed(self) -> Version {
        match self {
            Self::Console => [0, 3, 1],
            Self::Browsers => [0, 4, 0],
            Self::Update => [0, 2, 2],
            _ => ALL_CHANGED,
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::Argus => t!("What you can do in Argus"),
            Self::Tunnel => t!("Choose the tunnel"),
            Self::Programs => t!("Protect any program"),
            Self::Console => t!("Protect console programs"),
            Self::Exits => t!("Allow only certain IPs or a country"),
            Self::Browsers => t!("Open sites only at the right exit"),
            Self::Power => t!("Switch protection with one button"),
            Self::CutOff => t!("Cut off the network for all"),
            Self::Clock => t!("Keep your own time in view"),
            Self::Firewall => t!("Set up the Windows firewall"),
            Self::Traffic => t!("See who uses the traffic"),
            Self::Update => t!("Update or remove Argus"),
        }
    }

    fn text(self) -> &'static str {
        match self {
            Self::Argus => t!(
                "It keeps the programs you choose off the internet whenever your tunnel is missing. Here is what you can do with it."
            ),
            Self::Tunnel => t!(
                "Connect the tunnel, and Argus recognizes it by its name. Switch this off to choose the adapter by hand."
            ),
            Self::Programs => t!(
                "Choose it from the list or point to its file. Without the tunnel it freezes, and it goes on once the tunnel is back."
            ),
            Self::Console => t!(
                "Commands such as npm, pip or gemini get their own copy of the interpreter. Typed in a terminal, they start only under the protection of Argus."
            ),
            Self::Exits => t!(
                "The program works only with the addresses you saved, or only from one country. With any other exit it freezes."
            ),
            Self::Browsers => t!(
                "The extension for your browser comes with Argus. A site with a rule opens only at the exits you allow, otherwise the browser shows a page of Argus."
            ),
            Self::Power => t!(
                "Green means that the exit is verified. Press the button to switch protection off, and again to switch it on."
            ),
            Self::CutOff => t!(
                "One press takes the network away from all protected programs. Another gives it back."
            ),
            Self::Clock => t!(
                "Windows shows the time of the exit, and the clock on your screen the time at home. Drag it to where you like."
            ),
            Self::Firewall => {
                t!("See what Windows allows each program, and change it with ready-made presets.")
            }
            Self::Traffic => t!(
                "The chart covers an hour, a day or 30 days: everything together, or app by app."
            ),
            Self::Update => t!(
                "Argus tells you when a new version is out, and installs it with one button. Settings stay. You can remove Argus like any other program."
            ),
        }
    }

    /// The way there, and the page that it starts on.
    fn place(self) -> Option<(String, Option<Tab>)> {
        let (way, tab) = match self {
            Self::Argus => return None,
            Self::Tunnel => ([t!("Settings"), t!("Connection")], Tab::Settings),
            Self::Programs => ([t!("Apps"), t!("Add an app")], Tab::Apps),
            Self::Console => ([t!("Add an app"), t!("Console program…")], Tab::Apps),
            Self::Exits => ([t!("Apps"), t!("Which IP it works with")], Tab::Apps),
            Self::Browsers => ([t!("Browsers"), t!("How to install")], Tab::Browsers),
            Self::Power => ([t!("Overview"), t!("the round button")], Tab::Overview),
            Self::CutOff => (
                [t!("At the bottom left"), t!("Cut off network")],
                Tab::Overview,
            ),
            Self::Clock => ([t!("Settings"), t!("Your usual region")], Tab::Settings),
            Self::Firewall => ([t!("Firewall"), t!("Create a rule")], Tab::Firewall),
            Self::Traffic => ([t!("Overview"), t!("Traffic")], Tab::Overview),
            Self::Update => ([t!("Settings"), t!("Updates")], Tab::Settings),
        };
        Some((way.join(" → "), Some(tab)))
    }
}

/// What the user did with the cards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Closed,
    /// To the page where the thing is.
    Go(Tab),
}

enum Step {
    Next,
    Back,
    To(usize),
    End(Answer),
}

#[derive(Default)]
pub struct Tips {
    /// The number of the card, and since when it is shown.
    shown: Option<(usize, Instant)>,
    /// The cards that are shown, in order.
    topics: Vec<Topic>,
    /// Only what is new after an update.
    news: bool,
    /// Remembers the last version whose cards were seen.
    file: Option<PathBuf>,
}

fn version(text: &str) -> Option<Version> {
    let mut parts = text.trim().split('.').map(|part| part.parse().ok());
    Some([parts.next()??, parts.next()??, parts.next()??])
}

impl Tips {
    /// Opens the cards unless they have been seen, or only the new ones.
    pub fn new(file: Option<PathBuf>) -> Self {
        let seen = file
            .as_deref()
            .and_then(|file| version(&std::fs::read_to_string(file).ok()?));
        let mut tips = Self {
            file,
            ..Self::default()
        };
        match seen {
            Some(seen) if seen >= ALL_CHANGED => {
                let new: Vec<Topic> = TOPICS
                    .into_iter()
                    .filter(|topic| topic.changed() > seen)
                    .collect();
                if !new.is_empty() {
                    tips.show_topics(new, true);
                }
            }
            _ => tips.open(),
        }
        tips
    }

    /// All the cards.
    pub fn open(&mut self) {
        self.show_topics(TOPICS.to_vec(), false);
    }

    fn show_topics(&mut self, topics: Vec<Topic>, news: bool) {
        self.topics = topics;
        self.news = news;
        self.shown = Some((0, Instant::now()));
    }

    fn close(&mut self) {
        self.shown = None;
        let Some(file) = &self.file else {
            return;
        };
        let folder = file.parent().map_or(Ok(()), std::fs::create_dir_all);
        let written = folder.and_then(|()| std::fs::write(file, env!("CARGO_PKG_VERSION")));
        if let Err(error) = written {
            let name = file.display();
            log::warn!("{}", tf!("could not write {name}: {error}", name, error));
        }
    }

    /// Drawn above the page, which waits meanwhile. Returns how it ended.
    pub fn show(&mut self, ctx: &Context, pictures: &mut Pictures) -> Option<Answer> {
        let (number, since) = self.shown?;
        let appeared = head::ease(since.elapsed().as_secs_f32() / 0.2);
        if appeared < 1.0 {
            ctx.request_repaint();
        }
        let frame = Frame::new()
            .fill(PANEL)
            .stroke(Stroke::new(1.0, STRONG_LINE))
            .corner_radius(24);
        let modal = Modal::new(Id::unique("tips"))
            .backdrop_color(Color32::from_black_alpha(170))
            .frame(frame);
        let topics = &self.topics;
        let news = self.news;
        let step = modal.show(ctx, |ui| card(ui, pictures, topics, news, number, appeared));
        let last = self.topics.len().saturating_sub(1);
        let number = match step.inner.or_else(|| keys(ctx))? {
            Step::Next if number == last => {
                self.close();
                return Some(Answer::Closed);
            }
            Step::Next => number + 1,
            Step::Back => number.saturating_sub(1),
            Step::To(number) => number,
            Step::End(answer) => {
                self.close();
                return Some(answer);
            }
        };
        self.shown = Some((number, Instant::now()));
        ctx.request_repaint();
        None
    }
}

fn keys(ctx: &Context) -> Option<Step> {
    // A focused button takes Enter itself.
    let is_free = ctx.memory(|memory| memory.focused().is_none());
    ctx.input(|input| {
        let pressed = |key| input.key_pressed(key);
        if pressed(Key::ArrowRight) || is_free && pressed(Key::Enter) {
            Some(Step::Next)
        } else if pressed(Key::ArrowLeft) {
            Some(Step::Back)
        } else if pressed(Key::Escape) {
            Some(Step::End(Answer::Closed))
        } else {
            None
        }
    })
}

/// Everything has a fixed place, so that nothing moves from card to card.
fn card(
    ui: &mut Ui,
    pictures: &mut Pictures,
    topics: &[Topic],
    news: bool,
    number: usize,
    appeared: f32,
) -> Option<Step> {
    let topic = topics[number];
    let (rect, _) = ui.allocate_exact_size(SIZE, Sense::hover());
    let mut step = None;

    let stage = Rect::from_min_size(rect.min, vec2(SIZE.x, PICTURE));
    let rounded = egui::CornerRadius {
        nw: 24,
        ne: 24,
        sw: 0,
        se: 0,
    };
    ui.painter().rect_filled(stage, rounded, BACKGROUND);
    let mut painter = ui.painter().with_clip_rect(stage);
    painter.multiply_opacity(appeared);
    draw(&painter, pictures, stage, topic);
    if news {
        let version = env!("CARGO_PKG_VERSION");
        let text = tf!("New in Argus {version}", version);
        let font = theme::semibold(13.0);
        let width = painter
            .layout_no_wrap(text.clone(), font.clone(), GREEN)
            .size()
            .x;
        let badge = Rect::from_min_size(
            stage.min + vec2(SIDE - 12.0, 20.0),
            vec2(width + 24.0, 28.0),
        );
        let fill = GREEN.gamma_multiply(0.16);
        painter.rect(badge, 14, fill, Stroke::new(1.0, GREEN), StrokeKind::Inside);
        painter.text(badge.center(), Align2::CENTER_CENTER, text, font, GREEN);
    }
    let edge = [stage.left_bottom(), stage.right_bottom()];
    ui.painter().line_segment(edge, Stroke::new(1.0, LINE));

    let left = rect.left() + SIDE;
    let width = SIZE.x - 2.0 * SIDE;
    let line = |top: f32, height: f32| {
        Rect::from_min_size(pos2(left, rect.top() + top), vec2(width, height))
    };
    let mut words = ui.new_child(egui::UiBuilder::new().max_rect(line(PICTURE + 24.0, 140.0)));
    words.set_opacity(appeared);
    words.spacing_mut().item_spacing.y = 8.0;
    words.label(theme::heading(topic.title(), 23.0));
    words.label(RichText::new(topic.text()).size(15.0).color(SOFT));
    if let Some((way, tab)) = topic.place() {
        words.add_space(4.0);
        words.horizontal(|ui| {
            ui.spacing_mut().button_padding = vec2(0.0, 0.0);
            ui.label(theme::muted(t!("Where:")));
            match tab {
                Some(tab) => {
                    if theme::link(ui, &way).clicked() {
                        step = Some(Step::End(Answer::Go(tab)));
                    }
                }
                None => {
                    ui.label(way);
                }
            }
        });
    }

    let row = line(SIZE.y - 24.0 - 44.0, 44.0);
    if topics.len() > 1
        && let Some(number) = dots(ui, row, topics.len(), number)
    {
        step = Some(Step::To(number));
    }
    let is_last = number + 1 == topics.len();
    let next = if is_last { t!("Done") } else { t!("Next") };
    let button = Rect::from_min_size(pos2(row.right() - 128.0, row.top()), vec2(128.0, 44.0));
    if ui.put(button, theme::primary(next)).clicked() {
        step = Some(Step::Next);
    }
    let button = button.translate(vec2(-138.0, 0.0));
    let (text, other) = if number == 0 {
        (t!("Skip"), Step::End(Answer::Closed))
    } else {
        (t!("Back"), Step::Back)
    };
    if ui.put(button, theme::quiet(text)).clicked() {
        step = Some(other);
    }

    let corner = Rect::from_center_size(rect.right_top() + vec2(-30.0, 30.0), vec2(32.0, 32.0));
    let close = ui.interact(corner, ui.scope_id().with("close"), Sense::click());
    let enabled = ui.is_enabled();
    close.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, t!("Close")));
    let active = close.hovered() || close.has_focus();
    let stroke = Stroke::new(1.6, if active { TEXT } else { MUTED });
    for x in [-5.0, 5.0] {
        let arm = vec2(x, 5.0);
        let ends = [corner.center() - arm, corner.center() + arm];
        ui.painter().line_segment(ends, stroke);
    }
    if close
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .clicked()
    {
        step = Some(Step::End(Answer::Closed));
    }
    step
}

/// Returns the one that was clicked.
fn dots(ui: &Ui, row: Rect, count: usize, current: usize) -> Option<usize> {
    const STEP: f32 = 16.0;
    let mut clicked = None;
    for number in 0..count {
        let center = pos2(row.left() + 4.0 + number as f32 * STEP, row.center().y);
        let place = Rect::from_center_size(center, vec2(STEP, 24.0));
        let dot = ui.interact(place, ui.scope_id().with(number), Sense::click());
        let color = if number == current {
            GREEN
        } else if dot.hovered() {
            SOFT
        } else {
            STRONG_LINE
        };
        ui.painter().circle_filled(center, 4.0, color);
        if dot
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .clicked()
        {
            clicked = Some(number);
        }
    }
    clicked
}

fn centered(stage: Rect, width: f32, height: f32) -> Rect {
    Rect::from_center_size(stage.center(), vec2(width, height))
}

fn panel(painter: &Painter, rect: Rect) {
    let line = Stroke::new(1.0, LINE);
    painter.rect(rect, 16, PANEL, line, StrokeKind::Inside);
}

fn words(painter: &Painter, at: Pos2, anchor: Align2, text: &str, size: f32, color: Color32) {
    painter.text(at, anchor, text, FontId::proportional(size), color);
}

/// A part of the program in small. Nothing in it can be pressed.
fn draw(painter: &Painter, pictures: &mut Pictures, stage: Rect, topic: Topic) {
    let middle = stage.center();
    let light = |color: Color32| {
        theme::glow(
            painter,
            middle,
            vec2(330.0, 190.0),
            color.gamma_multiply(0.16),
        );
    };
    match topic {
        Topic::Argus => {
            light(GREEN);
            pictures.paint_eye(painter, centered(stage, 148.0, 148.0));
        }
        Topic::Tunnel => {
            light(GREEN);
            let rect = centered(stage, 440.0, 112.0);
            panel(painter, rect);
            let left = rect.left() + 24.0;
            let name = t!("Find the tunnel automatically");
            let at = pos2(left, rect.top() + 36.0);
            words(painter, at, Align2::LEFT_CENTER, name, 15.0, TEXT);
            switch(painter, pos2(rect.right() - 45.0, rect.top() + 36.0));
            let name = "tun0";
            let found = tf!("Found: {name}", name);
            let at = pos2(left, rect.bottom() - 34.0);
            painter.circle_filled(at + vec2(4.0, 0.0), 4.5, GREEN);
            let at = at + vec2(18.0, 0.0);
            words(painter, at, Align2::LEFT_CENTER, &found, 14.0, GREEN);
        }
        Topic::Programs => {
            light(GREEN);
            let rect = centered(stage, 440.0, 148.0);
            panel(painter, rect);
            for (number, name, state, color) in [
                (0.0, t!("Browser"), t!("Running"), GREEN),
                (1.0, t!("Messenger"), t!("Frozen"), RED),
            ] {
                let y = rect.top() + 41.0 + number * 66.0;
                let icon = Rect::from_center_size(pos2(rect.left() + 42.0, y), vec2(38.0, 38.0));
                painter.rect_filled(icon, 11, SELECTED);
                let letter: String = name.chars().take(1).collect();
                words(
                    painter,
                    icon.center(),
                    Align2::CENTER_CENTER,
                    &letter,
                    17.0,
                    SOFT,
                );
                let at = pos2(icon.right() + 16.0, y);
                words(painter, at, Align2::LEFT_CENTER, name, 15.0, TEXT);
                let at = pos2(rect.right() - 24.0, y);
                words(painter, at, Align2::RIGHT_CENTER, state, 14.0, color);
            }
            let ends = [rect.left_center(), rect.right_center()];
            painter.line_segment(ends, Stroke::new(1.0, LINE));
        }
        Topic::Console => {
            light(GREEN);
            let rect = centered(stage, 400.0, 150.0);
            panel(painter, rect);
            let left = rect.left() + 24.0;
            let line = |row: f32| pos2(left, rect.top() + 34.0 + row * 28.0);
            let mono = |size: f32| FontId::monospace(size);
            let prompt = "PS C:\\code> ";
            let anchor = Align2::LEFT_CENTER;
            let typed = painter.text(line(0.0), anchor, prompt, mono(14.0), MUTED);
            painter.text(typed.right_center(), anchor, "gemini", mono(14.0), TEXT);
            let started = t!("started under the protection of Argus");
            let at = line(1.0);
            painter.circle_filled(at + vec2(4.0, 0.0), 4.5, GREEN);
            painter.text(at + vec2(18.0, 0.0), anchor, started, mono(13.0), GREEN);
            let copy = r"C:\ProgramData\argus\console\gemini\node.exe";
            painter.text(line(2.5), anchor, copy, mono(12.0), MUTED);
        }
        Topic::Exits => {
            light(GREEN);
            let rect = centered(stage, 440.0, 164.0);
            panel(painter, rect);
            let options = [t!("Any"), t!("Saved IPs"), t!("Country")];
            for (number, text) in options.into_iter().enumerate() {
                let corner = rect.min + vec2(20.0 + number as f32 * 134.0, 18.0);
                chip(
                    painter,
                    Rect::from_min_size(corner, vec2(130.0, 36.0)),
                    text,
                    number == 1,
                );
            }
            // Addresses that are reserved for examples.
            for (number, country, ip) in [(0.0, "NL", "192.0.2.10"), (1.0, "DE", "198.51.100.7")] {
                let y = rect.top() + 84.0 + number * 40.0;
                let flag = Rect::from_center_size(pos2(rect.left() + 38.0, y), vec2(28.0, 20.0));
                pictures.paint_flag_on(painter, flag, country);
                let at = pos2(flag.right() + 16.0, y);
                words(painter, at, Align2::LEFT_CENTER, ip, 15.0, TEXT);
            }
        }
        Topic::Browsers => {
            light(GREEN);
            let rect = centered(stage, 440.0, 132.0);
            panel(painter, rect);
            // Sites that are reserved for examples.
            for (number, site, country, state, color) in [
                (0.0, "example.com", "NL", t!("Opens now"), GREEN),
                (
                    1.0,
                    "example.org",
                    "DE",
                    t!("Closed: the exit does not fit"),
                    AMBER,
                ),
            ] {
                let y = rect.top() + 33.0 + number * 66.0;
                let flag = Rect::from_center_size(pos2(rect.left() + 38.0, y), vec2(28.0, 20.0));
                pictures.paint_flag_on(painter, flag, country);
                let at = pos2(flag.right() + 16.0, y);
                words(painter, at, Align2::LEFT_CENTER, site, 15.0, TEXT);
                let at = pos2(rect.right() - 24.0, y);
                words(painter, at, Align2::RIGHT_CENTER, state, 14.0, color);
            }
            let ends = [rect.left_center(), rect.right_center()];
            painter.line_segment(ends, Stroke::new(1.0, LINE));
        }
        Topic::Power => views::power_button(painter, middle, GREEN, true),
        Topic::CutOff => {
            light(RED);
            let rect = centered(stage, 128.0, 112.0);
            let fill = Color32::from_rgb(0x3a, 0x21, 0x1c);
            painter.rect(rect, 18, fill, Stroke::new(1.0, RED), StrokeKind::Inside);
            views::cut_off_symbol(painter, rect, t!("Network cut off"), RED);
        }
        Topic::Clock => {
            light(GREEN);
            for (side, title, time, country, city) in [
                (-1.0, "Windows", "18:54", "NL", t!("Amsterdam")),
                (1.0, t!("On your screen"), "20:54", "RU", t!("Moscow")),
            ] {
                let center = middle + vec2(side * 130.0, 0.0);
                let rect = Rect::from_center_size(center, vec2(236.0, 156.0));
                panel(painter, rect);
                let at = |y: f32| pos2(rect.left() + 22.0, rect.top() + y);
                words(painter, at(27.0), Align2::LEFT_CENTER, title, 13.0, MUTED);
                let color = if side > 0.0 { TEXT } else { SOFT };
                let font = theme::light(50.0);
                painter.text(at(76.0), Align2::LEFT_CENTER, time, font, color);
                let flag = Rect::from_min_size(at(117.0), vec2(22.0, 16.0));
                pictures.paint_flag_on(painter, flag, country);
                let name = at(125.0) + vec2(32.0, 0.0);
                words(painter, name, Align2::LEFT_CENTER, city, 14.0, SOFT);
            }
        }
        Topic::Firewall => {
            light(GREEN);
            let presets = [
                t!("Only through the tunnel"),
                t!("Only websites"),
                t!("Only the local network"),
                t!("Block completely"),
            ];
            for (number, text) in presets.into_iter().enumerate() {
                let (column, row) = ((number % 2) as f32, (number / 2) as f32);
                let center = middle + vec2(column * 236.0 - 118.0, row * 66.0 - 33.0);
                let rect = Rect::from_center_size(center, vec2(224.0, 54.0));
                chip(painter, rect, text, number == 0);
            }
        }
        Topic::Traffic => {
            light(GREEN);
            let rect = centered(stage, 500.0, 168.0);
            panel(painter, rect);
            let inner = rect.shrink2(vec2(22.0, 26.0));
            for line in 0..3 {
                let y = egui::lerp(inner.top()..=inner.bottom(), line as f32 / 2.0);
                let ends = [pos2(inner.left(), y), pos2(inner.right(), y)];
                painter.line_segment(ends, Stroke::new(1.0, LINE));
            }
            for (color, high, shift) in [(GREEN, 0.78, 0.0), (AMBER, 0.42, 2.1)] {
                let points = (0..=90).map(|step| {
                    let share = step as f32 / 90.0;
                    let wave =
                        (share * 9.0 + shift).sin() * 0.5 + (share * 21.0 + shift).sin() * 0.2;
                    let value = high * (0.55 + 0.6 * wave).clamp(0.04, 1.0);
                    pos2(
                        egui::lerp(inner.left()..=inner.right(), share),
                        egui::lerp(inner.bottom()..=inner.top(), value),
                    )
                });
                painter.add(Shape::line(points.collect(), Stroke::new(2.0, color)));
            }
        }
        Topic::Update => {
            light(GREEN);
            let rect = centered(stage, 440.0, 104.0);
            panel(painter, rect);
            let eye =
                Rect::from_center_size(rect.left_center() + vec2(54.0, 0.0), vec2(60.0, 60.0));
            pictures.paint_eye(painter, eye);
            let at = pos2(eye.right() + 20.0, rect.center().y);
            words(
                painter,
                at - vec2(0.0, 11.0),
                Align2::LEFT_CENTER,
                "Argus.exe",
                16.0,
                TEXT,
            );
            let version = env!("CARGO_PKG_VERSION");
            let text = tf!("Version {version}", version);
            words(
                painter,
                at + vec2(0.0, 12.0),
                Align2::LEFT_CENTER,
                &text,
                13.0,
                MUTED,
            );
            let size = vec2(124.0, 42.0);
            let button = Rect::from_center_size(rect.right_center() - vec2(86.0, 0.0), size);
            painter.rect_filled(button, 21, TEXT);
            let font = theme::semibold(14.5);
            let anchor = Align2::CENTER_CENTER;
            painter.text(button.center(), anchor, t!("Update"), font, BACKGROUND);
        }
    }
}

fn switch(painter: &Painter, center: Pos2) {
    let rect = Rect::from_center_size(center, vec2(42.0, 24.0));
    painter.rect_filled(rect, 12, Color32::from_rgb(0x1f, 0x9d, 0x6c));
    painter.circle_filled(center + vec2(9.0, 0.0), 9.0, theme::BRIGHT);
}

fn chip(painter: &Painter, rect: Rect, text: &str, selected: bool) {
    let (fill, line, color) = if selected {
        (SELECTED, GREEN, TEXT)
    } else {
        (PANEL, LINE, MUTED)
    };
    let line = Stroke::new(1.0, line);
    painter.rect(rect, 14, fill, line, StrokeKind::Inside);
    words(
        painter,
        rect.center(),
        Align2::CENTER_CENTER,
        text,
        14.0,
        color,
    );
}

/// Where the last seen version is kept: with the user, as it is not a setting.
pub fn usual_file(config: &Path) -> Option<PathBuf> {
    match std::env::var_os("LOCALAPPDATA") {
        Some(folder) => Some(Path::new(&folder).join("argus").join(FILE)),
        None => Some(config.with_file_name(FILE)),
    }
}

pub const FILE: &str = "tips.txt";

/// The row in the settings that opens them. Returns whether it was clicked.
pub fn row(ui: &mut Ui) -> bool {
    theme::row(
        ui,
        |ui| {
            ui.label(t!("What you can do in Argus"));
            ui.label(theme::muted(t!("Short cards on what is where")));
        },
        |ui| ui.add(theme::quiet(t!("Show the tips"))).clicked(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cards_open_by_themselves_once() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("new").join(FILE);
        let start = || Tips::new(Some(file.clone()));
        // Closing the program is not the same as closing the cards.
        assert!(start().shown.is_some() && start().shown.is_some());
        start().close();
        assert!(start().shown.is_none());
        let mut again = start();
        again.open();
        assert!(again.shown.is_some());

        std::fs::write(&file, "0.1.9\n").unwrap();
        let old = start();
        assert!(old.shown.is_some() && !old.news && old.topics.len() == TOPICS.len());
        std::fs::write(&file, "99.0.0").unwrap();
        assert!(start().shown.is_none());
    }

    #[test]
    fn after_an_update_only_the_new_cards_open() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join(FILE);
        std::fs::write(&file, "0.2.1").unwrap();
        let mut tips = Tips::new(Some(file.clone()));
        assert!(tips.news);
        assert_eq!(
            tips.topics,
            [Topic::Console, Topic::Browsers, Topic::Update]
        );
        std::fs::write(&file, "0.2.2").unwrap();
        assert_eq!(
            Tips::new(Some(file.clone())).topics,
            [Topic::Console, Topic::Browsers]
        );
        // The card came after its feature.
        std::fs::write(&file, "0.3.0").unwrap();
        assert_eq!(
            Tips::new(Some(file.clone())).topics,
            [Topic::Console, Topic::Browsers]
        );
        std::fs::write(&file, "0.3.3").unwrap();
        assert_eq!(Tips::new(Some(file.clone())).topics, [Topic::Browsers]);
        // From the settings, all of them.
        tips.open();
        assert!(!tips.news && tips.topics.len() == TOPICS.len());
        tips.close();
        assert!(Tips::new(Some(file)).shown.is_none());
    }

    #[test]
    fn versions_are_numbers() {
        assert!(version("0.10.0") > version("0.9.12\r\n"));
        assert_eq!(version("0.1"), None);
        assert_eq!(version("x.1.2"), None);
        let own = version(env!("CARGO_PKG_VERSION")).unwrap();
        assert!(TOPICS.iter().all(|topic| topic.changed() <= own));
    }
}
