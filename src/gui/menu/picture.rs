//! What the tray menu looks like.

use eframe::egui::Color32;

use super::{Icons, Item, Switch, Times, View, What};
use crate::geo_sync::country_name;
use crate::gui::canvas::{Align, Canvas, Font, Picture, REGULAR, SEMIBOLD};
use crate::gui::clock::Place;
use crate::gui::desktop::windows::{AROUND, Pictures, SOFT, WHITE};
use crate::gui::tray::Content;
use crate::gui::{icon, theme, views};
use crate::supervisor::{AgentState, AppRun, AppState, Status};

/// All sizes are in points, and places are counted from the corner of the menu.
const WIDTH: f32 = 336.0;
/// From the edge of the menu to its rows, and from there to what they say.
const MARGIN: f32 = 8.0;
const INSIDE: f32 = 12.0;
const TEXT_AT: f32 = MARGIN + INSIDE;
const ROW: f32 = 42.0;
const APP_ROW: f32 = 48.0;
/// The room for a line between two groups.
const GAP: f32 = 13.0;
/// Where the text next to the eye and next to the icons starts.
const HEAD_TEXT_AT: f32 = 72.0;
const APP_TEXT_AT: f32 = TEXT_AT + 40.0;
const SWITCH: (f32, f32) = (38.0, 22.0);
/// Those that are left out are one line that opens Argus.
const MOST_APPS: usize = 6;

const BACKGROUND: [f32; 3] = [0.055, 0.067, 0.063];

fn rgb(color: Color32) -> [f32; 3] {
    [color.r(), color.g(), color.b()].map(|part| f32::from(part) / 255.0)
}

impl View {
    /// The whole menu as it looks now.
    pub(super) fn picture(&self) -> Canvas {
        let scale = self.scale;
        let mut canvas = self.base.clone();
        if let Some(item) = self.selected.and_then(|index| self.items.get(index)) {
            let area = place(item.area, scale);
            canvas.rectangle(area, 10.0 * scale, WHITE, 0.075);
            if !self.by_pointer {
                canvas.outline(area, 10.0 * scale, 1.5 * scale, SOFT, 0.8);
            }
        }
        for item in &self.items {
            if let What::Switch(switch) = item.what {
                let on = self.positions.get(&switch).copied().unwrap_or_default();
                draw_switch(&mut canvas, place(switch_in(item.area), scale), on, 1.0);
            }
        }
        canvas
    }
}

/// From points to pixels of the window, which also holds the shadow.
fn place([left, top, width, height]: [f32; 4], scale: f32) -> [f32; 4] {
    let at = |points: f32| (points + AROUND) * scale;
    [at(left), at(top), width * scale, height * scale]
}

/// At the right end of a row.
fn switch_in([left, top, width, height]: [f32; 4]) -> [f32; 4] {
    let x = left + width - INSIDE - SWITCH.0;
    [x, top + (height - SWITCH.1) / 2.0, SWITCH.0, SWITCH.1]
}

/// `on` is from 0 to 1.
fn draw_switch(canvas: &mut Canvas, track: [f32; 4], on: f32, opacity: f32) {
    let [left, top, width, height] = track;
    let (off, lit) = (rgb(theme::SWITCH_OFF), rgb(theme::SWITCH_ON));
    let color = [0, 1, 2].map(|part| off[part] + (lit[part] - off[part]) * on);
    canvas.rectangle(track, height / 2.0, color, opacity);
    let edge = height * 0.14;
    let knob = height - edge * 2.0;
    let x = left + edge + (width - height) * on;
    canvas.rectangle([x, top + edge, knob, knob], knob / 2.0, WHITE, opacity);
}

/// What the top of the menu says.
struct Head<'a> {
    title: Vec<String>,
    color: Color32,
    /// What is wrong, or what to do.
    note: Vec<String>,
    /// The country, and the text next to its flag.
    exit: Option<(&'a str, String)>,
    /// The times and the latency.
    facts: String,
}

impl<'a> Head<'a> {
    fn new(state: &'a AgentState, times: &Times, fonts: &Fonts, room: f32) -> Self {
        let color = match &state.status {
            Status::Protected => theme::BRIGHT,
            Status::Starting | Status::Checking | Status::Paused => theme::AMBER,
            _ => theme::RED,
        };
        let note = match &state.status {
            Status::Paused if state.apps.iter().any(|app| app.in_copy) => Some(t!(
                "The apps go online directly, console programs in a copy have no network"
            )),
            Status::Paused => Some(t!("The apps go online directly")),
            Status::Stopped => Some(t!("Switch it on, or open Argus")),
            status => status.reason(),
        };
        let mut head = Self {
            title: fonts.title.wrap(&state.status.to_string(), room, 2),
            color,
            note: note.map_or(Vec::new(), |note| fonts.small.wrap(note, room, 3)),
            exit: None,
            facts: String::new(),
        };
        if note.is_none() {
            head.exit = state.exit.as_ref().map(|exit| {
                let mut text = country_name(&exit.country);
                if let Some(place) = Place::at_exit(exit).filter(|place| !place.city.is_empty()) {
                    text = format!("{text}, {}", place.city);
                }
                (&exit.country[..], text)
            });
            let latency = state.latency.filter(|_| state.exit.is_some());
            let facts = [
                times.exit.as_ref().map(|time| tf!("there {time}", time)),
                times.own.as_ref().map(|time| tf!("yours {time}", time)),
                latency.map(|latency| format!("{latency} {}", t!("ms"))),
            ];
            let facts: Vec<_> = facts.into_iter().flatten().collect();
            head.facts = fonts.small.fit(&facts.join("  ·  "), room);
        }
        head
    }

    fn lines(&self) -> usize {
        let more = [self.exit.is_some(), !self.facts.is_empty()];
        self.note.len() + more.into_iter().filter(|is_there| *is_there).count()
    }

    fn height(&self) -> f32 {
        let height = 30.0 + self.title.len() as f32 * 20.0 + self.lines() as f32 * 19.0;
        height.max(72.0)
    }
}

struct Fonts {
    title: Font,
    text: Font,
    small: Font,
}

/// Draws everything that stays the same until something happens.
pub(super) fn draw(
    content: &Content,
    times: &Times,
    icons: &Icons,
    scale: f32,
    pictures: &Pictures,
) -> (Canvas, Vec<Item>) {
    let fonts = Fonts {
        title: Font::new(SEMIBOLD, 15.5 * scale),
        text: Font::new(REGULAR, 14.0 * scale),
        small: Font::new(REGULAR, 12.5 * scale),
    };
    let state = &content.state;
    let head = Head::new(
        state,
        times,
        &fonts,
        (WIDTH - HEAD_TEXT_AT - TEXT_AT) * scale,
    );

    let apps = &state.apps[..state.apps.len().min(MOST_APPS)];
    let left_out = state.apps.len() - apps.len();
    let mut switches = vec![vec![
        (Switch::Protection, t!("Protection")),
        (Switch::Network, t!("Cut off the apps")),
    ]];
    if content.on_screen.is_some() {
        switches.push(vec![
            (Switch::Clock, t!("My clock on the screen")),
            (Switch::Notices, t!("Show notifications")),
        ]);
    }
    let groups = switches.len() + usize::from(!apps.is_empty()) + 1;
    // With the last one, which has the buttons.
    let rows = switches.iter().map(Vec::len).sum::<usize>() + usize::from(left_out > 0) + 1;
    let height = head.height()
        + groups as f32 * GAP
        + rows as f32 * ROW
        + apps.len() as f32 * APP_ROW
        + MARGIN;

    let around = AROUND * scale;
    let mut canvas = Canvas::new(WIDTH * scale + around * 2.0, height * scale + around * 2.0);
    let frame = place([0.0, 0.0, WIDTH, height], scale);
    canvas.rectangle(frame, 18.0 * scale, BACKGROUND, 1.0);
    canvas.add_shadow(around * 0.55, 0.3);
    canvas.outline(frame, 18.0 * scale, scale.max(1.0), WHITE, 0.14);
    let mut painter = Painter {
        canvas,
        fonts,
        scale,
        y: 0.0,
        items: Vec::new(),
    };
    painter.head(&head, state, pictures);
    for group in switches {
        painter.line();
        for (switch, text) in group {
            painter.switch(switch, text, switch.is_on(content).is_some());
        }
    }
    if !apps.is_empty() {
        painter.line();
    }
    for (number, app) in apps.iter().enumerate() {
        let source = content.icons.get(number);
        let icon = source.and_then(|source| icons.get(source));
        painter.app(state, app, icon.map(|icon| &**icon));
    }
    if left_out > 0 {
        painter.left_out(left_out);
    }
    painter.line();
    painter.buttons();
    (painter.canvas, painter.items)
}

struct Painter {
    canvas: Canvas,
    fonts: Fonts,
    scale: f32,
    /// Where the next row starts.
    y: f32,
    items: Vec<Item>,
}

impl Painter {
    /// From points to pixels.
    fn at(&self, x: f32, y: f32) -> (f32, f32) {
        ((x + AROUND) * self.scale, (y + AROUND) * self.scale)
    }

    fn row(&mut self, height: f32) -> [f32; 4] {
        let area = [MARGIN, self.y, WIDTH - MARGIN * 2.0, height];
        self.y += height;
        area
    }

    fn line(&mut self) {
        let width = (WIDTH - TEXT_AT * 2.0) * self.scale;
        let (x, y) = self.at(TEXT_AT, self.y + GAP / 2.0);
        let area = [x, y.round(), width, self.scale.round().max(1.0)];
        self.canvas.rectangle(area, 0.0, WHITE, 0.09);
        self.y += GAP;
    }

    fn head(&mut self, head: &Head, state: &AgentState, pictures: &Pictures) {
        const EYE: f32 = 128.0;
        let scale = self.scale;
        // The same eye as in the tray.
        let eye = Picture::from_image(&icon::draw(&state.status, EYE as u32));
        let area = place([18.0, 15.0, 42.0, 42.0], scale);
        self.canvas
            .picture(&eye, [0.0, 0.0, EYE, EYE], area, 0.0, 1.0);

        let start = Align::Left;
        let is_single = head.title.len() + head.lines() == 1;
        let mut y = if is_single { 41.0 } else { 30.0 };
        for line in &head.title {
            let at = self.at(HEAD_TEXT_AT, y);
            self.canvas
                .text(&self.fonts.title, line, at, start, rgb(head.color));
            y += 20.0;
        }
        for line in &head.note {
            let at = self.at(HEAD_TEXT_AT, y);
            self.canvas.text(&self.fonts.small, line, at, start, SOFT);
            y += 19.0;
        }
        if let Some((country, text)) = &head.exit {
            let flag = place([HEAD_TEXT_AT, y - 11.0, 18.0, 13.0], scale);
            let is_known = pictures.flag(&mut self.canvas, country, flag, 1.0);
            let left = HEAD_TEXT_AT + if is_known { 25.0 } else { 0.0 };
            let text = self.fonts.small.fit(text, (WIDTH - left - TEXT_AT) * scale);
            let at = self.at(left, y);
            self.canvas.text(&self.fonts.small, &text, at, start, SOFT);
            y += 19.0;
        }
        let at = self.at(HEAD_TEXT_AT, y);
        let color = rgb(theme::MUTED);
        self.canvas
            .text(&self.fonts.small, &head.facts, at, start, color);
        self.y = head.height();
    }

    fn switch(&mut self, switch: Switch, text: &str, is_usable: bool) {
        let area = self.row(ROW);
        let room = area[2] - INSIDE * 2.0 - SWITCH.0 - 12.0;
        let text = self.fonts.text.fit(text, room * self.scale);
        let at = self.at(TEXT_AT, area[1] + 26.0);
        let color = if is_usable { WHITE } else { rgb(theme::MUTED) };
        self.canvas
            .text(&self.fonts.text, &text, at, Align::Left, color);
        if is_usable {
            let what = What::Switch(switch);
            self.items.push(Item { area, what });
        } else {
            let track = place(switch_in(area), self.scale);
            draw_switch(&mut self.canvas, track, 0.0, 0.35);
        }
    }

    fn app(&mut self, state: &AgentState, app: &AppState, icon: Option<&Picture>) {
        let scale = self.scale;
        let area = self.row(APP_ROW);
        let [left, top, width, _] = area;
        let square = place([TEXT_AT, top + 10.0, 28.0, 28.0], scale);
        if let Some(icon) = icon {
            let whole = [0.0, 0.0, icon.width as f32, icon.height as f32];
            self.canvas.picture(icon, whole, square, 0.0, 1.0);
        } else {
            let letter = app.name.chars().take(1).flat_map(char::to_uppercase);
            let letter: String = letter.collect();
            let color = rgb(theme::STRONG_LINE);
            self.canvas.rectangle(square, 6.0 * scale, color, 1.0);
            let at = self.at(TEXT_AT + 14.0, top + 29.5);
            self.canvas
                .text(&self.fonts.title, &letter, at, Align::Center, WHITE);
        }

        let mut room = left + width - INSIDE - APP_TEXT_AT;
        let can_launch = !matches!(state.status, Status::Stopped | Status::Paused);
        if can_launch && app.run == AppRun::Stopped && !app.waiting {
            let text = t!("Launch");
            let width = self.fonts.small.width(text) / scale + 24.0;
            room -= width + 8.0;
            let pill = [APP_TEXT_AT + room + 8.0, top + 11.0, width, 26.0];
            let round = 13.0 * scale;
            let line = scale.max(1.0);
            self.canvas
                .outline(place(pill, scale), round, line, WHITE, 0.26);
            let at = self.at(pill[0] + width / 2.0, pill[1] + 17.5);
            self.canvas
                .text(&self.fonts.small, text, at, Align::Center, WHITE);
            let what = What::Launch(app.name.clone());
            self.items.push(Item { area, what });
        }

        let name = self.fonts.text.fit(&app.name, room * scale);
        let at = self.at(APP_TEXT_AT, top + 21.0);
        self.canvas
            .text(&self.fonts.text, &name, at, Align::Left, WHITE);
        let (text, color) = views::describe(state, Some(app));
        let text = self.fonts.small.fit(text, room * scale);
        let at = self.at(APP_TEXT_AT, top + 38.0);
        self.canvas
            .text(&self.fonts.small, &text, at, Align::Left, rgb(color));
    }

    fn left_out(&mut self, count: usize) {
        let area = self.row(ROW);
        let at = self.at(APP_TEXT_AT, area[1] + 26.0);
        let text = tf!("{count} more in Argus", count);
        self.canvas
            .text(&self.fonts.text, &text, at, Align::Left, SOFT);
        let what = What::Open;
        self.items.push(Item { area, what });
    }

    fn buttons(&mut self) {
        let [left, top, width, height] = self.row(ROW);
        let quit = self.fonts.text.width(t!("Quit")) / self.scale + INSIDE * 2.0;
        let open = width - quit - 4.0;
        for (what, text, x, width, color) in [
            (What::Open, t!("Open Argus"), left, open, WHITE),
            (What::Quit, t!("Quit"), left + width - quit, quit, SOFT),
        ] {
            let at = self.at(x + INSIDE, top + 26.0);
            self.canvas
                .text(&self.fonts.text, text, at, Align::Left, color);
            let area = [x, top, width, height];
            self.items.push(Item { area, what });
        }
    }
}
