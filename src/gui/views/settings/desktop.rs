//! The clock and the notice on the screen: whether, where and how big they are.

use eframe::egui::{
    self, Align, Color32, CornerRadius, FontId, Rect, Sense, Stroke, StrokeKind, Ui, pos2, vec2,
};

use crate::config::DesktopConfig;
use crate::geo_sync::country_name;
use crate::gui::Dashboard;
use crate::gui::clock::{self, Place};
use crate::gui::desktop::Told;
use crate::gui::theme::{self, BRIGHT, SOFT, TEXT};
use crate::lang::Language;
use crate::supervisor::AgentState;

pub const PICTURE: f32 = 360.0;

/// What the user is changing right now. It already shows on the screen, but is not
/// saved yet.
#[derive(Default)]
pub struct DesktopUi {
    draft: Option<DesktopConfig>,
    /// The clock can be dragged.
    pub is_moving: bool,
}

impl DesktopUi {
    /// What is being changed must not bring the former language back.
    pub fn speak(&mut self, language: Language) {
        if let Some(draft) = &mut self.draft {
            draft.language = Some(language);
        }
    }

    /// The same for what is switched elsewhere meanwhile.
    pub fn change(&mut self, change: impl Fn(&mut DesktopConfig)) {
        if let Some(draft) = &mut self.draft {
            change(draft);
        }
    }
}

impl Dashboard {
    /// What the desktop shows at this moment.
    pub fn shown_on_desktop(&self) -> DesktopConfig {
        let saved = || self.controller.config().map(|c| c.desktop.clone());
        let draft = self.desktop_ui.draft.clone();
        draft.or_else(saved).unwrap_or_default()
    }

    /// Returns what is to be saved, if anything.
    pub fn hear(&mut self, told: Told) -> Option<DesktopConfig> {
        if !self.desktop_ui.is_moving {
            return None;
        }
        let mut shows = self.shown_on_desktop();
        match told {
            Told::Open | Told::Quit => {}
            Told::Moved { place, screen } => {
                shows.clock_place = Some(place);
                shows.clock_screen = screen;
            }
            Told::Resized(steps) => {
                let size = i32::from(shows.clock_size) + steps * 5;
                let (least, most) = DesktopConfig::CLOCK_SIZES.into_inner();
                shows.clock_size = size.clamp(least.into(), most.into()) as u16;
            }
            Told::Pinned => {
                self.desktop_ui = DesktopUi::default();
                return Some(shows);
            }
        }
        self.desktop_ui.draft = Some(shows);
        None
    }

    /// Returns what is to be saved, if anything.
    pub(super) fn desktop_switches(&mut self, ui: &mut Ui) -> Option<DesktopConfig> {
        let before = self.shown_on_desktop();
        let mut shows = before.clone();
        let mut save = false;
        ui.spacing_mut().item_spacing.y = 12.0;
        save |= theme::switch_row(
            ui,
            t!("My clock on the screen"),
            t!("Your real time, date and city"),
            &mut shows.clock,
        );
        if shows.clock && self.own.is_some() {
            theme::nested(ui, |ui| {
                let options = [
                    (true, t!("Above all windows")),
                    (false, t!("Only on the desktop")),
                ];
                save |= theme::segments(ui, &options, &mut shows.clock_on_top);
                let range = DesktopConfig::CLOCK_SIZES;
                save |=
                    theme::slider_row(ui, t!("Size of the clock"), &mut shows.clock_size, range);
                self.clock_place(ui, &mut shows, &mut save);
            });
        } else {
            self.desktop_ui.is_moving = false;
        }
        save |= theme::switch_row(
            ui,
            t!("Show notifications"),
            t!(
                "Short notifications at the bottom right: when a new exit is verified, and when Argus closes a connection of an app"
            ),
            &mut shows.notify,
        );
        if shows.notify {
            theme::nested(ui, |ui| {
                let range = DesktopConfig::NOTIFY_SIZES;
                let name = t!("Size of the notification");
                save |= theme::slider_row(ui, name, &mut shows.notify_size, range);
                if ui.add(theme::quiet(t!("Show an example"))).clicked()
                    && let Some(desktop) = &self.desktop
                {
                    desktop.show_example();
                }
            });
        }
        if shows != before {
            self.desktop_ui.draft = Some(shows.clone());
        }
        // While the clock is being moved, only the buttons there save or discard.
        if !save || self.desktop_ui.is_moving {
            return None;
        }
        self.desktop_ui.draft = None;
        Some(shows)
    }

    fn clock_place(&mut self, ui: &mut Ui, shows: &mut DesktopConfig, save: &mut bool) {
        if !self.desktop_ui.is_moving {
            ui.horizontal(|ui| {
                if ui.add(theme::quiet(t!("Move the clock"))).clicked() {
                    self.desktop_ui.is_moving = true;
                    self.desktop_ui.draft = Some(shows.clone());
                }
                let is_moved = shows.clock_place.is_some();
                if is_moved && ui.add(theme::quiet(t!("Back to the corner"))).clicked() {
                    shows.clock_place = None;
                    shows.clock_screen = None;
                    *save = true;
                }
            });
            return;
        }
        ui.label(t!("Drag the clock to any place on the screen"));
        ui.label(theme::muted(
            t!("The mouse wheel over the clock changes its size. A double click on it pins it, too. Once pinned, it lets clicks through to the windows below."),
        ));
        ui.horizontal(|ui| {
            if ui.add(theme::primary(t!("Pin here"))).clicked() {
                self.desktop_ui.is_moving = false;
                *save = true;
            }
            if ui.add(theme::quiet(t!("Discard"))).clicked() {
                self.desktop_ui = DesktopUi::default();
                *shows = self.shown_on_desktop();
            }
        });
    }

    /// What the clock and the notice look like on the desktop.
    pub(super) fn desktop_picture(&mut self, ui: &mut Ui, state: &AgentState) {
        let shows = self.shown_on_desktop();
        let (rect, _) = ui.allocate_exact_size(vec2(PICTURE, 430.0), Sense::hover());
        let painter = ui.painter().with_clip_rect(rect);
        let radius = CornerRadius::same(18);
        painter.rect_filled(rect, radius, Color32::from_rgb(0x16, 0x20, 0x21));
        let light = Color32::from_rgb(0x2a, 0x3d, 0x3b);
        // Ends before the round corners, which it would fill.
        let center = rect.left_top() + vec2(160.0, 168.0);
        theme::glow(&painter, center, vec2(156.0, 164.0), light);
        let frame = Stroke::new(1.0, TEXT.gamma_multiply(0.14));
        painter.rect_stroke(rect, radius, frame, StrokeKind::Inside);

        let bar = Rect::from_min_max(pos2(rect.left(), rect.bottom() - 48.0), rect.max);
        let corners = CornerRadius {
            sw: 18,
            se: 18,
            ..CornerRadius::ZERO
        };
        painter.rect_filled(bar, corners, Color32::from_rgb(0x0e, 0x11, 0x13));
        let exit = state.synced.as_ref().and_then(Place::at_exit);
        let now = exit.as_ref().and_then(Place::now);
        let now = now.unwrap_or_else(clock::system);
        let text = format!(
            "{}\n{:02}.{:02}.{}",
            clock::time(&now),
            now.day,
            now.month,
            now.year
        );
        let mut job =
            egui::text::LayoutJob::simple(text, FontId::proportional(12.0), SOFT, f32::INFINITY);
        job.halign = Align::Max;
        let taskbar = painter.layout_job(job);
        let place = pos2(bar.right() - 16.0, bar.center().y - taskbar.size().y / 2.0);
        painter.galley(place, taskbar, SOFT);

        let area = Rect::from_min_max(rect.min, bar.right_top()).shrink(16.0);
        let clock = self.picture_of_clock(ui, &painter, area, &shows);
        if shows.notify {
            let size = vec2(area.width(), 78.0);
            let mut notice = Rect::from_min_size(area.left_bottom() - vec2(0.0, size.y), size);
            if let Some(clock) = clock.filter(|clock| clock.intersects(notice.expand(8.0))) {
                let above = clock.top() - 16.0 - size.y;
                if above >= area.top() {
                    notice = Rect::from_min_size(pos2(area.left(), above), size);
                }
            }
            self.picture_of_notice(ui, &painter, notice, state, &clock::time(&now));
        }
        ui.add_space(6.0);
        ui.label(theme::muted(
            t!("Below is the clock of Windows with the time of the exit. Your own shows what time it really is for you."),
        ));
    }

    /// Returns where it is.
    fn picture_of_clock(
        &mut self,
        ui: &Ui,
        painter: &egui::Painter,
        area: Rect,
        shows: &DesktopConfig,
    ) -> Option<Rect> {
        let own = self.own.clone().filter(|_| shows.clock)?;
        let time = own.now()?;
        let scale = (f32::from(shows.clock_size) / 100.0).min(1.7);
        let line = |text: String, font: FontId, color| painter.layout_no_wrap(text, font, color);
        let lines = [
            line(clock::time(&time), theme::light(50.0 * scale), BRIGHT),
            line(
                clock::date(&time),
                FontId::proportional(15.0 * scale),
                BRIGHT,
            ),
            line(own.city.clone(), FontId::proportional(13.0 * scale), SOFT),
        ];
        let before_city = if own.country.is_some() {
            27.0 * scale
        } else {
            0.0
        };
        let width = |index: usize| {
            let more = if index == 2 { before_city } else { 0.0 };
            lines[index].size().x + more
        };
        let size = vec2(
            width(0).max(width(1)).max(width(2)),
            lines.iter().map(|line| line.size().y).sum(),
        );
        let place = shows.clock_place.unwrap_or([1000, 1000]);
        let room = (area.size() - size).max(egui::Vec2::ZERO);
        let part = |index: usize| f32::from(place[index]) / 1000.0;
        let corner = area.min + vec2(room.x * part(0), room.y * part(1));
        let rect = Rect::from_min_size(corner, size);
        let is_left = shows.clock_place.is_some_and(|place| place[0] < 500);
        let mut y = rect.top();
        for (index, line) in lines.iter().enumerate() {
            let mut x = if is_left {
                rect.left()
            } else {
                rect.right() - width(index)
            };
            if index == 2
                && let Some(country) = &own.country
            {
                let size = vec2(18.0, 13.0) * scale;
                let corner = pos2(x, y + (line.size().y - size.y) / 2.0);
                let flag = Rect::from_min_size(corner, size);
                self.pictures.paint_flag(ui, flag, country);
                x += before_city;
            }
            painter.galley(pos2(x, y), line.clone(), BRIGHT);
            y += line.size().y;
        }
        Some(rect)
    }

    fn picture_of_notice(
        &mut self,
        ui: &Ui,
        painter: &egui::Painter,
        notice: Rect,
        state: &AgentState,
        time: &str,
    ) {
        let green = Stroke::new(1.0, theme::GREEN.gamma_multiply(0.45));
        let fill = Color32::from_rgb(14, 17, 16);
        painter.rect(notice, 16, fill, green, StrokeKind::Inside);
        let eye = Rect::from_min_size(notice.min + vec2(13.0, 13.0), vec2(52.0, 52.0));
        self.pictures.paint_eye(painter, eye);
        let left = eye.right() + 13.0;
        let title = t!("New exit, all is well");
        let line = Rect::from_min_max(
            pos2(left, notice.top() + 17.0),
            pos2(notice.right() - 8.0, notice.top() + 38.0),
        );
        theme::cell(ui, line, title, theme::semibold(13.5), BRIGHT);
        let exit = state.synced.as_ref().or(state.exit.as_ref());
        let country = exit.map_or("NL", |exit| &exit.country);
        let flag = Rect::from_min_size(pos2(left, notice.top() + 43.0), vec2(20.0, 14.4));
        self.pictures.paint_flag(ui, flag, country);
        let text = tf!("{}, time {time}", country_name(country), time);
        let line = Rect::from_min_max(
            pos2(flag.right() + 8.0, notice.top() + 40.0),
            pos2(notice.right() - 8.0, notice.top() + 60.0),
        );
        theme::cell(ui, line, &text, FontId::proportional(13.0), SOFT);
    }
}
