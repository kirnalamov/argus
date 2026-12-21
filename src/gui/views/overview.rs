//! The first page: the head of Argus, and next to it everything worth knowing.

use std::time::Duration;

use eframe::egui::{
    self, Align2, Color32, CornerRadius, FontId, Painter, Rect, ScrollArea, Sense, Shadow, Shape,
    Stroke, StrokeKind, Ui, UiBuilder, pos2, vec2,
};

use super::{Action, Dashboard, Tab, describe, explain, is_enforced, sentence};
use crate::activity;
use crate::backend::SecurePath;
use crate::config::SecureRoute;
use crate::geo_sync::country_name;
use crate::gui::clock::{self, Place};
use crate::gui::controller::Problem;
use crate::gui::head::{self, Cut, Eyes, Look};
use crate::gui::theme::{self, AMBER, BACKGROUND, BRIGHT, GREEN, MUTED, RED, SOFT, TEXT};
use crate::gui::traffic::{HALF_HOUR, History, MINUTE};
use crate::lang;
use crate::supervisor::{Access, AgentState, AppRun, Status};

/// How long a new region stays highlighted.
const FRESH: Duration = Duration::from_secs(6);

/// What the chart covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Range {
    Hour,
    Day,
    Month,
}

/// What the overview remembers between frames.
pub struct OverviewUi {
    range: Range,
    by_program: bool,
}

impl Default for OverviewUi {
    fn default() -> Self {
        Self {
            range: Range::Hour,
            by_program: false,
        }
    }
}

/// Where the column with the text starts, and how large the head is.
struct Places {
    column: Rect,
    head: Rect,
}

impl Places {
    fn new(page: Rect) -> Self {
        let width = (page.width() * 0.53).min(660.0).max(page.width() * 0.4);
        let mut column = page;
        column.min.x = page.right() - width;
        let scale = page.height() / 800.0;
        // Where the head has dissolved, the column begins.
        let left = (page.left() + 78.0 * scale).min(column.left() - 542.0 * scale);
        let size = vec2(890.0 * head::ASPECT, 890.0) * scale;
        let head = Rect::from_min_size(pos2(left, page.top() - 34.0 * scale), size);
        Self { column, head }
    }
}

impl Dashboard {
    /// Drawn below everything else, the navigation included.
    pub(super) fn overview_background(&self, painter: &Painter, page: Rect) {
        let places = Places::new(page);
        let tone = self.head.tone();
        let scale = page.height() / 800.0;
        let center = places.head.min + vec2(396.0, 338.0) * scale;
        let light = vec2(620.0, 560.0) * scale;
        theme::glow(painter, center, light, tone.gamma_multiply(0.2));
        self.head.paint(painter, places.head, Cut::Side);
        let mut edge = page;
        edge.set_width(54.0);
        painter.rect_filled(edge, 0, BACKGROUND);
        let edge = edge.translate(vec2(54.0, 0.0));
        theme::fade(
            painter,
            edge,
            BACKGROUND,
            BACKGROUND.gamma_multiply(0.0),
            false,
        );
    }

    pub(super) fn overview(
        &mut self,
        ui: &mut Ui,
        page: Rect,
        state: &AgentState,
        actions: &mut Vec<Action>,
    ) {
        let column = Places::new(page).column;
        ui.scope_builder(UiBuilder::new().max_rect(column), |ui| {
            ScrollArea::vertical()
                .id_salt("overview")
                .auto_shrink(false)
                .show(ui, |ui| {
                    let margin = egui::Margin {
                        left: 20,
                        right: 40,
                        top: 22,
                        bottom: 8,
                    };
                    egui::Frame::new().inner_margin(margin).show(ui, |ui| {
                        ui.spacing_mut().item_spacing = vec2(0.0, 17.0);
                        self.update_offer(ui);
                        self.tunnel_line(ui, state);
                        self.headline(ui, state, actions);
                        self.region_panel(ui, state);
                        self.statistics(ui, state);
                        // The chart takes what is left of a tall window.
                        let rest = column.bottom() - ui.cursor().top() - 187.0 - 94.0;
                        self.chart(ui, rest.clamp(148.0, 320.0));
                        self.latest(ui, state);
                    });
                });
        });
        // Low on the left, where the head fades out.
        let area = Rect::from_min_max(
            // Right of the navigation, which lies over the page.
            pos2(page.left() + 116.0, page.top()),
            pos2(column.left() - 20.0, page.bottom() - 16.0),
        );
        self.weak_settings(ui, area, state);
    }

    /// The state of the tunnel, its address and DNS, in one line.
    fn tunnel_line(&mut self, ui: &mut Ui, state: &AgentState) {
        let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 42.0), Sense::hover());
        let tone = text_tone(state);
        let painter = ui.painter();
        let line = Stroke::new(1.0, TEXT.gamma_multiply(0.1));
        let fill = Color32::from_rgb(20, 23, 22).gamma_multiply(0.72);
        painter.rect(rect, 21, fill, line, StrokeKind::Inside);

        let middle = rect.center().y;
        let dot = pos2(rect.left() + 23.0, middle);
        theme::glow(painter, dot, vec2(13.0, 13.0), tone.gamma_multiply(0.6));
        painter.circle_filled(dot, 4.0, tone);
        let small = FontId::proportional(13.5);
        let (dns, dns_hint) = self.dns(state);
        let dns = painter.text(
            pos2(rect.right() - 18.0, middle),
            Align2::RIGHT_CENTER,
            dns,
            small.clone(),
            MUTED,
        );
        let target = dns.expand2(vec2(6.0, 10.0));
        ui.interact(target, ui.scope_id().with("dns"), Sense::hover())
            .on_hover_text(dns_hint);

        let address = match &state.exit {
            Some(exit) if is_enforced(&state.status) && !state.status.is_holding() => {
                exit.ip.to_string()
            }
            _ => match state.status {
                Status::Starting | Status::Checking => t!("Finding out the IP"),
                Status::Blocked(_) => t!("IP not confirmed"),
                Status::PathDown(_) => t!("No connection"),
                Status::Failed(_) | Status::Paused | Status::Stopped => t!("IP is not checked"),
                Status::Protected | Status::Locked => t!("IP unknown"),
            }
            .into(),
        };
        let galley = painter.layout_no_wrap(address.clone(), small.clone(), TEXT);
        // Long IPv6 addresses leave less room for the name.
        let width = galley.size().x.min(250.0);
        let center = (rect.center().x + 22.0).min(dns.left() - 20.0 - width / 2.0);
        let place = Rect::from_center_size(pos2(center, middle), vec2(width, 20.0));
        theme::cell(ui, place, &address, small.clone(), TEXT);
        let flag = state
            .exit
            .as_ref()
            .filter(|exit| exit.ip.to_string() == address);
        let mut left_end = place.left() - 12.0;
        if let Some(exit) = flag {
            let corner = pos2(place.left() - 29.0, middle - 7.5);
            let flag = Rect::from_min_size(corner, vec2(21.0, 15.0));
            self.pictures.paint_flag(ui, flag, &exit.country);
            left_end = flag.left() - 12.0;
        }
        let name = Rect::from_min_max(
            pos2(dot.x + 13.0, middle - 10.0),
            pos2(left_end, middle + 10.0),
        );
        theme::cell(
            ui,
            name,
            &self.tunnel_text(state),
            theme::semibold(13.5),
            tone,
        );
    }

    fn tunnel_text(&self, state: &AgentState) -> String {
        let name = match &state.path {
            Some(SecurePath::Tunnel(tunnel)) => tf!("Tunnel {}", tunnel.name),
            Some(SecurePath::Proxy(proxy)) => tf!("Proxy {}", proxy.endpoint.address),
            None => {
                let is_proxy = self
                    .controller
                    .config()
                    .is_some_and(|config| matches!(config.route, SecureRoute::Proxy(_)));
                return match state.status {
                    Status::Paused | Status::Stopped => t!("Tunnel not guarded"),
                    _ if is_proxy => t!("Proxy is not working"),
                    _ => t!("No tunnel"),
                }
                .into();
            }
        };
        match state.status {
            Status::Protected | Status::Locked => tf!("{name} is working", name),
            Status::Starting | Status::Checking => tf!("{name}: checking", name),
            Status::Blocked(_) | Status::Failed(_) | Status::PathDown(_) => {
                tf!("{name} not verified", name)
            }
            Status::Paused | Status::Stopped => tf!("{name}, no protection", name),
        }
    }

    /// Where the names of websites are looked up, and what that means.
    fn dns(&self, state: &AgentState) -> (&'static str, &'static str) {
        let config = self.controller.config();
        let guards = config.is_some_and(|config| config.policy.guard_dns);
        let is_proxy = config.is_some_and(|c| matches!(c.route, SecureRoute::Proxy(_)));
        // While the tunnel is down, the VPN needs DNS to connect.
        if guards && is_enforced(&state.status) && !state.status.is_holding() {
            let name = if is_proxy {
                t!("DNS only through the proxy")
            } else {
                t!("DNS only through the tunnel")
            };
            let hint = t!(
                "DNS finds the address of a website by its name. Ordinary queries take the same way as the protected apps, and any other way is closed to all programs."
            );
            (name, hint)
        } else {
            let hint = t!(
                "DNS finds the address of a website by its name. At the moment, Windows can also send such queries directly. This way can be closed in the settings, under “General rules”."
            );
            (t!("DNS not restricted"), hint)
        }
    }

    /// The button that switches protection, with what it currently does.
    fn headline(&mut self, ui: &mut Ui, state: &AgentState, actions: &mut Vec<Action>) {
        let problem = self.problem();
        let tone = match &problem {
            Some(_) => MUTED,
            None => text_tone(state),
        };
        let (title, text) = match &problem {
            Some(problem) => {
                let title = match problem {
                    Problem::NeedsAdministrator => t!("Rights needed"),
                    Problem::NotConfigured => t!("Choose a tunnel"),
                    Problem::Other(_) => t!("Protection is not working"),
                };
                (title, explain(problem))
            }
            None => (headline(&state.status), self.consequence(state)),
        };
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing = vec2(0.0, 8.0);
            let (room, response) = ui.allocate_exact_size(vec2(129.0, 104.0), Sense::click());
            let center = pos2(room.left() + 55.0, room.center().y);
            let on = problem.is_none() && is_on(&state.status);
            let label = if on {
                t!("Switch protection off")
            } else {
                t!("Switch protection on")
            };
            let enabled = ui.is_enabled();
            response
                .widget_info(|| egui::WidgetInfo::selected(egui::Role::Button, enabled, on, label));
            let hovered = response.hovered() || response.has_focus();
            power_button(ui.painter(), center, tone, hovered);
            let copies = state.apps.iter().any(|app| app.in_copy);
            let hint = if on && copies {
                t!("Switch protection off. The apps will go online directly, and console programs that run in a copy will lose the network")
            } else if on {
                t!("Switch protection off. The apps will go online directly")
            } else {
                label
            };
            let response = response
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .on_hover_text(hint);
            if response.clicked() {
                match &problem {
                    None if on => actions.push(Action::Pause),
                    None => actions.push(Action::Resume),
                    Some(Problem::NeedsAdministrator) => {
                        actions.push(Action::RestartAsAdministrator);
                    }
                    Some(Problem::NotConfigured) => self.tab = Tab::Settings,
                    Some(Problem::Other(_)) => actions.push(Action::Start),
                }
            }

            ui.vertical(|ui| {
                let width = ui.available_width();
                let font = FontId::proportional(15.0);
                let mut job = egui::text::LayoutJob::simple(text.clone(), font, SOFT, width);
                job.wrap.max_rows = 3;
                let text_height = ui.fonts_mut(|fonts| fonts.layout_job(job.clone())).size().y;
                let button = if problem.is_some() { 50.0 } else { 0.0 };
                let content = 48.0 + 6.0 + text_height + button;
                ui.add_space(((104.0 - content) / 2.0).max(0.0));
                ui.spacing_mut().item_spacing.y = 6.0;
                let mut size = 38.0;
                let long = |size: f32| {
                    let galley =
                        ui.painter()
                            .layout_no_wrap(title.to_owned(), theme::light(size), TEXT);
                    galley.size().x > width
                };
                while long(size) && size > 22.0 {
                    size -= 2.0;
                }
                let title = egui::RichText::new(title).font(theme::light(size));
                ui.add(egui::Label::new(title.color(TEXT)).extend());
                ui.label(job).on_hover_text(text);
                if let Some(problem) = &problem {
                    self.solution(ui, problem, actions);
                }
            });
        });
    }

    /// What the state means for the apps.
    fn consequence(&self, state: &AgentState) -> String {
        match &state.status {
            Status::Protected => {
                let text = t!("Apps reach the internet only through the tunnel.");
                match self
                    .protected_since
                    .map(|since| since.elapsed().as_secs() / 60)
                {
                    None | Some(0) => tf!("{text} Switched on just now.", text),
                    Some(minutes) => tf!("{text} On for {}.", duration(minutes), text),
                }
            }
            Status::Locked => {
                t!("The apps are running, but do not go online. The tunnel is in place.").into()
            }
            Status::Starting | Status::Checking => {
                t!("The apps are frozen until the IP of the tunnel is confirmed. This usually takes a few seconds.")
                    .into()
            }
            Status::Paused | Status::Stopped if state.apps.iter().any(|app| app.in_copy) => {
                t!("The apps go online as usual, and console programs that run in a copy have no network. Press to let Argus watch over them again.")
                    .into()
            }
            Status::Paused | Status::Stopped => {
                t!("The apps go online as usual. Press to let Argus watch over them again.")
                    .into()
            }
            Status::PathDown(_) => {
                t!("The apps are frozen and will continue by themselves when the tunnel is connected again.").into()
            }
            Status::Blocked(reason) | Status::Failed(reason) => {
                let reason = sentence(reason);
                tf!("{}. The apps are frozen.", reason.trim_end_matches('.'))
            }
        }
    }

    /// The time and region that Windows shows to every program.
    fn region_panel(&mut self, ui: &mut Ui, state: &AgentState) {
        let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 76.0), Sense::hover());
        let fresh = self
            .region_changed
            .is_some_and(|since| since.elapsed() < FRESH);
        let away = state.synced.as_ref();
        let tone = Look::of(&state.status).tone;
        let painter = ui.painter().clone();
        let radius = CornerRadius::same(18);
        let strength = if fresh { 0.4 } else { 0.12 };
        let shadow = Shadow {
            offset: [0, 0],
            blur: 34,
            spread: 0,
            color: tone.gamma_multiply(strength),
        };
        painter.add(shadow.as_shape(rect, radius));
        painter.rect_filled(rect, radius, Color32::from_rgb(17, 20, 19));
        painter.rect_filled(rect, radius, tone.gamma_multiply(0.1));
        let line = tone.gamma_multiply(if fresh { 0.95 } else { 0.45 });
        painter.rect_stroke(rect, radius, Stroke::new(1.0, line), StrokeKind::Inside);

        // Windows has the same time, unless it does not know the zone of the exit.
        let exit = away.and_then(Place::at_exit);
        let place = exit.as_ref().or(self.own.as_ref());
        let now = match &exit {
            Some(exit) => exit.now().unwrap_or_else(clock::system),
            None => clock::system(),
        };
        let middle = rect.center().y;
        let big = painter.text(
            pos2(rect.left() + 18.0, middle - 1.0),
            Align2::LEFT_CENTER,
            clock::time(&now),
            theme::semibold(38.0),
            BRIGHT,
        );
        let split = rect.left() + rect.width() * 0.535;
        let two_lines = |left: f32, right: f32, first: &str, second: &str, color: Color32| {
            let line = |top: f32| {
                Rect::from_min_max(pos2(left, middle + top), pos2(right, middle + top + 22.0))
            };
            theme::cell(ui, line(-22.0), first, theme::semibold(16.0), BRIGHT);
            theme::cell(ui, line(0.0), second, FontId::proportional(13.0), color);
        };
        let city = place.map_or("", |place| &place.city);
        let city = if city.is_empty() {
            t!("Windows time")
        } else {
            city
        };
        two_lines(
            big.right() + 16.0,
            split - 8.0,
            city,
            &clock::date(&now),
            SOFT,
        );

        let rule = Stroke::new(1.0, TEXT.gamma_multiply(0.14));
        painter.vline(split, rect.shrink(13.0).y_range(), rule);
        let country = match away {
            Some(exit) => Some(exit.country.clone()),
            None => self.own.as_ref().and_then(|own| own.country.clone()),
        };
        let left = split + 18.0;
        let text_left = match &country {
            Some(country) => {
                let flag = Rect::from_center_size(pos2(left + 21.0, middle), vec2(42.0, 30.0));
                self.pictures.paint_flag(ui, flag, country);
                flag.right() + 14.0
            }
            None => left,
        };
        let name = country.map_or(t!("Windows region").into(), |country| {
            country_name(&country)
        });
        let syncs = self
            .controller
            .config()
            .is_some_and(|config| config.geo_sync.is_some());
        let matches = away.is_some() && exit.is_some();
        let (note, color) = match &state.status {
            Status::Protected | Status::Locked if !syncs => (t!("Does not change"), SOFT),
            Status::Protected | Status::Locked if fresh && matches => {
                (t!("Changed just now"), GREEN)
            }
            Status::Protected | Status::Locked if matches => (t!("Matches the exit"), GREEN),
            // The country alone does not tell the time in several zones.
            Status::Protected | Status::Locked if away.is_some() => {
                (t!("The time is still yours"), AMBER)
            }
            Status::Starting | Status::Checking if syncs => (t!("Comparing with the exit"), AMBER),
            Status::Blocked(_) | Status::Failed(_) => (t!("Not confirmed"), RED),
            Status::PathDown(_) if away.is_some() => (t!("Waiting for the tunnel to return"), RED),
            _ => (t!("Your usual region"), SOFT),
        };
        two_lines(text_left, rect.right() - 12.0, &name, note, color);
    }

    fn statistics(&self, ui: &mut Ui, state: &AgentState) {
        let total = self
            .controller
            .config()
            .map_or(0, |config| config.apps.len());
        let online = state.apps.iter().filter(|app| {
            app.run == AppRun::Running
                && (app.access == Access::Open || state.status == Status::Paused)
        });
        let online = match total {
            0 => t!("None").to_owned(),
            _ => tf!("{} of {total}", online.count(), total),
        };
        let counted = self.counts_traffic();
        let now = clock::unix();
        let today = self
            .traffic
            .history()
            .between(midnight(now), now + HALF_HOUR);
        let amount = |bytes: u64| match counted || bytes > 0 {
            true => size(bytes),
            false => (t!("None").into(), ""),
        };
        let (received, received_unit) = amount(today.received);
        let (sent, sent_unit) = amount(today.sent);
        let (latency, latency_unit) = match state.latency {
            Some(latency) if !state.status.is_holding() => (latency.to_string(), t!("ms")),
            _ => (t!("None").into(), ""),
        };
        let facts = [
            (online, "", t!("Apps online")),
            (received, received_unit, t!("Received today")),
            (sent, sent_unit, t!("Sent today")),
            (latency, latency_unit, t!("Latency")),
        ];
        let (rect, response) =
            ui.allocate_exact_size(vec2(ui.available_width(), 56.0), Sense::hover());
        let quarter = rect.width() / 4.0;
        for (number, (value, unit, label)) in facts.into_iter().enumerate() {
            let left = rect.left() + quarter * number as f32;
            let painter = ui.painter();
            let value = painter.text(
                pos2(left, rect.top() + 33.0),
                Align2::LEFT_BOTTOM,
                value,
                theme::light(27.0),
                TEXT,
            );
            painter.text(
                pos2(value.right() + 6.0, rect.top() + 30.0),
                Align2::LEFT_BOTTOM,
                unit,
                FontId::proportional(15.0),
                SOFT,
            );
            let label_place =
                Rect::from_min_size(pos2(left, rect.top() + 36.0), vec2(quarter - 6.0, 18.0));
            theme::cell(ui, label_place, label, FontId::proportional(13.0), MUTED);
        }
        let hint = if counted {
            t!(
                "Traffic is counted for the whole tunnel, for all programs of the computer. The sum by app is a little smaller: it leaves out the overhead of the network. Latency is measured during the usual checks of the exit."
            )
        } else {
            t!("Traffic and latency are only known for a tunnel, not for a proxy.")
        };
        response.on_hover_text(hint);
    }

    /// A proxy shares its adapter with everything else.
    fn counts_traffic(&self) -> bool {
        let config = self.controller.config();
        config.is_some_and(|config| matches!(config.route, SecureRoute::Tunnel(_)))
    }

    fn chart(&mut self, ui: &mut Ui, plot_height: f32) {
        let size = vec2(ui.available_width(), plot_height + 84.0);
        let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
        let painter = ui.painter().clone();
        let line = Stroke::new(1.0, TEXT.gamma_multiply(0.08));
        let fill = Color32::from_rgb(22, 25, 24).gamma_multiply(0.7);
        painter.rect(rect, 18, fill, line, StrokeKind::Inside);
        let inner = rect.shrink2(vec2(18.0, 12.0));

        let now = clock::unix();
        let data = Series::new(&self.traffic.history(), self.overview_ui.range, now);
        let title = painter.text(
            inner.left_top() + vec2(0.0, 2.0),
            Align2::LEFT_TOP,
            data.axis.title,
            theme::semibold(15.0),
            TEXT,
        );
        if self.counts_traffic() {
            let left = pos2(title.right() + 14.0, title.center().y);
            split_switch(ui, &painter, left, &mut self.overview_ui.by_program);
        }
        let mut right = inner.right() + 10.0;
        for (range, name) in [
            (Range::Month, t!("30 days")),
            (Range::Day, t!("Day")),
            (Range::Hour, t!("Hour")),
        ] {
            let selected = self.overview_ui.range == range;
            let color = if selected { TEXT } else { MUTED };
            let text = painter.layout_no_wrap(name.into(), theme::semibold(13.0), color);
            let width = text.size().x + 20.0;
            let place =
                Rect::from_min_size(pos2(right - width, inner.top() - 8.0), vec2(width, 40.0));
            right -= width + 2.0;
            let response = ui.interact(place, ui.scope_id().with(name), Sense::click());
            let enabled = ui.is_enabled();
            response.widget_info(|| {
                egui::WidgetInfo::selected(egui::Role::Button, enabled, selected, name)
            });
            let color = if response.hovered() { TEXT } else { color };
            let corner = place.center() - text.size() / 2.0;
            let under = corner.y + text.size().y + 4.0;
            let width = text.size().x;
            painter.galley_with_override_text_color(corner, text, color);
            if selected || response.has_focus() {
                let stroke = Stroke::new(1.0, TEXT);
                painter.hline(corner.x..=corner.x + width, under, stroke);
            }
            if response
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .clicked()
            {
                self.overview_ui.range = range;
            }
        }

        let top = inner.top() + 32.0;
        let plot = Rect::from_min_size(pos2(inner.left(), top), vec2(inner.width(), plot_height));
        if self.counts_traffic() && self.overview_ui.by_program {
            self.usage_chart(ui, &painter, plot, self.overview_ui.range, now);
        } else if self.counts_traffic() {
            draw_series(ui, &painter, plot, &data);
        } else {
            painter.text(
                plot.center(),
                Align2::CENTER_CENTER,
                t!("Traffic through a proxy is not counted"),
                FontId::proportional(14.0),
                MUTED,
            );
        }
        let small = FontId::proportional(12.0);
        let last = data.axis.ticks.len() - 1;
        for (number, tick) in data.axis.ticks.iter().enumerate() {
            let share = number as f32 / last as f32;
            let anchor = match number {
                0 => Align2::LEFT_TOP,
                _ if number == last => Align2::RIGHT_TOP,
                _ => Align2::CENTER_TOP,
            };
            let x = egui::lerp(plot.left()..=plot.right(), share);
            let place = pos2(x, plot.bottom() + 6.0);
            painter.text(place, anchor, tick, small.clone(), MUTED);
        }
    }

    /// The last events and the first apps, side by side.
    fn latest(&mut self, ui: &mut Ui, state: &AgentState) {
        let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 170.0), Sense::hover());
        let half = rect.left() + (rect.width() - 30.0) * 0.555;
        let left = Rect::from_min_max(rect.min, pos2(half, rect.bottom()));
        let right = Rect::from_min_max(pos2(half + 30.0, rect.top()), rect.max);
        let rule = Stroke::new(1.0, TEXT.gamma_multiply(0.09));

        if list_title(ui, left, t!("Journal"), t!("Whole journal")) {
            self.tab = Tab::Journal;
        }
        let entries = activity::entries();
        for (number, entry) in entries.iter().rev().take(4).enumerate() {
            let y = left.top() + 30.0 + 35.0 * number as f32;
            ui.painter().hline(left.x_range(), y, rule);
            let row = Rect::from_min_size(pos2(left.left(), y), vec2(left.width(), 35.0));
            let time = entry.time.get(..5).unwrap_or(&entry.time);
            let font = FontId::proportional(13.0);
            theme::cell(ui, row, time, font.clone(), MUTED);
            let mut text = row;
            text.min.x += 48.0;
            let color = match entry.level {
                log::Level::Error => RED,
                log::Level::Warn => AMBER,
                _ if entry.text == Status::Protected.to_string() => GREEN,
                _ => TEXT,
            };
            let words = sentence(entry.text.lines().next().unwrap_or_default());
            theme::cell(ui, text, &words, font, color);
            let response = ui
                .interact(row, ui.scope_id().with(("event", number)), Sense::click())
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .on_hover_text(format!("{words}\n{}", t!("Click for the details")));
            if response.clicked() {
                self.journal_open = Some(entry.number);
                self.tab = Tab::Journal;
            }
        }
        if entries.is_empty() {
            let place = left.left_top() + vec2(0.0, 40.0);
            let font = FontId::proportional(13.0);
            let text = t!("Nothing has happened yet");
            ui.painter()
                .text(place, Align2::LEFT_TOP, text, font, MUTED);
        }

        if list_title(ui, right, t!("Apps"), t!("Add")) {
            self.tab = Tab::Apps;
            self.adding = true;
        }
        let apps = self.controller.config().map(|config| config.apps.clone());
        let apps = apps.unwrap_or_default();
        if apps.is_empty() {
            let place = right.left_top() + vec2(0.0, 40.0);
            let font = FontId::proportional(13.0);
            ui.painter()
                .text(place, Align2::LEFT_TOP, t!("None yet"), font, MUTED);
        }
        // The fourth place tells how many more there are.
        for (number, app) in apps.iter().take(3).enumerate() {
            let y = right.top() + 30.0 + 46.0 * number as f32;
            let row = Rect::from_min_size(pos2(right.left(), y), vec2(right.width(), 46.0));
            let response = ui.interact(row, ui.scope_id().with(("app", number)), Sense::click());
            let enabled = ui.is_enabled();
            response
                .widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, &app.name));
            if response.hovered() || response.has_focus() {
                let wide = row.expand2(vec2(8.0, 0.0));
                ui.painter()
                    .rect_filled(wide, 10, TEXT.gamma_multiply(0.06));
            }
            ui.painter().hline(right.x_range(), y, rule);
            let icon =
                Rect::from_center_size(pos2(row.left() + 14.0, row.center().y), vec2(28.0, 28.0));
            let source = self.icon_of(app);
            self.pictures.paint_app_icon(ui, icon, &source, app);
            let live = state.apps.iter().find(|live| live.name == app.name);
            let (text, color) = describe(state, live);
            let font = FontId::proportional(13.0);
            let galley = ui
                .painter()
                .layout_no_wrap(text.into(), font.clone(), color);
            let width = galley.size().x.min(row.width() * 0.5);
            let mut place = row;
            place.min.x = row.right() - width;
            theme::cell(ui, place, text, font, color);
            let mut name = row;
            name.min.x = icon.right() + 11.0;
            name.max.x = place.left() - 8.0;
            theme::cell(ui, name, &app.name, theme::semibold(13.5), TEXT);
            let response = response
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .on_hover_text(format!("{}: {text}", app.name));
            if response.clicked() {
                self.app_processes = Some(app.name.clone());
            }
        }
    }
}

/// Text has to stay readable where the light of the head would be too dark.
fn text_tone(state: &AgentState) -> Color32 {
    match Look::of(&state.status).eyes {
        Eyes::Open if state.status == Status::Locked => AMBER,
        Eyes::Open => GREEN,
        Eyes::Half => Color32::from_rgb(0xf2, 0x9a, 0x52),
        Eyes::Closed(_) if state.status.is_holding() => RED,
        Eyes::Closed(_) => MUTED,
    }
}

fn is_on(status: &Status) -> bool {
    !matches!(status, Status::Paused | Status::Stopped)
}

fn headline(status: &Status) -> &'static str {
    match status {
        Status::Starting => t!("Switching protection on"),
        Status::Protected => t!("Protection is on"),
        Status::Checking => t!("Checking the exit"),
        Status::Blocked(_) => t!("Exit not confirmed"),
        Status::PathDown(_) => t!("The tunnel is gone"),
        Status::Locked => t!("Network cut off"),
        Status::Failed(_) => t!("Protection failed"),
        Status::Paused | Status::Stopped => t!("Protection is off"),
    }
}

pub(in crate::gui) fn power_button(
    painter: &Painter,
    center: egui::Pos2,
    tone: Color32,
    hovered: bool,
) {
    let light = tone.gamma_multiply(if hovered { 0.5 } else { 0.34 });
    theme::glow(painter, center, vec2(96.0, 96.0), light);
    painter.circle_filled(center, 55.0, TEXT.gamma_multiply(0.035));
    painter.circle_filled(center, 48.0, Color32::from_rgb(0x13, 0x16, 0x15));
    let shine = Color32::from_rgb(0x2c, 0x31, 0x2e);
    theme::glow(painter, center - vec2(0.0, 12.0), vec2(34.0, 30.0), shine);
    painter.circle_stroke(center, 47.5, Stroke::new(1.0, tone));
    // A circle that is open at the top, and a line through the gap.
    let stroke = Stroke::new(2.2, tone);
    let middle = center + vec2(0.0, 2.0);
    let arc = (0..=40).map(|step| {
        let angle = (-55.0 + 290.0 * step as f32 / 40.0f32).to_radians();
        middle + vec2(angle.cos(), angle.sin()) * 13.0
    });
    painter.add(Shape::line(arc.collect(), stroke));
    let bar = [middle - vec2(0.0, 16.0), middle - vec2(0.0, 3.0)];
    painter.line_segment(bar, stroke);
}

/// Whether the button on the right was clicked.
fn list_title(ui: &mut Ui, list: Rect, title: &str, button: &str) -> bool {
    let painter = ui.painter().clone();
    let middle = list.top() + 14.0;
    let font = theme::semibold(15.0);
    painter.text(
        pos2(list.left(), middle),
        Align2::LEFT_CENTER,
        title,
        font,
        TEXT,
    );
    let galley = painter.layout_no_wrap(button.into(), FontId::proportional(13.0), MUTED);
    let size = galley.size();
    let place = Rect::from_min_max(
        pos2(list.right() - size.x - 8.0, middle - 18.0),
        pos2(list.right() + 8.0, middle + 16.0),
    );
    let response = ui.interact(place, ui.scope_id().with(button), Sense::click());
    let enabled = ui.is_enabled();
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, button));
    let active = response.hovered() || response.has_focus();
    let color = if active { TEXT } else { MUTED };
    let corner = pos2(list.right() - size.x, middle - size.y / 2.0);
    painter.galley_with_override_text_color(corner, galley, color);
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .clicked()
}

/// The times that the chart covers.
pub struct Axis {
    title: &'static str,
    pub unit: &'static str,
    /// The start and end of what each point stands for.
    pub spans: Vec<(u64, u64)>,
    /// The same for people.
    pub times: Vec<String>,
    ticks: Vec<String>,
    range: Range,
    now: u64,
}

impl Axis {
    pub fn new(range: Range, now: u64) -> Self {
        let local = |unix: u64| clock::from_seconds(unix as i64 + shift(now));
        let on_day = |unix: u64| {
            let day = local(unix);
            format!("{:02}.{:02}", day.day, day.month)
        };
        let (title, unit, length, starts): (_, _, _, Vec<u64>) = match range {
            Range::Hour => {
                let last = now / MINUTE;
                let starts = (last - 60..=last).map(|minute| minute * MINUTE);
                (
                    t!("Traffic, last hour"),
                    t!("Mbit/s"),
                    MINUTE,
                    starts.collect(),
                )
            }
            Range::Day => {
                let last = now / HALF_HOUR;
                let starts = (last - 47..=last).map(|half| half * HALF_HOUR);
                (
                    t!("Traffic, last day"),
                    t!("Mbit/s"),
                    HALF_HOUR,
                    starts.collect(),
                )
            }
            Range::Month => {
                let today = midnight(now);
                let starts = (0..30).rev().map(|back| today - back * 86_400);
                (t!("Traffic, 30 days"), t!("GB"), 86_400, starts.collect())
            }
        };
        let name = |start: &u64| match range {
            Range::Month => on_day(*start),
            _ => clock::time(&local(*start)),
        };
        let times: Vec<_> = starts.iter().map(name).collect();
        let last = times.len() - 1;
        let spans = starts.into_iter().map(|start| (start, start + length));
        Self {
            title,
            unit,
            spans: spans.collect(),
            ticks: (0..5).map(|tick| times[last * tick / 4].clone()).collect(),
            times,
            range,
            now,
        }
    }

    /// A number of bytes in the unit of the chart: an amount, or a speed.
    pub fn value(&self, bytes: u64, index: usize) -> f32 {
        let (start, end) = self.spans[index];
        // The current one is not over yet.
        let shortest = match self.range {
            Range::Hour => 10,
            Range::Day => MINUTE,
            Range::Month => return bytes as f32 / 1e9,
        };
        let seconds = (self.now - start).clamp(shortest, end - start);
        bytes as f32 * 8.0 / seconds as f32 / 1e6
    }
}

/// What the chart shows for all programs together.
struct Series {
    axis: Axis,
    /// Traffic, and latency where it was measured.
    points: Vec<(f32, Option<f32>)>,
}

impl Series {
    fn new(history: &History, range: Range, now: u64) -> Self {
        let axis = Axis::new(range, now);
        let point = |(index, (start, end)): (usize, &(u64, u64))| {
            let bucket = match range {
                Range::Hour => history.minute(start / MINUTE),
                _ => history.between(*start, *end),
            };
            let traffic = axis.value(bucket.received + bucket.sent, index);
            (traffic, bucket.latency())
        };
        let points = axis.spans.iter().enumerate().map(point).collect();
        Self { axis, points }
    }
}

/// Seconds that the clock of Windows is ahead of UTC.
fn shift(now: u64) -> i64 {
    let difference = clock::seconds(&clock::system()) - now as i64;
    // Both were read at slightly different moments.
    (difference + 450).div_euclid(900) * 900
}

/// When the current day began by the clock of Windows.
fn midnight(now: u64) -> u64 {
    let shift = shift(now);
    let local = now as i64 + shift;
    (local - local.rem_euclid(86_400) - shift).max(0) as u64
}

/// The next round number, for the top of the chart.
pub fn round_up(value: f32) -> f32 {
    let mut step = 0.1;
    loop {
        for factor in [1.0, 2.0, 5.0] {
            if value <= step * factor {
                return step * factor;
            }
        }
        step *= 10.0;
    }
}

fn draw_series(ui: &Ui, painter: &Painter, plot: Rect, data: &Series) {
    let tone = Color32::from_rgb(47, 201, 138);
    let floor = plot.bottom() - 52.0;
    let upper = Rect::from_min_max(plot.min + vec2(0.0, 8.0), pos2(plot.right(), floor));
    let highest = data.points.iter().map(|(traffic, _)| *traffic);
    let top = round_up(highest.fold(0.0, f32::max));
    let numbers = grid(painter, upper, top, data.axis.unit);
    let last = data.points.len() - 1;
    let x = |number: usize| egui::lerp(plot.left()..=plot.right(), number as f32 / last as f32);
    let height = |traffic: f32| upper.bottom() - traffic / top * upper.height();

    let traffic: Vec<_> = data
        .points
        .iter()
        .enumerate()
        .map(|(number, (traffic, _))| pos2(x(number), height(*traffic)))
        .collect();
    let curve = soften(&traffic);
    let mut mesh = egui::Mesh::default();
    for (number, point) in curve.iter().enumerate() {
        let share = (upper.bottom() - point.y) / upper.height();
        mesh.colored_vertex(*point, tone.gamma_multiply(0.06 + 0.3 * share));
        let below = pos2(point.x, upper.bottom());
        mesh.colored_vertex(below, tone.gamma_multiply(0.0));
        if number > 0 {
            let corner = number as u32 * 2;
            mesh.add_triangle(corner - 2, corner - 1, corner);
            mesh.add_triangle(corner - 1, corner, corner + 1);
        }
    }
    painter.add(Shape::mesh(mesh));
    painter.add(Shape::line(curve, Stroke::new(2.0, tone)));

    // The latency has its own scale below.
    let strip = Rect::from_min_max(pos2(plot.left(), floor + 24.0), plot.max);
    let measured = data.points.iter().filter_map(|(_, latency)| *latency);
    let slowest = measured.clone().fold(0.0, f32::max).max(40.0);
    let bone = Color32::from_rgb(0xd8, 0xd2, 0xc3);
    let mut part = Vec::new();
    let ends = data
        .points
        .iter()
        .map(|(_, latency)| *latency)
        .chain([None]);
    for (number, latency) in ends.enumerate() {
        match latency {
            Some(latency) => {
                let y = strip.bottom() - latency / slowest * strip.height();
                part.push(pos2(x(number), y));
            }
            None => {
                match &part[..] {
                    [] => {}
                    [single] => {
                        painter.circle_filled(*single, 1.5, bone);
                    }
                    several => {
                        painter.add(Shape::line(soften(several), Stroke::new(1.5, bone)));
                    }
                }
                part.clear();
            }
        }
    }

    numbers(painter);
    let latency = match measured.clone().count() {
        0 => t!("Latency not measured yet").into(),
        _ => t!("Latency").into(),
    };
    note(painter, pos2(plot.left(), floor + 4.0), latency, bone);

    let pointer = ui.ctx().pointer_hover_pos();
    let Some(pointer) = pointer.filter(|p| plot.contains(*p) && ui.rect_contains_pointer(plot))
    else {
        return;
    };
    let share = (pointer.x - plot.left()) / plot.width();
    let index = ((share * last as f32).round() as usize).min(last);
    let mark = x(index);
    let line = Stroke::new(1.0, TEXT.gamma_multiply(0.35));
    painter.vline(mark, upper.top()..=plot.bottom(), line);
    painter.circle_filled(traffic[index], 4.0, tone);
    let (value, latency) = data.points[index];
    let latency = latency.map_or(String::new(), |latency| {
        tf!(", {} ms", format!("{latency:.0}"))
    });
    let row = TipRow {
        dot: None,
        name: data.axis.times[index].clone(),
        value: format!("{} {}{latency}", number(value), data.axis.unit),
    };
    tip(painter, mark, share, upper.top() - 14.0, &[row]);
}

/// The lines behind a chart. Returns what writes its numbers on top later.
pub fn grid(
    painter: &Painter,
    upper: Rect,
    top: f32,
    unit: &'static str,
) -> impl Fn(&Painter) + use<> {
    let grid = Stroke::new(1.0, TEXT.gamma_multiply(0.09));
    for y in [upper.top(), upper.center().y, upper.bottom()] {
        painter.hline(upper.x_range(), y, grid);
    }
    move |painter| {
        let below = vec2(0.0, 2.0);
        let highest = format!("{} {unit}", number(top));
        note(painter, upper.left_top() + below, highest, MUTED);
        let middle = number(top / 2.0);
        note(painter, upper.left_center() + below, middle, MUTED);
    }
}

fn note(painter: &Painter, corner: egui::Pos2, text: String, color: Color32) {
    let galley = painter.layout_no_wrap(text, FontId::proportional(12.0), color);
    let back = Rect::from_min_size(corner, galley.size()).expand2(vec2(3.0, 0.0));
    // Keeps the numbers readable on top of the curve.
    let fill = Color32::from_rgb(22, 25, 24).gamma_multiply(0.7);
    painter.rect_filled(back, 3, fill);
    painter.galley(corner, galley, color);
}

/// "All together" or "By app", next to the title of the chart.
fn split_switch(ui: &Ui, painter: &Painter, left: egui::Pos2, by_program: &mut bool) {
    let names = [(false, t!("All together")), (true, t!("By app"))];
    let font = FontId::proportional(12.5);
    let texts = names.map(|(_, name)| painter.layout_no_wrap(name.into(), font.clone(), TEXT));
    let widths = texts.each_ref().map(|text| text.size().x + 18.0);
    let size = vec2(widths[0] + widths[1] + 4.0, 26.0);
    let frame = Rect::from_min_size(left - vec2(0.0, size.y / 2.0), size);
    let line = Stroke::new(1.0, theme::LINE);
    painter.rect(frame, 13, BACKGROUND, line, StrokeKind::Inside);
    let mut x = frame.left() + 2.0;
    for (((value, name), text), width) in names.into_iter().zip(texts).zip(widths) {
        let place = Rect::from_min_size(pos2(x, frame.top() + 2.0), vec2(width, size.y - 4.0));
        x += width;
        let selected = *by_program == value;
        let target = place.expand2(vec2(0.0, 6.0));
        let response = ui.interact(target, ui.scope_id().with(name), Sense::click());
        let enabled = ui.is_enabled();
        response.widget_info(|| {
            egui::WidgetInfo::selected(egui::Role::RadioButton, enabled, selected, name)
        });
        if selected {
            painter.rect_filled(place, 11, theme::STRONG_LINE);
        }
        if response.has_focus() {
            let stroke = Stroke::new(1.0, TEXT);
            painter.rect_stroke(place, 11, stroke, StrokeKind::Inside);
        }
        let bright = selected || response.hovered();
        let color = if bright { TEXT } else { MUTED };
        let corner = place.center() - text.size() / 2.0;
        painter.galley_with_override_text_color(corner, text, color);
        if response
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .clicked()
        {
            *by_program = value;
        }
    }
}

/// A line of the box over the chart.
pub struct TipRow {
    /// The color, if it stands for one.
    pub dot: Option<Color32>,
    pub name: String,
    pub value: String,
}

/// A small box over the chart. It shifts with `share`, so that it never leaves it.
pub fn tip(painter: &Painter, mark: f32, share: f32, top: f32, rows: &[TipRow]) {
    const ROW: f32 = 20.0;
    let font = FontId::proportional(13.0);
    let lay_out = |text: &str, color| painter.layout_no_wrap(text.into(), font.clone(), color);
    let names: Vec<_> = rows.iter().map(|row| lay_out(&row.name, SOFT)).collect();
    let values: Vec<_> = rows.iter().map(|row| lay_out(&row.value, TEXT)).collect();
    let widest = |texts: &[std::sync::Arc<egui::Galley>]| {
        texts.iter().map(|text| text.size().x).fold(0.0, f32::max)
    };
    let has_dots = rows.iter().any(|row| row.dot.is_some());
    let indent = if has_dots { 16.0 } else { 0.0 };
    let size = vec2(
        indent + widest(&names) + 14.0 + widest(&values) + 22.0,
        ROW * rows.len() as f32 + 10.0,
    );
    let tip = Rect::from_min_size(pos2(mark - size.x * share, top), size);
    let shadow = Shadow {
        offset: [0, 8],
        blur: 24,
        spread: 0,
        color: Color32::from_black_alpha(115),
    };
    painter.add(shadow.as_shape(tip, CornerRadius::same(9)));
    painter.rect_filled(tip, 9, Color32::from_rgb(0x2a, 0x2e, 0x2c));
    for (number, ((row, name), value)) in rows.iter().zip(names).zip(values).enumerate() {
        let middle = tip.top() + 5.0 + ROW * (number as f32 + 0.5);
        if let Some(dot) = row.dot {
            painter.circle_filled(pos2(tip.left() + 15.0, middle), 4.0, dot);
        }
        let left = tip.left() + 11.0 + indent;
        painter.galley(pos2(left, middle - name.size().y / 2.0), name, SOFT);
        let left = tip.right() - 11.0 - value.size().x;
        painter.galley(pos2(left, middle - value.size().y / 2.0), value, TEXT);
    }
}

/// A soft curve through the points that never overshoots them.
pub fn soften(points: &[egui::Pos2]) -> Vec<egui::Pos2> {
    const STEPS: usize = 6;
    let mut curve = Vec::with_capacity(points.len() * STEPS);
    for pair in points.windows(2) {
        for step in 0..STEPS {
            let along = step as f32 / STEPS as f32;
            let x = egui::lerp(pair[0].x..=pair[1].x, along);
            curve.push(pos2(
                x,
                egui::lerp(pair[0].y..=pair[1].y, head::ease(along)),
            ));
        }
    }
    curve.extend(points.last());
    curve
}

/// With no more digits than are useful.
pub fn number(value: f32) -> String {
    let text = if value >= 10.0 || value.fract() == 0.0 {
        format!("{value:.0}")
    } else if value >= 0.1 {
        format!("{value:.1}").trim_end_matches(".0").to_owned()
    } else {
        format!("{value:.2}")
    };
    lang::decimal(text)
}

/// An amount of data and its unit.
pub fn size(bytes: u64) -> (String, &'static str) {
    let units = [t!("KB"), t!("MB"), t!("GB"), t!("TB")];
    let mut value = bytes as f32 / 1000.0;
    let mut unit = 0;
    while value >= 999.5 && unit + 1 < units.len() {
        value /= 1000.0;
        unit += 1;
    }
    let text = if unit == 0 {
        format!("{value:.0}")
    } else {
        number(value)
    };
    (text, units[unit])
}

/// "4 h 12 min"
fn duration(minutes: u64) -> String {
    match (minutes / 60, minutes % 60) {
        (0, minutes) => tf!("{minutes} min", minutes),
        (hours @ 24.., _) => tf!("{} d {} h", hours / 24, hours % 24),
        (hours, 0) => tf!("{hours} h", hours),
        (hours, minutes) => tf!("{hours} h {minutes} min", hours, minutes),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_are_short() {
        assert_eq!(size(412_300_000), ("412".into(), "MB"));
        assert_eq!(size(3_400_000_000), ("3.4".into(), "GB"));
        assert_eq!(size(999_900_000), ("1".into(), "GB"));
        assert_eq!(size(0), ("0".into(), "KB"));
        assert_eq!(number(0.04), "0.04");
        assert_eq!(duration(252), "4 h 12 min");
        assert_eq!(duration(24 * 60 + 61), "1 d 1 h");
    }

    #[test]
    fn the_scale_is_round() {
        for (value, top) in [(0.0, 0.1), (0.3, 0.5), (19.0, 20.0), (51.0, 100.0)] {
            assert!((round_up(value) - top).abs() < top * 0.01, "{value}");
        }
    }

    #[test]
    fn every_range_can_be_shown() {
        let history = History::default();
        for (range, points) in [(Range::Hour, 61), (Range::Day, 48), (Range::Month, 30)] {
            let series = Series::new(&history, range, clock::unix());
            assert_eq!(series.points.len(), points);
            assert_eq!(series.axis.times.len(), points);
            assert_eq!(series.axis.ticks.len(), 5);
        }
    }

    #[test]
    fn the_head_gives_way_to_the_text() {
        for size in [
            vec2(1280.0, 800.0),
            vec2(1080.0, 640.0),
            vec2(1920.0, 1040.0),
        ] {
            let page = Rect::from_min_size(pos2(0.0, 0.0), size);
            let places = Places::new(page);
            assert!(places.column.width() >= 400.0);
            let dissolved = places.head.left() + 560.0 * size.y / 800.0;
            assert!(dissolved <= places.column.left() + 20.0, "{size:?}");
        }
    }
}
