//! Warnings on the overview: what leaves a gap in the protection, from the tunnel, the
//! rules of Windows Firewall, the apps and Argus itself, each with the way to close it.

use std::collections::HashSet;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align2, FontId, Layout, Rect, RichText, Sense, Stroke, StrokeKind, Ui, UiBuilder, pos2,
    vec2,
};

use super::{Dashboard, Tab, tunnel_address, tunnel_looks_physical};
use crate::config::SecureRoute;
use crate::gui::autostart::Autostart;
use crate::gui::firewall::{Risk, Rule, Verdict, program_name, risks, verdict};
use crate::gui::theme::{self, AMBER, MUTED, RED, TEXT};
use crate::supervisor::{AgentState, Status};

/// Where a warning comes from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    Tunnel,
    Firewall,
    Apps,
    Argus,
}

impl Source {
    fn title(self) -> &'static str {
        match self {
            Self::Tunnel => t!("Tunnel"),
            Self::Firewall => t!("Firewall"),
            Self::Apps => t!("Apps"),
            Self::Argus => "Argus",
        }
    }
}

/// Where a warning is dealt with.
#[derive(Clone)]
enum Place {
    Settings,
    /// The protected apps on the firewall page.
    MyApps,
    Program(PathBuf, String),
    Rule(Box<Rule>),
    App(String),
    /// Nothing to press: it is only said.
    Nowhere,
}

/// One gap, and where it is closed.
#[derive(Clone)]
pub struct Warning {
    source: Source,
    /// Serious: protection does not work as it should, rather than could be better.
    serious: bool,
    title: String,
    hint: String,
    place: Place,
}

impl Warning {
    /// What a closed warning is known by: a changed one comes back.
    fn key(&self) -> String {
        format!("{}\n{}", self.title, self.hint)
    }
}

/// The warnings as they were worked out last, and those that were closed.
#[derive(Default)]
pub struct Weaknesses {
    at: Option<Instant>,
    list: Vec<Warning>,
    closed: HashSet<String>,
    all_shown: bool,
}

/// How often they are worked out again: some take a look at the system.
const FRESH: Duration = Duration::from_secs(3);
const MOST: usize = 3;
const ROW: f32 = 66.0;

impl Dashboard {
    fn warnings(&mut self, ctx: &egui::Context, state: &AgentState) -> Vec<Warning> {
        if self.weak.at.is_none_or(|at| at.elapsed() >= FRESH) {
            let mut list = self.find_warnings(ctx, state);
            list.sort_by_key(|warning| !warning.serious);
            self.weak.list = list;
            self.weak.at = Some(Instant::now());
        }
        let closed = &self.weak.closed;
        let open = self.weak.list.iter().filter(|w| !closed.contains(&w.key()));
        open.cloned().collect()
    }

    fn find_warnings(&mut self, ctx: &egui::Context, state: &AgentState) -> Vec<Warning> {
        let Some(config) = self.controller.config().cloned() else {
            return Vec::new();
        };
        let mut list = Vec::new();
        let mut add = |source, serious, title: String, hint: &str, place| {
            list.push(Warning {
                source,
                serious,
                title,
                hint: hint.to_owned(),
                place,
            });
        };
        let tunnel = matches!(config.route, SecureRoute::Tunnel(_));
        let working = matches!(state.status, Status::Protected | Status::Locked);

        if tunnel && !config.policy.guard_dns {
            add(
                Source::Tunnel,
                true,
                t!("Website names are looked up past the tunnel").into(),
                t!(
                    "Windows may ask for the addresses of websites directly, and your provider sees which ones you open."
                ),
                Place::Settings,
            );
        }
        let physical = tunnel && working && tunnel_looks_physical(state);
        if physical {
            add(
                Source::Tunnel,
                false,
                t!("Windows takes the tunnel for an ordinary network").into(),
                t!(
                    "A second lock in Windows Firewall cannot tell it apart, so without Argus nothing holds the apps."
                ),
                Place::Nowhere,
            );
        }

        for app in &state.apps {
            if !app.outside.is_empty() {
                add(
                    Source::Apps,
                    true,
                    tf!("{} runs without protection", app.name),
                    t!(
                        "It was started in a terminal that was open before the program was added. Close that terminal and open a new one."
                    ),
                    Place::App(app.name.clone()),
                );
            }
        }

        if self.loader.firewall.is_none() {
            self.loader.load_firewall();
        }
        if let Some(Ok(firewall)) = self.loader.firewall.clone() {
            let hints = self.hints(&firewall);
            let mut seen = Vec::new();
            for rule in &firewall.rules {
                for risk in risks(rule, &hints) {
                    if seen.contains(&(risk as u8)) {
                        continue;
                    }
                    seen.push(risk as u8);
                    let title = match risk {
                        Risk::Vpn => t!("A firewall rule cuts off your tunnel client"),
                        Risk::Argus => t!("A firewall rule cuts off Argus"),
                        Risk::Everything => t!("A firewall rule cuts off every program"),
                    };
                    let hint = tf!("The rule “{}”. {}", rule.name, risk.text());
                    add(
                        Source::Firewall,
                        true,
                        title.into(),
                        &hint,
                        Place::Rule(Box::new(rule.clone())),
                    );
                }
            }

            let active = || firewall.profiles.iter().filter(|p| p.active);
            let firewall_on = active().all(|p| p.enabled);
            if !firewall_on {
                add(
                    Source::Firewall,
                    true,
                    t!("Windows Firewall is off for this network").into(),
                    t!(
                        "The second lock does not work: while Argus is closed or updates, the apps go online directly."
                    ),
                    Place::MyApps,
                );
            }
            let address = tunnel_address(state);
            let apps = config
                .apps
                .iter()
                .filter(|app| !app.console.as_ref().is_some_and(|c| c.runtime.is_some()));
            let mut open = Vec::new();
            let mut by_client = Vec::new();
            for app in apps {
                let now = verdict(&firewall, &app.path, address);
                if now.is_offline() {
                    add(
                        Source::Firewall,
                        true,
                        tf!("Windows does not let {} online", app.name),
                        t!(
                            "A rule of Windows Firewall blocks it, so it cannot work even through the tunnel."
                        ),
                        Place::Program(app.path.clone(), app.name.clone()),
                    );
                } else if tunnel && firewall_on && !physical && !now.is_locked() {
                    open.push(app.name.as_str());
                } else if tunnel && firewall_on && !physical && now == Verdict::ByTunnelClient {
                    by_client.push(app);
                }
            }
            if !by_client.is_empty() {
                let names: Vec<&str> = by_client.iter().map(|app| app.name.as_str()).collect();
                add(
                    Source::Firewall,
                    false,
                    tf!("No rule of their own: {}", names.join(", ")),
                    t!(
                        "Without Argus, only the rules of the tunnel client hold them. If the client removes those, nothing does."
                    ),
                    match by_client[..] {
                        [app] => Place::Program(app.path.clone(), app.name.clone()),
                        _ => Place::MyApps,
                    },
                );
            }
            if !open.is_empty() {
                add(
                    Source::Firewall,
                    false,
                    tf!("No second lock: {}", open.join(", ")),
                    t!(
                        "While Argus is closed or updates, these apps go online directly, past the tunnel."
                    ),
                    Place::MyApps,
                );
            }
            let mut outdated: Vec<String> = self
                .loader
                .outdated
                .iter()
                .map(|(_, program)| program_name(program, None))
                .collect();
            outdated.sort();
            outdated.dedup();
            if !outdated.is_empty() {
                add(
                    Source::Firewall,
                    false,
                    tf!("Rules for an old version: {}", outdated.join(", ")),
                    t!(
                        "They have no effect since the program was updated. Argus can move them to the new version."
                    ),
                    Place::MyApps,
                );
            }
        }

        let ctx = ctx.clone();
        self.autostart.update(move || ctx.request_repaint());
        if matches!(self.autostart.state, Some(Ok(Autostart::Off))) && !self.autostart.is_preview {
            add(
                Source::Argus,
                false,
                t!("Argus does not start with Windows").into(),
                t!("After a restart, Argus protects the apps only once you open it yourself."),
                Place::Settings,
            );
        }
        if tunnel && config.geo_sync.is_none() {
            add(
                Source::Argus,
                false,
                t!("The time zone does not follow the exit").into(),
                t!("Websites can compare the clock of your computer with the country of the exit."),
                Place::Settings,
            );
        }
        list
    }

    /// "Warnings", low on the left of the overview. Nothing if there are none.
    pub(super) fn weak_settings(&mut self, ui: &mut Ui, area: Rect, state: &AgentState) {
        let list = self.warnings(&ui.ctx().clone(), state);
        if list.is_empty() || area.width() < 320.0 {
            return;
        }
        let fit = ((area.height() - 90.0) / ROW).floor().max(1.0) as usize;
        let most = if self.weak.all_shown { fit } else { MOST };
        let shown = list.len().min(most);
        let more = list.len() > MOST || self.weak.all_shown;
        let height = 14.0 + 24.0 + shown as f32 * ROW + if more { 24.0 } else { 0.0 } + 6.0;
        let width = area.width().min(580.0);
        let rect = Rect::from_min_size(
            pos2(area.left(), area.bottom() - height),
            vec2(width, height),
        );
        let serious = list.iter().any(|warning| warning.serious);
        let tone = if serious { RED } else { AMBER };
        let painter = ui.painter().clone();
        painter.rect(
            rect,
            16,
            theme::BACKGROUND.gamma_multiply(0.92),
            Stroke::new(1.0, tone.gamma_multiply(0.5)),
            StrokeKind::Inside,
        );
        let inner = rect.shrink2(vec2(16.0, 12.0));
        painter.text(
            inner.left_top(),
            Align2::LEFT_TOP,
            tf!("Warnings: {}", list.len()),
            theme::semibold(14.0),
            tone,
        );
        let close_all = Rect::from_min_size(
            pos2(inner.right() - 22.0, inner.top() - 3.0),
            vec2(22.0, 22.0),
        );
        if list.len() > 1 && cross(ui, close_all, "close all warnings", t!("Close all")) {
            self.weak.closed.extend(list.iter().map(Warning::key));
        }

        let mut top = inner.top() + 26.0;
        let mut go = None;
        for (index, warning) in list.iter().take(shown).enumerate() {
            let line = Rect::from_min_max(pos2(inner.left(), top), pos2(inner.right(), top + ROW));
            let close = Rect::from_min_size(
                pos2(line.right() - 22.0, line.top() + 1.0),
                vec2(22.0, 22.0),
            );
            if cross(ui, close, &format!("close warning {index}"), t!("Close")) {
                self.weak.closed.insert(warning.key());
            }
            let label = match &warning.place {
                Place::Settings => Some(t!("Settings")),
                Place::MyApps => Some(t!("Firewall")),
                Place::Program(..) | Place::Rule(_) | Place::App(_) => Some(t!("Open")),
                Place::Nowhere => None,
            };
            let mut text_right = close.left() - 8.0;
            if let Some(label) = label {
                let button = Rect::from_min_size(
                    pos2(close.left() - 6.0 - 88.0, line.center().y - 15.0),
                    vec2(88.0, 30.0),
                );
                text_right = button.left() - 10.0;
                if button_at(ui, button, &format!("open warning {index}"), label) {
                    go = Some(warning.place.clone());
                }
            }
            let color = if warning.serious { RED } else { AMBER };
            painter.circle_filled(pos2(line.left() + 4.0, line.top() + 11.0), 3.5, color);
            let place = |offset: f32, size: f32| {
                Rect::from_min_max(
                    pos2(line.left() + 16.0, line.top() + offset),
                    pos2(text_right, line.top() + offset + size),
                )
            };
            theme::cell(
                ui,
                place(1.0, 20.0),
                &warning.title,
                theme::semibold(13.5),
                TEXT,
            );
            let hint = format!("{} · {}", warning.source.title(), warning.hint);
            let hint = egui::Label::new(RichText::new(hint).size(12.0).color(MUTED)).wrap();
            let layout = Layout::top_down(egui::Align::Min);
            let room = place(21.0, 44.0);
            let builder = UiBuilder::new().max_rect(room).layout(layout);
            ui.scope_builder(builder, |ui| {
                ui.set_clip_rect(room);
                ui.add(hint)
            })
            .inner
            .on_hover_text(&warning.hint);
            top += ROW;
        }
        if more {
            let text = if self.weak.all_shown {
                t!("Show fewer").to_owned()
            } else {
                tf!("Show all ({})", list.len())
            };
            let at = pos2(inner.left() + 16.0, top + 2.0);
            let link = painter.text(
                at,
                Align2::LEFT_TOP,
                text,
                FontId::proportional(12.5),
                MUTED,
            );
            let id = ui.scope_id().with("all warnings");
            let response = ui.interact(link.expand(4.0), id, Sense::click());
            if response
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .clicked()
            {
                self.weak.all_shown = !self.weak.all_shown;
            }
        }
        match go {
            Some(Place::Settings) => self.tab = Tab::Settings,
            Some(Place::MyApps) => {
                self.tab = Tab::Firewall;
                self.firewall_ui.show_my_apps();
            }
            Some(Place::Program(path, name)) => {
                self.tab = Tab::Firewall;
                self.firewall_ui.open_program(path, name);
            }
            Some(Place::Rule(rule)) => {
                self.tab = Tab::Firewall;
                self.firewall_ui.open_rule(*rule);
            }
            Some(Place::App(name)) => {
                self.tab = Tab::Apps;
                self.select(&name);
            }
            Some(Place::Nowhere) | None => {}
        }
    }
}

/// A small "×". Whether it was clicked.
fn cross(ui: &mut Ui, rect: Rect, id: &str, hint: &str) -> bool {
    let response = ui.interact(rect, ui.scope_id().with(id), Sense::click());
    let color = if response.hovered() { TEXT } else { MUTED };
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        "×",
        FontId::proportional(17.0),
        color,
    );
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(hint)
        .clicked()
}

/// A quiet button at a given place. Whether it was clicked.
fn button_at(ui: &mut Ui, rect: Rect, id: &str, label: &str) -> bool {
    let response = ui.interact(rect, ui.scope_id().with(id), Sense::click());
    let fill = if response.hovered() {
        theme::SELECTED
    } else {
        theme::PANEL
    };
    let painter = ui.painter();
    painter.rect(
        rect,
        15,
        fill,
        Stroke::new(1.0, theme::LINE),
        StrokeKind::Inside,
    );
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        FontId::proportional(13.0),
        TEXT,
    );
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .clicked()
}
