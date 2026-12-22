//! What the dashboard looks like: the frame around the pages, and the simple pages.

mod add;
mod apps;
mod browsers;
mod countries;
mod firewall;
mod overview;
mod processes;
mod quit;
mod settings;
mod site_question;
mod update;
mod usage;
mod weak;

pub use weak::Weaknesses;

pub use add::ConsoleForm;
pub use apps::NewIp;
pub use browsers::BrowsersUi;
pub use firewall::{Filter, FirewallUi};
pub use overview::OverviewUi;
pub(super) use overview::power_button;
pub(super) use quit::running_apps;
pub use settings::DesktopUi;
pub use usage::UsageUi;

use std::path::{Path, PathBuf};

use eframe::egui::{
    self, Align, CentralPanel, Color32, Frame, Label, Layout, Margin, Panel, Rect, RichText,
    ScrollArea, Sense, Stroke, Ui, vec2,
};

use super::controller::Problem;
use super::head::{self, Look};
use super::splash::Splash;
use super::theme::{self, ACCENT, AMBER, GREEN, LINE, MUTED, RED, TEXT};
use super::tips::Answer;
use super::{Action, Dashboard, Tab};
use crate::activity;
use crate::config::{Config, ExitRule, ProtectedApp};
use crate::geo_sync::country_name;
use crate::lang;
use crate::supervisor::{Access, AgentState, AppRun, AppState, Status};

fn pick_program(title: &str) -> Option<PathBuf> {
    let dialog = rfd::FileDialog::new().set_title(title);
    if cfg!(windows) {
        dialog.add_filter(t!("Programs"), &["exe"]).pick_file()
    } else {
        dialog.pick_file()
    }
}

/// A path, cut to fit, that a click copies whole. The whole path is in the hint too.
fn path_label(ui: &mut Ui, path: &Path, size: f32, color: Color32) {
    let text = path.display().to_string();
    let label = RichText::new(&text).monospace().size(size).color(color);
    let response = ui.add(Label::new(label).truncate().sense(Sense::click()));
    let copied_at = response.id.with("copied");
    let now = ui.input(|input| input.time);
    if response.clicked() {
        ui.ctx().copy_text(text.clone());
        ui.data_mut(|data| data.insert_temp(copied_at, now));
    }
    let copied = ui
        .data(|data| data.get_temp::<f64>(copied_at))
        .is_some_and(|at| now - at < 2.0);
    let hint = if copied {
        t!("The path is copied")
    } else {
        t!("Click to copy the path")
    };
    let response = response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(format!("{text}\n{hint}"));
    response.context_menu(|ui| {
        if ui.button(t!("Copy the path")).clicked() {
            ui.ctx().copy_text(text.clone());
            ui.close();
        }
    });
}

fn status_color(status: &Status) -> Color32 {
    match status {
        Status::Protected => GREEN,
        Status::Starting | Status::Checking | Status::Locked => AMBER,
        Status::Blocked(_) | Status::PathDown(_) | Status::Failed(_) => RED,
        Status::Paused | Status::Stopped => MUTED,
    }
}

/// The address that connections through the tunnel come from.
fn tunnel_address(state: &AgentState) -> Option<std::net::IpAddr> {
    #[cfg(windows)]
    if let Some(crate::backend::SecurePath::Tunnel(tunnel)) = &state.path {
        return crate::windows_backend::address_of(tunnel.id);
    }
    let _ = state;
    None
}

/// Whether rules for cable and Wi-Fi also apply to the tunnel.
fn tunnel_looks_physical(state: &AgentState) -> bool {
    #[cfg(windows)]
    if let Some(crate::backend::SecurePath::Tunnel(tunnel)) = &state.path {
        return crate::windows_backend::is_physical(tunnel.id);
    }
    let _ = state;
    false
}

/// The state of an app in a few words.
pub(super) fn describe(state: &AgentState, app: Option<&AppState>) -> (&'static str, Color32) {
    let Some(app) = app else {
        return (t!("Not protected"), MUTED);
    };
    let is_open = matches!(state.status, Status::Protected | Status::Locked);
    if !app.outside.is_empty() {
        return (t!("Started past Argus, without protection"), RED);
    }
    match (app.run, app.access) {
        (AppRun::Frozen, Access::WrongExitFrozen) if is_open => (t!("Frozen: another IP"), RED),
        (AppRun::Frozen, _) if state.status == Status::Checking => {
            (t!("Frozen during the check"), AMBER)
        }
        (AppRun::Frozen, _) => (t!("Frozen"), RED),
        (AppRun::Running, _) if state.status == Status::Paused && app.in_copy => {
            (t!("No network while protection is off"), AMBER)
        }
        (AppRun::Running, _) if state.status == Status::Paused => {
            (t!("Running without protection"), AMBER)
        }
        (AppRun::Running, Access::WrongExitOffline) => (t!("Offline: another IP"), AMBER),
        (AppRun::Running, Access::Offline) => (t!("Running offline"), AMBER),
        (AppRun::Running, _) => (t!("Running"), GREEN),
        (AppRun::Stopped, Access::WrongExitFrozen) if app.waiting => {
            (t!("Waiting for the right IP"), AMBER)
        }
        (AppRun::Stopped, _) if app.waiting => (t!("Waiting for the tunnel"), AMBER),
        (AppRun::Stopped, _) if app.in_terminal => {
            (t!("Waiting for its command in a terminal"), MUTED)
        }
        (AppRun::Stopped, _) => (t!("Not running"), MUTED),
    }
}

/// Whether the filters are in force. Otherwise nothing may be shown as blocked.
fn is_enforced(status: &Status) -> bool {
    !matches!(
        status,
        Status::Starting | Status::Paused | Status::Failed(_) | Status::Stopped
    )
}

/// Which exits an app may use, in a few words.
fn describe_rule(state: &AgentState, config: &Config, app: &ProtectedApp) -> String {
    if (config.policy.lock_mode || app.lock_mode) && is_enforced(&state.status) {
        return t!("Network cut off").into();
    }
    match (app.exit_rule, &app.allowed_ips[..], &app.allowed_country) {
        (ExitRule::Any, ..) => t!("Any IP of the tunnel").into(),
        (ExitRule::Ips, [], _) => t!("No saved IP yet").into(),
        (ExitRule::Ips, [saved], _) => tf!("Only {}", saved.ip),
        (ExitRule::Ips, saved, _) => tf!("Only saved IPs: {}", saved.len()),
        (ExitRule::Country, _, Some(country)) => tf!("Only {}", country_name(country)),
        (ExitRule::Country, ..) => t!("No country chosen").into(),
    }
}

/// Lines in a square of 18 points.
type Symbol = &'static [&'static [(f32, f32)]];

/// A symbol with its name below.
fn rail_entry(painter: &egui::Painter, rect: Rect, symbol: Symbol, name: &str, color: Color32) {
    let font = egui::FontId::proportional(12.0);
    let mut job = egui::text::LayoutJob::simple(name.into(), font, color, rect.width() - 10.0);
    job.halign = Align::Center;
    let text = painter.layout_job(job);
    let height = 20.0 + 6.0 + text.size().y;
    let top = rect.center().y - height / 2.0;
    let corner = egui::pos2(rect.center().x - 10.0, top);
    for line in symbol {
        let place = |&(x, y): &(f32, f32)| corner + vec2(x, y) * (20.0 / 18.0);
        let points = line.iter().map(place).collect();
        painter.line(points, Stroke::new(1.5, color));
    }
    let middle = egui::pos2(rect.center().x, top + 26.0);
    painter.galley(middle, text, color);
}

/// The symbol for no network, as at the bottom of the navigation.
pub(super) fn cut_off_symbol(painter: &egui::Painter, rect: Rect, name: &str, color: Color32) {
    rail_entry(painter, rect, NO_NETWORK, name, color);
}

/// A globe that is struck through.
const NO_NETWORK: Symbol = &[
    &[
        (9.0, 2.0),
        (11.7, 2.5),
        (14.0, 4.1),
        (15.5, 6.3),
        (16.0, 9.0),
        (15.5, 11.7),
        (14.0, 14.0),
        (11.7, 15.5),
        (9.0, 16.0),
        (6.3, 15.5),
        (4.1, 14.0),
        (2.5, 11.7),
        (2.0, 9.0),
        (2.5, 6.3),
        (4.1, 4.1),
        (6.3, 2.5),
        (9.0, 2.0),
    ],
    &[(2.0, 9.0), (16.0, 9.0)],
    &[
        (9.0, 2.0),
        (6.8, 5.0),
        (6.0, 9.0),
        (6.8, 13.0),
        (9.0, 16.0),
        (11.2, 13.0),
        (12.0, 9.0),
        (11.2, 5.0),
        (9.0, 2.0),
    ],
    &[(3.0, 15.0), (15.0, 3.0)],
];

const NAVIGATION: [(Tab, &str, Symbol); 6] = [
    (
        Tab::Overview,
        "Overview",
        &[
            &[(2.0, 9.0), (9.0, 3.0), (16.0, 9.0)],
            &[(4.0, 8.0), (4.0, 15.0), (14.0, 15.0), (14.0, 8.0)],
        ],
    ),
    (
        Tab::Apps,
        "Apps",
        &[
            &[(3.0, 3.0), (8.0, 3.0), (8.0, 8.0), (3.0, 8.0), (3.0, 3.0)],
            &[
                (10.0, 3.0),
                (15.0, 3.0),
                (15.0, 8.0),
                (10.0, 8.0),
                (10.0, 3.0),
            ],
            &[
                (3.0, 10.0),
                (8.0, 10.0),
                (8.0, 15.0),
                (3.0, 15.0),
                (3.0, 10.0),
            ],
            &[
                (10.0, 10.0),
                (15.0, 10.0),
                (15.0, 15.0),
                (10.0, 15.0),
                (10.0, 10.0),
            ],
        ],
    ),
    (
        Tab::Browsers,
        "Browsers",
        &[
            &[
                (2.0, 3.5),
                (16.0, 3.5),
                (16.0, 14.5),
                (2.0, 14.5),
                (2.0, 3.5),
            ],
            &[(2.0, 7.0), (16.0, 7.0)],
            &[(4.5, 5.2), (5.0, 5.2)],
            &[(6.7, 5.2), (7.2, 5.2)],
        ],
    ),
    (
        Tab::Firewall,
        "Firewall",
        &[
            &[
                (2.0, 4.0),
                (16.0, 4.0),
                (16.0, 14.0),
                (2.0, 14.0),
                (2.0, 4.0),
            ],
            &[(2.0, 9.0), (16.0, 9.0)],
            &[(7.0, 4.0), (7.0, 9.0)],
            &[(11.0, 9.0), (11.0, 14.0)],
        ],
    ),
    (
        Tab::Journal,
        "Journal",
        &[
            &[(3.0, 4.0), (15.0, 4.0)],
            &[(3.0, 9.0), (15.0, 9.0)],
            &[(3.0, 14.0), (10.0, 14.0)],
        ],
    ),
    (
        Tab::Settings,
        "Settings",
        &[
            &[(2.0, 5.0), (9.0, 5.0)],
            &[(13.0, 5.0), (16.0, 5.0)],
            &[(11.0, 3.0), (11.0, 7.0)],
            &[(2.0, 13.0), (5.0, 13.0)],
            &[(9.0, 13.0), (16.0, 13.0)],
            &[(7.0, 11.0), (7.0, 15.0)],
        ],
    ),
];

/// Width of the navigation on the left.
const RAIL: f32 = 100.0;

impl Dashboard {
    pub(super) fn show(&mut self, ui: &mut Ui, actions: &mut Vec<Action>) {
        let state = self.controller.state();
        let ctx = ui.ctx().clone();
        // Only then can the pages be seen.
        let opened = self.splash.as_ref().is_none_or(Splash::is_leaving);
        if opened {
            self.page(ui, &state, actions);
        }
        let works = self.problem().is_none();
        match &mut self.splash {
            Some(splash) if !splash.is_over() => splash.show(&ctx, &mut self.head, &state, works),
            Some(_) => {
                self.splash = None;
                self.head.forget_whole();
                ctx.request_repaint();
            }
            None => {
                let look = if works {
                    Look::of(&state.status)
                } else {
                    head::ASLEEP
                };
                self.head.turn(&ctx, look);
                self.show_tips(&ctx);
                self.show_app_processes(&ctx, &state);
                self.show_site_question(&ctx);
                self.show_quit(&ctx, &state);
            }
        }
    }

    fn show_tips(&mut self, ctx: &egui::Context) {
        let Some(answer) = self.tips.show(ctx, &mut self.pictures) else {
            return;
        };
        match answer {
            Answer::Go(tab) => {
                self.tab = tab;
                self.adding = false;
            }
            // To what has to be done first.
            Answer::Closed if self.controller.config().is_none() => self.tab = Tab::Settings,
            Answer::Closed => {}
        }
        ctx.request_repaint();
    }

    fn page(&mut self, ui: &mut Ui, state: &AgentState, actions: &mut Vec<Action>) {
        let window = ui.max_rect();
        let painter = ui.painter().clone();
        painter.rect_filled(window, 0, theme::BACKGROUND);
        if self.tab == Tab::Overview {
            self.overview_background(&painter, window);
        } else {
            let center = window.lerp_inside(vec2(0.92, 0.12));
            let light = self.head.tone().gamma_multiply(0.1);
            theme::glow(&painter, center, vec2(760.0, 620.0), light);
        }
        let frame = |margin| Frame::new().inner_margin(margin);
        Panel::left("rail")
            .exact_size(RAIL)
            .resizable(false)
            .show_separator_line(false)
            .frame(frame(Margin {
                left: 6,
                right: 6,
                top: 24,
                bottom: 20,
            }))
            .show(ui, |ui| self.rail(ui, state, actions));
        let margin = match self.tab {
            Tab::Overview => Margin::ZERO,
            _ => Margin {
                left: 40,
                right: 40,
                top: 28,
                bottom: 20,
            },
        };
        CentralPanel::default().frame(frame(margin)).show(ui, |ui| {
            if self.tab == Tab::Overview {
                self.overview(ui, window, state, actions);
                return;
            }
            self.banners(ui, state, actions);
            match self.tab {
                Tab::Overview => {}
                Tab::Apps => self.apps(ui, state, actions),
                Tab::Browsers => self.browsers(ui, state, actions),
                Tab::Firewall => self.firewall(ui, state, actions),
                Tab::Journal => self.journal(ui),
                Tab::Settings => scroll(ui, "settings", |ui| self.settings(ui, state, actions)),
            }
        });
        if self.tab == Tab::Overview
            && let Some(error) = self.error.clone()
        {
            self.error_over_the_head(ui, window, &error);
        }
    }

    fn rail(&mut self, ui: &mut Ui, state: &AgentState, actions: &mut Vec<Action>) {
        ui.spacing_mut().item_spacing.y = 6.0;
        ui.vertical_centered(|ui| ui.label(theme::heading("Argus", 17.0)));
        ui.add_space(14.0);
        for (tab, name, symbol) in NAVIGATION {
            let name = lang::text(name);
            let selected = self.tab == tab;
            let size = vec2(ui.available_width(), 64.0);
            let (rect, response) = ui.allocate_exact_size(size, Sense::click());
            let enabled = ui.is_enabled();
            response.widget_info(|| {
                egui::WidgetInfo::selected(egui::Role::Button, enabled, selected, name)
            });
            let active = selected || response.hovered();
            let color = if active { TEXT } else { MUTED };
            let painter = ui.painter();
            if selected {
                painter.rect_filled(rect, 14, TEXT.gamma_multiply(0.1));
            }
            if response.has_focus() {
                let line = Stroke::new(1.0, TEXT);
                painter.rect_stroke(rect, 14, line, egui::StrokeKind::Inside);
            }
            rail_entry(painter, rect, symbol, name, color);
            if response
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .clicked()
            {
                self.tab = tab;
                self.adding = false;
                self.new_ip = None;
            }
        }

        ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
            let running = self.controller.handle().is_some();
            ui.add_enabled_ui(running, |ui| {
                let lock = state.lock_mode;
                let name = if lock {
                    t!("Network cut off")
                } else {
                    t!("Cut off network")
                };
                let size = vec2(ui.available_width(), 78.0);
                let (rect, response) = ui.allocate_exact_size(size, Sense::click());
                response.widget_info(|| {
                    egui::WidgetInfo::selected(egui::Role::CheckBox, running, lock, name)
                });
                let (fill, line, color) = if lock {
                    (Color32::from_rgb(0x3a, 0x21, 0x1c), RED, RED)
                } else {
                    let hovered = response.hovered() || response.has_focus();
                    let color = if hovered { TEXT } else { MUTED };
                    let line = TEXT.gamma_multiply(if hovered { 0.35 } else { 0.14 });
                    (theme::BACKGROUND.gamma_multiply(0.6), line, color)
                };
                let painter = ui.painter();
                let stroke = Stroke::new(1.0, line);
                painter.rect(rect, 14, fill, stroke, egui::StrokeKind::Inside);
                rail_entry(painter, rect, NO_NETWORK, name, color);
                let hint = if lock {
                    t!("Give the apps their internet through the tunnel back")
                } else {
                    t!("Leave all protected apps without internet")
                };
                let response = response
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .on_hover_text(hint);
                if response.clicked() {
                    actions.push(Action::SetLockMode(!lock));
                }
            });
        });
    }

    /// The overview has no room for a banner of its own.
    fn error_over_the_head(&mut self, ui: &mut Ui, window: Rect, error: &str) {
        let place = Rect::from_min_size(
            window.left_top() + vec2(RAIL + 16.0, 22.0),
            vec2(window.width() * 0.36, 90.0),
        );
        let builder = egui::UiBuilder::new().max_rect(place);
        ui.scope_builder(builder, |ui| {
            let frame = Frame::new().fill(theme::BACKGROUND).corner_radius(18);
            frame.show(ui, |ui| self.error_banner(ui, error));
        });
    }

    fn error_banner(&mut self, ui: &mut Ui, error: &str) {
        theme::notice(ui, RED, |ui| {
            let text = |ui: &mut Ui| {
                ui.label(sentence(error));
            };
            if theme::row(ui, text, |ui| ui.add(theme::quiet(t!("Close"))).clicked()) {
                self.error = None;
            }
        });
    }

    fn banners(&mut self, ui: &mut Ui, state: &AgentState, actions: &mut Vec<Action>) {
        if let Some(error) = self.error.clone() {
            self.error_banner(ui, &error);
        }
        match self.problem() {
            None => {}
            Some(Problem::NotConfigured) if self.tab == Tab::Settings => {
                theme::notice(ui, AMBER, |ui| {
                    ui.label(t!(
                        "Choose a tunnel or proxy below, and protection will start."
                    ));
                });
            }
            Some(problem) => theme::notice(ui, AMBER, |ui| {
                let text = |ui: &mut Ui| {
                    ui.label(tf!("Protection is not working. {}", explain(&problem)));
                };
                theme::row(ui, text, |ui| self.solution(ui, &problem, actions));
            }),
        }
        if let Some(reason) = state.status.reason() {
            theme::notice(ui, status_color(&state.status), |ui| {
                ui.label(format!("{}. {}", state.status, sentence(reason)));
            });
        }
    }

    /// Why nothing is being protected.
    fn problem(&self) -> Option<Problem> {
        match self.controller.problem() {
            _ if self.controller.handle().is_some() => None,
            Some(problem) => Some(problem.clone()),
            None => Some(Problem::Other(
                t!("the protection module has stopped").into(),
            )),
        }
    }

    fn solution(&mut self, ui: &mut Ui, problem: &Problem, actions: &mut Vec<Action>) {
        match problem {
            Problem::NeedsAdministrator => {
                let button = theme::primary(t!("Restart as administrator"));
                if ui.add(button).clicked() {
                    actions.push(Action::RestartAsAdministrator);
                }
            }
            Problem::NotConfigured => {
                if ui.add(theme::primary(t!("Set up"))).clicked() {
                    self.tab = Tab::Settings;
                }
            }
            Problem::Other(_) => {
                if ui.add(theme::primary(t!("Try again"))).clicked() {
                    actions.push(Action::Start);
                }
            }
        }
    }

    fn journal(&mut self, ui: &mut Ui) {
        let mut entries = activity::entries();
        if self.warnings_only {
            entries.retain(|entry| entry.level <= log::Level::Warn);
        }
        theme::row(
            ui,
            |ui| {
                ui.label(theme::title(t!("Journal")));
            },
            |ui| {
                let all: String = entries.iter().map(|e| as_text(e) + "\n").collect();
                copy_button(ui, t!("Copy all"), &all);
                ui.add_space(8.0);
                theme::switch(ui, &mut self.warnings_only, t!("Only what matters"));
                ui.label(t!("Only what matters"));
            },
        );
        ui.add_space(8.0);
        ScrollArea::vertical()
            .id_salt("journal")
            .auto_shrink(false)
            .stick_to_bottom(true)
            .show(ui, |ui| {
                if entries.is_empty() {
                    ui.label(RichText::new(t!("Nothing has happened yet.")).color(MUTED));
                }
                ui.spacing_mut().item_spacing.y = 12.0;
                for entry in &entries {
                    theme::separator(ui);
                    let (summary, details) = match entry.text.split_once('\n') {
                        Some((summary, details)) => (summary, Some(details)),
                        None => (entry.text.as_str(), None),
                    };
                    let open = self.journal_open == Some(entry.number);
                    let row = ui.horizontal_top(|ui| {
                        let time = RichText::new(&entry.time).size(15.0).color(MUTED);
                        ui.add(Label::new(time).selectable(false));
                        ui.add_space(14.0);
                        let color = match entry.level {
                            log::Level::Error => RED,
                            log::Level::Warn => AMBER,
                            _ => TEXT,
                        };
                        let more = if details.is_some() && !open {
                            "  ›"
                        } else {
                            ""
                        };
                        let text = format!("{}{more}", sentence(summary));
                        let text = RichText::new(text).size(15.0).color(color);
                        ui.add(Label::new(text).wrap().selectable(false));
                    });
                    let id = egui::Id::unique(("journal entry", entry.number));
                    let hint = if open {
                        t!("Click to hide the details")
                    } else {
                        t!("Click for the details and to copy")
                    };
                    let response = ui
                        .interact(row.response.rect, id, Sense::click())
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text(hint);
                    if response.clicked() {
                        self.journal_open = (!open).then_some(entry.number);
                    }
                    if open {
                        entry_details(ui, entry, details);
                    }
                }
            });
    }

    pub(in crate::gui) fn select(&mut self, app: &str) {
        self.selected = Some(app.to_owned());
        self.adding = false;
        self.choosing_country = false;
        self.new_ip = None;
    }

    /// The key of the app's icon, which is requested if it is new. Programs from the
    /// catalog can have a better one than their file.
    pub(super) fn icon_of(&mut self, app: &ProtectedApp) -> String {
        if let Some(console) = &app.console
            && app.package.is_none()
        {
            let interpreter = console.runtime.is_some();
            let source = super::catalog::console_icon_key(&app.path, &app.args, interpreter);
            self.loader.load_icon(&source);
            return source;
        }
        let catalog = self.loader.catalog.as_ref().and_then(|c| c.as_ref().ok());
        let known = catalog.and_then(|programs| {
            programs.iter().find(|p| match &app.package {
                Some(package) => p.package.as_ref() == Some(package),
                None => p.package.is_none() && p.path == app.path && p.args == app.args,
            })
        });
        let source = known.map_or_else(|| app.path.display().to_string(), |p| p.icon.clone());
        self.loader.load_icon(&source);
        source
    }
}

fn scroll(ui: &mut Ui, id: &str, contents: impl FnOnce(&mut Ui)) {
    ScrollArea::vertical()
        .id_salt(id)
        .auto_shrink(false)
        .show(ui, contents);
}

fn explain(problem: &Problem) -> String {
    match problem {
        Problem::NeedsAdministrator => {
            t!("Controlling the network of apps needs administrator rights.").into()
        }
        Problem::NotConfigured => t!("Choose a tunnel or proxy first.").into(),
        Problem::Other(reason) => format!("{}.", sentence(reason).trim_end_matches('.')),
    }
}

/// What a journal entry says, as it is copied.
fn as_text(entry: &activity::Entry) -> String {
    let kind = match entry.level {
        log::Level::Error => t!("Error"),
        log::Level::Warn => t!("Warning"),
        _ => t!("Message"),
    };
    format!("{} {kind}: {}", entry.time, sentence(&entry.text))
}

fn entry_details(ui: &mut Ui, entry: &activity::Entry, details: Option<&str>) {
    egui::Frame::new()
        .fill(theme::PANEL)
        .corner_radius(12)
        .inner_margin(14)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let kind = match entry.level {
                log::Level::Error => t!("Error"),
                log::Level::Warn => t!("Warning"),
                _ => t!("Message"),
            };
            ui.label(theme::muted(format!("{kind} · {}", entry.time)));
            let summary = entry.text.lines().next().unwrap_or_default();
            ui.add(Label::new(RichText::new(sentence(summary)).size(15.0)).wrap());
            match details {
                Some(details) => {
                    for line in details.lines() {
                        let line = RichText::new(line).size(14.0).color(MUTED);
                        ui.add(Label::new(line).wrap());
                    }
                }
                None => {
                    ui.label(theme::muted(t!("There is nothing more to this entry.")));
                }
            }
            ui.add_space(6.0);
            copy_button(ui, t!("Copy"), &as_text(entry));
        });
}

/// A button that copies `text` and says so for a moment.
fn copy_button(ui: &mut Ui, label: &str, text: &str) {
    let id = egui::Id::unique(("copied", label));
    let now = ui.input(|input| input.time);
    let copied = ui
        .data(|data| data.get_temp::<f64>(id))
        .is_some_and(|at| now - at < 2.0);
    let label = if copied { t!("Copied") } else { label };
    if ui.add(theme::quiet(label)).clicked() {
        ui.ctx().copy_text(text.to_owned());
        ui.data_mut(|data| data.insert_temp(id, now));
    }
    if copied {
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(500));
    }
}

/// Error messages start in lower case, so that they can be put together.
fn sentence(text: &str) -> String {
    let mut letters = text.chars();
    let first = letters.next().into_iter().flat_map(char::to_uppercase);
    first.chain(letters).collect()
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map_or(String::new(), |name| name.to_string_lossy().into_owned())
}

/// A clickable area with the look of a list entry.
fn entry(ui: &mut Ui, size: egui::Vec2, selected: bool, label: &str) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    let enabled = ui.is_enabled();
    response
        .widget_info(|| egui::WidgetInfo::selected(egui::Role::Button, enabled, selected, label));
    let fill = if selected {
        theme::SELECTED
    } else if response.hovered() {
        theme::PANEL
    } else {
        Color32::TRANSPARENT
    };
    let line = if response.has_focus() {
        ACCENT
    } else if selected || response.hovered() {
        LINE
    } else {
        Color32::TRANSPARENT
    };
    let stroke = Stroke::new(1.0, line);
    ui.painter()
        .rect(rect, 16, fill, stroke, egui::StrokeKind::Inside);
    response
}
