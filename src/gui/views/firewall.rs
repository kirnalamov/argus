//! The rules of Windows Defender Firewall, grouped by program and told in plain words,
//! with an editor.

mod editor;
mod rule;

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use eframe::egui::{
    self, Align2, Button, CollapsingHeader, Color32, FontId, Rect, RichText, ScrollArea, Sense,
    Shape, Stroke, Ui, pos2, vec2,
};

use crate::config::{Config, Home};
use crate::gui::controller::Problem;
use crate::gui::firewall::{
    Direction, Firewall, Group, Kind, Outbound, Preset, Profile, Rule, group_rules, how_it_works,
    is_followed, is_tunnel_guard, profile_title, program_name, sentence, verdict_text,
    with_program, without_program,
};
use crate::gui::theme::{self, AMBER, GREEN, MUTED, RED, TEXT};
use crate::gui::{Action, Dashboard};
use crate::lang::{self, plural};
use crate::supervisor::AgentState;
pub use editor::Form;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filter {
    All,
    Outbound,
    Inbound,
    Blocking,
    Missing,
}

impl Filter {
    const ALL: [(Self, &str); 5] = [
        (Self::All, "All rules"),
        (Self::Outbound, "Outgoing"),
        (Self::Inbound, "Incoming"),
        (Self::Blocking, "Blocking"),
        (Self::Missing, "Program missing on disk"),
    ];

    fn includes(self, rule: &Rule) -> bool {
        match self {
            Self::All => true,
            Self::Outbound => rule.direction == Direction::Outbound,
            Self::Inbound => rule.direction == Direction::Inbound,
            Self::Blocking => !rule.allow,
            Self::Missing => rule.missing,
        }
    }
}

/// Which page of the firewall tab is open.
#[derive(Default)]
enum Page {
    #[default]
    List,
    Rule(Box<Rule>),
    Editor(Box<Form>),
}

/// Where to go once a change has been written.
struct Pending {
    message: String,
    next: Page,
    /// What to look for on the list afterwards.
    search: Option<String>,
}

/// What the firewall tab remembers between frames.
#[derive(Default)]
pub struct FirewallUi {
    page: Page,
    /// The programs that are open, by the key of their group.
    expanded: HashSet<String>,
    /// How the last change ended.
    notice: Option<Result<String, String>>,
    pending: Option<Pending>,
    /// The address of the tunnel, while it is up.
    tunnel: Option<IpAddr>,
    /// Windows takes its adapter for a cable or Wi-Fi.
    tunnel_looks_physical: bool,
    /// A change on the open rule that waits for a second click.
    confirm: Option<Confirm>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Confirm {
    Delete,
    /// Switching a rule that is not Argus's own, or that would block something
    /// important.
    Toggle,
}

impl FirewallUi {
    /// Opens the editor for one program.
    pub fn edit_program(&mut self, path: PathBuf, name: String) {
        self.page = Page::Editor(Box::new(Form::for_program(path, name)));
        self.notice = None;
    }
}

/// What a page asks for after drawing.
enum Nav {
    Stay,
    Go(Page),
}

const ROW: f32 = 60.0;

/// Names and icons of the programs that the Start menu knows.
struct Names {
    by_path: HashMap<String, (String, String)>,
}

impl Names {
    fn new(dashboard: &Dashboard) -> Self {
        let catalog = dashboard
            .loader
            .catalog
            .as_ref()
            .and_then(|c| c.as_ref().ok());
        let by_path = catalog.into_iter().flatten().map(|program| {
            let key = program.path.to_string_lossy().to_lowercase();
            (key, (program.name.clone(), program.icon.clone()))
        });
        Self {
            by_path: by_path.collect(),
        }
    }

    fn name(&self, path: &Path) -> String {
        let known = self.by_path.get(&path.to_string_lossy().to_lowercase());
        program_name(path, known.map(|(name, _)| name.as_str()))
    }

    /// What tells the icon of a program to the loader.
    fn icon(&self, path: &Path) -> String {
        let known = self.by_path.get(&path.to_string_lossy().to_lowercase());
        known.map_or_else(|| path.display().to_string(), |(_, icon)| icon.clone())
    }
}

/// A line of the list: a program, or one of its rules.
enum Line {
    Group(usize),
    Rule(usize),
}

impl Dashboard {
    pub(super) fn firewall(&mut self, ui: &mut Ui, state: &AgentState, actions: &mut Vec<Action>) {
        if self.loader.firewall.is_none() {
            self.loader.load_firewall();
        }
        self.finish_write();
        let firewall = match &self.loader.firewall {
            None => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(t!("Reading the rules…"));
                });
                return;
            }
            Some(Err(error)) => {
                ui.label(tf!("Could not read the rules: {error}.", error));
                if ui.add(theme::quiet(t!("Try again"))).clicked() {
                    self.loader.load_firewall();
                }
                return;
            }
            Some(Ok(firewall)) => Arc::clone(firewall),
        };
        self.firewall_ui.tunnel = super::tunnel_address(state);
        self.firewall_ui.tunnel_looks_physical = super::tunnel_looks_physical(state);
        let mut page = std::mem::take(&mut self.firewall_ui.page);
        let navigation = match &mut page {
            Page::List => self.list(ui, &firewall, actions),
            Page::Rule(rule) => self.rule_page(ui, &firewall, rule, actions),
            Page::Editor(form) => self.editor(ui, &firewall, form, actions),
        };
        self.firewall_ui.page = match navigation {
            Nav::Stay => page,
            Nav::Go(next) => {
                self.firewall_ui.confirm = None;
                self.firewall_ui.notice = None;
                next
            }
        };
    }

    /// Takes in how the last change ended.
    fn finish_write(&mut self) {
        let Some(result) = self.loader.take_written() else {
            return;
        };
        let ui = &mut self.firewall_ui;
        match (result, ui.pending.take()) {
            (Ok(()), Some(pending)) => {
                ui.notice = Some(Ok(pending.message));
                ui.page = pending.next;
                if let Some(search) = pending.search {
                    self.firewall_search = search;
                    self.firewall_filter = Filter::All;
                }
            }
            (Err(error), _) => ui.notice = Some(Err(error)),
            (Ok(()), None) => {}
        }
    }

    /// Why nothing can be changed, if that is so.
    fn read_only_banner(&mut self, ui: &mut Ui, admin: bool, actions: &mut Vec<Action>) {
        if admin {
            return;
        }
        // The banner at the top of the window has the button already.
        let asked = self.problem() == Some(Problem::NeedsAdministrator);
        theme::notice(ui, AMBER, |ui| {
            let text = |ui: &mut Ui| {
                ui.label(
                    t!("The rules can only be viewed. Changing them needs administrator rights: without them, Windows does not let a rule be saved."),
                );
            };
            let restart = |ui: &mut Ui| {
                if ui
                    .add(theme::primary(t!("Restart as administrator")))
                    .clicked()
                {
                    actions.push(Action::RestartAsAdministrator);
                }
            };
            if asked {
                text(ui);
            } else {
                theme::row(ui, text, restart);
            }
        });
    }

    /// The outcome of the last change.
    fn notice_banner(&mut self, ui: &mut Ui) {
        let Some(notice) = self.firewall_ui.notice.clone() else {
            return;
        };
        let (color, text) = match notice {
            Ok(text) => (GREEN, text),
            Err(text) => (RED, text),
        };
        theme::notice(ui, color, |ui| {
            let message = |ui: &mut Ui| {
                ui.label(text);
            };
            if theme::row(ui, message, |ui| {
                ui.add(theme::quiet(t!("Close"))).clicked()
            }) {
                self.firewall_ui.notice = None;
            }
        });
    }

    /// Rules that stopped working when their program was updated.
    fn outdated_banner(&mut self, ui: &mut Ui, firewall: &Firewall, admin: bool) {
        let outdated = self.loader.outdated.clone();
        if outdated.is_empty() {
            return;
        }
        let mut names: Vec<String> = outdated
            .iter()
            .map(|(_, program)| self.loader.program_name(program))
            .collect();
        names.sort();
        names.dedup();
        let count = outdated.len();
        let words = plural(
            count,
            "rule points to an old version of the program and has no effect|\
             rules point to an old version of the program and have no effect",
        );
        let text = tf!(
            "{count} {words}: {}. Argus will move them to the new version and keep up with updates from now on.",
            names.join(", "),
            count,
            words
        );
        let can = admin && self.controller.config().is_some() && !self.loader.is_busy();
        let mut update = false;
        theme::notice(ui, AMBER, |ui| {
            theme::row(
                ui,
                |ui| {
                    ui.label(text);
                },
                |ui| {
                    let button = ui.add_enabled(can, theme::primary(t!("Update the rules")));
                    update = button.clicked();
                },
            );
        });
        if update {
            let rules = outdated.iter().map(|(index, _)| &firewall.rules[*index]);
            let programs: Vec<_> = rules.filter_map(|rule| rule.program.clone()).collect();
            self.follow_programs(&programs, true);
        }
    }

    /// Starts or stops keeping the rules of these programs up to date.
    fn follow_programs(&mut self, programs: &[PathBuf], on: bool) {
        let Some(config) = self.controller.config().cloned() else {
            return;
        };
        let mut apps = config.firewall.clone();
        for program in programs {
            apps = if on {
                with_program(apps, program, &self.loader.program_name(program))
            } else {
                without_program(apps, program)
            };
        }
        if apps == config.firewall {
            // Following already, but it did not work. Try once more.
            self.loader.follow(apps);
        } else {
            self.commit(Config {
                firewall: apps,
                ..config
            });
        }
    }

    fn follows(&self, rule: &Rule) -> bool {
        let apps = self.controller.config().map(|config| &config.firewall[..]);
        let is_versioned = |path: &PathBuf| Home::of(path).is_some();
        is_followed(rule, apps.unwrap_or_default())
            && rule.program.as_ref().is_some_and(is_versioned)
    }

    fn list(&mut self, ui: &mut Ui, firewall: &Arc<Firewall>, actions: &mut Vec<Action>) -> Nav {
        let admin = self.controller.is_administrator();
        let mut navigation = Nav::Stay;
        theme::row(
            ui,
            |ui| {
                ui.label(theme::title(t!("Windows Firewall")));
                ui.label(theme::muted(t!(
                    "Which programs Windows lets online, and by which rule."
                )));
            },
            |ui| {
                let reading = self.loader.is_busy();
                if ui
                    .add_enabled(!reading, theme::quiet(t!("Refresh")))
                    .clicked()
                {
                    self.loader.load_firewall();
                }
                let create = ui.add_enabled(admin, theme::primary(t!("Create a rule")));
                if create.clicked() {
                    navigation = Nav::Go(Page::Editor(Box::default()));
                }
            },
        );
        ui.add_space(4.0);
        self.read_only_banner(ui, admin, actions);
        self.notice_banner(ui);
        self.outdated_banner(ui, firewall, admin);
        CollapsingHeader::new(
            RichText::new(t!("What this page is, and where the rules come from"))
                .color(theme::ACCENT),
        )
        .id_salt("about")
        .default_open(true)
        .show(ui, |ui| {
            theme::card(ui, |ui| {
                for paragraph in about_the_page() {
                    ui.label(paragraph);
                    ui.add_space(2.0);
                }
            });
        });
        theme::card(ui, |ui| defaults(ui, firewall));
        CollapsingHeader::new(RichText::new(t!("How it works")).color(theme::ACCENT))
            .id_salt("how")
            .show(ui, |ui| {
                theme::card(ui, |ui| {
                    for paragraph in how_it_works(&firewall.profiles) {
                        ui.label(paragraph);
                        ui.add_space(2.0);
                    }
                });
            });
        ui.add_space(2.0);

        let width = ui.available_width() - 24.0;
        let hint = t!("Find by program, name, port or address");
        theme::search(ui, &mut self.firewall_search, hint, width);
        let wanted = self.firewall_search.trim().to_lowercase();
        let names = Names::new(self);
        let in_search: Vec<bool> = firewall
            .rules
            .iter()
            .map(|rule| matches(rule, &wanted, &names))
            .collect();
        ui.horizontal_wrapped(|ui| {
            for (filter, name) in Filter::ALL {
                let name = lang::text(name);
                let count = firewall
                    .rules
                    .iter()
                    .zip(&in_search)
                    .filter(|(rule, found)| **found && filter.includes(rule))
                    .count();
                let selected = self.firewall_filter == filter;
                let color = if selected { TEXT } else { MUTED };
                let fill = if selected {
                    theme::STRONG_LINE
                } else {
                    theme::PANEL
                };
                let button = Button::new(RichText::new(format!("{name}  {count}")).color(color))
                    .fill(fill)
                    .stroke(Stroke::new(1.0, theme::LINE))
                    .corner_radius(20);
                if ui.add(button).clicked() {
                    self.firewall_filter = filter;
                }
            }
        });
        ui.add_space(2.0);

        let filter = self.firewall_filter;
        let rules = &firewall.rules;
        let included: Vec<bool> = in_search
            .iter()
            .zip(rules)
            .map(|(found, rule)| *found && filter.includes(rule))
            .collect();
        let groups = group_rules(rules, |number, _| included[number], |path| names.name(path));
        if groups.is_empty() {
            ui.label(RichText::new(t!("There are no such rules.")).color(MUTED));
        }
        // A search shows what it found, not only the names of the programs.
        let searching = !wanted.is_empty();
        let mut lines = Vec::new();
        for (number, group) in groups.iter().enumerate() {
            lines.push(Line::Group(number));
            if searching || self.firewall_ui.expanded.contains(&group.key) {
                lines.extend(group.rules.iter().map(|rule| Line::Rule(*rule)));
            }
        }

        let mut same_name: HashMap<&str, usize> = HashMap::new();
        for group in &groups {
            *same_name.entry(&group.name).or_default() += 1;
        }
        let mut toggled = None;
        let mut opened = None;
        ui.spacing_mut().item_spacing.y = 0.0;
        ScrollArea::vertical()
            .id_salt("rules")
            .auto_shrink(false)
            .show_rows(ui, ROW, lines.len(), |ui, visible| {
                for line in &lines[visible] {
                    match line {
                        Line::Group(number) => {
                            let group = &groups[*number];
                            let open = searching || self.firewall_ui.expanded.contains(&group.key);
                            let twin = same_name[group.name.as_str()] > 1;
                            if self.group_row(ui, firewall, group, open, twin, &names) {
                                toggled = Some(group.key.clone());
                            }
                        }
                        Line::Rule(number) => {
                            let rule = &rules[*number];
                            if self.rule_row(ui, rule, &names) {
                                opened = Some(rule.clone());
                            }
                        }
                    }
                }
            });
        if let Some(key) = toggled
            && !self.firewall_ui.expanded.remove(&key)
        {
            self.firewall_ui.expanded.insert(key);
        }
        if let Some(rule) = opened {
            navigation = Nav::Go(Page::Rule(Box::new(rule)));
        }
        navigation
    }

    /// The row of a program or another kind of group. Whether it was clicked.
    fn group_row(
        &mut self,
        ui: &mut Ui,
        firewall: &Firewall,
        group: &Group,
        open: bool,
        twin: bool,
        names: &Names,
    ) -> bool {
        let (rect, response) =
            ui.allocate_exact_size(vec2(ui.available_width(), ROW), Sense::click());
        paint_row_background(ui, rect, response.hovered());
        let painter = ui.painter();
        let middle = rect.left_center() + vec2(14.0, 0.0);
        let points = if open {
            [vec2(-5.0, -3.0), vec2(5.0, -3.0), vec2(0.0, 4.0)]
        } else {
            [vec2(-3.0, -5.0), vec2(4.0, 0.0), vec2(-3.0, 5.0)]
        };
        let points = points.iter().map(|p| middle + *p).collect();
        painter.add(Shape::convex_polygon(points, MUTED, Stroke::NONE));

        let icon = Rect::from_center_size(rect.left_center() + vec2(48.0, 0.0), vec2(32.0, 32.0));
        let (source, count) = match &group.program {
            Some(path) => (names.icon(path), group.rules.len()),
            None => (String::new(), group.rules.len()),
        };
        if !source.is_empty() {
            self.loader.load_icon(&source);
        }
        self.pictures.paint_icon(ui, icon, &source, &group.name);

        let left = icon.right() + 12.0;
        let right = rect.right() - 12.0;
        let text = format!("{count} {}", plural(count, "rule|rules"));
        let painter = ui.painter();
        let font = FontId::proportional(13.0);
        let label = painter.text(
            pos2(right, rect.center().y),
            Align2::RIGHT_CENTER,
            text,
            font,
            MUTED,
        );
        let is_outdated = |index: &usize| self.loader.outdated.iter().any(|(old, _)| old == index);
        let outdated = group.rules.iter().any(is_outdated);
        let program = group
            .program
            .as_deref()
            .filter(|_| !outdated && !group.missing);
        let preset = program.and_then(|program| firewall.preset_of(program));
        let mut end = label.left() - 14.0;
        if group
            .rules
            .iter()
            .any(|i| self.follows(&firewall.rules[*i]))
        {
            end = pill(
                ui,
                pos2(end, rect.center().y),
                t!("Path follows updates"),
                MUTED,
            ) - 8.0;
        }
        if let Some(tag) = preset.and_then(Preset::tag) {
            end = pill(ui, pos2(end, rect.center().y), tag, GREEN) - 8.0;
        }
        let line = |top: f32| {
            Rect::from_min_max(
                pos2(left, rect.center().y + top),
                pos2(end - 4.0, rect.center().y + top + 20.0),
            )
        };
        theme::cell(ui, line(-21.0), &group.name, theme::semibold(14.5), TEXT);
        let (state, color) = match group.kind {
            Kind::Program if outdated => (
                t!("The program was updated, the rules point to the old version").to_owned(),
                AMBER,
            ),
            Kind::Program if let Some((text, color)) = preset.and_then(held_back) => {
                (text.to_owned(), color)
            }
            Kind::Program => {
                let path = group.program.as_deref().unwrap_or(Path::new(""));
                let verdict = firewall.outbound(path, None);
                let tunnel = self.firewall_ui.tunnel;
                // VPN clients let every program out, but only from the tunnel.
                let by_tunnel = matches!(verdict, Outbound::NoRule | Outbound::Limited)
                    && tunnel.is_some()
                    && firewall.outbound(path, tunnel) == Outbound::Allowed;
                verdict_of(verdict, by_tunnel, group.missing)
            }
            other => (other.hint().to_owned(), MUTED),
        };
        theme::cell(ui, line(0.0), &state, FontId::proportional(12.5), color);
        if twin && let Some(folder) = group.program.as_deref().and_then(Path::parent) {
            // Two programs of one name: the folder tells them apart.
            let text = folder.display().to_string();
            let font = FontId::proportional(12.5);
            let shown = ui.painter().layout_no_wrap(state.clone(), font, color);
            let offset = shown.size().x + 14.0;
            let mut place = line(0.0);
            place.min.x += offset;
            theme::cell(ui, place, &text, FontId::proportional(12.0), MUTED);
        }
        response
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .clicked()
    }

    /// The sentence of a rule. Whether it was clicked.
    fn rule_row(&mut self, ui: &mut Ui, rule: &Rule, names: &Names) -> bool {
        let (rect, response) =
            ui.allocate_exact_size(vec2(ui.available_width(), ROW), Sense::click());
        paint_row_background(ui, rect, response.hovered());
        let text = describe(rule, names);
        let color = if rule.enabled { TEXT } else { MUTED };
        let mark = if !rule.enabled {
            MUTED
        } else if rule.allow {
            GREEN
        } else {
            RED
        };
        let painter = ui.painter();
        painter.circle_filled(rect.left_center() + vec2(58.0, 0.0), 4.0, mark);
        let right = rect.right() - 28.0;
        painter.text(
            pos2(rect.right() - 12.0, rect.center().y),
            Align2::CENTER_CENTER,
            "›",
            FontId::proportional(20.0),
            MUTED,
        );
        let mut end = right;
        if self.follows(rule) {
            end = pill(
                ui,
                pos2(end, rect.center().y),
                t!("Path follows updates"),
                MUTED,
            ) - 8.0;
        }
        if rule.enabled && is_tunnel_guard(rule) {
            end = pill(ui, pos2(end, rect.center().y), t!("Tunnel only"), GREEN) - 8.0;
        }
        let left = rect.left() + 74.0;
        let mut job = egui::text::LayoutJob::simple(
            text.clone(),
            FontId::proportional(13.5),
            color,
            (end - 6.0 - left).max(80.0),
        );
        job.wrap.max_rows = 2;
        let galley = ui.painter().layout_job(job);
        let top = rect.center().y - galley.size().y / 2.0;
        ui.painter().galley(pos2(left, top), galley, color);
        response
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .on_hover_text(text)
            .clicked()
    }
}

/// A short label in a frame that ends at `right`. Returns where it starts.
/// What the page is, for whoever opens it for the first time.
fn about_the_page() -> [&'static str; 3] {
    [
        t!(
            "These are the rules of Windows Firewall, the protection built into Windows. It decides which programs may use the network at all."
        ),
        t!(
            "Most rules were here before Argus: Windows, your tunnel client and other programs make them when they are installed, and Windows makes one when it asks whether to let a program on the network. Argus leaves them as they are. Open a rule to see what it does and who most likely made it."
        ),
        t!(
            "Why it matters for Argus: Argus protects apps while it runs, and its own filters are not shown here. A rule “Only through the tunnel” is a second lock that Windows keeps by itself: the app cannot go past the tunnel even while Argus is closed, is being updated, or has not started yet after the computer is switched on."
        ),
    ]
}

fn pill(ui: &Ui, right: egui::Pos2, text: &str, color: Color32) -> f32 {
    let painter = ui.painter();
    let galley = painter.layout_no_wrap(text.to_owned(), FontId::proportional(12.0), color);
    let size = galley.size() + vec2(18.0, 8.0);
    let rect = Rect::from_min_size(right - vec2(size.x, size.y / 2.0), size);
    let line = Stroke::new(1.0, color.gamma_multiply(0.45));
    let fill = color.gamma_multiply(0.08);
    painter.rect(rect, 12, fill, line, egui::StrokeKind::Inside);
    painter.galley(rect.min + vec2(9.0, 4.0), galley, color);
    rect.left()
}

/// What a set of rules leaves to a program.
fn held_back(preset: Preset) -> Option<(&'static str, Color32)> {
    Some(match preset {
        Preset::TunnelOnly => (t!("Goes online only through the tunnel"), GREEN),
        Preset::WebOnly => (t!("Only opens websites"), GREEN),
        Preset::LocalOnly => (t!("Only reaches the local network"), GREEN),
        Preset::FullBlock => (t!("Network blocked"), RED),
        Preset::Custom => return None,
    })
}

/// The sentence of a rule.
fn describe(rule: &Rule, names: &Names) -> String {
    let program = rule.program.as_deref().map(|path| names.name(path));
    sentence(rule, program.as_deref().unwrap_or_default())
}

fn paint_row_background(ui: &Ui, rect: Rect, hovered: bool) {
    if hovered {
        ui.painter().rect_filled(rect, 12, theme::PANEL);
    }
    let line = Stroke::new(1.0, theme::LINE);
    ui.painter().hline(rect.x_range(), rect.bottom(), line);
}

/// The verdict for a program, and its color.
fn verdict_of(verdict: Outbound, by_tunnel: bool, missing: bool) -> (String, Color32) {
    let color = match verdict {
        _ if by_tunnel => GREEN,
        Outbound::Allowed => GREEN,
        Outbound::Limited | Outbound::NoRule => AMBER,
        Outbound::Blocked => RED,
    };
    let text = if by_tunnel {
        t!("Goes online only through the tunnel")
    } else {
        verdict_text(verdict)
    };
    let mut text = text.to_owned();
    if missing {
        text.push_str(t!(". Program missing on disk"));
    }
    (text, color)
}

fn matches(rule: &Rule, wanted: &str, names: &Names) -> bool {
    if wanted.is_empty() {
        return true;
    }
    let program = rule.program.as_ref().map(|path| {
        let path = path.display().to_string();
        let name = names.name(Path::new(&path));
        format!("{path} {name}")
    });
    let found = [
        &rule.name,
        &rule.local_ports,
        &rule.remote_ports,
        &rule.remote_addresses,
        &rule.description,
    ]
    .into_iter()
    .chain(&program)
    .any(|text| text.to_lowercase().contains(wanted));
    // What the sentence says can be searched, too: "ssh", "private", "service".
    found || describe(rule, names).to_lowercase().contains(wanted)
}

/// What happens to connections that no rule mentions, in one line.
fn defaults(ui: &mut Ui, firewall: &Firewall) {
    let active: Vec<&Profile> = firewall.profiles.iter().filter(|p| p.active).collect();
    let names = active
        .iter()
        .map(|profile| profile_title(profile.bit))
        .collect::<Vec<_>>()
        .join(", ");
    let enabled = active.iter().all(|profile| profile.enabled);
    let allowed = |inbound: bool| {
        active.iter().all(|p| {
            !p.enabled
                || if inbound {
                    p.inbound_allowed
                } else {
                    p.outbound_allowed
                }
        })
    };
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        let (state, color) = if enabled {
            (t!("on"), GREEN)
        } else {
            (t!("off"), RED)
        };
        ui.label(theme::muted(t!("Now")));
        ui.label(RichText::new(format!("{state}, {names}")).color(color));
        for (title, inbound) in [
            (t!("Outgoing without a rule"), false),
            (t!("Incoming without a rule"), true),
        ] {
            ui.add_space(14.0);
            ui.label(theme::muted(title));
            let (text, color) = if allowed(inbound) {
                (t!("allowed"), TEXT)
            } else {
                (t!("blocked"), AMBER)
            };
            ui.label(RichText::new(text).color(color));
        }
    });
}
