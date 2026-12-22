//! The firewall as people see it: programs, and what each of them may do. The rules
//! themselves are one click away, for those who want them.

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use eframe::egui::{
    self, Align2, CollapsingHeader, FontId, Rect, RichText, ScrollArea, Sense, Stroke, Ui, pos2,
    vec2,
};

use super::editor::list_ops;
use super::{Form, Names, Nav, Page, Pending, paint_row_background, status_line};
use crate::config::same_image;
use crate::gui::firewall::{
    Access, Allowance, Defaults, Direction, Firewall, Kind, Op, Restoring, Rule, Verdict, access,
    argus_rules, fixed_blocks, group_rules, is_windows_own, lifted, origin, plan_allowance,
    program_name, rules_of, takes_connections, undo, verdict,
};
use crate::gui::related::{Part, Related};
use crate::gui::theme::{self, AMBER, GREEN, MUTED, RED, TEXT};
use crate::gui::views::{file_name, pick_program};
use crate::gui::{Action, Dashboard};
use crate::lang::plural;

/// Which programs the list shows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Section {
    /// The apps that Argus protects.
    #[default]
    Mine,
    /// Programs that cannot go online.
    Offline,
    All,
}

/// One program of the list.
#[derive(Clone)]
pub struct Entry {
    path: PathBuf,
    name: String,
    icon: String,
    verdict: Verdict,
    inbound: bool,
    protected: bool,
}

/// The programs as they were worked out last, and from what.
pub struct Entries {
    firewall: usize,
    tunnel: Option<IpAddr>,
    apps: Vec<PathBuf>,
    list: Vec<Entry>,
}

/// The page of one program.
pub struct ProgramPage {
    pub path: PathBuf,
    pub name: String,
    /// What the person has chosen, if anything yet.
    pub choice: Option<Allowance>,
    pub inbound: Option<bool>,
    /// "Set up by hand" is chosen, with its settings.
    manual: Option<Box<Form>>,
    /// The other programs of the app, and which of them get the same. `None` until
    /// they are found.
    parts: Option<Vec<(Related, bool)>>,
    show_parts: bool,
}

impl ProgramPage {
    pub fn new(path: PathBuf, name: String, choice: Option<Allowance>) -> Self {
        Self {
            path,
            name,
            choice,
            inbound: None,
            manual: None,
            parts: None,
            show_parts: false,
        }
    }
}

/// What the list of installed programs gave.
enum Picked {
    Nothing,
    Back,
    Chosen(PathBuf, String),
}

/// Something about the protected apps that needs a decision.
struct Problem {
    path: PathBuf,
    name: String,
    kind: Lack,
    choice: Allowance,
}

/// What a protected app lacks in Windows Firewall.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lack {
    /// It cannot go online at all.
    Network,
    /// Only Argus holds it.
    Lock,
    /// Without Argus, only the rules of the tunnel client hold it.
    OwnRule,
}

impl Lack {
    const ALL: [Self; 3] = [Self::Network, Self::Lock, Self::OwnRule];

    fn of(verdict: Verdict) -> Option<Self> {
        if verdict.is_offline() {
            Some(Self::Network)
        } else if verdict == Verdict::ByTunnelClient {
            Some(Self::OwnRule)
        } else {
            (!verdict.is_locked()).then_some(Self::Lock)
        }
    }

    /// What comes before the names of the apps.
    fn title(self) -> &'static str {
        match self {
            Self::Network => t!("Windows does not let them online:"),
            Self::Lock => t!("Protected only while Argus runs:"),
            Self::OwnRule => t!("No firewall rule of their own:"),
        }
    }

    fn explanation(self) -> &'static str {
        match self {
            Self::Network => t!(
                "A rule of Windows Firewall blocks it, so it cannot work even through the tunnel."
            ),
            Self::Lock => t!(
                "Protected only while Argus runs. Without it, for example while it updates, the app would go online directly."
            ),
            Self::OwnRule => t!(
                "It has no rule of its own yet. Without Argus, only the rules of the tunnel client hold it: if the client removes them, the app goes online directly."
            ),
        }
    }

    /// The second dot in the list, next to what is fine at the moment.
    fn note(self) -> Option<&'static str> {
        match self {
            Self::Network => None,
            Self::Lock => Some(t!("Not fully protected: only while Argus runs")),
            Self::OwnRule => Some(t!("Not fully protected: no rule of its own")),
        }
    }
}

const ROW: f32 = 60.0;

fn color_of(verdict: Verdict) -> egui::Color32 {
    match verdict {
        Verdict::Online => TEXT,
        Verdict::TunnelLock | Verdict::ByTunnelClient | Verdict::Local | Verdict::Web => GREEN,
        Verdict::Blocked => RED,
        Verdict::NoPermission => AMBER,
        Verdict::Limited => MUTED,
    }
}

impl Dashboard {
    /// The programs, from the rules and from the apps of Argus, worked out again only
    /// when one of them changes.
    fn entries(&mut self, firewall: &Arc<Firewall>, names: &Names) -> Vec<Entry> {
        let config = self.controller.config().cloned();
        let apps: Vec<_> = config
            .iter()
            .flat_map(|config| &config.apps)
            .filter(|app| !app.console.as_ref().is_some_and(|c| c.runtime.is_some()))
            .cloned()
            .collect();
        let paths: Vec<PathBuf> = apps.iter().map(|app| app.path.clone()).collect();
        let tunnel = self.firewall_ui.tunnel;
        let key = Arc::as_ptr(firewall) as usize;
        if let Some(cached) = &self.firewall_ui.entries
            && cached.firewall == key
            && cached.tunnel == tunnel
            && cached.apps == paths
        {
            return cached.list.clone();
        }
        let mut list = Vec::new();
        let mut seen = HashSet::new();
        for app in &apps {
            seen.insert(app.path.to_string_lossy().to_lowercase());
            list.push(Entry {
                path: app.path.clone(),
                name: app.name.clone(),
                icon: self.icon_of(app),
                verdict: verdict(firewall, &app.path, tunnel),
                inbound: takes_connections(firewall, &app.path),
                protected: true,
            });
        }
        let keep = |_: usize, rule: &Rule| !is_windows_own(rule);
        for group in group_rules(&firewall.rules, keep, |path| names.name(path)) {
            let Some(path) = group.program.filter(|_| group.kind == Kind::Program) else {
                continue;
            };
            if group.missing || !seen.insert(path.to_string_lossy().to_lowercase()) {
                continue;
            }
            list.push(Entry {
                icon: names.icon(&path),
                verdict: verdict(firewall, &path, tunnel),
                inbound: takes_connections(firewall, &path),
                name: group.name,
                path,
                protected: false,
            });
        }
        list.sort_by_cached_key(|entry| entry.name.to_lowercase());
        self.firewall_ui.entries = Some(Entries {
            firewall: key,
            tunnel,
            apps: paths,
            list: list.clone(),
        });
        list
    }

    pub(super) fn simple_list(
        &mut self,
        ui: &mut Ui,
        firewall: &Arc<Firewall>,
        actions: &mut Vec<Action>,
    ) -> Nav {
        let admin = self.controller.is_administrator();
        let mut navigation = Nav::Stay;
        self.firewall_ui.here = None;
        let restoring = self.loader.originals.restore(&firewall.rules, None);
        theme::row(
            ui,
            |ui| {
                ui.label(theme::title(t!("Windows Firewall")));
                ui.label(theme::muted(t!(
                    "Which programs Windows lets online, and how."
                )));
                ui.add_space(2.0);
                status_line(ui, firewall);
            },
            |ui| {
                let block = ui.add_enabled(admin, theme::primary(t!("Block a program's internet")));
                if block.clicked() {
                    navigation = Nav::Go(Page::Pick(String::new()));
                }
                self.restore_button(ui, &restoring, admin, t!("Restore as before Argus"));
            },
        );
        ui.add_space(4.0);
        self.read_only_banner(ui, admin, actions);
        self.notice_banner(ui);
        if self.restore_question(ui, &restoring, None, true) {
            let message = t!("The rules are as they were before Argus.").to_owned();
            self.write_with_undo(restoring.ops, message, Page::List);
        }
        self.outdated_banner(ui, firewall, admin);

        let names = Names::new(self);
        let entries = self.entries(firewall, &names);
        let problems = self.problems(firewall, &entries);
        if let Some(page) = attention(ui, &problems, admin) {
            navigation = Nav::Go(Page::Program(Box::new(page)));
        }

        let count = |section: Section| entries.iter().filter(|e| in_section(e, section)).count();
        let options = [
            (Section::Mine, tf!("My apps {}", count(Section::Mine))),
            (
                Section::Offline,
                tf!("Without internet {}", count(Section::Offline)),
            ),
            (Section::All, tf!("All programs {}", count(Section::All))),
        ];
        let options: Vec<(Section, &str)> = options.iter().map(|(s, t)| (*s, t.as_str())).collect();
        ui.horizontal(|ui| {
            theme::segments(ui, &options, &mut self.firewall_ui.section);
            ui.add_space(8.0);
            let width = ui.available_width() - 24.0;
            theme::search(ui, &mut self.firewall_search, t!("Find a program"), width);
        });
        ui.add_space(4.0);

        let wanted = self.firewall_search.trim().to_lowercase();
        let shown: Vec<&Entry> = entries
            .iter()
            .filter(|entry| {
                if wanted.is_empty() {
                    in_section(entry, self.firewall_ui.section)
                } else {
                    entry.name.to_lowercase().contains(&wanted)
                        || entry
                            .path
                            .to_string_lossy()
                            .to_lowercase()
                            .contains(&wanted)
                }
            })
            .collect();
        if shown.is_empty() {
            let text = match self.firewall_ui.section {
                _ if !wanted.is_empty() => {
                    t!("No such program. Programs without rules are not listed.")
                }
                Section::Mine => t!("Argus protects no app yet. Add one on the page “Apps”."),
                Section::Offline => t!("Every program may go online."),
                Section::All => t!("There are no such rules."),
            };
            ui.label(RichText::new(text).color(MUTED));
        }
        let footer = 40.0;
        let height = (ui.available_height() - footer).max(ROW);
        let mut opened = None;
        ui.spacing_mut().item_spacing.y = 0.0;
        ScrollArea::vertical()
            .id_salt("programs")
            .auto_shrink(false)
            .max_height(height)
            .show_rows(ui, ROW, shown.len(), |ui, visible| {
                for entry in &shown[visible] {
                    if self.program_row(ui, entry) {
                        opened = Some((*entry).clone());
                    }
                }
            });
        if let Some(entry) = opened {
            let page = ProgramPage::new(entry.path, entry.name, None);
            navigation = Nav::Go(Page::Program(Box::new(page)));
        }
        ui.spacing_mut().item_spacing.y = 6.0;
        if self.hidden_footer(ui, firewall, admin) {
            self.firewall_ui.expert = true;
        }
        navigation
    }

    /// What is wrong with the protected apps, as far as Windows is concerned.
    fn problems(&self, firewall: &Firewall, entries: &[Entry]) -> Vec<Problem> {
        let firewall_on = firewall
            .profiles
            .iter()
            .filter(|p| p.active)
            .all(|p| p.enabled);
        let physical = self.firewall_ui.tunnel_looks_physical;
        let mut problems = Vec::new();
        for entry in entries.iter().filter(|entry| entry.protected) {
            let Some(kind) = Lack::of(entry.verdict) else {
                continue;
            };
            // Another rule would not help then.
            if kind != Lack::Network && (!firewall_on || physical) {
                continue;
            }
            problems.push(Problem {
                path: entry.path.clone(),
                name: entry.name.clone(),
                kind,
                choice: if physical {
                    Allowance::Free
                } else {
                    Allowance::Tunnel
                },
            });
        }
        problems
    }

    /// A program: its icon, name and what it may do. Whether it was clicked.
    fn program_row(&mut self, ui: &mut Ui, entry: &Entry) -> bool {
        let (rect, response) =
            ui.allocate_exact_size(vec2(ui.available_width(), ROW), Sense::click());
        paint_row_background(ui, rect, response.hovered());
        let icon = Rect::from_center_size(rect.left_center() + vec2(26.0, 0.0), vec2(36.0, 36.0));
        if !entry.icon.is_empty() {
            self.loader.load_icon(&entry.icon);
        }
        self.pictures.paint_icon(ui, icon, &entry.icon, &entry.name);
        let painter = ui.painter();
        let middle = rect.center().y;
        painter.text(
            pos2(rect.right() - 12.0, middle),
            Align2::CENTER_CENTER,
            "›",
            FontId::proportional(20.0),
            MUTED,
        );
        let mut end = rect.right() - 30.0;
        if entry.protected {
            end = super::pill(ui, pos2(end, middle), t!("Protected by Argus"), GREEN) - 10.0;
        }
        if entry.inbound {
            let text = t!("Takes connections");
            let shown = ui.painter().text(
                pos2(end, middle),
                Align2::RIGHT_CENTER,
                text,
                FontId::proportional(12.5),
                MUTED,
            );
            end = shown.left() - 12.0;
        }
        let left = icon.right() + 14.0;
        let line = |top: f32| {
            Rect::from_min_max(
                pos2(left, middle + top),
                pos2(end - 4.0, middle + top + 20.0),
            )
        };
        theme::cell(ui, line(-21.0), &entry.name, theme::semibold(14.5), TEXT);
        let color = color_of(entry.verdict);
        let place = line(0.0);
        ui.painter()
            .circle_filled(pos2(place.left() + 4.0, place.center().y), 3.5, color);
        let mut text = Rect::from_min_max(pos2(place.left() + 14.0, place.top()), place.max);
        let font = FontId::proportional(12.5);
        theme::cell(ui, text, entry.verdict.text(), font.clone(), color);
        let lack = Lack::of(entry.verdict).filter(|_| entry.protected);
        if let Some(note) = lack.and_then(Lack::note) {
            let width = ui
                .painter()
                .layout_no_wrap(entry.verdict.text().to_owned(), font.clone(), color)
                .size()
                .x;
            text.min.x += width + 18.0;
            let dot = pos2(text.left() + 4.0, text.center().y);
            ui.painter().circle_filled(dot, 3.5, AMBER);
            text.min.x += 14.0;
            theme::cell(ui, text, note, font, AMBER);
        }
        response
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .on_hover_text(entry.path.display().to_string())
            .clicked()
    }

    /// What the list leaves out, and the way to every rule. Whether that was asked for.
    fn hidden_footer(&mut self, ui: &mut Ui, firewall: &Firewall, admin: bool) -> bool {
        let of_windows = firewall.rules.iter().filter(|r| is_windows_own(r)).count();
        let gone: Vec<&Rule> = firewall
            .rules
            .iter()
            .filter(|rule| rule.missing && !is_windows_own(rule))
            .collect();
        let removable: Vec<Op> = gone
            .iter()
            .filter(|rule| access(rule) == Access::Full)
            .map(|rule| Op::Delete((*rule).clone()))
            .collect();
        let mut expert = false;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 14.0;
            ui.label(theme::muted(tf!(
                "Not shown: {} rules of Windows services and {} rules of programs that are gone",
                of_windows,
                gone.len()
            )));
            if !removable.is_empty() && admin && !self.loader.is_busy() {
                let asked = self.firewall_ui.confirm_cleanup;
                let label = if asked {
                    tf!("Remove {} rules? Click again", removable.len())
                } else {
                    t!("Remove the rules of programs that are gone").to_owned()
                };
                if theme::link(ui, &label).clicked() {
                    if asked {
                        self.firewall_ui.confirm_cleanup = false;
                        let message = tf!(
                            "{} rules of programs that are gone removed.",
                            removable.len()
                        );
                        self.write_with_undo(removable.clone(), message, Page::List);
                    } else {
                        self.firewall_ui.confirm_cleanup = true;
                    }
                }
            }
            expert = theme::link(ui, t!("All rules, for experts")).clicked();
        });
        expert
    }

    /// Offers to go back to the rules from before Argus, if there is a way back.
    fn restore_button(&mut self, ui: &mut Ui, restoring: &Restoring, admin: bool, text: &str) {
        if restoring.ops.is_empty() || self.firewall_ui.confirm_restore {
            return;
        }
        let can = admin && !self.loader.is_busy();
        let button = ui.add_enabled(can, theme::quiet(text)).on_hover_text(t!(
            "Removes the rules that Argus made and puts back those it changed."
        ));
        if button.clicked() {
            self.firewall_ui.confirm_restore = true;
        }
    }

    /// What going back would do, once it was asked for. `name` is the program whose
    /// rules it is about, if not all. It waits until all its programs are `found`.
    /// Whether it was confirmed.
    fn restore_question(
        &mut self,
        ui: &mut Ui,
        restoring: &Restoring,
        name: Option<&str>,
        found: bool,
    ) -> bool {
        if !self.firewall_ui.confirm_restore || restoring.ops.is_empty() {
            return false;
        }
        let apps = self.controller.config().map_or(&[][..], |c| &c.apps);
        let unlocks = restoring.ops.iter().any(|op| {
            let Op::Delete(rule) = op else {
                return false;
            };
            let program = rule.program.as_deref();
            program.is_some_and(|program| apps.iter().any(|a| same_image(&a.path, program)))
        });
        let names = Names::new(self);
        let busy = self.loader.is_busy();
        let (mut confirmed, mut cancelled) = (false, false);
        theme::notice(ui, AMBER, |ui| {
            let title = match name {
                Some(name) => tf!("Restore the rules of “{}” as they were before Argus?", name),
                None => t!("Restore all rules as they were before Argus?").to_owned(),
            };
            ui.label(RichText::new(title).color(AMBER).strong());
            if restoring.own > 0 {
                ui.label(tf!(
                    "Rules made by Argus that will be deleted: {}",
                    restoring.own
                ));
            }
            if restoring.others > 0 {
                ui.label(tf!(
                    "Rules changed by Argus that will be as before: {}",
                    restoring.others
                ));
            }
            if restoring.lost > 0 {
                ui.label(tf!(
                    "Rules that were changed again outside Argus and stay as they are: {}",
                    restoring.lost
                ));
            }
            if unlocks {
                ui.label(t!(
                    "Protected apps lose their second lock. While Argus runs, it protects them as before."
                ));
            }
            ui.label(theme::muted(t!(
                "What earlier versions of Argus changed in rules of other programs was not written down, so it stays as it is."
            )));
            CollapsingHeader::new(t!("Which rules exactly"))
                .id_salt("restored rules")
                .show(ui, |ui| {
                    ScrollArea::vertical()
                        .id_salt("restored rules list")
                        .max_height(180.0)
                        .show(ui, |ui| list_ops(ui, &restoring.ops, &names));
                });
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                let restore = theme::primary(t!("Restore"));
                confirmed = ui.add_enabled(found && !busy, restore).clicked();
                cancelled = ui.add(theme::quiet(t!("Cancel"))).clicked();
                if !found {
                    ui.label(theme::muted(t!(
                        "Looking for the other programs of this app…"
                    )));
                }
            });
        });
        if confirmed || cancelled {
            self.firewall_ui.confirm_restore = false;
        }
        confirmed
    }

    /// Writes changes that the notice afterwards offers to take back.
    pub(super) fn write_with_undo(&mut self, ops: Vec<Op>, message: String, next: Page) {
        self.firewall_ui.pending = Some(Pending {
            message,
            next,
            search: None,
            done: Some(ops.clone()),
        });
        self.loader.write_firewall(ops);
    }

    /// Takes back the last change.
    pub(super) fn take_back(&mut self) {
        let Some(done) = self.firewall_ui.done.take() else {
            return;
        };
        let Some(Ok(firewall)) = &self.loader.firewall else {
            return;
        };
        let Some(ops) = undo(&done, &firewall.rules) else {
            self.firewall_ui.notice = Some(Err(t!(
                "This change can no longer be taken back: its rules were changed meanwhile."
            )
            .into()));
            return;
        };
        let next = match self.firewall_ui.here.clone() {
            Some((path, name)) => Page::Program(Box::new(ProgramPage::new(path, name, None))),
            None => Page::List,
        };
        self.firewall_ui.pending = Some(Pending {
            message: t!("The change was taken back.").into(),
            next,
            search: None,
            done: None,
        });
        self.loader.write_firewall(ops);
    }

    /// The installed programs, the protected ones first.
    fn program_picker(&mut self, ui: &mut Ui, search: &mut String) -> Picked {
        let mut picked = Picked::Nothing;
        theme::row(
            ui,
            |ui| {
                ui.label(theme::heading(t!("Which program?"), 18.0));
            },
            |ui| {
                if ui.add(theme::quiet(t!("Back"))).clicked() {
                    picked = Picked::Back;
                }
                if ui.add(theme::quiet(t!("Choose a file…"))).clicked()
                    && let Some(path) = pick_program(t!("Choose a program"))
                {
                    let name = program_name(&path, None);
                    picked = Picked::Chosen(path, name);
                }
            },
        );
        let width = ui.available_width() - 24.0;
        theme::search(ui, search, t!("Find a program"), width);
        ui.add_space(4.0);
        let mut entries: Vec<(String, PathBuf, String, bool)> = Vec::new();
        let apps = self
            .controller
            .config()
            .map(|c| c.apps.clone())
            .unwrap_or_default();
        for app in &apps {
            let icon = self.icon_of(app);
            entries.push((app.name.clone(), app.path.clone(), icon, true));
        }
        let catalog = self.loader.catalog.as_ref().and_then(|c| c.as_ref().ok());
        for program in catalog.into_iter().flatten() {
            if !apps.iter().any(|app| same_image(&app.path, &program.path)) {
                entries.push((
                    program.name.clone(),
                    program.path.clone(),
                    program.icon.clone(),
                    false,
                ));
            }
        }
        let wanted = search.trim().to_lowercase();
        entries.retain(|(name, path, ..)| {
            name.to_lowercase().contains(&wanted)
                || file_name(path).to_lowercase().contains(&wanted)
        });
        if self.loader.catalog.is_none() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(t!("Reading the list of programs…"));
            });
        } else if entries.is_empty() {
            ui.label(
                RichText::new(t!(
                    "Nothing found. A program can also be given with “Choose a file…”."
                ))
                .color(MUTED),
            );
        }
        ui.spacing_mut().item_spacing.y = 2.0;
        ScrollArea::vertical()
            .id_salt("picker")
            .auto_shrink(false)
            .show_rows(ui, 52.0, entries.len(), |ui, visible| {
                for (name, path, icon, protected) in &entries[visible] {
                    let size = vec2(ui.available_width(), 50.0);
                    let response = crate::gui::views::entry(ui, size, false, name);
                    let rect = response.rect.shrink2(vec2(10.0, 7.0));
                    let picture = Rect::from_min_size(
                        pos2(rect.left(), rect.center().y - 17.0),
                        vec2(34.0, 34.0),
                    );
                    self.loader.load_icon(icon);
                    self.pictures.paint_icon(ui, picture, icon, name);
                    let left = picture.right() + 12.0;
                    let line = |top: f32| {
                        Rect::from_min_max(
                            pos2(left, rect.center().y + top),
                            pos2(rect.right(), rect.center().y + top + 20.0),
                        )
                    };
                    theme::cell(ui, line(-19.0), name, theme::semibold(14.0), TEXT);
                    let (text, color) = if *protected {
                        (t!("Protected by Argus").to_owned(), GREEN)
                    } else {
                        (file_name(path), MUTED)
                    };
                    theme::cell(ui, line(0.0), &text, FontId::proportional(12.5), color);
                    if response.on_hover_text(path.display().to_string()).clicked() {
                        picked = Picked::Chosen(path.clone(), name.clone());
                    }
                }
            });
        picked
    }

    pub(super) fn pick_page(&mut self, ui: &mut Ui, search: &mut String) -> Nav {
        match self.program_picker(ui, search) {
            Picked::Nothing => Nav::Stay,
            Picked::Back => Nav::Go(Page::List),
            Picked::Chosen(path, name) => {
                let page = ProgramPage::new(path, name, Some(Allowance::Blocked));
                Nav::Go(Page::Program(Box::new(page)))
            }
        }
    }

    /// The choices for the program picker of the editor.
    pub(super) fn picker_for_editor(
        &mut self,
        ui: &mut Ui,
        search: &mut String,
    ) -> Option<Option<(PathBuf, String)>> {
        match self.program_picker(ui, search) {
            Picked::Nothing => Some(None),
            Picked::Back => None,
            Picked::Chosen(path, name) => Some(Some((path, name))),
        }
    }

    pub(super) fn program_page(
        &mut self,
        ui: &mut Ui,
        firewall: &Arc<Firewall>,
        page: &mut ProgramPage,
        actions: &mut Vec<Action>,
    ) -> Nav {
        let admin = self.controller.is_administrator();
        let mut navigation = Nav::Stay;
        self.firewall_ui.here = Some((page.path.clone(), page.name.clone()));
        let program = page.path.clone();
        // Everything that a choice on this page may have changed.
        let parts = page.parts.iter().flatten().map(|(part, _)| &*part.path);
        let programs: Vec<&Path> = parts.chain([&*program]).collect();
        let originals = &self.loader.originals;
        let restoring = originals.restore(&firewall.rules, Some(&programs));
        let back = |ui: &mut Ui| {
            if ui
                .add(theme::quiet(format!("‹  {}", t!("Windows Firewall"))))
                .clicked()
            {
                navigation = Nav::Go(Page::List);
            }
        };
        theme::row(ui, back, |ui| {
            self.restore_button(ui, &restoring, admin, t!("Reset the rules"));
        });
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(vec2(52.0, 52.0), Sense::hover());
            let names = Names::new(self);
            let icon = names.icon(&program);
            self.loader.load_icon(&icon);
            self.pictures.paint_icon(ui, rect, &icon, &page.name);
            ui.add_space(8.0);
            ui.vertical(|ui| {
                ui.label(theme::heading(&page.name, 26.0));
                ui.label(
                    RichText::new(program.display().to_string())
                        .monospace()
                        .size(12.0)
                        .color(MUTED),
                );
            });
        });
        ui.add_space(6.0);
        self.read_only_banner(ui, admin, actions);
        self.notice_banner(ui);
        let found = page.parts.is_some();
        if self.restore_question(ui, &restoring, Some(&page.name), found) {
            let message = tf!(
                "The rules of “{}” are as they were before Argus.",
                page.name
            );
            let next = ProgramPage::new(program.clone(), page.name.clone(), None);
            self.write_with_undo(restoring.ops, message, Page::Program(Box::new(next)));
        }
        ScrollArea::vertical()
            .id_salt(("program page", &program))
            .auto_shrink(false)
            .show(ui, |ui| {
                // Leaves room for the scroll bar.
                ui.set_width(ui.available_width() - 12.0);
                if let Some(next) = self.program_body(ui, firewall, page) {
                    navigation = Nav::Go(next);
                }
                ui.add_space(12.0);
            });
        navigation
    }

    fn program_body(
        &mut self,
        ui: &mut Ui,
        firewall: &Arc<Firewall>,
        page: &mut ProgramPage,
    ) -> Option<Page> {
        let admin = self.controller.is_administrator();
        let mut navigation = None;
        let program = page.path.clone();
        let protected = self.controller.config().is_some_and(|config| {
            config
                .apps
                .iter()
                .any(|app| same_image(&app.path, &program))
        });
        let tunnel = self.firewall_ui.tunnel;
        let now = verdict(firewall, &program, tunnel);
        let color = color_of(now);
        theme::notice(ui, if color == TEXT { MUTED } else { color }, |ui| {
            ui.label(RichText::new(now.text()).color(color).strong().size(16.0));
            for line in explain(firewall, &program, now, protected) {
                ui.label(line);
            }
        });

        ui.add_space(6.0);
        ui.label(theme::heading(t!("What to allow the program"), 16.0));
        ui.add_space(2.0);
        let physical = self.firewall_ui.tunnel_looks_physical;
        let hints = self.hints(firewall);
        // Without the network these could not keep the tunnel or check the exit.
        let needed = if hints.is_vpn(&program) {
            Some(t!(
                "This is your tunnel client: without the network it cannot keep the tunnel. Only “No limits” is offered for it."
            ))
        } else if hints.is_own(&program) {
            Some(t!(
                "This is Argus itself: it needs the network to find out your exit. Only “No limits” is offered for it."
            ))
        } else {
            None
        };
        let current = now.allowance();
        let chosen = if page.manual.is_some() {
            None
        } else {
            page.choice.or(current)
        };
        let gap = 10.0;
        let width = (ui.available_width() - gap) / 2.0;
        for pair in Allowance::ALL.chunks(2) {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                for allowance in pair {
                    let disabled = (*allowance == Allowance::Tunnel && physical)
                        || (needed.is_some() && *allowance != Allowance::Free);
                    let note = (*allowance == Allowance::Tunnel && protected && !physical)
                        .then(|| t!("Advised for apps that Argus protects"));
                    let selected = chosen == Some(*allowance);
                    let (title, hint) = (allowance.title(), allowance.hint());
                    if choice_card(ui, title, hint, selected, disabled, note, width) {
                        page.choice = Some(*allowance);
                        page.manual = None;
                    }
                }
            });
            ui.add_space(gap - 4.0);
        }
        let by_hand = page.manual.is_some();
        let note = (now == Verdict::Limited).then(|| t!("The program has such rules now"));
        let full = ui.available_width();
        if choice_card(
            ui,
            t!("Set up by hand"),
            t!("Ports, addresses, networks and incoming connections. For experts"),
            by_hand,
            false,
            note,
            full,
        ) && !by_hand
        {
            let form = Form::manual(program.clone(), page.name.clone(), &firewall.rules);
            page.manual = Some(Box::new(form));
        }
        ui.add_space(gap - 4.0);
        if let Some(needed) = needed {
            ui.label(RichText::new(needed).color(AMBER));
        } else if physical && !by_hand {
            ui.label(theme::muted(t!(
                "Windows sees the adapter of your tunnel as an ordinary network card, so a firewall rule cannot tell the tunnel apart. Here only Argus protects the app."
            )));
        }

        self.take_parts(page, &firewall.rules);
        let others: Vec<Related> = page
            .parts
            .iter()
            .flatten()
            .filter(|(_, on)| *on)
            .map(|(part, _)| part.clone())
            .collect();

        if let Some(form) = &mut page.manual {
            form.set_parts(others);
            if let Some(parts) = &mut page.parts {
                self.parts_card(ui, firewall, parts, &mut page.show_parts);
            }
            let next = ProgramPage::new(program.clone(), page.name.clone(), None);
            self.manual_setup(ui, firewall, form, Page::Program(Box::new(next)));
        } else {
            let choice = page.choice.or(current);
            let inbound_now = takes_connections(firewall, &program);
            let mut inbound = page.inbound.unwrap_or(inbound_now);
            if choice == Some(Allowance::Free) {
                let title = t!("Other devices may connect to the program");
                let hint = t!(
                    "Needed for games over the network, remote access and shared folders. Better off for everything else"
                );
                theme::card(ui, |ui| {
                    if theme::switch_row(ui, title, hint, &mut inbound) {
                        page.inbound = Some(inbound);
                    }
                });
            } else if choice.is_some() {
                ui.label(theme::muted(t!(
                    "With this choice, other devices cannot connect to the program either."
                )));
            }

            // "No limits" adds no way past the tunnel that the client keeps closed.
            let client_holds = now == Verdict::ByTunnelClient && choice == Some(Allowance::Free);
            if client_holds {
                ui.label(RichText::new(t!(
                    "The tunnel client still lets it out only through the tunnel: Argus does not open a way past it."
                )).color(AMBER));
            }
            let lifts = page
                .choice
                .and_then(|choice| lifted(&firewall.rules, &program, choice).next());
            if let Some(rule) = lifts {
                let text = if now.is_offline() {
                    t!("The block that keeps the program offline now will be switched off. Taking the change back switches it on again.").to_owned()
                } else {
                    tf!(
                        "The rule “{}”, made outside Argus, will be switched off. Taking the change back switches it on again.",
                        rule.name
                    )
                };
                ui.label(RichText::new(text).color(AMBER));
            }
            if choice.is_some_and(|c| c != Allowance::Blocked)
                && fixed_blocks(&firewall.rules, &program).next().is_some()
            {
                ui.label(RichText::new(t!(
                    "A block set by a group policy or an administrator cannot be lifted here: the program stays offline."
                )).color(AMBER));
            }
            if let Some(parts) = &mut page.parts {
                self.parts_card(ui, firewall, parts, &mut page.show_parts);
            }

            let defaults = Defaults::of(firewall);
            let plan = |choice: Allowance| -> Result<Vec<Op>, String> {
                let mut ops = plan_allowance(
                    &firewall.rules,
                    &program,
                    &page.name,
                    choice,
                    inbound,
                    defaults,
                )?;
                for part in &others {
                    let name = format!("{} · {}", page.name, file_name(&part.path));
                    let rules = &firewall.rules;
                    ops.extend(plan_allowance(
                        rules, &part.path, &name, choice, inbound, defaults,
                    )?);
                }
                Ok(ops)
            };
            let ops = match choice {
                // Nothing was chosen yet: the page only shows how it is.
                _ if page.choice.is_none() && page.inbound.is_none() => None,
                Some(choice) if needed.is_some() && choice != Allowance::Free => None,
                Some(choice) => Some(plan(choice)),
                None => None,
            };
            if let Some(Err(error)) = &ops {
                ui.label(RichText::new(error).color(RED));
            }
            let ready = ops
                .as_ref()
                .is_some_and(|ops| ops.as_ref().is_ok_and(|o| !o.is_empty()));
            ui.add_space(6.0);
            let mut save = false;
            ui.horizontal(|ui| {
                let can = admin && ready && !self.loader.is_busy();
                save = ui.add_enabled(can, theme::primary(t!("Save"))).clicked();
                let text = if client_holds && !ready {
                    t!("Nothing to change here")
                } else if ops.is_some() && !ready {
                    t!("It is already set up like this")
                } else {
                    t!("The change can be taken back")
                };
                ui.label(theme::muted(text));
            });
            if save && let (Some(choice), Some(Ok(ops))) = (choice, ops) {
                let message = tf!("{}: {}.", page.name, choice.title().to_lowercase());
                let next = ProgramPage::new(program.clone(), page.name.clone(), None);
                self.write_with_undo(ops, message, Page::Program(Box::new(next)));
            }
        }

        ui.add_space(8.0);
        let rules: Vec<Rule> = rules_of(&firewall.rules, &program).cloned().collect();
        let names = Names::new(self);
        CollapsingHeader::new(RichText::new(tf!(
            "Details for experts: {} {}",
            rules.len(),
            plural(rules.len(), "rule|rules")
        )))
        .id_salt(("program details", &program))
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            for rule in &rules {
                if self.rule_row(ui, rule, &names) {
                    navigation = Some(Page::Rule(Box::new(rule.clone())));
                }
            }
            ui.add_space(6.0);
            if ui
                .add_enabled(admin, theme::quiet(t!("Open in the editor")))
                .clicked()
            {
                let form = Form::for_program(program.clone(), page.name.clone());
                navigation = Some(Page::Editor(Box::new(form)));
            }
        });
        navigation
    }

    /// Ticks the programs of the app that have rules of Argus already, or else the
    /// suggested ones, once they are found.
    fn take_parts(&mut self, page: &mut ProgramPage, rules: &[Rule]) {
        if page.parts.is_some() {
            return;
        }
        let Some(found) = self.loader.related(&page.path) else {
            return;
        };
        let others: Vec<&Related> = found
            .iter()
            .filter(|part| part.part != Part::Main && !same_image(&part.path, &page.path))
            .collect();
        let has_rules = |part: &Related| argus_rules(rules, &part.path).next().is_some();
        let is_new = !others.iter().any(|part| has_rules(part));
        let tick = |part: &&Related| {
            let on = if is_new {
                part.suggested
            } else {
                has_rules(part)
            };
            ((*part).clone(), on)
        };
        page.parts = Some(others.iter().map(tick).collect());
    }

    /// "Also for 3 programs of this app": a click shows which, each can be unticked.
    fn parts_card(
        &self,
        ui: &mut Ui,
        firewall: &Firewall,
        parts: &mut [(Related, bool)],
        open: &mut bool,
    ) {
        if parts.is_empty() {
            return;
        }
        let ticked = parts.iter().filter(|(_, on)| *on).count();
        theme::card(ui, |ui| {
            let header = if ticked == 0 {
                tf!(
                    "Other programs of this app: {}. They stay as they are",
                    parts.len()
                )
            } else {
                tf!(
                    "The same goes for other programs of this app: {} of {}",
                    ticked,
                    parts.len()
                )
            };
            let clicked = theme::row(
                ui,
                |ui| {
                    ui.label(RichText::new(header).strong());
                    ui.label(theme::muted(t!(
                        "Windows checks each program of an app separately: its updater, service or helper goes online by itself."
                    )));
                },
                |ui| {
                    let text = if *open { t!("Hide") } else { t!("Show") };
                    ui.add(theme::quiet(text)).clicked()
                },
            );
            if clicked {
                *open = !*open;
            }
            if !*open {
                return;
            }
            ui.add_space(4.0);
            let all = ticked == parts.len();
            let text = if all {
                t!("Untick all")
            } else {
                t!("Tick all")
            };
            if theme::link(ui, text).clicked() {
                for (_, on) in parts.iter_mut() {
                    *on = !all;
                }
            }
            let tunnel = self.firewall_ui.tunnel;
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.spacing_mut().interact_size.y = 28.0;
            for (part, on) in parts.iter_mut() {
                ui.horizontal(|ui| {
                    let name = part.relative.display().to_string();
                    let text = RichText::new(name).color(if *on { TEXT } else { MUTED });
                    ui.checkbox(on, text)
                        .on_hover_text(part.path.display().to_string());
                    if !part.part.title().is_empty() {
                        ui.label(theme::muted(part.part.title()));
                    }
                    let now = verdict(firewall, &part.path, tunnel);
                    ui.label(
                        RichText::new(format!("· {}", now.text()))
                            .small()
                            .color(color_of(now)),
                    );
                });
            }
        });
    }
}

fn in_section(entry: &Entry, section: Section) -> bool {
    match section {
        Section::Mine => entry.protected,
        Section::Offline => entry.verdict.is_offline(),
        Section::All => true,
    }
}

/// The block "Needs attention": a line for each thing that is lacking, with the apps
/// that lack it. The page that a click opens.
fn attention(ui: &mut Ui, problems: &[Problem], admin: bool) -> Option<ProgramPage> {
    if problems.is_empty() {
        return None;
    }
    let mut opened = None;
    let title = || RichText::new(t!("Needs attention")).color(AMBER).strong();
    let lines: Vec<(Lack, Vec<&Problem>)> = Lack::ALL
        .into_iter()
        .map(|kind| (kind, problems.iter().filter(|p| p.kind == kind).collect()))
        .filter(|(_, apps): &(Lack, Vec<&Problem>)| !apps.is_empty())
        .collect();
    let one_line = lines.len() == 1;
    theme::notice(ui, AMBER, |ui| {
        if !one_line {
            ui.label(title());
        }
        for (kind, apps) in &lines {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = vec2(8.0, 6.0);
                ui.spacing_mut().button_padding = vec2(12.0, 4.0);
                ui.spacing_mut().interact_size.y = 30.0;
                if one_line {
                    ui.label(title());
                }
                ui.label(kind.title()).on_hover_text(kind.explanation());
                for app in apps {
                    let button = theme::quiet(format!("{}  ›", app.name));
                    let button = ui
                        .add_enabled(admin, button)
                        .on_hover_text(kind.explanation());
                    if button.clicked() {
                        opened = Some(ProgramPage::new(
                            app.path.clone(),
                            app.name.clone(),
                            Some(app.choice),
                        ));
                    }
                }
            });
        }
    });
    opened
}

/// Why the program may do what it may, in a sentence or two.
fn explain(firewall: &Firewall, program: &Path, now: Verdict, protected: bool) -> Vec<String> {
    let mut lines = Vec::new();
    match now {
        Verdict::Blocked => {
            let blocks = rules_of(&firewall.rules, program)
                .filter(|r| r.enabled && !r.allow && r.direction == Direction::Outbound);
            let mut origins: Vec<&str> = blocks.map(origin).collect();
            origins.dedup();
            lines.push(t!("The program cannot go online.").to_owned());
            lines.extend(origins.into_iter().map(|o| tf!("The block: {}", o.trim_end_matches('.').to_lowercase() + ".")));
        }
        Verdict::NoPermission => lines.push(
            t!("Windows lets a program online only if a rule allows it, and no rule allows this one.").into(),
        ),
        Verdict::TunnelLock => lines.push(
            t!("Without the tunnel there is no network, even while Argus is closed or updates.").into(),
        ),
        Verdict::ByTunnelClient => {
            lines.push(t!("Your tunnel client lets programs out only through the tunnel.").into());
            lines.push(
                t!("These are rules of the tunnel client, not of this program: Windows blocks every program without a permission of its own, and the client allows only the tunnel. Argus does not change them.").into(),
            );
        }
        Verdict::Online => lines.push(t!("Nothing keeps the program from the internet.").into()),
        Verdict::Local => lines.push(Allowance::Local.hint().into()),
        Verdict::Web => lines.push(t!("Only websites open, other connections are closed.").into()),
        Verdict::Limited => lines.push(
            t!("Its rules allow only some ports or addresses. They are listed under “Details for experts”.").into(),
        ),
    }
    if protected && now == Verdict::ByTunnelClient {
        lines.push(
            t!("If the client removes them, only Argus holds the app. “Only through the tunnel” below adds a rule of its own that stays.").into(),
        );
    }
    if protected && !now.is_locked() && !now.is_offline() {
        lines.push(
            t!("While Argus runs, it lets the app out only through the tunnel. Without Argus, this here is all that holds it.").into(),
        );
    }
    lines
}

/// One of the choices. Whether it was clicked.
fn choice_card(
    ui: &mut Ui,
    title: &str,
    hint: &str,
    selected: bool,
    disabled: bool,
    note: Option<&str>,
    width: f32,
) -> bool {
    let height = if note.is_some() { 84.0 } else { 66.0 };
    let sense = if disabled {
        Sense::hover()
    } else {
        Sense::click()
    };
    let (rect, response) = ui.allocate_exact_size(vec2(width, height), sense);
    let painter = ui.painter();
    let (fill, line) = if selected {
        (theme::SELECTED, TEXT)
    } else if response.hovered() {
        (theme::SELECTED, theme::STRONG_LINE)
    } else {
        (theme::PANEL, theme::LINE)
    };
    painter.rect(
        rect,
        16,
        fill,
        Stroke::new(1.0, line),
        egui::StrokeKind::Inside,
    );
    let faded = |color: egui::Color32| {
        if disabled {
            color.gamma_multiply(0.45)
        } else {
            color
        }
    };
    let dot = pos2(rect.left() + 26.0, rect.top() + 24.0);
    painter.circle_stroke(
        dot,
        8.0,
        Stroke::new(2.0, faded(if selected { TEXT } else { MUTED })),
    );
    if selected {
        painter.circle_filled(dot, 4.0, TEXT);
    }
    let left = rect.left() + 46.0;
    let right = rect.right() - 14.0;
    let place = |top: f32| {
        Rect::from_min_max(
            pos2(left, rect.top() + top),
            pos2(right, rect.top() + top + 20.0),
        )
    };
    theme::cell(ui, place(14.0), title, theme::semibold(15.0), faded(TEXT));
    theme::cell(
        ui,
        place(36.0),
        hint,
        FontId::proportional(12.5),
        faded(MUTED),
    );
    if let Some(note) = note {
        theme::cell(ui, place(56.0), note, FontId::proportional(12.0), GREEN);
    }
    response
        .on_hover_cursor(if disabled {
            egui::CursorIcon::NotAllowed
        } else {
            egui::CursorIcon::PointingHand
        })
        .clicked()
}
