//! The protected apps and the settings of each one.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use eframe::egui::{
    self, FontId, Label, Layout, Rect, RichText, ScrollArea, Sense, TextEdit, Ui, pos2, vec2,
};

use super::{
    Action, Dashboard, Tab, countries, describe, describe_rule, entry, file_name, path_label,
    pick_program, scroll,
};
use crate::config::{
    Config, ExitRule, OnAgentExit, OnWrongExit, ProtectedApp, SavedIp, same_image,
};
use crate::geo_sync::{ExitLocation, country_name};
use crate::gui::firewall::{Outbound, Preset, verdict};
use crate::gui::theme::{self, AMBER, GREEN, MUTED, RED, TEXT};
use crate::supervisor::{AgentState, AppRun, AppState};

/// The address that is being typed in.
#[derive(Debug, Default)]
pub struct NewIp {
    text: String,
    error: bool,
}

/// What a rule in Windows Firewall would add to the protection of an app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SecondLock {
    /// The rules are not read yet, or could not be read.
    Unknown,
    /// Without Argus the app has no network anyway.
    NotNeeded,
    /// The tunnel looks like cable or Wi-Fi to Windows, so a rule would cut it too.
    Impossible,
    /// The firewall is off for the current network, so no rule works.
    FirewallOff,
    Set,
    /// The rules of the tunnel client let it out only through the tunnel already.
    /// A rule of the app itself would stay when the client removes its own.
    ByTunnelClient {
        can_add: bool,
    },
    /// Worth adding.
    Advised,
}

impl SecondLock {
    fn is_advised(self) -> bool {
        matches!(self, Self::Advised | Self::ByTunnelClient { can_add: true })
    }
}

/// The settings of one app while they are shown.
struct Editor<'a> {
    old: &'a Config,
    index: usize,
    app: ProtectedApp,
    removed: bool,
}

impl Dashboard {
    pub(super) fn apps(&mut self, ui: &mut Ui, state: &AgentState, actions: &mut Vec<Action>) {
        let Some(config) = self.controller.config().cloned() else {
            ui.label(theme::title(t!("Apps")));
            ui.label(
                RichText::new(t!("Choose a tunnel or proxy in the settings first.")).color(MUTED),
            );
            return;
        };
        let editable = self.controller.is_administrator();
        if self.adding || config.apps.is_empty() {
            ui.add_enabled_ui(editable, |ui| self.catalog(ui, &config, actions));
            return;
        }
        let selected = self.selected.as_ref();
        let index = selected.and_then(|name| config.apps.iter().position(|a| a.name == *name));
        // An app that was just added is missing for one frame.
        let index = index.unwrap_or(0);

        ui.horizontal_top(|ui| {
            let height = ui.available_height();
            let layout = Layout::top_down(egui::Align::Min);
            ui.allocate_ui_with_layout(vec2(276.0, height), layout, |ui| {
                ui.set_width(276.0);
                ui.label(theme::title(t!("Apps")));
                ui.add_space(8.0);
                ui.add_enabled_ui(editable, |ui| {
                    let width = ui.available_width();
                    let button = theme::primary(t!("Add an app"));
                    if ui.add_sized(vec2(width, 46.0), button).clicked() {
                        self.adding = true;
                        self.catalog_search.clear();
                        self.console_form = None;
                    }
                });
                ui.add_space(4.0);
                ScrollArea::vertical()
                    .id_salt("apps")
                    .auto_shrink(false)
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 3.0;
                        let groups = [
                            (t!("Apps with a window"), false),
                            (t!("Console programs"), true),
                        ];
                        let both = config.apps.iter().any(|app| app.console.is_some())
                            && config.apps.iter().any(|app| app.console.is_none());
                        for (title, console) in groups {
                            let apps: Vec<_> = config
                                .apps
                                .iter()
                                .enumerate()
                                .filter(|(_, app)| app.console.is_some() == console)
                                .collect();
                            if apps.is_empty() {
                                continue;
                            }
                            if both {
                                ui.add_space(if console { 12.0 } else { 2.0 });
                                ui.label(theme::muted(title).size(12.5));
                                ui.add_space(2.0);
                            }
                            for (number, app) in apps {
                                self.list_entry(ui, app, state, number == index);
                            }
                        }
                    });
            });
            ui.add_space(20.0);
            let layout = Layout::top_down(egui::Align::Min);
            ui.allocate_ui_with_layout(ui.available_size(), layout, |ui| {
                scroll(ui, &config.apps[index].name, |ui| {
                    let mut editor = Editor {
                        old: &config,
                        index,
                        app: config.apps[index].clone(),
                        removed: false,
                    };
                    // Leaves room for the scroll bar.
                    ui.set_width(ui.available_width() - 12.0);
                    self.details(ui, state, &mut editor, editable, actions);
                    if let Some(config) = editor.finish() {
                        actions.push(Action::Commit(Box::new(config)));
                    }
                });
            });
        });
    }

    fn list_entry(&mut self, ui: &mut Ui, app: &ProtectedApp, state: &AgentState, selected: bool) {
        let live = state.apps.iter().find(|live| live.name == app.name);
        let (text, color) = describe(state, live);
        let size = vec2(ui.available_width(), 64.0);
        let response = entry(ui, size, selected, &app.name);
        let rect = response.rect.shrink2(vec2(12.0, 8.0));
        let icon = Rect::from_min_size(pos2(rect.left(), rect.center().y - 18.0), vec2(36.0, 36.0));
        let source = self.icon_of(app);
        self.pictures.paint_app_icon(ui, icon, &source, app);
        let left = icon.right() + 13.0;
        let middle = rect.center().y;
        let line = |top: f32| {
            Rect::from_min_max(
                pos2(left, middle + top),
                pos2(rect.right(), middle + top + 20.0),
            )
        };
        theme::cell(ui, line(-19.0), &app.name, theme::semibold(14.5), TEXT);
        theme::cell(ui, line(0.0), text, FontId::proportional(12.5), color);
        if response.clicked() && !selected {
            self.select(&app.name);
        }
    }

    fn details(
        &mut self,
        ui: &mut Ui,
        state: &AgentState,
        editor: &mut Editor,
        editable: bool,
        actions: &mut Vec<Action>,
    ) {
        let live = state.apps.iter().find(|live| live.name == editor.app.name);
        let source = self.icon_of(&editor.app);
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(vec2(52.0, 52.0), Sense::hover());
            self.pictures
                .paint_app_icon(ui, rect, &source, &editor.app);
            ui.add_space(4.0);
            theme::row(
                ui,
                |ui| {
                    let name = theme::title(&editor.app.name);
                    ui.add(Label::new(name).truncate());
                    path_label(ui, &editor.app.path, 12.5, MUTED);
                    if editor.app.package.is_some() {
                        ui.label(theme::muted(
                            t!("From the Microsoft Store: the rules cover the whole folder of the app and move on to new versions."),
                        ));
                    }
                    if let Some(console) = &editor.app.console {
                        if let Some(runtime) = &console.runtime {
                            ui.label(theme::muted(tf!(
                                "A copy of {} for this program alone. Without Argus running, it has no network.",
                                runtime.display()
                            )));
                        }
                        if console.in_terminal {
                            ui.label(theme::muted(tf!(
                                "Start it with the command “{}” in a terminal. Terminals that were open before it was added need to be opened again.",
                                console.command
                            )));
                        }
                    }
                },
                |ui| {
                    let in_terminal = editor.app.console.as_ref().filter(|c| c.in_terminal);
                    if let Some(console) = in_terminal {
                        let text = RichText::new(format!("> {}", console.command)).monospace().size(15.0);
                        ui.label(text);
                        return;
                    }
                    let stopped = live.is_some_and(|live| live.run == AppRun::Stopped);
                    let button = theme::primary(t!("Launch protected"));
                    if ui.add_enabled(stopped, button).clicked() {
                        actions.push(Action::Launch(editor.app.name.clone()));
                    }
                },
            );
        });
        ui.horizontal(|ui| {
            let (text, color) = describe(state, live);
            theme::dot(ui, color);
            ui.label(RichText::new(text).color(color));
            ui.label(theme::muted(describe_rule(state, editor.old, &editor.app)));
        });
        if let Some(live) = live.filter(|live| !live.outside.is_empty())
            && let Some(console) = &editor.app.console
        {
            theme::notice(ui, RED, |ui| {
                let processes = live.outside.iter().map(ToString::to_string);
                let processes = processes.collect::<Vec<_>>().join(", ");
                ui.label(
                    RichText::new(tf!(
                        "“{}” runs without protection: process {}",
                        console.command,
                        processes
                    ))
                    .strong(),
                );
                ui.label(t!(
                    "It was started in a terminal that was open before the program was added to Argus. Such a terminal starts the original, which Argus does not cover. Close the program and that terminal, open a new terminal and start it again."
                ));
            });
        }
        if let Some(closed) = live
            .and_then(|live| live.closed.as_ref())
            .filter(|c| c.told > 0)
        {
            theme::notice(ui, AMBER, |ui| {
                let remote = closed
                    .remote
                    .map_or_else(|| t!("a server").to_owned(), |remote| remote.to_string());
                ui.label(
                    RichText::new(tf!(
                        "Argus closed a connection to {}: {}",
                        remote,
                        closed.why.cause()
                    ))
                    .strong(),
                );
                ui.label(closed.why.advice());
                ui.label(theme::muted(tf!(
                    "The app itself sees only a refusal of Windows, such as “access forbidden by its access permissions”. Connections closed since the start: {}.",
                    closed.count
                )));
            });
        }
        if self.console_added.as_deref() == Some(editor.app.name.as_str())
            && let Some(console) = &editor.app.console
        {
            let mut understood = false;
            theme::notice(ui, GREEN, |ui| {
                if console.in_terminal {
                    ui.label(tf!(
                        "Done: the command “{}” now starts the program under protection, in any new terminal. Terminals that are open now still start it without protection. Close them and open them again: PowerShell, cmd, Windows Terminal, the terminal of VS Code.",
                        console.command
                    ));
                }
                if let Some(runtime) = console.runtime.as_deref() {
                    let kind = crate::console::runtime_of(runtime).map_or("", |kind| kind.name());
                    ui.label(tf!(
                        "The program is written for {}, which other programs use too. So that the rules do not touch them, Argus runs it with a copy of its own. That is why the path above leads to the copy, not to where the program lies.",
                        kind
                    ));
                }
                understood = ui.add(theme::quiet(t!("Understood"))).clicked();
            });
            if understood {
                self.console_added = None;
            }
        }
        if self.app_added.as_deref() == Some(editor.app.name.as_str()) {
            self.added_notice(ui, state, &editor.app);
        }
        if editor.app.package.is_none() && !editor.app.path.is_file() {
            theme::notice(ui, AMBER, |ui| {
                ui.label(t!(
                    "This file is not on the disk: the program was probably updated, moved or removed. The other apps stay protected. When a newer version appears next to the old one, Argus switches to it by itself."
                ));
                if editable
                    && ui.add(theme::quiet(t!("Choose the file…"))).clicked()
                    && let Some(path) = pick_program(t!("Choose a program"))
                {
                    editor.app.path = path;
                }
            });
        }
        ui.add_space(4.0);

        ui.add_enabled_ui(editable, |ui| {
            theme::card(ui, |ui| self.exit_card(ui, state, &mut editor.app));
            theme::card(ui, |ui| editor.network_card(ui));
            theme::card(ui, |ui| self.firewall_card(ui, state, &editor.app));
            theme::card(ui, |ui| self.programs_card(ui, live, &mut editor.app));
            theme::card(ui, |ui| self.launch_card(ui, &mut editor.app));
            ui.add_space(4.0);
            let remove = RichText::new(t!("Remove from the list")).color(RED);
            let remove = ui.add(theme::quiet(remove)).on_hover_text(t!(
                "Argus will no longer protect the app. The program itself stays where it is."
            ));
            if remove.clicked() {
                editor.removed = true;
                self.selected = None;
            }
            ui.add_space(12.0);
        });
    }

    /// Which exits the app may use.
    fn exit_card(&mut self, ui: &mut Ui, state: &AgentState, app: &mut ProtectedApp) {
        ui.label(theme::heading(t!("Which IP it works with"), 16.0));
        let mut rule = app.exit_rule;
        if self.choosing_country {
            rule = ExitRule::Country;
        }
        let options = [
            (ExitRule::Any, t!("Any")),
            (ExitRule::Ips, t!("Saved IPs")),
            (ExitRule::Country, t!("Country")),
        ];
        let exit = state.exit.as_ref();
        if theme::segments(ui, &options, &mut rule) {
            self.choosing_country = false;
            match rule {
                ExitRule::Ips if app.allowed_ips.is_empty() => {
                    app.allowed_ips.extend(exit.map(saved));
                }
                ExitRule::Country if app.allowed_country.is_none() => {
                    app.allowed_country = exit.map(|exit| exit.country.clone());
                }
                _ => {}
            }
            if rule == ExitRule::Country && app.allowed_country.is_none() {
                // There is no rule to save until a country is chosen.
                self.choosing_country = true;
            } else {
                app.exit_rule = rule;
            }
        }
        ui.add_space(2.0);
        match rule {
            ExitRule::Any => {
                let text = t!(
                    "Any server of the tunnel will do. The app cannot get around the tunnel anyway."
                );
                ui.label(theme::muted(text));
                return;
            }
            ExitRule::Ips => {
                if app.allowed_ips.is_empty() {
                    let text = t!("The list is empty, so the app will not get online with any IP.");
                    ui.label(RichText::new(text).color(AMBER));
                }
                self.ip_list(ui, exit, &app.name, &mut app.allowed_ips);
                ui.label(theme::muted(
            t!("Some tunnels change the IP even on the same server. Then the rule “Country” suits better."),
        ));
            }
            ExitRule::Country => self.country(ui, exit, app),
        }

        ui.add_space(4.0);
        theme::separator(ui);
        ui.add_space(2.0);
        let reaction = app.on_wrong_exit;
        theme::row(
            ui,
            |ui| {
                ui.label(t!("If the IP is another one"));
                ui.label(theme::muted(match reaction {
                    OnWrongExit::Freeze => {
                        t!("The app freezes until the tunnel is back on the right IP")
                    }
                    OnWrongExit::Offline => t!("The app keeps running, but without internet"),
                }));
            },
            |ui| {
                let options = [
                    (OnWrongExit::Freeze, t!("Freeze")),
                    (OnWrongExit::Offline, t!("Cut off")),
                ];
                theme::segments(ui, &options, &mut app.on_wrong_exit);
            },
        );
    }

    /// The addresses that `owner`, an app or a site, may use.
    pub(super) fn ip_list(
        &mut self,
        ui: &mut Ui,
        exit: Option<&ExitLocation>,
        owner: &str,
        ips: &mut Vec<SavedIp>,
    ) {
        let mut removed = None;
        for (number, saved) in ips.iter_mut().enumerate() {
            let is_current = exit.is_some_and(|exit| exit.ip == saved.ip);
            let country = saved.country.as_deref();
            let seen = exit.filter(|_| is_current).map(|exit| &exit.country[..]);
            let country = country.or(seen).map(str::to_owned);
            ui.horizontal(|ui| {
                self.pictures.flag(ui, country.as_deref(), 18.0);
                ui.add_space(2.0);
                let (rect, _) = ui.allocate_exact_size(vec2(140.0, 24.0), Sense::hover());
                let address = saved.ip.to_string();
                theme::cell(ui, rect, &address, FontId::monospace(14.5), TEXT);
                let key = (owner.to_owned(), saved.ip);
                let text = self.ip_names.entry(key.clone());
                let text = text.or_insert_with(|| saved.name.clone());
                let edit = TextEdit::singleline(text)
                    .hint_text(RichText::new(t!("Name")).color(MUTED))
                    .char_limit(60)
                    .desired_width(170.0);
                let edit = ui.add(edit);
                if edit.lost_focus() {
                    text.trim().clone_into(&mut saved.name);
                }
                if !edit.has_focus() {
                    self.ip_names.remove(&key);
                }
                if is_current {
                    theme::dot(ui, GREEN);
                    ui.label(RichText::new(t!("Now")).small().color(GREEN));
                }
                let right = Layout::right_to_left(egui::Align::Center);
                ui.with_layout(right, |ui| {
                    if theme::link(ui, t!("Delete")).clicked() {
                        removed = Some(number);
                    }
                });
            });
        }
        if let Some(number) = removed {
            ips.remove(number);
        }

        ui.add_space(2.0);
        ui.horizontal_wrapped(|ui| {
            match exit {
                Some(exit) if ips.iter().any(|saved| saved.ip == exit.ip) => {
                    ui.label(RichText::new(t!("Current IP saved")).color(GREEN));
                }
                Some(exit) => {
                    self.pictures.flag(ui, Some(&exit.country), 18.0);
                    let text = tf!("Save the current IP {}", exit.ip);
                    if ui.add(theme::primary(&text)).clicked() {
                        ips.push(saved(exit));
                    }
                }
                None => {
                    let text = t!("The current IP is not known yet");
                    ui.label(RichText::new(text).color(MUTED));
                }
            }
            if self.new_ip.is_none() && ui.add(theme::quiet(t!("Enter by hand"))).clicked() {
                self.new_ip = Some(NewIp::default());
            }
        });
        self.new_ip_row(ui, ips);
    }

    fn new_ip_row(&mut self, ui: &mut Ui, ips: &mut Vec<SavedIp>) {
        let Some(new) = &mut self.new_ip else {
            return;
        };
        let mut done = false;
        ui.horizontal(|ui| {
            let edit = TextEdit::singleline(&mut new.text)
                .hint_text(RichText::new("203.0.113.7").color(MUTED))
                .font(egui::TextStyle::Monospace)
                .desired_width(220.0);
            let edit = ui.add(edit);
            if edit.changed() {
                new.error = false;
            }
            let enter = ui.input(|input| input.key_pressed(egui::Key::Enter));
            let entered = edit.lost_focus() && enter;
            if ui.add(theme::quiet(t!("Save"))).clicked() || entered {
                match new.text.trim().parse::<IpAddr>() {
                    Ok(ip) => {
                        done = true;
                        if !ips.iter().any(|saved| saved.ip == ip) {
                            ips.push(SavedIp {
                                ip,
                                name: String::new(),
                                country: self.controller.country(ip),
                            });
                        }
                    }
                    Err(_) => new.error = true,
                }
            }
            if theme::link(ui, t!("Cancel")).clicked() {
                done = true;
            }
            if new.error {
                ui.label(RichText::new(t!("This is not an IP address")).color(RED));
            }
        });
        if done {
            self.new_ip = None;
        }
    }

    fn country(&mut self, ui: &mut Ui, exit: Option<&ExitLocation>, app: &mut ProtectedApp) {
        ui.horizontal(|ui| {
            let current = app.allowed_country.clone();
            self.pictures.flag(ui, current.as_deref(), 22.0);
            let countries = self.countries.get_or_insert_with(countries::sorted);
            let current = current.as_deref();
            let pictures = &mut self.pictures;
            if let Some(code) =
                countries::choice(ui, "country", 280.0, current, countries, pictures)
            {
                app.allowed_country = Some(code.to_owned());
                app.exit_rule = ExitRule::Country;
                self.choosing_country = false;
            }
            if let Some(exit) = exit {
                let fits = app.allowed_country.as_deref() == Some(&exit.country);
                let (text, color) = if fits {
                    (t!("Fits now").to_owned(), GREEN)
                } else {
                    (tf!("Now {}", country_name(&exit.country)), AMBER)
                };
                ui.label(RichText::new(text).color(color));
            }
        });
        ui.label(theme::muted(t!("Any IP of this country will do.")));
    }

    /// What Windows Defender Firewall says about the app, and why a rule of its own
    /// is worth having.
    fn firewall_card(&mut self, ui: &mut Ui, state: &AgentState, app: &ProtectedApp) {
        let local = super::tunnel_address(state);
        if self.loader.firewall.is_none() {
            self.loader.load_firewall();
        }
        let lock = self.second_lock(state, app);
        let can_reset = self.controller.is_administrator()
            && matches!(&self.loader.firewall, Some(Ok(firewall)) if {
                let helpers = app.helpers.iter().map(PathBuf::as_path);
                let programs: Vec<&Path> = helpers.chain([&*app.path]).collect();
                let originals = &self.loader.originals;
                !originals.restore(&firewall.rules, Some(&programs)).ops.is_empty()
            });
        let (text, color) = match &self.loader.firewall {
            // Not "allowed": the rules of the client allow the tunnel and nothing else.
            _ if matches!(lock, SecondLock::ByTunnelClient { .. }) => {
                (t!("Goes online only through the tunnel").into(), GREEN)
            }
            None => (t!("Reading the rules…").to_owned(), MUTED),
            Some(Err(error)) => (tf!("The rules could not be read: {error}", error), AMBER),
            Some(Ok(firewall)) if firewall.preset_of(&app.path) == Some(Preset::TunnelOnly) => (
                t!("The rules only let it out through the tunnel").into(),
                GREEN,
            ),
            Some(Ok(firewall)) => match firewall.outbound(&app.path, local) {
                Outbound::Allowed => (t!("Outgoing connections are allowed").into(), GREEN),
                Outbound::Limited => (t!("Only some addresses or ports are allowed").into(), AMBER),
                Outbound::NoRule => (
                    t!("No rule allows it: the app will not get online").into(),
                    RED,
                ),
                Outbound::Blocked => (t!("There is a blocking rule").into(), RED),
            },
        };
        theme::row(
            ui,
            |ui| {
                ui.label(theme::heading(t!("Windows Firewall"), 16.0));
                ui.label(RichText::new(text).color(color));
            },
            |ui| {
                if !lock.is_advised() && ui.add(theme::quiet(t!("Change"))).clicked() {
                    self.add_second_lock(app);
                }
                if can_reset && ui.add(theme::quiet(t!("Reset the rules"))).clicked() {
                    self.firewall_ui
                        .reset_program(app.path.clone(), app.name.clone());
                    self.tab = Tab::Firewall;
                }
                if ui.add(theme::quiet(t!("Show the rules"))).clicked() {
                    self.firewall_search = file_name(&app.path);
                    self.firewall_filter = super::Filter::All;
                    self.firewall_ui = super::FirewallUi::default();
                    self.tab = Tab::Firewall;
                }
            },
        );
        match lock {
            SecondLock::Unknown => {}
            SecondLock::Set => {
                ui.label(theme::muted(t!(
                    "This is the second lock: Windows keeps it by itself, even while Argus is closed."
                )));
            }
            SecondLock::ByTunnelClient { can_add: false } => {
                ui.label(theme::muted(t!(
                    "This is done by the rules of your tunnel client, not by a rule of the app. They hold it without Argus too, but only as long as the client keeps them."
                )));
            }
            SecondLock::NotNeeded => {
                ui.label(theme::muted(t!(
                    "Without Argus, the copy that runs this program has no network at all, so it needs no second lock."
                )));
            }
            SecondLock::Impossible => {
                ui.label(theme::muted(t!(
                    "Windows sees the adapter of your tunnel as an ordinary network card, so a firewall rule cannot tell the tunnel apart. Here only Argus protects the app."
                )));
            }
            SecondLock::FirewallOff => {
                ui.label(
                    RichText::new(t!(
                        "Windows Firewall is switched off for the current network: its rules do not work now."
                    ))
                    .color(AMBER),
                );
            }
            // Just after the app was added, the notice above says it already.
            _ if self.app_added.as_deref() == Some(app.name.as_str()) => {
                ui.label(RichText::new(t!("No second lock yet: see above.")).color(AMBER));
            }
            SecondLock::Advised | SecondLock::ByTunnelClient { can_add: true } => {
                if second_lock_advice(ui, lock) {
                    self.add_second_lock(app);
                }
            }
        }
    }

    fn second_lock(&self, state: &AgentState, app: &ProtectedApp) -> SecondLock {
        if app.console.as_ref().is_some_and(|c| c.runtime.is_some()) {
            return SecondLock::NotNeeded;
        }
        let Some(Ok(firewall)) = &self.loader.firewall else {
            return SecondLock::Unknown;
        };
        if firewall.profiles.iter().any(|p| p.active && !p.enabled) {
            SecondLock::FirewallOff
        } else if firewall.preset_of(&app.path) == Some(Preset::TunnelOnly) {
            SecondLock::Set
        } else if verdict(firewall, &app.path, super::tunnel_address(state)).is_locked() {
            SecondLock::ByTunnelClient {
                can_add: !super::tunnel_looks_physical(state),
            }
        } else if super::tunnel_looks_physical(state) {
            SecondLock::Impossible
        } else {
            SecondLock::Advised
        }
    }

    /// Opens the rules for the app on the firewall page, with "Only through the
    /// tunnel" chosen unless rules of Argus say otherwise.
    fn add_second_lock(&mut self, app: &ProtectedApp) {
        self.firewall_ui
            .edit_program(app.path.clone(), app.name.clone());
        self.tab = Tab::Firewall;
    }

    /// What adding an app has done, and what is left to do.
    fn added_notice(&mut self, ui: &mut Ui, state: &AgentState, app: &ProtectedApp) {
        let lock = self.second_lock(state, app);
        let mut understood = false;
        let mut add_lock = false;
        theme::notice(ui, GREEN, |ui| {
            ui.label(RichText::new(tf!("“{}” is protected now.", app.name)).strong());
            ui.label(t!(
                "While Argus runs, the app reaches the internet only through the tunnel. Start it as usual: from the Start menu or a shortcut."
            ));
            understood = ui.add(theme::quiet(t!("Understood"))).clicked();
        });
        if lock.is_advised() {
            add_lock = second_lock_advice(ui, lock);
        }
        if add_lock {
            self.add_second_lock(app);
        }
        if understood || add_lock {
            self.app_added = None;
        }
    }

    /// The other executables that belong to the app: saved ones and those it started.
    fn programs_card(&mut self, ui: &mut Ui, live: Option<&AppState>, app: &mut ProtectedApp) {
        let found: Vec<PathBuf> = live
            .map_or(&[][..], |live| &live.found)
            .iter()
            .filter(|image| !app.helpers.iter().any(|h| same_image(h, image)))
            .cloned()
            .collect();
        let count = app.helpers.len() + found.len();
        theme::row(
            ui,
            |ui| {
                let title = if count == 0 {
                    t!("Related programs").to_owned()
                } else {
                    format!("{} · {count}", t!("Related programs"))
                };
                ui.label(theme::heading(&title, 16.0));
                ui.label(theme::muted(t!(
                    "Programs that the app starts by itself: its updater, helpers, services. Argus protects them the same way."
                )));
            },
            |ui| {
                if ui.add(theme::quiet(t!("Add a program…"))).clicked()
                    && let Some(path) = pick_program(t!("Choose a related program"))
                {
                    app.add_helper(path);
                }
            },
        );
        if count == 0 {
            ui.label(theme::muted(t!(
                "None yet. When the app starts another program, it appears here by itself."
            )));
            return;
        }
        ui.add_space(2.0);
        ui.spacing_mut().item_spacing.y = 6.0;
        let mut removed = None;
        for (number, helper) in app.helpers.iter().enumerate() {
            let (status, color) = if helper.is_file() {
                (t!("Always protected"), GREEN)
            } else {
                (t!("The file is not on the disk"), AMBER)
            };
            let hint =
                t!("Remove from the list. While the app runs, Argus still covers what it starts.");
            if self.related_row(ui, helper, status, color, "×", hint) {
                removed = Some(number);
            }
        }
        if let Some(number) = removed {
            app.helpers.remove(number);
        }
        for image in found {
            let hint =
                t!("Argus will protect it after a restart, too, even before the app starts it.");
            if self.related_row(
                ui,
                &image,
                t!("Protected until Argus is closed"),
                AMBER,
                t!("Remember"),
                hint,
            ) {
                app.add_helper(image.clone());
            }
        }
    }

    /// One related program: its icon, name, folder and state, and one button.
    /// Whether the button was clicked.
    fn related_row(
        &mut self,
        ui: &mut Ui,
        path: &Path,
        status: &str,
        color: egui::Color32,
        button: &str,
        hint: &str,
    ) -> bool {
        let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 52.0), Sense::hover());
        ui.painter().rect(
            rect,
            12,
            theme::BACKGROUND.gamma_multiply(0.5),
            egui::Stroke::new(1.0, theme::LINE),
            egui::StrokeKind::Inside,
        );
        let icon = Rect::from_center_size(rect.left_center() + vec2(24.0, 0.0), vec2(30.0, 30.0));
        let source = path.display().to_string();
        let name = file_name(path);
        self.loader.load_icon(&source);
        self.pictures.paint_icon(ui, icon, &source, &name);

        // As wide as its word, in any language.
        let font = egui::TextStyle::Button.resolve(ui.style());
        let width = ui
            .painter()
            .layout_no_wrap(button.to_owned(), font, TEXT)
            .size()
            .x;
        let padding = ui.spacing().button_padding.x;
        let size = vec2((width + 2.0 * padding + 8.0).max(30.0), 30.0);
        let place = Rect::from_min_size(
            pos2(rect.right() - 10.0 - size.x, rect.center().y - size.y / 2.0),
            size,
        );
        let clicked = ui
            .put(
                place,
                egui::Button::new(button)
                    .corner_radius(15)
                    .wrap_mode(egui::TextWrapMode::Extend),
            )
            .on_hover_text(hint)
            .clicked();
        let right = super::firewall::pill(
            ui,
            pos2(place.left() - 10.0, rect.center().y),
            status,
            color,
        );
        let left = icon.right() + 12.0;
        let line = |top: f32, height: f32| {
            Rect::from_min_max(
                pos2(left, rect.center().y + top),
                pos2(right - 10.0, rect.center().y + top + height),
            )
        };
        theme::cell(ui, line(-19.0, 20.0), &name, theme::semibold(14.0), TEXT);
        let folder = path
            .parent()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        theme::cell(ui, line(1.0, 18.0), &folder, FontId::monospace(11.5), MUTED);
        ui.interact(
            line(-19.0, 38.0),
            ui.scope_id().with(("program", path)),
            Sense::hover(),
        )
        .on_hover_text(path.display().to_string());
        clicked
    }

    /// What is added to the command that starts the app.
    fn launch_card(&mut self, ui: &mut Ui, app: &mut ProtectedApp) {
        ui.label(theme::heading(t!("Launch parameters"), 16.0));
        ui.label(theme::muted(t!(
            "Added to the command when Argus starts the app, one per line. Most apps need none."
        )));
        let saved = app.args.join("\n");
        let text = self.arguments.entry(app.name.clone());
        let text = text.or_insert_with(|| saved.clone());
        let rows = text.lines().count().clamp(1, 5);
        let edit = TextEdit::multiline(text)
            .font(egui::TextStyle::Monospace)
            .hint_text(RichText::new("--profile work").color(MUTED))
            .desired_rows(rows)
            .desired_width(f32::INFINITY);
        let edit = ui.add(edit);
        if edit.lost_focus() && *text != saved {
            let lines = text.lines().filter(|line| !line.is_empty());
            app.args = lines.map(str::to_owned).collect();
        }
        if !edit.has_focus() {
            self.arguments.remove(&app.name);
        }
    }
}

impl Editor<'_> {
    fn network_card(&mut self, ui: &mut Ui) {
        ui.spacing_mut().item_spacing.y = 12.0;
        let app = &mut self.app;
        theme::switch_row(
            ui,
            t!("Cut off this app"),
            t!("It keeps running, but without internet"),
            &mut app.lock_mode,
        );
        let mut loopback = self.old.allow_loopback(app);
        if theme::switch_row(
            ui,
            t!("Access to programs on this computer"),
            t!("Address 127.0.0.1. Needed, for example, to sign in through the browser"),
            &mut loopback,
        ) {
            app.allow_loopback = Some(loopback).filter(|on| *on != self.old.policy.allow_loopback);
        }
        let mut terminate = self.old.on_agent_exit(app) == OnAgentExit::Terminate;
        if theme::switch_row(
            ui,
            t!("Close together with Argus"),
            t!("The app will not be left unprotected, but unsaved work in it will be lost"),
            &mut terminate,
        ) {
            let choice = if terminate {
                OnAgentExit::Terminate
            } else {
                OnAgentExit::Release
            };
            app.on_agent_exit = Some(choice).filter(|c| *c != self.old.policy.on_agent_exit);
        }
    }

    /// The new configuration, if anything has changed.
    fn finish(self) -> Option<Config> {
        let mut config = self.old.clone();
        if self.removed {
            config.apps.remove(self.index);
        } else if config.apps[self.index] != self.app {
            config.apps[self.index] = self.app;
        } else {
            return None;
        }
        Some(config)
    }
}

fn saved(exit: &ExitLocation) -> SavedIp {
    SavedIp {
        ip: exit.ip,
        name: String::new(),
        country: Some(exit.country.clone()),
    }
}

/// An orange notice that the app is protected only while Argus runs, with the way
/// to the second lock. The reason is in the hint, so that the notice stays short.
/// Returns whether the button was clicked.
fn second_lock_advice(ui: &mut Ui, lock: SecondLock) -> bool {
    let mut clicked = false;
    let (title, text) = if lock == SecondLock::Advised {
        (
            t!("Protected only while Argus runs"),
            t!(
                "Without Argus, for example before it starts or while it updates, the app would go online directly."
            ),
        )
    } else {
        (
            t!("Add a firewall rule for this app"),
            t!(
                "It has no rule of its own yet. Without Argus, only the rules of the tunnel client hold it: if the client removes them, the app goes online directly."
            ),
        )
    };
    theme::notice(ui, AMBER, |ui| {
        ui.label(RichText::new(title).strong().color(AMBER));
        ui.label(text);
        ui.add_space(2.0);
        ui.horizontal(|ui| {
            clicked = ui.add(theme::primary(t!("Add the second lock"))).clicked();
            ui.add_space(6.0);
            ui.label(RichText::new(t!("Why?")).color(MUTED).underline())
                .on_hover_cursor(egui::CursorIcon::Help)
                .on_hover_text(t!(
                    "A rule “Only through the tunnel” in Windows Firewall is a second lock that Windows keeps by itself: the app cannot go past the tunnel even while Argus is closed, is being updated, or has not started yet after the computer is switched on."
                ));
        });
    });
    clicked
}
