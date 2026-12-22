//! Making and changing rules in plain choices, with the result told as a sentence
//! before anything is saved.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use eframe::egui::{
    self, CollapsingHeader, Label, RichText, ScrollArea, Sense, Stroke, TextEdit, Ui, pos2, vec2,
};

use super::{Names, Nav, Page, Pending, describe};
use crate::config::{Home, same_image};
use crate::gui::firewall::{
    AdaptersKind, AddressKind, Choice, Defaults, Direction, Firewall, NetworkKind, Op, PortsKind,
    Preset, Profile, Proto, Risk, Rule, Settings, argus_rules, check_addresses, check_ports,
    detect, is_tunnel_guard, is_vpn_rule, plan_preset, plan_program, plan_removal, plan_rule,
    program_name, risks,
};
use crate::gui::related::{Part, Related};
use crate::gui::theme::{self, AMBER, GREEN, MUTED, RED, TEXT};
use crate::gui::views::{file_name, pick_program};
use crate::gui::{Action, Dashboard};
use crate::lang::plural;

/// The program that the rules are for.
struct Picked {
    path: PathBuf,
    name: String,
}

/// The choices, while they are being made.
pub struct Form {
    program: Option<Picked>,
    /// One existing rule that is being changed, instead of the rules of Argus.
    target: Option<Rule>,
    preset: Preset,
    /// The preset leaves connections within this computer alone.
    localhost: bool,
    /// The programs of the app, and which of them get the rules. The first one is the
    /// program itself. `None` until they are found.
    parts: Option<Vec<(Related, bool)>>,
    out: Choice,
    inn: Choice,
    settings: Settings,
    /// The choices reflect the rules that exist.
    prefilled: bool,
    picking: bool,
    search: String,
}

impl Default for Form {
    fn default() -> Self {
        Self {
            program: None,
            target: None,
            preset: Preset::TunnelOnly,
            localhost: true,
            parts: None,
            out: Choice::Allow,
            inn: Choice::Unset,
            settings: Settings::default(),
            prefilled: true,
            picking: false,
            search: String::new(),
        }
    }
}

impl Form {
    pub fn for_program(path: PathBuf, name: String) -> Self {
        Self {
            program: Some(Picked { path, name }),
            prefilled: false,
            ..Self::default()
        }
    }

    pub fn for_rule(rule: Rule, name: String) -> Self {
        let choice = if rule.allow {
            Choice::Allow
        } else {
            Choice::Block
        };
        let outbound = rule.direction == Direction::Outbound;
        Self {
            program: rule.program.clone().map(|path| Picked { path, name }),
            settings: Settings::of(&rule),
            out: if outbound { choice } else { Choice::Unset },
            inn: if outbound { Choice::Unset } else { choice },
            target: Some(rule),
            ..Self::default()
        }
    }

    /// Own settings for one program, on its page. It starts from its rules of Argus.
    pub(super) fn manual(path: PathBuf, name: String, rules: &[Rule]) -> Self {
        let mut form = Self::for_program(path, name);
        form.prefill(rules);
        form.preset = Preset::Custom;
        form.parts = Some(Vec::new());
        form
    }

    /// The other programs of the app that get the same rules. The rest stay as they are.
    pub(super) fn set_parts(&mut self, chosen: Vec<Related>) {
        let Some(program) = &self.program else {
            return;
        };
        let main = Related {
            path: program.path.clone(),
            relative: PathBuf::new(),
            part: Part::Main,
            suggested: true,
        };
        let parts = std::iter::once(main).chain(chosen);
        self.parts = Some(parts.map(|part| (part, true)).collect());
    }

    fn choose(&mut self, path: PathBuf, name: String) {
        self.program = Some(Picked { path, name });
        self.parts = None;
        self.prefilled = false;
        self.picking = false;
    }

    /// Takes over what the rules of Argus for the program already say.
    fn prefill(&mut self, rules: &[Rule]) {
        self.prefilled = true;
        let Some(program) = &self.program else {
            return;
        };
        let fresh = Self::default();
        (self.preset, self.localhost) = (fresh.preset, fresh.localhost);
        (self.out, self.inn, self.settings) = (fresh.out, fresh.inn, fresh.settings);
        let mut existing: Vec<&Rule> = argus_rules(rules, &program.path).collect();
        if existing.is_empty() {
            return;
        }
        if let Some((preset, localhost)) = detect(existing.iter().copied()) {
            (self.preset, self.localhost) = (preset, localhost);
            return;
        }
        self.preset = Preset::Custom;
        // The guard comes from the setting for adapters, next to a rule that allows.
        let is_guarded = |rule: &&Rule| rule.allow && rule.direction == Direction::Outbound;
        let guard =
            existing.iter().any(is_guarded) && existing.iter().any(|rule| is_tunnel_guard(rule));
        if guard {
            existing.retain(|rule| !is_tunnel_guard(rule));
        }
        let choice = |direction| {
            let rule = existing.iter().find(|rule| rule.direction == direction);
            rule.map_or(Choice::Unset, |rule| {
                if rule.allow {
                    Choice::Allow
                } else {
                    Choice::Block
                }
            })
        };
        self.out = choice(Direction::Outbound);
        self.inn = choice(Direction::Inbound);
        if let Some(rule) = existing.first() {
            self.settings = Settings::of(rule);
        }
        if guard {
            self.settings.adapters = AdaptersKind::Tunnel;
        }
    }

    /// Ticks the programs that have rules already, or the suggested ones.
    fn take_parts(&mut self, found: Option<&[Related]>, rules: &[Rule]) {
        let Some(found) = found.filter(|_| self.parts.is_none()) else {
            return;
        };
        let has_rules = |part: &Related| argus_rules(rules, &part.path).next().is_some();
        let is_new = !found.iter().any(has_rules);
        let tick = |part: &Related| {
            let wanted = if is_new {
                part.suggested
            } else {
                has_rules(part)
            };
            (part.clone(), wanted || part.part == Part::Main)
        };
        self.parts = Some(found.iter().map(tick).collect());
    }

    /// The other programs that get the same rules.
    fn chosen_parts(&self) -> impl Iterator<Item = &Related> {
        let parts = self.parts.iter().flatten().skip(1);
        parts.filter(|(_, on)| *on).map(|(part, _)| part)
    }

    /// Whether cable and Wi-Fi are blocked on the assumption that the tunnel is
    /// neither.
    fn needs_virtual_tunnel(&self) -> bool {
        if self.target.is_none() && self.preset != Preset::Custom {
            return self.preset == Preset::TunnelOnly;
        }
        self.settings.adapters == AdaptersKind::Tunnel && self.out == Choice::Allow
    }

    /// What saving would do.
    fn ops(&self, rules: &[Rule], defaults: Defaults) -> Result<Vec<Op>, String> {
        let program = self.program.as_ref().ok_or(t!("Choose a program first."))?;
        if let Some(old) = &self.target {
            let choice = match old.direction {
                Direction::Outbound => self.out,
                Direction::Inbound => self.inn,
            };
            return plan_rule(old, choice == Choice::Allow, &self.settings);
        }
        let choices = [
            (Direction::Outbound, self.out),
            (Direction::Inbound, self.inn),
        ];
        let plan = |path: &Path, name: &str| {
            if self.preset == Preset::Custom {
                plan_program(rules, path, name, choices, &self.settings)
            } else {
                let (preset, localhost) = (self.preset, self.localhost);
                Ok(plan_preset(rules, path, name, preset, localhost, defaults))
            }
        };
        let mut ops = plan(&program.path, &program.name)?;
        for (part, on) in self.parts.iter().flatten().skip(1) {
            ops.extend(if *on {
                let name = format!("{} · {}", program.name, file_name(&part.path));
                plan(&part.path, &name)?
            } else {
                plan_removal(rules, &part.path)
            });
        }
        Ok(ops)
    }
}

/// The rule that a change leaves behind, or takes away.
fn rule_of(op: &Op) -> &Rule {
    match op {
        Op::Create(rule)
        | Op::Recreate(rule)
        | Op::Update { new: rule, .. }
        | Op::Delete(rule)
        | Op::Enable { rule, .. }
        | Op::Move { rule, .. }
        | Op::Copy { rule, .. } => rule,
    }
}

/// "4 new rules, 1 rule will change, 2 rules will be deleted".
fn count_ops(ops: &[Op]) -> String {
    let count = |is: fn(&Op) -> bool| ops.iter().filter(|op| is(op)).count();
    let new = count(|op| matches!(op, Op::Create(_) | Op::Recreate(_)));
    let gone = count(|op| matches!(op, Op::Delete(_)));
    let changed = ops.len() - new - gone;
    let mut parts = Vec::new();
    if new > 0 {
        parts.push(format!("{new} {}", plural(new, "new rule|new rules")));
    }
    if changed > 0 {
        let words = "rule will change|rules will change";
        parts.push(format!("{changed} {}", plural(changed, words)));
    }
    if gone > 0 {
        let words = "rule will be deleted|rules will be deleted";
        parts.push(format!("{gone} {}", plural(gone, words)));
    }
    tf!("Windows rules: {}", parts.join(", "))
}

pub(super) fn list_ops<'a>(ui: &mut Ui, ops: impl IntoIterator<Item = &'a Op>, names: &Names) {
    for op in ops {
        let rule = rule_of(op);
        let (label, gone) = match op {
            Op::Create(_) => (t!("New rule"), false),
            Op::Recreate(_) => (t!("The deleted rule comes back"), false),
            Op::Update { .. } | Op::Move { .. } | Op::Copy { .. } => {
                (t!("The rule will change"), false)
            }
            Op::Enable { on: true, .. } => (t!("The rule will be switched on"), false),
            Op::Enable { on: false, .. } => (t!("The rule will be switched off"), true),
            Op::Delete(_) => (t!("The rule will be deleted"), true),
        };
        let color = match (gone, rule.allow) {
            (true, _) => MUTED,
            (false, true) => GREEN,
            (false, false) => RED,
        };
        ui.label(theme::muted(label));
        ui.add(Label::new(RichText::new(describe(rule, names)).color(color)).wrap());
        ui.add_space(4.0);
    }
}

fn options() -> [(Choice, &'static str); 3] {
    [
        (Choice::Allow, t!("Allow")),
        (Choice::Block, t!("Block")),
        (Choice::Unset, t!("Leave unset")),
    ]
}

impl Dashboard {
    pub(super) fn editor(
        &mut self,
        ui: &mut Ui,
        firewall: &Arc<Firewall>,
        form: &mut Form,
        actions: &mut Vec<Action>,
    ) -> Nav {
        let admin = self.controller.is_administrator();
        let mut navigation = Nav::Stay;
        if !form.prefilled {
            form.prefill(&firewall.rules);
        }
        let title = if form.target.is_some() {
            t!("Change the rule")
        } else {
            t!("Rules for a program")
        };
        theme::row(
            ui,
            |ui| {
                ui.label(theme::title(title));
                ui.label(theme::muted(
                    t!("Choose what the program may do on the network. Below, plain words say what will come of it. Nothing changes until you press “Save”."),
                ));
            },
            |ui| {
                if ui.add(theme::quiet(t!("Cancel"))).clicked() {
                    navigation = Nav::Go(Page::List);
                }
            },
        );
        ui.add_space(4.0);
        self.read_only_banner(ui, admin, actions);
        self.notice_banner(ui);

        let busy = self.loader.is_busy();
        ScrollArea::vertical()
            .id_salt("editor")
            .auto_shrink(false)
            .show(ui, |ui| {
                // Leaves room for the scroll bar.
                ui.set_width(ui.available_width() - 12.0);
                ui.add_enabled_ui(admin && !busy, |ui| {
                    if form.picking {
                        self.picker(ui, form);
                    } else {
                        self.form_body(ui, firewall, form);
                    }
                });
                ui.add_space(12.0);
            });
        navigation
    }

    fn form_body(&mut self, ui: &mut Ui, firewall: &Arc<Firewall>, form: &mut Form) {
        theme::card(ui, |ui| self.program_card(ui, form));
        let Some(program) = &form.program else {
            return;
        };
        if form.target.is_none() {
            let found = self.loader.related(&program.path);
            form.take_parts(found, &firewall.rules);
            if form.parts.as_ref().is_none_or(|parts| parts.len() > 1) {
                theme::card(ui, |ui| parts_card(ui, form));
            }
            theme::card(ui, |ui| presets_card(ui, form));
        }
        if form.target.is_some() || form.preset == Preset::Custom {
            theme::card(ui, |ui| choices_card(ui, form));
            CollapsingHeader::new(
                RichText::new(t!("Adapters, ports, addresses and networks")).color(theme::ACCENT),
            )
            .id_salt("advanced")
            .default_open(true)
            .show(ui, |ui| theme::card(ui, |ui| settings_card(ui, form)));
        }

        let defaults = Defaults::of(firewall);
        let ops = form.ops(&firewall.rules, defaults);
        theme::card(ui, |ui| self.outcome_card(ui, form, &ops));
        let hints = self.hints(firewall);
        let mut dangers: Vec<Risk> = Vec::new();
        for op in ops.iter().flatten() {
            if let Op::Create(rule) | Op::Update { new: rule, .. } = op {
                dangers.extend(risks(rule, &hints));
            }
        }
        dangers.sort_by_key(|risk| *risk as u8);
        dangers.dedup();
        for risk in &dangers {
            theme::notice(ui, RED, |ui| {
                ui.label(risk.text());
            });
        }
        if self.firewall_ui.tunnel_looks_physical && form.needs_virtual_tunnel() {
            theme::notice(ui, RED, |ui| {
                ui.label(
                    t!("To Windows, the adapter of your tunnel looks like an ordinary network card. Blocking cable and Wi-Fi would close the tunnel to the program, too. To let it out only through the tunnel, add it on the “Apps” page."),
                );
            });
        }
        if let Ok(ops) = &ops
            && self.opens_a_way_past_the_vpn(firewall, ops)
        {
            theme::notice(ui, AMBER, |ui| {
                ui.label(
                    t!("At the moment the tunnel client lets no program past the tunnel. With this rule, the program could reach the internet without the tunnel. To prevent that, choose the adapters “Only the tunnel”."),
                );
            });
        }
        let is_complete = form.target.is_some() || form.parts.is_some();
        let ready = is_complete && ops.as_ref().is_ok_and(|ops| !ops.is_empty());
        ui.horizontal(|ui| {
            let text = if dangers.is_empty() {
                t!("Save")
            } else {
                t!("Save anyway")
            };
            if ui.add_enabled(ready, theme::primary(text)).clicked()
                && let Ok(ops) = ops
            {
                self.save(form, ops);
            }
            if self.loader.is_busy() {
                ui.spinner();
            }
        });
    }

    /// "Set up by hand" on the page of a program: what to allow, ports, addresses and
    /// adapters, the rules that will come of it, and "Save".
    pub(super) fn manual_setup(
        &mut self,
        ui: &mut Ui,
        firewall: &Arc<Firewall>,
        form: &mut Form,
        next: Page,
    ) {
        let admin = self.controller.is_administrator();
        let busy = self.loader.is_busy();
        let Some(program) = form
            .program
            .as_ref()
            .map(|p| (p.path.clone(), p.name.clone()))
        else {
            return;
        };
        ui.add_enabled_ui(admin && !busy, |ui| {
            theme::card(ui, |ui| choices_card(ui, form));
            theme::card(ui, |ui| settings_card(ui, form));
        });
        let ops = form.ops(&firewall.rules, Defaults::of(firewall));
        theme::card(ui, |ui| self.outcome_card(ui, form, &ops));
        let hints = self.hints(firewall);
        let mut dangers: Vec<Risk> = Vec::new();
        for op in ops.iter().flatten() {
            if let Op::Create(rule) | Op::Update { new: rule, .. } = op {
                dangers.extend(risks(rule, &hints));
            }
        }
        dangers.sort_by_key(|risk| *risk as u8);
        dangers.dedup();
        for risk in &dangers {
            theme::notice(ui, RED, |ui| {
                ui.label(risk.text());
            });
        }
        if self.firewall_ui.tunnel_looks_physical && form.needs_virtual_tunnel() {
            theme::notice(ui, RED, |ui| {
                ui.label(
                    t!("To Windows, the adapter of your tunnel looks like an ordinary network card. Blocking cable and Wi-Fi would close the tunnel to the program, too. To let it out only through the tunnel, add it on the “Apps” page."),
                );
            });
        }
        if let Ok(ops) = &ops
            && self.opens_a_way_past_the_vpn(firewall, ops)
        {
            theme::notice(ui, AMBER, |ui| {
                ui.label(
                    t!("At the moment the tunnel client lets no program past the tunnel. With this rule, the program could reach the internet without the tunnel. To prevent that, choose the adapters “Only the tunnel”."),
                );
            });
        }
        let ready = admin && !busy && ops.as_ref().is_ok_and(|ops| !ops.is_empty());
        ui.horizontal(|ui| {
            let text = if dangers.is_empty() {
                t!("Save")
            } else {
                t!("Save anyway")
            };
            if ui.add_enabled(ready, theme::primary(text)).clicked()
                && let Ok(ops) = ops
            {
                let message = tf!("Rules for “{}” saved.", program.1);
                self.write_with_undo(ops, message, next);
            }
            ui.label(theme::muted(t!("The change can be taken back")));
        });
    }

    /// The result in plain words, and the rules behind it.
    fn outcome_card(&self, ui: &mut Ui, form: &Form, ops: &Result<Vec<Op>, String>) {
        ui.label(theme::heading(t!("What will come of it"), 16.0));
        ui.add_space(2.0);
        let ops = match ops {
            Ok(ops) => ops,
            Err(error) => {
                ui.label(RichText::new(error).color(RED));
                return;
            }
        };
        let Some(program) = &form.program else {
            return;
        };
        let more = form.chosen_parts().count();
        let who = if more == 0 {
            program.name.clone()
        } else {
            let words = plural(more, "program|programs");
            tf!(
                "{} and {more} more {words} of this app",
                program.name,
                more,
                words
            )
        };
        let is_preset = form.target.is_none() && form.preset != Preset::Custom;
        if is_preset {
            let lines = form.preset.summary(&who, more > 0, form.localhost);
            for (number, line) in lines.into_iter().enumerate() {
                let text = RichText::new(line);
                let text = if number == 0 {
                    text.size(16.0).color(TEXT)
                } else {
                    text.color(theme::SOFT)
                };
                ui.add(Label::new(text).wrap());
            }
        }
        let mut paths = form.chosen_parts().map(|part| &part.path);
        if Home::of(&program.path).is_some() || paths.any(|path| Home::of(path).is_some()) {
            let text = t!(
                "After an update of the program, Argus will move the rules to the new version by itself. It has to be running for that."
            );
            ui.add(Label::new(RichText::new(text).color(theme::SOFT)).wrap());
        }
        if ops.is_empty() {
            ui.label(
                RichText::new(t!(
                    "It is already set up like this, there is nothing to change."
                ))
                .color(MUTED),
            );
            return;
        }
        let names = Names::new(self);
        if is_preset {
            ui.add_space(2.0);
            CollapsingHeader::new(RichText::new(count_ops(ops)).color(theme::ACCENT))
                .id_salt("ops")
                .show(ui, |ui| list_ops(ui, ops, &names));
        } else {
            let own = ops.iter().filter(|op| {
                let rule = rule_of(op);
                rule.program
                    .as_deref()
                    .is_some_and(|p| same_image(p, &program.path))
            });
            list_ops(ui, own, &names);
            if more > 0 {
                let words = plural(more, "other program|other programs");
                ui.label(theme::muted(tf!(
                    "The same for {more} {words}.",
                    more,
                    words
                )));
            }
        }
    }

    /// Whether a rule lets a program out that only the kill switch of the VPN client
    /// keeps in the tunnel.
    fn opens_a_way_past_the_vpn(&self, firewall: &Firewall, ops: &[Op]) -> bool {
        let blocked = |p: &Profile| p.active && p.enabled && !p.outbound_allowed;
        if !firewall.profiles.iter().any(blocked) || !firewall.rules.iter().any(is_vpn_rule) {
            return false;
        }
        let config = self.controller.config();
        // Removed guards are still in the list, but then the new set has its own.
        let existing = firewall.rules.iter().filter(|rule| rule.enabled);
        let guards: Vec<&Rule> = existing
            .chain(ops.iter().map(rule_of))
            .filter(|rule| is_tunnel_guard(rule))
            .filter(|rule| !ops.contains(&Op::Delete((*rule).clone())))
            .collect();
        let is_guarded = |path: &Path| {
            let mut programs = guards.iter().filter_map(|rule| rule.program.as_deref());
            programs.any(|program| same_image(program, path))
        };
        ops.iter().any(|op| {
            let (Op::Create(rule) | Op::Update { new: rule, .. }) = op else {
                return false;
            };
            let is_protected = |path| {
                config.is_some_and(|config| config.images().any(|image| same_image(image, path)))
            };
            rule.allow
                && rule.enabled
                && rule.direction == Direction::Outbound
                && rule.remote_addresses != "LocalSubnet"
                && rule
                    .program
                    .as_deref()
                    .is_some_and(|p| !is_protected(p) && !is_guarded(p))
        })
    }

    fn save(&mut self, form: &Form, ops: Vec<Op>) {
        let Some(program) = &form.program else {
            return;
        };
        let only_removals = ops.iter().all(|op| matches!(op, Op::Delete(_)));
        let message = match (&form.target, only_removals) {
            (Some(_), _) => t!("Rule changed.").to_owned(),
            (None, true) => tf!("Rules for “{}” deleted.", program.name),
            (None, false) => tf!("Rules for “{}” saved.", program.name),
        };
        let key = program.path.to_string_lossy().to_lowercase();
        self.firewall_ui.expanded.insert(key);
        self.firewall_ui.pending = Some(Pending {
            message,
            next: Page::List,
            search: Some(if form.chosen_parts().next().is_some() {
                program.name.clone()
            } else {
                file_name(&program.path)
            }),
            done: Some(ops.clone()),
        });
        self.loader.write_firewall(ops);
    }

    fn program_card(&mut self, ui: &mut Ui, form: &mut Form) {
        ui.label(theme::heading(t!("Program"), 16.0));
        let Some(program) = &form.program else {
            ui.label(theme::muted(
                t!("Which program needs rules? Take it from the list of installed ones, or choose a file."),
            ));
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                if ui.add(theme::primary(t!("Choose from the list"))).clicked() {
                    form.picking = true;
                    form.search.clear();
                }
                if ui.add(theme::quiet(t!("Choose a file…"))).clicked()
                    && let Some(path) = pick_program(t!("Choose a program"))
                {
                    let name = program_name(&path, None);
                    form.choose(path, name);
                }
            });
            return;
        };
        let source = {
            let names = Names::new(self);
            names.icon(&program.path)
        };
        self.loader.load_icon(&source);
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(vec2(40.0, 40.0), Sense::hover());
            self.pictures.paint_icon(ui, rect, &source, &program.name);
            ui.add_space(4.0);
            let change = form.target.is_none();
            let mut picking = false;
            theme::row(
                ui,
                |ui| {
                    ui.add(Label::new(theme::heading(&program.name, 16.0)).truncate());
                    let path = program.path.display().to_string();
                    let text = RichText::new(path).monospace().size(12.0).color(MUTED);
                    ui.add(Label::new(text).truncate());
                },
                |ui| {
                    if change && ui.add(theme::quiet(t!("Another program"))).clicked() {
                        picking = true;
                    }
                },
            );
            if picking {
                form.picking = true;
                form.search.clear();
            }
        });
        if !program.path.is_file() && program.path.is_absolute() {
            ui.label(RichText::new(t!("This file is not on the disk.")).color(AMBER));
        }
    }

    /// The installed programs, and the ones that Argus protects first.
    fn picker(&mut self, ui: &mut Ui, form: &mut Form) {
        let mut search = std::mem::take(&mut form.search);
        match self.picker_for_editor(ui, &mut search) {
            None => form.picking = false,
            Some(Some((path, name))) => form.choose(path, name),
            Some(None) => {}
        }
        form.search = search;
    }
}

/// The ready-made sets, side by side.
fn presets_card(ui: &mut Ui, form: &mut Form) {
    ui.label(theme::heading(t!("What to allow"), 16.0));
    ui.add_space(2.0);
    let gap = 10.0;
    let width = ui.available_width();
    let columns = if width >= 900.0 { 5 } else { 3 };
    let size = vec2(
        ((width - gap * (columns - 1) as f32) / columns as f32).floor(),
        104.0,
    );
    ui.spacing_mut().item_spacing = vec2(gap, gap);
    for row in Preset::ALL.chunks(columns) {
        ui.horizontal(|ui| {
            for preset in row {
                if preset_tile(ui, *preset, form.preset == *preset, size) {
                    form.preset = *preset;
                    form.localhost = *preset != Preset::FullBlock;
                }
            }
        });
    }
    match form.preset {
        Preset::WebOnly | Preset::FullBlock => {
            theme::switch_row(
                ui,
                t!("Allow localhost (127.0.0.1)"),
                t!(
                    "Connections inside the computer. Needed by programs that go through a local proxy"
                ),
                &mut form.localhost,
            );
        }
        Preset::TunnelOnly | Preset::LocalOnly => {
            ui.label(theme::muted(
                t!("This preset does not block connections inside the computer (127.0.0.1), so a local proxy works."),
            ));
        }
        Preset::Custom => {}
    }
}

/// Whether it was clicked.
fn preset_tile(ui: &mut Ui, preset: Preset, selected: bool, size: egui::Vec2) -> bool {
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    let enabled = ui.is_enabled();
    let title = preset.title();
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::Role::RadioButton, enabled, selected, title)
    });
    let (fill, line) = match (selected, response.hovered()) {
        (true, _) => (theme::SELECTED, Stroke::new(1.5, GREEN)),
        (false, true) => (theme::SELECTED, Stroke::new(1.0, theme::STRONG_LINE)),
        (false, false) => (theme::BACKGROUND, Stroke::new(1.0, theme::LINE)),
    };
    let painter = ui.painter();
    painter.rect(rect, 14, fill, line, egui::StrokeKind::Inside);
    if response.has_focus() {
        let stroke = Stroke::new(1.0, theme::ACCENT);
        painter.rect_stroke(rect.expand(2.0), 16, stroke, egui::StrokeKind::Outside);
    }
    let inner = rect.shrink2(vec2(13.0, 12.0));
    let write = |text: &str, font, color, top: f32| {
        let galley = painter.layout(text.to_owned(), font, color, inner.width());
        let height = galley.size().y;
        painter.galley(pos2(inner.left(), top), galley, color);
        top + height
    };
    let color = if selected { theme::BRIGHT } else { TEXT };
    let top = write(title, theme::semibold(14.0), color, inner.top());
    let font = egui::FontId::proportional(12.5);
    write(preset.hint(), font, MUTED, top + 4.0);
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .clicked()
}

/// The other programs of the app, to be protected together.
fn parts_card(ui: &mut Ui, form: &mut Form) {
    ui.label(theme::heading(t!("Programs of this app"), 16.0));
    let Some(parts) = &mut form.parts else {
        ui.horizontal(|ui| {
            ui.spinner();
            ui.label(t!("Looking for services and background processes…"));
        });
        return;
    };
    let count = parts.len() - 1;
    let chosen = parts.iter().skip(1).filter(|(_, on)| *on).count();
    let words = plural(count, "program|programs");
    theme::row(
        ui,
        |ui| {
            ui.label(theme::muted(tf!(
                "Found {count} more {words} next to it. Windows checks each one separately, so all ticked ones get the rules. Ticked: {chosen}.", count, words, chosen)));
        },
        |ui| {
            let all = chosen == count;
            let text = if all {
                t!("Untick all")
            } else {
                t!("Tick all")
            };
            if ui.add(theme::quiet(text)).clicked() {
                for (_, on) in parts.iter_mut().skip(1) {
                    *on = !all;
                }
            }
        },
    );
    ScrollArea::vertical()
        .id_salt("parts")
        .max_height(216.0)
        .auto_shrink([false, true])
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.spacing_mut().interact_size.y = 28.0;
            for (part, on) in parts {
                ui.horizontal(|ui| {
                    let is_main = part.part == Part::Main;
                    let name = part.relative.display().to_string();
                    let text = RichText::new(name).color(if *on { TEXT } else { MUTED });
                    let checkbox = egui::Checkbox::new(on, text);
                    ui.add_enabled(!is_main, checkbox)
                        .on_hover_text(part.path.display().to_string());
                    ui.label(theme::muted(part.part.title()));
                });
            }
        });
}

/// "Internet access" and "Incoming connections".
fn choices_card(ui: &mut Ui, form: &mut Form) {
    ui.label(theme::heading(t!("What to do"), 16.0));
    ui.spacing_mut().item_spacing.y = 10.0;
    let single = form.target.as_ref().map(|rule| rule.direction);
    let options = if single.is_some() {
        &options()[..2]
    } else {
        &options()[..]
    };
    if single != Some(Direction::Inbound) {
        choice_row(
            ui,
            t!("Internet access"),
            t!("The program itself connects to websites and servers"),
            &mut form.out,
            options,
            [
                t!("The program can connect to the network"),
                t!("The program cannot connect to the network. Blocking beats any allow rule"),
                t!(
                    "There will be no rule of its own: other rules and the settings of Windows decide"
                ),
            ],
        );
    }
    if single.is_none() {
        theme::separator(ui);
    }
    if single != Some(Direction::Outbound) {
        choice_row(
            ui,
            t!("Incoming connections"),
            t!("Other computers or programs connect to this one"),
            &mut form.inn,
            options,
            [
                t!("Others can connect to the program"),
                t!("Nobody can connect to the program"),
                t!(
                    "There will be no rule of its own: other rules and the settings of Windows decide"
                ),
            ],
        );
    }
}

fn choice_row(
    ui: &mut Ui,
    title: &str,
    hint: &str,
    value: &mut Choice,
    options: &[(Choice, &str)],
    results: [&str; 3],
) {
    theme::row(
        ui,
        |ui| {
            ui.label(title);
            ui.label(theme::muted(hint));
        },
        |ui| {
            theme::segments(ui, options, value);
        },
    );
    let (text, color) = match value {
        Choice::Allow => (results[0], GREEN),
        Choice::Block => (results[1], RED),
        Choice::Unset => (results[2], MUTED),
    };
    ui.label(RichText::new(text).small().color(color));
}

fn settings_card(ui: &mut Ui, form: &mut Form) {
    ui.spacing_mut().item_spacing.y = 8.0;
    let single = form.target.is_some();
    let settings = &mut form.settings;
    theme::row(
        ui,
        |ui| {
            ui.label(t!("Adapters"));
            ui.label(theme::muted(t!("Which network the connection uses")));
        },
        |ui| {
            let mut options = vec![
                (AdaptersKind::All, t!("All adapters")),
                (AdaptersKind::Physical, t!("Physical (LAN / Wi-Fi)")),
            ];
            if !single && form.out == Choice::Allow {
                options.push((AdaptersKind::Tunnel, t!("Only the tunnel")));
            } else if settings.adapters == AdaptersKind::Tunnel {
                settings.adapters = AdaptersKind::All;
            }
            if settings.adapters == AdaptersKind::Keep {
                options.push((AdaptersKind::Keep, t!("As it is now")));
            }
            theme::segments(ui, &options, &mut settings.adapters);
        },
    );
    let explanation = match settings.adapters {
        AdaptersKind::Tunnel => {
            t!(
                "A second rule will be added: the way past the tunnel, over cable and Wi-Fi, will be closed"
            )
        }
        AdaptersKind::Physical if form.out == Choice::Block => {
            t!("Blocking cable and Wi-Fi does not stop the program from using the tunnel")
        }
        _ => "",
    };
    if !explanation.is_empty() {
        ui.label(RichText::new(explanation).small().color(GREEN));
    }
    theme::separator(ui);
    theme::row(
        ui,
        |ui| {
            ui.label(t!("Ports"));
            ui.label(theme::muted(t!(
                "The numbers that connections use. Websites are ports 80 and 443"
            )));
        },
        |ui| {
            let options = [
                (PortsKind::Any, t!("Any port")),
                (PortsKind::Web, t!("Only websites (80, 443)")),
                (PortsKind::Custom, t!("Own choice")),
            ];
            theme::segments(ui, &options, &mut settings.ports);
        },
    );
    if settings.ports == PortsKind::Web && form.out == Choice::Block {
        ui.label(
            RichText::new(
                t!("This will not block everything: a browser can also open a website over UDP 443. To cut the program off completely, choose “Any port”."),
            )
            .small()
            .color(AMBER),
        );
    }
    if settings.ports == PortsKind::Custom {
        ui.horizontal(|ui| {
            theme::segments(
                ui,
                &[(Proto::Tcp, "TCP"), (Proto::Udp, "UDP")],
                &mut settings.proto,
            );
            let edit = TextEdit::singleline(&mut settings.custom_ports)
                .hint_text(RichText::new(t!("80, 443, 5000-5010 or all")).color(MUTED))
                .desired_width(240.0);
            ui.add(edit);
        });
        if let Err(error) = check_ports(&settings.custom_ports) {
            ui.label(RichText::new(error).small().color(RED));
        }
    }
    theme::separator(ui);
    theme::row(
        ui,
        |ui| {
            ui.label(t!("Addresses"));
            ui.label(theme::muted(t!("Who the program may talk to")));
        },
        |ui| {
            let options = [
                (AddressKind::Any, t!("Any address")),
                (AddressKind::Home, t!("Only the home network")),
                (AddressKind::Custom, t!("Own choice")),
            ];
            theme::segments(ui, &options, &mut settings.addresses);
        },
    );
    if settings.addresses == AddressKind::Custom {
        let edit = TextEdit::singleline(&mut settings.custom_addresses)
            .hint_text(RichText::new(t!("192.168.1.5 or 192.168.1.0/24")).color(MUTED))
            .desired_width(320.0);
        ui.add(edit);
        if let Err(error) = check_addresses(&settings.custom_addresses) {
            ui.label(RichText::new(error).small().color(RED));
        }
    }
    let blocks = form.out == Choice::Block || form.inn == Choice::Block;
    if blocks && settings.addresses == AddressKind::Any {
        theme::switch_row(
            ui,
            t!("Allow localhost (127.0.0.1)"),
            t!(
                "The block will not touch connections inside the computer, for example to a local proxy"
            ),
            &mut settings.localhost,
        );
    }
    theme::separator(ui);
    theme::row(
        ui,
        |ui| {
            ui.label(t!("Networks"));
            ui.label(theme::muted(t!("On which networks the rule applies")));
        },
        |ui| {
            let mut options = vec![
                (NetworkKind::Everywhere, t!("Everywhere")),
                (NetworkKind::Private, t!("Only private")),
                (NetworkKind::Public, t!("Only public")),
            ];
            if settings.networks == NetworkKind::Keep {
                options.push((NetworkKind::Keep, t!("As it is now")));
            }
            theme::segments(ui, &options, &mut settings.networks);
        },
    );
}
