//! One rule: what it says, why it can or cannot be changed, and the buttons for it.

use eframe::egui::{CollapsingHeader, Grid, RichText, ScrollArea, Ui};

use super::{Confirm, Dashboard, Form, Names, Nav, Page, Pending, describe};
use crate::config::{Home, SecureRoute, TunnelSelector, is_other_version, newer_version};
use crate::gui::Action;
use crate::gui::firewall::{
    ARGUS_GROUP, Access, Direction, Firewall, Hints, Op, Rule, Scope, access, origin,
    profile_names, protocol_name, risks, service_name,
};
use crate::gui::theme::{self, AMBER, GREEN, MUTED, RED, TEXT};

impl Dashboard {
    /// What tells the VPN client and Argus from other programs.
    pub(in crate::gui::views) fn hints(&self, firewall: &Firewall) -> Hints {
        let route = self.controller.config().map(|config| &config.route);
        let interface = match route {
            Some(SecureRoute::Tunnel(
                TunnelSelector::Name(name) | TunnelSelector::Prefix(name),
            )) => Some(name.as_str()),
            Some(SecureRoute::Tunnel(TunnelSelector::Auto)) => {
                self.found_tunnel.as_ref().ok().and_then(Option::as_deref)
            }
            _ => None,
        };
        Hints::new(&firewall.rules, interface, std::env::current_exe().ok())
    }

    pub(super) fn rule_page(
        &mut self,
        ui: &mut Ui,
        firewall: &Firewall,
        snapshot: &mut Rule,
        actions: &mut Vec<Action>,
    ) -> Nav {
        let admin = self.controller.is_administrator();
        let names = Names::new(self);
        let mut navigation = Nav::Stay;
        let back = |ui: &mut Ui| ui.add(theme::quiet(t!("Back to all rules"))).clicked();
        let Some(rule) = firewall
            .rules
            .iter()
            .find(|rule| rule.is_same(snapshot))
            .or_else(|| firewall.rules.iter().find(|rule| has_moved(snapshot, rule)))
            .cloned()
        else {
            theme::row(
                ui,
                |ui| {
                    ui.label(theme::title(t!("Rule")));
                },
                |ui| {
                    if back(ui) {
                        navigation = Nav::Go(Page::List);
                    }
                },
            );
            self.notice_banner(ui);
            theme::notice(ui, AMBER, |ui| {
                ui.label(
                    t!("This rule no longer exists, or it has changed. Go back to the list: it is already up to date."),
                );
            });
            return navigation;
        };
        let title = match &rule.scope {
            Scope::Service(name) => tf!("Service: {}", service_name(name)),
            Scope::Store(_) => rule.name.clone(),
            Scope::Users => t!("Certain users").into(),
            Scope::Normal => rule
                .program
                .as_deref()
                .map_or(t!("All programs").into(), |path| names.name(path)),
        };
        theme::row(
            ui,
            |ui| {
                ui.label(theme::title(title));
                ui.label(theme::muted(tf!("Name of the rule: {}", rule.name)));
            },
            |ui| {
                if back(ui) {
                    navigation = Nav::Go(Page::List);
                }
            },
        );
        ui.add_space(4.0);
        self.read_only_banner(ui, admin, actions);
        self.notice_banner(ui);

        ScrollArea::vertical()
            .id_salt("rule")
            .auto_shrink(false)
            .show(ui, |ui| {
                // Leaves room for the scroll bar.
                ui.set_width(ui.available_width() - 12.0);
                let color = if !rule.enabled {
                    MUTED
                } else if rule.allow {
                    GREEN
                } else {
                    RED
                };
                theme::card(ui, |ui| {
                    ui.label(
                        RichText::new(describe(&rule, &names))
                            .size(17.0)
                            .color(TEXT),
                    );
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        theme::dot(ui, color);
                        let state = if rule.enabled {
                            t!("Rule is on")
                        } else {
                            t!("Rule is off")
                        };
                        ui.label(RichText::new(state).color(color));
                        if rule.missing {
                            ui.label(
                                RichText::new(t!(
                                    "The program is missing on the disk, the rule has no effect"
                                ))
                                .color(AMBER),
                            );
                        }
                    });
                    ui.label(theme::muted(origin(&rule)));
                });
                let access = access(&rule);
                if let Access::Locked(reason) | Access::SwitchOnly(reason) = access {
                    theme::notice(ui, AMBER, |ui| {
                        ui.label(reason);
                    });
                }

                self.update_card(ui, &rule, access, admin);

                let busy = self.loader.is_busy();
                ui.add_enabled_ui(admin && !busy, |ui| {
                    let hints = self.hints(firewall);
                    ui.horizontal(|ui| {
                        let can_switch = !matches!(access, Access::Locked(_));
                        let text = if rule.enabled {
                            t!("Switch off")
                        } else {
                            t!("Switch on")
                        };
                        if ui.add_enabled(can_switch, theme::quiet(text)).clicked() {
                            let risky = !risks(&switched(&rule), &hints).is_empty();
                            if risky || matches!(access, Access::SwitchOnly(_)) {
                                self.firewall_ui.confirm = Some(Confirm::Toggle);
                            } else {
                                self.toggle(&rule);
                            }
                        }
                        if access == Access::Full && ui.add(theme::quiet(t!("Change"))).clicked() {
                            let name = rule
                                .program
                                .as_deref()
                                .map_or_else(String::new, |p| names.name(p));
                            navigation =
                                Nav::Go(Page::Editor(Box::new(Form::for_rule(rule.clone(), name))));
                        }
                        if access == Access::Full {
                            let delete = theme::quiet(RichText::new(t!("Delete…")).color(RED));
                            if ui.add(delete).clicked() {
                                self.firewall_ui.confirm = Some(Confirm::Delete);
                            }
                        }
                    });
                    self.confirmation(ui, &rule, &hints);
                });

                ui.add_space(6.0);
                CollapsingHeader::new(RichText::new(t!("Technical details")).color(theme::ACCENT))
                    .id_salt("details")
                    .show(ui, |ui| details(ui, &rule));
            });
        navigation
    }

    /// Whether the rule follows its program into the folder of a new version.
    fn update_card(&mut self, ui: &mut Ui, rule: &Rule, access: Access, admin: bool) {
        let program = rule.program.clone().filter(|_| access == Access::Full);
        let Some(program) = program.filter(|program| Home::of(program).is_some()) else {
            return;
        };
        let newer = newer_version(&program);
        theme::card(ui, |ui| {
            if newer.is_some() {
                let text = t!(
                    "The program was updated into a new folder. This rule points to the old version and does not cover the new one."
                );
                ui.label(RichText::new(text).color(AMBER));
            }
            if rule.grouping == ARGUS_GROUP {
                ui.label(t!("The path is updated automatically"));
                ui.label(theme::muted(
                    t!("When the program is updated into a new folder, Argus will move this rule there."),
                ));
                return;
            }
            let mut on = self.follows(rule);
            let can = admin && self.controller.config().is_some() && !self.loader.is_busy();
            ui.add_enabled_ui(can, |ui| {
                let changed = theme::switch_row(
                    ui,
                    t!("Follow updates of the program"),
                    t!("Every version of it is installed into a new folder. Argus will move the rule there by itself"),
                    &mut on,
                );
                if changed {
                    self.follow_programs(std::slice::from_ref(&program), on);
                }
            });
        });
    }

    /// The question before something that cannot be taken back, or is risky.
    fn confirmation(&mut self, ui: &mut Ui, rule: &Rule, hints: &Hints) {
        let Some(kind) = self.firewall_ui.confirm else {
            return;
        };
        ui.add_space(4.0);
        match kind {
            Confirm::Delete => theme::notice(ui, RED, |ui| {
                ui.label(tf!(
                    "Delete the rule “{}”? This cannot be undone. The program may lose its network access or, on the contrary, get it through other rules.",
                    rule.name
                ));
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    let delete = theme::quiet(RichText::new(t!("Delete")).color(RED));
                    if ui.add(delete).clicked() {
                        self.firewall_ui.confirm = None;
                        self.delete(rule);
                    }
                    if ui.add(theme::quiet(t!("Cancel"))).clicked() {
                        self.firewall_ui.confirm = None;
                    }
                });
            }),
            Confirm::Toggle => theme::notice(ui, RED, |ui| {
                for risk in risks(&switched(rule), hints) {
                    ui.label(risk.text());
                }
                if matches!(access(rule), Access::SwitchOnly(_)) {
                    ui.label(
                        t!("This rule was not created by Argus. Windows or a program uses it, and something may stop working after the switch."),
                    );
                }
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    let word = if rule.enabled {
                        t!("Switch off anyway")
                    } else {
                        t!("Switch on anyway")
                    };
                    if ui.add(theme::quiet(word)).clicked() {
                        self.firewall_ui.confirm = None;
                        self.toggle(rule);
                    }
                    if ui.add(theme::quiet(t!("Cancel"))).clicked() {
                        self.firewall_ui.confirm = None;
                    }
                });
            }),
        }
    }

    fn toggle(&mut self, rule: &Rule) {
        let after = switched(rule);
        let on = after.enabled;
        let word = if on {
            t!("switched on")
        } else {
            t!("switched off")
        };
        self.firewall_ui.pending = Some(Pending {
            message: tf!("Rule “{}” {word}.", rule.name, word),
            next: Page::Rule(Box::new(after)),
            search: None,
            done: None,
        });
        let op = Op::Enable {
            rule: rule.clone(),
            on,
        };
        self.loader.write_firewall(vec![op]);
    }

    fn delete(&mut self, rule: &Rule) {
        self.firewall_ui.pending = Some(Pending {
            message: tf!("Rule “{}” deleted.", rule.name),
            next: Page::List,
            search: None,
            done: None,
        });
        self.loader.write_firewall(vec![Op::Delete(rule.clone())]);
    }
}

/// Whether `rule` is what became of the other one after an update of the program.
fn has_moved(old: &Rule, rule: &Rule) -> bool {
    let (Some(from), Some(to)) = (&old.program, &rule.program) else {
        return false;
    };
    let moved = Rule {
        program: Some(to.clone()),
        ..old.clone()
    };
    rule.is_same(&moved) && is_other_version(from, to)
}

/// The rule after it has been switched.
fn switched(rule: &Rule) -> Rule {
    Rule {
        enabled: !rule.enabled,
        ..rule.clone()
    }
}

/// Everything about the rule, as Windows keeps it.
fn details(ui: &mut Ui, rule: &Rule) {
    let direction = match rule.direction {
        Direction::Outbound => t!("Outbound"),
        Direction::Inbound => t!("Inbound"),
    };
    let action = if rule.allow { t!("Allow") } else { t!("Block") };
    let program = rule
        .program
        .as_ref()
        .map_or(t!("any program").into(), |path| path.display().to_string());
    let mut facts = vec![
        (t!("Name"), rule.raw_name.clone()),
        (t!("Program"), program),
        (t!("Direction"), direction.into()),
        (t!("Action"), action.into()),
        (t!("Protocol"), protocol_name(rule.protocol)),
        (t!("Local ports"), rule.local_ports.clone()),
        (t!("Remote ports"), rule.remote_ports.clone()),
        (t!("Local addresses"), rule.local_addresses.clone()),
        (t!("Remote addresses"), rule.remote_addresses.clone()),
        (t!("Adapters"), rule.interface_types.clone()),
        (t!("Networks"), profile_names(rule.profiles)),
    ];
    if let Scope::Service(name) = &rule.scope {
        facts.insert(2, (t!("Service"), name.clone()));
    }
    if !rule.icmp.is_empty() {
        facts.push((t!("ICMP types"), rule.icmp.clone()));
    }
    if !rule.grouping.is_empty() {
        facts.push((t!("Group"), rule.grouping.clone()));
    }
    if !rule.description.is_empty() {
        facts.push((t!("Description"), rule.description.clone()));
    }
    if rule.policy {
        facts.push((t!("Source"), t!("group policy").into()));
    }
    theme::card(ui, |ui| {
        Grid::new("facts")
            .num_columns(2)
            .spacing([16.0, 6.0])
            .show(ui, |ui| {
                for (name, value) in facts {
                    ui.label(theme::muted(name));
                    ui.label(RichText::new(value).monospace().size(12.5));
                    ui.end_row();
                }
            });
    });
}
