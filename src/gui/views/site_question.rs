//! Asks before a site rule opens more than it does now. The browser extension wants it,
//! but any program of the user can ask in its name, so only a click here counts.

use std::time::Duration;

use eframe::egui::{self, Color32, Frame, Id, Margin, Modal, RichText, Stroke, Ui};

use super::super::theme::{self, AMBER, LINE, MUTED, PANEL, Pictures, RED, SELECTED, STRONG_LINE};
use super::Dashboard;
use crate::config::{SiteRule, rule_for};
use crate::geo_sync::country_name;

/// The question may appear under the pointer in the middle of a click.
const TOO_SOON: Duration = Duration::from_millis(800);

impl Dashboard {
    pub(super) fn show_site_question(&mut self, ctx: &egui::Context) {
        let Some(question) = &self.site_question else {
            return;
        };
        let plan = &question.plan;
        let domain = plan.domain();
        let title = match (&plan.before, &plan.after) {
            (_, None) => tf!("Delete the rule for {domain}?", domain),
            (Some(_), Some(_)) => tf!("Change the rule for {domain}?", domain),
            (None, Some(_)) => tf!("Add a rule for {domain}?", domain),
        };
        let browser = question.browser.as_deref().and_then(|image| {
            let name = image.file_name()?;
            Some(name.to_string_lossy().into_owned())
        });
        // What decides about the site now: a rule of its own, or one above it.
        let now = plan
            .before
            .as_ref()
            .or_else(|| rule_for(&question.before, domain));
        let moved = plan
            .after
            .as_ref()
            .is_some_and(|after| after.domain != domain);
        let ready = question.asked.elapsed() >= TOO_SOON;
        if !ready {
            ctx.request_repaint_after(TOO_SOON);
        }
        let frame = Frame::new()
            .fill(PANEL)
            .stroke(Stroke::new(1.0, STRONG_LINE))
            .corner_radius(20)
            .inner_margin(24);
        let modal = Modal::new(Id::unique("site_question"))
            .backdrop_color(Color32::from_black_alpha(150))
            .frame(frame);
        let mut yes = false;
        let mut no = false;
        let pictures = &mut self.pictures;
        let response = modal.show(ctx, |ui| {
            ui.set_width(520.0);
            ui.label(theme::heading(title, 20.0));
            ui.add_space(8.0);
            ui.label(match browser {
                Some(browser) => tf!("The Argus extension in {browser} asks for it.", browser),
                None => t!("The Argus extension in a browser asks for it.").into(),
            });
            ui.add_space(12.0);
            show_rule(ui, pictures, t!("Now"), now);
            ui.add_space(8.0);
            show_rule(ui, pictures, t!("Afterwards"), plan.after.as_ref());
            if moved {
                ui.add_space(8.0);
                let text = tf!("{domain} itself then opens at any exit.", domain);
                ui.label(RichText::new(text).color(AMBER));
            }
            ui.add_space(12.0);
            ui.label(
                RichText::new(t!(
                    "Agree only if you have just done this in the browser yourself. Another program could ask in the name of the extension."
                ))
                .color(MUTED),
            );
            ui.add_space(16.0);
            ui.add_enabled_ui(ready, |ui| {
                ui.horizontal(|ui| {
                    if plan.after.is_some() {
                        yes = ui.add(theme::primary(t!("Allow the change"))).clicked();
                    } else {
                        let delete = RichText::new(t!("Delete the rule")).color(RED);
                        yes = ui.add(theme::quiet(delete)).clicked();
                    }
                    no = ui.add(theme::quiet(t!("Leave as it is"))).clicked();
                });
            });
        });
        if yes {
            self.confirm_site_change();
        } else if no || (ready && response.should_close()) {
            self.refuse_site_change(t!("refused in the window of Argus"));
        }
    }
}

/// A rule in words, or that there is none.
fn show_rule(ui: &mut Ui, pictures: &mut Pictures, when: &str, rule: Option<&SiteRule>) {
    Frame::new()
        .fill(SELECTED)
        .stroke(Stroke::new(1.0, LINE))
        .corner_radius(14)
        .inner_margin(Margin::symmetric(16, 12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(theme::muted(when));
            let Some(rule) = rule else {
                ui.label(RichText::new(t!("Opens at any exit")).color(AMBER));
                return;
            };
            let domain = &rule.domain;
            ui.label(RichText::new(if rule.subdomains {
                tf!("{domain} and all its subdomains, only at:", domain)
            } else {
                tf!("{domain} without its subdomains, only at:", domain)
            }));
            if rule.allowed_ips.is_empty() && rule.allowed_countries.is_empty() {
                ui.label(t!("no exit at all"));
            }
            ui.horizontal_wrapped(|ui| {
                for saved in &rule.allowed_ips {
                    if saved.country.is_some() {
                        pictures.flag(ui, saved.country.as_deref(), 14.0);
                    }
                    ui.label(RichText::new(saved.ip.to_string()).strong());
                    if !saved.name.is_empty() {
                        ui.label(theme::muted(saved.name.as_str()));
                    }
                    ui.add_space(8.0);
                }
                for country in &rule.allowed_countries {
                    pictures.flag(ui, Some(country), 14.0);
                    let name = country_name(country);
                    ui.label(RichText::new(tf!("any exit in: {name}", name)).strong());
                    ui.add_space(8.0);
                }
            });
        });
}
