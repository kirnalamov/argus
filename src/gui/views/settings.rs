//! What applies to all apps: the way out, the exit and general rules.

mod desktop;

pub use desktop::DesktopUi;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use eframe::egui::{self, ComboBox, Grid, RichText, TextEdit, Ui, vec2};

use self::desktop::PICTURE;
use super::{Action, Dashboard, countries, pick_program};
use crate::backend::SecurePath;
use crate::config::{Config, HomeRegion, OnAgentExit, SecureRoute, TunnelSelector};
use crate::geo_sync::{self, country_name};
use crate::gui::autostart::Autostart;
use crate::gui::clock;
use crate::gui::controller::default_file;
use crate::gui::draft::{Draft, Mode};
use crate::gui::theme::{self, AMBER, GREEN, MUTED};
use crate::gui::tips;
use crate::lang::{self, Language};
use crate::supervisor::AgentState;

/// Below this width the picture of the desktop would leave too little room.
const WIDE: f32 = 980.0;

const ADAPTER_REFRESH: Duration = Duration::from_secs(3);

impl Dashboard {
    pub(super) fn settings(&mut self, ui: &mut Ui, state: &AgentState, actions: &mut Vec<Action>) {
        let now = Instant::now();
        if self
            .adapters_read
            .is_none_or(|read| now - read > ADAPTER_REFRESH)
        {
            self.adapters_read = Some(now);
            if let Ok(adapters) = self.controller.backend().tunnel_candidates() {
                self.adapters = adapters;
            }
            self.find_tunnel();
        }
        ui.label(theme::title(t!("Settings")));
        ui.label(theme::muted(t!(
            "These apply to all apps. The rules of a single app are on the “Apps” page."
        )));
        ui.add_space(8.0);
        // Leaves room for the scroll bar.
        let width = ui.available_width() - 12.0;
        let shows_picture = width >= WIDE;
        let column = if shows_picture {
            width - PICTURE - 32.0
        } else {
            width
        };
        ui.horizontal_top(|ui| {
            let layout = egui::Layout::top_down(egui::Align::Min);
            ui.allocate_ui_with_layout(vec2(column, 0.0), layout, |ui| {
                ui.set_width(column);
                self.all_settings(ui, actions);
            });
            if shows_picture {
                ui.add_space(24.0);
                ui.allocate_ui_with_layout(vec2(PICTURE, 0.0), layout, |ui| {
                    self.desktop_picture(ui, state);
                });
            }
        });
    }

    /// What the automatic choice comes to at the moment.
    pub(in crate::gui) fn find_tunnel(&mut self) {
        let auto = SecureRoute::Tunnel(TunnelSelector::Auto);
        let found = self.controller.backend().find_path(&auto);
        self.found_tunnel = match found {
            Ok(Some(SecurePath::Tunnel(tunnel))) => Ok(Some(tunnel.name)),
            Ok(_) => Ok(None),
            Err(error) => Err(error.to_string()),
        };
    }

    fn all_settings(&mut self, ui: &mut Ui, actions: &mut Vec<Action>) {
        theme::card(ui, |ui| {
            self.language_settings(ui, actions);
            theme::separator(ui);
            if tips::row(ui) {
                self.tips.open();
            }
        });
        let editable = self.controller.is_administrator();
        ui.add_enabled_ui(editable, |ui| {
            if let Some(config) = self.controller.config().cloned() {
                theme::card(ui, |ui| self.home_settings(ui, &config, actions));
            }
            theme::card(ui, |ui| {
                route_settings(ui, &mut self.draft, &self.adapters, &self.found_tunnel);
            });
            theme::card(ui, |ui| exit_settings(ui, &mut self.draft));
            self.draft_buttons(ui, actions);
            if cfg!(windows) && self.controller.config().is_some() {
                theme::card(ui, |ui| self.start_settings(ui));
            }
            if let Some(config) = self.controller.config().cloned() {
                theme::card(ui, |ui| self.update_settings(ui, &config, actions));
            }
            if let Some(config) = self.controller.config() {
                theme::card(ui, |ui| policy_settings(ui, config, actions));
            }
        });
        let file = self.controller.file().display();
        ui.label(theme::muted(tf!("Settings file: {file}", file)));
        ui.label(theme::muted(
            t!("Flags: Twemoji, © Twitter, Inc and other contributors, CC BY 4.0. Fonts: Geologica and Golos Text, OFL 1.1."),
        ));
    }

    /// Takes effect at once, and is saved if there are settings already.
    fn language_settings(&mut self, ui: &mut Ui, actions: &mut Vec<Action>) {
        let before = lang::current();
        let mut language = before;
        theme::row(
            ui,
            |ui| {
                // In the middle of the taller switch.
                ui.add_space(14.0);
                ui.label(theme::heading(t!("Language"), 16.0));
            },
            |ui| {
                let options = Language::ALL.map(|language| (language, language.name()));
                theme::segments(ui, &options, &mut language);
            },
        );
        if language == before {
            return;
        }
        lang::choose(language);
        self.countries = None;
        self.desktop_ui.speak(language);
        self.look_around();
        if let Some(config) = self.controller.config()
            && self.controller.is_administrator()
        {
            let mut config = config.clone();
            config.desktop.language = Some(language);
            actions.push(Action::Commit(Box::new(config)));
        }
    }

    /// Starting with Windows. Takes effect at once.
    fn start_settings(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        let wake = move || ctx.request_repaint();
        self.autostart.update(wake.clone());
        ui.label(theme::heading(t!("Startup"), 16.0));
        let state = self.autostart.state.clone();
        let was_on = matches!(state, Some(Ok(Autostart::On | Autostart::OtherVersion)));
        let mut on = was_on;
        let mut renew = false;
        let can = self.autostart.state.is_some() && !self.autostart.is_busy();
        ui.add_enabled_ui(can, |ui| {
            theme::switch_row(
                ui,
                t!("Start with Windows"),
                t!("Argus starts when you sign in: without a window, with its icon in the tray and with administrator rights"),
                &mut on,
            );
            if state == Some(Ok(Autostart::OtherVersion)) {
                theme::row(
                    ui,
                    |ui| {
                        let text = t!("Another version of Argus starts with Windows");
                        ui.label(RichText::new(text).color(AMBER));
                    },
                    |ui| renew = ui.add(theme::quiet(t!("Replace with this one"))).clicked(),
                );
            }
        });
        match &state {
            Some(Err(error)) => {
                ui.label(RichText::new(error).color(AMBER));
            }
            _ if was_on => {
                ui.label(theme::muted(
                    t!("A copy in the folder Program Files\\Argus is started: no other program can replace it there."),
                ));
            }
            _ => {}
        }
        if on != was_on || renew {
            let file = self.controller.file();
            let file = (default_file().as_deref() != Some(file)).then(|| file.to_owned());
            self.autostart.set(on, file, wake);
        }
    }

    /// The user's own region. Takes effect at once.
    fn home_settings(&mut self, ui: &mut Ui, config: &Config, actions: &mut Vec<Action>) {
        ui.label(theme::heading(t!("Your usual region"), 18.0));
        ui.label(theme::muted(
            t!("Argus gives this time and region back to Windows when you switch protection off. Your clock on the screen shows them, too."),
        ));
        ui.add_space(2.0);
        let mut home = config.home.clone();
        let mut own = home.is_some();
        let options = [
            (false, t!("As it was in Windows")),
            (true, t!("Choose my own")),
        ];
        if theme::segments(ui, &options, &mut own) {
            home = own.then(|| self.suggested_home()).flatten();
        }
        match &mut home {
            Some(home) => {
                ui.horizontal(|ui| {
                    let half = (ui.available_width() - 12.0) / 2.0;
                    self.home_country(ui, half, home);
                    zone_choice(ui, half, home);
                });
            }
            None => {
                if let Some(own) = &self.own {
                    let country = own.country.as_deref().map(country_name);
                    let words: Vec<_> = [Some(own.city.clone()), country]
                        .into_iter()
                        .flatten()
                        .filter(|word| !word.is_empty())
                        .collect();
                    ui.horizontal(|ui| {
                        self.pictures.flag(ui, own.country.as_deref(), 18.0);
                        ui.label(words.join(", "));
                    });
                }
            }
        }
        ui.add_space(4.0);
        let desktop = self.desktop_switches(ui);
        let desktop = desktop.unwrap_or_else(|| config.desktop.clone());
        if home != config.home || desktop != config.desktop {
            actions.push(Action::Commit(Box::new(Config {
                home,
                desktop,
                ..config.clone()
            })));
        }
    }

    /// What Windows was set to, for a start.
    fn suggested_home(&self) -> Option<HomeRegion> {
        let own = self.own.as_ref();
        let country = own.and_then(|own| own.country.clone());
        let country = country.unwrap_or_else(|| "RU".into());
        let zone = own.and_then(|own| geo_sync::zone_named(&own.zone, Some(&country)));
        let zone = zone.or_else(|| usual_zone(&country))?;
        Some(HomeRegion {
            timezone: zone.into(),
            country,
        })
    }

    fn home_country(&mut self, ui: &mut Ui, width: f32, home: &mut HomeRegion) {
        ui.allocate_ui(vec2(width, 40.0), |ui| {
            self.pictures.flag(ui, Some(&home.country), 20.0);
            let countries = self.countries.get_or_insert_with(countries::sorted);
            let width = ui.available_width() - 8.0;
            let current = Some(&home.country[..]);
            let pictures = &mut self.pictures;
            let chosen = countries::choice(ui, "home country", width, current, countries, pictures);
            if let Some(code) = chosen.filter(|code| *code != home.country)
                && let Some(zone) = usual_zone(code)
            {
                home.country = code.to_owned();
                home.timezone = zone.to_owned();
            }
        });
    }

    fn draft_buttons(&mut self, ui: &mut Ui, actions: &mut Vec<Action>) {
        let config = self.controller.config();
        let saved = config.map(Draft::new);
        let changed = saved.as_ref() != Some(&self.draft);
        if !changed {
            return;
        }
        ui.horizontal(|ui| {
            let text = if config.is_some() {
                t!("Save and apply")
            } else {
                t!("Save and switch protection on")
            };
            if ui.add(theme::primary(text)).clicked() {
                match self.draft.build(config) {
                    Ok(mut new) => {
                        // Chosen before there was a file to keep it in.
                        if config.is_none() && lang::current() != Language::of_system() {
                            new.desktop.language = Some(lang::current());
                        }
                        actions.push(Action::Commit(Box::new(new)));
                    }
                    Err(error) => self.error = Some(error),
                }
            }
            if let Some(saved) = saved {
                if ui.add(theme::quiet(t!("Discard"))).clicked() {
                    self.draft = saved;
                }
                ui.label(theme::muted(t!(
                    "The apps will freeze for a moment while the new exit is checked."
                )));
            }
        });
    }
}

fn zone_choice(ui: &mut Ui, width: f32, home: &mut HomeRegion) {
    let mut zones = geo_sync::zones_of(&home.country);
    let selected = clock::describe_zone(&home.timezone);
    ui.add_enabled_ui(zones.len() > 1, |ui| {
        ComboBox::from_id_salt("home zone")
            .selected_text(selected)
            .width(width - 8.0)
            .show_ui(ui, |ui| {
                zones.sort_by_key(|zone| clock::offset(zone));
                for zone in zones {
                    let is_current = home.timezone == zone;
                    let name = clock::describe_zone(zone);
                    if ui.selectable_label(is_current, name).clicked() {
                        home.timezone = zone.to_owned();
                    }
                }
            });
    });
}

/// Where most people of a country live.
fn usual_zone(country: &str) -> Option<&'static str> {
    let zones = geo_sync::zones_of(country);
    let usual = match country {
        "AU" => "Australia/Sydney",
        "CA" => "America/Toronto",
        "RU" => "Europe/Moscow",
        "US" => "America/New_York",
        _ => "",
    };
    let usual = zones.iter().find(|zone| **zone == usual);
    usual.or(zones.first()).copied()
}

/// Which tunnel the automatic choice has found.
fn found_line(ui: &mut Ui, found: &Result<Option<String>, String>) {
    let (color, text) = match found {
        Ok(Some(name)) => (GREEN, tf!("Found: {name}", name)),
        Ok(None) => (
            AMBER,
            t!("No known tunnel is connected. Connect it, or switch this off and choose the adapter.")
                .to_owned(),
        ),
        Err(error) => (AMBER, super::sentence(error)),
    };
    ui.horizontal_wrapped(|ui| {
        theme::dot(ui, color);
        ui.label(RichText::new(text).color(color));
    });
}

fn route_settings(
    ui: &mut Ui,
    draft: &mut Draft,
    adapters: &[String],
    found: &Result<Option<String>, String>,
) {
    ui.label(theme::heading(t!("Connection"), 16.0));
    let options = [
        (Mode::Tunnel, t!("Tunnel")),
        (Mode::Proxy, t!("Proxy on this computer")),
    ];
    theme::segments(ui, &options, &mut draft.mode);
    ui.add_space(2.0);
    match draft.mode {
        Mode::Tunnel => {
            theme::switch_row(
                ui,
                t!("Find the tunnel automatically"),
                t!("Argus knows the adapters of common programs by their names"),
                &mut draft.auto,
            );
            if draft.auto {
                found_line(ui, found);
                return;
            }
            ui.horizontal(|ui| {
                ui.label(t!("Tunnel adapter"));
                ui.add(TextEdit::singleline(&mut draft.interface).desired_width(220.0));
                ComboBox::from_id_salt("adapters")
                    .selected_text(t!("Choose an active one"))
                    .width(190.0)
                    .show_ui(ui, |ui| {
                        if adapters.is_empty() {
                            ui.label(t!("There is none. Connect the tunnel first."));
                        }
                        for adapter in adapters {
                            let selected = draft.interface == *adapter;
                            if ui.selectable_label(selected, adapter).clicked() {
                                draft.interface.clone_from(adapter);
                            }
                        }
                    });
            });
            theme::switch_row(
                ui,
                t!("Any adapter whose name starts like this will do"),
                t!("For tunnels that give their adapter a new name with every connection"),
                &mut draft.is_prefix,
            );
        }
        Mode::Proxy => {
            theme::switch_row(
                ui,
                t!("Take the address from the proxy settings of Windows"),
                "",
                &mut draft.system_proxy,
            );
            if !draft.system_proxy {
                ui.horizontal(|ui| {
                    ui.label(t!("Address"));
                    ui.add(TextEdit::singleline(&mut draft.proxy_url).desired_width(260.0));
                });
            }
            path_field(
                ui,
                t!("Program of the proxy"),
                &mut draft.proxy_process,
                || pick_program(t!("Choose the program of the proxy")),
            );
            ui.label(theme::muted(
                t!("Only this program will be able to answer on the port. Switch the proxy on in the apps themselves as well, also for DNS."),
            ));
        }
    }
}

fn exit_settings(ui: &mut Ui, draft: &mut Draft) {
    ui.label(theme::heading(t!("Exit to the internet"), 16.0));
    theme::switch_row(
        ui,
        t!("Time zone and region of the exit"),
        t!(
            "Windows will show the time and region of the country that you exit from. When Argus is closed, yours come back"
        ),
        &mut draft.geo_sync,
    );
    if draft.geo_sync {
        path_field(ui, t!("Address database"), &mut draft.database, || {
            rfd::FileDialog::new()
                .set_title(t!("Choose the address database"))
                .add_filter(t!("MaxMind database"), &["mmdb"])
                .pick_file()
        });
        ui.label(theme::muted(
            t!("Optional. It helps to guess the time zone in countries that have several, and the country of IPs typed by hand."),
        ));
    }
    ui.add_space(4.0);
    theme::switch_row(
        ui,
        t!("Allow a single exit for all apps"),
        t!("With any other exit, all apps freeze at once"),
        &mut draft.verify,
    );
    if draft.verify {
        Grid::new("rules").num_columns(2).show(ui, |ui| {
            for (name, text, example) in [
                (t!("Country code"), &mut draft.country, "NL"),
                (t!("Network number (ASN)"), &mut draft.asn, "64500"),
                (t!("Check every, seconds"), &mut draft.interval, "30"),
                (t!("Checking service"), &mut draft.verify_url, "https://"),
            ] {
                ui.label(name);
                ui.add(
                    TextEdit::singleline(text)
                        .hint_text(RichText::new(example).color(MUTED))
                        .desired_width(280.0),
                );
                ui.end_row();
            }
        });
        ui.label(theme::muted(
            t!("Checking the network number needs a service that reports it, for example https://ipinfo.io/json."),
        ));
    }
}

fn path_field(ui: &mut Ui, name: &str, text: &mut String, pick: impl Fn() -> Option<PathBuf>) {
    ui.horizontal(|ui| {
        ui.label(name);
        ui.add(TextEdit::singleline(text).desired_width(340.0));
        if ui.add(theme::quiet(t!("Choose…"))).clicked()
            && let Some(path) = pick()
        {
            *text = path.display().to_string();
        }
    });
}

/// These take effect at once, unlike the text fields above.
fn policy_settings(ui: &mut Ui, config: &Config, actions: &mut Vec<Action>) {
    ui.spacing_mut().item_spacing.y = 12.0;
    ui.label(theme::heading(t!("General rules"), 16.0));
    let mut policy = config.policy.clone();
    let hint = if matches!(config.route, SecureRoute::Tunnel(_)) {
        t!(
            "Windows itself looks up the addresses of websites for the apps. Without this, queries can go past the tunnel"
        )
    } else {
        t!(
            "Direct DNS is always closed to the apps. With this on, all other programs that do not use the proxy are left without DNS, too"
        )
    };
    let title = t!("Block DNS past the tunnel for all programs");
    theme::switch_row(ui, title, hint, &mut policy.guard_dns);
    theme::switch_row(
        ui,
        t!("Access to programs on this computer"),
        t!("Address 127.0.0.1. This can be changed for each app separately"),
        &mut policy.allow_loopback,
    );
    let mut terminate = policy.on_agent_exit == OnAgentExit::Terminate;
    theme::switch_row(
        ui,
        t!("Close the apps together with Argus"),
        t!(
            "They will not be left unprotected, but unsaved work in them will be lost. This can be changed for each app separately"
        ),
        &mut terminate,
    );
    policy.on_agent_exit = if terminate {
        OnAgentExit::Terminate
    } else {
        OnAgentExit::Release
    };
    if policy != config.policy {
        actions.push(Action::Commit(Box::new(Config {
            policy,
            ..config.clone()
        })));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_country_has_a_usual_zone() {
        assert_eq!(usual_zone("RU"), Some("Europe/Moscow"));
        assert_eq!(usual_zone("US"), Some("America/New_York"));
        assert_eq!(usual_zone("DE"), Some("Europe/Berlin"));
        let without = geo_sync::countries().filter(|code| usual_zone(code).is_none());
        assert!(without.count() <= 3);
    }
}
