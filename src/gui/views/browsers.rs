//! The browsers with the extension of Argus, and the rules for sites. A click here is
//! the word of the user, so nothing is asked again as it is for the extension.

use std::path::{Path, PathBuf};

use eframe::egui::{
    self, Color32, FontId, Frame, Id, Label, Layout, Margin, Modal, Rect, RichText, ScrollArea,
    Sense, Stroke, TextEdit, Ui, pos2, vec2,
};

use super::{Action, Dashboard, copy_button, countries, entry, file_name, scroll};
use crate::browser::extension::MANIFEST;
use crate::config::{Config, SavedIp, SiteRule, normalize_domain, same_image};
use crate::geo_sync::{ExitLocation, country_name};
use crate::gui::theme::{self, AMBER, GREEN, LINE, MUTED, PANEL, RED, STRONG_LINE, TEXT};
use crate::supervisor::{AgentState, Status};

/// How the extension is installed and used.
const INSTRUCTIONS: &str =
    "https://github.com/kirnalamov/argus/blob/main/extension/README.md#install";

/// Browsers that Argus registers itself with: the file, the name, and the page where
/// extensions are added.
const KNOWN: [(&str, &str, &str); 4] = [
    ("chrome.exe", "Google Chrome", "chrome://extensions"),
    ("msedge.exe", "Microsoft Edge", "edge://extensions"),
    ("brave.exe", "Brave", "brave://extensions"),
    (
        "firefox.exe",
        "Firefox",
        "about:debugging#/runtime/this-firefox",
    ),
];
const FIREFOX: usize = 3;

/// What the page remembers between frames.
#[derive(Default)]
pub struct BrowsersUi {
    /// The domain of the rule that is shown.
    selected: Option<String>,
    /// The site being typed in, and what is wrong with it.
    adding: Option<(String, Option<String>)>,
    /// The field for the site has just come up and wants the keyboard.
    focus: bool,
    /// Deleting the rule waits for a second click.
    confirm_delete: bool,
    /// The browser whose instructions are shown, by its place in [`KNOWN`].
    help: Option<usize>,
}

/// One browser on this computer.
#[derive(Debug, PartialEq, Eq)]
struct Seen {
    name: String,
    path: PathBuf,
    /// Its place in [`KNOWN`].
    known: Option<usize>,
    connected: bool,
    protected: bool,
}

/// The installed browsers that Argus knows, and any other whose extension is connected.
fn browsers<'a>(
    installed: impl Iterator<Item = &'a Path>,
    connected: &'a [PathBuf],
    protected: impl Fn(&Path) -> bool,
) -> Vec<Seen> {
    let mut seen: Vec<Seen> = Vec::new();
    for path in connected.iter().map(PathBuf::as_path).chain(installed) {
        let file = file_name(path);
        let known = KNOWN.iter().position(|k| k.0.eq_ignore_ascii_case(&file));
        let is_connected = connected.iter().any(|c| same_image(c, path));
        let is_new = !seen.iter().any(|s| same_image(&s.path, path));
        if is_new && (known.is_some() || is_connected) {
            seen.push(Seen {
                name: known.map_or(file, |known| KNOWN[known].1.to_owned()),
                path: path.to_owned(),
                known,
                connected: is_connected,
                protected: protected(path),
            });
        }
    }
    seen.sort_by_key(|browser| browser.known.unwrap_or(KNOWN.len()));
    seen
}

/// Whether a site opens at the moment, in words.
fn standing(state: &AgentState, rule: &SiteRule) -> (&'static str, Color32) {
    let checked = matches!(state.status, Status::Protected | Status::Locked);
    match state.exit.as_ref().filter(|_| checked) {
        _ if rule.allowed_ips.is_empty() && rule.allowed_countries.is_empty() => {
            (t!("Closed: no exit is allowed"), AMBER)
        }
        None => (t!("Closed: the exit is not known"), AMBER),
        Some(exit) if rule.allows(exit.ip, Some(&exit.country)) => (t!("Opens now"), GREEN),
        Some(_) => (t!("Closed: the exit does not fit"), AMBER),
    }
}

impl Dashboard {
    pub(super) fn browsers(&mut self, ui: &mut Ui, state: &AgentState, actions: &mut Vec<Action>) {
        let config = self.controller.config().cloned();
        let editable = self.controller.is_administrator() && config.is_some();
        theme::row(
            ui,
            |ui| {
                ui.label(theme::title(t!("Browsers")));
                ui.label(theme::muted(t!(
                    "At which exit sites open. Works in browsers with the Argus extension."
                )));
            },
            |ui| {
                let button = theme::primary(t!("Add a site"));
                if ui.add_enabled(editable, button).clicked() {
                    self.browsers_ui.adding = Some(Default::default());
                    self.browsers_ui.focus = true;
                }
            },
        );
        ui.add_space(8.0);
        self.browser_cards(ui, config.as_ref());
        self.show_browser_help(ui.ctx());
        let Some(config) = config else {
            ui.label(theme::muted(t!(
                "Choose a tunnel or proxy in the settings first."
            )));
            return;
        };
        ui.add_enabled_ui(editable, |ui| {
            self.new_site(ui, state, &config, actions);
            if config.sites.is_empty() {
                if self.browsers_ui.adding.is_none() {
                    no_sites(ui);
                }
                return;
            }
            self.sites(ui, state, &config, actions);
        });
    }

    fn browser_cards(&mut self, ui: &mut Ui, config: Option<&Config>) {
        let catalog = self.loader.catalog.as_ref().and_then(|c| c.as_ref().ok());
        let programs: Vec<(PathBuf, String)> = catalog
            .into_iter()
            .flatten()
            .map(|program| (program.path.clone(), program.icon.clone()))
            .collect();
        let connected = self.browsers.as_ref().map(|b| b.connected());
        let seen = browsers(
            programs.iter().map(|(path, _)| path.as_path()),
            &connected.unwrap_or_default(),
            |path| config.is_some_and(|c| c.images().any(|image| same_image(image, path))),
        );
        if seen.is_empty() {
            let text = if self.loader.catalog.is_none() {
                t!("Looking for browsers…")
            } else {
                t!(
                    "No browser that the extension works in was found: Chrome, Edge, Brave or Firefox."
                )
            };
            ui.label(theme::muted(text));
            ui.add_space(8.0);
            return;
        }
        let gap = 12.0;
        let columns = 3;
        let width = (ui.available_width() - gap * (columns - 1) as f32) / columns as f32;
        for line in seen.chunks(columns) {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                for browser in line {
                    let icon = programs
                        .iter()
                        .find(|(path, _)| same_image(path, &browser.path))
                        .map_or_else(|| browser.path.display().to_string(), |(_, i)| i.clone());
                    self.browser_card(ui, browser, &icon, width);
                }
            });
            ui.add_space(4.0);
        }
        ui.add_space(8.0);
    }

    fn browser_card(&mut self, ui: &mut Ui, browser: &Seen, icon: &str, width: f32) {
        let (text, color, hint) = match (browser.connected, browser.protected) {
            (true, true) => (
                t!("Connected"),
                GREEN,
                t!("The extension gets the exit and the rules from Argus."),
            ),
            (true, false) => (
                t!("Connected · not protected itself"),
                AMBER,
                t!(
                    "The browser is not among the protected apps. If your tunnel does not cover the whole system, sites may open past it. Add the browser on the page “Apps”."
                ),
            ),
            (false, _) => (
                t!("Not connected"),
                MUTED,
                t!("The extension is not installed, or the browser is closed."),
            ),
        };
        let (rect, response) = ui.allocate_exact_size(vec2(width, 64.0), Sense::hover());
        let line = if browser.connected {
            color.gamma_multiply(0.35)
        } else {
            LINE
        };
        let stroke = Stroke::new(1.0, line);
        ui.painter()
            .rect(rect, 16, PANEL, stroke, egui::StrokeKind::Inside);
        response.on_hover_text(hint);
        let inner = rect.shrink2(vec2(14.0, 8.0));
        let place = Rect::from_min_size(
            pos2(inner.left(), inner.center().y - 16.0),
            vec2(32.0, 32.0),
        );
        self.loader.load_icon(icon);
        self.pictures.paint_icon(ui, place, icon, &browser.name);
        let mut end = inner.right();
        if let Some(known) = browser.known.filter(|_| !browser.connected) {
            let room = Rect::from_min_max(pos2(end - 150.0, inner.top()), inner.max);
            let layout = Layout::right_to_left(egui::Align::Center);
            let mut side = ui.new_child(egui::UiBuilder::new().max_rect(room).layout(layout));
            side.spacing_mut().button_padding = vec2(12.0, 5.0);
            side.spacing_mut().interact_size.y = 32.0;
            let button = side.add(theme::quiet(t!("How to install")));
            end = button.rect.left() - 8.0;
            if button.clicked() {
                self.browsers_ui.help = Some(known);
            }
        }
        let text_line = |top: f32| {
            let top = inner.center().y + top;
            Rect::from_min_max(pos2(place.right() + 12.0, top), pos2(end, top + 20.0))
        };
        theme::cell(
            ui,
            text_line(-20.0),
            &browser.name,
            theme::semibold(14.5),
            TEXT,
        );
        theme::cell(ui, text_line(0.0), text, FontId::proportional(12.5), color);
    }

    /// The field for a new site.
    fn new_site(
        &mut self,
        ui: &mut Ui,
        state: &AgentState,
        config: &Config,
        actions: &mut Vec<Action>,
    ) {
        let Some((text, error)) = &mut self.browsers_ui.adding else {
            return;
        };
        let focus = std::mem::take(&mut self.browsers_ui.focus);
        let mut added = None;
        let mut cancelled = false;
        theme::card(ui, |ui| {
            ui.label(theme::heading(t!("New site"), 16.0));
            ui.horizontal(|ui| {
                let edit = TextEdit::singleline(text)
                    .hint_text(RichText::new("github.com").color(MUTED))
                    .desired_width(320.0);
                let edit = ui.add(edit);
                if focus {
                    edit.request_focus();
                }
                if edit.changed() {
                    *error = None;
                }
                let enter = ui.input(|input| input.key_pressed(egui::Key::Enter));
                let entered = edit.lost_focus() && enter;
                if ui.add(theme::primary(t!("Add"))).clicked() || entered {
                    match new_rule(text, &config.sites, state.exit.as_ref()) {
                        Ok(rule) => added = Some(rule),
                        Err(reason) => *error = Some(reason),
                    }
                }
                cancelled = theme::link(ui, t!("Cancel")).clicked();
            });
            if let Some(error) = error {
                ui.label(RichText::new(super::sentence(error)).color(RED));
            }
            ui.label(theme::muted(if state.exit.is_some() {
                t!("The site and its subdomains will open only at the exit in use now. You can add others afterwards.")
            } else {
                t!("The exit is not known now, so the site stays closed until you allow one.")
            }));
        });
        if let Some(rule) = added {
            self.select_site(&rule.domain);
            let mut config = config.clone();
            config.sites.push(rule);
            actions.push(Action::Commit(Box::new(config)));
        } else if cancelled {
            self.browsers_ui.adding = None;
        }
    }

    fn select_site(&mut self, domain: &str) {
        self.browsers_ui.selected = Some(domain.to_owned());
        self.browsers_ui.adding = None;
        self.browsers_ui.confirm_delete = false;
        self.new_ip = None;
    }

    fn sites(
        &mut self,
        ui: &mut Ui,
        state: &AgentState,
        config: &Config,
        actions: &mut Vec<Action>,
    ) {
        let selected = self.browsers_ui.selected.as_deref();
        let index =
            selected.and_then(|domain| config.sites.iter().position(|s| s.domain == domain));
        // A rule that was just added is missing for one frame.
        let index = index.unwrap_or(0);
        ui.horizontal_top(|ui| {
            let layout = Layout::top_down(egui::Align::Min);
            let height = ui.available_height();
            ui.allocate_ui_with_layout(vec2(276.0, height), layout, |ui| {
                ui.set_width(276.0);
                ui.label(theme::muted(tf!("Sites: {}", config.sites.len())).size(12.5));
                ScrollArea::vertical()
                    .id_salt("sites")
                    .auto_shrink(false)
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 3.0;
                        for (number, rule) in config.sites.iter().enumerate() {
                            if self.site_entry(ui, state, rule, number == index) {
                                self.select_site(&rule.domain);
                            }
                        }
                    });
            });
            ui.add_space(20.0);
            ui.allocate_ui_with_layout(ui.available_size(), layout, |ui| {
                let old = &config.sites[index];
                scroll(ui, &old.domain, |ui| {
                    // Leaves room for the scroll bar.
                    ui.set_width(ui.available_width() - 12.0);
                    let after = self.site(ui, state, old.clone());
                    if after.as_ref() != Some(old) {
                        let mut config = config.clone();
                        match after {
                            Some(rule) => config.sites[index] = rule,
                            None => drop(config.sites.remove(index)),
                        }
                        actions.push(Action::Commit(Box::new(config)));
                    }
                });
            });
        });
    }

    fn site_entry(
        &mut self,
        ui: &mut Ui,
        state: &AgentState,
        rule: &SiteRule,
        selected: bool,
    ) -> bool {
        let (text, color) = standing(state, rule);
        let size = vec2(ui.available_width(), 60.0);
        let response = entry(ui, size, selected, &rule.domain);
        let rect = response.rect.shrink2(vec2(12.0, 8.0));
        let middle = rect.center().y;
        let icon = Rect::from_min_size(pos2(rect.left(), middle - 17.0), vec2(34.0, 34.0));
        self.pictures.paint_icon(ui, icon, "", &rule.domain);
        let line = |top: f32| {
            Rect::from_min_max(
                pos2(icon.right() + 13.0, middle + top),
                pos2(rect.right(), middle + top + 20.0),
            )
        };
        theme::cell(ui, line(-20.0), &rule.domain, theme::semibold(14.5), TEXT);
        theme::cell(ui, line(0.0), text, FontId::proportional(12.5), color);
        response.clicked() && !selected
    }

    /// The rule as it is after this frame. `None` if it was deleted.
    fn site(&mut self, ui: &mut Ui, state: &AgentState, mut rule: SiteRule) -> Option<SiteRule> {
        let (text, color) = standing(state, &rule);
        ui.add(Label::new(theme::title(&rule.domain)).truncate());
        ui.horizontal(|ui| {
            theme::dot(ui, color);
            ui.label(RichText::new(text).color(color));
        });
        ui.add_space(6.0);
        theme::card(ui, |ui| {
            let subdomains = rule.subdomains;
            theme::row(
                ui,
                |ui| {
                    ui.label(theme::heading(t!("What the rule covers"), 16.0));
                    ui.label(theme::muted(if subdomains {
                        tf!("With subdomains: www.{} and others", rule.domain)
                    } else {
                        t!("Only this address, without subdomains").to_owned()
                    }));
                },
                |ui| {
                    let options = [
                        (true, t!("With subdomains")),
                        (false, t!("Only the address")),
                    ];
                    theme::segments(ui, &options, &mut rule.subdomains);
                },
            );
        });
        let exit = state.exit.as_ref();
        theme::card(ui, |ui| {
            ui.label(theme::heading(t!("At which IP it opens"), 16.0));
            if rule.allowed_ips.is_empty() {
                ui.label(theme::muted(t!("No address is allowed.")));
            }
            self.ip_list(ui, exit, &rule.domain, &mut rule.allowed_ips);
        });
        theme::card(ui, |ui| {
            ui.label(theme::heading(t!("In which countries it opens"), 16.0));
            ui.label(theme::muted(t!(
                "At any IP there. An address above or a country here is enough."
            )));
            self.site_countries(ui, exit, &mut rule.allowed_countries);
        });
        ui.label(theme::muted(t!(
            "At any other exit the browser shows a page of Argus instead of the site. Cookies and location of the site are set in the extension: they belong to the browser."
        )));
        ui.add_space(8.0);
        let mut deleted = false;
        ui.horizontal(|ui| {
            if !self.browsers_ui.confirm_delete {
                let delete = RichText::new(t!("Delete the rule")).color(RED);
                self.browsers_ui.confirm_delete = ui.add(theme::quiet(delete)).clicked();
                return;
            }
            let text = t!("Without the rule, the site opens at any exit.");
            ui.label(RichText::new(text).color(AMBER));
            let delete = RichText::new(t!("Delete")).color(RED);
            deleted = ui.add(theme::quiet(delete)).clicked();
            if deleted || ui.add(theme::quiet(t!("Cancel"))).clicked() {
                self.browsers_ui.confirm_delete = false;
            }
        });
        (!deleted).then_some(rule)
    }

    fn site_countries(
        &mut self,
        ui: &mut Ui,
        exit: Option<&ExitLocation>,
        allowed: &mut Vec<String>,
    ) {
        let mut removed = None;
        for (number, code) in allowed.iter().enumerate() {
            ui.horizontal(|ui| {
                self.pictures.flag(ui, Some(code), 18.0);
                ui.add_space(2.0);
                ui.label(country_name(code));
                if exit.is_some_and(|exit| exit.country == *code) {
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
            allowed.remove(number);
        }
        let countries = self.countries.get_or_insert_with(countries::sorted);
        let pictures = &mut self.pictures;
        if let Some(code) = countries::choice(ui, "site country", 280.0, None, countries, pictures)
            && !allowed.iter().any(|known| known == code)
        {
            allowed.push(code.to_owned());
        }
    }

    /// The instructions for one browser, above the page.
    fn show_browser_help(&mut self, ctx: &egui::Context) {
        let Some(number) = self.browsers_ui.help else {
            return;
        };
        let (_, name, address) = KNOWN[number];
        let frame = Frame::new()
            .fill(PANEL)
            .stroke(Stroke::new(1.0, STRONG_LINE))
            .corner_radius(20)
            .inner_margin(Margin::same(24));
        let modal = Modal::new(Id::unique("browser help"))
            .backdrop_color(Color32::from_black_alpha(150))
            .frame(frame);
        #[cfg(windows)]
        let folder = crate::windows_backend::extension_folder().unwrap_or_default();
        #[cfg(not(windows))]
        let folder = PathBuf::new();
        let manifest = folder.join(MANIFEST);
        let there = manifest.is_file();
        let (mut closed, mut page) = (false, None);
        let response = modal.show(ctx, |ui| {
            ui.set_width(620.0);
            ui.label(theme::heading(
                tf!("The Argus extension in {name}", name),
                20.0,
            ));
            ui.add_space(10.0);
            step(ui, 1, t!("The extension comes with Argus, there is nothing to download. Copy the path to it:"));
            ui.horizontal(|ui| {
                ui.add_space(STEP);
                let path = if number == FIREFOX { &manifest } else { &folder };
                let path = path.display().to_string();
                ui.label(RichText::new(&path).monospace().size(14.0));
                copy_button(ui, t!("Copy"), &path);
            });
            ui.horizontal(|ui| {
                ui.add_space(STEP);
                if !there {
                    let text = t!("The folder is not there yet. Argus makes it when it runs with administrator rights.");
                    ui.label(RichText::new(text).color(AMBER));
                } else if theme::link(ui, t!("Open the folder")).clicked() {
                    page = Some(folder.display().to_string());
                }
                if theme::link(ui, t!("Instructions on GitHub")).clicked() {
                    page = Some(INSTRUCTIONS.to_owned());
                }
            });
            step(ui, 2, &tf!("Open this address in {name}:", name));
            ui.horizontal(|ui| {
                ui.add_space(STEP);
                ui.label(RichText::new(address).monospace().size(14.0));
                copy_button(ui, t!("Copy"), address);
            });
            if number == FIREFOX {
                step(ui, 3, t!("Press “Load Temporary Add-on…” and paste the path from step 1 into the line “File name”."));
                step(ui, 4, t!("Firefox forgets such an extension when it closes: load it again after every start."));
            } else {
                step(ui, 3, t!("Switch on “Developer mode”, press “Load unpacked” and paste the path from step 1 into the line “Folder”."));
                step(ui, 4, t!("Pin the eye of Argus to the toolbar of the browser: a click on it shows the exit and the rules."));
            }
            step(ui, 5, t!("Argus must be running. Within a minute, the card of the browser on this page says “Connected”."));
            ui.add_space(12.0);
            closed = ui.add(theme::primary(t!("Understood"))).clicked();
        });
        if let Some(page) = page {
            self.open_page(ctx, &page);
        }
        if closed || response.should_close() {
            self.browsers_ui.help = None;
        }
    }

    /// For the preview: a new site is being typed in.
    pub(in crate::gui) fn preview_new_site(&mut self, site: String) {
        self.browsers_ui.adding = Some((site, None));
    }

    /// For the preview: the instructions for a browser are open.
    pub(in crate::gui) fn preview_browser_help(&mut self, number: usize) {
        self.browsers_ui.help = Some(number.min(FIREFOX));
    }
}

/// How far the text of a step is from the edge.
const STEP: f32 = 30.0;

fn step(ui: &mut Ui, number: usize, text: &str) {
    ui.add_space(6.0);
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        let (rect, _) = ui.allocate_exact_size(vec2(STEP, 20.0), Sense::hover());
        let font = theme::semibold(14.5);
        theme::cell(ui, rect, &format!("{number}."), font, GREEN);
        ui.add(Label::new(text).wrap());
    });
}

fn no_sites(ui: &mut Ui) {
    theme::card(ui, |ui| {
        ui.label(theme::heading(t!("No site has a rule yet"), 16.0));
        ui.label(theme::muted(t!(
            "A site with a rule opens only at the exits you allow, for example only through one country. At any other exit the browser shows a page of Argus instead. Sites without a rule open as usual."
        )));
    });
}

/// The rule for what was typed: the site opens at the exit in use now.
fn new_rule(
    text: &str,
    sites: &[SiteRule],
    exit: Option<&ExitLocation>,
) -> Result<SiteRule, String> {
    let domain = normalize_domain(text)?;
    if sites.iter().any(|rule| rule.domain == domain) {
        return Err(tf!("there is already a rule for {}", domain));
    }
    let here = exit.map(|exit| SavedIp {
        ip: exit.ip,
        name: String::new(),
        country: Some(exit.country.clone()),
    });
    Ok(SiteRule::new(domain, true, here.into_iter().collect()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exit() -> ExitLocation {
        ExitLocation {
            ip: "203.0.113.7".parse().unwrap(),
            country: "NL".into(),
            timezone: None,
        }
    }

    #[test]
    fn installed_and_connected_browsers_are_listed_once() {
        let chrome = Path::new(r"C:\Chrome\chrome.exe");
        let firefox = Path::new(r"C:\Firefox\firefox.exe");
        let other = PathBuf::from(r"C:\Vivaldi\vivaldi.exe");
        let notes = Path::new(r"C:\Notes\notes.exe");
        let connected = [other.clone(), PathBuf::from(r"c:\chrome\CHROME.exe")];
        let seen = browsers([firefox, notes, chrome].into_iter(), &connected, |path| {
            path == firefox
        });
        let short: Vec<_> = seen
            .iter()
            .map(|b| (b.name.as_str(), b.connected, b.protected))
            .collect();
        assert_eq!(
            short,
            [
                ("Google Chrome", true, false),
                ("Firefox", false, true),
                ("vivaldi.exe", true, false)
            ]
        );
    }

    #[test]
    fn a_new_site_opens_only_at_the_exit_in_use() {
        let rule = new_rule("https://GitHub.com/login", &[], Some(&exit())).unwrap();
        assert_eq!((&*rule.domain, rule.subdomains), ("github.com", true));
        assert_eq!(rule.allowed_ips.len(), 1);
        assert!(rule.allows(exit().ip, None));

        assert!(new_rule("github.com", std::slice::from_ref(&rule), None).is_err());
        assert!(new_rule("not a site", &[], None).is_err());
        // Without a known exit the site stays closed rather than open anywhere.
        let closed = new_rule("github.com", &[], None).unwrap();
        assert!(closed.allowed_ips.is_empty() && closed.allowed_countries.is_empty());
    }

    #[test]
    fn a_site_counts_as_open_only_at_a_checked_exit_that_fits() {
        let rule = new_rule("github.com", &[], Some(&exit())).unwrap();
        let at = |status, exit| AgentState {
            status,
            exit,
            ..AgentState::stopped()
        };
        let color = |state: &AgentState, rule: &SiteRule| standing(state, rule).1;
        assert_eq!(color(&at(Status::Protected, Some(exit())), &rule), GREEN);
        assert_eq!(color(&at(Status::Checking, Some(exit())), &rule), AMBER);
        assert_eq!(color(&at(Status::Protected, None), &rule), AMBER);
        let elsewhere = ExitLocation {
            ip: "198.51.100.24".parse().unwrap(),
            ..exit()
        };
        let there = at(Status::Protected, Some(elsewhere));
        assert_eq!(color(&there, &rule), AMBER);
        let country = SiteRule {
            allowed_countries: vec!["NL".into()],
            ..rule
        };
        assert_eq!(color(&there, &country), GREEN);
    }
}
