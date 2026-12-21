//! The catalog of installed programs, for choosing one to protect.

use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};

use eframe::egui::{self, FontId, Rect, RichText, ScrollArea, Ui, pos2, vec2};

use super::{Action, Dashboard, entry, file_name, pick_program};
use crate::config::{Config, ConsoleApp, ProtectedApp, same_image};
use crate::console::{Discovered, Resolved, Search, command_name, is_valid_command};
use crate::gui::catalog::Program;
use crate::gui::theme::{self, GREEN, MUTED, TEXT};

const TILE: egui::Vec2 = vec2(236.0, 76.0);

/// A program of the terminal being chosen.
pub struct ConsoleForm {
    command: String,
    /// What the command was found to run, for the command it was looked up for.
    found: Option<(String, Result<Resolved, String>)>,
    in_terminal: bool,
    error: Option<String>,
    /// The console programs on this computer, once they have been looked for.
    programs: Option<Vec<Discovered>>,
    looking: Option<Receiver<Vec<Discovered>>>,
}

impl Default for ConsoleForm {
    fn default() -> Self {
        Self {
            command: String::new(),
            found: None,
            in_terminal: true,
            error: None,
            programs: None,
            looking: None,
        }
    }
}

impl ConsoleForm {
    /// Looks for the programs on a thread of its own: it reads many files.
    fn list(&mut self, ctx: &egui::Context) -> Option<&[Discovered]> {
        if self.programs.is_none() && self.looking.is_none() {
            let (send, answer) = mpsc::channel();
            self.looking = Some(answer);
            let ctx = ctx.clone();
            std::thread::spawn(move || {
                let _ = send.send(discover());
                ctx.request_repaint();
            });
        }
        if let Some(answer) = &self.looking
            && let Ok(programs) = answer.try_recv()
        {
            self.looking = None;
            self.programs = Some(programs);
        }
        self.programs.as_deref()
    }
}

impl Dashboard {
    pub(super) fn catalog(&mut self, ui: &mut Ui, config: &Config, actions: &mut Vec<Action>) {
        if self.console_form.is_some() {
            self.console_catalog(ui, config, actions);
            return;
        }
        theme::row(
            ui,
            |ui| {
                ui.label(theme::title(t!("Which app should be protected?")));
                ui.label(theme::muted(
                    t!("These are the programs of the Start menu, including those from the Microsoft Store. The protection of a Store app covers its whole folder and moves on to the new version after an update."),
                ));
            },
            |ui| {
                if !config.apps.is_empty() && ui.add(theme::quiet(t!("Cancel"))).clicked() {
                    self.adding = false;
                }
                if ui.add(theme::quiet(t!("Console program…"))).clicked() {
                    self.console_form = Some(ConsoleForm::default());
                }
                if ui.add(theme::quiet(t!("Choose a file…"))).clicked()
                    && let Some(path) = pick_program(t!("Choose a program"))
                {
                    let name = path.file_stem().map(|stem| stem.to_string_lossy());
                    let name = name.map_or(t!("App").into(), |name| name.into_owned());
                    self.protect(config, &name, path, Vec::new(), None, actions);
                }
            },
        );
        ui.add_space(6.0);
        let width = ui.available_width() - 24.0;
        theme::search(ui, &mut self.catalog_search, t!("Find a program"), width);
        ui.add_space(4.0);

        self.loader.refresh_catalog();
        let programs: Vec<Program> = match &self.loader.catalog {
            None => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(t!("Reading the list of programs…"));
                });
                return;
            }
            Some(Err(error)) => {
                ui.label(tf!("Could not read the list of programs: {error}.", error));
                return;
            }
            Some(Ok(programs)) => {
                let wanted = self.catalog_search.trim().to_lowercase();
                let matches = |program: &&Program| {
                    program.name.to_lowercase().contains(&wanted)
                        || file_name(&program.path).to_lowercase().contains(&wanted)
                };
                programs.iter().filter(matches).cloned().collect()
            }
        };
        if programs.is_empty() {
            let text = t!("Nothing found. A program can also be given with “Choose a file…”.");
            ui.label(RichText::new(text).color(MUTED));
            return;
        }

        // The scroll bar needs some room.
        let available = ui.available_width() - 14.0;
        let gap = 12.0;
        let columns = ((available + gap) / (TILE.x + gap)).floor().max(1.0);
        let size = vec2((available + gap) / columns - gap, TILE.y);
        let columns = columns as usize;
        ui.spacing_mut().item_spacing = vec2(gap, gap);
        ScrollArea::vertical()
            .id_salt("catalog")
            .auto_shrink(false)
            .show_rows(ui, size.y, programs.len().div_ceil(columns), |ui, rows| {
                for row in rows {
                    ui.horizontal(|ui| {
                        for program in programs.iter().skip(row * columns).take(columns) {
                            if self.tile(ui, size, config, program) {
                                self.protect(
                                    config,
                                    &program.name,
                                    program.path.clone(),
                                    program.args.clone(),
                                    program.package.clone(),
                                    actions,
                                );
                            }
                        }
                    });
                }
            });
    }

    fn tile(&mut self, ui: &mut Ui, size: egui::Vec2, config: &Config, program: &Program) -> bool {
        let is_protected = match &program.package {
            Some(package) => config
                .apps
                .iter()
                .any(|app| app.package.as_ref() == Some(package)),
            None => config
                .images()
                .any(|image| same_image(image, &program.path)),
        };
        let response = entry(ui, size, false, &program.name);
        let rect = response.rect.shrink2(vec2(16.0, 8.0));
        let icon = Rect::from_min_size(pos2(rect.left(), rect.center().y - 20.0), vec2(40.0, 40.0));
        self.loader.load_icon(&program.icon);
        self.pictures
            .paint_icon(ui, icon, &program.icon, &program.name);

        let left = icon.right() + 12.0;
        let middle = rect.center().y;
        let line = |top: f32| {
            Rect::from_min_max(
                pos2(left, middle + top),
                pos2(rect.right(), middle + top + 20.0),
            )
        };
        theme::cell(ui, line(-20.0), &program.name, theme::semibold(14.0), TEXT);
        let (text, color) = if is_protected {
            (t!("Already in the list").to_owned(), GREEN)
        } else if program.package.is_some() {
            ("Microsoft Store".to_owned(), MUTED)
        } else {
            (file_name(&program.path), MUTED)
        };
        theme::cell(ui, line(0.0), &text, FontId::proportional(12.5), color);

        let path = program.path.display();
        let hint = format!("{}\n{path} {}", program.name, program.args.join(" "));
        response
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .on_hover_text(hint.trim_end())
            .clicked()
    }

    /// Shows the settings of the app, and adds it first if it is new.
    fn protect(
        &mut self,
        config: &Config,
        name: &str,
        path: PathBuf,
        args: Vec<String>,
        package: Option<String>,
        actions: &mut Vec<Action>,
    ) {
        let known = config.apps.iter().find(|app| match &package {
            Some(package) => app.package.as_ref() == Some(package),
            None => same_image(&app.path, &path) && app.args == args,
        });
        if let Some(app) = known {
            self.select(&app.name);
            return;
        }
        let mut app = ProtectedApp::new(free_name(config, name), path);
        app.args = args;
        app.package = package;
        self.select(&app.name);
        self.app_added = Some(app.name.clone());
        let mut config = config.clone();
        config.apps.push(app);
        actions.push(Action::Commit(Box::new(config)));
    }
}

impl Dashboard {
    /// A program that a command in a terminal starts, such as `gemini` or `aider`.
    fn console_catalog(&mut self, ui: &mut Ui, config: &Config, actions: &mut Vec<Action>) {
        let Some(mut form) = self.console_form.take() else {
            return;
        };
        let mut close = false;
        theme::row(
            ui,
            |ui| {
                ui.label(theme::title(t!(
                    "Which console program should be protected?"
                )));
                ui.label(theme::muted(t!(
                    "Choose it from the list, or type the command that starts it in a terminal. Argus follows it to the program that really runs. A program for Node.js or Python gets a copy of the interpreter of its own, so the rules do not touch other scripts."
                )));
            },
            |ui| {
                if ui.add(theme::quiet(t!("Back"))).clicked() {
                    close = true;
                }
            },
        );
        ui.add_space(8.0);
        let mut find = false;
        ui.horizontal(|ui| {
            let field = egui::TextEdit::singleline(&mut form.command)
                .hint_text("gemini")
                .desired_width(260.0)
                .font(egui::TextStyle::Monospace);
            let response = ui.add(field);
            find = response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            find |= ui.add(theme::quiet(t!("Find"))).clicked();
        });
        if find {
            let command = form.command.trim().to_owned();
            form.error = None;
            form.found = Some((command.clone(), resolve(&command)));
        }
        let current = form.command.trim().to_owned();
        if let Some((command, found)) = &form.found
            && *command == current
        {
            ui.add_space(8.0);
            match found {
                Err(error) => {
                    ui.label(RichText::new(error).color(theme::RED));
                }
                Ok(resolved) => {
                    let mut protect = false;
                    theme::card(ui, |ui| {
                        protect = show_resolved(ui, resolved, &mut form.in_terminal);
                    });
                    if protect {
                        match self.protect_console(
                            config,
                            command,
                            resolved,
                            form.in_terminal,
                            actions,
                        ) {
                            Ok(()) => close = true,
                            Err(error) => form.error = Some(error),
                        }
                    }
                }
            }
        }
        if let Some(error) = &form.error {
            ui.label(RichText::new(error).color(theme::RED));
        }
        let chosen = form
            .found
            .as_ref()
            .is_some_and(|(command, found)| *command == current && found.is_ok());
        if !chosen {
            ui.add_space(12.0);
            if let Some((command, resolved)) = self.console_list(ui, config, &mut form, &current) {
                form.command = command.clone();
                form.error = None;
                form.found = Some((command, Ok(resolved)));
            }
        }
        if !close {
            self.console_form = Some(form);
        }
    }

    /// The programs found on this computer, as tiles. Returns the one clicked.
    fn console_list(
        &mut self,
        ui: &mut Ui,
        config: &Config,
        form: &mut ConsoleForm,
        typed: &str,
    ) -> Option<(String, Resolved)> {
        ui.label(RichText::new(t!("Found on this computer")).font(theme::semibold(15.0)));
        ui.add_space(4.0);
        let Some(programs) = form.list(ui.ctx()) else {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(t!("Looking for console programs…"));
            });
            return None;
        };
        let wanted = typed.to_lowercase();
        let programs: Vec<&Discovered> = programs
            .iter()
            .filter(|found| found.command.to_lowercase().contains(&wanted))
            .collect();
        if programs.is_empty() {
            let text =
                t!("No console programs were found in PATH. Type the command, and press “Find”.");
            ui.label(RichText::new(text).color(MUTED));
            return None;
        }
        let available = ui.available_width() - 14.0;
        let gap = 12.0;
        let columns = ((available + gap) / (TILE.x + gap)).floor().max(1.0);
        let size = vec2((available + gap) / columns - gap, TILE.y);
        let columns = columns as usize;
        ui.spacing_mut().item_spacing = vec2(gap, gap);
        let mut clicked = None;
        ScrollArea::vertical()
            .id_salt("console programs")
            .auto_shrink(false)
            .show_rows(ui, size.y, programs.len().div_ceil(columns), |ui, rows| {
                for row in rows {
                    ui.horizontal(|ui| {
                        for found in programs.iter().skip(row * columns).take(columns) {
                            let source = super::super::catalog::console_icon_key(
                                &found.resolved.program,
                                &found.resolved.args,
                                found.resolved.runtime.is_some(),
                            );
                            self.loader.load_icon(&source);
                            let icon = self.pictures.has_icon(&source).then_some(&self.pictures);
                            if console_tile(
                                ui,
                                size,
                                config,
                                found,
                                icon.map(|p| (p, source.as_str())),
                            ) {
                                clicked = Some((found.command.clone(), found.resolved.clone()));
                            }
                        }
                    });
                }
            });
        clicked
    }

    fn protect_console(
        &mut self,
        config: &Config,
        command: &str,
        resolved: &Resolved,
        in_terminal: bool,
        actions: &mut Vec<Action>,
    ) -> Result<(), String> {
        let command = command_name(command);
        if !is_valid_command(&command) {
            return Err(tf!(
                "“{}” cannot be the name of a command: use only Latin letters, digits, “-”, “_” and “.”",
                command
            ));
        }
        let known = config.apps.iter().find(|app| {
            app.console
                .as_ref()
                .is_some_and(|console| console.command == command)
        });
        if let Some(app) = known {
            self.select(&app.name);
            self.adding = false;
            return Ok(());
        }
        let path = match resolved.runtime {
            #[cfg(windows)]
            Some(_) => crate::windows_backend::console::make_copy(
                &command,
                &resolved.program,
                resolved.venv.as_deref(),
            )
            .map_err(|error| error.to_string())?,
            #[cfg(not(windows))]
            Some(_) => return Err(t!("copies of interpreters need Windows").into()),
            None => resolved.program.clone(),
        };
        let mut app = ProtectedApp::new(free_name(config, &command), path);
        app.args = resolved.args.clone();
        app.console = Some(ConsoleApp {
            command,
            runtime: resolved.runtime.map(|_| resolved.program.clone()),
            venv: resolved.venv.clone(),
            in_terminal,
        });
        self.select(&app.name);
        self.adding = false;
        self.console_added = Some(app.name.clone());
        let mut config = config.clone();
        config.apps.push(app);
        actions.push(Action::Commit(Box::new(config)));
        Ok(())
    }
}

/// Looks things up as a terminal of this user would.
fn with_search<T>(work: impl FnOnce(&Search) -> T) -> T {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let extensions = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
    #[cfg(windows)]
    let skip: Vec<PathBuf> = crate::windows_backend::console::commands_folder()
        .into_iter()
        .collect();
    #[cfg(not(windows))]
    let skip: Vec<PathBuf> = Vec::new();
    work(&Search {
        path: &path,
        extensions: &extensions,
        skip: &skip,
    })
}

fn resolve(command: &str) -> Result<Resolved, String> {
    if command.is_empty() {
        return Err(t!("Type a command first.").into());
    }
    with_search(|search| search.resolve(command).map_err(|error| error.to_string()))
}

fn discover() -> Vec<Discovered> {
    with_search(crate::console::discover_with)
}

/// Returns whether it was clicked.
fn console_tile(
    ui: &mut Ui,
    size: egui::Vec2,
    config: &Config,
    found: &Discovered,
    icon_source: Option<(&theme::Pictures, &str)>,
) -> bool {
    let command = &found.command;
    let is_protected = config.apps.iter().any(|app| {
        app.console
            .as_ref()
            .is_some_and(|console| console.command.eq_ignore_ascii_case(command))
    });
    let response = entry(ui, size, false, command);
    let rect = response.rect.shrink2(vec2(16.0, 8.0));
    let icon = Rect::from_min_size(pos2(rect.left(), rect.center().y - 20.0), vec2(40.0, 40.0));
    let place = icon;
    match icon_source {
        Some((pictures, source)) => pictures.paint_icon(ui, place, source, command),
        None => theme::paint_console_icon(ui, place),
    }
    let left = place.right() + 12.0;
    let middle = rect.center().y;
    let line = |top: f32| {
        Rect::from_min_max(
            pos2(left, middle + top),
            pos2(rect.right(), middle + top + 20.0),
        )
    };
    theme::cell(ui, line(-20.0), command, FontId::monospace(14.0), TEXT);
    let resolved = &found.resolved;
    let (text, color) = if is_protected {
        (t!("Already in the list").to_owned(), GREEN)
    } else if let Some(runtime) = resolved.runtime {
        (runtime.name().to_owned(), MUTED)
    } else {
        (file_name(&resolved.program), MUTED)
    };
    theme::cell(ui, line(0.0), &text, FontId::proportional(12.5), color);
    let mut hint = resolved.program.display().to_string();
    for arg in &resolved.args {
        hint += "\n";
        hint += arg;
    }
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(hint)
        .clicked()
}

/// Returns whether "Protect" was clicked.
fn show_resolved(ui: &mut Ui, resolved: &Resolved, in_terminal: &mut bool) -> bool {
    ui.label(theme::muted(t!("The command leads through")));
    for file in &resolved.chain {
        ui.label(
            RichText::new(format!("→ {}", file.display()))
                .monospace()
                .size(12.5),
        );
    }
    ui.add_space(4.0);
    let line = std::iter::once(resolved.program.display().to_string())
        .chain(resolved.args.iter().cloned())
        .collect::<Vec<_>>()
        .join(" ");
    ui.label(theme::muted(t!("What really runs")));
    ui.label(RichText::new(line).monospace().size(12.5).color(TEXT));
    if let Some(runtime) = resolved.runtime {
        ui.add_space(4.0);
        ui.label(theme::muted(tf!(
            "This program runs in {}. Argus gives it a copy of the interpreter of its own. Without Argus running, the copy has no network.",
            runtime.name()
        )));
    }
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        let label = t!("Start it with the command in a terminal");
        let clicked = ui.add(egui::Label::new(label).sense(egui::Sense::click()));
        if clicked.clicked() {
            *in_terminal = !*in_terminal;
        }
        theme::switch(ui, in_terminal, label);
    });
    if *in_terminal {
        ui.label(theme::muted(t!(
            "Argus puts its own command first in the PATH of the system. It asks Argus to start the program, and fails while Argus is not running. Other users of this computer get the same command and are refused. Terminals that are already open need to be opened again."
        )));
    }
    ui.add_space(8.0);
    ui.add(theme::primary(t!("Protect"))).clicked()
}

fn free_name(config: &Config, name: &str) -> String {
    let is_free = |name: &String| !config.apps.iter().any(|app| app.name == *name);
    std::iter::once(name.to_owned())
        .chain((2..).map(|number| format!("{name} {number}")))
        .find(is_free)
        .expect("there are endless names")
}
