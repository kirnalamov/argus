//! The catalog of installed programs, for choosing one to protect.

use std::path::PathBuf;

use eframe::egui::{self, FontId, Rect, RichText, ScrollArea, Ui, pos2, vec2};

use super::{Action, Dashboard, entry, file_name, pick_program};
use crate::config::{Config, ProtectedApp, same_image};
use crate::gui::catalog::Program;
use crate::gui::theme::{self, GREEN, MUTED, TEXT};

const TILE: egui::Vec2 = vec2(236.0, 76.0);

impl Dashboard {
    pub(super) fn catalog(&mut self, ui: &mut Ui, config: &Config, actions: &mut Vec<Action>) {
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
        let mut config = config.clone();
        config.apps.push(app);
        actions.push(Action::Commit(Box::new(config)));
    }
}

fn free_name(config: &Config, name: &str) -> String {
    let is_free = |name: &String| !config.apps.iter().any(|app| app.name == *name);
    std::iter::once(name.to_owned())
        .chain((2..).map(|number| format!("{name} {number}")))
        .find(is_free)
        .expect("there are endless names")
}
