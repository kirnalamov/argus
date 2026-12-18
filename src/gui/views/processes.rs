//! The processes of an app, opened from the overview: what it started, and what
//! those started in turn.

use std::collections::HashSet;

use eframe::egui::{self, Color32, Frame, Id, Modal, RichText, ScrollArea, Stroke, Ui, vec2};

use super::{Dashboard, describe};
use crate::backend::ProcessId;
use crate::gui::Tab;
use crate::gui::theme::{self, AMBER, GREEN, MUTED, PANEL, STRONG_LINE, TEXT};
use crate::supervisor::{AgentState, AppProcess};

/// How far a child is moved to the right of its parent.
const STEP: f32 = 18.0;

/// The processes in the order of the tree, each with its depth. Those whose parent
/// is not in the list come first, children follow their parent, by number.
fn tree(processes: &[AppProcess]) -> Vec<(usize, &AppProcess)> {
    let listed: HashSet<ProcessId> = processes.iter().map(|p| p.pid).collect();
    let children = |parent: Option<ProcessId>| {
        let mut children: Vec<&AppProcess> = processes
            .iter()
            .filter(|p| match parent {
                None => p.parent.is_none_or(|parent| !listed.contains(&parent)),
                Some(parent) => p.parent == Some(parent),
            })
            .collect();
        children.sort_by_key(|p| p.pid);
        children
    };
    let mut ordered = Vec::new();
    let mut seen = HashSet::new();
    let mut stack: Vec<(usize, &AppProcess)> =
        children(None).into_iter().rev().map(|p| (0, p)).collect();
    while let Some((depth, process)) = stack.pop() {
        // A loop of parents, which numbers given anew could make.
        if !seen.insert(process.pid) {
            continue;
        }
        ordered.push((depth, process));
        for child in children(Some(process.pid)).into_iter().rev() {
            stack.push((depth + 1, child));
        }
    }
    // Those in a loop that nothing above leads to.
    for process in processes {
        if seen.insert(process.pid) {
            ordered.push((0, process));
        }
    }
    ordered
}

impl Dashboard {
    /// Drawn above the page while an app is chosen on the overview.
    pub(super) fn show_app_processes(&mut self, ctx: &egui::Context, state: &AgentState) {
        let Some(name) = self.app_processes.clone() else {
            return;
        };
        let app = self
            .controller
            .config()
            .and_then(|config| config.apps.iter().find(|app| app.name == name).cloned());
        let Some(app) = app else {
            self.app_processes = None;
            return;
        };
        let live = state.apps.iter().find(|live| live.name == name);
        let processes = live
            .map(|live| live.processes.as_slice())
            .unwrap_or_default();
        let found = live.map(|live| live.found.as_slice()).unwrap_or_default();
        let (status, color) = describe(state, live);
        let icon = self.icon_of(&app);
        let frame = Frame::new()
            .fill(PANEL)
            .stroke(Stroke::new(1.0, STRONG_LINE))
            .corner_radius(20)
            .inner_margin(24);
        let modal = Modal::new(Id::unique("app processes"))
            .backdrop_color(Color32::from_black_alpha(150))
            .frame(frame);
        let mut settings = false;
        let mut close = false;
        let response = modal.show(ctx, |ui| {
            ui.set_width(620.0);
            ui.horizontal(|ui| {
                let (rect, _) = ui.allocate_exact_size(vec2(40.0, 40.0), egui::Sense::hover());
                self.pictures.paint_icon(ui, rect, &icon, &app.name);
                ui.add_space(6.0);
                ui.vertical(|ui| {
                    ui.label(theme::heading(&app.name, 20.0));
                    ui.label(RichText::new(status).color(color));
                });
            });
            ui.add_space(10.0);
            ui.label(theme::muted(t!(
                "The processes of the app and those they started. The rules of the app cover all of them."
            )));
            ui.add_space(10.0);
            if processes.is_empty() {
                ui.label(RichText::new(t!("The app is not running now.")).color(MUTED));
            } else {
                ScrollArea::vertical()
                    .max_height(360.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for (depth, process) in tree(processes) {
                            process_row(ui, depth, process, found);
                        }
                    });
            }
            ui.add_space(16.0);
            ui.horizontal(|ui| {
                close = ui.add(theme::primary(t!("Close"))).clicked();
                settings = ui.add(theme::quiet(t!("Settings of the app"))).clicked();
            });
        });
        if settings {
            self.tab = Tab::Apps;
            self.select(&name);
        }
        if settings || close || response.should_close() {
            self.app_processes = None;
        }
    }
}

fn process_row(ui: &mut Ui, depth: usize, process: &AppProcess, found: &[std::path::PathBuf]) {
    ui.horizontal(|ui| {
        ui.add_space(depth as f32 * STEP);
        if depth > 0 {
            ui.label(RichText::new("└").color(MUTED).monospace());
        }
        let name = process.image.as_deref().and_then(|image| image.file_name());
        let name = name.map_or_else(
            || t!("hidden from Argus").to_owned(),
            |name| name.to_string_lossy().into_owned(),
        );
        let label = ui.label(RichText::new(&name).font(theme::semibold(13.5)).color(TEXT));
        if let Some(image) = &process.image {
            let is_found = found
                .iter()
                .any(|other| crate::config::same_image(other, image));
            let mut hint = image.display().to_string();
            if is_found {
                hint += "\n";
                hint += t!("Started by the app: the same rules apply.");
            }
            label.on_hover_text(hint);
        }
        let pid = process.pid;
        ui.label(theme::muted(tf!("process {pid}", pid)));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let (text, color) = if process.frozen {
                (t!("frozen"), AMBER)
            } else {
                (t!("running"), GREEN)
            };
            ui.label(RichText::new(text).color(color));
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process(pid: ProcessId, parent: Option<ProcessId>) -> AppProcess {
        AppProcess {
            pid,
            parent,
            image: None,
            frozen: false,
        }
    }

    #[test]
    fn children_follow_their_parents() {
        let processes = [
            process(30, Some(10)),
            process(10, None),
            process(20, Some(10)),
            process(40, Some(20)),
            // Its parent is not in the list.
            process(50, Some(999)),
        ];
        let order: Vec<(usize, ProcessId)> = tree(&processes)
            .into_iter()
            .map(|(depth, p)| (depth, p.pid))
            .collect();
        assert_eq!(order, [(0, 10), (1, 20), (2, 40), (1, 30), (0, 50)]);
    }

    #[test]
    fn a_loop_of_parents_shows_each_once() {
        let processes = [process(1, Some(2)), process(2, Some(1))];
        let order: Vec<ProcessId> = tree(&processes).into_iter().map(|(_, p)| p.pid).collect();
        assert_eq!(order, [1, 2]);
    }
}
