//! Asks before quitting while protected apps run: without Argus they go online
//! past the tunnel.

use eframe::egui::{self, Color32, Frame, Id, Modal, RichText, Stroke};

use super::super::theme::{self, MUTED, PANEL, RED, STRONG_LINE};
use super::Dashboard;
use crate::config::OnAgentExit;
use crate::supervisor::{AgentState, AppRun};

/// The protected apps that run now, frozen ones included: Argus resumes them when
/// it quits.
pub(in crate::gui) fn running_apps(state: &AgentState) -> Vec<String> {
    let running = state.apps.iter().filter(|app| app.run != AppRun::Stopped);
    running.map(|app| app.name.clone()).collect()
}

impl Dashboard {
    pub(super) fn show_quit(&mut self, ctx: &egui::Context, state: &AgentState) {
        if !self.quit_asked {
            return;
        }
        let running = running_apps(state);
        let closing = self.controller.config().is_some_and(|config| {
            let apps = config.apps.iter().filter(|app| running.contains(&app.name));
            apps.into_iter()
                .any(|app| config.on_agent_exit(app) == OnAgentExit::Terminate)
        });
        let frame = Frame::new()
            .fill(PANEL)
            .stroke(Stroke::new(1.0, STRONG_LINE))
            .corner_radius(20)
            .inner_margin(24);
        let modal = Modal::new(Id::unique("quit"))
            .backdrop_color(Color32::from_black_alpha(150))
            .frame(frame);
        let mut quit = false;
        let mut cancel = false;
        let response = modal.show(ctx, |ui| {
            ui.set_width(520.0);
            ui.label(theme::heading(t!("Quit Argus?"), 20.0));
            ui.add_space(10.0);
            if running.is_empty() {
                ui.label(t!("No protected app runs anymore."));
            } else {
                ui.label(
                    RichText::new(tf!("Running now: {}.", running.join(", "))).strong(),
                );
                ui.add_space(4.0);
                ui.label(t!(
                    "Without Argus they go online directly, past the tunnel. Close them first, or quit anyway."
                ));
                if closing {
                    ui.label(RichText::new(t!(
                        "Those that Argus started itself and that are set to close with it will close."
                    ))
                    .color(MUTED));
                }
            }
            ui.add_space(16.0);
            ui.horizontal(|ui| {
                if running.is_empty() {
                    quit = ui.add(theme::primary(t!("Quit"))).clicked();
                    cancel = ui.add(theme::quiet(t!("Cancel"))).clicked();
                } else {
                    cancel = ui.add(theme::primary(t!("Cancel"))).clicked();
                    let anyway = RichText::new(t!("Quit anyway")).color(RED);
                    quit = ui.add(theme::quiet(anyway)).clicked();
                }
            });
        });
        if cancel || response.should_close() {
            self.quit_asked = false;
        }
        if quit {
            self.quit_asked = false;
            self.quit(ctx);
        }
    }
}
