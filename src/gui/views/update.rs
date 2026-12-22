//! The offer of a newer version at the top of the overview, and its switch in the
//! settings.

use eframe::egui::{self, RichText, Ui};

use super::{Action, Dashboard, sentence};
use crate::config::Config;
use crate::gui::theme::{self, GREEN, RED, SOFT};
use crate::gui::updates::{Checked, Progress};
use crate::update::written;

/// What the user clicked in the offer.
#[derive(Default)]
struct Clicked {
    install: bool,
    later: bool,
    page: bool,
}

/// Such as “12.4 of 23.0 MB · 3.1 MB/s · 4 s left”.
fn describe(progress: &Progress) -> String {
    let megabytes = |bytes: u64| format!("{:.1}", bytes as f64 / 1_000_000.0);
    let (done, total) = (megabytes(progress.received), megabytes(progress.total));
    let mut text = tf!("{done} of {total} MB", done, total);
    if let Some(speed) = progress.speed.filter(|_| !progress.is_complete()) {
        let speed = format!("{:.1}", speed / 1_000_000.0);
        text += " · ";
        text += &tf!("{speed} MB/s", speed);
        if let Some(seconds) = progress.left() {
            text += " · ";
            text += &if seconds < 90 {
                tf!("{seconds} s left", seconds)
            } else {
                let minutes = seconds.div_ceil(60);
                tf!("{minutes} min left", minutes)
            };
        }
    }
    text
}

impl Dashboard {
    pub(super) fn update_offer(&mut self, ui: &mut Ui) {
        let updates = &self.updates;
        let Some(found) = updates.found.clone() else {
            return;
        };
        let installing = updates.is_installing();
        if updates.later && updates.error.is_none() && !installing {
            return;
        }
        let error = updates.error.clone();
        let launched = updates.launched;
        let progress = updates.progress();
        let version = written(found.release.version);
        let own = env!("CARGO_PKG_VERSION");
        let mut clicked = Clicked::default();
        let mut news = false;
        theme::notice(ui, GREEN, |ui| {
            clicked = theme::row(
                ui,
                |ui| {
                    ui.label(theme::heading(tf!("Argus {version} is out", version), 15.5));
                    ui.label(theme::muted(tf!(
                        "You have version {own}. Your settings and rules stay.",
                        own
                    )));
                    news = theme::link(ui, t!("What is new")).clicked();
                },
                |ui| {
                    let mut clicked = Clicked::default();
                    // From the right.
                    if installing {
                        ui.add(egui::Spinner::new().size(22.0).color(SOFT));
                    } else if found.can_install {
                        clicked.install = ui.add(theme::primary(t!("Update"))).clicked();
                        clicked.later = ui.add(theme::quiet(t!("Later"))).clicked();
                    } else {
                        clicked.page = ui.add(theme::quiet(t!("Download"))).clicked();
                    }
                    clicked
                },
            );
            if let Some(progress) = progress.filter(|_| !launched) {
                ui.add_space(4.0);
                let bar = egui::ProgressBar::new(progress.share())
                    .desired_height(8.0)
                    .fill(GREEN)
                    .corner_radius(4);
                ui.add(bar);
                ui.label(theme::muted(describe(&progress)));
            }
            let note = match (launched, installing, found.can_install) {
                (true, _, _) => t!("The new version is installing itself. Argus will start again."),
                (_, true, _) if progress.is_some_and(|p| p.is_complete()) => {
                    t!("Checking the checksum and the version…")
                }
                (_, true, _) => t!("Downloading the update…"),
                (_, _, true) => t!(
                    "Argus closes for a few seconds and starts again. Meanwhile the protected apps stay offline."
                ),
                _ => t!(
                    "This copy cannot replace itself: it is not the installed one, or it runs without administrator rights."
                ),
            };
            ui.label(theme::muted(note));
            if let Some(error) = &error {
                ui.label(RichText::new(sentence(error)).color(RED));
            }
        });
        if clicked.later {
            self.updates.later = true;
        }
        if clicked.install {
            let ctx = ui.ctx().clone();
            let hold = self.controller.holder();
            self.updates.install(hold, move || ctx.request_repaint());
        }
        if clicked.page || news {
            self.open_page(ui.ctx(), &found.release.page);
        }
    }

    /// Only pages of Argus: its releases, which the check made sure of, or fixed ones, and
    /// the folder of the browser extension.
    pub(super) fn open_page(&mut self, ctx: &egui::Context, page: &str) {
        #[cfg(windows)]
        if let Err(error) = crate::windows_backend::open_in_browser(page) {
            self.updates.error = Some(error.to_string());
        }
        #[cfg(not(windows))]
        ctx.open_url(egui::OpenUrl::new_tab(page));
        let _ = ctx;
    }

    /// Takes effect at once.
    pub(super) fn update_settings(
        &mut self,
        ui: &mut Ui,
        config: &Config,
        actions: &mut Vec<Action>,
    ) {
        ui.label(theme::heading(t!("Updates"), 16.0));
        let mut on = config.desktop.check_updates;
        theme::switch_row(
            ui,
            t!("Check for new versions"),
            t!(
                "Every three hours Argus asks GitHub for its latest release. Nothing about you or this computer is sent"
            ),
            &mut on,
        );
        if on != config.desktop.check_updates {
            let mut config = config.clone();
            config.desktop.check_updates = on;
            self.desktop_ui.change(|desktop| desktop.check_updates = on);
            actions.push(Action::Commit(Box::new(config)));
        }
        if !on {
            return;
        }
        let updates = &self.updates;
        let version = env!("CARGO_PKG_VERSION");
        let status = match (&updates.found, &updates.checked) {
            _ if updates.is_checking() => t!("Checking…").to_owned(),
            (Some(found), _) => {
                let version = written(found.release.version);
                tf!(
                    "Version {version} is available: see the main page.",
                    version
                )
            }
            (None, Some(Checked::Latest)) => tf!("Version {version} is the latest.", version),
            (None, Some(Checked::Failed(error))) => {
                tf!("The last check failed: {error}", error)
            }
            (None, None) => tf!("Version {version}", version),
        };
        let can_check = updates.may_check && !updates.is_checking() && !updates.is_installing();
        let check = theme::row(
            ui,
            |ui| {
                ui.label(theme::muted(status));
            },
            |ui| {
                ui.add_enabled(can_check, theme::quiet(t!("Check now")))
                    .clicked()
            },
        );
        if check {
            self.updates.later = false;
            self.updates.check_now();
            ui.ctx().request_repaint();
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use std::sync::Arc;

    use eframe::egui::{Rect, Shape, pos2, vec2};

    use super::*;
    use crate::gui::controller::Controller;
    use crate::gui::updates::Found;
    use crate::supervisor::tests::Fake;
    use crate::update::{Asset, Release};

    fn found(can_install: bool) -> Found {
        let asset = Asset {
            url: String::new(),
            size: 0,
            digest: None,
        };
        Found {
            release: Release {
                version: [9, 1, 0],
                tag: "v9.1.0".into(),
                page: "https://github.com/kirnalamov/argus/releases/tag/v9.1.0".into(),
                program: asset.clone(),
                checksum: asset,
            },
            can_install,
        }
    }

    /// The texts of the overview's offer, in English.
    fn texts(dashboard: &mut Dashboard) -> Vec<String> {
        crate::lang::with(crate::lang::Language::English, || {
            let ctx = egui::Context::default();
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(640.0, 400.0))),
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| dashboard.update_offer(ui));
            output.textures_delta.clear();
            output
                .shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    Shape::Text(text) => Some(text.galley.text().to_owned()),
                    _ => None,
                })
                .collect()
        })
    }

    #[test]
    fn the_overview_offers_a_newer_version() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("config.toml");
        let controller = Controller::new(Arc::new(Fake::with_tunnel()), file, Arc::new(|| {}));
        let mut dashboard = Dashboard::with_controller(controller, None, || {});
        assert!(texts(&mut dashboard).is_empty());

        dashboard.updates.found = Some(found(true));
        let shown = texts(&mut dashboard);
        for text in ["Argus 9.1.0 is out", "What is new", "Update", "Later"] {
            assert!(shown.iter().any(|t| t == text), "{text}: {shown:?}");
        }
        dashboard.updates.later = true;
        assert!(texts(&mut dashboard).is_empty());

        // A copy that cannot replace itself points to the page instead.
        dashboard.updates.later = false;
        dashboard.updates.found = Some(found(false));
        let shown = texts(&mut dashboard);
        assert!(shown.iter().any(|t| t == "Download"), "{shown:?}");
        assert!(!shown.iter().any(|t| t == "Update"), "{shown:?}");

        dashboard.updates.error = Some("the checksum does not match".into());
        let shown = texts(&mut dashboard);
        assert!(
            shown.iter().any(|t| t == "The checksum does not match"),
            "{shown:?}"
        );
    }
}
