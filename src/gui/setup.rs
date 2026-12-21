//! The window that installs, updates and removes Argus. It belongs to the same program:
//! it opens when `Argus.exe` runs from anywhere but the place where it is installed.

use std::cmp::Ordering;
use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{self, AtomicBool};
use std::sync::mpsc::{self, Receiver, TryRecvError};

use eframe::egui::{
    self, Align, Align2, Button, FontId, Layout, Rect, RichText, Ui, UiBuilder, ViewportCommand,
    pos2, vec2,
};

use super::head::{self, Cut, Head};
use super::theme::{self, AMBER, BACKGROUND, SOFT, TEXT};
use super::{Start, controller, firewall, icon};
use crate::config::Config;
use crate::lang;
use crate::supervisor::Status;
use crate::windows_backend::{self as system, Autostart, Version};

const SIZE: egui::Vec2 = vec2(480.0, 700.0);
/// Runs without the window that offers to install.
const PORTABLE: &str = "--portable";
const INSTALL: &str = "--install";
/// What the user has already agreed to, for the start with administrator rights.
const NOW: &str = "--now";
const WITH_WINDOWS: &str = "--with-windows";
const WITH_SETTINGS: &str = "--with-settings";
const WITH_RULES: &str = "--with-rules";

/// What the command line asks for.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Wanted {
    removes: bool,
    /// Without asking again.
    now: bool,
    /// Installing: starts with Windows.
    with_windows: bool,
    /// Removing: the settings and the firewall rules go, too.
    with_settings: bool,
    with_rules: bool,
}

impl Wanted {
    /// Returns whether `arg` was about this.
    pub fn read(wanted: &mut Option<Self>, portable: &mut bool, arg: &OsString) -> bool {
        let mut set = |change: fn(&mut Self)| change(wanted.get_or_insert_default());
        match arg.to_str() {
            Some(PORTABLE) => *portable = true,
            Some(INSTALL) => set(|_| {}),
            Some(system::UNINSTALL) => set(|wanted| wanted.removes = true),
            Some(NOW) => set(|wanted| wanted.now = true),
            Some(WITH_WINDOWS) => set(|wanted| wanted.with_windows = true),
            Some(WITH_SETTINGS) => set(|wanted| wanted.with_settings = true),
            Some(WITH_RULES) => set(|wanted| wanted.with_rules = true),
            _ => return false,
        }
        true
    }

    /// The command line that carries this out.
    fn command(self) -> String {
        let main = if self.removes {
            system::UNINSTALL
        } else {
            INSTALL
        };
        let mut words = vec![main, NOW];
        for (on, word) in [
            (self.with_windows, WITH_WINDOWS),
            (self.with_settings, WITH_SETTINGS),
            (self.with_rules, WITH_RULES),
        ] {
            words.extend(on.then_some(word));
        }
        words.join(" ")
    }
}

/// Whether this start is about installing. `None` opens the dashboard.
pub fn wanted(start: &Start) -> Option<Wanted> {
    if start.setup.is_some() {
        return start.setup;
    }
    if start.hidden || start.portable || start.file.is_some() {
        return None;
    }
    match system::installed() {
        Ok(Some(installed)) if installed.is_this => None,
        Ok(_) => Some(Wanted::default()),
        // The dashboard works without.
        Err(_) => None,
    }
}

pub fn main(wanted: Wanted) -> Result<ExitCode, String> {
    if let Some(file) = controller::default_file()
        && let Ok(config) = Config::load(&file)
        && let Some(language) = config.desktop.language
    {
        lang::choose(language);
    }
    // On a thread of its own: the window needs COM in another way.
    let look = std::thread::spawn(|| (system::installed(), system::autostart()));
    let (installed, autostart) = look.join().map_err(|_| "setup".to_owned())?;
    let version = installed.map_err(|e| e.to_string())?.map(|i| i.version);
    // A first installation suggests it.
    let starts = version.is_none() || !matches!(autostart, Ok(Autostart::Off));
    let gone = Arc::new(AtomicBool::new(false));
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size(SIZE)
            .with_resizable(false)
            .with_maximize_button(false)
            .with_icon(icon::draw(&Status::Protected, 64)),
        centered: true,
        ..Default::default()
    };
    let is_gone = gone.clone();
    let result = eframe::run_native(
        "Argus",
        options,
        Box::new(move |context| {
            let ctx = &context.egui_ctx;
            theme::apply(ctx);
            let mut window = Window {
                head: Head::load(ctx),
                wanted: Wanted {
                    with_windows: wanted.with_windows || !wanted.now && starts,
                    ..wanted
                },
                installed: version,
                stage: Stage::Choosing(None),
                gone: is_gone,
            };
            if wanted.now {
                window.begin(ctx);
            }
            Ok(Box::new(window))
        }),
    );
    if gone.load(atomic::Ordering::Relaxed) {
        system::remove_own_program().map_err(|e| e.to_string())?;
    }
    // A downloaded update is not needed once it has installed itself.
    if let Err(error) = system::remove_staged_update() {
        log::warn!("{error}");
    }
    result
        .map(|()| ExitCode::SUCCESS)
        .map_err(|e| e.to_string())
}

enum Stage {
    /// With the last error, if it did not work.
    Choosing(Option<String>),
    Working(Receiver<Result<bool, String>>),
    /// Whether Argus was running, and runs again.
    Installed(bool),
    Removed,
}

struct Window {
    head: Head,
    wanted: Wanted,
    /// Before anything was done.
    installed: Option<Version>,
    stage: Stage,
    /// Argus was removed.
    gone: Arc<AtomicBool>,
}

fn written(version: Version) -> String {
    version.map(|part| part.to_string()).join(".")
}

/// Starts `program`, a checked update, to install itself without asking: it closes
/// this Argus and starts the new version. Starting with Windows stays as it is.
pub fn launch_update(program: &Path) -> Result<(), String> {
    let autostart = system::autostart().map_err(|e| e.to_string())?;
    let wanted = Wanted {
        now: true,
        with_windows: !matches!(autostart, Autostart::Off),
        ..Wanted::default()
    };
    let mut command = std::process::Command::new(program);
    command.args(wanted.command().split(' '));
    if let Some(folder) = program.parent() {
        command.current_dir(folder);
    }
    command.spawn().map(drop).map_err(|e| e.to_string())
}

/// Takes a few seconds if Argus is running.
fn carry_out(wanted: Wanted) -> Result<bool, String> {
    if !wanted.removes {
        return system::set_up(wanted.with_windows).map_err(|e| e.to_string());
    }
    if wanted.with_rules {
        // First, so that Argus does not move any rules meanwhile.
        system::close_running().map_err(|e| e.to_string())?;
        let _com = system::com().map_err(|e| e.to_string())?;
        firewall::delete_own_rules()?;
    }
    system::remove(wanted.with_settings).map_err(|e| e.to_string())?;
    Ok(false)
}

impl Window {
    /// Does what was chosen, if need be in another window that has the rights.
    fn begin(&mut self, ctx: &egui::Context) {
        if !system::is_elevated().unwrap_or(false) {
            match system::run_elevated(self.wanted.command().as_ref()) {
                Ok(()) => ctx.send_viewport_cmd(ViewportCommand::Close),
                Err(error) if system::is_refusal(&error) => {
                    let text = t!("This needs administrator rights.").to_owned();
                    self.stage = Stage::Choosing(Some(text));
                }
                Err(error) => self.stage = Stage::Choosing(Some(error.to_string())),
            }
            return;
        }
        let (send, answer) = mpsc::channel();
        let (wanted, ctx) = (self.wanted, ctx.clone());
        std::thread::spawn(move || {
            let _ = send.send(carry_out(wanted));
            ctx.request_repaint();
        });
        self.stage = Stage::Working(answer);
    }

    fn listen(&mut self) {
        let Stage::Working(answer) = &self.stage else {
            return;
        };
        self.stage = match answer.try_recv() {
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => {
                Stage::Choosing(Some(t!("The work was interrupted.").into()))
            }
            Ok(Err(error)) => Stage::Choosing(Some(error)),
            Ok(Ok(_)) if self.wanted.removes => {
                self.gone.store(true, atomic::Ordering::Relaxed);
                Stage::Removed
            }
            Ok(Ok(was_running)) => Stage::Installed(was_running),
        };
    }

    /// The head, the name and the version.
    fn picture(&mut self, ui: &Ui) {
        let look = match (&self.stage, self.wanted.removes) {
            (Stage::Installed(_), _) => head::WATCHING,
            (Stage::Removed, _) => head::ASLEEP,
            (_, true) => head::BLIND,
            _ => head::CHECKING,
        };
        self.head.turn(ui.ctx(), look);
        let screen = ui.ctx().content_rect();
        let painter = ui.painter();
        let middle = screen.center().x;
        let tone = self.head.tone();
        let light = vec2(330.0, 280.0);
        theme::glow(
            painter,
            pos2(middle, 170.0),
            light,
            tone.gamma_multiply(0.2),
        );
        let size = vec2(430.0 * head::ASPECT, 430.0);
        let place = Rect::from_min_size(pos2(middle - size.x / 2.0, -14.0), size);
        self.head.paint(painter, place, Cut::Whole);
        let clear = BACKGROUND.gamma_multiply(0.0);
        let band = |top: f32, bottom: f32| {
            Rect::from_min_max(pos2(screen.left(), top), pos2(screen.right(), bottom))
        };
        theme::fade(painter, band(170.0, 310.0), clear, BACKGROUND, true);
        painter.rect_filled(band(310.0, screen.bottom()), 0, BACKGROUND);
        let anchor = Align2::CENTER_CENTER;
        let at = pos2(middle, 320.0);
        painter.text(at, anchor, "Argus", theme::light(46.0), TEXT);
        let version = env!("CARGO_PKG_VERSION");
        let text = tf!("Version {version}", version);
        let font = FontId::proportional(14.5);
        painter.text(pos2(middle, 360.0), anchor, text, font, SOFT);
    }

    fn contents(&mut self, ui: &mut Ui) {
        match &self.stage {
            Stage::Choosing(error) => {
                let error = error.clone();
                if self.wanted.removes {
                    self.ask_to_remove(ui, error);
                } else {
                    self.offer(ui, error);
                }
            }
            Stage::Working(_) => {
                let text = if self.wanted.removes {
                    t!("Removing Argus")
                } else {
                    t!("Installing Argus")
                };
                say(ui, text);
                ui.add_space(14.0);
                ui.vertical_centered(|ui| ui.add(egui::Spinner::new().size(26.0).color(SOFT)));
            }
            Stage::Installed(was_running) => {
                let version = env!("CARGO_PKG_VERSION");
                let text = match (was_running, self.installed) {
                    (true, _) => {
                        t!("Done. Argus is running again, its icon is in the tray.").to_owned()
                    }
                    (false, None) => {
                        t!("Argus is installed. You will find it in the Start menu.").to_owned()
                    }
                    (false, Some(_)) => tf!("Version {version} is installed.", version),
                };
                say(ui, &text);
                self.buttons(ui, |window, ui| {
                    if wide(ui, theme::primary(t!("Open Argus"))) {
                        window.open(ui.ctx());
                    }
                });
            }
            Stage::Removed => {
                say(ui, t!("Argus has been removed from this computer."));
                self.buttons(ui, |_, ui| {
                    if wide(ui, theme::primary(t!("Close"))) {
                        ui.ctx().send_viewport_cmd(ViewportCommand::Close);
                    }
                });
            }
        }
    }

    fn offer(&mut self, ui: &mut Ui, error: Option<String>) {
        let own = system::own_version();
        let order = self.installed.map(|installed| own.cmp(&installed));
        let version = self.installed.map(written).unwrap_or_default();
        say(
            ui,
            &match order {
                None => t!("Argus goes to Program Files and into the Start menu.").to_owned(),
                Some(Ordering::Greater) => tf!(
                    "Version {version} is installed. Your settings and rules stay after the update.",
                    version
                ),
                Some(Ordering::Equal) => t!("This version is already installed.").to_owned(),
                Some(Ordering::Less) => {
                    tf!("A newer version is installed: {version}.", version)
                }
            },
        );
        ui.add_space(8.0);
        theme::card(ui, |ui| {
            theme::switch_row(
                ui,
                t!("Start with Windows"),
                t!("Without a window, with an icon in the tray"),
                &mut self.wanted.with_windows,
            );
        });
        if self.installed.is_some() && error.is_none() {
            ui.vertical_centered(|ui| {
                ui.label(theme::muted(t!(
                    "If Argus is running, it closes for a moment. There is no protection meanwhile."
                )));
            });
        }
        complain(ui, error);
        self.buttons(ui, |window, ui| {
            let is_settled = matches!(order, Some(Ordering::Equal | Ordering::Less));
            let text = match order {
                None => t!("Install"),
                Some(Ordering::Greater) => t!("Update"),
                Some(Ordering::Equal) => t!("Install again"),
                Some(Ordering::Less) => t!("Install this version anyway"),
            };
            if !is_settled {
                if wide(ui, theme::primary(text)) {
                    window.begin(ui.ctx());
                }
            } else {
                match pair(ui, t!("Open Argus"), text) {
                    (true, _) => window.open(ui.ctx()),
                    (_, true) => window.begin(ui.ctx()),
                    _ => {}
                }
            }
            ui.horizontal(|ui| {
                if theme::link(ui, t!("Run without installing")).clicked() {
                    window.run_here(ui.ctx());
                }
                if window.installed.is_some() {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if theme::link(ui, t!("Remove Argus")).clicked() {
                            window.wanted = Wanted {
                                removes: true,
                                ..Wanted::default()
                            };
                            window.stage = Stage::Choosing(None);
                        }
                    });
                }
            });
        });
    }

    fn ask_to_remove(&mut self, ui: &mut Ui, error: Option<String>) {
        say(
            ui,
            t!("Remove Argus? Programs will no longer be protected."),
        );
        ui.add_space(8.0);
        theme::card(ui, |ui| {
            theme::switch_row(
                ui,
                t!("Delete the settings as well"),
                t!("Apps, saved addresses and traffic totals"),
                &mut self.wanted.with_settings,
            );
            theme::separator(ui);
            theme::switch_row(
                ui,
                t!("Delete firewall rules made in Argus"),
                t!("Otherwise they stay in force"),
                &mut self.wanted.with_rules,
            );
        });
        complain(ui, error);
        self.buttons(ui, |window, ui| {
            match pair(ui, t!("Remove"), t!("Cancel")) {
                (true, _) => window.begin(ui.ctx()),
                (_, true) => ui.ctx().send_viewport_cmd(ViewportCommand::Close),
                _ => {}
            }
        });
    }

    /// At the lower edge, from the top down.
    fn buttons(&mut self, ui: &mut Ui, add: impl FnOnce(&mut Self, &mut Ui)) {
        let id = ui.scope_id().with("height");
        let height: f32 = ui.data(|data| data.get_temp(id)).unwrap_or(0.0);
        ui.add_space((ui.available_height() - height).max(8.0));
        let used = ui.scope(|ui| add(self, ui)).response.rect.height();
        if used != height {
            ui.data_mut(|data| data.insert_temp(id, used));
            ui.ctx().request_repaint();
        }
    }

    fn open(&mut self, ctx: &egui::Context) {
        // On a thread of its own: the window needs COM in another way.
        let opened = std::thread::spawn(system::open_installed).join();
        self.leave(
            ctx,
            opened.map_or(Ok(()), |result| result.map_err(|e| e.to_string())),
        );
    }

    fn run_here(&mut self, ctx: &egui::Context) {
        let started = std::env::current_exe()
            .and_then(|program| std::process::Command::new(program).arg(PORTABLE).spawn());
        self.leave(ctx, started.map(drop).map_err(|e| e.to_string()));
    }

    fn leave(&mut self, ctx: &egui::Context, result: Result<(), String>) {
        match result {
            Ok(()) => ctx.send_viewport_cmd(ViewportCommand::Close),
            Err(error) => self.stage = Stage::Choosing(Some(error)),
        }
    }
}

fn say(ui: &mut Ui, text: &str) {
    ui.vertical_centered(|ui| ui.label(RichText::new(text).size(15.5).color(SOFT)));
}

fn complain(ui: &mut Ui, error: Option<String>) {
    if let Some(error) = error {
        ui.vertical_centered(|ui| ui.label(RichText::new(error).small().color(AMBER)));
    }
}

/// Returns whether it was clicked.
fn wide(ui: &mut Ui, button: Button<'_>) -> bool {
    let size = vec2(ui.available_width(), 46.0);
    ui.add_sized(size, button).clicked()
}

/// Two buttons side by side, and whether each was clicked.
fn pair(ui: &mut Ui, first: &str, second: &str) -> (bool, bool) {
    ui.columns_const(|[left, right]| {
        (
            wide(left, theme::primary(first)),
            wide(right, theme::quiet(second)),
        )
    })
}

impl eframe::App for Window {
    fn raw_input_hook(&mut self, _: &egui::Context, input: &mut egui::RawInput) {
        super::clipboard::add_paste(input);
    }

    fn ui(&mut self, ui: &mut Ui, _: &mut eframe::Frame) {
        self.listen();
        let ctx = ui.ctx().clone();
        let closing = ctx.input(|input| input.viewport().close_requested());
        if closing && matches!(self.stage, Stage::Working(_)) {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
        }
        self.picture(ui);
        let screen = ctx.content_rect();
        let place = Rect::from_min_max(
            pos2(screen.left() + 34.0, 386.0),
            pos2(screen.right() - 34.0, screen.bottom() - 22.0),
        );
        ui.scope_builder(UiBuilder::new().max_rect(place), |ui| self.contents(ui));
        super::clipboard::serve(&ctx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_start_with_rights_does_what_was_chosen() {
        let chosen = [
            Wanted {
                now: true,
                with_windows: true,
                ..Wanted::default()
            },
            Wanted {
                removes: true,
                now: true,
                with_settings: true,
                with_rules: true,
                ..Wanted::default()
            },
        ];
        for wanted in chosen {
            let command = wanted.command();
            let start = Start::from_args(command.split(' ').map(Into::into));
            assert_eq!(start.setup, Some(wanted), "{command}");
        }
    }

    #[test]
    fn only_a_plain_start_offers_to_install() {
        let start = |args: &[&str]| wanted(&Start::from_args(args.iter().map(Into::into)));
        assert_eq!(start(&[]), Some(Wanted::default()));
        assert_eq!(start(&["--hidden"]), None);
        assert_eq!(start(&["--portable"]), None);
        assert_eq!(start(&[r"C:\config.toml"]), None);
        let removes = start(&["--uninstall"]).unwrap();
        assert!(removes.removes && !removes.now);
    }
}
