//! The dashboard window. It only displays the supervisor's state and sends it
//! commands, so protection does not depend on the window being open.

mod autostart;
#[cfg(windows)]
mod canvas;
mod catalog;
mod clock;
mod controller;
mod desktop;
mod draft;
mod firewall;
mod fonts;
mod head;
mod icon;
mod loader;
mod related;
mod splash;
mod theme;
mod traffic;
mod tray;
mod views;

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use eframe::egui::{self, ViewportCommand};

use autostart::AutostartUi;

use crate::backend::SecurityBackend;
use crate::config::{Config, FirewallApp};
use crate::geo_sync::ExitLocation;
use crate::lang::{self, Language};
use crate::supervisor::{AgentState, Status};
use clock::Place;
use controller::Controller;
use desktop::{Desktop, Told, Wishes};
use draft::Draft;
use firewall::Firewall;
use head::Head;
use loader::Loader;
use splash::Splash;
use theme::Pictures;
use traffic::Traffic;
use tray::{Tray, TrayCommand};

/// What the command line asks for.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Start {
    /// The configuration, if it is not the usual one.
    pub file: Option<PathBuf>,
    /// Only the tray icon at first, as when Windows starts.
    pub hidden: bool,
}

impl Start {
    pub fn from_args(args: impl IntoIterator<Item = std::ffi::OsString>) -> Self {
        let mut start = Self::default();
        for arg in args {
            if arg == "--hidden" {
                start.hidden = true;
            } else {
                start.file.get_or_insert_with(|| arg.into());
            }
        }
        start
    }
}

/// How the window starts.
#[derive(Default)]
struct Mode {
    preview: bool,
    hidden: bool,
    /// Calls `show` whenever Argus is started once more.
    #[cfg(windows)]
    calls: Option<crate::windows_backend::Calls>,
}

/// Runs until the user quits. Uses the default configuration file if none is given.
pub fn main(start: Start) -> ExitCode {
    lang::choose(Language::of_system());
    crate::activity::init(false);
    let mut mode = Mode {
        hidden: start.hidden,
        ..Mode::default()
    };
    #[cfg(windows)]
    match crate::windows_backend::claim_instance() {
        crate::windows_backend::Instance::First(calls) => mode.calls = calls,
        crate::windows_backend::Instance::Second => return ExitCode::SUCCESS,
    }
    let file = start.file;
    let result = crate::platform_backend()
        .map_err(|e| e.to_string())
        .and_then(|backend| {
            let file = file
                .or_else(controller::default_file)
                .ok_or(t!("the variable ProgramData is not set"))?;
            run_with(backend.into(), file, std::mem::take(&mut mode))
        });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            rfd::MessageDialog::new()
                .set_level(rfd::MessageLevel::Error)
                .set_title("Argus")
                .set_description(error)
                .show();
            ExitCode::FAILURE
        }
    }
}

/// For working on the looks: the firewall page reads the real rules, but whatever it
/// changes stays in memory.
pub fn run_preview(
    backend: Arc<dyn SecurityBackend>,
    file: PathBuf,
    hidden: bool,
) -> Result<(), String> {
    let mode = Mode {
        preview: true,
        hidden,
        ..Mode::default()
    };
    run_with(backend, file, mode)
}

fn run_with(backend: Arc<dyn SecurityBackend>, file: PathBuf, mode: Mode) -> Result<(), String> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1280.0, 800.0])
            .with_min_inner_size([1080.0, 640.0])
            .with_visible(!mode.hidden)
            .with_icon(icon::draw(&Status::Protected, 64)),
        ..Default::default()
    };
    eframe::run_native(
        "Argus",
        options,
        Box::new(move |context| {
            let dashboard = Dashboard::new(&context.egui_ctx, backend, file, mode);
            Ok(Box::new(dashboard))
        }),
    )
    .map_err(|e| e.to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Apps,
    Firewall,
    Journal,
    Settings,
}

/// What a click asks for. Carried out after drawing.
enum Action {
    Launch(String),
    SetLockMode(bool),
    Pause,
    Resume,
    Start,
    RestartAsAdministrator,
    /// Save and put into force.
    Commit(Box<Config>),
}

struct Dashboard {
    controller: Controller,
    /// `None` if the system has no tray. Closing the window then quits.
    tray: Option<Tray>,
    tab: Tab,
    head: Head,
    /// What is shown while the program starts.
    splash: Option<Splash>,
    traffic: Traffic,
    /// `None` if it could not be started, or in tests.
    desktop: Option<Desktop>,
    /// What the user does with the clock and the notices.
    told: Option<Receiver<Told>>,
    desktop_ui: views::DesktopUi,
    /// Where the user lives.
    own: Option<Place>,
    protected_since: Option<Instant>,
    /// The region Windows was last set to, and when that happened.
    synced: Option<ExitLocation>,
    region_changed: Option<Instant>,
    overview_ui: views::OverviewUi,
    usage_ui: views::UsageUi,
    draft: Draft,
    /// The last error, until the user dismisses it.
    error: Option<String>,
    adapters: Vec<String>,
    adapters_read: Option<Instant>,
    updates_followed: Option<Instant>,
    autostart: AutostartUi,
    loader: Loader,
    /// The firewall rules that the loader keeps up to date.
    followed: Option<Vec<FirewallApp>>,
    /// The rules that the settings were last compared with.
    firewall_seen: Option<Arc<Firewall>>,
    pictures: Pictures,
    /// The app whose settings are shown.
    selected: Option<String>,
    /// The catalog is shown instead of the apps.
    adding: bool,
    catalog_search: String,
    /// "Country" is selected for an app, but no country yet.
    choosing_country: bool,
    new_ip: Option<views::NewIp>,
    /// Labels being edited, by app name and address.
    ip_names: HashMap<(String, IpAddr), String>,
    /// Arguments being edited, by app name.
    arguments: HashMap<String, String>,
    /// Codes and names, sorted by name.
    countries: Option<Vec<(&'static str, String)>>,
    firewall_search: String,
    firewall_filter: views::Filter,
    firewall_ui: views::FirewallUi,
    warnings_only: bool,
    quitting: bool,
    /// The window framework shows the window with its first picture, even if it was
    /// told not to. It is hidden again right then.
    hides: bool,
}

/// However the window ends, the supervisor must not be cut off mid-work.
impl Drop for Dashboard {
    fn drop(&mut self) {
        self.controller.stop();
    }
}

impl Dashboard {
    fn new(
        ctx: &egui::Context,
        backend: Arc<dyn SecurityBackend>,
        file: PathBuf,
        mode: Mode,
    ) -> Self {
        theme::apply(ctx);
        let wake = {
            let ctx = ctx.clone();
            move || ctx.request_repaint()
        };
        let controller = Controller::new(backend, file, Arc::new(wake.clone()));
        if let Err(error) = crate::on_termination(controller.stopper()) {
            log::error!(
                "{}",
                tf!(
                    "when Windows shuts down, the settings will only be restored at the next start: {error}",
                    error
                )
            );
        }
        // Right after signing in, the taskbar may not be there yet.
        let mut tries = if mode.hidden { 30 } else { 1 };
        let tray = loop {
            tries -= 1;
            match Tray::new(&controller.state(), wake.clone()) {
                Ok(tray) => break Some(tray),
                Err(_) if tries > 0 => std::thread::sleep(Duration::from_secs(1)),
                Err(error) => {
                    log::error!("{}", tf!("no tray icon: {error}", error));
                    break None;
                }
            }
        };
        // Without the icon, or before there are settings, the window has to be there.
        let stays_hidden = mode.hidden && tray.is_some() && controller.config().is_some();
        if mode.hidden && !stays_hidden {
            ctx.send_viewport_cmd(ViewportCommand::Visible(true));
        }
        let mut dashboard = Self::with_controller(controller, tray, wake.clone());
        // Before anything else, so that no change can reach the real firewall.
        dashboard.autostart.is_preview = mode.preview;
        if mode.preview {
            dashboard.loader.simulate_firewall_writes();
        }
        dashboard.follow_firewall();
        let update = dashboard.loader.updater();
        dashboard.controller.set_before_run(Arc::new(update));
        dashboard.loader.load_catalog();
        dashboard.head = Head::load(ctx);
        dashboard.hides = stays_hidden;
        dashboard.splash = (!mode.hidden).then(Splash::new);
        let controller = &dashboard.controller;
        dashboard.traffic = Traffic::start(controller.file(), controller.watcher());
        let (tell, told) = mpsc::channel();
        #[cfg(windows)]
        if let Some(calls) = mode.calls {
            let (tell, wake) = (tell.clone(), wake.clone());
            calls.listen(move || {
                let _ = tell.send(Told::Open);
                wake();
            });
        }
        dashboard.desktop = Desktop::start(controller.watcher(), move |what| {
            let _ = tell.send(what);
            wake();
        });
        dashboard.told = Some(told);
        dashboard.look_around();
        dashboard
    }

    fn with_controller(
        controller: Controller,
        tray: Option<Tray>,
        wake: impl Fn() + Send + 'static,
    ) -> Self {
        let loader = Loader::new(wake, Box::new(controller.process_finder()));
        Self {
            tab: if controller.config().is_some() {
                Tab::Overview
            } else {
                Tab::Settings
            },
            draft: controller.config().map(Draft::new).unwrap_or_default(),
            controller,
            tray,
            head: Head::default(),
            splash: None,
            traffic: Traffic::default(),
            desktop: None,
            told: None,
            desktop_ui: views::DesktopUi::default(),
            own: None,
            protected_since: None,
            synced: None,
            region_changed: None,
            overview_ui: views::OverviewUi::default(),
            usage_ui: views::UsageUi::default(),
            error: None,
            adapters: Vec::new(),
            adapters_read: None,
            updates_followed: None,
            autostart: AutostartUi::default(),
            loader,
            followed: None,
            firewall_seen: None,
            pictures: Pictures::default(),
            selected: None,
            adding: false,
            catalog_search: String::new(),
            choosing_country: false,
            new_ip: None,
            ip_names: HashMap::new(),
            arguments: HashMap::new(),
            countries: None,
            firewall_search: String::new(),
            firewall_filter: views::Filter::All,
            firewall_ui: views::FirewallUi::default(),
            warnings_only: false,
            quitting: false,
            hides: false,
        }
    }

    /// Finds out where the user lives, and tells the desktop what to show there.
    fn look_around(&mut self) {
        let config = self.controller.config();
        let home = config.and_then(|config| config.home.as_ref());
        self.own = Place::own(home, self.controller.backend());
        self.update_desktop();
    }

    /// Tells the loader which rules to keep up to date, if that is possible at all.
    fn follow_firewall(&mut self) {
        if !self.controller.is_administrator() {
            return;
        }
        let apps = self.controller.config().map(|c| c.firewall.clone());
        let apps = apps.unwrap_or_default();
        if self.followed.as_ref() != Some(&apps) {
            self.loader.follow(apps.clone());
            self.followed = Some(apps);
        }
    }

    /// Notes in the settings which programs have rules that must follow updates.
    fn note_firewall(&mut self) {
        let Some(Ok(firewall)) = &self.loader.firewall else {
            return;
        };
        let is_seen = |seen: &Arc<Firewall>| Arc::ptr_eq(seen, firewall);
        // The catalog knows what the programs are called.
        if self.firewall_seen.as_ref().is_some_and(is_seen) || self.loader.catalog.is_none() {
            return;
        }
        let firewall = firewall.clone();
        self.firewall_seen = Some(firewall.clone());
        let Some(config) = self.controller.config().cloned() else {
            return;
        };
        if !self.controller.is_administrator() {
            return;
        }
        let name_of = |path: &Path| self.loader.program_name(path);
        let apps = firewall::followed_apps(&firewall.rules, &config.firewall, name_of);
        if apps != config.firewall {
            self.commit(Config {
                firewall: apps,
                ..config
            });
        }
    }

    fn update_desktop(&self) {
        if let Some(desktop) = &self.desktop {
            let config = self.controller.config();
            desktop.set(Wishes {
                own: self.own.clone(),
                shows: self.shown_on_desktop(),
                syncs: config.is_some_and(|config| config.geo_sync.is_some()),
                moving: self.desktop_ui.is_moving,
            });
        }
    }

    fn listen_to_desktop(&mut self, ctx: &egui::Context, state: &AgentState) {
        let told: Vec<_> = self.told.iter().flat_map(Receiver::try_iter).collect();
        for told in told {
            if told == Told::Open {
                self.obey(ctx, TrayCommand::Open, state);
            } else if let Some(desktop) = self.hear(told)
                && let Some(config) = self.controller.config().cloned()
            {
                self.commit(Config { desktop, ..config });
            }
            self.update_desktop();
        }
    }

    /// Remembers since when things are as they are.
    fn keep_track(&mut self, state: &AgentState) {
        if matches!(state.status, Status::Protected | Status::Locked) {
            self.protected_since.get_or_insert_with(Instant::now);
        } else if !matches!(state.status, Status::Starting) {
            self.protected_since = None;
        }
        if state.synced != self.synced {
            // Neither the start nor the return home is worth highlighting.
            let moved = match (&self.synced, &state.synced) {
                (Some(old), Some(new)) => {
                    old.country != new.country || old.timezone != new.timezone
                }
                _ => false,
            };
            if moved {
                self.region_changed = Some(Instant::now());
            }
            self.synced.clone_from(&state.synced);
        }
    }

    fn perform(&mut self, ctx: &egui::Context, action: Action) {
        let handle = self.controller.handle();
        match action {
            Action::Launch(app) => {
                if let Some(handle) = handle {
                    handle.launch(&app);
                }
            }
            Action::Pause => {
                if let Some(handle) = handle {
                    handle.pause();
                }
            }
            Action::Resume => {
                if let Some(handle) = handle {
                    handle.resume();
                }
            }
            Action::SetLockMode(lock_mode) => {
                if let Some(mut config) = self.controller.config().cloned() {
                    config.policy.lock_mode = lock_mode;
                    self.commit(config);
                }
            }
            Action::Start => self.controller.start(),
            Action::RestartAsAdministrator => self.restart_as_administrator(ctx),
            Action::Commit(config) => self.commit(*config),
        }
    }

    fn commit(&mut self, config: Config) {
        // Text the user is still typing stays, unless it was just saved.
        let draft_is_saved = self.controller.config().map(Draft::new).as_ref() == Some(&self.draft)
            || Draft::new(&config) == self.draft;
        match self.controller.commit(config) {
            Ok(()) => {
                self.error = None;
                self.look_around();
                self.follow_firewall();
                if let Some(config) = self.controller.config()
                    && draft_is_saved
                {
                    self.draft = Draft::new(config);
                }
            }
            Err(error) => self.error = Some(error),
        }
    }

    fn restart_as_administrator(&mut self, ctx: &egui::Context) {
        #[cfg(windows)]
        match crate::windows_backend::restart_elevated(self.controller.file()) {
            Ok(()) => self.quit(ctx),
            Err(error) => self.error = Some(error.to_string()),
        }
        #[cfg(not(windows))]
        {
            let _ = ctx;
            self.error = Some(t!("Start the program as root.").into());
        }
    }

    fn quit(&mut self, ctx: &egui::Context) {
        self.controller.stop();
        self.quitting = true;
        ctx.send_viewport_cmd(ViewportCommand::Close);
    }

    fn obey(&mut self, ctx: &egui::Context, command: TrayCommand, state: &AgentState) {
        match command {
            TrayCommand::Open => {
                ctx.send_viewport_cmd(ViewportCommand::Visible(true));
                ctx.send_viewport_cmd(ViewportCommand::Focus);
            }
            TrayCommand::Quit => self.quit(ctx),
            TrayCommand::ToggleLock => self.perform(ctx, Action::SetLockMode(!state.lock_mode)),
            TrayCommand::TogglePause if state.status == Status::Paused => {
                self.perform(ctx, Action::Resume);
            }
            TrayCommand::TogglePause => self.perform(ctx, Action::Pause),
            TrayCommand::Launch(app) => self.perform(ctx, Action::Launch(app)),
        }
    }
}

impl eframe::App for Dashboard {
    /// Also runs while the window is hidden.
    fn logic(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        while let Some(command) = self.tray.as_ref().and_then(Tray::next_command) {
            let state = self.controller.state();
            self.obey(ctx, command, &state);
        }
        if std::mem::take(&mut self.hides) {
            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
        }
        let state = self.controller.state();
        self.listen_to_desktop(ctx, &state);
        self.keep_track(&state);
        if let Some(tray) = &mut self.tray {
            tray.update(&state);
        }
        for (source, icon) in self.loader.receive() {
            self.pictures.add_icon(ctx, source, &icon);
        }
        self.note_firewall();
        if self
            .updates_followed
            .is_none_or(|last| last.elapsed() > Duration::from_secs(5))
        {
            self.updates_followed = Some(Instant::now());
            self.controller.follow_updates();
            self.look_around();
        }
        let closing = ctx.input(|input| input.viewport().close_requested());
        if closing && !self.quitting && self.tray.is_some() {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
            self.desktop_ui = views::DesktopUi::default();
            self.update_desktop();
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _: &mut eframe::Frame) {
        let mut actions = Vec::new();
        self.show(ui, &mut actions);
        self.update_desktop();
        let ctx = ui.ctx().clone();
        for action in actions {
            self.perform(&ctx, action);
        }
        // New log lines and adapters do not announce themselves.
        ctx.request_repaint_after(Duration::from_secs(1));
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::supervisor::AppRun;
    use crate::supervisor::tests::{Fake, app_path};

    struct Rig {
        dashboard: Dashboard,
        ctx: egui::Context,
        directory: tempfile::TempDir,
    }

    /// Without a tray, which needs the main thread.
    fn rig(config: Option<&str>) -> Rig {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("config.toml");
        if let Some(text) = config {
            std::fs::write(&file, text).unwrap();
        }
        let controller = Controller::new(Arc::new(Fake::with_tunnel()), file, Arc::new(|| {}));
        Rig {
            dashboard: Dashboard::with_controller(controller, None, || {}),
            ctx: egui::Context::default(),
            directory,
        }
    }

    impl Rig {
        fn perform(&mut self, action: Action) {
            self.dashboard.perform(&self.ctx, action);
        }

        fn wait_for(&self, what: impl Fn(&AgentState) -> bool) {
            let start = Instant::now();
            while !what(&self.dashboard.controller.state()) {
                assert!(
                    start.elapsed() < Duration::from_secs(10),
                    "{:?}",
                    self.dashboard.controller.state()
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        fn saved(&self) -> Config {
            Config::load(&self.directory.path().join("config.toml")).unwrap()
        }
    }

    fn config() -> String {
        format!(
            "[tunnel]\ninterface = 'wg0' # mine\n[[app]]\nname = 'App'\npath = '{}'\n",
            app_path().display()
        )
    }

    #[test]
    fn the_command_line_is_understood() {
        let start = |args: &[&str]| Start::from_args(args.iter().map(Into::into));
        assert_eq!(start(&[]), Start::default());
        let all = start(&["--hidden", r"C:\a b.toml"]);
        assert!(all.hidden && all.file == Some(r"C:\a b.toml".into()));
    }

    #[test]
    fn every_button_reaches_the_supervisor() {
        let mut rig = rig(Some(&config()));
        assert_eq!(rig.dashboard.tab, Tab::Overview);
        rig.wait_for(|state| state.status == Status::Protected);

        rig.perform(Action::SetLockMode(true));
        rig.wait_for(|state| state.status == Status::Locked && state.lock_mode);
        assert!(rig.saved().policy.lock_mode);
        rig.perform(Action::SetLockMode(false));
        rig.wait_for(|state| state.status == Status::Protected);

        rig.perform(Action::Pause);
        rig.wait_for(|state| state.status == Status::Paused);
        rig.perform(Action::Resume);
        rig.wait_for(|state| state.status == Status::Protected);

        rig.perform(Action::Launch("App".into()));
        rig.wait_for(|state| state.apps[0].run == AppRun::Running);

        rig.dashboard.quit(&rig.ctx.clone());
        rig.wait_for(|state| state.status == Status::Stopped);
        let text = std::fs::read_to_string(rig.directory.path().join("config.toml")).unwrap();
        assert!(text.contains("# mine"));
    }

    #[test]
    fn the_first_saved_settings_start_protection() {
        let mut rig = rig(None);
        assert_eq!(rig.dashboard.tab, Tab::Settings);
        let problem = rig.dashboard.controller.problem();
        assert_eq!(problem, Some(&controller::Problem::NotConfigured));

        rig.dashboard.draft.interface = "wg0".into();
        // The real service would be asked.
        rig.dashboard.draft.geo_sync = false;
        let config = rig.dashboard.draft.build(None).unwrap();
        rig.perform(Action::Commit(Box::new(config.clone())));
        assert_eq!(rig.dashboard.error, None);
        rig.wait_for(|state| state.status == Status::Protected);
        assert_eq!(rig.saved(), config);
        assert_eq!(rig.dashboard.controller.problem(), None);
    }

    #[test]
    fn unrelated_changes_keep_unsaved_text() {
        let mut rig = rig(Some(&config()));
        rig.dashboard.draft.interface = "wg1".into();
        rig.perform(Action::SetLockMode(true));
        assert_eq!(rig.dashboard.draft.interface, "wg1");
        assert_eq!(rig.saved().route, Config::parse(&config()).unwrap().route);
    }

    #[test]
    fn a_rejected_change_is_shown_and_not_saved() {
        let mut rig = rig(Some(&config()));
        let mut changed = rig.saved();
        changed.apps[0].path = "relative.exe".into();
        rig.perform(Action::Commit(Box::new(changed)));
        assert!(rig.dashboard.error.is_some());
        assert_eq!(rig.saved(), Config::parse(&config()).unwrap());
        rig.wait_for(|state| state.status == Status::Protected);
    }
}
