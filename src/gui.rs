//! The dashboard window. It only displays the supervisor's state and sends it
//! commands, so protection does not depend on the window being open.

mod autostart;
mod browser;
#[cfg(windows)]
mod canvas;
mod catalog;
mod clipboard;
mod clock;
mod controller;
mod desktop;
mod draft;
mod firewall;
mod fonts;
mod head;
mod icon;
mod loader;
#[cfg(windows)]
mod menu;
mod related;
#[cfg(windows)]
mod setup;
mod splash;
mod theme;
mod tips;
mod traffic;
mod tray;
mod updates;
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
use browser::{Answer, Ask, Browsers, Question, Refusals, TIME_TO_ANSWER};

use crate::backend::SecurityBackend;
use crate::browser::Plan;
use crate::config::{Config, DesktopConfig, FirewallApp};
use crate::geo_sync::ExitLocation;
use crate::lang::{self, Language};
use crate::supervisor::{AgentState, AppState, Status};
use clock::Place;
use controller::Controller;
use desktop::{Desktop, Told, Wishes};
use draft::Draft;
use firewall::Firewall;
use head::Head;
use loader::Loader;
use splash::Splash;
use theme::Pictures;
use tips::Tips;
use traffic::Traffic;
use tray::{Content, Tray, TrayCommand};

/// What the command line asks for.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Start {
    /// The configuration, if it is not the usual one.
    pub file: Option<PathBuf>,
    /// Only the tray icon at first, as when Windows starts.
    pub hidden: bool,
    /// Does not offer to install Argus.
    pub portable: bool,
    /// Installs or removes Argus instead.
    #[cfg(windows)]
    setup: Option<setup::Wanted>,
}

impl Start {
    pub fn from_args(args: impl IntoIterator<Item = std::ffi::OsString>) -> Self {
        let mut start = Self::default();
        for arg in args {
            #[cfg(windows)]
            if setup::Wanted::read(&mut start.setup, &mut start.portable, &arg) {
                continue;
            }
            if arg == "--hidden" {
                start.hidden = true;
            } else {
                start.file.get_or_insert_with(|| arg.into());
            }
        }
        start
    }
}

/// Receives a picture of the window. Only for previews.
pub type OnScreenshot = Arc<dyn Fn(&egui::ColorImage) + Send + Sync>;

/// How the window starts.
#[derive(Default)]
struct Mode {
    preview: bool,
    /// F12 takes a picture of the window.
    screenshot: Option<OnScreenshot>,
    hidden: bool,
    /// Calls `show` whenever Argus is started once more.
    #[cfg(windows)]
    calls: Option<crate::windows_backend::Calls>,
}

/// Runs until the user quits. Uses the default configuration file if none is given.
pub fn main(start: Start) -> ExitCode {
    lang::choose(Language::of_system());
    crate::activity::init(false);
    #[cfg(windows)]
    if let Some(wanted) = setup::wanted(&start) {
        return setup::main(wanted).unwrap_or_else(|error| fail(&error));
    }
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
        Err(error) => fail(&error),
    }
}

/// There is no window yet, or no longer.
fn fail(error: &str) -> ExitCode {
    rfd::MessageDialog::new()
        .set_level(rfd::MessageLevel::Error)
        .set_title("Argus")
        .set_description(error)
        .show();
    ExitCode::FAILURE
}

/// For working on the looks: the firewall page reads the real rules, but whatever it
/// changes stays in memory.
pub fn run_preview(
    backend: Arc<dyn SecurityBackend>,
    file: PathBuf,
    hidden: bool,
    screenshot: Option<OnScreenshot>,
) -> Result<(), String> {
    let mode = Mode {
        preview: true,
        screenshot,
        hidden,
        ..Mode::default()
    };
    run_with(backend, file, mode)
}

fn run_with(backend: Arc<dyn SecurityBackend>, file: PathBuf, mode: Mode) -> Result<(), String> {
    // A taller window shows more of a long page in a picture of the preview.
    let height = std::env::var("ARGUS_PREVIEW_HEIGHT")
        .ok()
        .filter(|_| mode.preview)
        .and_then(|height| height.parse::<f32>().ok())
        .unwrap_or(800.0);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1280.0, height])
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
    Browsers,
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
    /// The cards that tell what Argus can do.
    tips: Tips,
    traffic: Traffic,
    /// `None` if it could not be started, or in tests.
    desktop: Option<Desktop>,
    /// What the user does with the clock and the notices.
    told: Option<Receiver<Told>>,
    /// The link to the browser extension. `None` without administrator rights,
    /// which the pipe needs, and in previews.
    browsers: Option<Browsers>,
    /// A change of a site rule that the extension asked for and the user must confirm.
    site_question: Option<Question>,
    site_refusals: Refusals,
    browsers_ui: views::BrowsersUi,
    desktop_ui: views::DesktopUi,
    screenshot: Option<OnScreenshot>,
    /// In the preview, when to take a picture by itself.
    shoot_at: Option<Instant>,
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
    /// The tunnel that Argus would choose by itself, or why it cannot.
    found_tunnel: Result<Option<String>, String>,
    weak: views::Weaknesses,
    adapters_read: Option<Instant>,
    updates_followed: Option<Instant>,
    autostart: AutostartUi,
    updates: updates::UpdateUi,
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
    /// A console program being chosen instead of the catalog.
    console_form: Option<views::ConsoleForm>,
    /// The app whose processes are shown above the overview.
    app_processes: Option<String>,
    /// A console program that was just added: its page explains how it is started.
    console_added: Option<String>,
    /// An app that was just added from the catalog or by its file: its page says what
    /// that has done.
    app_added: Option<String>,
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
    /// The journal entry whose details are shown.
    journal_open: Option<u64>,
    quitting: bool,
    /// Protected apps run, and the user is asked whether to quit all the same.
    quit_asked: bool,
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
        let (tell, told) = mpsc::channel();
        let terminate = {
            let (stop, tell, wake) = (controller.stopper(), tell.clone(), wake.clone());
            move || {
                stop();
                // An update ends only Argus, not Windows.
                let _ = tell.send(Told::Quit);
                wake();
            }
        };
        if let Err(error) = crate::on_termination(terminate) {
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
            match Tray::new(Content::new(controller.state()), wake.clone()) {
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
        dashboard.screenshot = mode.screenshot.clone();
        dashboard.updates.may_check = !mode.preview;
        if mode.preview {
            dashboard.loader.simulate_firewall_writes();
        } else if dashboard.controller.is_administrator() {
            match dashboard.controller.file_beside(firewall::ORIGINALS) {
                Ok(file) => dashboard.loader.remember_originals(file),
                Err(error) => log::warn!("{error}"),
            }
        }
        dashboard.follow_firewall();
        let update = dashboard.loader.updater();
        dashboard.controller.set_before_run(Arc::new(update));
        dashboard.loader.load_catalog();
        dashboard.head = Head::load(ctx);
        dashboard.hides = stays_hidden;
        dashboard.splash = (!mode.hidden).then(Splash::new);
        if mode.preview {
            dashboard.preview_from_environment();
        }
        let controller = &dashboard.controller;
        // Without the rights, most of what the cards are about cannot be used yet.
        if controller.is_administrator() {
            let file = if mode.preview {
                Some(controller.file().with_file_name(tips::FILE))
            } else {
                tips::usual_file(controller.file())
            };
            dashboard.tips = Tips::new(file);
        }
        dashboard.traffic = Traffic::start(controller.file(), controller.watcher());
        if controller.is_administrator() && !mode.preview {
            let browsers = Browsers::new(wake.clone());
            browsers.serve();
            dashboard.browsers = Some(browsers);
        }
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
            tips: Tips::default(),
            traffic: Traffic::default(),
            desktop: None,
            told: None,
            browsers: None,
            site_question: None,
            site_refusals: Refusals::default(),
            browsers_ui: views::BrowsersUi::default(),
            desktop_ui: views::DesktopUi::default(),
            screenshot: None,
            shoot_at: None,
            own: None,
            protected_since: None,
            synced: None,
            region_changed: None,
            overview_ui: views::OverviewUi::default(),
            usage_ui: views::UsageUi::default(),
            error: None,
            adapters: Vec::new(),
            found_tunnel: Ok(None),
            weak: views::Weaknesses::default(),
            adapters_read: None,
            updates_followed: None,
            autostart: AutostartUi::default(),
            updates: updates::UpdateUi::default(),
            loader,
            followed: None,
            firewall_seen: None,
            pictures: Pictures::default(),
            selected: None,
            adding: false,
            catalog_search: String::new(),
            console_form: None,
            app_processes: None,
            console_added: None,
            app_added: None,
            choosing_country: false,
            new_ip: None,
            ip_names: HashMap::new(),
            arguments: HashMap::new(),
            countries: None,
            firewall_search: String::new(),
            firewall_filter: views::Filter::All,
            firewall_ui: views::FirewallUi::default(),
            warnings_only: false,
            journal_open: None,
            quitting: false,
            quit_asked: false,
            hides: false,
        }
    }

    /// Finds out where the user lives, and tells the desktop what to show there.
    fn look_around(&mut self) {
        let config = self.controller.config();
        let home = config.and_then(|config| config.home.as_ref());
        self.own = Place::own(home, self.controller.backend());
        crate::activity::set_own_zone(self.own.as_ref().map(|own| own.zone.clone()));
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

    /// Asks GitHub for a newer version now and then, unless the user said not to.
    fn follow_releases(&mut self, ctx: &egui::Context) {
        let config = self.controller.config();
        let enabled = config.is_none_or(|config| config.desktop.check_updates);
        let ctx = ctx.clone();
        self.updates.update(enabled, move || ctx.request_repaint());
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
            } else if told == Told::Quit {
                self.quit(ctx);
            } else if let Some(desktop) = self.hear(told)
                && let Some(config) = self.controller.config().cloned()
            {
                self.commit(Config { desktop, ..config });
            }
            self.update_desktop();
        }
    }

    /// Tells the browser extension what is new and carries out what it asked for.
    fn answer_browsers(&mut self, ctx: &egui::Context, state: &AgentState) {
        let Some(browsers) = &self.browsers else {
            return;
        };
        for ask in browsers.asks() {
            self.change_site(ctx, state, ask);
        }
        if let Some(question) = &self.site_question {
            match TIME_TO_ANSWER.checked_sub(question.asked.elapsed()) {
                Some(left) => ctx.request_repaint_after(left),
                None => self.refuse_site_change(t!("nobody confirmed it in the window of Argus")),
            }
        }
        if let Some(browsers) = &mut self.browsers {
            let controller = &self.controller;
            browsers.publish(state, controller.config(), |ip| controller.country(ip));
        }
    }

    /// Saves a change that only closes more; asks the user about any other.
    fn change_site(&mut self, ctx: &egui::Context, state: &AgentState, ask: Ask) {
        let Ask {
            change,
            browser,
            answers,
        } = ask;
        let done = |result| {
            let _ = answers.send(Answer::Done(result));
        };
        let Some(config) = self.controller.config() else {
            done(Err(t!(
                "Argus has no settings yet. Open Argus and set it up first"
            )
            .into()));
            return;
        };
        let before = config.sites.clone();
        // What a check has found counts more than the database, which can be old.
        let country = |ip| {
            let checked = self.browsers.as_ref().and_then(|b| b.checked_country(ip));
            checked.or_else(|| self.controller.country(ip))
        };
        let plan = match change.plan(&before, country) {
            Ok(plan) => plan,
            Err(error) => return done(Err(error)),
        };
        if !plan.widens {
            return done(self.save_sites(&plan));
        }
        // One question at a time, and not again right after a refusal: any program of
        // the user can ask.
        if self.site_question.is_some() {
            return done(Err(t!(
                "Argus already asks about another change. Answer that one first"
            )
            .into()));
        }
        if let Some(quiet) = self.site_refusals.quiet_for() {
            return done(Err(tf!(
                "a change was just refused in Argus. Try again in {} s",
                quiet.as_secs() + 1
            )));
        }
        let _ = answers.send(Answer::Asking);
        self.site_question = Some(Question {
            plan,
            before,
            browser,
            asked: Instant::now(),
            answers,
        });
        ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
        self.obey(ctx, TrayCommand::Open, state);
        ctx.send_viewport_cmd(ViewportCommand::RequestUserAttention(
            egui::UserAttentionType::Critical,
        ));
        ctx.request_repaint();
    }

    /// The user has said yes.
    fn confirm_site_change(&mut self) {
        let Some(question) = self.site_question.take() else {
            return;
        };
        self.site_refusals.forget();
        let same = self
            .controller
            .config()
            .is_some_and(|config| config.sites == question.before);
        let result = if same {
            self.save_sites(&question.plan)
        } else {
            Err(t!("the rules have changed meanwhile. Try again").into())
        };
        let _ = question.answers.send(Answer::Done(result));
    }

    /// The user has said no, or nothing at all.
    fn refuse_site_change(&mut self, reason: &str) {
        let Some(question) = self.site_question.take() else {
            return;
        };
        self.site_refusals.add();
        let domain = question.plan.domain();
        log::warn!(
            "{}",
            tf!(
                "the browser extension wanted to change the rule for {domain}, and it stays as it was: {reason}",
                domain,
                reason
            )
        );
        let _ = question.answers.send(Answer::Done(Err(reason.into())));
    }

    fn save_sites(&mut self, plan: &Plan) -> Result<(), String> {
        let Some(config) = self.controller.config().cloned() else {
            return Err(t!("Argus has no settings yet. Open Argus and set it up first").into());
        };
        if config.sites == plan.sites {
            return Ok(());
        }
        self.commit(Config {
            sites: plan.sites.clone(),
            ..config
        });
        if let Some(error) = &self.error {
            return Err(error.clone());
        }
        let domain = plan.domain();
        let text = match (&plan.before, &plan.after) {
            (None, _) => tf!("the browser extension added a rule for {domain}", domain),
            (_, Some(_)) => tf!(
                "the browser extension changed the rule for {domain}",
                domain
            ),
            (_, None) => tf!(
                "the browser extension deleted the rule for {domain}",
                domain
            ),
        };
        log::info!("{text}");
        Ok(())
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

    /// Quits at once unless protected apps run, which would then go online past the
    /// tunnel. Then the window asks first.
    fn ask_to_quit(&mut self, ctx: &egui::Context, state: &AgentState) {
        if views::running_apps(state).is_empty() {
            self.quit(ctx);
            return;
        }
        self.quit_asked = true;
        self.obey(ctx, TrayCommand::Open, state);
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
            TrayCommand::Quit => self.ask_to_quit(ctx, state),
            TrayCommand::Protect(true) if state.status == Status::Stopped => {
                self.perform(ctx, Action::Start);
                if self.controller.problem().is_some() {
                    // The window says what is missing.
                    self.obey(ctx, TrayCommand::Open, state);
                }
            }
            TrayCommand::Protect(true) => self.perform(ctx, Action::Resume),
            TrayCommand::Protect(false) => self.perform(ctx, Action::Pause),
            TrayCommand::CutOff(on) => {
                self.perform(ctx, Action::SetLockMode(on));
                self.show_error(ctx, state);
            }
            TrayCommand::Clock(on) => self.set_on_screen(ctx, state, |shows| shows.clock = on),
            TrayCommand::Notices(on) => self.set_on_screen(ctx, state, |shows| shows.notify = on),
            TrayCommand::Launch(app) => self.perform(ctx, Action::Launch(app)),
        }
    }

    /// Saves what the clock and the notices do, as chosen in the tray.
    fn set_on_screen(
        &mut self,
        ctx: &egui::Context,
        state: &AgentState,
        change: impl Fn(&mut DesktopConfig),
    ) {
        self.desktop_ui.change(&change);
        if let Some(mut config) = self.controller.config().cloned() {
            change(&mut config.desktop);
            self.commit(config);
            self.show_error(ctx, state);
        }
    }

    /// Nobody would see in the tray that something could not be saved.
    fn show_error(&mut self, ctx: &egui::Context, state: &AgentState) {
        if self.error.is_some() {
            self.obey(ctx, TrayCommand::Open, state);
        }
    }

    /// What the menu of the tray shows.
    fn tray_content(&mut self, state: &AgentState) -> Content {
        let config = self.controller.config();
        let on_screen = config.map(|c| (c.desktop.clock, c.desktop.notify));
        let apps = config.map(|c| c.apps.clone()).unwrap_or_default();
        let icon_of = |live: &AppState| {
            let app = apps.iter().find(|app| app.name == live.name);
            app.map_or(String::new(), |app| self.icon_of(app))
        };
        Content {
            icons: state.apps.iter().map(icon_of).collect(),
            own: self.own.clone(),
            on_screen,
            state: state.clone(),
        }
    }
}

impl Dashboard {
    /// For working on the looks without clicking through: `ARGUS_PREVIEW_TAB` opens a
    /// tab (`apps`, `browsers`, `firewall`, `journal`, `settings`), `ARGUS_PREVIEW_PICK` the app or
    /// the firewall entry of that name, `ARGUS_PREVIEW_DELETE_SITE` asks whether to
    /// delete the rule for that site, `ARGUS_PREVIEW_RESTORE` whether to go back to the
    /// firewall rules from before Argus, and with `ARGUS_SHOTS` a picture is taken after a
    /// few seconds.
    fn preview_from_environment(&mut self) {
        let wanted = std::env::var("ARGUS_PREVIEW_TAB").unwrap_or_default();
        self.tab = match wanted.as_str() {
            "apps" => Tab::Apps,
            "browsers" => Tab::Browsers,
            "firewall" => Tab::Firewall,
            "journal" => Tab::Journal,
            "settings" => Tab::Settings,
            _ => self.tab,
        };
        if let Ok(program) = std::env::var("ARGUS_PREVIEW_PROGRAM") {
            let path = std::path::PathBuf::from(program);
            let name = firewall::program_name(&path, None);
            self.firewall_ui.open_program(path, name);
        }
        // Browsers that seem to be connected, by their files.
        if let Some(paths) = std::env::var_os("ARGUS_PREVIEW_BROWSERS") {
            let browsers = Browsers::new(|| {});
            for path in std::env::split_paths(&paths) {
                browsers.preview_connected(path);
            }
            self.browsers = Some(browsers);
        }
        if let Ok(site) = std::env::var("ARGUS_PREVIEW_ADD_SITE") {
            self.preview_new_site(site);
        }
        if let Ok(number) = std::env::var("ARGUS_PREVIEW_BROWSER_HELP") {
            self.preview_browser_help(number.parse().unwrap_or(0));
        }
        if std::env::var_os("ARGUS_PREVIEW_RESTORE").is_some() {
            self.firewall_ui.ask_to_restore();
        }
        if let Ok(pick) = std::env::var("ARGUS_PREVIEW_PICK") {
            self.selected = Some(pick.clone());
            self.firewall_search = pick;
        }
        if let Ok(domain) = std::env::var("ARGUS_PREVIEW_DELETE_SITE")
            && let Some(config) = self.controller.config()
        {
            let before = config.sites.clone();
            let change = crate::browser::SiteChange {
                old: Some(domain),
                new: None,
            };
            self.site_question = change.plan(&before, |_| None).ok().map(|plan| Question {
                plan,
                before,
                browser: Some("chrome.exe".into()),
                asked: Instant::now(),
                answers: std::sync::mpsc::channel().0,
            });
        }
        if self.screenshot.is_some() && !wanted.is_empty() {
            self.splash = None;
            self.shoot_at = Some(Instant::now() + Duration::from_secs(4));
        }
    }
}

impl eframe::App for Dashboard {
    /// Also runs while the window is hidden.
    fn logic(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        let due = self.shoot_at.is_some_and(|at| Instant::now() >= at);
        if due {
            self.shoot_at = None;
        } else if self.shoot_at.is_some() {
            ctx.request_repaint_after(Duration::from_millis(200));
        }
        if let Some(screenshot) = &self.screenshot
            && (due || ctx.input(|input| input.key_pressed(egui::Key::F12)))
        {
            let screenshot = screenshot.clone();
            ctx.request_screenshot(move |image| screenshot(&image));
        }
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
        self.answer_browsers(ctx, &state);
        if self.tray.is_some() {
            let content = self.tray_content(&state);
            if let Some(tray) = &mut self.tray {
                tray.update(content);
            }
        }
        for (source, icon) in self.loader.receive() {
            if let Some(tray) = &self.tray {
                tray.add_icon(&source, &icon);
            }
            self.pictures.add_icon(ctx, source, &icon);
        }
        self.note_firewall();
        self.follow_releases(ctx);
        if self
            .updates_followed
            .is_none_or(|last| last.elapsed() > Duration::from_secs(5))
        {
            self.updates_followed = Some(Instant::now());
            self.controller.follow_updates();
            self.find_tunnel();
            self.look_around();
        }
        let closing = ctx.input(|input| input.viewport().close_requested());
        if closing && !self.quitting && self.tray.is_some() {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
            self.refuse_site_change(t!("the window of Argus was closed without an answer"));
            self.desktop_ui = views::DesktopUi::default();
            self.update_desktop();
        } else if closing && !self.quitting && !views::running_apps(&state).is_empty() {
            // Without a tray, closing the window quits.
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            self.quit_asked = true;
        }
    }

    fn raw_input_hook(&mut self, _: &egui::Context, input: &mut egui::RawInput) {
        clipboard::add_paste(input);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _: &mut eframe::Frame) {
        let mut actions = Vec::new();
        self.show(ui, &mut actions);
        self.update_desktop();
        let ctx = ui.ctx().clone();
        for action in actions {
            self.perform(&ctx, action);
        }
        clipboard::serve(&ctx);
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
    fn the_tray_switches_what_it_says() {
        let mut rig = rig(Some(&config()));
        rig.wait_for(|state| state.status == Status::Protected);
        let ctx = rig.ctx.clone();
        let obey = |rig: &mut Rig, command| {
            let state = rig.dashboard.controller.state();
            rig.dashboard.obey(&ctx, command, &state);
        };
        // Asking twice for the same is not the way back.
        for _ in 0..2 {
            obey(&mut rig, TrayCommand::Protect(false));
            rig.wait_for(|state| state.status == Status::Paused);
        }
        obey(&mut rig, TrayCommand::Protect(true));
        rig.wait_for(|state| state.status == Status::Protected);

        let clock = rig.saved().desktop.clock;
        obey(&mut rig, TrayCommand::Clock(!clock));
        obey(&mut rig, TrayCommand::Notices(false));
        obey(&mut rig, TrayCommand::CutOff(true));
        rig.wait_for(|state| state.status == Status::Locked);
        let saved = rig.saved();
        assert!(saved.desktop.clock != clock && !saved.desktop.notify);

        let state = rig.dashboard.controller.state();
        let content = rig.dashboard.tray_content(&state);
        assert_eq!(content.on_screen, Some((!clock, false)));
        assert_eq!(content.icons.len(), state.apps.len());
    }

    #[test]
    fn quitting_asks_first_while_protected_apps_run() {
        use crate::supervisor::{Access, AppState};
        let mut rig = rig(Some(&config()));
        let ctx = rig.ctx.clone();
        let mut state = rig.dashboard.controller.state();
        state.apps = vec![AppState {
            name: "App".into(),
            run: AppRun::Frozen,
            access: Access::Open,
            waiting: false,
            found: Vec::new(),
            processes: Vec::new(),
            closed: None,
            in_terminal: false,
            in_copy: false,
            outside: Vec::new(),
            terminal_starts: 0,
        }];
        rig.dashboard.obey(&ctx, TrayCommand::Quit, &state);
        assert!(rig.dashboard.quit_asked);
        assert!(!rig.dashboard.quitting);

        rig.dashboard.quit_asked = false;
        state.apps.clear();
        rig.dashboard.obey(&ctx, TrayCommand::Quit, &state);
        assert!(!rig.dashboard.quit_asked);
        assert!(rig.dashboard.quitting);
    }

    const SITES: &str = "[[site]]\ndomain = 'github.com'\nallowed_ips = [{ ip = '203.0.113.7' }, { ip = '198.51.100.24' }]\n";

    /// The extension asks to replace the rule for github.com by one with these exits, or
    /// to delete it.
    fn ask(rig: &mut Rig, exits: Option<&[&str]>) -> std::sync::mpsc::Receiver<Answer> {
        use crate::browser::{Exit, NewSite, SiteChange};
        let new = exits.map(|exits| NewSite {
            domain: "github.com".into(),
            subdomains: true,
            countries: Vec::new(),
            exits: exits
                .iter()
                .map(|ip| Exit {
                    ip: ip.parse().unwrap(),
                    country: None,
                    seen: None,
                    app: false,
                })
                .collect(),
        });
        let (answers, answered) = std::sync::mpsc::channel();
        let ask = Ask {
            change: SiteChange {
                old: Some("github.com".into()),
                new,
            },
            browser: Some(r"C:\chrome.exe".into()),
            answers,
        };
        let state = rig.dashboard.controller.state();
        rig.dashboard.change_site(&rig.ctx, &state, ask);
        answered
    }

    fn done(answers: &std::sync::mpsc::Receiver<Answer>) -> Option<Result<(), String>> {
        answers.try_iter().find_map(|answer| match answer {
            Answer::Asking => None,
            Answer::Done(result) => Some(result),
        })
    }

    /// Draws the window once and returns where each text is.
    fn draw(rig: &mut Rig, events: Vec<egui::Event>) -> Vec<(String, egui::Pos2)> {
        fn collect(shape: &egui::Shape, texts: &mut Vec<(String, egui::Pos2)>) {
            match shape {
                egui::Shape::Vec(shapes) => shapes.iter().for_each(|s| collect(s, texts)),
                egui::Shape::Text(text) => {
                    let middle = text.visual_bounding_rect().center();
                    texts.push((text.galley.text().to_owned(), middle));
                }
                _ => {}
            }
        }
        let size = egui::vec2(1280.0, 1000.0);
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
            events,
            ..Default::default()
        };
        let mut actions = Vec::new();
        let ctx = rig.ctx.clone();
        let mut output = ctx.run_ui(input, |ui| rig.dashboard.show(ui, &mut actions));
        output.textures_delta.clear();
        for action in actions {
            rig.perform(action);
        }
        let mut texts = Vec::new();
        for clipped in &output.shapes {
            collect(&clipped.shape, &mut texts);
        }
        texts
    }

    fn click(rig: &mut Rig, label: &str) {
        draw(rig, Vec::new());
        let texts = draw(rig, Vec::new());
        let found = texts.iter().find(|(text, _)| text == label);
        let pos = found
            .unwrap_or_else(|| panic!("{label} is not in {texts:?}"))
            .1;
        let button = |pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        draw(rig, vec![egui::Event::PointerMoved(pos)]);
        draw(rig, vec![button(true)]);
        draw(rig, vec![button(false)]);
    }

    #[test]
    fn rules_for_sites_are_made_and_deleted_in_the_window() {
        let mut rig = rig(Some(&config()));
        theme::apply(&rig.ctx);
        rig.dashboard.tips = Tips::default();
        rig.dashboard.tab = Tab::Browsers;
        click(&mut rig, "Add a site");
        draw(
            &mut rig,
            vec![egui::Event::Text("https://GitHub.com/a".into())],
        );
        click(&mut rig, "Add");
        let sites = rig.saved().sites;
        assert_eq!(sites.len(), 1);
        assert_eq!(
            (&*sites[0].domain, sites[0].subdomains),
            ("github.com", true)
        );

        click(&mut rig, "Only the address");
        assert!(!rig.saved().sites[0].subdomains);

        click(&mut rig, "Delete the rule");
        assert_eq!(rig.saved().sites.len(), 1);
        click(&mut rig, "Delete");
        assert!(rig.saved().sites.is_empty());
    }

    #[test]
    fn the_browser_narrows_a_rule_without_a_question() {
        let mut rig = rig(Some(&(config() + SITES)));
        let answers = ask(&mut rig, Some(&["203.0.113.7"]));
        assert!(rig.dashboard.site_question.is_none());
        assert_eq!(done(&answers), Some(Ok(())));
        assert_eq!(rig.saved().sites[0].allowed_ips.len(), 1);
    }

    #[test]
    fn the_browser_widens_or_deletes_a_rule_only_with_the_word_of_the_user() {
        let mut rig = rig(Some(&(config() + SITES)));
        let answers = ask(&mut rig, Some(&["192.0.2.1"]));
        assert!(rig.dashboard.site_question.is_some());
        assert!(matches!(answers.try_recv(), Ok(Answer::Asking)));
        assert!(done(&answers).is_none());
        assert_eq!(rig.saved().sites[0].allowed_ips.len(), 2);
        rig.dashboard.confirm_site_change();
        assert_eq!(done(&answers), Some(Ok(())));
        assert_eq!(
            rig.saved().sites[0].allowed_ips[0].ip.to_string(),
            "192.0.2.1"
        );

        let answers = ask(&mut rig, None);
        assert_eq!(rig.saved().sites.len(), 1);
        rig.dashboard.confirm_site_change();
        assert_eq!(done(&answers), Some(Ok(())));
        assert!(rig.saved().sites.is_empty());
    }

    #[test]
    fn a_refused_change_changes_nothing_and_is_not_asked_again_at_once() {
        let mut rig = rig(Some(&(config() + SITES)));
        let first = ask(&mut rig, None);
        // One question at a time.
        let second = ask(&mut rig, None);
        assert!(done(&second).unwrap().is_err());
        assert!(done(&first).is_none());
        rig.dashboard.refuse_site_change("no");
        assert_eq!(done(&first), Some(Err("no".into())));
        let third = ask(&mut rig, None);
        assert!(rig.dashboard.site_question.is_none());
        assert!(done(&third).unwrap().is_err());
        assert_eq!(rig.saved().sites.len(), 1);
        // What needs no question still works.
        let narrower = ask(&mut rig, Some(&["203.0.113.7"]));
        assert_eq!(done(&narrower), Some(Ok(())));
    }

    #[test]
    fn a_question_nobody_answers_ends_with_no() {
        let mut rig = rig(Some(&(config() + SITES)));
        rig.dashboard.browsers = Some(Browsers::new(|| {}));
        let answers = ask(&mut rig, None);
        let state = rig.dashboard.controller.state();
        rig.dashboard.answer_browsers(&rig.ctx, &state);
        assert!(rig.dashboard.site_question.is_some());
        let question = rig.dashboard.site_question.as_mut().unwrap();
        question.asked = Instant::now()
            .checked_sub(TIME_TO_ANSWER + Duration::from_secs(1))
            .unwrap();
        rig.dashboard.answer_browsers(&rig.ctx, &state);
        assert!(rig.dashboard.site_question.is_none());
        assert!(done(&answers).unwrap().is_err());
        assert_eq!(rig.saved().sites.len(), 1);
    }

    #[test]
    fn a_yes_counts_only_for_the_rules_that_were_shown() {
        let mut rig = rig(Some(&(config() + SITES)));
        let answers = ask(&mut rig, None);
        let narrower = ask(&mut rig, Some(&["203.0.113.7"]));
        assert_eq!(done(&narrower), Some(Ok(())));
        rig.dashboard.confirm_site_change();
        assert!(done(&answers).unwrap().is_err());
        assert_eq!(rig.saved().sites.len(), 1);
    }

    #[test]
    fn the_first_saved_settings_start_protection() {
        let mut rig = rig(None);
        assert_eq!(rig.dashboard.tab, Tab::Settings);
        let problem = rig.dashboard.controller.problem();
        assert_eq!(problem, Some(&controller::Problem::NotConfigured));

        rig.dashboard.draft.auto = false;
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
