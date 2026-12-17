//! The tray icon and its menu.

use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};

use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

use super::icon;
use crate::lang::{self, Language};
use crate::supervisor::{AgentState, Status};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayCommand {
    Open,
    Quit,
    ToggleLock,
    TogglePause,
    Launch(String),
}

/// Everything the tray displays, to update it only when something changed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Shown {
    status: Status,
    exit: Option<String>,
    lock_mode: bool,
    language: Language,
    apps: Vec<String>,
}

pub struct Tray {
    icon: TrayIcon,
    shown: Shown,
    commands: Receiver<TrayCommand>,
}

impl Tray {
    /// `wake` is called for every command. Has to run on the main thread.
    pub fn new(
        state: &AgentState,
        wake: impl Fn() + Clone + Send + Sync + 'static,
    ) -> Result<Self, String> {
        let (sender, commands) = mpsc::channel();
        let menu_sender = sender.clone();
        let menu_wake = wake.clone();
        MenuEvent::set_event_handler(Some(Arc::new(move |event: MenuEvent| {
            if let Some(command) = command(&event.id().0) {
                let _ = menu_sender.send(command);
                menu_wake();
            }
        })));
        TrayIconEvent::set_event_handler(Some(move |event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                let _ = sender.send(TrayCommand::Open);
                wake();
            }
        }));

        let shown = Shown::new(state);
        let icon = TrayIconBuilder::new()
            .with_menu(Box::new(shown.menu().map_err(|e| e.to_string())?))
            .with_menu_on_left_click(false)
            .with_tooltip(shown.tooltip())
            .with_icon(shown.icon())
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            icon,
            shown,
            commands,
        })
    }

    pub fn next_command(&self) -> Option<TrayCommand> {
        self.commands.try_recv().ok()
    }

    pub fn update(&mut self, state: &AgentState) {
        let new = Shown::new(state);
        if new == self.shown {
            return;
        }
        let updated = self
            .icon
            .set_icon(Some(new.icon()))
            .and_then(|()| self.icon.set_tooltip(Some(new.tooltip())));
        if let Err(error) = updated {
            log::warn!("{}", tf!("could not update the tray icon: {error}", error));
        }
        match new.menu() {
            Ok(menu) => self.icon.set_menu(Some(Box::new(menu))),
            Err(error) => log::warn!("{}", tf!("could not update the tray menu: {error}", error)),
        }
        self.shown = new;
    }
}

impl Shown {
    fn new(state: &AgentState) -> Self {
        Self {
            status: state.status.clone(),
            exit: state.exit.as_ref().map(ToString::to_string),
            lock_mode: state.lock_mode,
            language: lang::current(),
            apps: state.apps.iter().map(|app| app.name.clone()).collect(),
        }
    }

    fn icon(&self) -> Icon {
        let image = icon::draw(&self.status, 32);
        Icon::from_rgba(image.rgba, image.width, image.height).expect("a complete image")
    }

    fn tooltip(&self) -> String {
        let mut text = format!("Argus: {}", self.status);
        if let Some(exit) = &self.exit {
            text.push('\n');
            text.push_str(exit);
        }
        // Windows cuts tooltips off at 127 characters.
        text.chars().take(120).collect()
    }

    fn menu(&self) -> tray_icon::menu::Result<Menu> {
        let item = |id: &str, text: &str, enabled| MenuItem::with_id(id, text, enabled, None);
        let menu = Menu::new();
        menu.append(&item("status", &self.status.to_string(), false))?;
        if let Some(exit) = &self.exit {
            menu.append(&item("exit", exit, false))?;
        }
        menu.append(&PredefinedMenuItem::separator())?;

        let running = self.status != Status::Stopped;
        let paused = self.status == Status::Paused;
        for app in &self.apps {
            // `&` would mark a shortcut key.
            let text = tf!("Launch {}", app.replace('&', "&&"));
            menu.append(&item(&format!("{LAUNCH}{app}"), &text, running && !paused))?;
        }
        if !self.apps.is_empty() {
            menu.append(&PredefinedMenuItem::separator())?;
        }
        menu.append(&CheckMenuItem::with_id(
            "lock",
            t!("Cut off the apps"),
            running,
            self.lock_mode,
            None,
        ))?;
        let pause = if paused {
            t!("Resume protection")
        } else {
            t!("Pause protection")
        };
        menu.append(&item("pause", pause, running))?;
        menu.append(&PredefinedMenuItem::separator())?;
        menu.append(&item("open", t!("Open Argus"), true))?;
        menu.append(&item("quit", t!("Quit"), true))?;
        Ok(menu)
    }
}

const LAUNCH: &str = "launch:";

fn command(id: &str) -> Option<TrayCommand> {
    Some(match id {
        "open" => TrayCommand::Open,
        "quit" => TrayCommand::Quit,
        "lock" => TrayCommand::ToggleLock,
        "pause" => TrayCommand::TogglePause,
        _ => TrayCommand::Launch(id.strip_prefix(LAUNCH)?.to_owned()),
    })
}
