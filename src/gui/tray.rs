//! The tray icon and its menu.
//!
//! On Windows the menu is a window of its own, see `menu`. The plain one of the system
//! remains for screen readers, which cannot read a drawn menu, and for other systems.

use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};

use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

use super::clock::Place;
#[cfg(windows)]
use super::menu::Shared;
use super::{catalog, icon};
use crate::lang::{self, Language};
use crate::supervisor::{AgentState, Status};

/// The switches say what is wanted rather than "the other way", so that a second click
/// before the first took effect does not do the opposite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayCommand {
    Open,
    Quit,
    Protect(bool),
    CutOff(bool),
    Clock(bool),
    Notices(bool),
    Launch(String),
}

/// What the menu is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Content {
    pub state: AgentState,
    pub own: Option<Place>,
    /// Whether the clock and the notices are on. `None` before there are settings.
    pub on_screen: Option<(bool, bool)>,
    /// Where the icons of the apps come from, in the same order.
    pub icons: Vec<String>,
}

impl Content {
    pub fn new(state: AgentState) -> Self {
        Self {
            state,
            own: None,
            on_screen: None,
            icons: Vec::new(),
        }
    }
}

/// Everything the icon and the plain menu display, to update them only when something
/// changed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Shown {
    status: Status,
    exit: Option<String>,
    lock_mode: bool,
    on_screen: Option<(bool, bool)>,
    language: Language,
    apps: Vec<String>,
}

pub struct Tray {
    icon: TrayIcon,
    shown: Shown,
    commands: Receiver<TrayCommand>,
    #[cfg(windows)]
    shared: Arc<Shared>,
    #[cfg(windows)]
    is_plain: bool,
}

impl Tray {
    /// `wake` is called for every command. Has to run on the main thread.
    pub fn new(
        content: Content,
        wake: impl Fn() + Clone + Send + Sync + 'static,
    ) -> Result<Self, String> {
        let (sender, commands) = mpsc::channel();
        let send = move |command| {
            let _ = sender.send(command);
            wake();
        };
        let send_from_menu = send.clone();
        MenuEvent::set_event_handler(Some(Arc::new(move |event: MenuEvent| {
            if let Some(command) = command(&event.id().0) {
                send_from_menu(command);
            }
        })));
        let shown = Shown::new(&content);
        #[cfg(windows)]
        let shared = Arc::new(Shared::new(content));
        #[cfg(windows)]
        let shared_with_menu = shared.clone();
        TrayIconEvent::set_event_handler(Some(move |event| {
            let TrayIconEvent::Click {
                button,
                button_state: MouseButtonState::Up,
                #[cfg(windows)]
                position,
                #[cfg(windows)]
                rect,
                ..
            } = event
            else {
                return;
            };
            match button {
                MouseButton::Left => send(TrayCommand::Open),
                #[cfg(windows)]
                MouseButton::Right => {
                    let left = rect.position.x as i32;
                    let right = left + rect.size.width as i32;
                    // Opened with the keyboard, the pointer is somewhere else.
                    let pointer = (position.x as i32, position.y as i32);
                    let anchor = if (left..=right).contains(&pointer.0) {
                        pointer
                    } else {
                        (i32::midpoint(left, right), rect.position.y as i32)
                    };
                    super::menu::open(&shared_with_menu, anchor, send.clone());
                }
                _ => {}
            }
        }));

        let icon = TrayIconBuilder::new()
            .with_menu(Box::new(shown.menu().map_err(|e| e.to_string())?))
            .with_menu_on_left_click(false)
            .with_menu_on_right_click(cfg!(not(windows)))
            .with_tooltip(shown.tooltip())
            .with_icon(shown.icon())
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            icon,
            shown,
            commands,
            #[cfg(windows)]
            shared,
            #[cfg(windows)]
            is_plain: false,
        })
    }

    pub fn next_command(&self) -> Option<TrayCommand> {
        self.commands.try_recv().ok()
    }

    /// `source` is one of [`Content::icons`].
    pub fn add_icon(&self, source: &str, icon: &catalog::Icon) {
        #[cfg(windows)]
        self.shared.add_icon(source, icon);
        #[cfg(not(windows))]
        let _ = (source, icon);
    }

    pub fn update(&mut self, content: Content) {
        let new = Shown::new(&content);
        #[cfg(windows)]
        {
            self.shared.set(content);
            let is_plain = self.shared.needs_plain_menu();
            if is_plain != self.is_plain {
                self.is_plain = is_plain;
                self.icon.set_show_menu_on_right_click(is_plain);
            }
        }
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
    fn new(content: &Content) -> Self {
        let state = &content.state;
        Self {
            status: state.status.clone(),
            exit: state.exit.as_ref().map(ToString::to_string),
            lock_mode: state.lock_mode,
            on_screen: content.on_screen,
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
        let switch = |id: &str, text: &str, enabled, on: bool| {
            CheckMenuItem::with_id(format!("{id}:{}", !on), text, enabled, on, None)
        };
        let menu = Menu::new();
        menu.append(&item("status", &self.status.to_string(), false))?;
        if let Some(exit) = &self.exit {
            menu.append(&item("exit", exit, false))?;
        }
        menu.append(&PredefinedMenuItem::separator())?;

        let running = self.status != Status::Stopped;
        let paused = self.status == Status::Paused;
        let text = t!("Protection");
        menu.append(&switch(PROTECT, text, true, running && !paused))?;
        let text = t!("Cut off the apps");
        menu.append(&switch(CUT_OFF, text, running, self.lock_mode))?;
        if let Some((clock, notices)) = self.on_screen {
            menu.append(&switch(CLOCK, t!("My clock on the screen"), true, clock))?;
            let text = t!("Announce a change of region");
            menu.append(&switch(NOTICES, text, true, notices))?;
        }
        menu.append(&PredefinedMenuItem::separator())?;
        for app in &self.apps {
            // `&` would mark a shortcut key.
            let text = tf!("Launch {}", app.replace('&', "&&"));
            menu.append(&item(&format!("{LAUNCH}:{app}"), &text, running && !paused))?;
        }
        if !self.apps.is_empty() {
            menu.append(&PredefinedMenuItem::separator())?;
        }
        menu.append(&item("open", t!("Open Argus"), true))?;
        menu.append(&item("quit", t!("Quit"), true))?;
        Ok(menu)
    }
}

const PROTECT: &str = "protect";
const CUT_OFF: &str = "cut-off";
const CLOCK: &str = "clock";
const NOTICES: &str = "notices";
const LAUNCH: &str = "launch";

fn command(id: &str) -> Option<TrayCommand> {
    let Some((kind, value)) = id.split_once(':') else {
        return match id {
            "open" => Some(TrayCommand::Open),
            "quit" => Some(TrayCommand::Quit),
            _ => None,
        };
    };
    if kind == LAUNCH {
        return Some(TrayCommand::Launch(value.to_owned()));
    }
    let on = value.parse().ok()?;
    match kind {
        PROTECT => Some(TrayCommand::Protect(on)),
        CUT_OFF => Some(TrayCommand::CutOff(on)),
        CLOCK => Some(TrayCommand::Clock(on)),
        NOTICES => Some(TrayCommand::Notices(on)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_item_of_the_plain_menu_is_understood() {
        assert_eq!(command("protect:false"), Some(TrayCommand::Protect(false)));
        assert_eq!(command("cut-off:true"), Some(TrayCommand::CutOff(true)));
        assert_eq!(command("clock:true"), Some(TrayCommand::Clock(true)));
        assert_eq!(command("notices:false"), Some(TrayCommand::Notices(false)));
        assert_eq!(command("open"), Some(TrayCommand::Open));
        let launch = TrayCommand::Launch("C: the app".into());
        assert_eq!(command("launch:C: the app"), Some(launch));
        assert_eq!(command("status"), None);
    }
}
