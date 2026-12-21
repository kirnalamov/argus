//! The menu of the tray icon: what the protection does right now, its switches, the
//! clock on the screen and the protected apps.
//!
//! Like the clock it is a layered window with a thread of its own, here for as long as
//! the menu is open. Switching something leaves it open, so that the effect can be seen.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetThreadDpiAwarenessContext,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, GetKeyState, VK_DOWN, VK_ESCAPE, VK_LBUTTON, VK_RBUTTON, VK_RETURN, VK_SHIFT,
    VK_SPACE, VK_TAB, VK_UP,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use super::canvas::{Canvas, Picture};
use super::catalog;
use super::clock::{self, Place};
use super::desktop::windows::{AROUND, Pictures, Surface, pump, px, screen_at, wide};
use super::tray::{Content, TrayCommand};
use crate::supervisor::Status;

mod picture;

/// What the menu shows, kept up to date by the dashboard.
pub struct Shared {
    content: Mutex<Content>,
    icons: Mutex<Icons>,
    /// The window could not be created.
    has_failed: AtomicBool,
    /// How many menus have been opened. Only the last one stays.
    opened: AtomicUsize,
}

/// By where they come from, see [`Content::icons`].
type Icons = HashMap<String, Arc<Picture>>;

impl Shared {
    pub fn new(content: Content) -> Self {
        Self {
            content: Mutex::new(content),
            icons: Mutex::default(),
            has_failed: AtomicBool::new(false),
            opened: AtomicUsize::new(0),
        }
    }

    pub fn set(&self, content: Content) {
        *self.content.lock().unwrap_or_else(PoisonError::into_inner) = content;
    }

    pub fn add_icon(&self, source: &str, icon: &catalog::Icon) {
        let picture = Picture::from_premultiplied(icon.size, &icon.rgba);
        let mut icons = self.icons.lock().unwrap_or_else(PoisonError::into_inner);
        icons.insert(source.to_owned(), Arc::new(picture));
    }

    /// A screen reader can only read the menu of the system.
    pub fn needs_plain_menu(&self) -> bool {
        self.has_failed.load(Ordering::Relaxed) || has_screen_reader()
    }

    fn content(&self) -> Content {
        let content = self.content.lock();
        content.unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn icons(&self) -> Icons {
        let icons = self.icons.lock();
        icons.unwrap_or_else(PoisonError::into_inner).clone()
    }
}

fn has_screen_reader() -> bool {
    let mut is_there: windows_sys::core::BOOL = 0;
    let out = (&raw mut is_there).cast();
    // SAFETY: this question is answered with a BOOL.
    let read = unsafe { SystemParametersInfoW(SPI_GETSCREENREADER, 0, out, 0) };
    read != 0 && is_there != 0
}

/// Opens the menu next to a point of the screen. `send` is called on another thread.
pub fn open(shared: &Arc<Shared>, anchor: (i32, i32), send: impl Fn(TrayCommand) + Send + 'static) {
    if shared.needs_plain_menu() {
        return;
    }
    let shared = shared.clone();
    let number = shared.opened.fetch_add(1, Ordering::Relaxed) + 1;
    let opened = std::thread::Builder::new()
        .name("menu".into())
        .spawn(move || run(&shared, number, anchor, &send));
    if let Err(error) = opened {
        log::error!("{}", tf!("the tray menu did not open: {error}", error));
    }
}

/// What has happened to the window since the last look.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Input {
    Moved(i32, i32),
    Clicked(i32, i32),
    Key(u16),
    /// The user turned to something else.
    Left,
}

const CLASS: &str = "ArgusMenu";

thread_local! {
    static INPUT: RefCell<VecDeque<Input>> = const { RefCell::new(VecDeque::new()) };
}

/// SAFETY: only called by Windows, for windows of this module.
unsafe extern "system" fn handle(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let (x, y) = (i32::from(lparam as i16), i32::from((lparam >> 16) as i16));
    let input = match message {
        WM_MOUSEMOVE => Input::Moved(x, y),
        WM_LBUTTONUP => Input::Clicked(x, y),
        WM_KEYDOWN => Input::Key(wparam as u16),
        WM_ACTIVATE if wparam & 0xffff == WA_INACTIVE as usize => Input::Left,
        WM_CLOSE => Input::Left,
        // SAFETY: passes on exactly what Windows has sent.
        _ => return unsafe { DefWindowProcW(window, message, wparam, lparam) },
    };
    INPUT.with_borrow_mut(|queue| queue.push_back(input));
    0
}

fn run(shared: &Shared, number: usize, anchor: (i32, i32), send: &impl Fn(TrayCommand)) {
    // SAFETY: plain call without pointers. Positions are then in real pixels.
    unsafe { SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
    let class = wide(CLASS);
    // SAFETY: the class name outlives the call, and the procedure has the right type. The
    // second menu finds the class registered, which is fine.
    unsafe {
        RegisterClassW(&WNDCLASSW {
            lpfnWndProc: Some(handle),
            hInstance: GetModuleHandleW(null()),
            lpszClassName: class.as_ptr(),
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            ..Default::default()
        });
    }
    let Some(screen) = screen_at(anchor) else {
        return;
    };
    let style = WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_TOPMOST;
    let mut window = Surface::of_class(CLASS, style);
    if window.window.is_null() {
        log::error!("{}", t!("the tray menu could not be shown"));
        shared.has_failed.store(true, Ordering::Relaxed);
        return;
    }
    let scale = screen.scale;
    let mut view = View::new(shared.content(), shared.icons(), scale);
    let start = Instant::now();
    let mut last_frame = start;
    let mut is_shown = false;
    // The click that has opened the menu does not count.
    was_button_pressed();
    while shared.opened.load(Ordering::Relaxed) == number {
        pump();
        for input in INPUT.take() {
            match view.react(input) {
                Reaction::Nothing => {}
                Reaction::Send(command) => send(command),
                Reaction::SendAndClose(command) => {
                    send(command);
                    return;
                }
                Reaction::Close => return,
            }
        }
        let was_pressed = was_button_pressed();
        if is_shown && !window.is_under_pointer() {
            view.pointer_left();
            // If Windows did not give it the focus, nothing else tells about a click
            // somewhere else.
            if was_pressed {
                return;
            }
        }
        view.refresh(shared);
        let presence = (start.elapsed().as_secs_f32() / APPEAR).min(1.0);
        let now = Instant::now();
        let is_moving = view.animate(now - last_frame) || presence < 1.0;
        last_frame = now;
        if std::mem::take(&mut view.is_due) || is_moving {
            let canvas = view.picture();
            let size = (canvas.width as i32, canvas.height as i32);
            let around = px(AROUND, scale);
            let (x, y) = corner(anchor, size, around, px(10.0, scale), screen.area);
            let ease = super::head::ease(presence);
            let rise = px(10.0 * (1.0 - ease), scale);
            window.show(&canvas, (x, y + rise), (ease * 255.0) as u8);
            // The last steps of everything that moves are still to be shown.
            view.is_due = is_moving;
        }
        if !is_shown {
            is_shown = true;
            // SAFETY: a window of this thread.
            unsafe { SetForegroundWindow(window.window) };
        }
        let wait = if is_moving { 10 } else { 80 };
        // SAFETY: waits for messages only, without any handles.
        unsafe { MsgWaitForMultipleObjects(0, null(), 0, wait, QS_ALLINPUT) };
    }
}

/// Whether a button of the mouse is down, or was since the last call.
fn was_button_pressed() -> bool {
    // SAFETY: plain calls without pointers.
    let states = [VK_LBUTTON, VK_RBUTTON].map(|key| unsafe { GetAsyncKeyState(key.into()) });
    states.into_iter().any(|state| state != 0)
}

/// Seconds until the menu is fully there, and until a switch has moved.
const APPEAR: f32 = 0.14;
const SWITCHING: f32 = 0.13;

/// Where the window goes, including the shadow `around` it: above the point if there is
/// room, else below, and always on the screen.
fn corner(
    (x, y): (i32, i32),
    (width, height): (i32, i32),
    around: i32,
    gap: i32,
    (left, top, right, bottom): (i32, i32, i32, i32),
) -> (i32, i32) {
    let (width, height) = (width - around * 2, height - around * 2);
    let above = y - gap - height;
    let wanted = if above >= top + gap { above } else { y + gap };
    let across = (x - width / 2).min(right - gap - width).max(left + gap);
    let down = wanted.min(bottom - gap - height).max(top + gap);
    (across - around, down - around)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Switch {
    Protection,
    Network,
    Clock,
    Notices,
}

impl Switch {
    /// `None` if it cannot be used now.
    fn is_on(self, content: &Content) -> Option<bool> {
        let status = &content.state.status;
        let is_running = *status != Status::Stopped;
        match self {
            Self::Protection => Some(is_running && *status != Status::Paused),
            Self::Network => is_running.then_some(content.state.lock_mode),
            Self::Clock => content.on_screen.map(|(clock, _)| clock),
            Self::Notices => content.on_screen.map(|(_, notices)| notices),
        }
    }

    fn command(self, on: bool) -> TrayCommand {
        match self {
            Self::Protection => TrayCommand::Protect(on),
            Self::Network => TrayCommand::CutOff(on),
            Self::Clock => TrayCommand::Clock(on),
            Self::Notices => TrayCommand::Notices(on),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum What {
    Switch(Switch),
    Launch(String),
    Open,
    Quit,
}

/// Something to click, with its left, top, width and height in points.
#[derive(Debug, Clone, PartialEq)]
struct Item {
    area: [f32; 4],
    what: What,
}

#[derive(Debug, PartialEq, Eq)]
enum Reaction {
    Nothing,
    Send(TrayCommand),
    SendAndClose(TrayCommand),
    Close,
}

struct View {
    content: Content,
    /// Switches that the user has just moved. They show at once what is wanted, though it
    /// may take a moment until the dashboard says that it is so.
    wanted: HashMap<Switch, (bool, Instant)>,
    icons: Icons,
    times: Times,
    scale: f32,
    pictures: Pictures,
    /// Everything but the switches and the highlight.
    base: Canvas,
    items: Vec<Item>,
    selected: Option<usize>,
    by_pointer: bool,
    /// How far each switch is on, from 0 to 1.
    positions: HashMap<Switch, f32>,
    /// The picture has to be shown again.
    is_due: bool,
}

/// After that, a switch that did not do its work goes back.
const PATIENCE: Duration = Duration::from_secs(2);

impl View {
    fn new(content: Content, icons: Icons, scale: f32) -> Self {
        let mut view = Self {
            times: Times::now(&content),
            content,
            wanted: HashMap::new(),
            icons,
            scale,
            pictures: Pictures::new(),
            base: Canvas::new(1.0, 1.0),
            items: Vec::new(),
            selected: None,
            by_pointer: false,
            positions: HashMap::new(),
            is_due: true,
        };
        view.draw();
        view
    }

    fn draw(&mut self) {
        let selected = self.selected.and_then(|index| self.items.get(index));
        let selected = selected.map(|item| item.what.clone());
        (self.base, self.items) = picture::draw(
            &self.content,
            &self.times,
            &self.icons,
            self.scale,
            &self.pictures,
        );
        let mut items = self.items.iter();
        self.selected = items.position(|item| Some(&item.what) == selected.as_ref());
        self.is_due = true;
    }

    fn refresh(&mut self, shared: &Shared) {
        let content = shared.content();
        let icons = shared.icons();
        let times = Times::now(&content);
        let is_new =
            content != self.content || times != self.times || icons.len() != self.icons.len();
        if is_new {
            (self.content, self.times, self.icons) = (content, times, icons);
            self.draw();
        }
        let content = &self.content;
        self.wanted.retain(|switch, (on, since)| {
            switch.is_on(content) != Some(*on) && since.elapsed() < PATIENCE
        });
    }

    fn is_on(&self, switch: Switch) -> bool {
        let wanted = self.wanted.get(&switch).map(|(on, _)| *on);
        wanted.or_else(|| switch.is_on(&self.content)) == Some(true)
    }

    /// Returns whether something still moves.
    fn animate(&mut self, passed: Duration) -> bool {
        let step = passed.as_secs_f32() / SWITCHING;
        let mut is_moving = false;
        for item in &self.items {
            if let What::Switch(switch) = item.what {
                let goal = f32::from(self.is_on(switch));
                let position = self.positions.entry(switch).or_insert(goal);
                is_moving |= *position != goal;
                *position += (goal - *position).clamp(-step, step);
            }
        }
        is_moving
    }

    fn item_at(&self, x: i32, y: i32) -> Option<usize> {
        let point = |at: i32| at as f32 / self.scale - AROUND;
        let (x, y) = (point(x), point(y));
        self.items.iter().position(|item| {
            let [left, top, width, height] = item.area;
            (left..left + width).contains(&x) && (top..top + height).contains(&y)
        })
    }

    fn select(&mut self, index: Option<usize>, by_pointer: bool) {
        self.is_due |= index != self.selected || by_pointer != self.by_pointer;
        self.by_pointer = by_pointer;
        self.selected = index;
    }

    fn pointer_left(&mut self) {
        if self.by_pointer {
            self.select(None, true);
        }
    }

    fn react(&mut self, input: Input) -> Reaction {
        match input {
            Input::Left | Input::Key(VK_ESCAPE) => return Reaction::Close,
            Input::Moved(x, y) => self.select(self.item_at(x, y), true),
            Input::Clicked(x, y) => {
                self.select(self.item_at(x, y), true);
                return self.activate();
            }
            Input::Key(VK_RETURN | VK_SPACE) => return self.activate(),
            Input::Key(VK_DOWN) => self.step(true),
            Input::Key(VK_UP) => self.step(false),
            // SAFETY: plain call without pointers.
            Input::Key(VK_TAB) => self.step(unsafe { GetKeyState(VK_SHIFT.into()) } >= 0),
            Input::Key(_) => {}
        }
        Reaction::Nothing
    }

    fn step(&mut self, is_forward: bool) {
        let count = self.items.len();
        let next = match (self.selected, is_forward) {
            (None, true) => 0,
            (None, false) => count - 1,
            (Some(index), true) => (index + 1) % count,
            (Some(index), false) => (index + count - 1) % count,
        };
        self.select(Some(next), false);
    }

    fn activate(&mut self) -> Reaction {
        let Some(item) = self.selected.and_then(|index| self.items.get(index)) else {
            return Reaction::Nothing;
        };
        match item.what.clone() {
            What::Open => Reaction::SendAndClose(TrayCommand::Open),
            What::Quit => Reaction::SendAndClose(TrayCommand::Quit),
            What::Launch(app) => Reaction::SendAndClose(TrayCommand::Launch(app)),
            What::Switch(switch) => {
                let on = !self.is_on(switch);
                self.wanted.insert(switch, (on, Instant::now()));
                Reaction::Send(switch.command(on))
            }
        }
    }
}

/// The two times in the menu, as they are written.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Times {
    own: Option<String>,
    exit: Option<String>,
}

impl Times {
    fn now(content: &Content) -> Self {
        let time = |place: &Place| place.now().map(|now| clock::time(&now));
        let exit = content.state.exit.as_ref().and_then(Place::at_exit);
        Self {
            own: content.own.as_ref().and_then(time),
            exit: exit.as_ref().and_then(time),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geo_sync::ExitLocation;
    use crate::supervisor::{Access, AgentState, AppRun, AppState};

    fn app(name: &str, run: AppRun) -> AppState {
        AppState {
            name: name.into(),
            run,
            access: Access::Open,
            waiting: false,
            found: Vec::new(),
            processes: Vec::new(),
            closed: None,
            in_terminal: false,
            in_copy: false,
            outside: Vec::new(),
            terminal_starts: 0,
        }
    }

    fn content(status: Status) -> Content {
        let exit = ExitLocation {
            ip: "203.0.113.7".parse().unwrap(),
            country: "NL".into(),
            timezone: Some("Europe/Amsterdam".into()),
        };
        Content {
            own: Some(Place {
                zone: "Russian Standard Time".into(),
                city: "Moscow".into(),
                country: Some("RU".into()),
            }),
            on_screen: Some((true, false)),
            ..Content::new(AgentState {
                status,
                exit: Some(exit),
                latency: Some(42),
                apps: vec![app("One", AppRun::Running), app("Two", AppRun::Stopped)],
                ..AgentState::stopped()
            })
        }
    }

    fn view(content: Content) -> View {
        View::new(content, HashMap::new(), 1.0)
    }

    fn click(view: &mut View, what: &What) -> Reaction {
        let item = view.items.iter().find(|item| item.what == *what).unwrap();
        let [left, top, width, height] = item.area;
        let at = |start: f32, length: f32| (start + length / 2.0 + AROUND) as i32;
        view.react(Input::Clicked(at(left, width), at(top, height)))
    }

    #[test]
    fn every_row_does_what_it_says() {
        let mut view = view(content(Status::Protected));
        let send = |switch, command| (What::Switch(switch), Reaction::Send(command));
        for (what, expected) in [
            send(Switch::Clock, TrayCommand::Clock(false)),
            send(Switch::Notices, TrayCommand::Notices(true)),
            send(Switch::Network, TrayCommand::CutOff(true)),
            send(Switch::Protection, TrayCommand::Protect(false)),
            // It has moved, so the next click is the way back.
            send(Switch::Protection, TrayCommand::Protect(true)),
            (
                What::Launch("Two".into()),
                Reaction::SendAndClose(TrayCommand::Launch("Two".into())),
            ),
            (What::Open, Reaction::SendAndClose(TrayCommand::Open)),
            (What::Quit, Reaction::SendAndClose(TrayCommand::Quit)),
        ] {
            assert_eq!(click(&mut view, &what), expected, "{what:?}");
        }
        let beside = Input::Clicked(AROUND as i32 + 5, 40);
        assert_eq!(view.react(beside), Reaction::Nothing);
        assert_eq!(view.react(Input::Left), Reaction::Close);
    }

    #[test]
    fn a_switch_that_failed_goes_back() {
        let shared = Shared::new(content(Status::Protected));
        let mut view = view(shared.content());
        click(&mut view, &What::Switch(Switch::Clock));
        view.refresh(&shared);
        assert!(!view.is_on(Switch::Clock));
        let long_ago = Instant::now().checked_sub(PATIENCE * 2).unwrap();
        view.wanted.insert(Switch::Clock, (false, long_ago));
        view.refresh(&shared);
        assert!(view.is_on(Switch::Clock));
    }

    #[test]
    fn only_what_is_possible_can_be_chosen() {
        let has = |view: &View, what: What| view.items.iter().any(|item| item.what == what);
        // Without protection, Argus does not launch anything.
        let paused = view(content(Status::Paused));
        assert!(!has(&paused, What::Launch("Two".into())));
        assert!(has(&paused, What::Switch(Switch::Network)));
        let stopped = view(Content::new(AgentState::stopped()));
        assert!(has(&stopped, What::Switch(Switch::Protection)));
        assert!(!has(&stopped, What::Switch(Switch::Network)));
        assert!(!has(&stopped, What::Switch(Switch::Clock)));
        // It already runs.
        let protected = view(content(Status::Protected));
        assert!(!has(&protected, What::Launch("One".into())));
    }

    #[test]
    fn the_keyboard_reaches_everything() {
        let mut view = view(content(Status::Protected));
        for expected in 0..view.items.len() {
            view.react(Input::Key(VK_DOWN));
            assert_eq!(view.selected, Some(expected));
        }
        view.react(Input::Key(VK_DOWN));
        assert_eq!(view.selected, Some(0));
        // The pointer lies elsewhere, which does not matter now.
        view.pointer_left();
        let enter = view.react(Input::Key(VK_RETURN));
        assert_eq!(enter, Reaction::Send(TrayCommand::Protect(false)));
        view.react(Input::Key(VK_UP));
        let enter = view.react(Input::Key(VK_RETURN));
        assert_eq!(enter, Reaction::SendAndClose(TrayCommand::Quit));
        assert_eq!(view.react(Input::Key(VK_ESCAPE)), Reaction::Close);
    }

    #[test]
    fn the_menu_stays_on_the_screen() {
        let area = (0, 0, 1920, 1032);
        // 300 by 500 with a shadow of 20.
        let at = |anchor| corner(anchor, (340, 540), 20, 10, area);
        assert_eq!(at((1000, 1050)), (830, 502), "taskbar below");
        assert_eq!(at((1900, 1050)), (1590, 502), "in the corner");
        assert_eq!(at((1000, 5)), (830, -5), "taskbar above");
        assert_eq!(at((5, 600)), (-10, 70), "taskbar on the left");
    }

    #[test]
    fn rows_fill_the_menu_without_overlapping() {
        let mut many = content(Status::Blocked("a reason ".repeat(40)));
        many.state.apps = (0..9)
            .map(|number| app(&number.to_string(), AppRun::Stopped))
            .collect();
        let view = view(many);
        let mut bottom = 0.0;
        for item in &view.items[..view.items.len() - 1] {
            assert!(item.area[1] >= bottom, "{item:?}");
            bottom = item.area[1] + item.area[3];
        }
        let height = view.base.height as f32 - AROUND * 2.0;
        assert!((height - bottom - 8.0).abs() <= 1.0, "{height} {bottom}");
    }

    /// Writes what the menu looks like, for looking at it.
    #[test]
    #[ignore = "writes pictures into the temporary folder"]
    fn pictures_of_the_menu() {
        if std::env::var_os("ARGUS_RUSSIAN").is_some() {
            crate::lang::choose(crate::lang::Language::Russian);
        }
        let reason = "could not read the exit location, the service did not answer in time";
        let mut paused = content(Status::Paused);
        paused.state.exit = None;
        let mut many = content(Status::Locked);
        many.state.lock_mode = true;
        many.state.apps = (0..9)
            .map(|number| app(&format!("App {number}"), AppRun::Stopped))
            .collect();
        for (name, content) in [
            ("protected", content(Status::Protected)),
            ("blocked", content(Status::Blocked(reason.into()))),
            ("paused", paused),
            ("stopped", Content::new(AgentState::stopped())),
            ("locked", many),
        ] {
            let mut view = View::new(content, HashMap::new(), 1.5);
            view.animate(Duration::ZERO);
            view.react(Input::Moved(300, 350));
            let canvas = view.picture();
            let mut file = format!("{} {}\n", canvas.width, canvas.height).into_bytes();
            file.extend(canvas.to_bgra());
            let path = std::env::temp_dir().join(format!("argus-menu-{name}.bgra"));
            std::fs::write(path, file).unwrap();
        }
    }
}
