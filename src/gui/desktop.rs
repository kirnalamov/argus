//! What Argus shows outside its window: the user's own time, a notice once
//! everything fits a new exit region, and one when Argus closed a connection.
//!
//! These are plain layered windows in their own thread, so they also work while the
//! dashboard is hidden. The clock lets every click through, except while the user is
//! moving it.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use super::clock::{self, Place};
use crate::backend::ProcessId;
use crate::config::DesktopConfig;
use crate::geo_sync::country_name;
use crate::supervisor::{AgentState, Closed, Status};

/// What the windows show, as far as the dashboard decides it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Wishes {
    pub own: Option<Place>,
    pub shows: DesktopConfig,
    pub syncs: bool,
    /// The user may drag the clock now.
    pub moving: bool,
}

/// What the user does with the windows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Told {
    /// A notice was clicked.
    Open,
    /// The clock was dropped here. See [`DesktopConfig::clock_place`].
    Moved {
        place: [u16; 2],
        screen: Option<String>,
    },
    /// The wheel was turned above the clock, by so many steps.
    Resized(i32),
    /// The clock is to stay where it is.
    Pinned,
    /// Not the user: Windows or a newer version ends Argus.
    Quit,
}

/// Left, top, right and bottom, in pixels.
type Area = (i32, i32, i32, i32);

/// The corner of something of this size at a place. See [`DesktopConfig::clock_place`].
fn corner_at(place: [u16; 2], (width, height): (i32, i32), area: Area) -> (i32, i32) {
    let along = |part: u16, start: i32, room: i32| {
        start + (room.max(0) as f32 * f32::from(part) / 1000.0).round() as i32
    };
    (
        along(place[0], area.0, area.2 - area.0 - width),
        along(place[1], area.1, area.3 - area.1 - height),
    )
}

/// The reverse of [`corner_at`]. Whatever lies outside is brought back to the edge.
fn place_of((x, y): (i32, i32), (width, height): (i32, i32), area: Area) -> [u16; 2] {
    let part = |offset: i32, room: i32| {
        let part = offset as f32 / room.max(1) as f32;
        (part.clamp(0.0, 1.0) * 1000.0).round() as u16
    };
    [
        part(x - area.0, area.2 - area.0 - width),
        part(y - area.1, area.3 - area.1 - height),
    ]
}

/// At the bottom right, but not on top of the clock.
fn notice_corner(
    (width, height): (i32, i32),
    area: Area,
    gap: i32,
    clock: Option<Area>,
) -> (i32, i32) {
    let x = area.2 - width;
    let y = area.3 - height - gap;
    let Some(clock) = clock else {
        return (x, y);
    };
    let apart = clock.2 <= x || clock.0 >= x + width || clock.3 <= y || clock.1 >= y + height;
    if apart {
        return (x, y);
    }
    let above = clock.1 - height;
    let below = clock.3;
    if above >= area.1 {
        (x, above)
    } else if below + height <= area.3 {
        (x, below)
    } else {
        (x, y)
    }
}

/// A message at the bottom right.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub title: String,
    pub text: String,
    /// The flag before the text. None if empty.
    pub country: String,
    /// Something did not work, rather than news.
    pub warning: bool,
}

/// Notices when Argus closed connections of an app, as often as the supervisor
/// finds it worth telling, when a command in a terminal started a console program
/// under protection, and when one runs past it.
#[derive(Debug, Default)]
pub struct ClosedWatch {
    told: HashMap<String, u32>,
    outside: HashMap<String, Vec<ProcessId>>,
    started: HashMap<String, u32>,
}

impl ClosedWatch {
    pub fn changed(&mut self, state: &AgentState) -> Option<Notice> {
        let mut notice = None;
        for app in &state.apps {
            let Some(closed) = &app.closed else {
                continue;
            };
            let known = self.told.insert(app.name.clone(), closed.told);
            if closed.told > known.unwrap_or(0) {
                notice = Some(closed_notice(&app.name, closed));
            }
        }
        for app in &state.apps {
            let known = self.started.insert(app.name.clone(), app.terminal_starts);
            if app.terminal_starts > known.unwrap_or(0) {
                notice = Some(Notice {
                    title: tf!("{}: protected", shorten(&app.name, 18)),
                    text: shorten(t!("Started from a terminal, under Argus"), LINE),
                    country: String::new(),
                    warning: false,
                });
            }
        }
        for app in &state.apps {
            let known = self.outside.get(&app.name).cloned().unwrap_or_default();
            if app.outside.iter().any(|pid| !known.contains(pid)) {
                notice = Some(Notice {
                    title: tf!("{}: no protection", shorten(&app.name, 18)),
                    text: shorten(t!("Open a new terminal and start it again"), LINE),
                    country: String::new(),
                    warning: true,
                });
            }
        }
        self.outside = state
            .apps
            .iter()
            .filter(|app| !app.outside.is_empty())
            .map(|app| (app.name.clone(), app.outside.clone()))
            .collect();
        notice
    }
}

/// The notice has room for about this many letters in a line.
const LINE: usize = 40;

fn closed_notice(app: &str, closed: &Closed) -> Notice {
    let app = shorten(app, 18);
    let cause = closed.why.cause();
    let mut text: String = cause.chars().take(1).flat_map(char::to_uppercase).collect();
    text.extend(cause.chars().skip(1));
    if let Some(remote) = closed.remote {
        let with_address = format!("{text} · {}", remote.ip());
        if with_address.chars().count() <= LINE {
            text = with_address;
        }
    }
    Notice {
        title: tf!("{}: connection closed", app),
        text: shorten(&text, LINE),
        country: String::new(),
        warning: true,
    }
}

fn shorten(text: &str, letters: usize) -> String {
    if text.chars().count() <= letters {
        return text.to_owned();
    }
    let mut short: String = text.chars().take(letters - 1).collect();
    short.push('…');
    short
}

/// Notices when the region of the exit has changed and everything fits it.
#[derive(Debug, Default)]
pub struct RegionWatch {
    /// Country and time zone.
    known: Option<(String, Option<String>)>,
}

impl RegionWatch {
    /// The first region after the start is not a change.
    pub fn changed(&mut self, state: &AgentState, syncs: bool) -> Option<Notice> {
        if !matches!(state.status, Status::Protected | Status::Locked) {
            return None;
        }
        let exit = state.exit.as_ref()?;
        let region = (exit.country.clone(), exit.timezone.clone());
        if self.known.as_ref() == Some(&region) {
            return None;
        }
        let before = self.known.replace(region)?;
        // Some services tell the country only; that is not another place.
        if before.0 == exit.country && (before.1.is_none() || exit.timezone.is_none()) {
            return None;
        }
        let country = country_name(&exit.country);
        let time = Place::at_exit(exit).and_then(|place| place.now());
        let is_synced = state
            .synced
            .as_ref()
            .is_some_and(|synced| synced.country == exit.country);
        let text = match time {
            Some(time) if syncs && is_synced => {
                tf!("{country}, time {}", clock::time(&time), country)
            }
            _ if syncs => tf!("{country}, the time is still yours", country),
            _ => tf!("{country}, exit verified", country),
        };
        Some(Notice {
            title: t!("New exit, all is well").into(),
            text,
            country: exit.country.clone(),
            warning: false,
        })
    }
}

/// How long a notice stays.
const STAY: Duration = Duration::from_secs(7);
const SLIDE: f32 = 0.35;

/// When a notice appears and goes.
#[derive(Debug)]
struct Showing {
    notice: Notice,
    since: Instant,
    until: Instant,
}

impl Showing {
    fn new(notice: Notice) -> Self {
        let since = Instant::now();
        Self {
            notice,
            since,
            until: since + STAY,
        }
    }

    /// 0 is gone and 1 is fully there. `None` once it is over.
    fn presence(&self) -> Option<f32> {
        let now = Instant::now();
        let left = self.until.checked_duration_since(now)?;
        let shown = now - self.since;
        Some((shown.min(left).as_secs_f32() / SLIDE).min(1.0))
    }
}

#[cfg(windows)]
pub use windows::Desktop;

#[cfg(not(windows))]
pub struct Desktop;

#[cfg(not(windows))]
impl Desktop {
    pub fn start(
        _: impl Fn() -> AgentState + Send + 'static,
        _: impl Fn(Told) + Send + 'static,
    ) -> Option<Self> {
        None
    }

    pub fn set(&self, _: Wishes) {}

    pub fn show_example(&self) {}
}

/// Whether the clock lies on something bright, where its letters have to be dark.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Backdrop {
    is_bright: bool,
    /// The last look said otherwise.
    doubts: bool,
}

impl Backdrop {
    /// `brightness` is from 0 to 1. A film behind the clock must not make it flicker, so
    /// a change has to be clear and to last until the next look, except for a new place.
    fn look(&mut self, brightness: f32, is_new_place: bool) {
        let is_bright = match (is_new_place, self.is_bright) {
            (true, _) => brightness > 0.5,
            (_, true) => brightness > 0.42,
            (_, false) => brightness > 0.58,
        };
        let differs = is_bright != self.is_bright;
        if differs && (is_new_place || self.doubts) {
            self.is_bright = is_bright;
            self.doubts = false;
        } else {
            self.doubts = differs;
        }
    }
}

/// The average brightness behind a half transparent picture, from a copy of the screen
/// with blue, green, red and an unused byte for each pixel.
#[cfg(windows)]
fn behind(screen: &[u8], light: &[(f32, f32)]) -> Option<f32> {
    let (mut sum, mut count) = (0.0, 0);
    for (pixel, (own, alpha)) in screen.as_chunks::<4>().0.iter().zip(light) {
        // Too little of the rest shines through the letters.
        if *alpha < 0.5 {
            let [blue, green, red] = [pixel[0], pixel[1], pixel[2]].map(|c| f32::from(c) / 255.0);
            let seen = super::canvas::gray(red, green, blue);
            sum += ((seen - own) / (1.0 - alpha)).clamp(0.0, 1.0);
            count += 1;
        }
    }
    (count > light.len() / 4).then(|| sum / count as f32)
}

#[cfg(windows)]
pub(super) mod windows {
    use std::cell::Cell;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::thread::JoinHandle;

    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, SIZE, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::{
        AC_SRC_ALPHA, AC_SRC_OVER, BLENDFUNCTION, BitBlt, CreateCompatibleDC, DeleteDC,
        DeleteObject, EnumDisplayMonitors, GdiFlush, GetDC, GetMonitorInfoW, HBITMAP, HDC,
        HMONITOR, MONITORINFO, MONITORINFOEXW, ReleaseDC, SRCCOPY, SelectObject,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::HiDpi::{
        DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForMonitor, MDT_EFFECTIVE_DPI,
        SetThreadDpiAwarenessContext,
    };
    use windows_sys::Win32::UI::Shell::{
        QUNS_BUSY, QUNS_PRESENTATION_MODE, QUNS_RUNNING_D3D_FULL_SCREEN,
        SHQueryUserNotificationState,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::*;

    use super::super::canvas::{Align, Canvas, Font, LIGHT, Picture, REGULAR, SEMIBOLD};
    use super::*;

    const CLASS: &str = "ArgusDesktop";

    /// Both windows, until it is dropped.
    pub struct Desktop {
        wishes: Arc<Mutex<Wishes>>,
        stop: Arc<AtomicBool>,
        example: Arc<AtomicBool>,
        worker: Option<JoinHandle<()>>,
    }

    impl Desktop {
        /// `tell` is called on the thread of the windows.
        pub fn start(
            state: impl Fn() -> AgentState + Send + 'static,
            tell: impl Fn(Told) + Send + 'static,
        ) -> Option<Self> {
            let wishes = Arc::new(Mutex::new(Wishes::default()));
            let stop = Arc::new(AtomicBool::new(false));
            let example = Arc::new(AtomicBool::new(false));
            let worker = {
                let (wishes, stop, example) = (wishes.clone(), stop.clone(), example.clone());
                std::thread::Builder::new()
                    .name("desktop".into())
                    .spawn(move || run(&wishes, &stop, &example, &state, &tell))
            };
            match worker {
                Ok(worker) => Some(Self {
                    wishes,
                    stop,
                    example,
                    worker: Some(worker),
                }),
                Err(error) => {
                    log::error!(
                        "{}",
                        tf!("the clock and notifications did not start: {error}", error)
                    );
                    None
                }
            }
        }

        pub fn set(&self, wishes: Wishes) {
            *self.wishes.lock().unwrap_or_else(PoisonError::into_inner) = wishes;
        }

        /// Shows a notice without any reason, so that the user sees its size.
        pub fn show_example(&self) {
            self.example.store(true, Ordering::Relaxed);
        }
    }

    impl Drop for Desktop {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }

    thread_local! {
        /// Where the notice was clicked.
        static CLICK: Cell<Option<(i32, i32)>> = const { Cell::new(None) };
        /// The clock while it can be moved.
        static MOVING: Cell<HWND> = const { Cell::new(null_mut()) };
        static DROPPED: Cell<bool> = const { Cell::new(false) };
        static PINNED: Cell<bool> = const { Cell::new(false) };
        static WHEEL: Cell<i32> = const { Cell::new(0) };
    }

    /// SAFETY: only called by Windows, for windows of this module.
    unsafe extern "system" fn handle(
        window: HWND,
        message: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if !window.is_null() && window == MOVING.get() {
            match message {
                // Windows itself moves what it takes for a title bar.
                WM_NCHITTEST => return HTCAPTION as LRESULT,
                WM_EXITSIZEMOVE => DROPPED.set(true),
                WM_NCLBUTTONDBLCLK => {
                    PINNED.set(true);
                    return 0;
                }
                WM_MOUSEWHEEL => {
                    WHEEL.set(WHEEL.get() + i32::from((wparam >> 16) as i16));
                    return 0;
                }
                _ => {}
            }
        } else if message == WM_LBUTTONUP {
            let (x, y) = (lparam as i16, (lparam >> 16) as i16);
            CLICK.set(Some((x.into(), y.into())));
            return 0;
        }
        // SAFETY: passes on exactly what Windows has sent.
        unsafe { DefWindowProcW(window, message, wparam, lparam) }
    }

    fn run(
        wishes: &Mutex<Wishes>,
        stop: &AtomicBool,
        example: &AtomicBool,
        state: &impl Fn() -> AgentState,
        tell: &impl Fn(Told),
    ) {
        // SAFETY: plain call without pointers. Positions are then in real pixels.
        unsafe { SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
        let class = wide(CLASS);
        // SAFETY: the class name outlives the call, and the procedure has the right type.
        unsafe {
            RegisterClassW(&WNDCLASSW {
                lpfnWndProc: Some(handle),
                hInstance: GetModuleHandleW(null()),
                lpszClassName: class.as_ptr(),
                hCursor: LoadCursorW(null_mut(), IDC_HAND),
                ..Default::default()
            });
        }
        let mut pictures = Pictures::new();
        let mut clock_window: Option<(Layer, Surface)> = None;
        let mut clock_shown = None;
        let mut backdrop = Backdrop::default();
        let mut notice_window: Option<Surface> = None;
        let mut watch = RegionWatch::default();
        let mut closed_watch = ClosedWatch::default();
        let mut waiting: Option<Notice> = None;
        let mut showing: Option<Showing> = None;
        let mut looked_at: Option<Instant> = None;
        let mut known = Wishes::default();
        // How many times in a row the clock was found below other windows.
        let mut lost_top = 0;
        // The size of the notice that is shown.
        let mut notice_scale = 1.0;

        while !stop.load(Ordering::Relaxed) {
            pump();
            let wishes = wishes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();

            if DROPPED.take()
                && let Some((_, window)) = &mut clock_window
                && let Some(told) = window.find_place()
            {
                tell(told);
            }
            let steps = WHEEL.get() / WHEEL_DELTA as i32;
            if steps != 0 {
                WHEEL.set(WHEEL.get() % WHEEL_DELTA as i32);
                tell(Told::Resized(steps));
            }
            if PINNED.take() {
                tell(Told::Pinned);
            }
            if example.swap(false, Ordering::Relaxed) {
                let state = state();
                let exit = state.exit.as_ref();
                waiting = Some(Notice {
                    title: t!("This is what a notification looks like").into(),
                    text: t!("Click it to open Argus").into(),
                    country: exit.map_or("NL".into(), |exit| exit.country.clone()),
                    warning: false,
                });
                showing = None;
                notice_window = None;
            }

            let is_due = looked_at.is_none_or(|last| last.elapsed() >= Duration::from_millis(500));
            if is_due || known != wishes {
                looked_at = Some(Instant::now());
                known = wishes.clone();
                let now = state();
                let notice = watch.changed(&now, wishes.syncs);
                if let Some(notice) = notice.or_else(|| closed_watch.changed(&now)) {
                    waiting = wishes.shows.notify.then_some(notice);
                }
                let shows = &wishes.shows;
                let now = wishes.own.as_ref().filter(|_| shows.clock);
                if let Some((own, time)) = now.and_then(|own| Some((own.clone(), own.now()?))) {
                    let layer = Layer::of(&wishes);
                    if clock_window.as_ref().is_none_or(|(old, _)| *old != layer) {
                        clock_shown = None;
                        clock_window = None;
                    }
                    let (_, window) =
                        clock_window.get_or_insert_with(|| (layer, Surface::new(layer)));
                    let is_moving = layer == Layer::Movable;
                    MOVING.set(if is_moving { window.window } else { null_mut() });
                    let screen = screen(shows.clock_screen.as_deref());
                    let mut paint = |window: &mut Surface, is_dark: bool| {
                        let style = ClockStyle {
                            scale: screen.scale * f32::from(shows.clock_size) / 100.0,
                            is_left: shows.clock_place.is_some_and(|place| place[0] < 500),
                            is_moving,
                            is_dark,
                        };
                        let canvas = draw_clock(&own, &time, style, &mut pictures);
                        let size = (canvas.width as i32, canvas.height as i32);
                        let usual = (
                            screen.area.2 - size.0 - px(8.0, screen.scale),
                            screen.area.3 - size.1 - px(4.0, screen.scale),
                        );
                        let corner = shows
                            .clock_place
                            .map_or(usual, |place| corner_at(place, size, screen.area));
                        window.show(&canvas, corner, 255);
                    };
                    let look = (shows.clock_size, shows.clock_place, screen.clone());
                    let last_look = clock_shown.as_ref().map(|(_, _, look)| look);
                    let is_new_place = last_look != Some(&look);
                    let shown = Some((own.clone(), time, look));
                    // While it is moved it has a dark frame of its own.
                    let was_dark = backdrop.is_bright && !is_moving;
                    if clock_shown != shown {
                        paint(window, was_dark);
                        clock_shown = shown;
                    }
                    if let Some(brightness) = window.brightness_behind() {
                        backdrop.look(brightness, is_new_place);
                    }
                    let is_dark = backdrop.is_bright && !is_moving;
                    if is_dark != was_dark {
                        paint(window, is_dark);
                    }
                    if layer == Layer::Desktop {
                        window.lie_on_desktop();
                    } else if window.stay_on_top() {
                        lost_top += 1;
                    } else {
                        lost_top = 0;
                    }
                    // Putting it back did not help: a new window, as a switch of the
                    // layer makes one.
                    if lost_top >= 4 {
                        lost_top = 0;
                        clock_window = None;
                        clock_shown = None;
                    }
                } else {
                    MOVING.set(null_mut());
                    clock_window = None;
                }
            }

            if showing.is_none() && waiting.is_some() && !is_busy() {
                showing = waiting.take().map(Showing::new);
            }
            if let Some(current) = &mut showing {
                match current.presence() {
                    None => {
                        showing = None;
                        notice_window = None;
                    }
                    Some(presence) => {
                        let window =
                            notice_window.get_or_insert_with(|| Surface::new(Layer::Notice));
                        let ease = super::super::head::ease(presence);
                        if window.canvas_size.is_none() || presence < 1.0 {
                            let screen = screen(None);
                            let scale = screen.scale * f32::from(wishes.shows.notify_size) / 100.0;
                            notice_scale = scale;
                            let canvas = draw_notice(&current.notice, scale, &mut pictures);
                            let size = (canvas.width as i32, canvas.height as i32);
                            let gap = px(8.0, screen.scale);
                            let clock = clock_window.as_ref().and_then(|(_, clock)| {
                                let (x, y, width, height) = clock.canvas_size?;
                                Some((x, y, x + width, y + height))
                            });
                            let (x, y) = notice_corner(size, screen.area, gap, clock);
                            let slide = px(28.0 * (1.0 - ease), scale);
                            window.show(&canvas, (x + slide, y), (ease * 255.0) as u8);
                        }
                        if window.is_under_pointer() {
                            current.until = current.until.max(Instant::now() + STAY / 2);
                        }
                        if let Some((x, y)) = CLICK.take() {
                            let (close_x, close_y) = close_center(notice_scale);
                            let reach = px(22.0, notice_scale);
                            let closes =
                                (x - close_x).abs() <= reach && (y - close_y).abs() <= reach;
                            if !closes {
                                tell(Told::Open);
                            }
                            current.until = Instant::now() + Duration::from_secs_f32(SLIDE);
                        }
                    }
                }
            }

            let moving = showing
                .as_ref()
                .and_then(Showing::presence)
                .is_some_and(|presence| presence < 1.0);
            let wait = match (moving, showing.is_some() || wishes.moving) {
                (true, _) => 15,
                (_, true) => 60,
                _ => 250,
            };
            // SAFETY: waits for messages only, without any handles.
            unsafe { MsgWaitForMultipleObjects(0, null(), 0, wait, QS_ALLINPUT) };
        }
    }

    pub fn pump() {
        let mut message = MSG::default();
        // SAFETY: valid out pointer, and only messages of this thread.
        unsafe {
            while PeekMessageW(&raw mut message, null_mut(), 0, 0, PM_REMOVE) != 0 {
                DispatchMessageW(&raw const message);
            }
        }
    }

    pub fn px(points: f32, scale: f32) -> i32 {
        (points * scale).round() as i32
    }

    #[derive(Debug, Clone, PartialEq)]
    pub struct Screen {
        name: String,
        /// Without the taskbar.
        pub area: Area,
        pub scale: f32,
        is_main: bool,
    }

    /// SAFETY: only called by `EnumDisplayMonitors` below, with a `Vec` behind `list`.
    unsafe extern "system" fn add_screen(
        monitor: HMONITOR,
        _: HDC,
        _: *mut RECT,
        list: LPARAM,
    ) -> windows_sys::core::BOOL {
        let mut info = MONITORINFOEXW::default();
        info.monitorInfo.cbSize = size_of::<MONITORINFOEXW>() as u32;
        let (mut dpi, mut same) = (96, 96);
        // SAFETY: the size says which structure it is, and the list outlives the call.
        unsafe {
            if GetMonitorInfoW(monitor, (&raw mut info).cast::<MONITORINFO>()) != 0 {
                GetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &raw mut dpi, &raw mut same);
                let name = info.szDevice;
                let end = name.iter().position(|unit| *unit == 0);
                let area = info.monitorInfo.rcWork;
                (*(list as *mut Vec<Screen>)).push(Screen {
                    name: String::from_utf16_lossy(&name[..end.unwrap_or(name.len())]),
                    area: (area.left, area.top, area.right, area.bottom),
                    scale: dpi.max(48) as f32 / 96.0,
                    is_main: info.monitorInfo.dwFlags & MONITORINFOF_PRIMARY != 0,
                });
            }
        }
        1
    }

    fn screens() -> Vec<Screen> {
        let mut list: Vec<Screen> = Vec::new();
        // SAFETY: the callback gets the list only during this call.
        unsafe {
            EnumDisplayMonitors(
                null_mut(),
                null(),
                Some(add_screen),
                (&raw mut list) as LPARAM,
            )
        };
        list
    }

    /// The screen on which a point lies, or the closest one.
    pub fn screen_at((x, y): (i32, i32)) -> Option<Screen> {
        let far = |screen: &Screen| {
            let (left, top, right, bottom) = screen.area;
            let off = |at: i32, start: i32, end: i32| (start - at).max(at - end).max(0);
            off(x, left, right) + off(y, top, bottom)
        };
        screens().into_iter().min_by_key(far)
    }

    /// The screen of this name, or the main one.
    fn screen(name: Option<&str>) -> Screen {
        let mut list = screens();
        if list.is_empty() {
            // While the screens are being switched.
            return Screen {
                name: String::new(),
                area: (0, 0, 1280, 720),
                scale: 1.0,
                is_main: true,
            };
        }
        let wanted = list.iter().position(|s| Some(&s.name[..]) == name);
        let index = wanted.or_else(|| list.iter().position(|screen| screen.is_main));
        list.swap_remove(index.unwrap_or(0))
    }

    /// Where a window lies in the order of windows, and whether it takes clicks.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Layer {
        /// The clock below all programs.
        Desktop,
        /// The clock above them.
        Top,
        /// The clock while the user moves it.
        Movable,
        Notice,
    }

    impl Layer {
        fn of(wishes: &Wishes) -> Self {
            if wishes.moving {
                Self::Movable
            } else if wishes.shows.clock_on_top {
                Self::Top
            } else {
                Self::Desktop
            }
        }
    }

    /// Whether something covers the whole screen, such as a game or a film.
    fn is_busy() -> bool {
        let mut state = 0;
        // SAFETY: valid out pointer.
        let read = unsafe { SHQueryUserNotificationState(&raw mut state) };
        let full = [
            QUNS_BUSY,
            QUNS_RUNNING_D3D_FULL_SCREEN,
            QUNS_PRESENTATION_MODE,
        ];
        read >= 0 && full.contains(&state)
    }

    pub struct Surface {
        pub window: HWND,
        canvas_size: Option<(i32, i32, i32, i32)>,
        /// What it shows itself, to tell that from what is behind.
        light: Vec<(f32, f32)>,
    }

    impl Surface {
        fn new(layer: Layer) -> Self {
            let mut style = WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE;
            if matches!(layer, Layer::Desktop | Layer::Top) {
                style |= WS_EX_TRANSPARENT;
            }
            if layer != Layer::Desktop {
                style |= WS_EX_TOPMOST;
            }
            Self::of_class(CLASS, style)
        }

        /// The class has to be registered. The window is null if Windows refuses it.
        pub fn of_class(class: &str, style: WINDOW_EX_STYLE) -> Self {
            let class = wide(class);
            let title = wide("Argus");
            // SAFETY: both texts outlive the call, and the class is registered.
            let window = unsafe {
                CreateWindowExW(
                    style,
                    class.as_ptr(),
                    title.as_ptr(),
                    WS_POPUP,
                    0,
                    0,
                    0,
                    0,
                    null_mut(),
                    null_mut(),
                    GetModuleHandleW(null()),
                    null(),
                )
            };
            Self {
                window,
                canvas_size: None,
                light: Vec::new(),
            }
        }

        pub fn show(&mut self, canvas: &Canvas, (x, y): (i32, i32), opacity: u8) {
            let (width, height) = (canvas.width as i32, canvas.height as i32);
            let position = POINT { x, y };
            let origin = POINT { x: 0, y: 0 };
            let size = SIZE {
                cx: width,
                cy: height,
            };
            let blend = BLENDFUNCTION {
                BlendOp: AC_SRC_OVER as u8,
                BlendFlags: 0,
                SourceConstantAlpha: opacity,
                AlphaFormat: AC_SRC_ALPHA as u8,
            };
            let Some(bitmap) = Bitmap::new(canvas) else {
                return;
            };
            // SAFETY: the bitmap is selected into the context until after the call, and
            // Windows copies it.
            unsafe {
                UpdateLayeredWindow(
                    self.window,
                    null_mut(),
                    &raw const position,
                    &raw const size,
                    bitmap.context,
                    &raw const origin,
                    0,
                    &raw const blend,
                    ULW_ALPHA,
                );
                ShowWindow(self.window, SW_SHOWNOACTIVATE);
            }
            self.canvas_size = Some((x, y, width, height));
            self.light = canvas.light();
        }

        /// How bright the screen is behind this window, from 0 to 1. Only the average
        /// leaves this function.
        fn brightness_behind(&self) -> Option<f32> {
            let (x, y, width, height) = self.canvas_size?;
            let (columns, rows) = (width as usize, height as usize);
            let mut pixels = vec![0_u8; columns * rows * 4];
            // SAFETY: everything is checked before use and freed here. The bitmap has
            // four bytes for each pixel, and is read after GdiFlush.
            let is_read = unsafe {
                let screen = GetDC(null_mut());
                let context = CreateCompatibleDC(screen);
                let bitmap = super::super::canvas::new_bitmap(context, columns, rows);
                let is_read = bitmap.is_some_and(|(bitmap, source)| {
                    let previous = SelectObject(context, bitmap);
                    let copied = BitBlt(context, 0, 0, width, height, screen, x, y, SRCCOPY);
                    GdiFlush();
                    std::ptr::copy_nonoverlapping(source, pixels.as_mut_ptr(), pixels.len());
                    SelectObject(context, previous);
                    DeleteObject(bitmap);
                    copied != 0
                });
                DeleteDC(context);
                ReleaseDC(null_mut(), screen);
                is_read
            };
            is_read.then(|| behind(&pixels, &self.light)).flatten()
        }

        /// Keeps the window directly above the desktop: below every program, but also
        /// there when the desktop is brought to the front with Win+D.
        fn lie_on_desktop(&self) {
            let Some(desktop) = desktop_window() else {
                return;
            };
            let flags = SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE;
            // SAFETY: handles of windows may be stale, and then these calls just fail.
            unsafe {
                let is_topmost = |window: HWND| {
                    GetWindowLongPtrW(window, GWL_EXSTYLE) as u32 & WS_EX_TOPMOST != 0
                };
                let mut between = Vec::new();
                let mut above = GetWindow(desktop, GW_HWNDPREV);
                // Windows that nobody sees do not matter.
                while !above.is_null() && !is_topmost(above) && between.len() < 256 {
                    if above == self.window {
                        return;
                    }
                    between.push(above);
                    if IsWindowVisible(above) != 0 {
                        break;
                    }
                    above = GetWindow(above, GW_HWNDPREV);
                }
                if above.is_null() || is_topmost(above) {
                    // The desktop has been brought to the front.
                    SetWindowPos(self.window, HWND_TOP, 0, 0, 0, 0, flags);
                    return;
                }
                // Windows refuses a place next to a program with more rights.
                let is_placed = between
                    .into_iter()
                    .any(|above| SetWindowPos(self.window, above, 0, 0, 0, 0, flags) != 0);
                if !is_placed {
                    SetWindowPos(self.window, HWND_BOTTOM, 0, 0, 0, 0, flags);
                }
            }
        }

        /// Other programs can take that place away. A window made while Windows still
        /// starts can also end up among the usual ones, with its style still saying
        /// otherwise: then a usual window lies above it.
        /// Returns whether it had to be put back.
        fn stay_on_top(&self) -> bool {
            let flags = SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW;
            // SAFETY: handles of windows may be stale, and then these calls just fail.
            unsafe {
                let is_topmost = |window: HWND| {
                    GetWindowLongPtrW(window, GWL_EXSTYLE) as u32 & WS_EX_TOPMOST != 0
                };
                // Windows above all others come first, so only those may be above it.
                let mut is_covered = false;
                let mut above = GetWindow(self.window, GW_HWNDPREV);
                for _ in 0..512 {
                    if above.is_null() {
                        break;
                    }
                    if !is_topmost(above) && IsWindowVisible(above) != 0 {
                        is_covered = true;
                        break;
                    }
                    above = GetWindow(above, GW_HWNDPREV);
                }
                let is_lost =
                    is_covered || !is_topmost(self.window) || IsWindowVisible(self.window) == 0;
                if is_lost {
                    SetWindowPos(self.window, HWND_TOPMOST, 0, 0, 0, 0, flags);
                }
                is_lost
            }
        }

        /// Where the user has dropped it.
        fn find_place(&mut self) -> Option<Told> {
            let mut rect = RECT::default();
            // SAFETY: a window of this thread and a valid out pointer.
            if unsafe { GetWindowRect(self.window, &raw mut rect) } == 0 {
                return None;
            }
            let size = (rect.right - rect.left, rect.bottom - rect.top);
            let center = (rect.left + size.0 / 2, rect.top + size.1 / 2);
            let screen = screen_at(center)?;
            let place = place_of((rect.left, rect.top), size, screen.area);
            self.canvas_size = Some((rect.left, rect.top, size.0, size.1));
            Some(Told::Moved {
                place,
                screen: (!screen.is_main).then_some(screen.name),
            })
        }

        pub fn is_under_pointer(&self) -> bool {
            let Some((x, y, width, height)) = self.canvas_size else {
                return false;
            };
            let mut pointer = POINT::default();
            // SAFETY: valid out pointer.
            let read = unsafe { GetCursorPos(&raw mut pointer) };
            read != 0 && (x..x + width).contains(&pointer.x) && (y..y + height).contains(&pointer.y)
        }
    }

    impl Drop for Surface {
        fn drop(&mut self) {
            // SAFETY: created by this thread.
            unsafe { DestroyWindow(self.window) };
        }
    }

    /// The window with the desktop icons.
    fn desktop_window() -> Option<HWND> {
        let (program, worker) = (wide("Progman"), wide("WorkerW"));
        let icons = wide("SHELLDLL_DefView");
        // SAFETY: the names outlive the calls, and no window is dereferenced.
        unsafe {
            let has_icons = |window: HWND| {
                let found = FindWindowExW(window, null_mut(), icons.as_ptr(), null());
                !found.is_null()
            };
            let main = FindWindowW(program.as_ptr(), null());
            if !main.is_null() && has_icons(main) {
                return Some(main);
            }
            let mut window = null_mut();
            loop {
                window = FindWindowExW(null_mut(), window, worker.as_ptr(), null());
                if window.is_null() {
                    return Some(main).filter(|main| !main.is_null());
                }
                if has_icons(window) {
                    return Some(window);
                }
            }
        }
    }

    /// A canvas that Windows can copy from.
    struct Bitmap {
        context: HDC,
        bitmap: HBITMAP,
        previous: *mut core::ffi::c_void,
    }

    impl Bitmap {
        fn new(canvas: &Canvas) -> Option<Self> {
            // SAFETY: everything is checked before use and freed on drop.
            unsafe {
                let context = CreateCompatibleDC(null_mut());
                let Some((bitmap, pixels)) =
                    super::super::canvas::new_bitmap(context, canvas.width, canvas.height)
                else {
                    DeleteDC(context);
                    return None;
                };
                let source = canvas.to_bgra();
                std::ptr::copy_nonoverlapping(source.as_ptr(), pixels, source.len());
                let previous = SelectObject(context, bitmap);
                Some(Self {
                    context,
                    bitmap,
                    previous,
                })
            }
        }
    }

    impl Drop for Bitmap {
        fn drop(&mut self) {
            // SAFETY: created in `new`, and no longer in use.
            unsafe {
                SelectObject(self.context, self.previous);
                DeleteObject(self.bitmap);
                DeleteDC(self.context);
            }
        }
    }

    pub fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }

    /// The flags and the eye of the notice.
    pub struct Pictures {
        flags: Picture,
        eye: Picture,
    }

    impl Pictures {
        pub fn new() -> Self {
            let eye = include_bytes!("../../assets/argus/eye.png");
            Self {
                flags: Picture::from_png(super::super::theme::FLAG_SHEET),
                eye: Picture::from_png(eye),
            }
        }

        pub fn flag(
            &self,
            canvas: &mut Canvas,
            country: &str,
            place: [f32; 4],
            opacity: f32,
        ) -> bool {
            let Some(part) = super::super::theme::flag_part(country) else {
                return false;
            };
            let part = [part.min.x, part.min.y, part.width(), part.height()];
            canvas.picture(&self.flags, part, place, place[3] * 0.16, opacity);
            true
        }
    }

    pub const WHITE: [f32; 3] = [1.0, 0.992, 0.965];
    pub const SOFT: [f32; 3] = [0.886, 0.875, 0.835];
    const INK: [f32; 3] = [0.07, 0.085, 0.08];
    const SOFT_INK: [f32; 3] = [0.2, 0.22, 0.21];
    const GREEN: [f32; 3] = [47.0 / 255.0, 201.0 / 255.0, 138.0 / 255.0];
    const AMBER: [f32; 3] = [240.0 / 255.0, 182.0 / 255.0, 78.0 / 255.0];

    #[derive(Debug, Clone, Copy)]
    pub(super) struct ClockStyle {
        pub scale: f32,
        /// The lines start below each other, rather than end there.
        pub is_left: bool,
        /// With a frame to take hold of.
        pub is_moving: bool,
        /// Dark letters, for a bright background.
        pub is_dark: bool,
    }

    /// The user's time, date and city, without any frame around them.
    pub(super) fn draw_clock(
        own: &Place,
        now: &crate::backend::LocalTime,
        style: ClockStyle,
        pictures: &mut Pictures,
    ) -> Canvas {
        let scale = style.scale;
        let height = 150.0 * scale;
        let margin = 18.0 * scale;
        let time = clock::time(now);
        let date = clock::date(now);
        let place = if own.city.is_empty() {
            own.country.as_deref().map(country_name).unwrap_or_default()
        } else {
            own.city.clone()
        };
        // The picture of it in the settings has the same proportions.
        let big = Font::new(LIGHT, 56.0 * scale);
        let middle = Font::new(REGULAR, 16.8 * scale);
        let small = Font::new(REGULAR, 14.6 * scale);
        let tiny = Font::new(REGULAR, 11.5 * scale);
        let hint = t!("Drag with the mouse. Double-click to pin");
        let before_city = if own.country.is_some() { 30.0 } else { 0.0 } * scale;
        let content = [
            big.width(&time),
            middle.width(&date),
            small.width(&place) + before_city,
            if style.is_moving {
                tiny.width(hint)
            } else {
                0.0
            },
        ];
        let content = content.into_iter().fold(0.0, f32::max);
        let mut canvas = Canvas::new(content + margin * 2.0, height);
        let width = canvas.width as f32;
        let (x, align) = if style.is_left {
            (margin, Align::Left)
        } else {
            (width - margin, Align::Right)
        };
        if style.is_moving {
            let frame = [0.0, 0.0, width, height];
            canvas.rectangle(frame, 16.0 * scale, [0.055, 0.067, 0.063], 0.82);
            canvas.outline(frame, 16.0 * scale, (1.5 * scale).max(1.0), GREEN, 0.9);
        }
        let (bright, soft) = if style.is_dark {
            (INK, SOFT_INK)
        } else {
            (WHITE, SOFT)
        };
        canvas.text(&big, &time, (x, 60.0 * scale), align, bright);
        canvas.text(&middle, &date, (x, 92.0 * scale), align, bright);
        let city = if style.is_left { x + before_city } else { x };
        let edge = canvas.text(&small, &place, (city, 114.0 * scale), align, soft);
        if style.is_moving {
            canvas.text(&tiny, hint, (x, 138.0 * scale), align, SOFT);
        } else {
            // For the darker and brighter spots of a picture. Wide and weak, so that it
            // does not look like an outline.
            let gray = if style.is_dark { 1.0 } else { 0.0 };
            canvas.add_glow(9.0 * scale, 0.28, gray);
            canvas.add_glow(3.0 * scale, 0.2, gray);
        }
        if let Some(country) = &own.country {
            let left = if style.is_left { x } else { edge - before_city };
            let flag = [left, 101.5 * scale, 20.0 * scale, 14.5 * scale];
            pictures.flag(&mut canvas, country, flag, 0.95);
            if style.is_dark {
                // White stripes would end nowhere.
                canvas.outline(flag, flag[3] * 0.16, scale.max(1.0), INK, 0.25);
            }
        }
        canvas
    }

    const NOTICE: (f32, f32) = (420.0, 88.0);
    /// Room for the shadow around it.
    pub const AROUND: f32 = 26.0;

    fn close_center(scale: f32) -> (i32, i32) {
        (
            px(AROUND + NOTICE.0 - 30.0, scale),
            px(AROUND + NOTICE.1 / 2.0, scale),
        )
    }

    pub(super) fn draw_notice(notice: &Notice, scale: f32, pictures: &mut Pictures) -> Canvas {
        let (width, height) = (NOTICE.0 * scale, NOTICE.1 * scale);
        let around = AROUND * scale;
        let mut canvas = Canvas::new(width + around * 2.0, height + around * 2.0);
        let frame = [around, around, width, height];
        let radius = 18.0 * scale;
        canvas.rectangle(frame, radius, [0.055, 0.067, 0.063], 0.96);
        canvas.add_shadow(around * 0.55, 0.26);
        let edge = if notice.warning { AMBER } else { GREEN };
        canvas.outline(frame, radius, scale.max(1.0), edge, 0.45);
        let at = |x: f32, y: f32| (around + x * scale, around + y * scale);
        let (x, y) = at(15.0, 15.0);
        let side = 58.0 * scale;
        let eye = [x, y, side, side];
        canvas.rectangle(eye, 14.0 * scale, [0.04, 0.043, 0.043], 1.0);
        let whole = [
            0.0,
            0.0,
            pictures.eye.width as f32,
            pictures.eye.height as f32,
        ];
        canvas.picture(&pictures.eye, whole, eye, 14.0 * scale, 1.0);
        let start = Align::Left;
        let title = Font::new(SEMIBOLD, 15.5 * scale);
        canvas.text(&title, &notice.title, at(88.0, 37.0), start, WHITE);
        let text = Font::new(REGULAR, 13.5 * scale);
        let (x, y) = at(88.0, 49.5);
        let flag = [x, y, 20.0 * scale, 14.4 * scale];
        let known = pictures.flag(&mut canvas, &notice.country, flag, 1.0);
        let left = if known { 117.0 } else { 88.0 };
        let gray = [0.788, 0.773, 0.729];
        canvas.text(&text, &notice.text, at(left, 61.5), start, gray);
        let (x, y) = close_center(scale);
        let arm = 5.0 * scale;
        for direction in [-1.0, 1.0] {
            let (x, y) = (x as f32, y as f32);
            let from = (x - arm, y - arm * direction);
            let to = (x + arm, y + arm * direction);
            canvas.line(from, to, 1.5 * scale, gray);
        }
        canvas
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geo_sync::ExitLocation;

    fn protected(country: &str, timezone: Option<&str>) -> AgentState {
        let exit = ExitLocation {
            ip: "203.0.113.7".parse().unwrap(),
            country: country.into(),
            timezone: timezone.map(str::to_owned),
        };
        AgentState {
            status: Status::Protected,
            exit: Some(exit.clone()),
            synced: Some(exit),
            ..AgentState::stopped()
        }
    }

    #[test]
    fn each_start_from_a_terminal_is_announced_once() {
        use crate::supervisor::{Access, AppRun, AppState};
        let mut state = protected("NL", None);
        let mut app = AppState {
            name: "gemini-api".into(),
            run: AppRun::Running,
            access: Access::Open,
            waiting: false,
            found: Vec::new(),
            processes: Vec::new(),
            closed: None,
            in_terminal: true,
            in_copy: false,
            outside: Vec::new(),
            terminal_starts: 0,
        };
        state.apps = vec![app.clone()];
        let mut watch = ClosedWatch::default();
        assert_eq!(watch.changed(&state), None);
        app.terminal_starts = 1;
        state.apps = vec![app.clone()];
        let notice = watch.changed(&state).unwrap();
        assert_eq!(notice.title, "gemini-api: protected");
        assert!(!notice.warning);
        assert_eq!(watch.changed(&state), None, "told once");
    }

    #[test]
    fn a_closed_connection_is_announced_each_time_it_is_told() {
        use crate::supervisor::{Access, AppRun, AppState, ClosedWhy};
        let mut state = protected("NL", None);
        let mut closed = Closed {
            why: ClosedWhy::PastTunnel,
            remote: Some("142.251.127.95:443".parse().unwrap()),
            count: 3,
            told: 1,
        };
        let mut app = AppState {
            name: "agy".into(),
            run: AppRun::Running,
            access: Access::Open,
            waiting: false,
            found: Vec::new(),
            processes: Vec::new(),
            closed: Some(closed.clone()),
            in_terminal: false,
            in_copy: false,
            outside: Vec::new(),
            terminal_starts: 0,
        };
        state.apps = vec![app.clone()];
        let mut watch = ClosedWatch::default();
        let notice = watch.changed(&state).unwrap();
        assert_eq!(notice.title, "agy: connection closed");
        assert_eq!(notice.text, "It went past the tunnel · 142.251.127.95");
        assert!(notice.warning);
        closed.count = 9;
        app.closed = Some(closed.clone());
        state.apps = vec![app.clone()];
        assert_eq!(watch.changed(&state), None, "counted, not told");
        closed.told = 2;
        app.closed = Some(closed);
        state.apps = vec![app.clone()];
        assert!(watch.changed(&state).is_some());
        app.outside = vec![4321];
        state.apps = vec![app.clone()];
        let notice = watch.changed(&state).unwrap();
        assert_eq!(notice.title, "agy: no protection");
        assert_eq!(watch.changed(&state), None, "told once");
    }

    #[test]
    fn only_a_verified_new_region_is_announced() {
        let mut watch = RegionWatch::default();
        let berlin = protected("DE", Some("Europe/Berlin"));
        assert_eq!(watch.changed(&berlin, true), None, "the start");
        assert_eq!(watch.changed(&berlin, true), None);

        let mut amsterdam = protected("NL", Some("Europe/Amsterdam"));
        amsterdam.status = Status::Checking;
        assert_eq!(watch.changed(&amsterdam, true), None, "not yet checked");
        amsterdam.status = Status::Protected;
        let notice = watch.changed(&amsterdam, true).unwrap();
        assert_eq!(notice.country, "NL");
        assert!(notice.text.starts_with("Netherlands,"), "{}", notice.text);
        assert_eq!(watch.changed(&amsterdam, true), None, "only once");

        // The same country, but this time its zone is not known.
        assert_eq!(watch.changed(&protected("NL", None), true), None);
    }

    #[test]
    fn does_not_claim_a_time_that_was_not_set() {
        let mut watch = RegionWatch::default();
        watch.changed(&protected("DE", Some("Europe/Berlin")), true);
        let notice = watch.changed(&protected("US", None), true).unwrap();
        assert!(notice.text.ends_with("the time is still yours"));
        let notice = watch.changed(&protected("FR", Some("Europe/Paris")), false);
        assert!(notice.unwrap().text.ends_with("exit verified"));
    }

    #[test]
    fn a_place_survives_another_screen() {
        let area = (0, 0, 1920, 1032);
        let size = (300, 150);
        assert_eq!(corner_at([0, 0], size, area), (0, 0));
        assert_eq!(corner_at([1000, 1000], size, area), (1620, 882));
        for corner in [(0, 0), (1620, 882), (700, 33)] {
            let (x, y) = corner_at(place_of(corner, size, area), size, area);
            assert!((x - corner.0).abs() <= 1 && (y - corner.1).abs() <= 1);
        }
        // Dropped half outside, and on a second screen to the left.
        assert_eq!(place_of((-90, 5000), size, area), [0, 1000]);
        let left = (-1280, 0, 0, 720);
        assert_eq!(corner_at([1000, 0], size, left), (-300, 0));
        // Bigger than the screen: the beginning stays visible.
        assert_eq!(corner_at([1000, 1000], (4000, 4000), area), (0, 0));
    }

    #[test]
    fn the_notice_gives_way_to_the_clock() {
        let area = (0, 0, 1920, 1032);
        let size = (470, 140);
        let at = |clock| notice_corner(size, area, 8, clock);
        assert_eq!(at(None), (1450, 884));
        assert_eq!(at(Some((0, 0, 300, 150))), (1450, 884), "elsewhere");
        assert_eq!(at(Some((1620, 882, 1920, 1032))), (1450, 742), "above it");
        assert_eq!(at(Some((1620, 100, 1920, 890))), (1450, 890), "below it");
        assert_eq!(at(Some((1400, 0, 1920, 1032))), (1450, 884), "no room");
    }

    #[test]
    fn the_clock_follows_its_background_without_flickering() {
        let mut backdrop = Backdrop::default();
        backdrop.look(0.95, true);
        assert!(backdrop.is_bright);
        // A short dark moment, then a lasting one.
        backdrop.look(0.1, false);
        backdrop.look(0.9, false);
        backdrop.look(0.1, false);
        assert!(backdrop.is_bright);
        backdrop.look(0.1, false);
        assert!(!backdrop.is_bright);
        // Neither bright nor dark: everything stays.
        for _ in 0..5 {
            backdrop.look(0.52, false);
        }
        assert!(!backdrop.is_bright);
    }

    #[cfg(windows)]
    #[test]
    fn the_own_letters_do_not_count_as_background() {
        // White behind: next to a letter, under half a black shadow, under a letter.
        let screen = [255, 255, 255, 0, 153, 153, 153, 0, 10, 10, 10, 0];
        let light = [(0.0, 0.0), (0.0, 0.4), (0.04, 1.0)];
        let brightness = behind(&screen, &light).unwrap();
        assert!((brightness - 1.0).abs() < 0.01, "{brightness}");
        assert_eq!(behind(&screen, &[(1.0, 1.0); 3]), None);
    }

    /// Shows both windows on the real screen for a while.
    #[cfg(windows)]
    #[test]
    #[ignore = "opens windows on the desktop"]
    fn windows_on_the_desktop() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let start = Instant::now();
        let clicks = Arc::new(AtomicUsize::new(0));
        let counted = clicks.clone();
        let desktop = Desktop::start(
            move || match start.elapsed().as_secs() {
                ..2 => protected("DE", Some("Europe/Berlin")),
                _ => protected("NL", Some("Europe/Amsterdam")),
            },
            move |told| {
                println!("{told:?}");
                counted.fetch_add(1, Ordering::Relaxed);
            },
        )
        .unwrap();
        desktop.set(Wishes {
            own: Some(Place {
                zone: "Russian Standard Time".into(),
                city: "Moscow".into(),
                country: Some("RU".into()),
            }),
            shows: DesktopConfig::default(),
            syncs: true,
            moving: false,
        });
        std::thread::sleep(Duration::from_secs(16));
        drop(desktop);
        println!("clicked {} times", clicks.load(Ordering::Relaxed));
    }

    /// Writes what the windows look like, for looking at it.
    #[cfg(windows)]
    #[test]
    #[ignore = "writes pictures into the temporary folder"]
    fn pictures_of_the_windows() {
        let mut pictures = windows::Pictures::new();
        let own = Place {
            zone: "Russian Standard Time".into(),
            city: "Moscow".into(),
            country: Some("RU".into()),
        };
        let now = clock::from_seconds(1_797_458_040);
        let notice = Notice {
            title: "New exit, all is well".into(),
            text: "Netherlands, time 19:54".into(),
            country: "NL".into(),
            warning: false,
        };
        let mut clock = |is_left, is_moving, is_dark| {
            let style = windows::ClockStyle {
                scale: 1.5,
                is_left,
                is_moving,
                is_dark,
            };
            windows::draw_clock(&own, &now, style, &mut pictures)
        };
        let clocks = [
            ("clock", clock(false, false, false)),
            ("clock-dark", clock(false, false, true)),
            ("clock-left", clock(true, false, false)),
            ("clock-moving", clock(false, true, false)),
        ];
        let notice = windows::draw_notice(&notice, 1.5, &mut pictures);
        for (name, canvas) in clocks.into_iter().chain([("notice", notice)]) {
            let mut file = format!("{} {}\n", canvas.width, canvas.height).into_bytes();
            file.extend(canvas.to_bgra());
            let path = std::env::temp_dir().join(format!("argus-{name}.bgra"));
            std::fs::write(path, file).unwrap();
        }
    }
}
