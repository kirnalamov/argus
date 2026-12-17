//! What is shown while the program starts: the eyes open along with the checks.

use std::time::{Duration, Instant};

use eframe::egui::{self, Align2, FontId, LayerId, Order, Rect, pos2, vec2};

use super::head::{self, Cut, Head, Look};
use super::theme::{self, BACKGROUND, SOFT, TEXT};
use crate::supervisor::{AgentState, Status};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Search,
    Address,
    Region,
    Done,
}

impl Step {
    fn next(self) -> Self {
        match self {
            Self::Search => Self::Address,
            Self::Address => Self::Region,
            Self::Region | Self::Done => Self::Done,
        }
    }

    fn part(self) -> f32 {
        match self {
            Self::Search => 0.12,
            Self::Address => 0.45,
            Self::Region => 0.78,
            Self::Done => 1.0,
        }
    }
}

/// How long each step stays at least, so that it can be read.
const READABLE: Duration = Duration::from_millis(650);
const DONE: Duration = Duration::from_millis(1300);
/// Then the program opens even if the checks go on.
const PATIENCE: Duration = Duration::from_secs(12);
/// Seconds.
const FADE: f32 = 0.5;

pub struct Splash {
    started: Instant,
    step: Step,
    since: Instant,
    part: f32,
    leaving: Option<Instant>,
}

impl Splash {
    pub fn new() -> Self {
        let now = Instant::now();
        Self {
            started: now,
            step: Step::Search,
            since: now,
            part: 0.0,
            leaving: None,
        }
    }

    /// Whether the pages behind it can be seen already.
    pub fn is_leaving(&self) -> bool {
        self.leaving.is_some()
    }

    pub fn is_over(&self) -> bool {
        self.leaving
            .is_some_and(|since| since.elapsed().as_secs_f32() >= FADE)
    }

    /// How far the checks have come. `None` if they have ended without success.
    fn goal(state: &AgentState) -> Option<Step> {
        match state.status {
            Status::Starting => Some(Step::Search),
            Status::Checking => Some(Step::Address),
            Status::Protected | Status::Locked => Some(Step::Done),
            _ => None,
        }
    }

    fn advance(&mut self, state: &AgentState, works: bool) {
        let goal = Self::goal(state).filter(|_| works);
        let shown = self.since.elapsed();
        if let Some(goal) = goal
            && self.step < goal
            && shown >= READABLE
        {
            let nothing_synced = state.synced.is_none();
            self.step = match self.step.next() {
                Step::Region if nothing_synced => Step::Done,
                next => next,
            };
            self.since = Instant::now();
        }
        let enough = match goal {
            Some(_) if self.step != Step::Done => self.started.elapsed() >= PATIENCE,
            _ => shown >= DONE,
        };
        if enough {
            self.leaving.get_or_insert_with(Instant::now);
        }
    }

    /// What the head looks like meanwhile. Afterwards it follows the state.
    fn look(&self, state: &AgentState, works: bool) -> Look {
        if self.is_leaving() || !works {
            return Look::of(&state.status);
        }
        match self.step {
            Step::Search => head::BLIND,
            Step::Address | Step::Region => head::CHECKING,
            Step::Done => head::WATCHING,
        }
    }

    fn text(&self, state: &AgentState, works: bool) -> &'static str {
        match (&state.status, self.step) {
            _ if !works => t!("Opening"),
            (Status::PathDown(_), _) => t!("The tunnel is not connected yet"),
            (Status::Blocked(_) | Status::Failed(_), _) => t!("Exit not confirmed"),
            (Status::Paused, _) => t!("Protection is off"),
            (_, Step::Search) => t!("Looking for the tunnel"),
            (_, Step::Address) => t!("Checking the IP of the tunnel"),
            (_, Step::Region) => t!("Comparing time and region"),
            (_, Step::Done) => t!("Protection is on"),
        }
    }

    /// `works` is false if there is nothing to check, such as on the first start.
    pub fn show(&mut self, ctx: &egui::Context, head: &mut Head, state: &AgentState, works: bool) {
        if !head.is_ready() && self.started.elapsed() < Duration::from_secs(3) {
            self.since = Instant::now();
        }
        self.advance(state, works);
        if ctx.input(|input| input.pointer.any_click() || !input.keys_down.is_empty()) {
            self.leaving.get_or_insert_with(Instant::now);
        }
        head.turn(ctx, self.look(state, works));

        let screen = ctx.content_rect();
        let layer = LayerId::new(Order::Foreground, egui::Id::unique("splash"));
        let mut painter = ctx.layer_painter(layer);
        if let Some(since) = self.leaving {
            let gone = since.elapsed().as_secs_f32() / FADE;
            painter.set_opacity(1.0 - head::ease(gone));
        }
        painter.rect_filled(screen, 0, BACKGROUND);
        let scale = (screen.height() / 800.0).min(screen.width() / 900.0);
        let middle = screen.center().x;
        let y = |points: f32| screen.center().y + (points - 400.0) * scale;
        let tone = head.tone();
        let light = vec2(620.0, 520.0) * scale;
        let center = pos2(middle, y(336.0));
        theme::glow(&painter, center, light, tone.gamma_multiply(0.2));
        let size = vec2(860.0 * head::ASPECT, 860.0) * scale;
        let place = Rect::from_min_size(pos2(middle - size.x / 2.0, y(-22.0)), size);
        head.paint(&painter, place, Cut::Whole);
        let clear = BACKGROUND.gamma_multiply(0.0);
        let dusk = BACKGROUND.gamma_multiply(0.82);
        let band = |top: f32, bottom: f32| {
            Rect::from_min_max(pos2(screen.left(), y(top)), pos2(screen.right(), y(bottom)))
        };
        theme::fade(&painter, band(336.0, 528.0), clear, dusk, true);
        theme::fade(&painter, band(528.0, 640.0), dusk, BACKGROUND, true);
        let rest = Rect::from_min_max(band(640.0, 640.0).min, screen.max);
        painter.rect_filled(rest, 0, BACKGROUND);

        let anchor = Align2::CENTER_CENTER;
        let font = theme::light(68.0 * scale);
        painter.text(pos2(middle, y(661.0)), anchor, "Argus", font, TEXT);
        let font = FontId::proportional((17.0 * scale).max(14.0));
        let text = self.text(state, works);
        painter.text(pos2(middle, y(722.0)), anchor, text, font, SOFT);

        let version = env!("CARGO_PKG_VERSION");
        let text = tf!("Version {version}", version);
        let font = FontId::proportional((13.0 * scale).max(12.0));
        painter.text(pos2(middle, y(782.0)), anchor, text, font, theme::MUTED);

        let goal = if works { self.step.part() } else { 1.0 };
        let passed = ctx.input(|input| input.stable_dt).min(0.05);
        self.part += (goal - self.part) * (passed * 4.0).min(1.0);
        let line = Rect::from_center_size(pos2(middle, y(758.0)), vec2(260.0, 2.0));
        painter.rect_filled(line, 1, TEXT.gamma_multiply(0.16));
        let mut done = line;
        done.set_width(line.width() * self.part);
        painter.rect_filled(done, 1, tone);
        ctx.request_repaint();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(status: Status) -> AgentState {
        AgentState {
            status,
            ..AgentState::stopped()
        }
    }

    fn wait(splash: &mut Splash, time: Duration) {
        splash.since = splash.since.checked_sub(time).unwrap();
        splash.started = splash.started.checked_sub(time).unwrap();
    }

    #[test]
    fn shows_every_step_and_then_opens() {
        let mut splash = Splash::new();
        let ready = state(Status::Protected);
        splash.advance(&ready, true);
        assert_eq!(splash.step, Step::Search);
        wait(&mut splash, READABLE);
        splash.advance(&ready, true);
        assert_eq!(splash.step, Step::Address);
        wait(&mut splash, READABLE);
        // Nothing was set to the exit's region, so nothing is said about it.
        splash.advance(&ready, true);
        assert_eq!(splash.step, Step::Done);
        assert!(!splash.is_leaving());
        wait(&mut splash, DONE);
        splash.advance(&ready, true);
        assert!(splash.is_leaving());
    }

    #[test]
    fn never_claims_what_is_not_so() {
        let mut splash = Splash::new();
        let down = state(Status::PathDown("none".into()));
        wait(&mut splash, DONE);
        splash.advance(&down, true);
        assert_eq!(splash.step, Step::Search);
        assert!(splash.is_leaving());

        let mut splash = Splash::new();
        let checking = state(Status::Checking);
        wait(&mut splash, READABLE);
        splash.advance(&checking, true);
        wait(&mut splash, READABLE);
        splash.advance(&checking, true);
        assert_eq!(splash.step, Step::Address);
        assert!(!splash.is_leaving());
        wait(&mut splash, PATIENCE);
        splash.advance(&checking, true);
        assert!(splash.is_leaving());
    }
}
