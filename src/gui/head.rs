//! The head of Argus. How far its eyes are open tells how well the apps are watched.

use std::collections::HashMap;
use std::f32::consts::PI;
use std::sync::mpsc::{self, Receiver};

use eframe::egui::{self, Color32, ColorImage, Mesh, Painter, Rect, TextureHandle, pos2};

use super::theme;
use crate::supervisor::Status;

/// Width by height of the pictures.
pub const ASPECT: f32 = 1052.0 / 1342.0;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Eyes {
    Open,
    Half,
    /// With this much light shining through the slits.
    Closed(f32),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Look {
    pub eyes: Eyes,
    /// The light around the head.
    pub tone: Color32,
}

pub const WATCHING: Look = Look {
    eyes: Eyes::Open,
    tone: Color32::from_rgb(47, 201, 138),
};
pub const CHECKING: Look = Look {
    eyes: Eyes::Half,
    tone: Color32::from_rgb(242, 138, 58),
};
pub const BLIND: Look = Look {
    eyes: Eyes::Closed(0.95),
    tone: Color32::from_rgb(255, 120, 90),
};
pub const ASLEEP: Look = Look {
    eyes: Eyes::Closed(0.4),
    tone: Color32::from_rgb(170, 166, 155),
};

impl Look {
    pub fn of(status: &Status) -> Self {
        match status {
            Status::Protected | Status::Locked => WATCHING,
            Status::Starting | Status::Checking => CHECKING,
            Status::Blocked(_) | Status::PathDown(_) | Status::Failed(_) => BLIND,
            Status::Paused | Status::Stopped => ASLEEP,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Cut {
    /// All of it, for the start.
    Whole,
    /// The back of the head dissolves, so that text can stand there.
    Side,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Layer {
    Rim,
    Closed,
    Slit,
    Half,
    Open,
    Blink,
}

type Key = (Cut, Layer);

macro_rules! picture {
    ($cut:ident, $layer:ident, $file:literal) => {
        (
            (Cut::$cut, Layer::$layer),
            include_bytes!(concat!("../../assets/argus/", $file, ".png")).as_slice(),
        )
    };
}

/// In the order in which they are needed.
const PICTURES: [(Key, &[u8]); 11] = [
    picture!(Whole, Closed, "closed"),
    picture!(Whole, Rim, "rim"),
    picture!(Whole, Slit, "slit"),
    picture!(Whole, Half, "half"),
    picture!(Whole, Open, "open"),
    picture!(Side, Closed, "closed_side"),
    picture!(Side, Rim, "rim_side"),
    picture!(Side, Half, "half_side"),
    picture!(Side, Open, "open_side"),
    picture!(Side, Slit, "slit_side"),
    picture!(Side, Blink, "blink_side"),
];

/// Seconds that the eyes take to open.
const WAVE: f32 = 1.1;
const BLINK_EVERY: f64 = 9.0;
const BLINK: f64 = 0.2;

pub struct Head {
    layers: HashMap<Key, TextureHandle>,
    decoded: Option<Receiver<(Key, ColorImage)>>,
    /// How far the pictures have taken over, from 0 to 1.
    half: f32,
    open: f32,
    slit: f32,
    tone: [f32; 3],
    /// Off if Windows is set to show no animations.
    moves: bool,
    moved_at: Option<f64>,
}

impl Default for Head {
    /// Without any pictures.
    fn default() -> Self {
        Self {
            layers: HashMap::new(),
            decoded: None,
            half: 0.0,
            open: 0.0,
            slit: 0.0,
            tone: parts(ASLEEP.tone),
            moves: animations_wanted(),
            moved_at: None,
        }
    }
}

impl Head {
    /// Reads the pictures in the background.
    pub fn load(ctx: &egui::Context) -> Self {
        let (sender, decoded) = mpsc::channel();
        let ctx = ctx.clone();
        let spawned = std::thread::Builder::new()
            .name("pictures".into())
            .spawn(move || {
                for (key, png) in PICTURES {
                    let image = eframe::icon_data::from_png_bytes(png).expect("a valid picture");
                    let size = [image.width as usize, image.height as usize];
                    let image = ColorImage::from_rgba_unmultiplied(size, &image.rgba);
                    if sender.send((key, image)).is_err() {
                        return;
                    }
                    ctx.request_repaint();
                }
            });
        if let Err(error) = spawned {
            log::error!("{}", tf!("could not read the pictures: {error}", error));
        }
        Self {
            decoded: Some(decoded),
            ..Self::default()
        }
    }

    /// Whether the start can show anything yet.
    pub fn is_ready(&self) -> bool {
        self.layers.contains_key(&(Cut::Whole, Layer::Slit))
    }

    /// The start is over and does not come back.
    pub fn forget_whole(&mut self) {
        self.layers.retain(|(cut, _), _| *cut != Cut::Whole);
    }

    /// The light around the head, on its way from one state to the next.
    pub fn tone(&self) -> Color32 {
        let [r, g, b] = self.tone.map(|part| (part * 255.0).round() as u8);
        Color32::from_rgb(r, g, b)
    }

    /// Takes one step towards `look`. Call it once per frame.
    pub fn turn(&mut self, ctx: &egui::Context, look: Look) {
        if let Some(decoded) = &self.decoded {
            // One per frame keeps the start smooth.
            match decoded.try_recv() {
                Ok((key, image)) => {
                    let name = format!("{key:?}");
                    let texture = ctx.load_texture(name, image, theme::smooth());
                    self.layers.insert(key, texture);
                    ctx.request_repaint();
                }
                Err(mpsc::TryRecvError::Disconnected) => self.decoded = None,
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        let now = ctx.input(|input| input.time);
        let passed = self.moved_at.map_or(0.0, |before| (now - before) as f32);
        self.moved_at = Some(now);
        let step = if self.moves {
            // After a pause the movement starts instead of jumping to its end.
            passed.min(0.05) / WAVE
        } else {
            1.0
        };
        let (half, open, slit) = match look.eyes {
            Eyes::Open => (1.0, 1.0, 0.0),
            Eyes::Half => (1.0, 0.0, 0.0),
            Eyes::Closed(light) => (0.0, 0.0, light),
        };
        let mut moving = false;
        let mut toward = |value: &mut f32, goal: f32| {
            *value += (goal - *value).clamp(-step, step);
            moving |= *value != goal;
        };
        toward(&mut self.half, half);
        toward(&mut self.open, open);
        toward(&mut self.slit, slit);
        for (part, goal) in self.tone.iter_mut().zip(parts(look.tone)) {
            toward(part, goal);
        }
        if moving {
            ctx.request_repaint();
        }
    }

    pub fn paint(&self, painter: &Painter, rect: Rect, cut: Cut) {
        let whole = |layer: Layer, color: Color32| {
            if let Some(texture) = self.layers.get(&(cut, layer))
                && color != Color32::TRANSPARENT
            {
                let uv = Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0));
                painter.image(texture.id(), rect, uv, color);
            }
        };
        whole(Layer::Rim, self.tone().gamma_multiply(0.34));
        if self.open < 1.0 {
            whole(Layer::Closed, Color32::WHITE);
            whole(Layer::Slit, Color32::WHITE.gamma_multiply(ease(self.slit)));
            self.wave(painter, rect, (cut, Layer::Half), self.half);
        }
        self.wave(painter, rect, (cut, Layer::Open), self.open);
        if self.open == 1.0 && cut == Cut::Side && self.moves {
            let ctx = painter.ctx();
            let since = ctx.input(|input| input.time) % BLINK_EVERY;
            let start = BLINK_EVERY - BLINK;
            if since < start {
                let wait = std::time::Duration::from_secs_f64(start - since + 0.01);
                ctx.request_repaint_after(wait);
            } else {
                let share = ((since - start) / BLINK) as f32;
                let shut = ((share * PI).sin() * 1.6).clamp(0.0, 1.0);
                whole(Layer::Blink, Color32::WHITE.gamma_multiply(shut));
                ctx.request_repaint();
            }
        }
    }

    /// Covers the picture from the top down, with a soft edge.
    fn wave(&self, painter: &Painter, rect: Rect, key: Key, progress: f32) {
        const STRIPS: u32 = 24;
        let Some(texture) = self.layers.get(&key).filter(|_| progress > 0.0) else {
            return;
        };
        let progress = ease(progress);
        let mut mesh = Mesh::with_texture(texture.id());
        for strip in 0..=STRIPS {
            let down = strip as f32 / STRIPS as f32;
            let visible = ((1.5 * progress - down) / 0.5).clamp(0.0, 1.0);
            let color = Color32::WHITE.gamma_multiply(visible);
            let y = egui::lerp(rect.top()..=rect.bottom(), down);
            for (x, u) in [(rect.left(), 0.0), (rect.right(), 1.0)] {
                mesh.vertices.push(egui::epaint::Vertex {
                    pos: pos2(x, y),
                    uv: pos2(u, down),
                    color,
                });
            }
            if strip > 0 {
                let last = strip * 2;
                mesh.add_triangle(last - 2, last - 1, last);
                mesh.add_triangle(last - 1, last, last + 1);
            }
        }
        painter.add(egui::Shape::mesh(mesh));
    }
}

fn parts(color: Color32) -> [f32; 3] {
    [color.r(), color.g(), color.b()].map(|part| f32::from(part) / 255.0)
}

/// Starts and ends slowly.
pub fn ease(share: f32) -> f32 {
    let share = share.clamp(0.0, 1.0);
    share * share * (3.0 - 2.0 * share)
}

#[cfg(windows)]
fn animations_wanted() -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SPI_GETCLIENTAREAANIMATION, SystemParametersInfoW,
    };
    let mut wanted = 1i32;
    // SAFETY: this query writes one BOOL.
    let read = unsafe {
        SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, (&raw mut wanted).cast(), 0)
    };
    read == 0 || wanted != 0
}

#[cfg(not(windows))]
fn animations_wanted() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_pictures_are_complete() {
        for (key, png) in PICTURES {
            let image = eframe::icon_data::from_png_bytes(png).unwrap();
            let aspect = image.width as f32 / image.height as f32;
            assert!((aspect - ASPECT).abs() < 0.01, "{key:?}");
        }
    }

    #[test]
    fn eyes_open_only_while_apps_are_protected() {
        assert_eq!(Look::of(&Status::Protected).eyes, Eyes::Open);
        for status in [
            Status::Paused,
            Status::PathDown(String::new()),
            Status::Failed(String::new()),
        ] {
            assert!(matches!(Look::of(&status).eyes, Eyes::Closed(_)));
        }
    }
}
