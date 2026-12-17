//! Draws the status icon: an eye of Argus. How far it is open, its color and a stroke
//! through it tell the state, so that it does not depend on color vision.

use eframe::egui::{Color32, IconData};

use super::head::{Eyes, Look};
use crate::supervisor::Status;

const GREEN: Color32 = Color32::from_rgb(0x2f, 0xc9, 0x8a);
const ORANGE: Color32 = Color32::from_rgb(0xf2, 0x8a, 0x3a);
const RED: Color32 = Color32::from_rgb(0xff, 0x5a, 0x46);
const GRAY: Color32 = Color32::from_rgb(0xaa, 0xa6, 0x9b);
const BONE: Color32 = Color32::from_rgb(0xec, 0xe8, 0xde);
const DARK: Color32 = Color32::from_rgb(0x12, 0x15, 0x14);

pub fn draw(status: &Status, size: u32) -> IconData {
    const SAMPLES: u32 = 4;
    let mut rgba = Vec::with_capacity((size * size * 4) as usize);
    for y in 0..size {
        for x in 0..size {
            let mut sum = [0u32; 3];
            let mut inside = 0;
            for sample in 0..SAMPLES * SAMPLES {
                let offset = |n: u32| (n as f32 + 0.5) / SAMPLES as f32;
                let point = (
                    (x as f32 + offset(sample % SAMPLES)) / size as f32,
                    (y as f32 + offset(sample / SAMPLES)) / size as f32,
                );
                if let Some(color) = color_at(status, point) {
                    inside += 1;
                    for (sum, part) in sum.iter_mut().zip([color.r(), color.g(), color.b()]) {
                        *sum += u32::from(part);
                    }
                }
            }
            rgba.extend(sum.map(|sum| (sum / inside.max(1)) as u8));
            rgba.push((inside * 255 / (SAMPLES * SAMPLES)) as u8);
        }
    }
    IconData {
        rgba,
        width: size,
        height: size,
    }
}

/// The color at a point in a square from 0 to 1. `None` outside the eye.
fn color_at(status: &Status, (x, y): (f32, f32)) -> Option<Color32> {
    // Two circles that overlap make the eye. The dark edge shows on any taskbar.
    let edge = |border: f32| {
        let radius = 0.66 - border;
        let across = x - 0.5;
        let upper = across.hypot(y - 0.83) < radius;
        let lower = across.hypot(y - 0.17) < radius;
        (upper, lower)
    };
    let (upper, lower) = edge(0.0);
    if !upper || !lower {
        return None;
    }
    let (upper, lower) = edge(0.075);
    if !upper || !lower {
        return Some(DARK);
    }
    if *status == Status::Locked {
        // Awake, but the network is cut.
        let distance = ((x - 0.5) + (y - 0.5)).abs() / std::f32::consts::SQRT_2;
        if distance < 0.05 {
            return Some(RED);
        }
        if distance < 0.1 {
            return Some(DARK);
        }
    }
    let from_center = (x - 0.5).hypot(y - 0.5);
    let iris = |color: Color32| match from_center {
        ..0.085 => DARK,
        ..0.215 => color,
        ..0.25 => DARK,
        _ => BONE,
    };
    let is_lid = |height: f32| y < 0.5 + height - 1.1 * (x - 0.5).powi(2);
    Some(match Look::of(status).eyes {
        Eyes::Open => iris(GREEN),
        Eyes::Half if is_lid(0.0) => GRAY,
        Eyes::Half => iris(ORANGE),
        // Only the slit between the lids is left.
        Eyes::Closed(_) => {
            let slit = y - 0.5 - 0.12 + 0.9 * (x - 0.5).powi(2);
            let color = if status.is_holding() { RED } else { DARK };
            match slit.abs() {
                ..0.05 => color,
                _ => GRAY,
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn states_look_different() {
        let states = [
            Status::Protected,
            Status::Checking,
            Status::PathDown(String::new()),
            Status::Locked,
            Status::Paused,
        ];
        let icons: Vec<_> = states.iter().map(|status| draw(status, 16).rgba).collect();
        for (number, icon) in icons.iter().enumerate() {
            assert_eq!(icon.len(), 16 * 16 * 4);
            assert!(!icons[..number].contains(icon), "{:?}", states[number]);
        }
    }
}
