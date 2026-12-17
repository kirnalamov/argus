//! Draws the small pictures that lie on the desktop. Windows blends such windows by
//! their alpha channel, which its own text functions do not fill in.

use std::ptr::{null, null_mut};
use std::sync::Once;

use eframe::egui::IconData;
use windows_sys::Win32::Foundation::SIZE;
use windows_sys::Win32::Graphics::Gdi::{
    ANTIALIASED_QUALITY, AddFontMemResourceEx, BI_RGB, BITMAPINFO, BITMAPINFOHEADER,
    CLIP_DEFAULT_PRECIS, CreateCompatibleDC, CreateDIBSection, CreateFontW, DEFAULT_CHARSET,
    DIB_RGB_COLORS, DeleteDC, DeleteObject, FW_NORMAL, GdiFlush, GetTextExtentPoint32W,
    GetTextMetricsW, HBITMAP, HDC, HFONT, OUT_DEFAULT_PRECIS, SelectObject, SetBkMode,
    SetTextColor, TEXTMETRICW, TRANSPARENT, TextOutW,
};

use super::fonts;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Align {
    Left,
    Center,
    Right,
}

/// Red, green, blue and alpha from 0 to 1. The colors are multiplied by alpha.
type Pixel = [f32; 4];

#[derive(Clone)]
pub struct Canvas {
    pub width: usize,
    pub height: usize,
    pixels: Vec<Pixel>,
}

/// Left, top, width and height.
type Area = [f32; 4];

pub struct Picture {
    pub width: usize,
    pub height: usize,
    pixels: Vec<Pixel>,
}

impl Picture {
    pub fn from_png(png: &[u8]) -> Self {
        Self::from_image(&eframe::icon_data::from_png_bytes(png).expect("a valid picture"))
    }

    pub fn from_image(image: &IconData) -> Self {
        let pixels = image.rgba.as_chunks::<4>().0.iter().map(|pixel| {
            let [r, g, b, a] = pixel.map(|part| f32::from(part) / 255.0);
            [r * a, g * a, b * a, a]
        });
        Self {
            width: image.width as usize,
            height: image.height as usize,
            pixels: pixels.collect(),
        }
    }

    /// Square, with colors that are already multiplied by alpha.
    pub fn from_premultiplied(size: usize, rgba: &[u8]) -> Self {
        let pixels = rgba.as_chunks::<4>().0.iter();
        Self {
            width: size,
            height: size,
            pixels: pixels
                .map(|pixel| pixel.map(|part| f32::from(part) / 255.0))
                .collect(),
        }
    }
}

/// The same letters as in the dashboard.
pub const LIGHT: &str = "Geologica Light";
pub const REGULAR: &str = "Golos Text";
pub const SEMIBOLD: &str = "Golos Text SemiBold";

/// Windows moves the strokes of small letters to whole pixels, which the dashboard
/// does not. So letters are drawn this many times bigger and scaled down.
const FINER: usize = 4;

pub struct Font(HFONT);

impl Font {
    /// The height is that of the letter M's square, in pixels.
    pub fn new(name: &str, height: f32) -> Self {
        static FONTS: Once = Once::new();
        FONTS.call_once(|| {
            for font in fonts::ON_DESKTOP {
                let mut count = 0;
                // SAFETY: Windows copies the font. Only this program sees it, until it ends.
                let added = unsafe {
                    AddFontMemResourceEx(
                        font.as_ptr().cast(),
                        font.len() as u32,
                        null(),
                        &raw mut count,
                    )
                };
                if added.is_null() {
                    log::warn!("{}", t!("a font for the desktop could not be loaded"));
                }
            }
        });
        let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
        // SAFETY: the name outlives the call. Windows replaces fonts it does not have.
        Self(unsafe {
            CreateFontW(
                -((height * FINER as f32).round() as i32),
                0,
                0,
                0,
                FW_NORMAL as i32,
                0,
                0,
                0,
                DEFAULT_CHARSET.into(),
                OUT_DEFAULT_PRECIS.into(),
                CLIP_DEFAULT_PRECIS.into(),
                ANTIALIASED_QUALITY.into(),
                0,
                name.as_ptr(),
            )
        })
    }
}

impl Font {
    /// How wide a text is, in pixels.
    pub fn width(&self, text: &str) -> f32 {
        let units: Vec<u16> = text.encode_utf16().collect();
        let Ok(length @ 1..) = i32::try_from(units.len()) else {
            return 0.0;
        };
        let mut size = SIZE::default();
        // SAFETY: the context is checked and freed here, and the text outlives the call.
        unsafe {
            let context = CreateCompatibleDC(null_mut());
            if !context.is_null() {
                let old_font = SelectObject(context, self.0);
                GetTextExtentPoint32W(context, units.as_ptr(), length, &raw mut size);
                SelectObject(context, old_font);
                DeleteDC(context);
            }
        }
        (size.cx.max(0) as usize).div_ceil(FINER) as f32
    }

    /// As much of the text as fits, with dots at the end if something is missing.
    pub fn fit(&self, text: &str, width: f32) -> String {
        if self.width(text) <= width {
            return text.to_owned();
        }
        let mut kept: Vec<char> = text.chars().collect();
        while kept.pop().is_some() {
            let short = kept.iter().collect::<String>().trim_end().to_owned() + "…";
            if self.width(&short) <= width {
                return short;
            }
        }
        String::new()
    }

    /// Breaks a text between its words. The last line is cut off if there are too many.
    pub fn wrap(&self, text: &str, width: f32, most: usize) -> Vec<String> {
        let mut lines: Vec<String> = Vec::new();
        for word in text.split_whitespace() {
            let is_last = lines.len() == most;
            match lines.last_mut() {
                Some(line) if is_last || self.width(&format!("{line} {word}")) <= width => {
                    line.push(' ');
                    line.push_str(word);
                }
                _ => lines.push(word.to_owned()),
            }
        }
        lines.iter().map(|line| self.fit(line, width)).collect()
    }
}

impl Drop for Font {
    fn drop(&mut self) {
        // SAFETY: created in `new`, and not selected anywhere.
        unsafe { DeleteObject(self.0) };
    }
}

impl Canvas {
    pub fn new(width: f32, height: f32) -> Self {
        let (width, height) = (width.ceil() as usize, height.ceil() as usize);
        Self {
            width,
            height,
            pixels: vec![[0.0; 4]; width * height],
        }
    }

    /// What Windows wants to have.
    pub fn to_bgra(&self) -> Vec<u8> {
        let byte = |part: f32| (part.clamp(0.0, 1.0) * 255.0).round() as u8;
        self.pixels
            .iter()
            .flat_map(|[r, g, b, a]| [*b, *g, *r, *a].map(byte))
            .collect()
    }

    fn blend(&mut self, x: usize, y: usize, color: [f32; 3], alpha: f32) {
        if alpha > 0.0 && x < self.width && y < self.height {
            let pixel = &mut self.pixels[y * self.width + x];
            let source = [color[0] * alpha, color[1] * alpha, color[2] * alpha, alpha];
            for (old, new) in pixel.iter_mut().zip(source) {
                *old = new + *old * (1.0 - alpha);
            }
        }
    }

    /// Calls `paint` for every pixel near the area, with its distance to the edge of the
    /// rounded rectangle. It is negative inside.
    fn around(
        &mut self,
        [left, top, width, height]: Area,
        radius: f32,
        mut paint: impl FnMut(&mut Self, usize, usize, f32),
    ) {
        let (x0, y0) = ((left - 2.0).max(0.0), (top - 2.0).max(0.0));
        let x1 = ((left + width + 2.0) as usize).min(self.width);
        let y1 = ((top + height + 2.0) as usize).min(self.height);
        for y in y0 as usize..y1 {
            for x in x0 as usize..x1 {
                let across = (x as f32 + 0.5 - left - width / 2.0).abs() - width / 2.0 + radius;
                let down = (y as f32 + 0.5 - top - height / 2.0).abs() - height / 2.0 + radius;
                let outside = across.max(0.0).hypot(down.max(0.0));
                let distance = outside + across.max(down).min(0.0) - radius;
                paint(self, x, y, distance);
            }
        }
    }

    pub fn rectangle(&mut self, area: Area, radius: f32, color: [f32; 3], opacity: f32) {
        self.around(area, radius, |canvas, x, y, distance| {
            canvas.blend(x, y, color, opacity * (0.5 - distance).clamp(0.0, 1.0));
        });
    }

    /// Drawn inside the area.
    pub fn outline(
        &mut self,
        area: Area,
        radius: f32,
        thickness: f32,
        color: [f32; 3],
        opacity: f32,
    ) {
        self.around(area, radius, |canvas, x, y, distance| {
            let from_line = (distance + thickness / 2.0).abs() - thickness / 2.0;
            canvas.blend(x, y, color, opacity * (0.5 - from_line).clamp(0.0, 1.0));
        });
    }

    pub fn line(&mut self, from: (f32, f32), to: (f32, f32), thickness: f32, color: [f32; 3]) {
        let (dx, dy) = (to.0 - from.0, to.1 - from.1);
        let left = from.0.min(to.0) - thickness;
        let top = from.1.min(to.1) - thickness;
        let area = [
            left,
            top,
            dx.abs() + thickness * 2.0,
            dy.abs() + thickness * 2.0,
        ];
        self.around(area, 0.0, |canvas, x, y, _| {
            let (px, py) = (x as f32 + 0.5 - from.0, y as f32 + 0.5 - from.1);
            let along = ((px * dx + py * dy) / (dx * dx + dy * dy)).clamp(0.0, 1.0);
            let distance = (px - along * dx).hypot(py - along * dy) - thickness / 2.0;
            canvas.blend(x, y, color, (0.5 - distance).clamp(0.0, 1.0));
        });
    }

    /// Draws a part of the picture into an area with rounded corners.
    pub fn picture(
        &mut self,
        picture: &Picture,
        part: Area,
        area: Area,
        radius: f32,
        opacity: f32,
    ) {
        let (step_x, step_y) = (part[2] / area[2], part[3] / area[3]);
        self.around(area, radius, |canvas, x, y, distance| {
            let visible = opacity * (0.5 - distance).clamp(0.0, 1.0);
            if visible == 0.0 {
                return;
            }
            // The average of everything that falls onto this pixel.
            let range = |pixel: usize, start: f32, from: f32, step: f32, length: f32| {
                let first = (pixel as f32 - start).max(0.0) * step;
                let last = ((pixel as f32 + 1.0 - start) * step).min(length);
                let first = (first.min(length - 1.0) + from) as usize;
                first..((last + from).ceil() as usize).max(first + 1)
            };
            let mut sum = [0.0; 4];
            let mut count = 0.0;
            for v in range(y, area[1], part[1], step_y, part[3]) {
                for u in range(x, area[0], part[0], step_x, part[2]) {
                    if u < picture.width && v < picture.height {
                        let pixel = picture.pixels[v * picture.width + u];
                        sum.iter_mut().zip(pixel).for_each(|(sum, p)| *sum += p);
                        count += 1.0;
                    }
                }
            }
            if count > 0.0 && sum[3] > 0.0 {
                let color = [sum[0] / sum[3], sum[1] / sum[3], sum[2] / sum[3]];
                canvas.blend(x, y, color, sum[3] / count * visible);
            }
        });
    }

    /// The letters stand on `y`. Returns where the text starts if it ends at `x`, and where it ends otherwise.
    pub fn text(
        &mut self,
        font: &Font,
        text: &str,
        (x, y): (f32, f32),
        align: Align,
        color: [f32; 3],
    ) -> f32 {
        let units: Vec<u16> = text.encode_utf16().collect();
        let Some(letters) = rasterize(font, &units) else {
            return x;
        };
        let left = match align {
            Align::Left => x,
            Align::Center => x - letters.width as f32 / 2.0,
            Align::Right => x - letters.width as f32,
        };
        let left = left.round().max(0.0) as usize;
        // Fonts have room above their letters, which may lie outside of the picture.
        let top = y.round() as isize - letters.ascent as isize;
        for (number, alpha) in letters.coverage.iter().enumerate() {
            let row = top + (number / letters.width) as isize;
            if let Ok(row) = usize::try_from(row) {
                self.blend(left + number % letters.width, row, color, *alpha);
            }
        }
        match align {
            Align::Left | Align::Center => (left + letters.width) as f32,
            Align::Right => left as f32,
        }
    }

    /// How bright each pixel is by itself, and how much of it covers what is behind.
    pub fn light(&self) -> Vec<(f32, f32)> {
        let pixels = self.pixels.iter();
        pixels.map(|[r, g, b, a]| (gray(*r, *g, *b), *a)).collect()
    }

    /// A soft black shadow below everything that has been drawn so far.
    pub fn add_shadow(&mut self, radius: f32, strength: f32) {
        self.add_glow(radius, strength, 0.0);
    }

    /// The same in any gray, from black to white.
    pub fn add_glow(&mut self, radius: f32, strength: f32, gray: f32) {
        let mut alpha: Vec<f32> = self.pixels.iter().map(|pixel| pixel[3]).collect();
        let reach = (radius / 2.0).round().max(1.0) as usize;
        // Three passes of an average are close to a Gaussian blur.
        for _ in 0..3 {
            alpha = average(&alpha, self.width, self.height, reach);
        }
        for (pixel, shadow) in self.pixels.iter_mut().zip(alpha) {
            // Thin letters would hardly leave any shadow otherwise.
            let shadow = (shadow * 2.0).min(1.0) * strength;
            let added = shadow * (1.0 - pixel[3]);
            for channel in &mut pixel[..3] {
                *channel += gray * added;
            }
            pixel[3] += added;
        }
    }
}

/// How bright a color looks.
pub fn gray(red: f32, green: f32, blue: f32) -> f32 {
    red * 0.299 + green * 0.587 + blue * 0.114
}

fn average(values: &[f32], width: usize, height: usize, reach: usize) -> Vec<f32> {
    let size = (reach * 2 + 1) as f32;
    let line = |output: &mut [f32], start: usize, step: usize, length: usize, from: &[f32]| {
        let at = |n: usize| from[start + n * step];
        let mut sum: f32 = (0..reach.min(length)).map(at).sum();
        for n in 0..length {
            if n + reach < length {
                sum += at(n + reach);
            }
            output[start + n * step] = sum / size;
            if n >= reach {
                sum -= at(n - reach);
            }
        }
    };
    let mut across = vec![0.0; values.len()];
    for y in 0..height {
        line(&mut across, y * width, 1, width, values);
    }
    let mut down = vec![0.0; values.len()];
    for x in 0..width {
        line(&mut down, x, width, height, &across);
    }
    down
}

struct Letters {
    width: usize,
    /// From the top to the line that the letters stand on.
    ascent: usize,
    /// How much of each pixel they cover, from 0 to 1.
    coverage: Vec<f32>,
}

fn rasterize(font: &Font, text: &[u16]) -> Option<Letters> {
    let length = i32::try_from(text.len())
        .ok()
        .filter(|length| *length > 0)?;
    // SAFETY: all handles are checked and freed below. The pixels are only read after
    // GdiFlush and before their bitmap is deleted.
    unsafe {
        let context = CreateCompatibleDC(null_mut());
        if context.is_null() {
            return None;
        }
        let old_font = SelectObject(context, font.0);
        let mut size = SIZE::default();
        GetTextExtentPoint32W(context, text.as_ptr(), length, &raw mut size);
        let mut metrics = TEXTMETRICW::default();
        GetTextMetricsW(context, &raw mut metrics);
        // The line to stand on lies between two pixels of the result.
        let ascent = (metrics.tmAscent.max(0) as usize).div_ceil(FINER);
        let lower = (ascent * FINER) as i32 - metrics.tmAscent;
        let width = (size.cx.max(1) as usize).div_ceil(FINER);
        let height = ((size.cy.max(1) + lower) as usize).div_ceil(FINER);
        let (columns, rows) = (width * FINER, height * FINER);
        let bitmap = new_bitmap(context, columns, rows);
        let coverage = bitmap.map(|(bitmap, pixels)| {
            let old_bitmap = SelectObject(context, bitmap);
            SetTextColor(context, 0x00ff_ffff);
            SetBkMode(context, TRANSPARENT as i32);
            TextOutW(context, 0, lower, text.as_ptr(), length);
            GdiFlush();
            // White on black, so every channel holds the coverage.
            let mut coverage = vec![0.0; width * height];
            for n in 0..columns * rows {
                let (column, row) = (n % columns / FINER, n / columns / FINER);
                coverage[row * width + column] += f32::from(*pixels.add(n * 4));
            }
            let most = 255.0 * (FINER * FINER) as f32;
            coverage.iter_mut().for_each(|sum| *sum /= most);
            SelectObject(context, old_bitmap);
            DeleteObject(bitmap);
            coverage
        });
        SelectObject(context, old_font);
        DeleteDC(context);
        coverage.map(|coverage| Letters {
            width,
            ascent,
            coverage,
        })
    }
}

/// A black picture with four bytes per pixel, first row on top.
///
/// SAFETY: `context` has to be valid. The pixels live as long as the bitmap.
pub unsafe fn new_bitmap(context: HDC, width: usize, height: usize) -> Option<(HBITMAP, *mut u8)> {
    let info = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: i32::try_from(width).ok()?,
            biHeight: -i32::try_from(height).ok()?,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut pixels = null_mut();
    // SAFETY: the description is complete, and `pixels` is a valid out pointer.
    let bitmap = unsafe {
        CreateDIBSection(
            context,
            &raw const info,
            DIB_RGB_COLORS,
            &raw mut pixels,
            null_mut(),
            0,
        )
    };
    (!bitmap.is_null() && !pixels.is_null()).then_some((bitmap, pixels.cast()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_fills_the_alpha_channel() {
        let mut canvas = Canvas::new(200.0, 60.0);
        let font = Font::new(REGULAR, 30.0);
        let start = canvas.text(&font, "19:54", (190.0, 40.0), Align::Right, [1.0; 3]);
        assert!(start > 80.0 && start < 150.0, "{start}");
        let strongest = canvas.pixels.iter().map(|p| p[3]).fold(0.0, f32::max);
        assert!(strongest > 0.9);
        let before: f32 = canvas.pixels.iter().map(|p| p[3]).sum();
        canvas.add_shadow(6.0, 0.6);
        let after: f32 = canvas.pixels.iter().map(|p| p[3]).sum();
        assert!(after > before * 1.2);
        assert_eq!(canvas.to_bgra().len(), 200 * 60 * 4);
    }

    /// Windows silently takes another font if it does not know the name.
    #[test]
    fn the_fonts_of_the_dashboard_are_used() {
        let widths = [LIGHT, REGULAR, SEMIBOLD, "no such font"]
            .map(|name| Font::new(name, 60.0).width("Wednesday, 16 December") as i32);
        let mut different = widths.to_vec();
        different.sort_unstable();
        different.dedup();
        assert_eq!(different.len(), 4, "{widths:?}");
    }

    #[test]
    fn rectangles_have_round_corners() {
        let mut canvas = Canvas::new(40.0, 40.0);
        canvas.rectangle([5.0, 5.0, 30.0, 30.0], 10.0, [1.0, 0.0, 0.0], 1.0);
        assert_eq!(canvas.pixels[20 * 40 + 20], [1.0, 0.0, 0.0, 1.0]);
        assert_eq!(canvas.pixels[5 * 40 + 5][3], 0.0);
        assert_eq!(canvas.pixels[2 * 40 + 20][3], 0.0);
    }
}
