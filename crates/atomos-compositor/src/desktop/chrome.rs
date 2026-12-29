// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/windowPreview.js`; the close button drawn by the compositor
//! itself, not by an actor of the shell's.
//!
//! What the compositor draws of its own over a window: the close button
//! GNOME's overview shows on the window under the pointer or the keyboard
//! (`windowPreview.js`), as gnome-shell's theme draws `.window-close` --
//! a disc of `rgba(63, 63, 70, 0.98)`, `rgba(80, 80, 89, 0.98)` under the
//! pointer, 32 pixels with 3 of padding round it, a shadow `0 2px 4px
//! rgba(0, 0, 0, 0.2)`, and the icon `preview-close-symbolic` at 24 pixels
//! in `#fafafb`: two strokes of 2 pixels with round ends from (7, 7) to
//! (17, 17) and from (17, 7) to (7, 17) of its box.
//!
//! The button is drawn by the compositor rather than by the shell's
//! overview, though the shell draws the window's caption: it sits on the
//! window's corner and moves with the window as it lifts, which only the
//! process drawing the window can keep in step frame by frame. It is
//! rasterised here from its geometry -- each pixel covered as far as the
//! shapes cover its area, by their signed distances -- once, at the size it
//! is drawn, so that it is sharp and needs no image file read.

use atomos_graphics::{Format, Renderer, Size, Texture};
use atomos_journal::message::compositor::COMPOSITOR_IMAGE_NOT_DRAWN;
use atomos_journal::{Priority, Said};

/// The side of the button's picture, in pixels: the disc, and room for
/// its shadow below it.
pub(super) const CLOSE_SIDE: u32 = 48;

/// The disc's diameter: gnome-shell's 32 pixels and 3 of padding each side.
pub(super) const CLOSE_DIAMETER: f64 = 38.0;

/// The disc, as `.window-close`: red, green and blue from 0 to 255, not
/// premultiplied, and its alpha.
const DISC: [f64; 4] = [63.0, 63.0, 70.0, 0.98];

/// The disc under the pointer, as `.window-close:hover`.
const DISC_HOVERED: [f64; 4] = [80.0, 80.0, 89.0, 0.98];

/// The icon's colour, `#fafafb`, opaque.
const ICON: [f64; 3] = [250.0, 250.0, 251.0];

/// The shadow's opacity, below the disc by [`SHADOW_OFFSET`].
const SHADOW_ALPHA: f64 = 0.2;

/// How far below the disc its shadow is, in pixels.
const SHADOW_OFFSET: f64 = 2.0;

/// How far the shadow's edge is blurred each side, in pixels: a CSS blur
/// of 4 pixels is a Gaussian of 2 pixels' deviation, spread over about
/// twice it.
const SHADOW_BLUR: f64 = 4.0;

/// Half the length of each of the icon's strokes along each axis: from 7 to
/// 17 of its 24 pixels, 5 each side of the centre.
const STROKE_REACH: f64 = 5.0;

/// The strokes' half width: 2 pixels wide, round at the ends.
const STROKE_RADIUS: f64 = 1.0;

/// How much of a pixel a shape covers, its signed distance at the pixel's
/// centre being `distance` (negative inside): one pixel of antialiasing,
/// centred on the edge.
fn coverage(distance: f64) -> f64 {
    (0.5 - distance).clamp(0.0, 1.0)
}

/// `0` at and below `low`, `1` at and above `high`, smooth between.
fn smoothstep(low: f64, high: f64, value: f64) -> f64 {
    let t = ((value - low) / (high - low)).clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

/// The length of the vector (`dx`, `dy`). Not `f64::hypot`, which is the C
/// library's `hypot` and would link `libm` into the compositor
/// (`tests/linked.rs`); at the sizes of a close button nothing overflows.
fn length(dx: f64, dy: f64) -> f64 {
    (dx * dx + dy * dy).sqrt()
}

/// The distance of `(x, y)` from the segment of `(ax, ay)` to `(bx, by)`.
fn from_segment(x: f64, y: f64, (ax, ay): (f64, f64), (bx, by): (f64, f64)) -> f64 {
    let (dx, dy) = (bx - ax, by - ay);
    let along = (((x - ax) * dx + (y - ay) * dy) / (dx * dx + dy * dy)).clamp(0.0, 1.0);
    length(x - ax - along * dx, y - ay - along * dy)
}

/// `top` over `bottom`, both premultiplied.
fn over(top: [f64; 4], bottom: [f64; 4]) -> [f64; 4] {
    let rest = 1.0 - top[3];
    [
        top[0] + bottom[0] * rest,
        top[1] + bottom[1] * rest,
        top[2] + bottom[2] * rest,
        top[3] + bottom[3] * rest,
    ]
}

/// A colour's channels from 0 to 255, at `alpha` of `opacity`, premultiplied.
fn premultiplied([red, green, blue]: [f64; 3], alpha: f64) -> [f64; 4] {
    [
        red / 255.0 * alpha,
        green / 255.0 * alpha,
        blue / 255.0 * alpha,
        alpha,
    ]
}

/// The close button's picture, [`CLOSE_SIDE`] pixels square, under the
/// pointer where `hovered`: rows from the top, each pixel four bytes of
/// `wl_shm`'s ARGB8888 -- blue, green, red, alpha, premultiplied.
#[must_use]
pub(super) fn close_button(hovered: bool) -> Vec<u8> {
    let side = f64::from(CLOSE_SIDE);
    let centre = side / 2.0;
    let radius = CLOSE_DIAMETER / 2.0;
    let disc = if hovered { DISC_HOVERED } else { DISC };
    let disc = premultiplied([disc[0], disc[1], disc[2]], disc[3]);
    let mut pixels = Vec::with_capacity(usize::try_from(CLOSE_SIDE * CLOSE_SIDE * 4).unwrap_or(0));
    for row in 0..CLOSE_SIDE {
        for column in 0..CLOSE_SIDE {
            let (x, y) = (f64::from(column) + 0.5, f64::from(row) + 0.5);
            let shadow_distance = length(x - centre, y - centre - SHADOW_OFFSET);
            let shadow = SHADOW_ALPHA
                * (1.0 - smoothstep(radius - SHADOW_BLUR, radius + SHADOW_BLUR, shadow_distance));
            let disc_cover = coverage(length(x - centre, y - centre) - radius);
            let stroke = from_segment(
                x,
                y,
                (centre - STROKE_REACH, centre - STROKE_REACH),
                (centre + STROKE_REACH, centre + STROKE_REACH),
            )
            .min(from_segment(
                x,
                y,
                (centre + STROKE_REACH, centre - STROKE_REACH),
                (centre - STROKE_REACH, centre + STROKE_REACH),
            ));
            let icon_cover = coverage(stroke - STROKE_RADIUS) * disc_cover;
            let mut colour = [0.0, 0.0, 0.0, shadow];
            colour = over(disc.map(|channel| channel * disc_cover), colour);
            colour = over(premultiplied(ICON, icon_cover), colour);
            let byte = |channel: f64| {
                #[expect(
                    clippy::cast_possible_truncation,
                    clippy::cast_sign_loss,
                    reason = "a channel from 0 to 1, scaled to a byte and rounded"
                )]
                let value = (channel.clamp(0.0, 1.0) * 255.0).round() as u8;
                value
            };
            pixels.extend_from_slice(&[
                byte(colour[2]),
                byte(colour[1]),
                byte(colour[0]),
                byte(colour[3]),
            ]);
        }
    }
    pixels
}

/// The close button's pictures on the GPU, plain and under the pointer.
#[derive(Debug, Default)]
pub(super) enum CloseButton {
    /// Not uploaded yet: the next frame does.
    #[default]
    Waiting,
    /// Uploaded: plain, and under the pointer.
    Uploaded(Box<[Texture; 2]>),
    /// Refused by the GPU, which was said once: not tried again, and the
    /// button not drawn.
    Refused,
}

impl CloseButton {
    /// Uploads the pictures where they are not yet, once; a refusal is said
    /// in `said`, once, and the button is not drawn.
    pub(super) fn upload(&mut self, renderer: &mut Renderer, said: &mut Vec<Said>) {
        self.upload_pictures(renderer, CLOSE_SIDE, close_button, said);
    }

    /// Uploads the pictures `picture` draws, `width` pixels square, as
    /// [`CloseButton::upload`] does.
    fn upload_pictures(
        &mut self,
        renderer: &mut Renderer,
        width: u32,
        picture: impl Fn(bool) -> Vec<u8>,
        said: &mut Vec<Said>,
    ) {
        if !matches!(self, Self::Waiting) {
            return;
        }
        let size = Size {
            width,
            height: width,
        };
        let stride = usize::try_from(width)
            .unwrap_or(usize::MAX)
            .saturating_mul(4);
        let mut upload =
            |hovered| renderer.upload(Format::Argb8888, size, stride, &picture(hovered));
        match upload(false).and_then(|plain| Ok([plain, upload(true)?])) {
            Ok(textures) => *self = Self::Uploaded(Box::new(textures)),
            Err(error) => {
                *self = Self::Refused;
                said.push((
                    Priority::Warning,
                    &COMPOSITOR_IMAGE_NOT_DRAWN,
                    format!(
                        "the overview's close button could not be uploaded, and is not drawn: {}",
                        atomos_error::said(&error)
                    ),
                ));
            }
        }
    }

    /// The pictures, plain and under the pointer, once uploaded.
    pub(super) fn textures(&self) -> Option<&[Texture; 2]> {
        match self {
            Self::Uploaded(textures) => Some(textures),
            Self::Waiting | Self::Refused => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_graphics::{Display, Renderer};
    use atomos_journal::Priority;
    use atomos_journal::message::compositor::COMPOSITOR_IMAGE_NOT_DRAWN;

    use super::{
        CLOSE_DIAMETER, CLOSE_SIDE, CloseButton, close_button, coverage, from_segment, smoothstep,
    };

    /// The pixel at `x`, `y` of a picture: blue, green, red, alpha.
    fn at(pixels: &[u8], x: u32, y: u32) -> [u8; 4] {
        let index = usize::try_from((y * CLOSE_SIDE + x) * 4).expect("an index");
        pixels[index..index + 4].try_into().expect("four bytes")
    }

    #[test]
    fn the_button_is_a_disc_crossed_in_the_icon_s_colour_on_its_shadow() {
        let pixels = close_button(false);
        assert_eq!(
            pixels.len(),
            usize::try_from(CLOSE_SIDE * CLOSE_SIDE * 4).expect("a size")
        );
        let centre = CLOSE_SIDE / 2;
        // The centre is where the strokes cross: the icon's colour, opaque.
        assert_eq!(at(&pixels, centre, centre), [251, 250, 250, 255]);
        // Inside the disc, off the strokes: the disc's colour at 0.98,
        // premultiplied, over the last of its shadow (0.98 + 0.2 x 0.02).
        assert_eq!(at(&pixels, centre, centre - 12), [69, 62, 62, 251]);
        // The corners are clear: neither disc nor shadow reaches them.
        assert_eq!(at(&pixels, 0, 0), [0, 0, 0, 0]);
        assert_eq!(at(&pixels, CLOSE_SIDE - 1, 0), [0, 0, 0, 0]);
        // Just below the disc, its shadow: black, faint.
        let below = at(&pixels, centre, centre + 20);
        assert_eq!(&below[..3], &[0, 0, 0]);
        assert!(below[3] > 0 && below[3] < 52, "{below:?}");
        // Just above it, less shadow than below: it falls 2 pixels down.
        assert!(at(&pixels, centre, centre - 21)[3] < below[3]);
        // The disc reaches its radius and no further.
        let radius = 19;
        assert!((CLOSE_DIAMETER / 2.0 - f64::from(radius)).abs() < f64::EPSILON);
        assert!(at(&pixels, centre - radius + 1, centre)[3] >= 250);
        assert!(at(&pixels, centre - radius - 2, centre)[3] < 52);
    }

    #[test]
    fn under_the_pointer_the_disc_is_lighter_and_the_cross_the_same() {
        let (plain, hovered) = (close_button(false), close_button(true));
        let centre = CLOSE_SIDE / 2;
        assert_eq!(at(&hovered, centre, centre - 12), [87, 78, 78, 251]);
        assert_eq!(at(&hovered, centre, centre), at(&plain, centre, centre));
    }

    #[test]
    fn the_shapes_are_measured_as_their_geometry_says() {
        assert!((coverage(-2.0) - 1.0).abs() < f64::EPSILON);
        assert!((coverage(0.0) - 0.5).abs() < f64::EPSILON);
        assert!(coverage(3.0).abs() < f64::EPSILON);
        assert!(smoothstep(0.0, 2.0, -1.0).abs() < f64::EPSILON);
        assert!((smoothstep(0.0, 2.0, 1.0) - 0.5).abs() < f64::EPSILON);
        assert!((smoothstep(0.0, 2.0, 5.0) - 1.0).abs() < f64::EPSILON);
        // Along the segment, beside it, and past either end.
        assert!(from_segment(1.0, 1.0, (0.0, 0.0), (2.0, 2.0)).abs() < 1e-12);
        assert!((from_segment(0.0, 2.0, (0.0, 0.0), (2.0, 2.0)) - 2.0_f64.sqrt()).abs() < 1e-12);
        assert!((from_segment(-3.0, 0.0, (0.0, 0.0), (2.0, 2.0)) - 3.0).abs() < 1e-12);
        assert!((from_segment(2.0, 5.0, (0.0, 0.0), (2.0, 2.0)) - 3.0).abs() < 1e-12);
    }

    #[test]
    fn the_pictures_are_uploaded_once_and_a_refusal_said_once_and_never_drawn() {
        let display = Display::surfaceless().expect("a surfaceless display");
        let mut renderer = Renderer::new(&display).expect("a renderer");
        let mut said = Vec::new();
        let mut button = CloseButton::default();
        assert!(
            button.textures().is_none(),
            "nothing before the first frame"
        );
        button.upload(&mut renderer, &mut said);
        let [plain, under] = button.textures().expect("uploaded");
        assert_eq!(
            (plain.size().width, under.size().height),
            (CLOSE_SIDE, CLOSE_SIDE)
        );
        assert_eq!(said, []);
        // Three bytes for the four pixels of a picture two pixels square.
        let mut refused = CloseButton::default();
        refused.upload_pictures(&mut renderer, 2, |_| vec![0; 3], &mut said);
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(
            (said[0].0, said[0].1.name),
            (Priority::Warning, COMPOSITOR_IMAGE_NOT_DRAWN.name)
        );
        // The picture it names.
        assert!(said[0].2.contains("close button"), "{said:?}");
        refused.upload(&mut renderer, &mut said);
        assert_eq!(said.len(), 1, "tried once");
        assert!(refused.textures().is_none());
    }
}
