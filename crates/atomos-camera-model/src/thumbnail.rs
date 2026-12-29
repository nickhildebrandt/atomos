// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `snapshot`: `src/widgets/gallery_button.rs`; ported to Rust, the frame scaled to
//! cover the button and cut to it.
//!
//! The last capture's thumbnail in the gallery's round button (upstream's
//! `src/widgets/gallery_button.rs` and its `.gallerybutton` style): the
//! middle of the frame a capture began with, scaled so that it covers the
//! button's square and cut to it -- never the frame at its own size.
//!
//! The program draws the frame at the [`Cover`]'s size, moved left and up
//! by its offsets, into a square of the button's side on the screen,
//! [`SIDE`] times the window's scale, and keeps that square alone. So the
//! button is [`SIDE`] across whatever the camera's mode: the frame's own
//! size made the bottom bar grow with it (640 pixels across, roadmap
//! M22.412), and a frame kept as it came held a buffer of the camera's.

/// The side of the gallery's button, in the window's units: upstream's
/// `.gallerybutton`, 48 by 48.
pub const SIDE: u16 = 48;

/// How a frame is drawn into a square so that it covers it, its middle
/// the square's: what the thumbnail shows of it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Cover {
    /// The frame's width as it is drawn, in the square's pixels.
    pub width: f32,
    /// The frame's height as it is drawn.
    pub height: f32,
    /// How far the frame drawn is moved left: half of what is cut off
    /// its sides.
    pub left: f32,
    /// How far it is moved up: half of what is cut off its top and bottom.
    pub top: f32,
}

/// How a frame of `width` by `height` pixels covers a square of `side`:
/// its shorter side drawn as the square's, its longer one in proportion
/// and centred. None where any of them is empty, which shows nothing.
#[must_use]
pub fn cover(width: u16, height: u16, side: u16) -> Option<Cover> {
    if width == 0 || height == 0 || side == 0 {
        return None;
    }
    let square = f32::from(side);
    // The shorter side is the square's exactly; only the longer one is
    // computed, and it is at least the square's.
    let (drawn_width, drawn_height) = match width.cmp(&height) {
        std::cmp::Ordering::Equal => (square, square),
        std::cmp::Ordering::Less => (square, f32::from(height) * square / f32::from(width)),
        std::cmp::Ordering::Greater => (f32::from(width) * square / f32::from(height), square),
    };
    Some(Cover {
        width: drawn_width,
        height: drawn_height,
        left: (drawn_width - square) / 2.0,
        top: (drawn_height - square) / 2.0,
    })
}
