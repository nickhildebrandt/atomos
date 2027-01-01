// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `loupe`: `src/widgets/image/zoom.rs`, `src/widgets/image/scrollable.rs`,
//! `src/widgets/image/rotation.rs`, `src/widgets/image.rs`; the widget's GTK adjustments made one
//! value the program asks.
//!
//! What part of a picture a window shows, how large and which way round:
//! Loupe's zoom, scrolling and rotation (`src/widgets/image/zoom.rs`,
//! `scrollable.rs`, `rotation.rs` and the constants of `image.rs`), ported
//! from its widget's GTK adjustments to one value.
//!
//! A [`Viewport`] holds a picture's stored size, the orientation it is
//! shown in -- the file's, then the person's turns --, the area it is drawn
//! in (in logical pixels, with the display's scale) and the zoom: how many
//! of the display's device pixels one pixel of the picture takes, so that
//! a zoom of 1 is "100 %", one picture pixel on one screen pixel, as
//! Loupe's `applicable_zoom` makes it.
//!
//! - **Best fit** is the zoom at which the whole picture fits the area, but
//!   never above 1: a small picture is shown at its own size (Loupe's
//!   `FitMode::BestFit`). A fitted viewport follows its area as it is
//!   resized or turned.
//! - **Zooming** is bounded below by the best fit and above by
//!   [`LARGEST_ZOOM`], and keeps the point of the picture under the pointer
//!   -- or under the area's centre -- where it is. A step of a button, a
//!   key or a wheel's notch within a quarter of a button's step above the
//!   best fit is the best fit (Loupe's `zoom_to_full` with
//!   `snap_best_fit`), so that zooming in and out by steps comes back to it
//!   exactly; an exact zoom (100 %, 200 %), a pinch and a scroll of less
//!   than a notch are not snapped, as Loupe snaps none of them.
//! - **Scrolling** zooms or moves the picture as Loupe's
//!   `input_handling.rs` decides: a mouse wheel zooms, and with `Ctrl` or
//!   `Shift` moves the picture as a scrolled window would; a touchpad moves
//!   it, and zooms with `Ctrl`.
//! - **Panning** moves a picture larger than its area with the pointer,
//!   never so far that a gap opens beside it; along a side where it is
//!   smaller than the area it stays centred (Loupe's adjustments, clamped
//!   to `0..=content - page`).
//!
//! Loupe's rubber-banding past the bounds and its animations are the
//! program's, drawn over these values; the model holds the values they
//! settle on.

use atomos_metadata::Orientation;

/// The largest zoom: twenty screen pixels for one of the picture (Loupe's
/// `MAX_ZOOM_LEVEL`).
pub const LARGEST_ZOOM: f64 = 20.0;

/// The factor a button or a key zooms by (Loupe's `ZOOM_FACTOR_BUTTON`).
pub const BUTTON_FACTOR: f64 = 1.5;

/// The factor one step of a mouse wheel zooms by (Loupe's
/// `ZOOM_FACTOR_SCROLL_WHEEL`).
pub const WHEEL_FACTOR: f64 = 1.3;

/// The factor a pixel of a touchpad's or a precise wheel's scroll zooms by
/// (Loupe's `ZOOM_FACTOR_SCROLL_SURFACE`).
pub const SURFACE_FACTOR: f64 = 1.005;

/// The zoom a double tap on a touchscreen gives a fitted picture, as a
/// multiple of its best fit (Loupe's `ZOOM_FACTOR_DOUBLE_TAP`).
pub const DOUBLE_TAP_FACTOR: f64 = 2.5;

/// How far above the best fit a zoom is still the best fit: a quarter of a
/// button's step (Loupe's `zoom_to_full`, "only 1/4 of a zoom step away").
const SNAP: f64 = 1.0 + (BUTTON_FACTOR - 1.0) / 4.0;

/// What a scroll's distances count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScrollUnit {
    /// A wheel's notches.
    Notches,
    /// Pixels, as a touchpad and a precise wheel count them.
    Pixels,
}

/// A scroll over the picture, as GTK hands it over: its unit, the device
/// and the keys held, and how far it went.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Scroll {
    /// What its distances count.
    pub unit: ScrollUnit,
    /// Whether a touchpad made it.
    pub touchpad: bool,
    /// Whether `Ctrl` is held.
    pub control: bool,
    /// Whether `Shift` is held.
    pub shift: bool,
    /// How far across, rightwards positive.
    pub dx: f64,
    /// How far down, downwards positive.
    pub dy: f64,
}

/// A point of the area, in logical pixels from its top left corner.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Point {
    /// From the left.
    pub x: f64,
    /// From the top.
    pub y: f64,
}

/// Where the picture, in the orientation it is shown in, is drawn: its top
/// left corner and its size, in the area's logical pixels. The corner lies
/// left of or above the area where the picture is larger than it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Placement {
    /// The left edge.
    pub x: f64,
    /// The top edge.
    pub y: f64,
    /// The width drawn.
    pub width: f64,
    /// The height drawn.
    pub height: f64,
}

/// A picture as a window shows it: its size, orientation, zoom and
/// position in the area it is drawn in.
#[derive(Debug, Clone, PartialEq)]
pub struct Viewport {
    /// The picture's stored width and height, in pixels, each at least 1.
    stored: (u32, u32),
    /// The file's orientation, then the person's turns.
    orientation: Orientation,
    /// The area's width and height, in logical pixels.
    area: (f64, f64),
    /// Device pixels per logical pixel.
    scale: f64,
    /// Device pixels per picture pixel.
    zoom: f64,
    /// Whether the zoom is the best fit, and follows the area.
    fitted: bool,
    /// How far the picture is scrolled, in logical pixels from its left and
    /// top edges, along a side where it is larger than the area; 0 along a
    /// side where it is not.
    offset: (f64, f64),
}

impl Viewport {
    /// A picture of `width` by `height` stored pixels, shown in
    /// `orientation` (the file's), fitted to an area of no size at a scale
    /// of 1 until it is [`resized`](Self::resized). A side of no pixels is
    /// taken as one.
    #[must_use]
    pub fn new(width: u32, height: u32, orientation: Orientation) -> Self {
        Self {
            stored: (width.max(1), height.max(1)),
            orientation,
            area: (0.0, 0.0),
            scale: 1.0,
            zoom: 1.0,
            fitted: true,
            offset: (0.0, 0.0),
        }
    }

    /// The area is now `width` by `height` logical pixels, at `scale` device
    /// pixels to the logical one. A fitted picture is fitted to it again;
    /// another keeps its zoom and as much of its scrolling as the area
    /// allows -- or is fitted where the area has grown past it. A side or
    /// scale that is no positive finite number is taken as none, and a
    /// scale as 1.
    pub fn resized(&mut self, width: f64, height: f64, scale: f64) {
        self.area = (positive(width), positive(height));
        self.scale = if scale.is_finite() && scale > 0.0 {
            scale
        } else {
            1.0
        };
        if self.fitted || self.zoom <= self.best_fit() * SNAP {
            self.fit();
        } else {
            self.offset = self.clamped(self.offset);
        }
    }

    /// The orientation the picture is shown in: the file's, then the
    /// person's turns.
    #[must_use]
    pub fn orientation(&self) -> Orientation {
        self.orientation
    }

    /// The picture turned or mirrored further by `turn` (Loupe's
    /// `rotate_by`): a fitted picture is fitted again, which way round it
    /// now is; another keeps the point of the picture at the area's centre
    /// there, at its zoom where that is above the new best fit.
    pub fn turned(&mut self, turn: Orientation) {
        let centre = self.centre();
        let (u, v) = self.fraction_at(centre);
        self.orientation = self.orientation.then(turn);
        if self.fitted || self.zoom <= self.best_fit() * SNAP {
            self.fit();
            return;
        }
        // Where a point of the picture goes as it is mirrored, then turned
        // clockwise quarter by quarter (`atomos_metadata::Orientation`'s order).
        let (mut u, mut v) = if turn.mirrored() {
            (1.0 - u, v)
        } else {
            (u, v)
        };
        for _ in 0..turn.quarter_turns() {
            (u, v) = (1.0 - v, u);
        }
        self.aim((u, v), centre);
    }

    /// The picture's size in pixels, in the orientation it is shown in.
    #[must_use]
    pub fn shown_size(&self) -> (u32, u32) {
        let (width, height) = self.stored;
        if self.orientation.transposes() {
            (height, width)
        } else {
            (width, height)
        }
    }

    /// The zoom: device pixels per pixel of the picture, 1 being "100 %".
    #[must_use]
    pub fn zoom(&self) -> f64 {
        self.zoom
    }

    /// The zoom at which the whole picture fits the area, at most 1 (Loupe's
    /// `zoom_level_best_fit`); 1 for an area of no size.
    #[must_use]
    pub fn best_fit(&self) -> f64 {
        let (width, height) = self.shown_size();
        let (area_width, area_height) = self.area;
        if area_width <= 0.0 || area_height <= 0.0 {
            return 1.0;
        }
        let across = area_width * self.scale / f64::from(width);
        let down = area_height * self.scale / f64::from(height);
        across.min(down).min(1.0)
    }

    /// Whether the zoom is the best fit, which follows the area.
    #[must_use]
    pub fn is_fitted(&self) -> bool {
        self.fitted
    }

    /// The zoom set to the best fit, the picture centred.
    pub fn fit(&mut self) {
        self.zoom = self.best_fit();
        self.fitted = true;
        self.offset = (0.0, 0.0);
    }

    /// The zoom set to `zoom` by a step, within the best fit and
    /// [`LARGEST_ZOOM`], the best fit where it is within a quarter of a
    /// button's step of it (Loupe's `zoom_to`); the point of the picture
    /// under `around` -- the area's centre where none is given -- kept under
    /// it as far as the picture's edges allow. A zoom that is not a number
    /// changes nothing.
    pub fn zoom_to(&mut self, zoom: f64, around: Option<Point>) {
        self.zoom_to_full(zoom, around, true);
    }

    /// The zoom set to exactly `zoom` -- 100 %, 200 %, a pinch's --, within
    /// the best fit and [`LARGEST_ZOOM`] and never snapped to the best fit
    /// above it (Loupe's `zoom_to_exact`); `around` as for
    /// [`zoom_to`](Self::zoom_to).
    pub fn zoom_to_exact(&mut self, zoom: f64, around: Option<Point>) {
        self.zoom_to_full(zoom, around, false);
    }

    /// The zoom multiplied by `factor`, a step ([`zoom_to`](Self::zoom_to)).
    pub fn zoom_in(&mut self, factor: f64, around: Option<Point>) {
        self.zoom_to(self.zoom * factor, around);
    }

    /// The zoom divided by `factor`, a step ([`zoom_to`](Self::zoom_to)).
    pub fn zoom_out(&mut self, factor: f64, around: Option<Point>) {
        self.zoom_to(self.zoom / factor, around);
    }

    /// The scroll `scroll` over the picture, the pointer at `around` (Loupe's
    /// `input_handling.rs`): a touchpad's zooms with `Ctrl` and moves the
    /// picture without; a wheel's zooms, and moves the picture with `Ctrl`
    /// or `Shift`. A zoom is exponential in the distance -- [`WHEEL_FACTOR`]
    /// a notch, [`SURFACE_FACTOR`] a pixel --, a notch down zooming out, and
    /// a step only where it is a whole notch or more. A move is a scrolled
    /// window's: a pixel a pixel, and a notch the area's side to the power
    /// of two thirds (GTK's wheel step), across where `Shift` is held.
    pub fn scrolled(&mut self, scroll: Scroll, around: Option<Point>) {
        let zooms = if scroll.touchpad {
            scroll.control
        } else {
            !(scroll.control || scroll.shift)
        };
        if zooms {
            let (factor, step) = if scroll.unit == ScrollUnit::Notches {
                (WHEEL_FACTOR, scroll.dy.abs() >= 1.0)
            } else {
                (SURFACE_FACTOR, false)
            };
            let zoom = self.zoom * factor.powf(-scroll.dy);
            self.zoom_to_full(zoom, around, step);
            return;
        }
        let (dx, dy) = if scroll.shift && !scroll.touchpad && scroll.dx == 0.0 {
            (scroll.dy, 0.0)
        } else {
            (scroll.dx, scroll.dy)
        };
        let (across, down) = if scroll.unit == ScrollUnit::Notches {
            (self.area.0.powf(2.0 / 3.0), self.area.1.powf(2.0 / 3.0))
        } else {
            (1.0, 1.0)
        };
        self.pan(-dx * across, -dy * down);
    }

    /// A double tap on a touchscreen at `around` (Loupe's): a fitted
    /// picture zoomed to [`DOUBLE_TAP_FACTOR`] times its best fit about the
    /// tap, another fitted again.
    pub fn double_tapped(&mut self, around: Option<Point>) {
        if self.fitted {
            self.zoom_to(self.best_fit() * DOUBLE_TAP_FACTOR, around);
        } else {
            self.fit();
        }
    }

    /// Whether a pixel of the picture takes a logical pixel or more: drawn
    /// sharp, its pixels seen, where a smaller one is smoothed (Loupe's
    /// `applicable_zoom` of 1 or more).
    #[must_use]
    pub fn magnifies(&self) -> bool {
        self.zoom >= self.scale
    }

    /// Whether a frame of `frame` pixels, in the stored orientation, is the
    /// whole picture.
    #[must_use]
    pub fn is_whole(&self, frame: (u32, u32)) -> bool {
        frame == self.stored
    }

    /// Whether the view needs more pixels than a frame of `frame` pixels, in
    /// the stored orientation, holds ([`wanted_pixels`](Self::wanted_pixels)):
    /// then the program asks for the whole picture.
    #[must_use]
    pub fn wants_more_than(&self, frame: (u32, u32)) -> bool {
        let (width, height) = if self.orientation.transposes() {
            (frame.1, frame.0)
        } else {
            frame
        };
        let (wanted_width, wanted_height) = self.wanted_pixels();
        !self.is_whole(frame) && (wanted_width > width || wanted_height > height)
    }

    /// Whether zooming in can make the picture larger: it is below
    /// [`LARGEST_ZOOM`].
    #[must_use]
    pub fn can_zoom_in(&self) -> bool {
        self.zoom < LARGEST_ZOOM
    }

    /// Whether zooming out can make it smaller: it is not fitted.
    #[must_use]
    pub fn can_zoom_out(&self) -> bool {
        !self.fitted
    }

    /// The picture moved by `dx` and `dy` logical pixels, as a drag moves it
    /// with the pointer: as far as no gap opens beside it, and not at all
    /// along a side where it is no larger than the area.
    pub fn pan(&mut self, dx: f64, dy: f64) {
        if dx.is_nan() || dy.is_nan() {
            return;
        }
        self.offset = self.clamped((self.offset.0 - dx, self.offset.1 - dy));
    }

    /// Where the picture is drawn in the area.
    #[must_use]
    pub fn placement(&self) -> Placement {
        let (width, height) = self.drawn();
        let (area_width, area_height) = self.area;
        let x = if width <= area_width {
            (area_width - width) / 2.0
        } else {
            -self.offset.0
        };
        let y = if height <= area_height {
            (area_height - height) / 2.0
        } else {
            -self.offset.1
        };
        Placement {
            x,
            y,
            width,
            height,
        }
    }

    /// The zoom in percent, rounded: what the zoom button says.
    #[must_use]
    pub fn percent(&self) -> u32 {
        whole((self.zoom * 100.0).round())
    }

    /// The size of the frame the screen needs now, in the orientation shown:
    /// the picture's size at the zoom, rounded up, and no larger than the
    /// picture. The program asks the decode helper for the whole picture
    /// where this is larger than the frame it holds.
    #[must_use]
    pub fn wanted_pixels(&self) -> (u32, u32) {
        let (width, height) = self.shown_size();
        let side = |pixels: u32| {
            let wanted = (f64::from(pixels) * self.zoom).ceil();
            whole(wanted.min(f64::from(pixels))).max(1)
        };
        (side(width), side(height))
    }

    /// The zoom set to `zoom`, snapped to the best fit within a quarter of a
    /// button's step above it where `step` is (Loupe's `zoom_to_full`).
    fn zoom_to_full(&mut self, zoom: f64, around: Option<Point>, step: bool) {
        if zoom.is_nan() {
            return;
        }
        let best_fit = self.best_fit();
        let snapped = if step { best_fit * SNAP } else { best_fit };
        if zoom <= snapped {
            self.fit();
            return;
        }
        let at = around.unwrap_or_else(|| self.centre());
        let fraction = self.fraction_at(at);
        self.zoom = zoom.min(LARGEST_ZOOM);
        self.fitted = false;
        self.aim(fraction, at);
    }

    /// The picture's drawn width and height, in logical pixels.
    fn drawn(&self) -> (f64, f64) {
        let (width, height) = self.shown_size();
        (
            f64::from(width) * self.zoom / self.scale,
            f64::from(height) * self.zoom / self.scale,
        )
    }

    /// The area's centre.
    fn centre(&self) -> Point {
        Point {
            x: self.area.0 / 2.0,
            y: self.area.1 / 2.0,
        }
    }

    /// The point of the picture under `at`, as fractions of its drawn width
    /// and height from its top left corner.
    fn fraction_at(&self, at: Point) -> (f64, f64) {
        let placement = self.placement();
        (
            (at.x - placement.x) / placement.width,
            (at.y - placement.y) / placement.height,
        )
    }

    /// The scrolling that puts the point of the picture at `fraction` under
    /// `at`, as far as the picture's edges allow.
    fn aim(&mut self, fraction: (f64, f64), at: Point) {
        let (width, height) = self.drawn();
        self.offset = self.clamped((fraction.0 * width - at.x, fraction.1 * height - at.y));
    }

    /// `offset` within the scrolling the picture allows: none along a side
    /// where it is no larger than the area.
    fn clamped(&self, offset: (f64, f64)) -> (f64, f64) {
        let (width, height) = self.drawn();
        let within = |value: f64, content: f64, page: f64| {
            if content <= page {
                0.0
            } else {
                value.clamp(0.0, content - page)
            }
        };
        (
            within(offset.0, width, self.area.0),
            within(offset.1, height, self.area.1),
        )
    }
}

/// `value`, a whole number within `0..=u32::MAX`, as one: a percentage of a
/// zoom within [`LARGEST_ZOOM`], or a side no longer than a picture's.
fn whole(value: f64) -> u32 {
    let clamped = value.clamp(0.0, f64::from(u32::MAX));
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "clamped to 0 to u32::MAX above, and whole"
    )]
    let whole = clamped as u32;
    whole
}

/// `value` where it is a positive finite number, 0 otherwise.
fn positive(value: f64) -> f64 {
    if value.is_finite() && value > 0.0 {
        value
    } else {
        0.0
    }
}
