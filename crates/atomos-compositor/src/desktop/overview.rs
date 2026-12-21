// SPDX-License-Identifier: GPL-3.0-or-later

//! The activities overview, as far as the compositor draws it: the windows
//! of the workspace shown laid out side by side ([`super::expose`]), the
//! workspaces' strip, and the passage between the desktop and the overview
//! -- gnome-shell's `overview.js`, `workspace.js` and
//! `workspaceThumbnail.js`, without what its components draw.
//!
//! The shell's overview component draws the search entry, the dock and each
//! window's caption over this; it says where the windows and the strip go
//! ([`Desktop::set_overview_areas`]) and is told each window's slot. No
//! window's pixels ever leave the compositor: the windows are drawn here,
//! scaled into their slots, never handed to the shell.
//!
//! Opening, each window moves from its place to its slot in 250 ms, easing
//! out (`ANIMATION_TIME`, `EASE_OUT_QUAD`); leaving, back. The motion is a
//! function of the frame's predicted presentation time alone. While the
//! overview shows, no application's window takes input: a click on a
//! window's slot activates it and leaves the overview, a click on a
//! workspace in the strip shows it, and a click anywhere else leaves.

use atomos_graphics::Colour;
use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use wayland_server::Resource;
use wayland_server::backend::ObjectId;

use super::Desktop;
use super::expose;
use super::shell::{ShellChange, ShellSurface, WindowNumber};

/// How long the overview takes to open or leave, in microseconds
/// (`ANIMATION_TIME`, 250 ms).
pub const ANIMATION_US: i64 = 250_000;

/// The overview's own colour, beneath the workspace: `$system_base_color`,
/// `#222226`.
pub const BACKDROP: Colour = Colour {
    red: 34.0 / 255.0,
    green: 34.0 / 255.0,
    blue: 38.0 / 255.0,
    alpha: 1.0,
};

/// GNOME's default accent colour, `#3584e4`: the border of the workspace
/// shown in the strip, and of a window dragged to an edge's place.
pub const ACCENT: Colour = Colour {
    red: 53.0 / 255.0,
    green: 132.0 / 255.0,
    blue: 228.0 / 255.0,
    alpha: 1.0,
};

/// The width of the border round the workspace shown in the strip
/// (`.workspace-thumbnail-indicator`, 3 pixels).
pub(super) const INDICATOR_WIDTH: i32 = 3;

/// The space between two workspaces in the strip.
pub(super) const THUMBNAIL_SPACING: i32 = 6;

/// The overview's state.
#[derive(Debug, Default)]
pub(super) struct Overview {
    /// Whether it is shown, or being opened.
    pub(super) shown: bool,
    /// When it was last opened or left, in microseconds: the start of the
    /// passage.
    pub(super) since_us: Option<i64>,
    /// Whether a passage starts with the next frame drawn.
    pub(super) starting: bool,
    /// Where the windows are laid out.
    pub(super) windows_area: Rectangle<Logical>,
    /// Where the workspaces' strip goes.
    pub(super) strip_area: Rectangle<Logical>,
    /// Each window's slot, by its surface.
    pub(super) slots: Vec<(ObjectId, Rectangle<Logical>)>,
}

/// `EASE_OUT_QUAD` of `t`, from 0 to 1.
#[must_use]
pub(super) fn ease_out_quad(t: f64) -> f64 {
    let t = t.clamp(0.0, 1.0);
    t * (2.0 - t)
}

/// The point `progress` of the way from `from` to `to`.
#[must_use]
pub(super) fn between(
    from: Rectangle<Logical>,
    to: Rectangle<Logical>,
    progress: f64,
) -> Rectangle<Logical> {
    let step = |from: i32, to: i32| {
        let value = f64::from(from) + (f64::from(to) - f64::from(from)) * progress;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "between two values of i32, so within it"
        )]
        let whole = value.round() as i32;
        whole
    };
    Rectangle::new(
        Point::new(
            step(from.location.x, to.location.x),
            step(from.location.y, to.location.y),
        ),
        Size::new(
            step(from.size.width, to.size.width),
            step(from.size.height, to.size.height),
        ),
    )
}

/// How far in from the work area's edges the windows are laid out while no
/// overview component said where: the workspace's margin of gnome-shell's
/// `WorkspacesView` at 1280 pixels across, so that the overview stays
/// usable with the shell's component down.
pub(super) const FALLBACK_MARGIN: i32 = 48;

/// The largest rectangle of `size`'s shape inside `area`, centred in it.
#[must_use]
pub(super) fn fitted(size: Size<Logical>, area: Rectangle<Logical>) -> Rectangle<Logical> {
    if size.width <= 0 || size.height <= 0 {
        return area;
    }
    let (width, height) = (i64::from(size.width), i64::from(size.height));
    let (room_width, room_height) = (i64::from(area.size.width), i64::from(area.size.height));
    let (fit_width, fit_height) = if room_width * height <= room_height * width {
        (room_width, room_width * height / width)
    } else {
        (room_height * width / height, room_height)
    };
    let held = |value: i64| i32::try_from(value).unwrap_or(i32::MAX);
    let (fit_width, fit_height) = (held(fit_width), held(fit_height));
    Rectangle::new(
        Point::new(
            area.location.x + (area.size.width - fit_width) / 2,
            area.location.y + (area.size.height - fit_height) / 2,
        ),
        Size::new(fit_width, fit_height),
    )
}

/// `rect`, a part of `whole`, drawn where `whole` is drawn into `into`.
#[must_use]
pub(super) fn scaled(
    rect: Rectangle<Logical>,
    whole: Rectangle<Logical>,
    into: Rectangle<Logical>,
) -> Rectangle<Logical> {
    let x_scale = f64::from(into.size.width) / f64::from(whole.size.width.max(1));
    let y_scale = f64::from(into.size.height) / f64::from(whole.size.height.max(1));
    let map = |value: i32, from: i32, to: i32, scale: f64| {
        let mapped = f64::from(to) + (f64::from(value) - f64::from(from)) * scale;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a place on or near the output, held to i32"
        )]
        let whole = mapped
            .round()
            .clamp(f64::from(i32::MIN), f64::from(i32::MAX)) as i32;
        whole
    };
    let left = map(rect.location.x, whole.location.x, into.location.x, x_scale);
    let top = map(rect.location.y, whole.location.y, into.location.y, y_scale);
    let right = map(
        rect.location.x.saturating_add(rect.size.width),
        whole.location.x,
        into.location.x,
        x_scale,
    );
    let bottom = map(
        rect.location.y.saturating_add(rect.size.height),
        whole.location.y,
        into.location.y,
        y_scale,
    );
    Rectangle::new(
        Point::new(left, top),
        Size::new(right.saturating_sub(left), bottom.saturating_sub(top)),
    )
}

/// A window at `rect` on `output`, drawn in a workspace's `thumbnail`.
#[must_use]
pub(super) fn miniature(
    rect: Rectangle<Logical>,
    output: Rectangle<Logical>,
    thumbnail: Rectangle<Logical>,
) -> Rectangle<Logical> {
    scaled(rect, output, thumbnail)
}

impl Desktop {
    /// Where the overview lays the windows out: where its component said,
    /// or the work area less a margin while none did.
    pub(super) fn overview_area(&self) -> Rectangle<Logical> {
        let area = self.management.overview.windows_area;
        if area.size.width > 0 && area.size.height > 0 {
            return area;
        }
        let work = self.work_area();
        Rectangle::new(
            Point::new(
                work.location.x.saturating_add(FALLBACK_MARGIN),
                work.location.y.saturating_add(FALLBACK_MARGIN),
            ),
            Size::new(
                (work.size.width - 2 * FALLBACK_MARGIN).max(0),
                (work.size.height - 2 * FALLBACK_MARGIN).max(0),
            ),
        )
    }

    /// The workspace shown, as the overview draws it: the output's shape
    /// fitted into the overview's area. The windows are laid out inside it,
    /// as gnome-shell lays them out inside the workspace's background.
    pub(super) fn overview_card(&self) -> Rectangle<Logical> {
        fitted(self.output_rect().size, self.overview_area())
    }

    /// Whether the overview is shown, or being opened.
    #[must_use]
    pub const fn is_overview_shown(&self) -> bool {
        self.management.overview.shown
    }

    /// How far the overview is open at the frame being drawn: 0 for the
    /// desktop, 1 for the overview, between while it opens or leaves.
    #[must_use]
    pub fn overview_progress(&self) -> f64 {
        let overview = &self.management.overview;
        let elapsed = if overview.starting {
            0
        } else {
            overview
                .since_us
                .map_or(ANIMATION_US, |since| self.management.frame_us - since)
        };
        #[expect(
            clippy::cast_precision_loss,
            reason = "a span of microseconds of a passage, far below 2^52"
        )]
        let eased = ease_out_quad(elapsed as f64 / ANIMATION_US as f64);
        if overview.shown { eased } else { 1.0 - eased }
    }

    /// Whether the overview is opening or leaving at the frame being drawn.
    pub(super) fn overview_moving(&self) -> bool {
        let overview = &self.management.overview;
        overview.starting
            || overview
                .since_us
                .is_some_and(|since| self.management.frame_us - since < ANIMATION_US)
    }

    /// Sets the time of the frame being drawn: its predicted presentation,
    /// in microseconds of `CLOCK_MONOTONIC`. A passage asked for since the
    /// last frame starts at it.
    pub fn set_frame_time(&mut self, at_us: i64) {
        self.management.frame_us = at_us;
        let overview = &mut self.management.overview;
        if overview.starting {
            overview.starting = false;
            overview.since_us = Some(at_us);
        }
    }

    /// Opens the overview, or leaves it; the shell is told, and the keyboard
    /// goes to the overview's component while it shows. While the session
    /// is locked it is not opened.
    pub(super) fn show_overview(&mut self, shown: bool) {
        // Locked, the overview stays shut, whoever asks -- the Super key,
        // the shell: nothing but the lock screen shows (`lock`).
        if self.management.overview.shown == shown || (shown && self.is_locked()) {
            return;
        }
        self.management.overview.shown = shown;
        // The passage starts with the next frame drawn, at its time.
        self.management.overview.starting = true;
        self.record(ShellChange::Overview(shown));
        if shown {
            // Opened, every slot is told anew: what the shell was told the
            // last time went with it. Left, the windows move back from
            // their slots.
            self.management.overview.slots.clear();
            self.lay_out_overview();
        }
        self.damaged = true;
        self.pointer.stale = true;
        self.focus_keyboard();
    }

    /// Opens the overview where it is left, and leaves it where it shows:
    /// the Super key.
    pub fn toggle_overview(&mut self) {
        self.show_overview(!self.management.overview.shown);
    }

    /// Lays the windows of the workspace shown out in the overview's area,
    /// and tells the shell each slot that changed: while the overview is
    /// open alone. Left, it keeps the slots its windows move back from.
    pub(super) fn lay_out_overview(&mut self) {
        if !self.management.overview.shown {
            return;
        }
        let active = self.management.workspaces.active();
        let shown: Vec<(ObjectId, WindowNumber, Rectangle<Logical>)> = self
            .windows
            .iter()
            .filter(|window| window.part.is_none() && window.workspace == active)
            .filter_map(|window| {
                let surface = window.toplevel.wl_surface();
                Some((
                    surface.id(),
                    window.number,
                    Rectangle::new(window.location?, self.geometry(surface).size),
                ))
            })
            .collect();
        let rects: Vec<Rectangle<Logical>> = shown.iter().map(|(_, _, rect)| *rect).collect();
        let numbers: Vec<WindowNumber> = shown.iter().map(|(_, number, _)| *number).collect();
        let area = self.overview_card();
        let height = self.output_rect().size.height;
        let laid = expose::slots(&rects, area, height);
        let slots: Vec<(ObjectId, Rectangle<Logical>)> =
            shown.into_iter().map(|(id, ..)| id).zip(laid).collect();
        let old = std::mem::replace(&mut self.management.overview.slots, slots);
        let mut changes = Vec::new();
        for (index, (id, rect)) in self.management.overview.slots.iter().enumerate() {
            if !old.contains(&(id.clone(), *rect)) {
                changes.push(ShellChange::Slot {
                    window: numbers[index],
                    rect: *rect,
                });
            }
        }
        // A window that left the workspace shown has no slot any more; one
        // no longer shown was told closed, which says as much.
        for (id, _) in &old {
            if let Some(index) = self.index_of(id)
                && self.windows[index].location.is_some()
                && !self
                    .management
                    .overview
                    .slots
                    .iter()
                    .any(|(held, _)| held == id)
            {
                changes.push(ShellChange::Slot {
                    window: self.windows[index].number,
                    rect: Rectangle::default(),
                });
            }
        }
        for change in changes {
            self.record(change);
        }
        self.damaged = true;
    }

    /// The slot of the window of `id`, where the overview has one.
    pub(super) fn slot_of(&self, id: &ObjectId) -> Option<Rectangle<Logical>> {
        self.management
            .overview
            .slots
            .iter()
            .find(|(held, _)| held == id)
            .map(|(_, rect)| *rect)
    }

    /// Each workspace's place in the strip: side by side, of the output's
    /// shape, as tall as the strip, centred in it, no wider together than
    /// it.
    #[must_use]
    pub fn thumbnails(&self) -> Vec<Rectangle<Logical>> {
        let strip = self.management.overview.strip_area;
        let count = self.management.workspaces.count();
        let output = self.output_rect().size;
        if strip.size.width <= 0 || strip.size.height <= 0 || output.height <= 0 {
            return Vec::new();
        }
        let count_i32 = i32::try_from(count).unwrap_or(i32::MAX);
        let spacing = THUMBNAIL_SPACING.saturating_mul(count_i32 - 1);
        let room = (strip.size.width - spacing) / count_i32.max(1);
        let height = strip
            .size
            .height
            .min(room.saturating_mul(output.height) / output.width.max(1));
        if height <= 0 {
            // Too narrow a strip for as many workspaces: none is shown.
            return Vec::new();
        }
        let width = height.saturating_mul(output.width) / output.height;
        let total = width.saturating_mul(count_i32).saturating_add(spacing);
        let left = strip.location.x + (strip.size.width - total) / 2;
        let top = strip.location.y + (strip.size.height - height) / 2;
        (0..count_i32)
            .map(|index| {
                Rectangle::new(
                    Point::new(left + index * (width + THUMBNAIL_SPACING), top),
                    Size::new(width, height),
                )
            })
            .collect()
    }

    /// A press at `x`, `y` while the overview shows, reaching no shell
    /// surface: a window's slot activates it, a workspace in the strip is
    /// shown, anywhere else leaves the overview.
    pub(super) fn overview_press(&mut self, x: f64, y: f64) {
        let point = Point::<Logical>::new(whole(x), whole(y));
        if let Some(index) = self
            .thumbnails()
            .iter()
            .position(|thumbnail| thumbnail.contains(point))
        {
            self.show_workspace(index);
            return;
        }
        let hit = self
            .management
            .overview
            .slots
            .iter()
            .rev()
            .find(|(_, slot)| slot.contains(point))
            .map(|(id, _)| id.clone());
        match hit {
            Some(id) => {
                self.activate(&id);
                self.show_overview(false);
            }
            None => self.show_overview(false),
        }
    }

    /// The overview's component's window, where it is shown.
    pub(super) fn overview_surface(&self) -> Option<WlSurface> {
        self.windows
            .iter()
            .find(|window| window.part == Some(ShellSurface::Overview) && window.location.is_some())
            .map(|window| window.toplevel.wl_surface().clone())
    }
}

/// A coordinate's whole pixel, towards minus infinity.
fn whole(coordinate: f64) -> i32 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a coordinate on the output, floored, is a whole pixel within i32"
    )]
    let pixel = coordinate.floor() as i32;
    pixel
}

#[cfg(test)]
mod tests {
    use atomos_wayland::geometry::{Point, Rectangle, Size};

    use super::{between, ease_out_quad, fitted, scaled};

    #[test]
    fn the_passage_eases_out_from_nought_to_one() {
        assert!((ease_out_quad(0.0)).abs() < f64::EPSILON);
        assert!((ease_out_quad(0.5) - 0.75).abs() < f64::EPSILON);
        assert!((ease_out_quad(1.0) - 1.0).abs() < f64::EPSILON);
        assert!((ease_out_quad(-3.0)).abs() < f64::EPSILON);
        assert!((ease_out_quad(7.0) - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn a_shape_is_fitted_into_an_area_centred_and_a_part_scaled_with_its_whole() {
        let area = Rectangle::new(Point::new(10, 20), Size::new(400, 400));
        assert_eq!(
            fitted(Size::new(1600, 900), area),
            Rectangle::new(Point::new(10, 107), Size::new(400, 225))
        );
        assert_eq!(
            fitted(Size::new(900, 1600), area),
            Rectangle::new(Point::new(97, 20), Size::new(225, 400))
        );
        assert_eq!(fitted(Size::new(0, 5), area), area);
        let whole = Rectangle::new(Point::new(100, 100), Size::new(200, 100));
        let into = Rectangle::new(Point::new(0, 0), Size::new(100, 50));
        let part = Rectangle::new(Point::new(90, 110), Size::new(20, 10));
        assert_eq!(
            scaled(part, whole, into),
            Rectangle::new(Point::new(-5, 5), Size::new(10, 5))
        );
    }

    #[test]
    fn a_rectangle_between_two_is_rounded_to_whole_pixels() {
        let from = Rectangle::new(Point::new(0, 0), Size::new(100, 50));
        let to = Rectangle::new(Point::new(10, -10), Size::new(50, 25));
        assert_eq!(between(from, to, 0.0), from);
        assert_eq!(between(from, to, 1.0), to);
        assert_eq!(
            between(from, to, 0.5),
            Rectangle::new(Point::new(5, -5), Size::new(75, 38))
        );
    }
}
