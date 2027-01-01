// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `mutter`: `src/wayland/meta-wayland-outputs.c`; read in behaviour, written anew on
//! `atomos-wayland`.
//!
//! The outputs the desktop spans: each a `wl_output` global and an area of
//! the logical space -- its mode at its scale -- laid side by side, the
//! primary first: Mutter's `MetaLogicalMonitor`s.
//!
//! **Each surface's outputs and scale.** Each surface shown is told every
//! output its rectangle lies on (`wl_surface.enter` and `leave`), and each
//! surface of a tree the scale of the output its window -- its window
//! geometry, or the tree's root where it has none -- lies mostly on, by the
//! area they share, of two as much -- none, off every output -- the one
//! its centre is nearest ([`Desktop::follow_outputs`]): `wp_fractional_scale_v1`'s preferred
//! scale and, as its ceiling, `wl_surface.preferred_buffer_scale`. `KWin`
//! prefers the scale of the output a window's centre is on
//! (`Window::setMoveResizeGeometry`, `outputAt(geo.center())`), Mutter the
//! highest scale of the monitors a window touches
//! (`meta_window_get_highest_scale_monitor`); the output it is mostly on is
//! the one the most of it is drawn on pixel for pixel. A window laid out in
//! the overview keeps the outputs of its place on its workspace, and a
//! surface not shown -- on another workspace, its window minimised --
//! keeps the outputs it was last told, as nothing it draws changes. A new
//! surface is preferred the scale of the output the pointer is on, where a
//! new window opens, so that its first buffer is drawn at it. The pointer's
//! own surface is on the output the pointer is on. The outputs are followed
//! when a frame reads what changed, so a window dragged across is told as
//! it is drawn.
//!
//! A new window opens on the output the pointer is on, as Mutter's
//! placement puts it on the current monitor; the pointer moves across the
//! outputs and is held to them. When the outputs change -- a monitor
//! plugged in or out -- a global whose output is the same is kept and told
//! what changed; a monitor gone has its global disabled at once, so that no
//! client is told of it any more, and removed [`RETIRED_FOR`] later, as
//! Mutter's `meta-wayland-outputs.c` removes it: a client told of it before
//! may bind it until then, and a bind of a global removed is a protocol
//! error that ends the client -- a dock whose link flaps plugs and unplugs
//! a monitor faster than a busy client reads. Every window no longer on
//! any output is moved, whole, onto the primary one (desktop-quality
//! ST-15), and every window laid out -- maximised, tiled, full screen --
//! is laid out again on its output as it is now.

use atomos_display_scale::Scale;
use atomos_wayland::compositor::surface_tree;
use atomos_wayland::fractional_scale;
use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
use atomos_wayland::output::{Identity, Output};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::DisplayHandle;
use atomos_wayland_server::GlobalId;

use super::pointer::whole;
use super::{Changed, Desktop, Placed};

/// How long a monitor's global stays, disabled, after the monitor went:
/// Mutter's ten seconds, in microseconds.
pub const RETIRED_FOR: i64 = 10_000_000;

/// An output the desktop shows on, and its global.
#[derive(Debug)]
pub(super) struct Shown {
    pub(super) output: Output,
    pub(super) identity: Identity,
    pub(super) global: GlobalId,
}

/// The area of the logical space `output` shows.
pub(super) fn area_of(output: &Output) -> Rectangle<Logical> {
    output.state().area()
}

/// How many logical pixels `one` and `other` share.
fn shared(one: Rectangle<Logical>, other: Rectangle<Logical>) -> i64 {
    one.intersection(other).map_or(0, |both| {
        i64::from(both.size.width.max(0)) * i64::from(both.size.height.max(0))
    })
}

/// `point` held to `output`: the nearest point of its last pixels, whose
/// corner is one pixel of the panel in from the area's far edges -- at a
/// scale above 1 nearer than a logical pixel, so that the pointer reaches
/// every pixel of the panel.
fn held(point: (f64, f64), output: &Output) -> (f64, f64) {
    let state = output.state();
    let area = state.area();
    let pixel = 120.0 / f64::from(state.scale.in_120ths());
    let (left, top) = (f64::from(area.location.x), f64::from(area.location.y));
    let right = (left + f64::from(area.size.width) - pixel).max(left);
    let bottom = (top + f64::from(area.size.height) - pixel).max(top);
    (point.0.clamp(left, right), point.1.clamp(top, bottom))
}

/// How far `point` is from `output`, squared: nothing where it is on it.
fn apart(point: (f64, f64), output: &Output) -> f64 {
    let (x, y) = held(point, output);
    (x - point.0).mul_add(x - point.0, (y - point.1) * (y - point.1))
}

impl Desktop {
    /// The areas of the outputs, the primary's first.
    #[must_use]
    pub fn areas(&self) -> Vec<Rectangle<Logical>> {
        self.outputs
            .iter()
            .map(|shown| area_of(&shown.output))
            .collect()
    }

    /// The outputs' names, the primary's first.
    #[must_use]
    pub fn output_names(&self) -> Vec<String> {
        self.outputs
            .iter()
            .map(|shown| shown.output.name())
            .collect()
    }

    /// The area of the output the pointer is on: where a new window opens.
    pub(super) fn home(&self) -> Rectangle<Logical> {
        self.area_at(self.pointer_position())
    }

    /// The area of the output `point` is on, or else of the one nearest
    /// it; the first of two as near.
    pub(super) fn area_at(&self, point: (f64, f64)) -> Rectangle<Logical> {
        self.output_at(point).map_or_default(area_of)
    }

    /// One refresh of the output `point` is on, or else of the one nearest
    /// it, in microseconds; nought where there is no output, or its mode
    /// names no rate.
    pub(super) fn refresh_period_us_at(&self, point: (f64, f64)) -> i64 {
        self.output_at(point)
            .map(|output| output.state().mode.refresh)
            .filter(|millihertz| *millihertz > 0)
            .map_or(0, |millihertz| 1_000_000_000 / i64::from(millihertz))
    }

    /// The output `point` is on, or else the one nearest it; the first of
    /// two as near.
    fn output_at(&self, point: (f64, f64)) -> Option<&Output> {
        self.outputs
            .iter()
            .min_by(|one, other| apart(point, &one.output).total_cmp(&apart(point, &other.output)))
            .map(|shown| &shown.output)
    }

    /// The scale a new surface is preferred: the output's the pointer is
    /// on, where a new window opens.
    pub(super) fn scale_at_pointer(&self) -> Scale {
        self.output_at(self.pointer_position())
            .map_or(Scale::ONE, |output| output.state().scale)
    }

    /// The scale of the output `window` lies mostly on: the one it shares
    /// the most logical pixels with; of two as much -- none, where it is on
    /// no output -- the one its centre is nearest, as `KWin` takes the
    /// output at a window's centre; the first of two as near.
    fn scale_for(&self, window: Rectangle<Logical>) -> Scale {
        let centre = (
            f64::from(window.location.x) + f64::from(window.size.width) / 2.0,
            f64::from(window.location.y) + f64::from(window.size.height) / 2.0,
        );
        self.outputs
            .iter()
            .map(|shown| {
                let output = &shown.output;
                (
                    shared(window, area_of(output)),
                    apart(centre, output),
                    output,
                )
            })
            // `max_by` keeps the last of equals: walked from the end.
            .rev()
            .max_by(|one, other| one.0.cmp(&other.0).then(other.1.total_cmp(&one.1)))
            .map_or(Scale::ONE, |(_, _, output)| output.state().scale)
    }

    /// Tells each surface shown the outputs it is on now and the scale it
    /// is preferred, where either changed (the module's text). A window
    /// withheld is followed where it would be shown, as it is reckoned seen
    /// there ([`super::ShownAgain::Withheld`]).
    pub(super) fn follow_outputs(&mut self) {
        self.followed += 1;
        for placed in self.placed_withheld_too() {
            let Placed::Surface { root, at, .. } = placed else {
                continue;
            };
            let geometry = self.geometry(&root);
            let origin = Point::<Logical>::new(
                at.x.saturating_sub(geometry.location.x),
                at.y.saturating_sub(geometry.location.y),
            );
            let scale = self.scale_for(Rectangle::new(at, geometry.size));
            for (surface, offset) in surface_tree(&root) {
                let size = self.drawn(&surface).map_or_default(|(_, size)| size);
                self.place_on_outputs(&surface, Rectangle::new(origin.offset(offset), size));
                fractional_scale::set_preferred_scale(&surface, scale);
            }
        }
        self.follow_cursor();
    }

    /// Tells the pointer's own surface, where a client set one, the outputs
    /// it is on and the scale it is preferred: the pointer moves without
    /// anything else moving.
    pub(super) fn follow_cursor(&self) {
        if let Some(surface) = self.pointer.cursor_surface() {
            // The pointer's own surface: on the pixel the pointer is in.
            let (x, y) = self.pointer_position();
            let pixel = Rectangle::new(Point::new(whole(x), whole(y)), Size::new(1, 1));
            self.place_on_outputs(&surface, pixel);
            fractional_scale::set_preferred_scale(&surface, self.scale_for(pixel));
        }
    }

    /// Tells `surface`, drawn at `place`, the outputs it is on: every one
    /// `place` shares a pixel with.
    fn place_on_outputs(&self, surface: &WlSurface, place: Rectangle<Logical>) {
        for shown in &self.outputs {
            if shared(place, area_of(&shown.output)) > 0 {
                shown.output.enter(surface);
            } else {
                shown.output.leave(surface);
            }
        }
    }

    /// `point` held to the outputs: as it is where it is on one, the
    /// nearest pixel of the nearest one otherwise; the origin where there
    /// is none.
    pub(super) fn held_to_outputs(&self, point: (f64, f64)) -> (f64, f64) {
        self.output_at(point)
            .map_or((0.0, 0.0), |output| held(point, output))
    }

    /// Shows the desktop on `outputs` from `now_us` on, the primary first:
    /// a global kept for each output whose identity is the same, its state
    /// changed; one made for each new one; one disabled for each gone, to be
    /// removed [`RETIRED_FOR`] later ([`Desktop::remove_retired_globals`]).
    /// Every window that is on no output now is moved onto the primary one,
    /// the pointer held to the outputs, and the whole desktop drawn anew.
    pub fn set_outputs(&mut self, display: &DisplayHandle, outputs: Vec<Output>, now_us: i64) {
        let mut kept = Vec::new();
        for output in outputs {
            let identity = output.identity();
            match self
                .outputs
                .iter()
                .position(|shown| shown.identity == identity)
            {
                Some(index) => {
                    let shown = self.outputs.remove(index);
                    if shown.output.state() != output.state() {
                        shown.output.change(output.state());
                    }
                    kept.push(shown);
                }
                None => kept.push(Shown {
                    global: output.create_global::<Self>(display),
                    output,
                    identity,
                }),
            }
        }
        for gone in std::mem::replace(&mut self.outputs, kept) {
            // Its surfaces are on it no more.
            gone.output.leave_all();
            display.disable_global(&gone.global);
            self.retired
                .push((gone.global, now_us.saturating_add(RETIRED_FOR)));
        }
        // Each window's layout kept anew, as the display it is on is named
        // now.
        for window in &mut self.windows {
            window.settled = None;
        }
        self.bring_windows_home();
        self.hold_pointer();
        // A maximised, tiled or full-screen window takes its output's new
        // size, the primary's work area its new bar.
        self.management.work = Some(self.work_area());
        self.lay_out_all();
        // A window now on another display than the primary shows on every
        // workspace (`slide`).
        self.keep_other_displays_on_active();
        self.changed = Changed::Places;
    }

    /// Removes the globals of outputs gone whose time to go has come by
    /// `now_us`.
    pub fn remove_retired_globals(&mut self, display: &DisplayHandle, now_us: i64) {
        let (due, waiting) = std::mem::take(&mut self.retired)
            .into_iter()
            .partition(|&(_, at_us)| at_us <= now_us);
        self.retired = waiting;
        for (global, _) in due {
            display.remove_global(&global);
        }
    }

    /// When the next global of an output gone is to be removed, where one
    /// waits to be.
    #[must_use]
    pub fn retired_deadline(&self) -> Option<i64> {
        self.retired.iter().map(|&(_, at_us)| at_us).min()
    }

    /// Moves every placed window whose geometry is on no output onto the
    /// primary one, centred, as a new window is placed; and so the place a
    /// window takes once its client answers a configure, where that is on
    /// no output -- floating again on a monitor unplugged before the
    /// answer.
    fn bring_windows_home(&mut self) {
        let areas = self.areas();
        let primary = areas.first().copied().unwrap_or_default();
        let on_no_output = |at: Point<Logical>, size: Size<Logical>| {
            let place = Rectangle::new(at, Size::new(size.width.max(1), size.height.max(1)));
            !areas.iter().any(|area| area.intersection(place).is_some())
        };
        for index in 0..self.windows.len() {
            let surface = self.windows[index].toplevel.wl_surface().clone();
            let size = self.geometry(&surface).size;
            let window = &mut self.windows[index];
            if let Some((configure, at)) = &mut window.pending {
                let size = configure.size.unwrap_or(size);
                if on_no_output(*at, size) {
                    *at = centred(primary, size);
                }
            }
            if let Some(at) = window.location
                && on_no_output(at, size)
            {
                window.location = Some(centred(primary, size));
            }
        }
    }
}

/// Where a window of `size` goes to be centred on `area`.
pub(super) fn centred(area: Rectangle<Logical>, size: Size<Logical>) -> Point<Logical> {
    Point::new(
        area.location.x + (area.size.width - size.width) / 2,
        area.location.y + (area.size.height - size.height) / 2,
    )
}
