// SPDX-License-Identifier: GPL-3.0-or-later

//! The outputs the desktop spans: each a `wl_output` global and an area of
//! the logical space, laid side by side, the primary first -- Mutter's
//! `MetaLogicalMonitor`s, at scale 1 in this slice.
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

use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
use atomos_wayland::output::{Identity, Output};
use wayland_server::DisplayHandle;
use wayland_server::backend::GlobalId;

use super::Desktop;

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
    let state = output.state();
    Rectangle::new(
        state.location,
        Size::new(state.mode.size.width, state.mode.size.height),
    )
}

/// `point` held to `area`: the nearest whole pixel of it.
fn held(point: (f64, f64), area: Rectangle<Logical>) -> (f64, f64) {
    let (left, top) = (f64::from(area.location.x), f64::from(area.location.y));
    let right = left + f64::from(area.size.width.max(1) - 1);
    let bottom = top + f64::from(area.size.height.max(1) - 1);
    (point.0.clamp(left, right), point.1.clamp(top, bottom))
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
        // Squared: the order is the same.
        let apart = |area: Rectangle<Logical>| {
            let (x, y) = held(point, area);
            (x - point.0).mul_add(x - point.0, (y - point.1) * (y - point.1))
        };
        self.areas()
            .into_iter()
            .min_by(|one, other| apart(*one).total_cmp(&apart(*other)))
            .unwrap_or_default()
    }

    /// `point` held to the outputs: as it is where it is on one, the
    /// nearest pixel of the nearest one otherwise.
    pub(super) fn held_to_outputs(&self, point: (f64, f64)) -> (f64, f64) {
        held(point, self.area_at(point))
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
            display.disable_global::<Self>(gone.global.clone());
            self.retired
                .push((gone.global, now_us.saturating_add(RETIRED_FOR)));
        }
        self.bring_windows_home();
        self.hold_pointer();
        // The layer surfaces take the primary output as it is now.
        self.arrange_layers();
        // A maximised, tiled or full-screen window takes its output's new
        // size, the primary's work area its new bar.
        self.management.work = Some(self.work_area());
        self.lay_out_all();
        self.damaged = true;
    }

    /// Removes the globals of outputs gone whose time to go has come by
    /// `now_us`.
    pub fn remove_retired_globals(&mut self, display: &DisplayHandle, now_us: i64) {
        let (due, waiting) = std::mem::take(&mut self.retired)
            .into_iter()
            .partition(|&(_, at_us)| at_us <= now_us);
        self.retired = waiting;
        for (global, _) in due {
            display.remove_global::<Self>(global);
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
