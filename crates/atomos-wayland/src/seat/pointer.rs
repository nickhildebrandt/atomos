// SPDX-License-Identifier: Apache-2.0

//! Follows `smithay`: `src/wayland/seat/pointer.rs`; rewritten for atomos.
//!
//! `wl_pointer`: the surface the pointer is over, where on it, its buttons
//! and its scrolling, sent to the client of that surface -- a gesture under
//! way ended for it as the focus leaves it ([`super::gestures`]) --; and the
//! image a client asks the pointer to show over its surfaces.

use std::sync::{Arc, Mutex};

use atomos_wayland_protocols::wayland::server::wl_pointer::{
    self, Axis, AxisRelativeDirection, AxisSource, ButtonState, WlPointer,
};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::ClientId;
use atomos_wayland_server::{Client, DataInit, Dispatch, DisplayHandle, Resource};

use super::{Inner, SeatHandler, SeatState, constraints, of_client};
use crate::compositor::{Role, give_role};
use crate::geometry::{Logical, Point};
use crate::locking::locked;
use crate::selection::Act;
use crate::serial::{Serial, SerialCounter};

/// What a client asked the pointer to show over its surfaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CursorImage {
    /// Nothing: the pointer is hidden.
    Hidden,
    /// A surface of the client's, its hotspot at this point of it.
    Surface {
        /// The surface, whose role is the cursor's.
        surface: WlSurface,
        /// Where the pointer's point is, from the surface's corner.
        hotspot: Point<Logical>,
    },
}

/// One axis of a scroll.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct AxisValue {
    /// How far, in the surface's logical pixels; positive down and right.
    pub value: f64,
    /// How far in wheel clicks, 120 to a click; nought where the source
    /// has no clicks.
    pub value120: i32,
    /// Whether the scroll stopped: a finger lifted from a touchpad.
    pub stop: bool,
    /// Whether the content moves against the fingers: natural scrolling.
    pub inverted: bool,
}

impl AxisValue {
    /// Whether the axis says anything.
    fn is_said(&self) -> bool {
        self.value != 0.0 || self.value120 != 0 || self.stop
    }
}

/// One frame of scrolling: its source, and each axis.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct AxisFrame {
    /// What scrolled: a wheel, fingers, or a continuous source.
    pub source: Option<AxisSource>,
    /// Up and down.
    pub vertical: AxisValue,
    /// Left and right.
    pub horizontal: AxisValue,
}

/// What a `wl_pointer` instance carries: the seat it is of.
#[derive(Debug)]
pub struct PointerData {
    pub(super) inner: Arc<Mutex<Inner>>,
}

/// A new pointer, whose client has the focus, told it entered.
pub(super) fn introduce(pointer: &WlPointer, inner: &mut Inner, serials: &SerialCounter) {
    if let Some(surface) = &inner.pointer.surface
        && surface.id().same_client_as(&pointer.id())
    {
        let serial = serials.next_serial();
        enter(pointer, surface, (inner.pointer.x, inner.pointer.y), serial);
        // The cursor is set for this entry from now on, as Mutter keeps one
        // serial of the focus.
        inner.pointer.entered = Some(serial);
    }
}

/// `pointer` told it entered `surface` at `at`.
fn enter(pointer: &WlPointer, surface: &WlSurface, at: (f64, f64), serial: Serial) {
    pointer.enter(serial.into(), surface, at.0, at.1);
    frame(pointer);
}

/// The end of a group of events, from version 5.
pub(super) fn frame(pointer: &WlPointer) {
    if pointer.version() >= wl_pointer::EVENT_FRAME_SINCE {
        pointer.frame();
    }
}

/// One axis of a scroll told to `pointer`, each event from the version
/// that defined it, in Mutter's order: the wheel's clicks as
/// `axis_value120` from version 8, as whole clicks in `axis_discrete`
/// before it; then the distance, after its relative direction from
/// version 9; then the stop.
fn scroll(pointer: &WlPointer, time: u32, axis: Axis, value: &AxisValue) {
    let version = pointer.version();
    if !value.is_said() {
        return;
    }
    if value.value120 != 0 {
        if version >= wl_pointer::EVENT_AXIS_VALUE120_SINCE {
            pointer.axis_value120(axis, value.value120);
        } else if version >= wl_pointer::EVENT_AXIS_DISCRETE_SINCE && value.value120 % 120 == 0 {
            // A high-resolution wheel's part of a click has no whole click
            // to tell an older client; the continuous value still goes.
            pointer.axis_discrete(axis, value.value120 / 120);
        }
    }
    if value.value != 0.0 {
        if version >= wl_pointer::EVENT_AXIS_RELATIVE_DIRECTION_SINCE {
            pointer.axis_relative_direction(
                axis,
                if value.inverted {
                    AxisRelativeDirection::Inverted
                } else {
                    AxisRelativeDirection::Identical
                },
            );
        }
        pointer.axis(time, axis, value.value);
    }
    if value.stop && version >= wl_pointer::EVENT_AXIS_STOP_SINCE {
        pointer.axis_stop(time, axis);
    }
}

impl SeatState {
    /// Moves the pointer's focus to a surface, at a point of it, or to
    /// none: the client that had it told it left, the client that has it
    /// told it entered. Where the focus stays on its surface, the pointer
    /// moves there instead ([`SeatState::pointer_motion`]).
    pub fn set_pointer_focus(&self, focus: Option<(&WlSurface, f64, f64)>, time: u32) {
        let mut inner = locked(&self.inner);
        if let (Some(old), Some((surface, x, y))) = (&inner.pointer.surface, focus)
            && old == surface
        {
            drop(inner);
            self.pointer_motion(time, x, y);
            return;
        }
        // A gesture under way ends for the client the focus leaves,
        // cancelled, before it is told the pointer left. Its objects are the
        // client's, not a surface's: the focus moving to another surface of
        // the same client -- a subsurface laid anew under a pointer standing
        // still -- leaves the gesture to go on.
        let same_client = match (&inner.pointer.surface, focus) {
            (Some(old), Some((surface, ..))) => old.id().same_client_as(&surface.id()),
            _ => false,
        };
        if !same_client {
            inner.gestures.focus_left(&self.serials, time);
        }
        if let Some(old) = inner.pointer.surface.take()
            && old.is_alive()
            && let Some(client) = old.client()
        {
            let serial = self.next_serial();
            for pointer in of_client(&inner.pointers, &client.id()) {
                pointer.leave(serial.into(), &old);
                frame(pointer);
            }
        }
        if let Some((surface, x, y)) = focus {
            let serial = self.next_serial();
            inner.pointer = super::PointerFocus {
                surface: Some(surface.clone()),
                x,
                y,
                entered: Some(serial),
            };
            let surface_id = surface.id();
            for pointer in inner
                .pointers
                .iter()
                .filter(|pointer| pointer.id().same_client_as(&surface_id))
            {
                enter(pointer, surface, (x, y), serial);
            }
        }
        // A constraint ends with its surface's focus, and the surface's
        // own may hold now that it has it.
        constraints::reconsider(&mut inner);
    }

    /// The pointer moved to `x`, `y` of the focused surface at `time`, in
    /// milliseconds, a device's motion begun with it told in its frame
    /// ([`SeatState::relative_motion`]). While a lock holds the pointer, the
    /// pointer moves not at all, and nobody is told: its place on its
    /// surface changes only as the surface moves, which is kept
    /// (`super::constraints`).
    pub fn pointer_motion(&self, time: u32, x: f64, y: f64) {
        let mut inner = locked(&self.inner);
        inner.pointer.x = x;
        inner.pointer.y = y;
        if !constraints::locks(&inner)
            && let Some(client) = pointer_client(&inner)
        {
            for pointer in of_client(&inner.pointers, &client) {
                pointer.motion(time, x, y);
            }
            if let Some(motion) = inner.relative_pending.take() {
                super::relative::tell(&inner, &client, motion);
            }
            for pointer in of_client(&inner.pointers, &client) {
                frame(pointer);
            }
        }
        // Moved into its region, the constraint of the surface may hold;
        // moved out of a region applied since, a confinement ends.
        constraints::reconsider(&mut inner);
    }

    /// The button `button` -- the kernel's code, `BTN_LEFT` and the rest --
    /// pressed or released at `time`. Returns its serial, where a client was
    /// told. A press told on a pointer of the client's is an act of the
    /// person's in it, which a selection marked sensitive is served after
    /// ([`crate::selection`]).
    #[must_use = "the serial is what a popup's grab and a move are asked for with"]
    pub fn pointer_button(&self, time: u32, button: u32, pressed: bool) -> Option<Serial> {
        let mut inner = locked(&self.inner);
        let client = pointer_client(&inner)?;
        let serial = self.next_serial();
        let state = if pressed {
            ButtonState::Pressed
        } else {
            ButtonState::Released
        };
        let mut told = false;
        for pointer in of_client(&inner.pointers, &client) {
            pointer.button(serial.into(), time, button, state);
            frame(pointer);
            told = true;
        }
        if pressed && told {
            inner.selections.acted(&client, Act::Button);
        }
        Some(serial)
    }

    /// A frame of scrolling at `time`, told to the client with the focus.
    /// Returns that client, where a frame that says something was told it
    /// through a `wl_pointer` of its own: a client with none is told
    /// nothing.
    #[must_use = "the client told is the one a compositor may ask whether it answers"]
    pub fn pointer_axis(&self, time: u32, axes: &AxisFrame) -> Option<ClientId> {
        let inner = locked(&self.inner);
        let client = pointer_client(&inner)?;
        if !axes.vertical.is_said() && !axes.horizontal.is_said() {
            return None;
        }
        let mut told = false;
        for pointer in of_client(&inner.pointers, &client) {
            if let Some(source) = axes.source
                && pointer.version() >= wl_pointer::EVENT_AXIS_SOURCE_SINCE
            {
                pointer.axis_source(source);
            }
            scroll(pointer, time, Axis::VerticalScroll, &axes.vertical);
            scroll(pointer, time, Axis::HorizontalScroll, &axes.horizontal);
            frame(pointer);
            told = true;
        }
        told.then_some(client)
    }
}

/// The client of the surface with the pointer's focus, where it is alive.
pub(super) fn pointer_client(inner: &Inner) -> Option<ClientId> {
    inner
        .pointer
        .surface
        .as_ref()
        .filter(|surface| surface.is_alive())
        .and_then(Resource::client)
        .map(|client| client.id())
}

impl<D> Dispatch<WlPointer, PointerData, D> for SeatState
where
    D: Dispatch<WlPointer, PointerData> + SeatHandler + 'static,
{
    fn request(
        state: &mut D,
        client: &Client,
        pointer: &WlPointer,
        request: wl_pointer::Request,
        data: &PointerData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        let wl_pointer::Request::SetCursor {
            serial,
            surface,
            hotspot_x,
            hotspot_y,
        } = request
        else {
            // Release, the destructor: the instance is forgotten below.
            return;
        };
        if let Some(surface) = &surface
            && give_role(surface, Role::Cursor).is_err()
        {
            pointer.post_error(
                wl_pointer::Error::Role,
                "the cursor's surface already has another role",
            );
            return;
        }
        // Only the client the pointer is over, for its latest entry: an
        // older serial is the protocol's to ignore.
        let inner = locked(&data.inner);
        let focused = pointer_client(&inner).is_some_and(|id| id == client.id());
        let current = inner
            .pointer
            .entered
            .is_some_and(|entered| Serial::from(serial).is_no_older_than(entered));
        drop(inner);
        if !focused || !current {
            return;
        }
        let image = match surface {
            None => CursorImage::Hidden,
            Some(surface) => CursorImage::Surface {
                surface,
                hotspot: Point::new(hotspot_x, hotspot_y),
            },
        };
        state.cursor_image(image);
    }

    fn destroyed(_state: &mut D, _client: ClientId, pointer: &WlPointer, data: &PointerData) {
        locked(&data.inner)
            .pointers
            .retain(|held| held.id() != pointer.id());
    }
}

#[cfg(test)]
mod tests {
    use super::AxisValue;

    #[test]
    fn an_axis_says_something_when_it_moved_clicked_or_stopped() {
        assert!(!AxisValue::default().is_said());
        assert!(
            AxisValue {
                value: 1.5,
                ..AxisValue::default()
            }
            .is_said()
        );
        assert!(
            AxisValue {
                value120: 60,
                ..AxisValue::default()
            }
            .is_said()
        );
        assert!(
            AxisValue {
                stop: true,
                ..AxisValue::default()
            }
            .is_said()
        );
    }
}
