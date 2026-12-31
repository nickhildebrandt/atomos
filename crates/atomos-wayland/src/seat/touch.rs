// SPDX-License-Identifier: Apache-2.0

//! Follows `smithay`: `src/wayland/seat/touch.rs`; rewritten for atomos.
//!
//! `wl_touch`: the points on a touch screen, each told to the client of the
//! surface it went down on, and to no other, from its down to its up --
//! Mutter's `MetaWaylandTouch`, whose touch points keep the surface they
//! began on however far they move.
//!
//! A point is named by the compositor's own number for it -- libinput's
//! seat slot --, which is the protocol's id: unique among the points down,
//! and free again once its point is up. Each client told of a point in a
//! frame is told the frame's end (`wl_touch.frame`); a client whose points
//! the compositor takes for itself -- a gesture of the desktop's -- is told
//! they were cancelled, and hears none of them again.
//!
//! The seat has the capability only while the compositor says a touch
//! screen is there ([`SeatState::set_touch`]); a client may ask for a
//! touch object once the seat has ever had it, as `wl_seat.get_touch`
//! says, and before that is ended by `missing_capability`. Neither a
//! point's shape nor its orientation is told: libinput gives neither.

use std::sync::{Arc, Mutex};

use atomos_wayland_protocols::wayland::server::wl_seat;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_protocols::wayland::server::wl_touch::{self, WlTouch};
use atomos_wayland_server::{Client, ClientId, DataInit, Dispatch, DisplayHandle, Resource};

use super::{Inner, SeatState, of_client};
use crate::locking::locked;
use crate::selection::Act;
use crate::serial::Serial;

/// A point down on the touch screen: its number, and the surface it went
/// down on.
#[derive(Debug, Clone)]
struct Point {
    id: i32,
    surface: WlSurface,
    /// The surface's client, kept for the point's cancel: a surface
    /// destroyed names its client no more.
    client: ClientId,
}

/// The touch screen as clients are told of it.
#[derive(Debug, Default)]
pub(super) struct Touch {
    /// Whether the seat has a touch screen now.
    pub(super) present: bool,
    /// Whether it ever had one: what makes `get_touch` no error.
    pub(super) ever: bool,
    /// The points down, each with its surface.
    points: Vec<Point>,
    /// The clients told of a point since the last frame's end.
    unframed: Vec<ClientId>,
}

/// What a `wl_touch` instance carries: the seat it is of.
#[derive(Debug)]
pub struct TouchData {
    pub(super) inner: Arc<Mutex<Inner>>,
}

impl Touch {
    /// The point `id`, where it is down.
    fn point(&self, id: i32) -> Option<&Point> {
        self.points.iter().find(|point| point.id == id)
    }

    /// The client of `surface`, alive, marked as told in this frame.
    fn told(&mut self, surface: &WlSurface) -> Option<ClientId> {
        let client = surface.is_alive().then(|| surface.client()).flatten()?.id();
        if !self.unframed.contains(&client) {
            self.unframed.push(client.clone());
        }
        Some(client)
    }
}

impl SeatState {
    /// Says whether a touch screen is there: every seat bound is told the
    /// seat's capabilities anew where that changed.
    pub fn set_touch(&self, present: bool) {
        let mut inner = locked(&self.inner);
        if inner.touch.present == present {
            return;
        }
        inner.touch.present = present;
        inner.touch.ever |= present;
        let capabilities = capabilities(&inner);
        for seat in &inner.seats {
            seat.capabilities(capabilities);
        }
    }

    /// The point `id` went down at `time` on `surface`, at `x`, `y` of it:
    /// told to its client, where it holds a `wl_touch`, as an act of the
    /// person's in it, as a button's press is: a secret offered to it may
    /// be read after it.
    /// Returns the serial, where a client was told; a point already down,
    /// or on a surface gone, is told to none.
    #[must_use = "the serial is what a popup's grab or a move is asked for with"]
    pub fn touch_down(
        &self,
        time: u32,
        id: i32,
        surface: &WlSurface,
        x: f64,
        y: f64,
    ) -> Option<Serial> {
        let mut inner = locked(&self.inner);
        if inner.touch.point(id).is_some() {
            return None;
        }
        let client = inner.touch.told(surface)?;
        inner.touch.points.push(Point {
            id,
            surface: surface.clone(),
            client: client.clone(),
        });
        let serial = self.next_serial();
        let mut told = false;
        for touch in of_client(&inner.touches, &client) {
            touch.down(serial.into(), time, surface, id, x, y);
            told = true;
        }
        if told {
            inner.selections.acted(&client, Act::Touch);
        }
        Some(serial)
    }

    /// The surface the point `id` is down on, where it is down.
    #[must_use]
    pub fn touch_surface(&self, id: i32) -> Option<WlSurface> {
        locked(&self.inner)
            .touch
            .point(id)
            .map(|point| point.surface.clone())
    }

    /// The point `id` moved at `time` to `x`, `y` of the surface it went
    /// down on: told to that surface's client.
    pub fn touch_motion(&self, time: u32, id: i32, x: f64, y: f64) {
        let mut inner = locked(&self.inner);
        let Some(surface) = inner.touch.point(id).map(|point| point.surface.clone()) else {
            return;
        };
        let Some(client) = inner.touch.told(&surface) else {
            return;
        };
        for touch in of_client(&inner.touches, &client) {
            touch.motion(time, id, x, y);
        }
    }

    /// The point `id` went up at `time`: told to the client it was told
    /// to, and its number free again. Returns the serial, where a client
    /// was told.
    #[must_use = "the serial is what a popup's grab is asked for with"]
    pub fn touch_up(&self, time: u32, id: i32) -> Option<Serial> {
        let mut inner = locked(&self.inner);
        let at = inner.touch.points.iter().position(|point| point.id == id)?;
        let point = inner.touch.points.remove(at);
        let client = inner.touch.told(&point.surface)?;
        let serial = self.next_serial();
        for touch in of_client(&inner.touches, &client) {
            touch.up(serial.into(), time, id);
        }
        Some(serial)
    }

    /// The end of a frame of the touch screen: told to every client told of
    /// a point since the last.
    pub fn touch_frame(&self) {
        let mut inner = locked(&self.inner);
        let told = std::mem::take(&mut inner.touch.unframed);
        for client in &told {
            for touch in of_client(&inner.touches, client) {
                touch.frame();
            }
        }
    }

    /// Every point down taken from the clients: each client told of one is
    /// told they were cancelled, and hears nothing more of them. Points put
    /// down afterwards are told again.
    pub fn touch_cancel(&self) {
        let mut inner = locked(&self.inner);
        inner.touch.unframed.clear();
        let mut clients: Vec<ClientId> = Vec::new();
        for point in std::mem::take(&mut inner.touch.points) {
            if !clients.contains(&point.client) {
                clients.push(point.client);
            }
        }
        for client in &clients {
            for touch in of_client(&inner.touches, client) {
                touch.cancel();
            }
        }
    }

    /// Whether any point is down.
    #[must_use]
    pub fn is_touched(&self) -> bool {
        !locked(&self.inner).touch.points.is_empty()
    }
}

/// The capabilities the seat has now: a keyboard and a pointer always, a
/// touch screen while one is there.
pub(super) fn capabilities(inner: &Inner) -> wl_seat::Capability {
    let capabilities = wl_seat::Capability::KEYBOARD | wl_seat::Capability::POINTER;
    if inner.touch.present {
        capabilities | wl_seat::Capability::TOUCH
    } else {
        capabilities
    }
}

impl<D> Dispatch<WlTouch, TouchData, D> for SeatState
where
    D: Dispatch<WlTouch, TouchData> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _touch: &WlTouch,
        _request: wl_touch::Request,
        _data: &TouchData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        // Release, the one request: the destructor forgets the instance.
    }

    fn destroyed(_state: &mut D, _client: ClientId, touch: &WlTouch, data: &TouchData) {
        locked(&data.inner)
            .touches
            .retain(|held| held.id() != touch.id());
    }
}
