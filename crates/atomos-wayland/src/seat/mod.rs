// SPDX-License-Identifier: Apache-2.0
//
// From Smithay (commit c1328901) by Victor Berger, Victoria Brekenfeld and
// the Smithay contributors, under the MIT licence, whose notice is in this
// crate's ATTRIBUTION.md; rewritten for atomos as decision 0112 records.

//! `wl_seat`, `wl_keyboard` and `wl_pointer`: the person at the screen as
//! clients are told of them -- a seat with a keyboard and a pointer, the
//! surface each one's focus is on, and every key, motion, button and
//! scroll delivered to the client whose surface has that focus.
//!
//! This module is the protocol alone. Which surface has the focus, what a
//! key means and which keys the compositor keeps for itself are the
//! compositor's: it tells the seat ([`SeatState::set_keyboard_focus`],
//! [`SeatState::key`], [`SeatState::set_pointer_focus`] and the rest), and
//! the seat tells every keyboard and pointer of the focused client, each
//! event only from the version that defined it.
//!
//! What atomos changed against Smithay's module, and why:
//!
//! - **No xkbcommon here, and no grabs.** Smithay's `KeyboardHandle` holds
//!   the keymap's state and its `PointerHandle` the grabs, both generic over
//!   the compositor's types. Here the compositor reads keys and decides
//!   grabs, as Mutter's `MetaWaylandKeyboard` and its seat do; this module
//!   sends what it is told, so its state is a few typed fields.
//! - **The keymap is one sealed file** ([`KeymapFile`]), handed to every
//!   client: a memfd sealed against growing, shrinking and writing, which
//!   no client can change under another, as `wl_keyboard` version 7 asks.
//! - **Every bound of [`crate::quota`] holds**: a client makes at most
//!   [`quota::SEAT_OBJECTS`] seats, keyboards and pointers, each of which
//!   every event is sent to.
//! - **No touch.** The seat never had the capability, so `get_touch` is the
//!   protocol's `missing_capability` error, and the instance it names is
//!   never made: the error ends the client at once, and wayland-backend
//!   takes an object a request of an ended client names without its data.
//!   No `wl_touch` handler exists, as none could ever be asked.
//! - **The selections and a drag are the seat's**
//!   ([`crate::selection`], [`crate::data_device`]): the clipboard and the
//!   primary selection are offered by the same move of the keyboard's
//!   focus that tells the keyboards, before they are told, so that no
//!   compositor can move the focus and forget them; a drag goes to the
//!   surface under the pointer the compositor names
//!   ([`SeatState::drag_to`]).

mod keyboard;
mod pointer;

use std::sync::{Arc, Mutex};

use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::wayland::server::wl_keyboard::WlKeyboard;
use atomos_wayland_protocols::wayland::server::wl_pointer::WlPointer;
use atomos_wayland_protocols::wayland::server::wl_seat::{self, WlSeat};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use wayland_server::backend::ClientId;
use wayland_server::{Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, New, Resource};

use crate::compositor::exhausted;
use crate::locking::locked;
use crate::quota;
use crate::selection::Selections;
use crate::serial::{Serial, SerialCounter};

pub use keyboard::{KeyboardData, KeymapFile, Modifiers, Repeat};
pub use pointer::{AxisFrame, AxisValue, CursorImage, PointerData};

/// The version of `wl_seat`, `wl_keyboard` and `wl_pointer` served: 9,
/// which adds the direction a scroll's content moves in. Version 10 lets a
/// compositor send key repeats itself, which it leaves to its clients here,
/// as Mutter does.
pub const SEAT_VERSION: u32 = 9;

/// What the compositor is told by the seat.
pub trait SeatHandler {
    /// The client whose surface has the pointer's focus asked for `image` as
    /// the pointer's: its surface, or none. Asked by a client without the
    /// focus, or with a serial of an older entry, it is not told.
    fn cursor_image(&mut self, image: CursorImage);
}

/// Where the keyboard's focus is, and what the client there was told.
#[derive(Debug, Default)]
struct KeyboardFocus {
    surface: Option<WlSurface>,
    /// The keys down, as the focused client was told of them.
    pressed: Vec<u32>,
    /// The keys down when the focus was given afresh
    /// ([`SeatState::set_keyboard_focus_afresh`]): no client hears them
    /// again, their releases neither.
    withheld: Vec<u32>,
    modifiers: Modifiers,
}

/// Where the pointer's focus is, and where on that surface the pointer is.
#[derive(Debug, Default)]
struct PointerFocus {
    surface: Option<WlSurface>,
    x: f64,
    y: f64,
    /// The serial of the last entry its client was told of: what a cursor
    /// is set for.
    entered: Option<Serial>,
}

/// What the seat holds: every instance bound, the keymap, and the foci.
#[derive(Debug)]
pub(crate) struct Inner {
    name: WireString,
    seats: Vec<WlSeat>,
    keyboards: Vec<WlKeyboard>,
    pointers: Vec<WlPointer>,
    keymap: Arc<KeymapFile>,
    repeat: Repeat,
    keyboard: KeyboardFocus,
    pointer: PointerFocus,
    /// The clipboard, the primary selection and a drag.
    pub(crate) selections: Selections,
}

/// The one seat: the state clients are told of.
#[derive(Debug)]
pub struct SeatState {
    inner: Arc<Mutex<Inner>>,
    serials: Arc<SerialCounter>,
}

impl Drop for SeatState {
    /// The seat's instances let go: each holds the shared state it is held
    /// in, a cycle a display dropped with its clients still connected -- no
    /// instance told it was destroyed -- would never free, the keymap's
    /// memfd with it.
    fn drop(&mut self) {
        let mut inner = locked(&self.inner);
        inner.seats.clear();
        inner.keyboards.clear();
        inner.pointers.clear();
        inner.selections.clear();
    }
}

/// What a `wl_seat` instance carries: the seat it is of.
#[derive(Debug, Clone)]
pub struct SeatData {
    inner: Arc<Mutex<Inner>>,
    serials: Arc<SerialCounter>,
}

impl SeatState {
    /// The seat named `name` (`seat0`), with a keyboard of `keymap` that
    /// repeats as `repeat` says and a pointer, its global made on `display`;
    /// its serials come from `serials`, the compositor's one counter.
    #[must_use]
    pub fn new<D>(
        display: &DisplayHandle,
        name: WireString,
        keymap: KeymapFile,
        repeat: Repeat,
        serials: Arc<SerialCounter>,
    ) -> Self
    where
        D: GlobalDispatch<WlSeat, SeatData> + 'static,
    {
        let inner = Arc::new(Mutex::new(Inner {
            name,
            seats: Vec::new(),
            keyboards: Vec::new(),
            pointers: Vec::new(),
            keymap: Arc::new(keymap),
            repeat,
            keyboard: KeyboardFocus::default(),
            pointer: PointerFocus::default(),
            selections: Selections::default(),
        }));
        let _global = display.create_global::<D, WlSeat, SeatData>(
            SEAT_VERSION,
            SeatData {
                inner: Arc::clone(&inner),
                serials: Arc::clone(&serials),
            },
        );
        Self { inner, serials }
    }

    /// The seat's shared state, held weakly: what shows whether it outlived
    /// the seat.
    #[cfg(all(test, feature = "harness"))]
    pub(crate) fn shared(&self) -> std::sync::Weak<Mutex<Inner>> {
        Arc::downgrade(&self.inner)
    }

    /// The surface the keyboard's focus is on.
    #[must_use]
    pub fn keyboard_focus(&self) -> Option<WlSurface> {
        locked(&self.inner).keyboard.surface.clone()
    }

    /// The keymap every keyboard is handed: what an input method's keyboard
    /// grab is handed too, and a virtual keyboard's is held to.
    #[must_use]
    pub fn keymap(&self) -> Arc<KeymapFile> {
        Arc::clone(&locked(&self.inner).keymap)
    }

    /// How keys repeat.
    #[must_use]
    pub fn repeat(&self) -> Repeat {
        locked(&self.inner).repeat
    }

    /// The surface the pointer's focus is on.
    #[must_use]
    pub fn pointer_focus(&self) -> Option<WlSurface> {
        locked(&self.inner).pointer.surface.clone()
    }

    /// Whether `surface` is one of a client that bound a keyboard of this
    /// seat: one that can be told of keys.
    #[must_use]
    pub fn has_keyboard(&self, surface: &WlSurface) -> bool {
        let inner = locked(&self.inner);
        inner
            .keyboards
            .iter()
            .any(|keyboard| keyboard.id().same_client_as(&surface.id()))
    }

    fn next_serial(&self) -> Serial {
        self.serials.next_serial()
    }

    /// The seat's shared state: what its selections and a drag are held in.
    pub(crate) const fn inner(&self) -> &Arc<Mutex<Inner>> {
        &self.inner
    }

    /// The compositor's counter of serials.
    pub(crate) fn serials(&self) -> &SerialCounter {
        &self.serials
    }
}

impl SeatData {
    /// The seat's shared state, which a data device or a primary selection
    /// device of the seat reaches its selections through.
    pub(crate) const fn inner(&self) -> &Arc<Mutex<Inner>> {
        &self.inner
    }

    /// The compositor's counter of serials: the newest serial a request
    /// may name.
    pub(crate) fn serials(&self) -> &SerialCounter {
        &self.serials
    }
}

/// Every instance in `instances` of the client `client`.
fn of_client<'a, R: Resource>(
    instances: &'a [R],
    client: &'a ClientId,
) -> impl Iterator<Item = &'a R> + 'a {
    instances
        .iter()
        .filter(move |instance| instance.client().is_some_and(|its| &its.id() == client))
}

/// Whether `client` holds as many of the seat's objects as it may: seats,
/// keyboards and pointers together.
fn is_full(inner: &Inner, client: &ClientId) -> bool {
    of_client(&inner.seats, client).count()
        + of_client(&inner.keyboards, client).count()
        + of_client(&inner.pointers, client).count()
        >= quota::SEAT_OBJECTS
}

impl<D> GlobalDispatch<WlSeat, SeatData, D> for SeatState
where
    D: GlobalDispatch<WlSeat, SeatData> + Dispatch<WlSeat, SeatData> + 'static,
{
    fn bind(
        _state: &mut D,
        handle: &DisplayHandle,
        client: &Client,
        resource: New<WlSeat>,
        global_data: &SeatData,
        data_init: &mut DataInit<'_, D>,
    ) {
        let seat = data_init.init(
            resource,
            SeatData {
                inner: Arc::clone(&global_data.inner),
                serials: Arc::clone(&global_data.serials),
            },
        );
        let mut inner = locked(&global_data.inner);
        if is_full(&inner, &client.id()) {
            exhausted(
                client,
                handle,
                "a client bound the seat more often than it may",
            );
            return;
        }
        seat.capabilities(wl_seat::Capability::KEYBOARD | wl_seat::Capability::POINTER);
        if seat.version() >= wl_seat::EVENT_NAME_SINCE {
            seat.name(inner.name.clone());
        }
        inner.seats.push(seat);
    }
}

impl<D> Dispatch<WlSeat, SeatData, D> for SeatState
where
    D: Dispatch<WlSeat, SeatData>
        + Dispatch<WlKeyboard, KeyboardData>
        + Dispatch<WlPointer, PointerData>
        + 'static,
{
    fn request(
        _state: &mut D,
        client: &Client,
        seat: &WlSeat,
        request: wl_seat::Request,
        data: &SeatData,
        handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            wl_seat::Request::GetKeyboard { id } => {
                let keyboard = data_init.init(
                    id,
                    KeyboardData {
                        inner: Arc::clone(&data.inner),
                    },
                );
                let mut inner = locked(&data.inner);
                if is_full(&inner, &client.id()) {
                    exhausted(client, handle, "a client made more keyboards than it may");
                    return;
                }
                keyboard::introduce(&keyboard, &inner, &data.serials);
                inner.keyboards.push(keyboard);
            }
            wl_seat::Request::GetPointer { id } => {
                let pointer = data_init.init(
                    id,
                    PointerData {
                        inner: Arc::clone(&data.inner),
                    },
                );
                let mut inner = locked(&data.inner);
                if is_full(&inner, &client.id()) {
                    exhausted(client, handle, "a client made more pointers than it may");
                    return;
                }
                pointer::introduce(&pointer, &mut inner, &data.serials);
                inner.pointers.push(pointer);
            }
            wl_seat::Request::GetTouch { id } => {
                // The error ends the client before `id` is let go, so the
                // instance is never made (wayland-backend's dispatch takes
                // a created object without data from an ended client).
                seat.post_error(
                    wl_seat::Error::MissingCapability,
                    "the seat has never had a touch screen",
                );
                drop(id);
            }
            // The destructor: the instance is forgotten below.
            wl_seat::Request::Release => {}
        }
    }

    fn destroyed(_state: &mut D, _client: ClientId, seat: &WlSeat, data: &SeatData) {
        locked(&data.inner)
            .seats
            .retain(|held| held.id() != seat.id());
    }
}

/// Delegates `wl_seat`, `wl_keyboard` and `wl_pointer` to
/// [`SeatState`] for the compositor's state type `$state`.
#[macro_export]
macro_rules! delegate_seat {
    ($state:ty) => {
<<<<<<< 0f483eae02
        wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_seat::WlSeat: $crate::seat::SeatData] => $crate::seat::SeatState);
        wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_seat::WlSeat: $crate::seat::SeatData] => $crate::seat::SeatState);
        wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_keyboard::WlKeyboard: $crate::seat::KeyboardData] => $crate::seat::SeatState);
        wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_pointer::WlPointer: $crate::seat::PointerData] => $crate::seat::SeatState);
||||||| 9cf6fc58702b
        wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_seat::WlSeat: $crate::seat::SeatData] => $crate::seat::SeatState);
        wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_seat::WlSeat: $crate::seat::SeatData] => $crate::seat::SeatState);
        wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_keyboard::WlKeyboard: $crate::seat::KeyboardData] => $crate::seat::SeatState);
        wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_pointer::WlPointer: $crate::seat::PointerData] => $crate::seat::SeatState);
        wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_touch::WlTouch: ()] => $crate::seat::SeatState);
=======
        $crate::delegate_global_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_seat::WlSeat: $crate::seat::SeatData] => $crate::seat::SeatState);
        $crate::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_seat::WlSeat: $crate::seat::SeatData] => $crate::seat::SeatState);
        $crate::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_keyboard::WlKeyboard: $crate::seat::KeyboardData] => $crate::seat::SeatState);
        $crate::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_pointer::WlPointer: $crate::seat::PointerData] => $crate::seat::SeatState);
        $crate::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_touch::WlTouch: ()] => $crate::seat::SeatState);
>>>>>>> caa90019f4
    };
}
