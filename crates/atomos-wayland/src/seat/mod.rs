// SPDX-License-Identifier: Apache-2.0

//! Follows `smithay`: `src/wayland/seat/mod.rs`; rewritten for atomos.
//!
//! `wl_seat`, `wl_keyboard`, `wl_pointer` and its gestures, and `wl_touch`:
//! the person at the screen as clients are told of them -- a seat with a
//! keyboard, a pointer and, where there is one, a touch screen, the surface
//! each one's focus is on, and every key, motion, button, scroll, touchpad
//! gesture and touch delivered to the client whose surface has that focus
//! or was touched.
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
//! - **A touch screen only while one is there** ([`SeatState::set_touch`]):
//!   the capability comes and goes with it, as Mutter's seat updates its
//!   capabilities; `get_touch` is the protocol's `missing_capability` error
//!   only before the seat ever had one. A point goes to the surface it went
//!   down on, to its up ([`SeatState::touch_down`]).
//! - **A touchpad's gestures are the pointer's**
//!   ([`PointerGesturesState`]): a swipe, a pinch or a hold goes to the
//!   client the pointer's focus is on, and ends for it, cancelled, when the
//!   focus leaves, before it is told the pointer left.
//! - **So are its constraints and its relative motion**
//!   ([`PointerConstraintsState`], [`RelativePointerState`]): a lock or a
//!   confinement holds only for the surface with the pointer's focus whose
//!   window has the keyboard's, decided by the seat at every move of either
//!   focus, so that no move of the compositor's leaves one holding; and a
//!   device's motion as it moved goes to the client the pointer is over.
//! - **The selections and a drag are the seat's**
//!   ([`crate::selection`], [`crate::data_device`]): the clipboard and the
//!   primary selection are offered by the same move of the keyboard's
//!   focus that tells the keyboards, before they are told, so that no
//!   compositor can move the focus and forget them; a drag goes to the
//!   surface under the pointer the compositor names
//!   ([`SeatState::drag_to`]).
//! - **Keys resolved once** (`atomos_keys_v1`, [`ResolvedKey`]): a key the
//!   compositor resolved and composed is told to a keyboard's
//!   `atomos_keyboard_v1` immediately before its `wl_keyboard.key`, so that
//!   a client reads keys without a keymap of its own.

mod constraints;
mod gestures;
mod keyboard;
mod pointer;
mod relative;
mod resolved;
mod touch;

use std::sync::{Arc, Mutex};

use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::atomos_keys::server::atomos_keyboard_v1::AtomosKeyboardV1;
use atomos_wayland_protocols::relative_pointer::server::zwp_relative_pointer_v1::ZwpRelativePointerV1;
use atomos_wayland_protocols::wayland::server::wl_keyboard::WlKeyboard;
use atomos_wayland_protocols::wayland::server::wl_pointer::WlPointer;
use atomos_wayland_protocols::wayland::server::wl_seat::{self, WlSeat};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_protocols::wayland::server::wl_touch::WlTouch;
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, Make, New, Resource, Taken,
};
use atomos_wayland_server::{ClientId, Ticket};

use crate::locking::locked;
use crate::quota::{self, Count, Counted, Ending, refuse};
use crate::selection::Selections;
use crate::serial::{Serial, SerialCounter};
use pointer::frame as pointer_frame;

pub(crate) use constraints::Constraint;
pub use constraints::{
    ConstraintData, ConstraintState, Hold, POINTER_CONSTRAINTS_VERSION, PointerConstraintsData,
    PointerConstraintsState,
};
pub use gestures::{
    Gesture, GestureData, GestureUpdate, POINTER_GESTURES_VERSION, PointerGesturesData,
    PointerGesturesState,
};
pub use keyboard::{KeyboardData, KeymapFile, Modifiers, Repeat};
pub use pointer::{AxisFrame, AxisValue, CursorImage, PointerData};
pub use relative::{
    RELATIVE_POINTER_VERSION, RelativeMotion, RelativePointerData, RelativePointerState,
};
pub use resolved::{KEYS_VERSION, KeysData, ResolvedKey, ResolvingData};
pub use touch::TouchData;

/// The version of `wl_seat`, `wl_keyboard`, `wl_pointer` and `wl_touch`
/// served: 10, whose keyboard hears a held key's repeats from the
/// compositor ([`SeatState::key_repeated`]), so that every client repeats
/// at the seat's one rate and stops the moment the key is let go, however
/// busy it is. Version 11's pointer warp is not served: no compositor of
/// atomos moves the pointer for a client.
pub const SEAT_VERSION: u32 = 10;

/// What the compositor is told by the seat.
pub trait SeatHandler {
    /// The client whose surface has the pointer's focus asked for `image` as
    /// the pointer's: its surface, or none. Asked by a client without the
    /// focus, or with a serial of an older entry, it is not told.
    fn cursor_image(&mut self, image: CursorImage);

    /// The client of `surface` let go of the lock it held there, having
    /// said its cursor is at `at` of the surface, in its logical pixels --
    /// a point of the lock's effective region: the pointer is put there,
    /// as the protocol allows (`zwp_locked_pointer_v1`), with no relative
    /// motion told of it.
    fn unlocked_at(&mut self, surface: &WlSurface, at: (f64, f64));
}

/// Where the keyboard's focus is, and what the client there was told.
#[derive(Debug, Default)]
struct KeyboardFocus {
    surface: Option<WlSurface>,
    /// The keys down, as the focused client was told of them.
    pressed: Vec<u32>,
    /// Those of them pressed since the focus came where it is: only they
    /// repeat. A key held as the focus moves repeats for nobody, as a
    /// client that repeats itself stops at its keyboard's `leave` and
    /// starts no repeat for the keys of an `enter`.
    pressed_here: Vec<u32>,
    /// The keys down when the focus was given afresh
    /// ([`SeatState::set_keyboard_focus_afresh`]) or the keys were withheld
    /// ([`SeatState::withhold_key`]): no client hears them again, their
    /// releases neither.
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
    seats: Vec<Counted<WlSeat>>,
    keyboards: Vec<Counted<WlKeyboard>>,
    /// The keyboards' `atomos_keyboard_v1`, one a keyboard at most.
    resolving: Vec<AtomosKeyboardV1>,
    pointers: Vec<Counted<WlPointer>>,
    touches: Vec<Counted<WlTouch>>,
    keymap: Arc<KeymapFile>,
    repeat: Repeat,
    keyboard: KeyboardFocus,
    pointer: PointerFocus,
    /// The swipe, pinch and hold objects, and the gesture under way.
    gestures: gestures::Gestures,
    /// The relative pointers, of every client.
    relative: Vec<Counted<ZwpRelativePointerV1>>,
    /// The seats, keyboards, pointers, gesture objects and relative
    /// pointers each client holds, together, against
    /// [`quota::SEAT_OBJECTS`]: each counted by the ticket it is held with
    /// in its list.
    objects: Count,
    /// A device's motion not yet told: told in the frame of the pointer's
    /// motion of the same event, or in one of its own at its end
    /// ([`SeatState::relative_motion`]).
    relative_pending: Option<RelativeMotion>,
    /// The surface whose lock or confinement holds the pointer now.
    held: Option<WlSurface>,
    /// The effective region a confined motion walks, kept from motion to
    /// motion so that its memory serves them all.
    cells: constraints::Cells,
    /// The touch screen, and its points down.
    touch: touch::Touch,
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
    /// memfd with it. The state is taken apart whole, so that a field a
    /// change adds is let go here or said to hold no instance, never
    /// forgotten: the gesture objects were, each holding the seat, until a
    /// fuzz campaign's loop ran out of descriptors (2026-12-29).
    fn drop(&mut self) {
        let Inner {
            name: _,
            seats,
            keyboards,
            resolving,
            pointers,
            touches,
            keymap: _,
            repeat: _,
            keyboard,
            pointer,
            gestures: gesturing,
            relative,
            objects: _,
            relative_pending: _,
            held,
            cells: _,
            touch,
            selections,
        } = &mut *locked(&self.inner);
        seats.clear();
        keyboards.clear();
        resolving.clear();
        pointers.clear();
        touches.clear();
        relative.clear();
        *held = None;
        *keyboard = KeyboardFocus::default();
        *pointer = PointerFocus::default();
        *gesturing = gestures::Gestures::default();
        *touch = touch::Touch::default();
        selections.clear();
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
            resolving: Vec::new(),
            pointers: Vec::new(),
            touches: Vec::new(),
            keymap: Arc::new(keymap),
            repeat,
            keyboard: KeyboardFocus::default(),
            pointer: PointerFocus::default(),
            gestures: gestures::Gestures::default(),
            relative: Vec::new(),
            objects: Count::new(
                quota::SEAT_OBJECTS,
                "seats, keyboards, pointers and their gesture and relative objects of one client",
            ),
            relative_pending: None,
            held: None,
            cells: constraints::Cells::default(),
            touch: touch::Touch::default(),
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
    /// the seat; the harness's test alone asks for it.
    #[cfg(all(test, feature = "harness"))]
    pub(crate) fn shared(&self) -> std::sync::Weak<Mutex<Inner>> {
        Arc::downgrade(&self.inner)
    }

    /// The surface the keyboard's focus is on.
    #[must_use]
    pub fn keyboard_focus(&self) -> Option<WlSurface> {
        locked(&self.inner).keyboard.surface.clone()
    }

    /// The keymap every keyboard is handed.
    #[must_use]
    pub fn keymap(&self) -> Arc<KeymapFile> {
        Arc::clone(&locked(&self.inner).keymap)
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
    instances: &'a [Counted<R>],
    client: &'a ClientId,
) -> impl Iterator<Item = &'a R> + 'a {
    instances
        .iter()
        .map(|instance| &**instance)
        .filter(move |instance| instance.client().is_some_and(|its| &its.id() == client))
}

/// A ticket of the seat's objects for `client`, where it holds fewer than
/// [`quota::SEAT_OBJECTS`] of them -- seats, keyboards, pointers, their
/// gesture objects and their relative pointers, and touches together --;
/// none, and the seat's count to refuse by, where it holds that many.
fn ticket(seat: &Mutex<Inner>, client: &ClientId) -> Result<Ticket, Count> {
    let inner = locked(seat);
    inner
        .objects
        .take(client)
        .ok_or_else(|| inner.objects.clone())
}

impl<D> GlobalDispatch<WlSeat, SeatData, D> for SeatState
where
    D: GlobalDispatch<WlSeat, SeatData>
        + Dispatch<WlSeat, SeatData>
        + Make<WlSeat, SeatData>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        client: &Client,
        resource: New<WlSeat>,
        global_data: &SeatData,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let ticket = match ticket(&global_data.inner, &client.id()) {
            Ok(ticket) => ticket,
            Err(count) => return refuse(data_init, resource, &count, Ending::NoMemory),
        };
        let (seat, taken) = data_init.init(
            resource,
            SeatData {
                inner: Arc::clone(&global_data.inner),
                serials: Arc::clone(&global_data.serials),
            },
        );
        let mut inner = locked(&global_data.inner);
        seat.capabilities(touch::capabilities(&inner));
        if seat.version() >= wl_seat::EVENT_NAME_SINCE {
            seat.name(inner.name.clone());
        }
        inner.seats.push(Counted::new(seat, ticket));
        taken
    }
}

impl<D> Dispatch<WlSeat, SeatData, D> for SeatState
where
    D: Dispatch<WlSeat, SeatData> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _seat: &WlSeat,
        request: wl_seat::Request,
        _data: &SeatData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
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

impl<D> Make<WlSeat, SeatData, D> for SeatState
where
    D: Dispatch<WlKeyboard, KeyboardData>
        + Dispatch<WlPointer, PointerData>
        + Dispatch<WlTouch, TouchData>
        + 'static,
{
    fn make(
        _state: &mut D,
        client: &Client,
        seat: &WlSeat,
        making: wl_seat::Making,
        data: &SeatData,
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        match making {
            wl_seat::Making::GetKeyboard { id } => {
                let ticket = match ticket(&data.inner, &client.id()) {
                    Ok(ticket) => ticket,
                    Err(count) => return refuse(data_init, id, &count, Ending::NoMemory),
                };
                let (keyboard, taken) = data_init.init(
                    id,
                    KeyboardData {
                        inner: Arc::clone(&data.inner),
                    },
                );
                let mut inner = locked(&data.inner);
                if let Some(ticket) =
                    keyboard::introduced(&keyboard, ticket, &inner, &data.inner, &data.serials)
                {
                    inner.keyboards.push(Counted::new(keyboard, ticket));
                }
                taken
            }
            wl_seat::Making::GetPointer { id } => {
                let ticket = match ticket(&data.inner, &client.id()) {
                    Ok(ticket) => ticket,
                    Err(count) => return refuse(data_init, id, &count, Ending::NoMemory),
                };
                let (pointer, taken) = data_init.init(
                    id,
                    PointerData {
                        inner: Arc::clone(&data.inner),
                    },
                );
                let mut inner = locked(&data.inner);
                pointer::introduce(&pointer, &mut inner, &data.serials);
                inner.pointers.push(Counted::new(pointer, ticket));
                taken
            }
            wl_seat::Making::GetTouch { id } => {
                // A seat that never had a touch screen refuses by the
                // protocol's own error, the client's count not asked.
                let ever = locked(&data.inner).touch.ever;
                let ticket = if ever {
                    match ticket(&data.inner, &client.id()) {
                        Ok(ticket) => Some(ticket),
                        Err(count) => return refuse(data_init, id, &count, Ending::NoMemory),
                    }
                } else {
                    None
                };
                let (touch, taken) = data_init.init(
                    id,
                    TouchData {
                        inner: Arc::clone(&data.inner),
                    },
                );
                let Some(ticket) = ticket else {
                    seat.post_error(
                        wl_seat::Error::MissingCapability,
                        "the seat has never had a touch screen",
                    );
                    return taken;
                };
                locked(&data.inner)
                    .touches
                    .push(Counted::new(touch, ticket));
                taken
            }
        }
    }
}

/// Delegates `wl_seat`, `wl_keyboard`, `wl_pointer`, `wl_touch`,
/// `atomos_keys_v1` and `atomos_keyboard_v1` to [`SeatState`] for the
/// compositor's state type `$state`.
#[macro_export]
macro_rules! delegate_seat {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::atomos_keys::server::atomos_keys_v1::AtomosKeysV1: $crate::seat::KeysData] => $crate::seat::SeatState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::atomos_keys::server::atomos_keys_v1::AtomosKeysV1: $crate::seat::KeysData] => $crate::seat::SeatState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::atomos_keys::server::atomos_keys_v1::AtomosKeysV1: $crate::seat::KeysData] => $crate::seat::SeatState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::atomos_keys::server::atomos_keyboard_v1::AtomosKeyboardV1: $crate::seat::ResolvingData] => $crate::seat::SeatState);
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_seat::WlSeat: $crate::seat::SeatData] => $crate::seat::SeatState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_seat::WlSeat: $crate::seat::SeatData] => $crate::seat::SeatState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::wayland::server::wl_seat::WlSeat: $crate::seat::SeatData] => $crate::seat::SeatState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_keyboard::WlKeyboard: $crate::seat::KeyboardData] => $crate::seat::SeatState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_pointer::WlPointer: $crate::seat::PointerData] => $crate::seat::SeatState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_touch::WlTouch: $crate::seat::TouchData] => $crate::seat::SeatState);
    };
}
