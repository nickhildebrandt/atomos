// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! pointer-gestures (`zwp_pointer_gestures_v1`, version 3): a touchpad's
//! swipe, pinch and hold, told to the client whose surface has the
//! pointer's focus -- the pinch a browser or an image viewer zooms by, and
//! the hold that stops a kinetic scroll when fingers are put down. Mutter's
//! `meta-wayland-pointer-gesture-{swipe,pinch,hold}.c` and
//! `meta-wayland-pointer-gestures.c`, read on its main branch in December
//! 2026.
//!
//! A client asks the global for a swipe, a pinch or a hold object of one of
//! its `wl_pointer`s, and each object of its client is told every gesture
//! of its kind that begins while the client's surface has the pointer's
//! focus: `begin` with the surface and the number of fingers, `update` with
//! the logical centre's motion -- and a pinch's scale since its begin and
//! its rotation since the last update --, and `end`, cancelled or not. The
//! compositor says what the touchpad did ([`SeatState::gesture_begin`],
//! [`SeatState::gesture_update`], [`SeatState::gesture_end`]); which
//! gestures are its own and never reach a client is the compositor's
//! decision, as gnome-shell's is.
//!
//! What atomos does beyond Mutter, and why:
//!
//! - **A gesture belongs to the objects told of its begin.** Its updates
//!   and its end go to them alone, never to an object made later or to
//!   another client: Mutter sends each update to the client with the
//!   focus at the time, so that a client the focus moved to mid-gesture is
//!   told an update of a gesture that never began for it.
//! - **The focus leaving its client ends the gesture for it, cancelled**,
//!   before the client is told the pointer left -- as Mutter's
//!   `meta_wayland_pointer_client_maybe_cancel_gesture` does -- and the
//!   rest of the gesture reaches no one: a surface gone mid-gesture, or
//!   another client's window mapped under the still pointer, ends it there.
//!   The focus moving to another surface of the same client does not:
//!   Mutter cancels at any change of the focus's surface, so a pinch on a
//!   video whose client lays its subsurface anew under the still pointer
//!   would end mid-zoom, where the gesture's objects are the client's, not
//!   a surface's.
//! - **A begin while a gesture is under way** ends the one under way,
//!   cancelled, first: libinput never begins a second gesture before it
//!   ends the first, and a client is never told two at once.
//! - **Every bound of [`crate::quota`] holds**: a client's gesture objects
//!   count with its seats, keyboards and pointers ([`quota::SEAT_OBJECTS`]),
//!   each of which every event is sent to.
//!
//! The global is public, as `wl_pointer` is: a gesture is told only to the
//! client the pointer is over, so it tells a sandboxed client nothing a
//! pointer's motion does not.

use std::sync::{Arc, Mutex};

use atomos_wayland_protocols::pointer_gestures::server::zwp_pointer_gesture_hold_v1::ZwpPointerGestureHoldV1;
use atomos_wayland_protocols::pointer_gestures::server::zwp_pointer_gesture_pinch_v1::ZwpPointerGesturePinchV1;
use atomos_wayland_protocols::pointer_gestures::server::zwp_pointer_gesture_swipe_v1::ZwpPointerGestureSwipeV1;
use atomos_wayland_protocols::pointer_gestures::server::zwp_pointer_gestures_v1::{
    self, ZwpPointerGesturesV1,
};
use atomos_wayland_server::{
    Client, ClientId, DataInit, Dispatch, DisplayHandle, GlobalDispatch, GlobalId, Make, New,
    ObjectId, Resource, Taken,
};

use super::{Inner, SeatState, ticket};
use crate::locking::locked;
use crate::quota::{Counted, Ending, refuse};
use crate::serial::SerialCounter;

/// The version of `zwp_pointer_gestures_v1` served: 3, which adds the hold
/// gesture, as Mutter serves since 42.
pub const POINTER_GESTURES_VERSION: u32 = 3;

/// A kind of gesture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gesture {
    /// Three or more fingers moved together.
    Swipe,
    /// Two or more fingers moved apart, together or round.
    Pinch,
    /// Fingers put down and held still.
    Hold,
}

/// A step of a gesture under way: how its logical centre moved, in the
/// surface's logical pixels -- right and down positive -- since the last.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum GestureUpdate {
    /// A swipe's step.
    Swipe {
        /// Rightwards.
        dx: f64,
        /// Downwards.
        dy: f64,
    },
    /// A pinch's step.
    Pinch {
        /// Rightwards.
        dx: f64,
        /// Downwards.
        dy: f64,
        /// The fingers' spread against the one at the begin: 1 there, 2
        /// twice as far apart.
        scale: f64,
        /// How far the fingers turned since the last step, in degrees,
        /// clockwise.
        rotation: f64,
    },
}

impl GestureUpdate {
    /// The kind of gesture the step is of.
    #[must_use]
    pub const fn gesture(&self) -> Gesture {
        match self {
            Self::Swipe { .. } => Gesture::Swipe,
            Self::Pinch { .. } => Gesture::Pinch,
        }
    }
}

/// One gesture object a client made.
#[derive(Debug)]
enum Object {
    Swipe(ZwpPointerGestureSwipeV1),
    Pinch(ZwpPointerGesturePinchV1),
    Hold(ZwpPointerGestureHoldV1),
}

impl Object {
    const fn gesture(&self) -> Gesture {
        match self {
            Self::Swipe(_) => Gesture::Swipe,
            Self::Pinch(_) => Gesture::Pinch,
            Self::Hold(_) => Gesture::Hold,
        }
    }

    fn id(&self) -> ObjectId {
        match self {
            Self::Swipe(object) => object.id(),
            Self::Pinch(object) => object.id(),
            Self::Hold(object) => object.id(),
        }
    }
}

/// The gesture objects of the seat, and the gesture under way.
#[derive(Debug, Default)]
pub(super) struct Gestures {
    /// Every object made, of every client, each counted among its client's
    /// seat objects.
    objects: Vec<Counted<Object>>,
    /// The gesture under way, from its begin to its end: the objects told
    /// of its begin, while they are to be told of the rest; none once it
    /// was cancelled for them, or where none was told.
    under_way: Option<UnderWay>,
}

/// A gesture under way.
#[derive(Debug)]
struct UnderWay {
    gesture: Gesture,
    told: Told,
    /// The time of its latest event, which an end the focus leaving makes
    /// is told no earlier than.
    time: u32,
}

/// The objects told of a gesture's begin, each kept by its kind: those of
/// the gesture's kind alone, the others empty, so that a step reaches only
/// objects of its own kind.
#[derive(Debug, Default)]
struct Told {
    swipes: Vec<ZwpPointerGestureSwipeV1>,
    pinches: Vec<ZwpPointerGesturePinchV1>,
    holds: Vec<ZwpPointerGestureHoldV1>,
}

impl Told {
    const fn is_empty(&self) -> bool {
        self.swipes.is_empty() && self.pinches.is_empty() && self.holds.is_empty()
    }
}

impl Gestures {
    /// The gesture under way ended for the objects told of it, `cancelled`
    /// or not, with a serial of `serials`; it reaches them no more.
    fn end_for_told(&mut self, serials: &SerialCounter, time: u32, cancelled: bool) {
        let told = self
            .under_way
            .as_mut()
            .map_or_else(Told::default, |under_way| {
                std::mem::take(&mut under_way.told)
            });
        if told.is_empty() {
            return;
        }
        let serial = u32::from(serials.next_serial());
        let cancelled = i32::from(cancelled);
        for swipe in told.swipes {
            swipe.end(serial, time, cancelled);
        }
        for pinch in told.pinches {
            pinch.end(serial, time, cancelled);
        }
        for hold in told.holds {
            hold.end(serial, time, cancelled);
        }
    }

    /// The pointer's focus leaves the surface it was on at `time`: a
    /// gesture under way ends for its client, cancelled, then -- never
    /// before the gesture's latest event, so a focus the compositor moves
    /// with no input's time (0: a drag begun, a window gone) ends it at
    /// that event's. Mutter tells such an end at its clock's now
    /// (`meta_wayland_pointer_gesture_swipe_cancel`).
    pub(super) fn focus_left(&mut self, serials: &SerialCounter, time: u32) {
        let latest = self
            .under_way
            .as_ref()
            .map_or(0, |under_way| under_way.time);
        self.end_for_told(serials, time.max(latest), true);
    }
}

impl SeatState {
    /// The surface with the pointer's focus went: a gesture under way ends
    /// for its client, cancelled, at once -- at `time`, never before its
    /// latest event -- rather than at the next pick of a surface, which may
    /// find none (Mutter: `focus_surface_destroyed` lets the focus go).
    pub fn gesture_focus_gone(&self, time: u32) {
        locked(&self.inner).gestures.focus_left(&self.serials, time);
    }

    /// A gesture of the kind `gesture` began at `time`, in milliseconds,
    /// with `fingers` on the touchpad: told to every object of its kind of
    /// the client whose surface has the pointer's focus. Where none has it,
    /// the gesture reaches no one, to its end.
    pub fn gesture_begin(&self, gesture: Gesture, time: u32, fingers: u32) {
        let mut inner = locked(&self.inner);
        inner.gestures.end_for_told(&self.serials, time, true);
        let surface = inner.pointer.surface.clone().filter(Resource::is_alive);
        let mut told = Told::default();
        if let Some(surface) = &surface {
            let theirs = inner.gestures.objects.iter().filter(|object| {
                object.gesture() == gesture && object.id().same_client_as(&surface.id())
            });
            for object in theirs {
                match &**object {
                    Object::Swipe(swipe) => told.swipes.push(swipe.clone()),
                    Object::Pinch(pinch) => told.pinches.push(pinch.clone()),
                    Object::Hold(hold) => told.holds.push(hold.clone()),
                }
            }
        }
        if let (Some(surface), false) = (&surface, told.is_empty()) {
            let serial = u32::from(self.next_serial());
            for swipe in &told.swipes {
                swipe.begin(serial, time, surface, fingers);
            }
            for pinch in &told.pinches {
                pinch.begin(serial, time, surface, fingers);
            }
            for hold in &told.holds {
                hold.begin(serial, time, surface, fingers);
            }
        }
        inner.gestures.under_way = Some(UnderWay {
            gesture,
            told,
            time,
        });
    }

    /// A step of the gesture under way at `time`: told to the objects told
    /// of its begin. A step of another kind than the gesture under way is
    /// no step of it, and is told to no one.
    pub fn gesture_update(&self, time: u32, update: GestureUpdate) {
        let mut inner = locked(&self.inner);
        let Some(under_way) = &mut inner.gestures.under_way else {
            return;
        };
        if under_way.gesture != update.gesture() {
            return;
        }
        under_way.time = time;
        match update {
            GestureUpdate::Swipe { dx, dy } => {
                for swipe in &under_way.told.swipes {
                    swipe.update(time, dx, dy);
                }
            }
            GestureUpdate::Pinch {
                dx,
                dy,
                scale,
                rotation,
            } => {
                for pinch in &under_way.told.pinches {
                    pinch.update(time, dx, dy, scale, rotation);
                }
            }
        }
    }

    /// The gesture under way ended at `time`, `cancelled` where the
    /// touchpad said so: told to the objects told of its begin.
    pub fn gesture_end(&self, time: u32, cancelled: bool) {
        let mut inner = locked(&self.inner);
        inner.gestures.end_for_told(&self.serials, time, cancelled);
        inner.gestures.under_way = None;
    }
}

/// The `zwp_pointer_gestures_v1` global.
#[derive(Debug)]
pub struct PointerGesturesState {
    global: GlobalId,
}

impl PointerGesturesState {
    /// The global of the seat `seat`, made on `display`.
    #[must_use]
    pub fn new<D>(display: &DisplayHandle, seat: &SeatState) -> Self
    where
        D: GlobalDispatch<ZwpPointerGesturesV1, PointerGesturesData> + 'static,
    {
        Self {
            global: display.create_global::<D, ZwpPointerGesturesV1, PointerGesturesData>(
                POINTER_GESTURES_VERSION,
                PointerGesturesData {
                    seat: Arc::clone(&seat.inner),
                },
            ),
        }
    }

    /// The global.
    #[must_use]
    pub fn global(&self) -> GlobalId {
        self.global.clone()
    }
}

/// What the global and each `zwp_pointer_gestures_v1` instance carry: the
/// seat whose pointers' gestures it makes objects for. There is one seat,
/// so every `wl_pointer` a client names is of it, and the request's
/// pointer names nothing more.
#[derive(Debug)]
pub struct PointerGesturesData {
    seat: Arc<Mutex<Inner>>,
}

/// What a swipe, pinch or hold object carries: its seat, as a
/// `wl_pointer`'s data does.
#[derive(Debug)]
pub struct GestureData {
    seat: Arc<Mutex<Inner>>,
}

impl<D> GlobalDispatch<ZwpPointerGesturesV1, PointerGesturesData, D> for PointerGesturesState
where
    D: GlobalDispatch<ZwpPointerGesturesV1, PointerGesturesData>
        + Dispatch<ZwpPointerGesturesV1, PointerGesturesData>
        + Make<ZwpPointerGesturesV1, PointerGesturesData>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<ZwpPointerGesturesV1>,
        global_data: &PointerGesturesData,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        data_init
            .init(
                resource,
                PointerGesturesData {
                    seat: Arc::clone(&global_data.seat),
                },
            )
            .1
    }
}

impl<D> Dispatch<ZwpPointerGesturesV1, PointerGesturesData, D> for PointerGesturesState
where
    D: Dispatch<ZwpPointerGesturesV1, PointerGesturesData> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _gestures: &ZwpPointerGesturesV1,
        request: zwp_pointer_gestures_v1::Request,
        _data: &PointerGesturesData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            // The destructor: the objects it made live on.
            zwp_pointer_gestures_v1::Request::Release => {}
        }
    }
}

impl<D> Make<ZwpPointerGesturesV1, PointerGesturesData, D> for PointerGesturesState
where
    D: Dispatch<ZwpPointerGestureSwipeV1, GestureData>
        + Dispatch<ZwpPointerGesturePinchV1, GestureData>
        + Dispatch<ZwpPointerGestureHoldV1, GestureData>
        + 'static,
{
    fn make(
        _state: &mut D,
        client: &Client,
        _gestures: &ZwpPointerGesturesV1,
        making: zwp_pointer_gestures_v1::Making,
        data: &PointerGesturesData,
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let ticket = match ticket(&data.seat, &client.id()) {
            Ok(ticket) => ticket,
            Err(count) => {
                return match making {
                    zwp_pointer_gestures_v1::Making::GetSwipeGesture { id, .. } => {
                        refuse(data_init, id, &count, Ending::NoMemory)
                    }
                    zwp_pointer_gestures_v1::Making::GetPinchGesture { id, .. } => {
                        refuse(data_init, id, &count, Ending::NoMemory)
                    }
                    zwp_pointer_gestures_v1::Making::GetHoldGesture { id, .. } => {
                        refuse(data_init, id, &count, Ending::NoMemory)
                    }
                };
            }
        };
        let made = || GestureData {
            seat: Arc::clone(&data.seat),
        };
        let (object, taken) = match making {
            zwp_pointer_gestures_v1::Making::GetSwipeGesture { id, .. } => {
                let (swipe, taken) = data_init.init(id, made());
                (Object::Swipe(swipe), taken)
            }
            zwp_pointer_gestures_v1::Making::GetPinchGesture { id, .. } => {
                let (pinch, taken) = data_init.init(id, made());
                (Object::Pinch(pinch), taken)
            }
            zwp_pointer_gestures_v1::Making::GetHoldGesture { id, .. } => {
                let (hold, taken) = data_init.init(id, made());
                (Object::Hold(hold), taken)
            }
        };
        locked(&data.seat)
            .gestures
            .objects
            .push(Counted::new(object, ticket));
        taken
    }
}

/// The object of `id` forgotten by the seat of `data`, and by the gesture
/// under way.
fn forget(data: &GestureData, id: &ObjectId) {
    let mut inner = locked(&data.seat);
    inner.gestures.objects.retain(|held| held.id() != *id);
    if let Some(under_way) = &mut inner.gestures.under_way {
        let told = &mut under_way.told;
        told.swipes.retain(|held| held.id() != *id);
        told.pinches.retain(|held| held.id() != *id);
        told.holds.retain(|held| held.id() != *id);
    }
}

/// The swipe's, the pinch's and the hold's dispatch, one for the three:
/// each has its destructor alone, and is forgotten once destroyed.
impl<D, R> Dispatch<R, GestureData, D> for PointerGesturesState
where
    R: Resource + 'static,
    D: Dispatch<R, GestureData> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _object: &R,
        _request: R::Request,
        _data: &GestureData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        // Destroy, the one request: the destructor forgets the object.
    }

    fn destroyed(_state: &mut D, _client: ClientId, object: &R, data: &GestureData) {
        forget(data, &object.id());
    }
}

/// Delegates pointer-gestures' interfaces to [`PointerGesturesState`] for
/// the compositor's state type `$state`.
#[macro_export]
macro_rules! delegate_pointer_gestures {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::pointer_gestures::server::zwp_pointer_gestures_v1::ZwpPointerGesturesV1: $crate::seat::PointerGesturesData] => $crate::seat::PointerGesturesState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::pointer_gestures::server::zwp_pointer_gestures_v1::ZwpPointerGesturesV1: $crate::seat::PointerGesturesData] => $crate::seat::PointerGesturesState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::pointer_gestures::server::zwp_pointer_gestures_v1::ZwpPointerGesturesV1: $crate::seat::PointerGesturesData] => $crate::seat::PointerGesturesState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::pointer_gestures::server::zwp_pointer_gesture_swipe_v1::ZwpPointerGestureSwipeV1: $crate::seat::GestureData] => $crate::seat::PointerGesturesState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::pointer_gestures::server::zwp_pointer_gesture_pinch_v1::ZwpPointerGesturePinchV1: $crate::seat::GestureData] => $crate::seat::PointerGesturesState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::pointer_gestures::server::zwp_pointer_gesture_hold_v1::ZwpPointerGestureHoldV1: $crate::seat::GestureData] => $crate::seat::PointerGesturesState);
    };
}
