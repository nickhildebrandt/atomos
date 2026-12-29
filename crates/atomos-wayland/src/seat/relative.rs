// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! relative-pointer (`zwp_relative_pointer_manager_v1`, version 1): the
//! motion of a pointing device as the device moved, told to the client
//! whose surface has the pointer's focus -- what a game turns its view by
//! and a browser's Pointer Lock API tells a page as `movementX`, above all
//! while a lock keeps the pointer still ([`super::constraints`]). Written
//! for atomos from the protocol's specification; Mutter's
//! `meta-wayland-relative-pointer.c` tells the same, read on its main
//! branch in December 2026.
//!
//! A client asks the global for a relative pointer of one of its
//! `wl_pointer`s, and each relative pointer of the client whose surface has
//! the pointer's focus is told every motion of a device that moves by
//! itself -- a mouse, a touchpad, a trackball -- as the compositor read it
//! ([`SeatState::relative_motion`]): when, to the microsecond, the motion
//! the pointer makes of it, accelerated, and the device's own,
//! unaccelerated, as libinput reads it. A device that places the pointer
//! -- a tablet, a virtual machine's pointer -- makes no relative motion. A
//! relative motion belongs to the frame of the device's event it is of:
//! told after the pointer's motion of the same event and before its
//! `wl_pointer.frame`, as Mutter's `meta_wayland_pointer_send_motion` tells
//! it, or, where the pointer does not move -- a lock holds it --, followed
//! by a frame of its own to the client's pointers of version 5 or later.
//!
//! The global is public, as `wl_pointer` is: a motion is told only to the
//! client the pointer is over, so it tells a sandboxed client nothing a
//! pointer's motion does not, and the device's own motion tells no more
//! than where the pointer went. Every bound of [`crate::quota`] holds: a
//! client's relative pointers count with its seats, keyboards, pointers and
//! gesture objects ([`crate::quota::SEAT_OBJECTS`]).

use std::sync::{Arc, Mutex};

use atomos_wayland_protocols::relative_pointer::server::zwp_relative_pointer_manager_v1::{
    self, ZwpRelativePointerManagerV1,
};
use atomos_wayland_protocols::relative_pointer::server::zwp_relative_pointer_v1::ZwpRelativePointerV1;
use atomos_wayland_server::{
    Client, ClientId, DataInit, Dispatch, DisplayHandle, GlobalDispatch, GlobalId, Make, New,
    Resource, Taken,
};

use super::{Inner, SeatState, is_full, of_client, pointer_frame};
use crate::compositor::exhausted;
use crate::locking::locked;

/// The version of `zwp_relative_pointer_manager_v1` served: 1, the only
/// one.
pub const RELATIVE_POINTER_VERSION: u32 = 1;

/// One motion of a pointing device that moves by itself.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct RelativeMotion {
    /// When, in microseconds of `CLOCK_MONOTONIC`, as libinput counts it.
    pub time_us: u64,
    /// The pointer's motion of it, accelerated, rightwards, in logical
    /// pixels.
    pub dx: f64,
    /// The same downwards.
    pub dy: f64,
    /// The device's own motion, unaccelerated, rightwards, in libinput's
    /// units: a mouse's counts as on one of 1000 dots per inch.
    pub dx_unaccelerated: f64,
    /// The same downwards.
    pub dy_unaccelerated: f64,
}

/// `time_us` as the event carries it: its high and its low 32 bits.
const fn halves(time_us: u64) -> (u32, u32) {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the halves of a 64-bit number, each 32 bits by construction"
    )]
    let halves = ((time_us >> 32) as u32, time_us as u32);
    halves
}

impl SeatState {
    /// A device's `motion` begun: told to every relative pointer of the
    /// client whose surface has the pointer's focus, in the frame of the
    /// pointer's motion it makes -- after `wl_pointer.motion`, before
    /// `wl_pointer.frame`, as Mutter tells it -- or, where the pointer does
    /// not move by it, in a frame of its own at
    /// [`SeatState::relative_motion_end`]. The compositor ends every motion
    /// it begins, once it moved the pointer by it, or not.
    pub fn relative_motion(&self, motion: RelativeMotion) {
        locked(&self.inner).relative_pending = Some(motion);
    }

    /// The device's motion [`SeatState::relative_motion`] began, ended:
    /// where no motion of the pointer told it -- a lock holds the pointer,
    /// the pointer stood at an output's edge, it entered another surface
    /// --, told now, then a frame; to nobody where no client has the
    /// pointer's focus.
    pub fn relative_motion_end(&self) {
        let mut inner = locked(&self.inner);
        let Some(motion) = inner.relative_pending.take() else {
            return;
        };
        let Some(client) = super::pointer::pointer_client(&inner) else {
            return;
        };
        if tell(&inner, &client, motion) {
            for pointer in of_client(&inner.pointers, &client) {
                pointer_frame(pointer);
            }
        }
    }
}

/// `motion` told to every relative pointer of `client`; whether it had
/// one.
pub(super) fn tell(inner: &Inner, client: &ClientId, motion: RelativeMotion) -> bool {
    let (high, low) = halves(motion.time_us);
    let mut told = false;
    for relative in of_client(&inner.relative, client) {
        relative.relative_motion(
            high,
            low,
            motion.dx,
            motion.dy,
            motion.dx_unaccelerated,
            motion.dy_unaccelerated,
        );
        told = true;
    }
    told
}

/// The `zwp_relative_pointer_manager_v1` global.
#[derive(Debug)]
pub struct RelativePointerState {
    global: GlobalId,
}

impl RelativePointerState {
    /// The global of the seat `seat`, made on `display`.
    #[must_use]
    pub fn new<D>(display: &DisplayHandle, seat: &SeatState) -> Self
    where
        D: GlobalDispatch<ZwpRelativePointerManagerV1, RelativePointerData> + 'static,
    {
        Self {
            global: display.create_global::<D, ZwpRelativePointerManagerV1, RelativePointerData>(
                RELATIVE_POINTER_VERSION,
                RelativePointerData {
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

/// What the global, each manager and each relative pointer carry: the seat
/// whose pointer's motion they tell. There is one seat, so every
/// `wl_pointer` a request names is of it, and the pointer names nothing
/// more.
#[derive(Debug)]
pub struct RelativePointerData {
    seat: Arc<Mutex<Inner>>,
}

impl<D> GlobalDispatch<ZwpRelativePointerManagerV1, RelativePointerData, D> for RelativePointerState
where
    D: GlobalDispatch<ZwpRelativePointerManagerV1, RelativePointerData>
        + Dispatch<ZwpRelativePointerManagerV1, RelativePointerData>
        + Make<ZwpRelativePointerManagerV1, RelativePointerData>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<ZwpRelativePointerManagerV1>,
        global_data: &RelativePointerData,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        data_init
            .init(
                resource,
                RelativePointerData {
                    seat: Arc::clone(&global_data.seat),
                },
            )
            .1
    }
}

impl<D> Dispatch<ZwpRelativePointerManagerV1, RelativePointerData, D> for RelativePointerState
where
    D: Dispatch<ZwpRelativePointerManagerV1, RelativePointerData> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _manager: &ZwpRelativePointerManagerV1,
        request: zwp_relative_pointer_manager_v1::Request,
        _data: &RelativePointerData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            // The destructor: the relative pointers it made live on.
            zwp_relative_pointer_manager_v1::Request::Destroy => {}
        }
    }
}

impl<D> Make<ZwpRelativePointerManagerV1, RelativePointerData, D> for RelativePointerState
where
    D: Dispatch<ZwpRelativePointerV1, RelativePointerData> + 'static,
{
    fn make(
        _state: &mut D,
        client: &Client,
        _manager: &ZwpRelativePointerManagerV1,
        making: zwp_relative_pointer_manager_v1::Making,
        data: &RelativePointerData,
        handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let zwp_relative_pointer_manager_v1::Making::GetRelativePointer { id, .. } = making;
        let (relative, taken) = data_init.init(
            id,
            RelativePointerData {
                seat: Arc::clone(&data.seat),
            },
        );
        let mut inner = locked(&data.seat);
        if is_full(&inner, &client.id()) {
            exhausted(
                client,
                handle,
                "a client made more relative pointers than it may",
            );
            return taken;
        }
        inner.relative.push(relative);
        taken
    }
}

impl<D> Dispatch<ZwpRelativePointerV1, RelativePointerData, D> for RelativePointerState
where
    D: Dispatch<ZwpRelativePointerV1, RelativePointerData> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _relative: &ZwpRelativePointerV1,
        _request: <ZwpRelativePointerV1 as Resource>::Request,
        _data: &RelativePointerData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        // Destroy, the one request: the destructor forgets the object.
    }

    fn destroyed(
        _state: &mut D,
        _client: ClientId,
        relative: &ZwpRelativePointerV1,
        data: &RelativePointerData,
    ) {
        locked(&data.seat)
            .relative
            .retain(|held| held.id() != relative.id());
    }
}

/// Delegates relative-pointer's interfaces to [`RelativePointerState`] for
/// the compositor's state type `$state`.
#[macro_export]
macro_rules! delegate_relative_pointer {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::relative_pointer::server::zwp_relative_pointer_manager_v1::ZwpRelativePointerManagerV1: $crate::seat::RelativePointerData] => $crate::seat::RelativePointerState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::relative_pointer::server::zwp_relative_pointer_manager_v1::ZwpRelativePointerManagerV1: $crate::seat::RelativePointerData] => $crate::seat::RelativePointerState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::relative_pointer::server::zwp_relative_pointer_manager_v1::ZwpRelativePointerManagerV1: $crate::seat::RelativePointerData] => $crate::seat::RelativePointerState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::relative_pointer::server::zwp_relative_pointer_v1::ZwpRelativePointerV1: $crate::seat::RelativePointerData] => $crate::seat::RelativePointerState);
    };
}

#[cfg(test)]
mod tests {
    use super::halves;

    /// Verifies: M22.373. Technique: boundary. Oracle: specification --
    /// relative-pointer-unstable-v1's `utime_hi` and `utime_lo`.
    #[test]
    fn a_time_is_told_as_its_high_and_its_low_half() {
        assert_eq!(halves(0), (0, 0));
        assert_eq!(halves(u64::from(u32::MAX)), (0, u32::MAX));
        assert_eq!(halves(1 << 32), (1, 0));
        assert_eq!(halves(u64::MAX), (u32::MAX, u32::MAX));
    }
}
