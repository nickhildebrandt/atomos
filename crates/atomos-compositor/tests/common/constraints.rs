// SPDX-License-Identifier: GPL-3.0-or-later

//! The client's side of a locked or confined pointer and of its relative
//! pointers: each event told as a line among the pointer's -- `locked`,
//! `unconfined`, `relative 10 5 4 2` (accelerated, then as the device made
//! it) -- so that a test reads them in their order with the pointer's
//! motions; and the requests a test makes of them.

use atomos_wayland_protocols::pointer_constraints::client::zwp_confined_pointer_v1::{
    self, ZwpConfinedPointerV1,
};
use atomos_wayland_protocols::pointer_constraints::client::zwp_locked_pointer_v1::{
    self, ZwpLockedPointerV1,
};
use atomos_wayland_protocols::pointer_constraints::client::zwp_pointer_constraints_v1::{
    Lifetime, ZwpPointerConstraintsV1,
};
use atomos_wayland_protocols::relative_pointer::client::zwp_relative_pointer_manager_v1::ZwpRelativePointerManagerV1;
use atomos_wayland_protocols::relative_pointer::client::zwp_relative_pointer_v1::{
    self, ZwpRelativePointerV1,
};
use wayland_client::protocol::wl_compositor::WlCompositor;
use wayland_client::protocol::wl_pointer::WlPointer;
use wayland_client::protocol::wl_surface::WlSurface;
use wayland_client::{Connection, Dispatch, QueueHandle, delegate_noop};

use super::world::{Told, World};

delegate_noop!(Told: ignore ZwpPointerConstraintsV1);
delegate_noop!(Told: ignore ZwpRelativePointerManagerV1);

impl Dispatch<ZwpLockedPointerV1, ()> for Told {
    fn event(
        told: &mut Self,
        _locked: &ZwpLockedPointerV1,
        event: zwp_locked_pointer_v1::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        told.heard.push(
            match event {
                zwp_locked_pointer_v1::Event::Locked => "locked",
                zwp_locked_pointer_v1::Event::Unlocked => "unlocked",
            }
            .to_owned(),
        );
    }
}

impl Dispatch<ZwpConfinedPointerV1, ()> for Told {
    fn event(
        told: &mut Self,
        _confined: &ZwpConfinedPointerV1,
        event: zwp_confined_pointer_v1::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        told.heard.push(
            match event {
                zwp_confined_pointer_v1::Event::Confined => "confined",
                zwp_confined_pointer_v1::Event::Unconfined => "unconfined",
            }
            .to_owned(),
        );
    }
}

impl Dispatch<ZwpRelativePointerV1, ()> for Told {
    fn event(
        told: &mut Self,
        _relative: &ZwpRelativePointerV1,
        event: zwp_relative_pointer_v1::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let zwp_relative_pointer_v1::Event::RelativeMotion {
            dx,
            dy,
            dx_unaccel,
            dy_unaccel,
            ..
        } = event;
        told.heard
            .push(format!("relative {dx} {dy} {dx_unaccel} {dy_unaccel}"));
    }
}

/// The world's client's lock of `pointer` to `surface`, persistent and of
/// the whole surface, asked for and pumped.
pub(crate) fn lock(
    world: &mut World,
    surface: &WlSurface,
    pointer: &WlPointer,
) -> ZwpLockedPointerV1 {
    let constraints: ZwpPointerConstraintsV1 = world.bind("zwp_pointer_constraints_v1", 1);
    let locked = constraints.lock_pointer(
        surface,
        pointer,
        None,
        Lifetime::Persistent,
        &world.handle(),
        (),
    );
    world.pump();
    locked
}

/// The world's client's confinement of `pointer` to the rectangle
/// `x`, `y`, `width` by `height` of `surface`, persistent, asked for and
/// pumped.
pub(crate) fn confine(
    world: &mut World,
    surface: &WlSurface,
    pointer: &WlPointer,
    (x, y, width, height): (i32, i32, i32, i32),
) -> ZwpConfinedPointerV1 {
    let compositor: WlCompositor = world.bind("wl_compositor", 6);
    let region = compositor.create_region(&world.handle(), ());
    region.add(x, y, width, height);
    let constraints: ZwpPointerConstraintsV1 = world.bind("zwp_pointer_constraints_v1", 1);
    let confined = constraints.confine_pointer(
        surface,
        pointer,
        Some(&region),
        Lifetime::Persistent,
        &world.handle(),
        (),
    );
    region.destroy();
    world.pump();
    confined
}

/// A relative pointer of `pointer`, made by the world's client.
pub(crate) fn relative(world: &mut World, pointer: &WlPointer) -> ZwpRelativePointerV1 {
    let manager: ZwpRelativePointerManagerV1 = world.bind("zwp_relative_pointer_manager_v1", 1);
    let relative = manager.get_relative_pointer(pointer, &world.handle(), ());
    world.pump();
    relative
}
