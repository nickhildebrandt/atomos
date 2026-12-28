// SPDX-License-Identifier: GPL-3.0-or-later

//! The desktop's view of a test's windows: which has the focus, and the
//! window management's record of one.

use atomos_compositor::desktop::{Before, FrameTime};
use atomos_wayland_server::ObjectId;
use atomos_wayland_server::Resource as _;
use wayland_client::Proxy as _;

use super::world::{Window, World};

/// A frame to be presented at `at_us`, after one that changed nothing on
/// the screen.
pub(crate) const fn frame(at_us: i64) -> FrameTime {
    FrameTime {
        at_us,
        before: Before::Unchanged,
    }
}

/// The protocol id of the surface of the window with the focus.
pub(crate) fn active(world: &World) -> Option<u32> {
    world.session.desktop().active().map(ObjectId::protocol_id)
}

/// The window management's record of the application's `window`:
/// protocol ids are each client's own, so the shell's windows are left out.
pub(crate) fn held<'a>(
    world: &'a World,
    window: &Window,
) -> &'a atomos_compositor::desktop::Window {
    let id = window.surface.id().protocol_id();
    world
        .session
        .desktop()
        .windows()
        .iter()
        .find(|held| held.part.is_none() && held.toplevel.wl_surface().id().protocol_id() == id)
        .expect("the window held")
}

/// The compositor's id of the surface of the application's `window`.
pub(crate) fn server_id(world: &World, window: &Window) -> ObjectId {
    held(world, window).toplevel.wl_surface().id()
}
