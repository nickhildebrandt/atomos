// SPDX-License-Identifier: GPL-3.0-or-later

//! The desktop's view of a test's windows: which has the focus, and the
//! window management's record of one.

use atomos_compositor::desktop::{Before, FrameTime};
use atomos_compositor::session::Screen;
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

/// The title of the window with the focus, where one has it: titles tell
/// apart the windows of several clients, whose protocol ids may be alike.
pub(crate) fn active_title(world: &World) -> Option<String> {
    title_of(world, world.session.desktop().active()?)
}

/// The title of the window whose surface is the compositor's `surface`,
/// where it has one.
pub(crate) fn title_of(world: &World, surface: &ObjectId) -> Option<String> {
    world
        .session
        .desktop()
        .windows()
        .iter()
        .find(|window| window.toplevel.wl_surface().id() == *surface)
        .and_then(|window| window.toplevel.title().map(String::from))
}

/// The window management's record of the window titled `title`.
pub(crate) fn titled<'a>(world: &'a World, title: &str) -> &'a atomos_compositor::desktop::Window {
    world
        .session
        .desktop()
        .windows()
        .iter()
        .find(|window| window.toplevel.title().is_some_and(|its| its == title))
        .unwrap_or_else(|| panic!("no window titled {title}"))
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

/// Waits until a frame shows every change made so far, and nothing
/// moves any more.
pub(crate) fn settled<S: Screen>(world: &mut World<S>) {
    world.until_session(
        |session| !session.desktop().is_damaged() && !session.desktop().is_animating(),
        "the frame drawn",
    );
}

/// The compositor's id of the surface of the application's `window`.
pub(crate) fn server_id(world: &World, window: &Window) -> ObjectId {
    held(world, window).toplevel.wl_surface().id()
}
