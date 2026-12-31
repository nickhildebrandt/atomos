// SPDX-License-Identifier: GPL-3.0-or-later

//! A client's menu asking the seat's grab (`xdg_popup.grab`): what the
//! tests of the keyboard's way to a menu, and of the grabs the overview's
//! opening ends, share.

use atomos_wayland_protocols::xdg_shell::client::{
    xdg_popup, xdg_positioner, xdg_surface, xdg_wm_base,
};
use wayland_client::protocol::{wl_seat, wl_surface};

use super::world::World;

/// A menu, and what it is made of, kept while it is to show.
pub(crate) struct Menu {
    /// Its surface.
    pub(crate) surface: wl_surface::WlSurface,
    /// Its xdg surface.
    pub(crate) xdg_surface: xdg_surface::XdgSurface,
    /// Its popup.
    pub(crate) popup: xdg_popup::XdgPopup,
    /// The positioner it was made with.
    pub(crate) positioner: xdg_positioner::XdgPositioner,
}

/// A menu of `size` at 5,5 of `parent`, of the client the world speaks
/// for, that asks the grab of its `seat` for `serial`, configured and its
/// configure acknowledged, but given no buffer yet: granted, it holds the
/// grab before it is shown; refused, it is told it was dismissed.
pub(crate) fn menu_asked(
    world: &mut World,
    parent: &xdg_surface::XdgSurface,
    seat: &wl_seat::WlSeat,
    serial: u32,
    size: (i32, i32),
) -> Menu {
    configured(world, parent, size, Some((seat, serial)))
}

/// A popup of `size` at 5,5 of `parent` that asks no grab -- a tooltip --,
/// configured, its configure acknowledged, and committed with `pixel` over
/// all of it, a frame passed after it.
pub(crate) fn tooltip(
    world: &mut World,
    parent: &xdg_surface::XdgSurface,
    size: (i32, i32),
    pixel: u32,
) -> Menu {
    let tooltip = configured(world, parent, size, None);
    world.committed(&tooltip.surface, size.0, size.1, pixel);
    tooltip
}

/// A popup of `size` at 5,5 of `parent`, asking the grab of a seat for a
/// serial where `grab` names them, configured and its configure
/// acknowledged.
fn configured(
    world: &mut World,
    parent: &xdg_surface::XdgSurface,
    size: (i32, i32),
    grab: Option<(&wl_seat::WlSeat, u32)>,
) -> Menu {
    let wm_base: xdg_wm_base::XdgWmBase = world.bind("xdg_wm_base", 6);
    let handle = world.handle();
    let positioner = wm_base.create_positioner(&handle, ());
    positioner.set_size(size.0, size.1);
    positioner.set_anchor_rect(5, 5, 1, 1);
    positioner.set_anchor(xdg_positioner::Anchor::TopLeft);
    positioner.set_gravity(xdg_positioner::Gravity::BottomRight);
    let surface = world.bare();
    let xdg_surface = wm_base.get_xdg_surface(&surface, &handle, ());
    let popup = xdg_surface.get_popup(Some(parent), &positioner, &handle, ());
    if let Some((seat, serial)) = grab {
        popup.grab(seat, serial);
    }
    world.told.configure = None;
    surface.commit();
    world.until(|told| told.configure.is_some(), "the popup's configure");
    let configure = world.told.configure.take().expect("a serial");
    xdg_surface.ack_configure(configure);
    Menu {
        surface,
        xdg_surface,
        popup,
        positioner,
    }
}

/// A menu asked as [`menu_asked`] asks it, then committed with `pixel`
/// over all of it, a frame passed after it: granted, it takes the
/// keyboard; refused, it holds nothing.
pub(crate) fn menu_grabbing(
    world: &mut World,
    parent: &xdg_surface::XdgSurface,
    seat: &wl_seat::WlSeat,
    serial: u32,
    size: (i32, i32),
    pixel: u32,
) -> Menu {
    let menu = menu_asked(world, parent, seat, serial, size);
    world.committed(&menu.surface, size.0, size.1, pixel);
    menu
}
