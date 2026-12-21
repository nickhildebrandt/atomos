// SPDX-License-Identifier: Apache-2.0

//! `xdg_popup` over the wire: its placement and configure, the grab, the
//! reposition and its token, and the order a chain of popups ends in.

mod common;

use atomos_wayland::geometry::{Point, Rectangle, Size};
use atomos_wayland::serial::Serial;
use atomos_wayland::xdg::{PopupConfigure, XdgShellHandler};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_protocols::xdg_shell::client::xdg_popup::{self, XdgPopup};
use atomos_wayland_protocols::xdg_shell::client::xdg_positioner;
use atomos_wayland_protocols::xdg_shell::client::xdg_wm_base::XdgWmBase;
use wayland_client::Proxy;

use common::World;
use common::client::Event;
use common::server::Quiet;

/// `xdg_wm_base.error`'s codes, as xdg-shell.xml numbers them.
const NOT_THE_TOPMOST_POPUP: u32 = 2;
const INVALID_POPUP_PARENT: u32 = 3;
const INVALID_POSITIONER: u32 = 5;

/// `xdg_surface.error.not_constructed` and `xdg_popup.error.invalid_grab`.
const NOT_CONSTRUCTED: u32 = 1;
const INVALID_GRAB: u32 = 0;

/// `xdg_surface.error.invalid_serial`.
const INVALID_SERIAL: u32 = 4;

/// Where the tests' positioner puts a popup: 20 by 10, centred on the
/// centre of its anchor rectangle of 10 by 10 at the origin.
const PLACED: Rectangle<atomos_wayland::geometry::Logical> =
    Rectangle::new(Point::new(-5, 0), Size::new(20, 10));

/// What `popup` heard, each event by its name and what it said.
fn popup_heard(events: &[Event], popup: &XdgPopup) -> Vec<String> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::Popup(id, event) if *id == popup.id() => Some(match event {
                xdg_popup::Event::Configure {
                    x,
                    y,
                    width,
                    height,
                } => format!("configure {x},{y} {width}x{height}"),
                xdg_popup::Event::Repositioned { token } => format!("repositioned {token}"),
                xdg_popup::Event::PopupDone => "PopupDone".to_owned(),
            }),
            _ => None,
        })
        .collect()
}

#[test]
fn a_popup_is_placed_as_its_positioner_says() {
    let mut world = World::new();
    let window = world.window();
    let popup = world.popup(Some(&window.xdg_surface));
    let held = world.server.popups[0].clone();
    assert_eq!(
        world.server.xdg_shell_state().popups(),
        std::slice::from_ref(&held)
    );
    let surface: WlSurface = world.on_server(&popup.surface);
    assert_eq!(held.wl_surface(), &surface);
    assert_eq!(held.parent(), Some(world.on_server(&window.surface)));
    let positioner = held.positioner().expect("a popup's positioner");
    assert_eq!(positioner.geometry(), PLACED);
    assert!(held.is_alive());
    assert!(!held.is_mapped());
    assert_eq!(held.acknowledged(), None);
    assert!(!held.is_configure_sent());
    let serial = held.send_configure().expect("a configure sent");
    assert!(held.is_configure_sent());
    let heard = world.heard();
    assert_eq!(
        popup_heard(&heard, &popup.xdg_popup),
        ["configure -5,0 20x10"]
    );
    world.acknowledge(&popup.xdg_surface, serial.into());
    assert_eq!(
        held.acknowledged(),
        Some(PopupConfigure {
            geometry: PLACED,
            token: None,
        })
    );
    world.show(&popup.surface);
    assert!(held.is_mapped());
    world.assert_served();
}

#[test]
fn a_popup_whose_role_object_is_destroyed_is_no_longer_mapped() {
    let mut world = World::new();
    let popup = world.configured_popup();
    world.show(&popup.surface);
    let held = world.server.popups[0].clone();
    assert!(held.is_mapped());
    popup.xdg_popup.destroy();
    world.pump();
    assert!(!held.is_mapped());
    world.assert_served();
}

#[test]
fn a_popup_without_a_parent_shows_no_buffer() {
    let mut world = World::new();
    let popup = world.popup(None);
    assert_eq!(world.server.popups[0].parent(), None);
    world.show(&popup.surface);
    assert_eq!(
        world.assert_refused("xdg_surface", NOT_CONSTRUCTED),
        "a popup is shown only once it has a parent"
    );
}

#[test]
fn a_grab_before_the_popup_is_shown_is_the_compositor_s_to_grant() {
    let mut world = World::new();
    let window = world.window();
    let popup = world.popup(Some(&window.xdg_surface));
    popup.xdg_popup.grab(&world.seat, 3);
    let heard = world.heard();
    assert_eq!(popup_heard(&heard, &popup.xdg_popup), Vec::<String>::new());
    let on_server = world.server.popups.last().expect("the popup").clone();
    assert_eq!(world.server.grabs, [(on_server, Serial::from(3))]);
    world.assert_served();
}

#[test]
fn a_compositor_that_grants_no_grab_dismisses_the_popup() {
    let mut world = World::<Quiet>::served();
    let window = world.window();
    let popup = world.popup(Some(&window.xdg_surface));
    popup.xdg_popup.grab(&world.seat, 3);
    let heard = world.heard();
    assert_eq!(popup_heard(&heard, &popup.xdg_popup), ["PopupDone"]);
    world.assert_served();
}

#[test]
fn a_popup_whose_parent_has_no_role_is_invalid_popup_parent() {
    let mut world = World::new();
    let surface = world.surface();
    let parent = world.xdg_surface(&world.wm_base.clone(), &surface);
    let _popup = world.popup(Some(&parent));
    assert_eq!(
        world.assert_refused("xdg_wm_base", INVALID_POPUP_PARENT),
        "a popup's parent is a window or a popup, not an xdg_surface without a role"
    );
}

#[test]
fn a_nested_popup_grabs_only_above_a_popup_that_grabbed() {
    let mut world = World::new();
    let window = world.window();
    let tooltip = world.popup(Some(&window.xdg_surface));
    let menu = world.popup(Some(&tooltip.xdg_surface));
    menu.xdg_popup.grab(&world.seat, 3);
    assert_eq!(
        world.assert_refused("xdg_popup", INVALID_GRAB),
        "a popup grabs only above a window or a popup that grabbed"
    );
}

#[test]
fn a_nested_popup_above_a_grabbing_popup_may_grab() {
    let mut world = World::new();
    let window = world.window();
    let menu = world.popup(Some(&window.xdg_surface));
    menu.xdg_popup.grab(&world.seat, 3);
    world.pump();
    let submenu = world.popup(Some(&menu.xdg_surface));
    submenu.xdg_popup.grab(&world.seat, 3);
    world.pump();
    let popups = &world.server.popups;
    assert!(
        popups
            .iter()
            .all(atomos_wayland::xdg::PopupSurface::is_grabbing)
    );
    assert_eq!(world.server.grabs.len(), 2);
    world.assert_served();
}

#[test]
fn a_grab_after_the_popup_is_shown_is_invalid_grab() {
    let mut world = World::new();
    let popup = world.configured_popup();
    world.show(&popup.surface);
    popup.xdg_popup.grab(&world.seat, 3);
    world.assert_refused("xdg_popup", INVALID_GRAB);
}

#[test]
fn a_reposition_configures_the_popup_with_its_token() {
    let mut world = World::new();
    let popup = world.configured_popup();
    let _ = world.heard();
    let moved = world.positioner();
    moved.set_offset(100, 0);
    popup.xdg_popup.reposition(&moved, 9);
    let heard = world.heard();
    assert_eq!(
        popup_heard(&heard, &popup.xdg_popup),
        ["repositioned 9", "configure 95,0 20x10"]
    );
    let held = world.server.popups[0].clone();
    assert_eq!(
        held.positioner().map(|positioner| positioner.offset),
        Some(Point::new(100, 0))
    );
    // The token answers the one reposition: the next configure has none.
    let _ = held.send_configure();
    assert_eq!(
        popup_heard(&world.heard(), &popup.xdg_popup),
        ["configure 95,0 20x10"]
    );
    world.assert_served();
}

#[test]
fn a_popup_anchored_past_the_ends_of_the_numbers_is_placed_at_them() {
    let mut world = World::new();
    let window = world.window();
    // Hung from the right edge of an anchor rectangle at the largest x:
    // one past what an i32 holds, which once aborted the compositor.
    let positioner = world.positioner();
    positioner.set_size(1, 1);
    positioner.set_anchor_rect(i32::MAX, 0, 1, 1);
    positioner.set_anchor(xdg_positioner::Anchor::Right);
    let surface = world.surface();
    let wm_base = world.wm_base.clone();
    let xdg_surface = world.xdg_surface(&wm_base, &surface);
    let _popup = xdg_surface.get_popup(Some(&window.xdg_surface), &positioner, &world.queue(), ());
    world.assert_served();
    let held = world.server.popups[0].clone();
    assert_eq!(
        held.positioner().map(|positioner| positioner.geometry()),
        Some(Rectangle::new(Point::new(i32::MAX, 0), Size::new(1, 1)))
    );
}

#[test]
fn a_reposition_past_the_ends_of_the_numbers_is_placed_at_them() {
    let mut world = World::new();
    let popup = world.configured_popup();
    let _ = world.heard();
    let far = world.positioner();
    far.set_anchor_rect(i32::MAX, i32::MIN, 10, 10);
    far.set_offset(i32::MAX, i32::MIN);
    popup.xdg_popup.reposition(&far, 3);
    let heard = world.heard();
    assert_eq!(
        popup_heard(&heard, &popup.xdg_popup),
        [
            "repositioned 3".to_owned(),
            format!("configure {},{} 20x10", i32::MAX, i32::MIN),
        ]
    );
    world.assert_served();
}

#[test]
fn a_reposition_with_an_incomplete_positioner_is_invalid_positioner() {
    let mut world = World::new();
    let popup = world.configured_popup();
    let empty = world.wm_base.create_positioner(&world.queue(), ());
    popup.xdg_popup.reposition(&empty, 1);
    world.assert_refused("xdg_wm_base", INVALID_POSITIONER);
}

#[test]
fn a_popup_below_version_three_is_told_no_token() {
    let mut world = World::new();
    let wm_base: XdgWmBase = world.bind(2);
    let parent = world.window_of(&wm_base);
    let popup = world.popup_of(&wm_base, Some(&parent.xdg_surface));
    let held = world.server.popups[0].clone();
    held.with_pending(|pending| pending.token = Some(4));
    let _ = held.send_configure();
    assert_eq!(
        popup_heard(&world.heard(), &popup.xdg_popup),
        ["configure -5,0 20x10"]
    );
    world.assert_served();
}

#[test]
fn a_popup_destroyed_below_another_is_not_the_topmost_popup() {
    let mut world = World::new();
    let window = world.window();
    let lower = world.popup(Some(&window.xdg_surface));
    let _upper = world.popup(Some(&lower.xdg_surface));
    lower.xdg_popup.destroy();
    world.assert_refused("xdg_wm_base", NOT_THE_TOPMOST_POPUP);
}

#[test]
fn popups_destroyed_topmost_first_are_announced() {
    let mut world = World::new();
    let window = world.window();
    let lower = world.popup(Some(&window.xdg_surface));
    let upper = world.popup(Some(&lower.xdg_surface));
    let held = world.server.popups.clone();
    upper.xdg_popup.destroy();
    lower.xdg_popup.destroy();
    world.pump();
    assert_eq!(
        world.server.popups_destroyed,
        [held[1].clone(), held[0].clone()]
    );
    assert_eq!(world.server.xdg_shell_state().popups().len(), 0);
    world.assert_served();
}

#[test]
fn a_dismissed_popup_is_told_so_until_it_is_destroyed() {
    let mut world = World::new();
    let window = world.window();
    let popup = world.popup(Some(&window.xdg_surface));
    let held = world.server.popups[0].clone();
    held.send_popup_done();
    assert_eq!(popup_heard(&world.heard(), &popup.xdg_popup), ["PopupDone"]);
    popup.xdg_popup.destroy();
    world.pump();
    assert!(!held.is_alive());
    assert_eq!(held.send_configure(), None);
    held.send_popup_done();
    assert_eq!(world.heard().len(), 0);
    world.assert_served();
}

#[test]
fn a_popup_s_configures_awaiting_an_answer_are_bounded() {
    let mut world = World::new();
    let window = world.window();
    let popup = world.popup(Some(&window.xdg_surface));
    let held = world.server.popups[0].clone();
    let serials: Vec<u32> = (0..=atomos_wayland::quota::PENDING_CONFIGURES)
        .map(|_| held.send_configure().expect("a configure sent").into())
        .collect();
    world.pump();
    world.acknowledge(&popup.xdg_surface, serials[1]);
    world.assert_served();
    popup.xdg_surface.ack_configure(serials[0]);
    world.assert_refused("xdg_surface", INVALID_SERIAL);
}
