// SPDX-License-Identifier: Apache-2.0

//! `xdg_wm_base`, `xdg_surface` and `xdg_positioner` over the wire: roles,
//! the ping, the configure handshake and its acknowledgement, the window
//! geometry, the order of destruction, and every field of a positioner.

mod common;

use atomos_wayland::compositor::{self, BufferAssignment, Role};
use atomos_wayland::geometry::{Point, Rectangle, Size};
use atomos_wayland::serial::Serial;
use atomos_wayland::xdg::{Positioner, PositionerData, WmBaseData, XdgShellState};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_protocols::xdg_shell::client::xdg_positioner;
use atomos_wayland_protocols::xdg_shell::server::xdg_positioner::{
    Anchor, ConstraintAdjustment, Gravity, XdgPositioner,
};
use atomos_wayland_protocols::xdg_shell::server::xdg_wm_base::XdgWmBase;
use atomos_wayland_server::Resource;
use wayland_client::backend::protocol::Argument;

use common::World;
use common::client::Event;
use common::server::Quiet;

/// `xdg_wm_base.error`'s codes, as xdg-shell.xml numbers them.
const ROLE: u32 = 0;
const DEFUNCT_SURFACES: u32 = 1;
const INVALID_SURFACE_STATE: u32 = 4;
const INVALID_POSITIONER: u32 = 5;

/// `xdg_surface.error`'s codes.
const NOT_CONSTRUCTED: u32 = 1;
const ALREADY_CONSTRUCTED: u32 = 2;
const UNCONFIGURED_BUFFER: u32 = 3;
const INVALID_SERIAL: u32 = 4;
const INVALID_SIZE: u32 = 5;
const DEFUNCT_ROLE_OBJECT: u32 = 6;

/// `xdg_positioner.error.invalid_input`.
const INVALID_INPUT: u32 = 0;

/// `xdg_positioner.set_anchor`'s and `set_gravity`'s opcodes.
const SET_ANCHOR: u16 = 3;
const SET_GRAVITY: u16 = 4;

#[test]
fn a_subsurface_cannot_be_an_xdg_surface() {
    let mut world = World::new();
    let parent = world.surface();
    let child = world.surface();
    let _subsurface = world.subsurface(&child, &parent);
    let wm_base = world.wm_base.clone();
    let _xdg_surface = world.xdg_surface(&wm_base, &child);
    assert_eq!(
        world.assert_refused("xdg_wm_base", ROLE),
        "the surface has another role than xdg-shell's"
    );
}

#[test]
fn a_surface_cannot_be_two_xdg_surfaces_at_once() {
    let mut world = World::new();
    let surface = world.surface();
    let wm_base = world.wm_base.clone();
    let _first = world.xdg_surface(&wm_base, &surface);
    let _second = world.xdg_surface(&wm_base, &surface);
    assert_eq!(
        world.assert_refused("xdg_wm_base", ROLE),
        "the surface already is an xdg_surface"
    );
}

#[test]
fn a_surface_with_a_buffer_attached_is_invalid_surface_state() {
    let mut world = World::new();
    let surface = world.surface();
    let buffer = world.buffer(4, 4);
    surface.attach(Some(&buffer), 0, 0);
    let wm_base = world.wm_base.clone();
    let _xdg_surface = world.xdg_surface(&wm_base, &surface);
    assert_eq!(
        world.assert_refused("xdg_wm_base", INVALID_SURFACE_STATE),
        "the surface has a buffer attached or committed"
    );
}

#[test]
fn a_surface_with_a_buffer_committed_is_invalid_surface_state_once_it_was_taken() {
    let mut world = World::new();
    let surface = world.surface();
    world.show(&surface);
    // The compositor took the buffer to draw it: the surface shows it still.
    let held: WlSurface = world.on_server(&surface);
    let taken = compositor::with_state(&held, |state| state.buffer.take());
    assert!(matches!(taken, Some(Some(BufferAssignment::New(_)))));
    let wm_base = world.wm_base.clone();
    let _xdg_surface = world.xdg_surface(&wm_base, &surface);
    world.assert_refused("xdg_wm_base", INVALID_SURFACE_STATE);
}

#[test]
fn a_surface_whose_buffer_was_removed_may_become_an_xdg_surface() {
    let mut world = World::new();
    let surface = world.surface();
    world.show(&surface);
    surface.attach(None, 0, 0);
    surface.commit();
    world.pump();
    let wm_base = world.wm_base.clone();
    let xdg_surface = world.xdg_surface(&wm_base, &surface);
    let _toplevel = xdg_surface.get_toplevel(&world.queue(), ());
    world.assert_served();
    assert_eq!(world.server.toplevels.len(), 1);
}

#[test]
fn the_shell_destroyed_before_its_surfaces_is_defunct_surfaces() {
    let mut world = World::new();
    let _window = world.window();
    world.wm_base.destroy();
    world.assert_refused("xdg_wm_base", DEFUNCT_SURFACES);
}

#[test]
fn the_shell_destroyed_after_its_surfaces_is_allowed() {
    let mut world = World::new();
    let window = world.window();
    window.toplevel.destroy();
    window.xdg_surface.destroy();
    world.wm_base.destroy();
    world.assert_served();
}

#[test]
fn a_ping_is_pending_until_the_pong_that_answers_it() {
    let mut world = World::new();
    let wm_base: XdgWmBase = world.on_server(&world.wm_base);
    let data = wm_base.data::<WmBaseData>().expect("the shell's data");
    assert!(!data.is_ping_pending());
    XdgShellState::ping(&wm_base, Serial::from(41));
    let heard = world.heard();
    assert!(matches!(heard.as_slice(), [Event::Ping(41)]), "{heard:?}");
    assert!(data.is_ping_pending());
    // A pong of another serial answers nothing, and the handler hears of
    // no answer.
    world.wm_base.pong(40);
    world.pump();
    assert!(data.is_ping_pending());
    assert_eq!(world.server.answered, []);
    world.wm_base.pong(41);
    world.pump();
    assert!(!data.is_ping_pending());
    // The answer is told once, of the client that gave it; the same pong
    // again answers nothing more.
    assert_eq!(
        world.server.answered,
        [wm_base.client().expect("its client").id()]
    );
    world.wm_base.pong(41);
    world.pump();
    assert_eq!(world.server.answered.len(), 1);
    world.assert_served();
}

#[test]
fn a_later_ping_replaces_the_one_pending_and_only_its_answer_counts() {
    // State transition (xdg-shell's ping/pong): pending 1, then 2; the
    // answer to 1 answers nothing, the answer to 2 the ping pending.
    let mut world = World::new();
    let wm_base: XdgWmBase = world.on_server(&world.wm_base);
    let data = wm_base.data::<WmBaseData>().expect("the shell's data");
    XdgShellState::ping(&wm_base, Serial::from(1));
    XdgShellState::ping(&wm_base, Serial::from(2));
    let heard = world.heard();
    assert!(
        matches!(heard.as_slice(), [Event::Ping(1), Event::Ping(2)]),
        "{heard:?}"
    );
    world.wm_base.pong(1);
    world.pump();
    assert!(data.is_ping_pending());
    assert_eq!(world.server.answered, []);
    world.wm_base.pong(2);
    world.pump();
    assert!(!data.is_ping_pending());
    assert_eq!(world.server.answered.len(), 1);
    world.assert_served();
}

#[test]
fn a_client_with_no_surface_is_pinged_on_the_xdg_wm_base_it_bound() {
    // State transition (xdg-shell's ping/pong): a client is asked on the
    // xdg_wm_base it bound with no surface at all -- as a component of the
    // shell hidden until it is told is --, and its answer counts; once its
    // xdg_wm_base is destroyed, it can no longer be asked.
    let mut world = World::new();
    let wm_base: XdgWmBase = world.on_server(&world.wm_base);
    let client = wm_base.client().expect("its client").id();
    let bound: Vec<_> = world
        .server
        .xdg
        .bound_clients()
        .map(|client| client.id())
        .collect();
    assert_eq!(bound, std::slice::from_ref(&client));
    let serial = world.server.xdg.ping_client(&client).expect("asked");
    let sent = u32::from(serial);
    let heard = world.heard();
    assert!(
        matches!(heard.as_slice(), [Event::Ping(ping)] if *ping == sent),
        "{heard:?}"
    );
    world.wm_base.pong(sent);
    world.pump();
    assert_eq!(world.server.answered, std::slice::from_ref(&client));
    world.wm_base.destroy();
    world.pump();
    assert_eq!(world.server.xdg.ping_client(&client), None);
    assert_eq!(world.server.xdg.bound_clients().count(), 0);
    world.assert_served();
}

#[test]
fn an_answer_is_waited_for_by_no_one_where_the_handler_asks_nothing_of_it() {
    // State transition (xdg-shell's ping/pong) on a handler that keeps
    // the default: the answer clears the ping pending, and nothing else
    // is done with it.
    let mut world = World::<Quiet>::served();
    let wm_base: XdgWmBase = world.on_server(&world.wm_base);
    let data = wm_base.data::<WmBaseData>().expect("the shell's data");
    XdgShellState::ping(&wm_base, Serial::from(7));
    let _heard = world.heard();
    world.wm_base.pong(7);
    world.pump();
    assert!(!data.is_ping_pending());
    world.assert_served();
}

#[test]
fn a_window_geometry_before_a_role_is_not_constructed() {
    let mut world = World::new();
    let surface = world.surface();
    let wm_base = world.wm_base.clone();
    let xdg_surface = world.xdg_surface(&wm_base, &surface);
    xdg_surface.set_window_geometry(0, 0, 10, 10);
    world.assert_refused("xdg_surface", NOT_CONSTRUCTED);
}

#[test]
fn a_window_geometry_without_a_size_is_invalid_size() {
    let mut world = World::new();
    let window = world.window();
    window.xdg_surface.set_window_geometry(0, 0, 10, 0);
    world.assert_refused("xdg_surface", INVALID_SIZE);
}

#[test]
fn a_window_geometry_applies_with_the_commit() {
    let mut world = World::new();
    let window = world.window();
    window.xdg_surface.set_window_geometry(4, 5, 100, 50);
    world.pump();
    let held: WlSurface = world.on_server(&window.surface);
    assert_eq!(
        compositor::with_state(&held, |state| state.window_geometry),
        Some(None)
    );
    window.surface.commit();
    world.pump();
    assert_eq!(
        compositor::with_state(&held, |state| state.window_geometry),
        Some(Some(Rectangle::new(Point::new(4, 5), Size::new(100, 50))))
    );
}

#[test]
fn an_acknowledgement_before_a_role_is_not_constructed() {
    let mut world = World::new();
    let surface = world.surface();
    let wm_base = world.wm_base.clone();
    let xdg_surface = world.xdg_surface(&wm_base, &surface);
    xdg_surface.ack_configure(1);
    world.assert_refused("xdg_surface", NOT_CONSTRUCTED);
}

#[test]
fn an_acknowledgement_of_no_configure_sent_is_invalid_serial() {
    let mut world = World::new();
    let window = world.window();
    window.xdg_surface.ack_configure(77);
    assert_eq!(
        world.assert_refused("xdg_surface", INVALID_SERIAL),
        "no configure awaits an answer with the serial 77"
    );
}

#[test]
fn an_acknowledgement_takes_its_configure_and_every_older_one() {
    let mut world = World::new();
    let window = world.window();
    let toplevel = world.server.toplevels[0].clone();
    let serials: Vec<u32> = [10, 20, 30]
        .into_iter()
        .map(|width| {
            toplevel.with_pending(|pending| pending.size = Some(Size::new(width, 1)));
            u32::from(toplevel.send_configure().expect("a configure sent"))
        })
        .collect();
    world.pump();
    world.acknowledge(&window.xdg_surface, serials[1]);
    let acknowledged = toplevel.acknowledged().expect("one acknowledged");
    assert_eq!(acknowledged.size, Some(Size::new(20, 1)));
    // The newest is still awaited; the oldest is gone with the one after it.
    world.acknowledge(&window.xdg_surface, serials[2]);
    assert_eq!(
        toplevel.acknowledged().and_then(|configure| configure.size),
        Some(Size::new(30, 1))
    );
    window.xdg_surface.ack_configure(serials[0]);
    world.assert_refused("xdg_surface", INVALID_SERIAL);
}

#[test]
fn a_second_role_object_is_already_constructed() {
    let mut world = World::new();
    let window = world.window();
    let _again = window.xdg_surface.get_toplevel(&world.queue(), ());
    world.assert_refused("xdg_surface", ALREADY_CONSTRUCTED);
}

#[test]
fn a_popup_on_a_window_is_already_constructed() {
    let mut world = World::new();
    let window = world.window();
    let positioner = world.positioner();
    let _popup = window
        .xdg_surface
        .get_popup(None, &positioner, &world.queue(), ());
    world.assert_refused("xdg_surface", ALREADY_CONSTRUCTED);
}

#[test]
fn an_xdg_surface_destroyed_before_its_role_object_is_defunct_role_object() {
    let mut world = World::new();
    let window = world.window();
    window.xdg_surface.destroy();
    world.assert_refused("xdg_surface", DEFUNCT_ROLE_OBJECT);
}

#[test]
fn an_xdg_surface_without_a_role_object_may_be_destroyed() {
    let mut world = World::new();
    let surface = world.surface();
    let wm_base = world.wm_base.clone();
    let xdg_surface = world.xdg_surface(&wm_base, &surface);
    xdg_surface.destroy();
    world.pump();
    // And the surface may become one again.
    let again = world.xdg_surface(&wm_base, &surface);
    let _toplevel = again.get_toplevel(&world.queue(), ());
    world.assert_served();
}

#[test]
fn a_window_remade_keeps_its_role_and_takes_no_other() {
    let mut world = World::new();
    let window = world.window();
    window.toplevel.destroy();
    window.xdg_surface.destroy();
    world.pump();
    let held: WlSurface = world.on_server(&window.surface);
    assert_eq!(compositor::role(&held), Some(Role::XdgToplevel));
    let wm_base = world.wm_base.clone();
    let again = world.xdg_surface(&wm_base, &window.surface);
    let _toplevel = again.get_toplevel(&world.queue(), ());
    world.assert_served();
    assert_eq!(world.server.toplevels.len(), 2);
    // A popup it can never be.
    let window = world.window();
    window.toplevel.destroy();
    window.xdg_surface.destroy();
    world.pump();
    let remade = world.xdg_surface(&wm_base, &window.surface);
    let positioner = world.positioner();
    let _popup = remade.get_popup(None, &positioner, &world.queue(), ());
    assert_eq!(
        world.assert_refused("xdg_wm_base", ROLE),
        "the surface has another role"
    );
}

#[test]
fn a_popup_remade_as_a_window_takes_no_other_role() {
    let mut world = World::new();
    let window = world.window();
    let popup = world.popup(Some(&window.xdg_surface));
    popup.xdg_popup.destroy();
    popup.xdg_surface.destroy();
    world.pump();
    let wm_base = world.wm_base.clone();
    let remade = world.xdg_surface(&wm_base, &popup.surface);
    let _toplevel = remade.get_toplevel(&world.queue(), ());
    assert_eq!(
        world.assert_refused("xdg_wm_base", ROLE),
        "the surface has another role"
    );
}

#[test]
fn a_buffer_before_the_first_acknowledged_configure_is_unconfigured_buffer() {
    let mut world = World::new();
    let window = world.window();
    world.show(&window.surface);
    world.assert_refused("xdg_surface", UNCONFIGURED_BUFFER);
}

#[test]
fn a_buffer_removed_begins_the_handshake_again() {
    let mut world = World::new();
    let window = world.window();
    let toplevel = world.server.toplevels[0].clone();
    assert!(!toplevel.is_configure_sent());
    let serial = toplevel.send_configure().expect("a configure sent");
    assert!(toplevel.is_configure_sent());
    world.pump();
    world.acknowledge(&window.xdg_surface, serial.into());
    world.show(&window.surface);
    assert!(toplevel.is_mapped());
    window.surface.attach(None, 0, 0);
    window.surface.commit();
    world.pump();
    assert!(!toplevel.is_mapped());
    assert!(!toplevel.is_configure_sent());
    world.show(&window.surface);
    world.assert_refused("xdg_surface", UNCONFIGURED_BUFFER);
}

#[test]
fn a_positioner_holds_every_field_the_client_set() {
    let mut world = World::new();
    let positioner = world.wm_base.create_positioner(&world.queue(), ());
    positioner.set_size(30, 40);
    positioner.set_anchor_rect(1, 2, 0, 0);
    positioner.set_anchor(xdg_positioner::Anchor::BottomLeft);
    positioner.set_gravity(xdg_positioner::Gravity::TopRight);
    // Bits a newer protocol may add are dropped.
    positioner.set_constraint_adjustment(xdg_positioner::ConstraintAdjustment::from_bits_retain(
        0x8000_0000 | 1 | 4,
    ));
    positioner.set_offset(-3, 4);
    positioner.set_reactive();
    positioner.set_parent_size(640, 480);
    positioner.set_parent_configure(12);
    world.pump();
    let held: XdgPositioner = world.on_server(&positioner);
    assert_eq!(
        held.data::<PositionerData>()
            .expect("a positioner's data")
            .positioner(),
        Positioner {
            size: Size::new(30, 40),
            anchor_rectangle: Some(Rectangle::new(Point::new(1, 2), Size::new(0, 0))),
            anchor: Anchor::BottomLeft,
            gravity: Gravity::TopRight,
            constraint_adjustment: ConstraintAdjustment::SLIDE_X | ConstraintAdjustment::FLIP_X,
            offset: Point::new(-3, 4),
            reactive: true,
            parent_size: Some(Size::new(640, 480)),
            parent_configure: Some(Serial::from(12)),
        }
    );
    positioner.destroy();
    world.assert_served();
}

#[test]
fn a_positioner_keeps_a_constraint_adjustment_of_the_protocol_s() {
    let mut world = World::new();
    let positioner = world.wm_base.create_positioner(&world.queue(), ());
    positioner.set_constraint_adjustment(
        xdg_positioner::ConstraintAdjustment::FLIP_Y
            | xdg_positioner::ConstraintAdjustment::RESIZE_X,
    );
    world.pump();
    let held: XdgPositioner = world.on_server(&positioner);
    assert_eq!(
        held.data::<PositionerData>()
            .expect("a positioner's data")
            .positioner()
            .constraint_adjustment,
        ConstraintAdjustment::FLIP_Y | ConstraintAdjustment::RESIZE_X
    );
    world.assert_served();
}

/// A request that refuses a positioner, made by the client of a world.
type Refused =
    fn(&mut World, &atomos_wayland_protocols::xdg_shell::client::xdg_positioner::XdgPositioner);

#[test]
fn a_positioner_refuses_each_input_the_protocol_calls_invalid() {
    let refusals: [(&str, Refused); 6] = [
        ("a popup's size must be positive", |_, positioner| {
            positioner.set_size(0, 1);
        }),
        (
            "an anchor rectangle's size must not be negative",
            |_, positioner| {
                positioner.set_anchor_rect(0, 0, -1, 1);
            },
        ),
        ("a parent's size must not be negative", |_, positioner| {
            positioner.set_parent_size(1, -1);
        }),
        (
            "the anchor is none of the protocol's",
            |world, positioner| {
                world.send_raw(positioner, SET_ANCHOR, vec![Argument::Uint(99)]);
            },
        ),
        (
            "the gravity is none of the protocol's",
            |world, positioner| {
                world.send_raw(positioner, SET_GRAVITY, vec![Argument::Uint(99)]);
            },
        ),
        ("a popup's size must be positive", |_, positioner| {
            positioner.set_size(1, -1);
        }),
    ];
    for (why, refused) in refusals {
        let mut world = World::new();
        let positioner = world.wm_base.create_positioner(&world.queue(), ());
        refused(&mut world, &positioner);
        assert_eq!(world.assert_refused("xdg_positioner", INVALID_INPUT), why);
    }
}

#[test]
fn a_popup_of_an_incomplete_positioner_is_invalid_positioner() {
    let mut world = World::new();
    let positioner = world.wm_base.create_positioner(&world.queue(), ());
    positioner.set_size(10, 10);
    let surface = world.surface();
    let wm_base = world.wm_base.clone();
    let xdg_surface = world.xdg_surface(&wm_base, &surface);
    let _popup = xdg_surface.get_popup(None, &positioner, &world.queue(), ());
    world.assert_refused("xdg_wm_base", INVALID_POSITIONER);
}
