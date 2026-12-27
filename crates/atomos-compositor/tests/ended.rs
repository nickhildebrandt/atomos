// SPDX-License-Identifier: GPL-3.0-or-later

//! The picture of a client whose connection ended: gone from the screen
//! with the first frame after the end, whatever its surfaces' roles --
//! a window and its subsurface, a part of the shell, a popup, a lock
//! surface, a cursor's image and a drag's icon. Each case
//! ends its client on an idle screen, where nothing else asks for a frame:
//! the frame that follows is the end's alone, and it is drawn, not skipped
//! as unchanged. Every role's picture is the content of its `wl_surface`,
//! which the protocol destroys with the connection; the session takes it
//! from the screen at that one place, as its surface goes.
//!
//! The breaker: a client whose end of the connection is held by another
//! descriptor -- as a process it forked holds a copy -- has not ended, and
//! its picture stays through frames other clients ask for, until the last
//! copy closes.

mod common;

use std::os::unix::net::UnixStream;

use atomos_compositor::frame_clock::State;
use atomos_compositor::headless::{Headless, NAME};
use atomos_compositor::session::{Detail, Session};
use atomos_journal::Priority;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::xdg_shell::client::{xdg_positioner, xdg_wm_base};
use wayland_client::protocol::wl_data_device_manager::{DndAction, WlDataDeviceManager};

use common::world::{World, drawn};

const BTN_LEFT: u32 = 0x110;

/// The colours, ARGB as `wl_shm` counts them, and as the screen reads
/// them back, RGBA.
const RED: u32 = 0xffff_0000;
const GREEN: u32 = 0xff00_ff00;
const BLUE: u32 = 0xff00_00ff;
const RED_READ: [u8; 4] = [0xff, 0, 0, 0xff];
const GREEN_READ: [u8; 4] = [0, 0xff, 0, 0xff];
const BLUE_READ: [u8; 4] = [0, 0, 0xff, 0xff];

/// How many pixels of the last frame drawn are `colour`.
fn pixels_of(world: &mut World, colour: [u8; 4]) -> usize {
    world
        .session
        .screen()
        .read()
        .expect("the screen read back")
        .as_chunks::<4>()
        .0
        .iter()
        .filter(|pixel| **pixel == colour)
        .count()
}

/// The frames the session has dispatched: those drawn, and those that
/// changed nothing and were not.
fn frames(session: &Session<Headless>) -> (u64, u64) {
    let statistics = session.statistics();
    (statistics.drawn(), statistics.unchanged())
}

/// Waits until the screen is idle: no frame on its way, none asked for,
/// nothing changed since the last.
fn idle(world: &mut World) {
    world.until_session(
        |session| {
            session.clock().state() == State::Idle
                && !session.desktop().is_damaged()
                && !session.desktop().wants_frame()
        },
        "the screen idle",
    );
}

/// The client whose last end of the connection `end` is, its surfaces
/// showing `colours`, ended on an idle screen as `end` is dropped: every
/// colour shown before, the first frame after the end drawn -- not
/// skipped as unchanged -- and none of them in it.
fn gone_with_the_next_frame<End>(world: &mut World, end: End, colours: &[[u8; 4]]) {
    idle(world);
    for colour in colours {
        assert!(pixels_of(world, *colour) > 0, "{colour:?} shown before");
    }
    let (drawn_before, unchanged_before) = frames(&world.session);
    drop(end);
    world.until_session(
        |session| frames(session) != (drawn_before, unchanged_before),
        "a frame after the client's end",
    );
    assert_eq!(
        frames(&world.session),
        (drawn_before + 1, unchanged_before),
        "the first frame after the end is drawn"
    );
    for colour in colours {
        assert_eq!(pixels_of(world, *colour), 0, "{colour:?} gone");
    }
}

/// Verifies: REQ-COMPOSITOR-2. Technique: state-transition. Oracle: observation.
///
/// A window of a public client and a subsurface of it.
#[test]
fn a_window_and_its_subsurface_go_with_the_first_frame_after_their_client_ends() {
    let mut world = World::new(60_000);
    let mut guest = world.guest();
    world.as_guest(&mut guest, |world| {
        let window = world.shown(100, 80, GREEN);
        let (child, _subsurface) = world.subsurface(&window.surface, 20, 20);
        // Not seen yet, so a frame passes without answering it (rules
        // R22.29): its place in the parent's tree is the parent's state,
        // which the parent's commit then applies and draws.
        world.committed(&child, 10, 10, BLUE);
        drawn(world, &window.surface);
    });
    gone_with_the_next_frame(&mut world, guest, &[GREEN_READ, BLUE_READ]);
}

/// Verifies: REQ-COMPOSITOR-2. Technique: state-transition. Oracle: observation.
///
/// A window of the shell's panel, a part of the shell, which the work
/// area makes room for.
#[test]
fn a_part_of_the_shell_goes_with_the_first_frame_after_its_component_ends() {
    let mut world = World::new(60_000);
    let mut panel = world.shell(ShellRole::Panel);
    world.as_guest(&mut panel, |world| {
        let _bar = world.shown(320, 20, RED);
    });
    gone_with_the_next_frame(&mut world, panel, &[RED_READ]);
}

/// Verifies: REQ-COMPOSITOR-2. Technique: state-transition. Oracle: observation.
///
/// A popup of a window, mapped beside its parent.
#[test]
fn a_popup_goes_with_its_window_in_the_first_frame_after_their_client_ends() {
    let mut world = World::new(60_000);
    let mut guest = world.guest();
    world.as_guest(&mut guest, |world| {
        let window = world.shown(100, 80, GREEN);
        let wm_base: xdg_wm_base::XdgWmBase = world.bind("xdg_wm_base", 6);
        let handle = world.handle();
        let positioner = wm_base.create_positioner(&handle, ());
        positioner.set_size(30, 20);
        positioner.set_anchor_rect(10, 10, 1, 1);
        positioner.set_anchor(xdg_positioner::Anchor::TopLeft);
        positioner.set_gravity(xdg_positioner::Gravity::BottomRight);
        let surface = world.bare();
        let xdg_surface = wm_base.get_xdg_surface(&surface, &handle, ());
        let _popup = xdg_surface.get_popup(Some(&window.xdg_surface), &positioner, &handle, ());
        world.told.configure = None;
        surface.commit();
        world.until(|told| told.configure.is_some(), "the popup's configure");
        let serial = world.told.configure.take().expect("a serial");
        xdg_surface.ack_configure(serial);
        world.show(&surface, 30, 20, BLUE);
    });
    gone_with_the_next_frame(&mut world, guest, &[GREEN_READ, BLUE_READ]);
}

/// Verifies: REQ-COMPOSITOR-2. Technique: state-transition. Oracle: observation.
///
/// The lock screen's surface: gone with its component, and the session
/// stays locked behind the lock's solid colour.
#[test]
fn a_lock_surface_goes_with_the_first_frame_after_its_component_ends_and_the_session_stays_locked()
{
    let mut world = World::new(60_000);
    let mut locker = world.shell(ShellRole::Lock);
    world.as_guest(&mut locker, |world| {
        let lock = world.lock();
        let _surface = world.lock_surface(&lock, BLUE);
        world.until_session(|session| session.desktop().is_locked(), "the lock");
    });
    gone_with_the_next_frame(&mut world, locker, &[BLUE_READ]);
    assert!(world.session.desktop().is_locked());
}

/// Verifies: REQ-COMPOSITOR-2. Technique: state-transition. Oracle: observation.
///
/// The pointer's image a client set over its window.
#[test]
fn a_cursor_s_image_goes_with_the_first_frame_after_its_client_ends() {
    let mut world = World::new(60_000);
    let mut guest = world.guest();
    world.as_guest(&mut guest, |world| {
        let (_seat, _keyboard, pointer) = world.seat();
        let window = world.shown(200, 160, GREEN);
        world.point(100.0, 100.0);
        let serial = world.told.entered.expect("the pointer entered");
        let cursor = world.bare();
        pointer.set_cursor(serial, Some(&cursor), 0, 0);
        world.show(&cursor, 4, 4, BLUE);
        drawn(world, &window.surface);
    });
    gone_with_the_next_frame(&mut world, guest, &[GREEN_READ, BLUE_READ]);
}

/// Verifies: REQ-COMPOSITOR-2. Technique: state-transition. Oracle: observation.
///
/// The icon of a drag the client started from its window, drawn at the
/// pointer by the compositor.
#[test]
fn a_drag_s_icon_goes_with_the_first_frame_after_its_client_ends() {
    let mut world = World::new(60_000);
    let mut guest = world.guest();
    world.as_guest(&mut guest, |world| {
        let (seat, _keyboard, _pointer) = world.seat();
        let handle = world.handle();
        let manager: WlDataDeviceManager = world.bind("wl_data_device_manager", 3);
        let device = manager.get_data_device(&seat, &handle, ());
        let window = world.shown(200, 160, GREEN);
        world.point(100.0, 100.0);
        world.button(BTN_LEFT, true);
        let serial = world.told.pressed.expect("the press's serial");
        let source = manager.create_data_source(&handle, ());
        source.offer("text/plain;charset=utf-8".to_owned());
        source.set_actions(DndAction::Copy);
        let icon = world.bare();
        device.start_drag(Some(&source), &window.surface, Some(&icon), serial);
        world.show(&icon, 8, 8, BLUE);
        drawn(world, &icon);
    });
    gone_with_the_next_frame(&mut world, guest, &[GREEN_READ, BLUE_READ]);
}

/// Verifies: REQ-COMPOSITOR-2. Technique: state-transition. Oracle: observation.
///
/// The breaker: a copy of the client's end of its connection, as a process
/// it forked would hold, keeps the connection -- and so its window --
/// through a frame another client asks for; the copy closed, the first
/// frame after it takes the picture.
#[test]
fn a_client_whose_connection_a_copy_still_holds_keeps_its_picture_until_the_copy_closes() {
    let mut world = World::new(60_000);
    let (client, server) = UnixStream::pair().expect("a socket pair");
    world
        .session
        .insert_client(server)
        .expect("the client served");
    let copy = client.try_clone().expect("a copy of the client's end");
    let mut guest = world.guest_on(client);
    world.as_guest(&mut guest, |world| {
        let _window = world.shown(100, 80, GREEN);
    });
    idle(&mut world);
    assert!(pixels_of(&mut world, GREEN_READ) > 0, "the window shown");
    drop(guest);
    // Another client's window drawn: the session still serves the first
    // client, and its window is still among the desktop's, and shown.
    let (drawn_before, _) = frames(&world.session);
    let _other = world.shown(20, 20, RED);
    assert!(
        frames(&world.session).0 > drawn_before,
        "a frame drawn since"
    );
    assert!(
        pixels_of(&mut world, RED_READ) > 0,
        "the other window shown"
    );
    assert_eq!(
        world.session.desktop().windows().len(),
        2,
        "the window kept beside the other"
    );
    assert!(
        pixels_of(&mut world, GREEN_READ) > 0,
        "the window still shown"
    );
    // The copy closed: the connection ends, and the picture with it.
    gone_with_the_next_frame(&mut world, copy, &[GREEN_READ]);
}

/// Verifies: M22.320, M22.426. Technique: decision-table (no part, each
/// part alone, both). Oracle: specification (`session::Detail`: each part
/// asked for is on and said, the attribution first; one not asked for
/// stays off and is not said).
#[test]
fn the_detail_asked_at_the_start_switches_on_its_parts_alone() {
    for (attribution, diagnosis) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut world = World::new(60_000);
        world.session.take_said();
        world.session.set_detail(Detail {
            attribution,
            diagnosis,
        });
        assert_eq!(world.session.desktop().is_attributing(), attribution);
        assert_eq!(world.session.is_diagnosing(), diagnosis);
        let said: Vec<(Priority, String)> = world.session.take_said();
        let mut expected = Vec::new();
        if attribution {
            expected.push((
                Priority::Notice,
                "the attribution of frames to whom they are for is on".to_owned(),
            ));
        }
        if diagnosis {
            expected.push((
                Priority::Notice,
                "the diagnosis of clients' ends and of each frame is on".to_owned(),
            ));
        }
        assert_eq!(said, expected, "{attribution} {diagnosis}");
    }
}

/// Verifies: REQ-COMPOSITOR-2. Technique: state-transition. Oracle: specification.
///
/// The diagnosis (measurement 0329): switched on, the end of a client is
/// said at the journal's debug level by its process, then the surfaces
/// with a picture destroyed with it and the frame asked for, then the
/// frame drawn without them -- its time, damage, pixels and elements;
/// switched off, as the session starts, none of it is said.
#[test]
fn the_diagnosis_says_an_end_its_pictures_and_the_frame_only_while_it_is_on() {
    let mut world = World::new(60_000);
    let pid = std::process::id();
    for on in [false, true] {
        world.session.set_diagnosing(on);
        assert_eq!(world.session.is_diagnosing(), on);
        let mut guest = world.guest();
        world.as_guest(&mut guest, |world| {
            let _window = world.shown(100, 80, GREEN);
        });
        idle(&mut world);
        let switched = world.session.take_said();
        let now = if on { "on" } else { "off" };
        assert!(
            switched.contains(&(
                Priority::Notice,
                format!("the diagnosis of clients' ends and of each frame is {now}")
            )),
            "{switched:?}"
        );
        gone_with_the_next_frame(&mut world, guest, &[GREEN_READ]);
        let debug: Vec<String> = world
            .session
            .take_said()
            .into_iter()
            .filter(|(priority, _)| *priority == Priority::Debug)
            .map(|(_, line)| line)
            .collect();
        if !on {
            assert_eq!(debug, Vec::<String>::new());
            continue;
        }
        assert_eq!(debug.len(), 3, "{debug:?}");
        assert_eq!(
            debug[0],
            format!("the client of process {pid} ended its connection")
        );
        assert_eq!(debug[1], "1 surface(s) showing a picture destroyed");
        assert!(
            debug[2].starts_with(&format!("a frame of {NAME} drawn in "))
                && debug[2].contains(" us: ")
                && debug[2].ends_with(" element(s)"),
            "{debug:?}"
        );
    }
}
