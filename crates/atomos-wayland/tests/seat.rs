// SPDX-License-Identifier: Apache-2.0

//! `wl_seat`, `wl_keyboard` and `wl_pointer` over a socket pair: what each
//! version is told, the keymap's file, keys and modifiers sent to the
//! focused client alone, the pointer's entries, buttons and scrolling, the
//! cursor a client asks for, and every error and bound.

mod common;

use std::fs::File;
use std::io::Read as _;
use std::os::unix::fs::FileExt as _;

use atomos_wayland::geometry::Point;
use atomos_wayland::quota;
use atomos_wayland::seat::{AxisFrame, AxisValue, CursorImage, Modifiers, SEAT_VERSION};
use atomos_wayland_harness::{KEYMAP, REPEAT};
use atomos_wayland_protocols::wayland::server::wl_pointer::AxisSource;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface as ServerSurface;
use atomos_wayland_server::Resource as _;
use wayland_client::Proxy as _;
use wayland_client::WEnum;
use wayland_client::protocol::wl_keyboard::{self, WlKeyboard};
use wayland_client::protocol::wl_pointer::Axis;
use wayland_client::protocol::wl_pointer::{self, WlPointer};
use wayland_client::protocol::wl_seat::{self, WlSeat};

use common::World;
use common::client::Event;

/// The events of `wl_keyboard` the client heard, in order.
fn keyboard_events(events: Vec<Event>) -> Vec<wl_keyboard::Event> {
    events
        .into_iter()
        .filter_map(|event| match event {
            Event::Keyboard(_, event) => Some(event),
            _ => None,
        })
        .collect()
}

/// The events of `wl_pointer` the client heard, in order.
fn pointer_events(events: Vec<Event>) -> Vec<wl_pointer::Event> {
    events
        .into_iter()
        .filter_map(|event| match event {
            Event::Pointer(_, event) => Some(event),
            _ => None,
        })
        .collect()
}

/// A seat bound again at `version`, with a keyboard and a pointer, and a
/// surface on the server's side: what each test of focus starts from.
fn seated(world: &mut World, version: u32) -> (WlKeyboard, WlPointer, ServerSurface) {
    let seat: WlSeat = world.bind(version);
    let keyboard = seat.get_keyboard(&world.queue(), ());
    let pointer = seat.get_pointer(&world.queue(), ());
    let surface = world.surface();
    let on_server: ServerSurface = world.on_server(&surface);
    let _ = world.heard();
    (keyboard, pointer, on_server)
}

#[test]
fn a_seat_has_a_keyboard_and_a_pointer_and_is_named_from_version_two() {
    let mut world = World::new();
    for version in 1..=SEAT_VERSION {
        let _seat: WlSeat = world.bind(version);
        let heard: Vec<_> = world
            .heard()
            .into_iter()
            .filter_map(|event| match event {
                Event::Seat(_, event) => Some(event),
                _ => None,
            })
            .collect();
        assert!(matches!(
            heard[0],
            wl_seat::Event::Capabilities { capabilities: WEnum::Value(capabilities) }
                if capabilities == wl_seat::Capability::Keyboard | wl_seat::Capability::Pointer
        ));
        if version >= 2 {
            assert!(
                matches!(&heard[1], wl_seat::Event::Name { name } if name == "seat0"),
                "version {version}: {heard:?}"
            );
        } else {
            assert_eq!(heard.len(), 1, "version 1 has no name: {heard:?}");
        }
    }
    world.assert_served();
}

#[test]
fn a_keyboard_is_handed_the_sealed_keymap_and_from_version_four_how_keys_repeat() {
    let mut world = World::new();
    for version in [1, 3, 4, 9, SEAT_VERSION] {
        let seat: WlSeat = world.bind(version);
        let _keyboard = seat.get_keyboard(&world.queue(), ());
        let heard = keyboard_events(world.heard());
        let wl_keyboard::Event::Keymap { format, fd, size } = &heard[0] else {
            panic!("the keymap first: {heard:?}");
        };
        assert_eq!(*format, WEnum::Value(wl_keyboard::KeymapFormat::XkbV1));
        assert_eq!(*size as usize, KEYMAP.len() + 1);
        let file = File::from(fd.try_clone().expect("the descriptor again"));
        let mut text = vec![0; *size as usize];
        file.read_exact_at(&mut text, 0).expect("the keymap read");
        // Clients map it, and a client that reads it finds it from the
        // start.
        let mut read = Vec::new();
        (&file).read_to_end(&mut read).expect("the keymap read on");
        assert!(read.is_empty() || read == text);
        assert_eq!(text, [KEYMAP.as_bytes(), b"\0"].concat());
        // No client can change what every other client reads.
        assert!(file.write_at(b"!", 0).is_err());
        if version >= 4 {
            // From version 10 the compositor repeats, and the rate told is
            // nought, which keeps the client from repeating too.
            let rate = if version >= 10 { 0 } else { REPEAT.rate };
            assert!(
                matches!(
                    &heard[1..],
                    [wl_keyboard::Event::RepeatInfo { rate: told, delay }]
                        if (*told, *delay) == (rate, REPEAT.delay)
                ),
                "{heard:?}"
            );
        } else {
            assert_eq!(heard.len(), 1, "version {version}: {heard:?}");
        }
    }
    world.assert_served();
}

#[test]
fn the_focused_client_is_told_of_its_entry_its_keys_and_its_modifiers() {
    let mut world = World::new();
    let (_keyboard, _pointer, surface) = seated(&mut world, SEAT_VERSION);
    let seat = &world.server.seat;
    let unresolved = common::served::unresolved_key();
    // A key held before the focus came is in the entry's array.
    assert_eq!(seat.key(1, 30, true, &unresolved), None);
    seat.set_modifiers(Modifiers {
        depressed: 1,
        ..Modifiers::default()
    });
    seat.set_keyboard_focus(Some(&surface));
    assert_eq!(seat.keyboard_focus().as_ref(), Some(&surface));
    // The same focus again says nothing.
    seat.set_keyboard_focus(Some(&surface));
    let heard = keyboard_events(world.heard());
    assert_eq!(heard.len(), 2, "{heard:?}");
    let wl_keyboard::Event::Enter { serial, keys, .. } = &heard[0] else {
        panic!("an entry: {heard:?}");
    };
    assert_eq!(keys, &30_u32.to_ne_bytes().to_vec());
    assert!(matches!(
        heard[1],
        wl_keyboard::Event::Modifiers {
            serial: modifiers,
            mods_depressed: 1,
            mods_latched: 0,
            mods_locked: 0,
            group: 0,
        } if modifiers == *serial
    ));
    let seat = &world.server.seat;
    let released = seat.key(20, 30, false, &unresolved).expect("a client told");
    assert!(seat.key(21, 31, true, &unresolved).is_some());
    assert!(seat.is_held(31) && !seat.is_held(30));
    // A press of a key already held is not counted twice: it is the key's
    // repeat.
    assert!(seat.key(22, 31, true, &unresolved).is_some());
    seat.set_modifiers(Modifiers {
        locked: 2,
        group: 1,
        ..Modifiers::default()
    });
    // The same modifiers again say nothing.
    seat.set_modifiers(Modifiers {
        locked: 2,
        group: 1,
        ..Modifiers::default()
    });
    let heard = keyboard_events(world.heard());
    assert!(matches!(
        heard[0],
        wl_keyboard::Event::Key {
            serial,
            time: 20,
            key: 30,
            state: WEnum::Value(wl_keyboard::KeyState::Released),
        } if serial == u32::from(released)
    ));
    assert!(matches!(
        heard[1],
        wl_keyboard::Event::Key {
            key: 31,
            state: WEnum::Value(wl_keyboard::KeyState::Pressed),
            ..
        }
    ));
    assert!(matches!(
        heard[2],
        wl_keyboard::Event::Key {
            time: 22,
            key: 31,
            state: WEnum::Value(wl_keyboard::KeyState::Repeated),
            ..
        }
    ));
    assert!(matches!(
        heard[3],
        wl_keyboard::Event::Modifiers {
            mods_locked: 2,
            group: 1,
            ..
        }
    ));
    assert_eq!(heard.len(), 4, "{heard:?}");
    // Leaving says so; keys and modifiers then go nowhere.
    let seat = &world.server.seat;
    seat.set_keyboard_focus(None);
    assert_eq!(seat.key(30, 32, true, &unresolved), None);
    seat.set_modifiers(Modifiers::default());
    let heard = keyboard_events(world.heard());
    assert!(
        matches!(&heard[..], [wl_keyboard::Event::Leave { .. }]),
        "{heard:?}"
    );
    world.assert_served();
}

/// Verifies: M22.155. Technique: equivalence partitioning by the
/// keyboard's version (9 repeats itself, 10 hears repeats) and the key's
/// state. Oracle: `wl_keyboard`'s `key_state` and `key` texts of wayland
/// 1.26 (a repeat only after a press and before the release, and only
/// where the rate told was nought).
#[test]
fn a_held_key_s_repeats_are_told_to_keyboards_of_version_ten_and_older_ones_repeat_it_themselves() {
    let mut world = World::new();
    let (newer, _pointer, surface) = seated(&mut world, SEAT_VERSION);
    let older_seat: WlSeat = world.bind(9);
    let older = older_seat.get_keyboard(&world.queue(), ());
    let _ = world.heard();
    let seat = &world.server.seat;
    // No key held: nothing repeats.
    assert_eq!(seat.key_repeated(1, 30), None);
    seat.set_keyboard_focus(Some(&surface));
    let pressed = seat
        .key(2, 30, true, &common::served::unresolved_key())
        .expect("a client told");
    let repeated = seat.key_repeated(502, 30).expect("the key repeats");
    assert!(u32::from(repeated) > u32::from(pressed));
    let heard = world.heard();
    // Each key event a keyboard heard: its serial, time, key and state.
    let of = |keyboard: &WlKeyboard| -> Vec<(u32, u32, u32, wl_keyboard::KeyState)> {
        heard
            .iter()
            .filter_map(|event| match event {
                Event::Keyboard(
                    id,
                    wl_keyboard::Event::Key {
                        serial,
                        time,
                        key,
                        state: WEnum::Value(state),
                    },
                ) if *id == keyboard.id() => Some((*serial, *time, *key, *state)),
                _ => None,
            })
            .collect()
    };
    assert_eq!(
        of(&newer),
        [
            (u32::from(pressed), 2, 30, wl_keyboard::KeyState::Pressed),
            (
                u32::from(repeated),
                502,
                30,
                wl_keyboard::KeyState::Repeated
            ),
        ]
    );
    // The keyboard of version 9 heard the press alone: its client repeats.
    assert_eq!(
        of(&older),
        [(u32::from(pressed), 2, 30, wl_keyboard::KeyState::Pressed)]
    );
    let seat = &world.server.seat;
    // Another key not held does not repeat; the key let go no longer does.
    assert_eq!(seat.key_repeated(503, 31), None);
    assert!(
        seat.key(504, 30, false, &common::served::unresolved_key())
            .is_some()
    );
    assert_eq!(seat.key_repeated(505, 30), None);
    // Held with the focus nowhere, it repeats for no one.
    assert!(
        seat.key(506, 30, true, &common::served::unresolved_key())
            .is_some()
    );
    seat.set_keyboard_focus(None);
    assert_eq!(seat.key_repeated(507, 30), None);
    // Held when the focus was given afresh, it is no one's, and no repeat.
    seat.set_keyboard_focus_afresh(Some(&surface));
    assert_eq!(seat.key_repeated(508, 30), None);
    // Forgotten with the keyboards taken away, it repeats no more.
    assert!(
        seat.key(509, 31, true, &common::served::unresolved_key())
            .is_some()
    );
    seat.forget_keys();
    assert_eq!(seat.key_repeated(510, 31), None);
    // The client's keyboards all of version 9, its client repeats: the key
    // held repeats for no one, so that what repeats it stops.
    newer.release();
    let _ = world.heard();
    let seat = &world.server.seat;
    assert!(
        seat.key(511, 32, true, &common::served::unresolved_key())
            .is_some()
    );
    assert_eq!(seat.key_repeated(512, 32), None);
    let heard = keyboard_events(world.heard());
    assert!(
        !heard.iter().any(|event| matches!(
            event,
            wl_keyboard::Event::Key {
                state: WEnum::Value(wl_keyboard::KeyState::Repeated),
                time: 503..,
                ..
            }
        )),
        "{heard:?}"
    );
    world.assert_served();
}

/// Verifies: M22.155. Technique: state transition of a held key's repeat
/// as the keyboard's focus moves away and back. Oracle: a client that
/// repeats itself (`wl_keyboard` before version 10) stops at its
/// keyboard's `leave` and starts no repeat for the keys of an `enter`: a
/// key held as the focus moves repeats for nobody, one pressed after it
/// repeats where the focus is.
#[test]
fn a_key_held_as_the_focus_moves_repeats_for_nobody() {
    let mut world = World::new();
    let (_keyboard, _pointer, ours) = seated(&mut world, SEAT_VERSION);
    let seated = world.seated_neighbour();
    let seat = &world.server.seat;
    seat.set_keyboard_focus(Some(&ours));
    assert!(
        seat.key(1, 30, true, &common::served::unresolved_key())
            .is_some()
    );
    assert!(seat.key_repeated(501, 30).is_some());
    seat.set_keyboard_focus(Some(&seated.surface_on_server));
    assert_eq!(seat.key_repeated(531, 30), None);
    // Back where it was pressed, it repeats no more there either.
    seat.set_keyboard_focus(Some(&ours));
    assert_eq!(seat.key_repeated(561, 30), None);
    assert!(
        seat.key(562, 31, true, &common::served::unresolved_key())
            .is_some()
    );
    assert!(seat.key_repeated(1062, 31).is_some());
    let _ = seated.keyboard;
    let _ = seated.pointer;
    let _ = seated.surface;
    world.assert_served();
}

#[test]
fn keys_go_to_the_focused_client_alone_and_the_focus_moves_between_clients() {
    let mut world = World::new();
    let (_keyboard, _pointer, ours) = seated(&mut world, SEAT_VERSION);
    let mut seated = world.seated_neighbour();
    let _ = world.neighbour_heard(&mut seated.neighbour);
    world.server.seat.set_keyboard_focus(Some(&ours));
    assert!(
        world
            .server
            .seat
            .key(1, 30, true, &common::served::unresolved_key())
            .is_some()
    );
    assert!(
        keyboard_events(world.neighbour_heard(&mut seated.neighbour)).is_empty(),
        "a key of another client's"
    );
    let heard = keyboard_events(world.heard());
    assert_eq!(heard.len(), 3, "entry, modifiers and the key: {heard:?}");
    // The key is held: the neighbour's entry carries it.
    world
        .server
        .seat
        .set_keyboard_focus(Some(&seated.surface_on_server));
    assert!(matches!(
        &keyboard_events(world.heard())[..],
        [wl_keyboard::Event::Leave { .. }]
    ));
    let theirs = keyboard_events(world.neighbour_heard(&mut seated.neighbour));
    assert!(
        matches!(&theirs[0], wl_keyboard::Event::Enter { keys, .. } if keys == &30_u32.to_ne_bytes().to_vec()),
        "{theirs:?}"
    );
    // A keyboard's devices taken away: what was held is forgotten.
    world.server.seat.forget_keys();
    world.server.seat.set_keyboard_focus(Some(&ours));
    let heard = keyboard_events(world.heard());
    assert!(
        matches!(&heard[0], wl_keyboard::Event::Enter { keys, .. } if keys.is_empty()),
        "{heard:?}"
    );
    let _ = seated.keyboard;
    let _ = seated.pointer;
    let _ = seated.surface;
    world.assert_served();
}

/// Verifies: R18.6. Technique: boundary. Oracle: specification.
///
/// Roadmap M22.227 (input from before the protected dialog's first
/// frame thrown away). Boundary at the focus: a key held when the focus is
/// given afresh is in no entry and its release reaches no one; a key
/// pressed after it is heard, down and up.
#[test]
fn a_focus_given_afresh_hears_no_key_held_before_it_nor_its_release() {
    let mut world = World::new();
    let (_keyboard, _pointer, ours) = seated(&mut world, SEAT_VERSION);
    let mut seated = world.seated_neighbour();
    let _ = world.neighbour_heard(&mut seated.neighbour);
    world.server.seat.set_keyboard_focus(Some(&ours));
    assert!(
        world
            .server
            .seat
            .key(1, 30, true, &common::served::unresolved_key())
            .is_some()
    );
    let _ = world.heard();
    world
        .server
        .seat
        .set_keyboard_focus_afresh(Some(&seated.surface_on_server));
    let theirs = keyboard_events(world.neighbour_heard(&mut seated.neighbour));
    assert!(
        matches!(&theirs[0], wl_keyboard::Event::Enter { keys, .. } if keys.is_empty()),
        "{theirs:?}"
    );
    assert!(!world.server.seat.is_held(30));
    // The key held before repeats for nobody, goes up for nobody, and is
    // never pressed again until it was released.
    assert_eq!(
        world
            .server
            .seat
            .key(2, 30, true, &common::served::unresolved_key()),
        None
    );
    assert_eq!(
        world
            .server
            .seat
            .key(2, 30, false, &common::served::unresolved_key()),
        None
    );
    assert!(
        world
            .server
            .seat
            .key(3, 31, true, &common::served::unresolved_key())
            .is_some()
    );
    assert!(
        world
            .server
            .seat
            .key(4, 31, false, &common::served::unresolved_key())
            .is_some()
    );
    assert!(
        world
            .server
            .seat
            .key(5, 30, true, &common::served::unresolved_key())
            .is_some()
    );
    let theirs = keyboard_events(world.neighbour_heard(&mut seated.neighbour));
    let keys: Vec<(u32, wl_keyboard::KeyState)> = theirs
        .iter()
        .filter_map(|event| match event {
            wl_keyboard::Event::Key { key, state, .. } => {
                Some((*key, state.into_result().expect("a state")))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        keys,
        [
            (31, wl_keyboard::KeyState::Pressed),
            (31, wl_keyboard::KeyState::Released),
            (30, wl_keyboard::KeyState::Pressed),
        ]
    );
    let ours_heard = keyboard_events(world.heard());
    assert!(
        matches!(&ours_heard[..], [wl_keyboard::Event::Leave { .. }]),
        "the client that held the key before hears it left, and none of the key: {ours_heard:?}"
    );
    // Given afresh where it is already, nothing changes; a key held is
    // forgotten with the rest when the devices go.
    world
        .server
        .seat
        .set_keyboard_focus_afresh(Some(&seated.surface_on_server));
    assert!(keyboard_events(world.neighbour_heard(&mut seated.neighbour)).is_empty());
    assert!(world.server.seat.is_held(30));
    world.server.seat.set_keyboard_focus_afresh(Some(&ours));
    world.server.seat.forget_keys();
    assert!(
        world
            .server
            .seat
            .key(6, 30, true, &common::served::unresolved_key())
            .is_some()
    );
    let _ = seated.keyboard;
    let _ = seated.pointer;
    let _ = seated.surface;
    world.assert_served();
}

/// Verifies: R18.6. Technique: state-transition. Oracle: specification.
///
/// Roadmap M22.738 (keys held for the overview's component go to it
/// alone). Keys a compositor held back for a surface that will not have
/// them: a press withheld is in no client's entry and its release reaches
/// no one, and a press withheld and let go leaves its key held nowhere, so
/// that its next press is heard; a key the focused client was told went
/// down is not touched -- its release is its own, where the focus stays,
/// and its entry's where the focus moves.
#[test]
fn keys_withheld_are_in_no_entry_and_leave_the_keys_told_alone() {
    let mut world = World::new();
    let (_keyboard, _pointer, ours) = seated(&mut world, SEAT_VERSION);
    let mut seated = world.seated_neighbour();
    let _ = world.neighbour_heard(&mut seated.neighbour);
    world.server.seat.set_keyboard_focus(Some(&ours));
    assert!(
        world
            .server
            .seat
            .key(1, 30, true, &common::served::unresolved_key())
            .is_some()
    );
    assert!(
        world
            .server
            .seat
            .key(1, 33, true, &common::served::unresolved_key())
            .is_some()
    );
    let _ = world.heard();
    world.server.seat.withhold_key(31, true);
    world.server.seat.withhold_key(32, true);
    world.server.seat.withhold_key(32, false);
    // Told to ours: left alone, pressed or let go.
    world.server.seat.withhold_key(30, true);
    world.server.seat.withhold_key(33, false);
    assert!(keyboard_events(world.heard()).is_empty());
    assert!(world.server.seat.is_held(30));
    assert!(world.server.seat.is_held(33));
    assert!(!world.server.seat.is_held(31));
    // Where the focus stays, a key told goes up for it.
    assert!(
        world
            .server
            .seat
            .key(2, 33, false, &common::served::unresolved_key())
            .is_some()
    );
    world
        .server
        .seat
        .set_keyboard_focus(Some(&seated.surface_on_server));
    let theirs = keyboard_events(world.neighbour_heard(&mut seated.neighbour));
    assert!(
        matches!(&theirs[0], wl_keyboard::Event::Enter { keys, .. } if keys == &30_u32.to_ne_bytes()),
        "{theirs:?}"
    );
    assert_eq!(
        world
            .server
            .seat
            .key(3, 31, false, &common::served::unresolved_key()),
        None
    );
    assert!(
        world
            .server
            .seat
            .key(4, 30, false, &common::served::unresolved_key())
            .is_some()
    );
    assert!(
        world
            .server
            .seat
            .key(5, 32, true, &common::served::unresolved_key())
            .is_some()
    );
    let theirs = keyboard_events(world.neighbour_heard(&mut seated.neighbour));
    let keys: Vec<(u32, wl_keyboard::KeyState)> = theirs
        .iter()
        .filter_map(|event| match event {
            wl_keyboard::Event::Key { key, state, .. } => {
                Some((*key, state.into_result().expect("a state")))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        keys,
        [
            (30, wl_keyboard::KeyState::Released),
            (32, wl_keyboard::KeyState::Pressed),
        ]
    );
    let ours_heard = keyboard_events(world.heard());
    assert!(
        matches!(
            &ours_heard[..],
            [
                wl_keyboard::Event::Key { key: 33, .. },
                wl_keyboard::Event::Leave { .. }
            ]
        ),
        "{ours_heard:?}"
    );
    let _ = seated.keyboard;
    let _ = seated.pointer;
    let _ = seated.surface;
    world.assert_served();
}

#[test]
fn a_keyboard_and_a_pointer_made_by_the_focused_client_are_told_they_entered() {
    let mut world = World::new();
    let seat: WlSeat = world.bind(SEAT_VERSION);
    let surface = world.surface();
    let on_server: ServerSurface = world.on_server(&surface);
    world.server.seat.set_keyboard_focus(Some(&on_server));
    world
        .server
        .seat
        .set_pointer_focus(Some((&on_server, 3.0, 4.0)), 0);
    let _ = world.heard();
    let _keyboard = seat.get_keyboard(&world.queue(), ());
    let _pointer = seat.get_pointer(&world.queue(), ());
    let heard = world.heard();
    let keyboard = keyboard_events(heard);
    assert!(
        matches!(keyboard[2], wl_keyboard::Event::Enter { .. }),
        "keymap, repeat, entry and modifiers: {keyboard:?}"
    );
    assert_eq!(keyboard.len(), 4);
    world.pump();
    let _pointer2 = seat.get_pointer(&world.queue(), ());
    let pointer = pointer_events(world.heard());
    assert!(
        matches!(pointer[0], wl_pointer::Event::Enter { surface_x, surface_y, .. } if (surface_x, surface_y) == (3.0, 4.0)),
        "{pointer:?}"
    );
    assert!(matches!(pointer[1], wl_pointer::Event::Frame));
    world.assert_served();
}

#[test]
fn the_pointer_enters_moves_presses_and_leaves_each_version_told_its_frames() {
    for version in [1, 4, 5, SEAT_VERSION] {
        let mut world = World::new();
        let (_keyboard, _pointer, surface) = seated(&mut world, version);
        let seat = &world.server.seat;
        assert_eq!(seat.pointer_button(1, 0x110, true), None, "no focus yet");
        seat.set_pointer_focus(Some((&surface, 10.0, 20.5)), 2);
        // The same surface again is a motion.
        seat.set_pointer_focus(Some((&surface, 11.0, 21.5)), 3);
        let pressed = seat.pointer_button(4, 0x110, true).expect("told");
        assert!(seat.pointer_button(5, 0x110, false).is_some());
        seat.set_pointer_focus(None, 6);
        seat.pointer_motion(7, 1.0, 1.0);
        let heard = pointer_events(world.heard());
        let frames = usize::from(version >= 5);
        let mut expected = vec![("enter", 1 + frames)];
        expected.push(("motion", 1 + frames));
        expected.push(("button", 1 + frames));
        expected.push(("button", 1 + frames));
        expected.push(("leave", 1 + frames));
        let total: usize = expected.iter().map(|(_, count)| count).sum();
        assert_eq!(heard.len(), total, "version {version}: {heard:?}");
        assert!(
            matches!(heard[0], wl_pointer::Event::Enter { surface_x, surface_y, .. } if (surface_x, surface_y) == (10.0, 20.5))
        );
        assert!(heard.iter().any(|event| matches!(event, wl_pointer::Event::Motion { time: 3, surface_x, .. } if (*surface_x - 11.0).abs() < f64::EPSILON)));
        assert!(heard.iter().any(|event| matches!(event, wl_pointer::Event::Button { serial, time: 4, button: 0x110, state: WEnum::Value(wl_pointer::ButtonState::Pressed) } if *serial == u32::from(pressed))));
        assert!(matches!(
            heard[total - 1 - frames],
            wl_pointer::Event::Leave { .. }
        ));
        world.assert_served();
    }
}

/// Verifies: R16.4. Technique: partition. Oracle: specification.
///
/// The client a frame of scrolling names is one it was told to: the
/// compositor asks it whether it answers (roadmap M22.446). A client with
/// the pointer's focus but no `wl_pointer` of its own is told nothing, and
/// named by no frame.
#[test]
fn a_scroll_names_its_client_only_where_a_pointer_of_it_was_told() {
    let mut world = World::new();
    let seat: WlSeat = world.bind(SEAT_VERSION);
    let _keyboard = seat.get_keyboard(&world.queue(), ());
    let surface = world.surface();
    let on_server: ServerSurface = world.on_server(&surface);
    let _ = world.heard();
    let wheel = AxisFrame {
        source: Some(AxisSource::Wheel),
        vertical: AxisValue {
            value: 10.0,
            value120: 120,
            stop: false,
            inverted: false,
        },
        horizontal: AxisValue::default(),
    };
    let seat_state = &world.server.seat;
    seat_state.set_pointer_focus(Some((&on_server, 0.0, 0.0)), 1);
    assert_eq!(seat_state.pointer_axis(2, &wheel), None);
    // Its pointer taken, the same frame names it.
    let _pointer = seat.get_pointer(&world.queue(), ());
    let _ = world.heard();
    let client = on_server.client().map(|client| client.id());
    assert!(client.is_some());
    assert_eq!(world.server.seat.pointer_axis(3, &wheel), client);
    world.assert_served();
}

#[test]
fn a_scroll_is_told_as_each_version_knows_it() {
    let wheel = AxisFrame {
        source: Some(AxisSource::Wheel),
        vertical: AxisValue {
            value: 10.0,
            value120: 120,
            stop: false,
            inverted: false,
        },
        horizontal: AxisValue {
            value: -5.0,
            value120: -60,
            stop: false,
            inverted: true,
        },
    };
    let fingers = AxisFrame {
        source: Some(AxisSource::Finger),
        vertical: AxisValue {
            value: 0.0,
            value120: 0,
            stop: true,
            inverted: true,
        },
        horizontal: AxisValue::default(),
    };
    for version in [1, 5, 8, SEAT_VERSION] {
        let mut world = World::new();
        let (_keyboard, _pointer, surface) = seated(&mut world, version);
        let seat = &world.server.seat;
        // No surface with the focus: told no one.
        assert_eq!(seat.pointer_axis(1, &wheel), None);
        seat.set_pointer_focus(Some((&surface, 0.0, 0.0)), 1);
        let _ = world.heard();
        let seat = &world.server.seat;
        // The client told is the surface's, for each frame that says
        // something; a frame that says nothing is told no one.
        let client = surface.client().map(|client| client.id());
        assert!(client.is_some());
        assert_eq!(seat.pointer_axis(2, &wheel), client);
        assert_eq!(seat.pointer_axis(3, &fingers), client);
        assert_eq!(seat.pointer_axis(4, &AxisFrame::default()), None);
        let heard = pointer_events(world.heard());
        let has = |wanted: &dyn Fn(&wl_pointer::Event) -> bool| heard.iter().any(wanted);
        assert!(has(
            &|event| matches!(event, wl_pointer::Event::Axis { time: 2, axis: WEnum::Value(Axis::VerticalScroll), value } if (*value - 10.0).abs() < f64::EPSILON)
        ));
        assert!(has(
            &|event| matches!(event, wl_pointer::Event::Axis { axis: WEnum::Value(Axis::HorizontalScroll), value, .. } if (*value + 5.0).abs() < f64::EPSILON)
        ));
        assert_eq!(
            has(&|event| matches!(event, wl_pointer::Event::AxisSource { .. })),
            version >= 5,
            "version {version}"
        );
        assert_eq!(
            has(&|event| matches!(event, wl_pointer::Event::AxisStop { time: 3, .. })),
            version >= 5
        );
        // A whole click is a discrete step before version 8, and a part of
        // one is none; from 8 both are value120.
        assert_eq!(
            has(&|event| matches!(event, wl_pointer::Event::AxisDiscrete { discrete: 1, .. })),
            (5..8).contains(&version)
        );
        assert!(!has(&|event| matches!(
            event,
            wl_pointer::Event::AxisDiscrete {
                axis: WEnum::Value(Axis::HorizontalScroll),
                ..
            }
        )));
        assert_eq!(
            has(&|event| matches!(event, wl_pointer::Event::AxisValue120 { value120: -60, .. })),
            version >= 8
        );
        assert_eq!(
            has(&|event| matches!(
                event,
                wl_pointer::Event::AxisRelativeDirection {
                    direction: WEnum::Value(wl_pointer::AxisRelativeDirection::Inverted),
                    ..
                }
            )),
            version >= 9
        );
        let frames = heard
            .iter()
            .filter(|event| matches!(event, wl_pointer::Event::Frame))
            .count();
        assert_eq!(
            frames,
            if version >= 5 { 2 } else { 0 },
            "an empty frame says nothing"
        );
        world.assert_served();
    }
}

#[test]
fn a_cursor_is_taken_only_from_the_focused_client_for_its_latest_entry() {
    let mut world = World::new();
    let (_keyboard, pointer, surface) = seated(&mut world, SEAT_VERSION);
    let cursor = world.surface();
    // Before any entry: ignored.
    pointer.set_cursor(1, Some(&cursor), 1, 2);
    world.pump();
    assert_eq!(world.server.cursors, []);
    world
        .server
        .seat
        .set_pointer_focus(Some((&surface, 0.0, 0.0)), 1);
    let heard = pointer_events(world.heard());
    let wl_pointer::Event::Enter { serial, .. } = heard[0] else {
        panic!("an entry: {heard:?}");
    };
    pointer.set_cursor(serial.wrapping_sub(1), Some(&cursor), 1, 2);
    world.pump();
    assert!(world.server.cursors.is_empty(), "an older serial");
    pointer.set_cursor(serial, Some(&cursor), 1, 2);
    pointer.set_cursor(serial, None, 0, 0);
    world.pump();
    let on_server: ServerSurface = world.on_server(&cursor);
    assert_eq!(
        world.server.cursors,
        [
            CursorImage::Surface {
                surface: on_server,
                hotspot: Point::new(1, 2),
            },
            CursorImage::Hidden,
        ]
    );
    // The focus gone, the client's asking is not heard.
    world.server.seat.set_pointer_focus(None, 2);
    pointer.set_cursor(serial, None, 0, 0);
    world.pump();
    assert_eq!(world.server.cursors.len(), 2);
    world.assert_served();
}

#[test]
fn a_cursor_surface_of_another_role_is_the_protocol_s_role_error() {
    let mut world = World::new();
    let (_keyboard, pointer, _surface) = seated(&mut world, SEAT_VERSION);
    let window = world.window();
    pointer.set_cursor(0, Some(&window.surface), 0, 0);
    world.assert_refused("wl_pointer", wl_pointer::Error::Role as u32);
}

#[test]
fn asking_for_a_touch_screen_the_seat_never_had_is_its_missing_capability_error() {
    let mut world = World::new();
    let seat: WlSeat = world.bind(SEAT_VERSION);
    let _touch = seat.get_touch(&world.queue(), ());
    world.assert_refused("wl_seat", wl_seat::Error::MissingCapability as u32);
}

#[test]
fn a_client_making_more_seat_objects_than_it_may_is_ended_and_its_neighbour_is_not() {
    let mut world = World::new();
    let mut neighbour = world.neighbour();
    // The world's own binding counts.
    let seat: WlSeat = world.bind(SEAT_VERSION);
    for _ in 0..quota::SEAT_OBJECTS - 2 {
        let _keyboard = seat.get_keyboard(&world.queue(), ());
    }
    world.assert_served();
    let _pointer = seat.get_pointer(&world.queue(), ());
    world.assert_refused("wl_display", 2);
    world.assert_neighbour_served(&mut neighbour);
}

#[test]
fn seats_and_keyboards_past_the_bound_end_their_client_too() {
    let mut world = World::new();
    for _ in 0..quota::SEAT_OBJECTS - 1 {
        let _seat: WlSeat = world.bind(SEAT_VERSION);
    }
    world.assert_served();
    let _seat: WlSeat = world.bind(SEAT_VERSION);
    world.assert_refused("wl_display", 2);
    let mut world = World::new();
    let seat: WlSeat = world.bind(SEAT_VERSION);
    for _ in 0..quota::SEAT_OBJECTS - 2 {
        let _pointer = seat.get_pointer(&world.queue(), ());
    }
    world.assert_served();
    let _keyboard = seat.get_keyboard(&world.queue(), ());
    world.assert_refused("wl_display", 2);
}

#[test]
fn released_instances_are_forgotten_and_a_destroyed_focus_tells_nobody() {
    let mut world = World::new();
    let seat: WlSeat = world.bind(SEAT_VERSION);
    let keyboard = seat.get_keyboard(&world.queue(), ());
    let pointer = seat.get_pointer(&world.queue(), ());
    let surface = world.surface();
    let on_server: ServerSurface = world.on_server(&surface);
    keyboard.release();
    pointer.release();
    seat.release();
    world.pump();
    world.server.seat.set_keyboard_focus(Some(&on_server));
    world
        .server
        .seat
        .set_pointer_focus(Some((&on_server, 0.0, 0.0)), 0);
    surface.destroy();
    world.pump();
    assert!(!on_server.is_alive());
    let seat = &world.server.seat;
    assert_eq!(
        seat.key(1, 30, true, &common::served::unresolved_key()),
        None
    );
    assert_eq!(seat.pointer_button(1, 0x110, true), None);
    // Leaving a surface that is gone tells nobody, and fails nothing.
    seat.set_keyboard_focus(None);
    seat.set_pointer_focus(None, 2);
    let _ = keyboard.id();
    world.assert_served();
}
