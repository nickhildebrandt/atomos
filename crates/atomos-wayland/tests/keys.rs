// SPDX-License-Identifier: Apache-2.0

//! `atomos_keys_v1`: a key the compositor resolved is told to the
//! `atomos_keyboard_v1` of each keyboard of the focused client that asked
//! for one, immediately before that keyboard's `wl_keyboard.key`, the
//! composition first where the key changed it; a keyboard that did not ask
//! hears `wl_keyboard` alone, a second resolver of one keyboard is the
//! protocol's error, and a released keyboard's resolver is told nothing.

mod common;

use atomos_wayland::seat::{ResolvedKey, SEAT_VERSION};
use atomos_wayland_protocols::atomos_keys::client::atomos_keyboard_v1::{
    self, AtomosKeyboardV1, Handling, Modifier,
};
use atomos_wayland_protocols::atomos_keys::client::atomos_keys_v1::AtomosKeysV1;
use atomos_wayland_protocols::atomos_keys::server::atomos_keyboard_v1 as server;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface as ServerSurface;
use wayland_client::protocol::wl_keyboard::{self, WlKeyboard};
use wayland_client::protocol::wl_seat::WlSeat;
use wayland_client::{Proxy as _, WEnum};

use common::World;
use common::client::Event;

/// The e of a dead circumflex and an e, as the compositor resolves it.
fn e_composed() -> ResolvedKey {
    ResolvedKey {
        keysym: 0x65,
        latin_keysym: 0x65,
        modifiers: server::Modifier::NUM_LOCK,
        consumed: server::Modifier::empty(),
        handling: server::Handling::Composer,
        text: String::from("\u{ea}"),
        composing: Some(String::new()),
    }
}

/// What a client heard of its keyboards: each resolved key, composition
/// and `wl_keyboard.key` as a line, in order.
fn lines(events: Vec<Event>) -> Vec<String> {
    events
        .into_iter()
        .filter_map(|event| match event {
            Event::Resolved(
                _,
                atomos_keyboard_v1::Event::Key {
                    key,
                    keysym,
                    latin_keysym,
                    modifiers,
                    consumed,
                    handling,
                    text,
                },
            ) => Some(format!(
                "resolved {key} {keysym:#x} {latin_keysym:#x} {modifiers:?} {consumed:?} {handling:?} {text:?}"
            )),
            Event::Resolved(_, atomos_keyboard_v1::Event::Composing { text }) => {
                Some(format!("composing {text:?}"))
            }
            Event::Keyboard(
                keyboard,
                wl_keyboard::Event::Key {
                    key, state, time, ..
                },
            ) => Some(format!(
                "key {} {key} {time} {state:?}",
                keyboard.protocol_id()
            )),
            _ => None,
        })
        .collect()
}

/// A seat bound with a keyboard, the keyboard's keys resolved, and a
/// surface with the keyboard's focus.
fn resolving(world: &mut World) -> (WlSeat, WlKeyboard, AtomosKeyboardV1, ServerSurface) {
    let seat: WlSeat = world.bind(SEAT_VERSION);
    let keyboard = seat.get_keyboard(&world.queue(), ());
    let keys: AtomosKeysV1 = world.bind(1);
    let resolver = keys.get_keyboard(&keyboard, &world.queue(), ());
    let surface = world.surface();
    let on_server: ServerSurface = world.on_server(&surface);
    world.server.seat.set_keyboard_focus(Some(&on_server));
    let _ = world.heard();
    (seat, keyboard, resolver, on_server)
}

#[test]
fn a_key_resolved_is_told_immediately_before_its_wl_keyboard_key() {
    let mut world = World::new();
    let (_seat, keyboard, _resolver, _surface) = resolving(&mut world);
    let id = keyboard.id().protocol_id();
    let seat = &world.server.seat;
    assert!(seat.key(7, 18, true, &e_composed()).is_some());
    let released = ResolvedKey {
        text: String::new(),
        composing: None,
        ..e_composed()
    };
    assert!(seat.key(8, 18, false, &released).is_some());
    let heard = lines(world.heard());
    let modifiers = WEnum::Value(Modifier::NUM_LOCK);
    let none = WEnum::Value(Modifier::empty());
    let composer = WEnum::Value(Handling::Composer);
    assert_eq!(
        heard,
        [
            String::from("composing \"\""),
            format!("resolved 18 0x65 0x65 {modifiers:?} {none:?} {composer:?} \"\u{ea}\""),
            format!(
                "key {id} 18 7 {:?}",
                WEnum::Value(wl_keyboard::KeyState::Pressed)
            ),
            format!("resolved 18 0x65 0x65 {modifiers:?} {none:?} {composer:?} \"\""),
            format!(
                "key {id} 18 8 {:?}",
                WEnum::Value(wl_keyboard::KeyState::Released)
            ),
        ]
    );
    world.assert_served();
}

#[test]
fn a_keyboard_that_asked_for_nothing_hears_wl_keyboard_alone() {
    let mut world = World::new();
    let (seat, keyboard, _resolver, _surface) = resolving(&mut world);
    let plain = seat.get_keyboard(&world.queue(), ());
    let _ = world.heard();
    assert!(
        world
            .server
            .seat
            .key(1, 30, true, &common::server::unresolved_key())
            .is_some()
    );
    let heard = lines(world.heard());
    let pressed = WEnum::Value(wl_keyboard::KeyState::Pressed);
    let none = WEnum::Value(Modifier::empty());
    let client = WEnum::Value(Handling::Client);
    // One resolved key, before the asking keyboard's key alone.
    let resolved = format!("resolved 30 0x0 0x0 {none:?} {none:?} {client:?} \"\"");
    let ours = format!("key {} 30 1 {pressed:?}", keyboard.id().protocol_id());
    let theirs = format!("key {} 30 1 {pressed:?}", plain.id().protocol_id());
    assert_eq!(heard.len(), 3, "{heard:?}");
    let at = |line: &String| heard.iter().position(|heard| heard == line);
    assert_eq!(at(&resolved).map(|at| at + 1), at(&ours), "{heard:?}");
    assert!(at(&theirs).is_some(), "{heard:?}");
    world.assert_served();
}

#[test]
fn a_composition_ended_without_a_key_is_told_to_the_focused_client_alone() {
    let mut world = World::new();
    let (_seat, _keyboard, _resolver, _surface) = resolving(&mut world);
    let mut seated = world.seated_neighbour();
    let keys: AtomosKeysV1 = world.neighbour_bind(&mut seated, 1);
    let handle = seated.neighbour.queue();
    let _theirs = keys.get_keyboard(&seated.keyboard, &handle, ());
    let _ = world.neighbour_heard(&mut seated.neighbour);
    world.server.seat.set_composing("u1f");
    assert_eq!(lines(world.heard()), ["composing \"u1f\""]);
    assert_eq!(
        lines(world.neighbour_heard(&mut seated.neighbour)),
        Vec::<String>::new()
    );
    // Without the focus, no one is told.
    world.server.seat.set_keyboard_focus(None);
    world.server.seat.set_composing("");
    assert_eq!(lines(world.heard()), Vec::<String>::new());
    world.assert_served();
    world.assert_neighbour_served(&mut seated.neighbour);
}

#[test]
fn a_text_the_wire_cannot_carry_is_told_as_empty() {
    let mut world = World::new();
    let (_seat, _keyboard, _resolver, _surface) = resolving(&mut world);
    let nul = ResolvedKey {
        text: String::from("a\0b"),
        composing: Some(String::from("\0")),
        ..common::server::unresolved_key()
    };
    assert!(world.server.seat.key(1, 30, true, &nul).is_some());
    let heard = lines(world.heard());
    assert_eq!(heard[0], "composing \"\"");
    assert!(heard[1].ends_with(" \"\""), "{heard:?}");
    world.assert_served();
}

#[test]
fn a_second_resolver_of_one_keyboard_is_refused() {
    let mut world = World::new();
    let (_seat, keyboard, _resolver, _surface) = resolving(&mut world);
    let keys: AtomosKeysV1 = world.bind(1);
    let _second = keys.get_keyboard(&keyboard, &world.queue(), ());
    let message = world.assert_refused("atomos_keys_v1", 0);
    assert_eq!(message, "the keyboard's keys are resolved for it already");
}

#[test]
fn a_resolver_destroyed_frees_its_keyboard_for_another_and_the_global_may_go() {
    let mut world = World::new();
    let (_seat, keyboard, resolver, _surface) = resolving(&mut world);
    resolver.destroy();
    let keys: AtomosKeysV1 = world.bind(1);
    let _again = keys.get_keyboard(&keyboard, &world.queue(), ());
    // The global unbound, its keyboard goes on.
    keys.destroy();
    world.assert_served();
    assert!(
        world
            .server
            .seat
            .key(1, 30, true, &common::server::unresolved_key())
            .is_some()
    );
    let heard = lines(world.heard());
    assert_eq!(heard.len(), 2, "{heard:?}");
    assert!(heard[0].starts_with("resolved 30 "), "{heard:?}");
    world.assert_served();
}

#[test]
fn a_released_keyboard_s_resolver_is_told_nothing_more() {
    let mut world = World::new();
    let (_seat, keyboard, resolver, _surface) = resolving(&mut world);
    keyboard.release();
    world.assert_served();
    let _ = world
        .server
        .seat
        .key(1, 30, true, &common::server::unresolved_key());
    world.server.seat.set_composing("^");
    assert_eq!(lines(world.heard()), Vec::<String>::new());
    resolver.destroy();
    world.assert_served();
}
