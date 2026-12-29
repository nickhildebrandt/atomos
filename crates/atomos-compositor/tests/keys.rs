// SPDX-License-Identifier: GPL-3.0-or-later

//! Keys resolved once, in the compositor (`atomos_keys_v1`): a client that
//! asks hears each key resolved and composed immediately before its
//! `wl_keyboard.key` -- a dead key and the compose key composing, Unicode
//! entry by Ctrl+Shift+U, a key that breaks a sequence typing both -- and
//! the composer starts anew where the focus moves, the layout changes or
//! the session leaves the front of its seat.

mod common;

use atomos_compositor::input::keyboard::Keyboard;
use atomos_compositor::session::Session;

use common::devices::FakeDevices;
use common::keyboard::{de, de_and_us};
use common::logind::{Keeping, LogindStandIn, Say, said_by_logind, seat_with, system_bus};
use common::world::{HEIGHT, WIDTH, World, stepped_headless};

/// The kernel's numbers of the keys the tests press.
const KEY_1: u32 = 2;
const KEY_6: u32 = 7;
const KEY_0: u32 = 11;
const KEY_E: u32 = 18;
const KEY_Q: u32 = 16;
const KEY_U: u32 = 22;
const KEY_A: u32 = 30;
const KEY_F: u32 = 33;
const KEY_GRAVE: u32 = 41;
const KEY_LEFTSHIFT: u32 = 42;
const KEY_LEFTCTRL: u32 = 29;
const KEY_LEFTALT: u32 = 56;
const KEY_SPACE: u32 = 57;
const KEY_COMPOSE: u32 = 127;

/// A world on `keyboard` -- `de()`, whose key left of 1 is the dead
/// circumflex and whose Menu key composes, or `de_and_us()`.
fn on(keyboard: Keyboard) -> World {
    let (screen, clock) = stepped_headless(WIDTH, HEIGHT, 60_000);
    World::serving_stepped(
        Session::new(screen, keyboard, None).expect("a session"),
        clock,
    )
}

/// `world`'s client seated, its keys resolved, with a window shown and
/// focused; what it heard so far taken.
fn resolving(world: &mut World) {
    let (_seat, keyboard, _pointer) = world.seat();
    let _resolving = world.resolving(&keyboard);
    let _window = world.shown(40, 30, 0xff00_ff00);
    let _ = world.told.take_heard();
}

/// The lines of the keys `world`'s client heard since the last call: each
/// resolved key, composition and `wl_keyboard.key`.
fn heard_keys(world: &mut World) -> Vec<String> {
    world.pump();
    world
        .told
        .take_heard()
        .into_iter()
        .filter(|line| {
            line.starts_with("resolved ")
                || line.starts_with("composing ")
                || line.starts_with("key ")
        })
        .collect()
}

/// What the presses among `lines` typed, in order.
fn typed_by_presses(lines: &[String]) -> String {
    lines
        .iter()
        .zip(lines.iter().skip(1))
        .filter(|(_, next)| next.ends_with(" pressed"))
        .filter_map(|(line, _)| line.strip_prefix("resolved "))
        .filter_map(|line| {
            let quoted = &line[line.find('"')?..];
            quoted
                .strip_prefix('"')?
                .strip_suffix('"')
                .map(str::to_owned)
        })
        .collect()
}

#[test]
fn a_dead_key_and_the_next_are_told_composed_before_each_key() {
    let mut world = on(de());
    resolving(&mut world);
    world.tap(KEY_GRAVE);
    world.tap(KEY_E);
    assert_eq!(
        heard_keys(&mut world),
        [
            "composing \"^\"",
            "resolved 41 0xfe52 0xfe52 0x0 0x0 composer \"\"",
            "key 41 pressed",
            "resolved 41 0xfe52 0xfe52 0x0 0x0 composer \"\"",
            "key 41 released",
            "composing \"\"",
            "resolved 18 0x65 0x65 0x0 0x0 composer \"\u{ea}\"",
            "key 18 pressed",
            "resolved 18 0x65 0x65 0x0 0x0 composer \"\"",
            "key 18 released",
        ]
    );
}

#[test]
fn a_dead_key_and_a_key_it_does_not_compose_with_type_both() {
    let mut world = on(de());
    resolving(&mut world);
    world.tap(KEY_GRAVE);
    world.tap(KEY_Q);
    let lines = heard_keys(&mut world);
    assert_eq!(typed_by_presses(&lines), "^q");
    assert!(
        lines.contains(&String::from("resolved 16 0x71 0x71 0x0 0x0 client \"^q\"")),
        "{lines:?}"
    );
}

#[test]
fn the_compose_key_composes_and_shows_its_middle_dot_meanwhile() {
    let mut world = on(de());
    resolving(&mut world);
    for key in [KEY_COMPOSE, KEY_A, KEY_E] {
        world.tap(key);
    }
    let lines = heard_keys(&mut world);
    assert_eq!(typed_by_presses(&lines), "\u{e6}");
    let composing: Vec<&String> = lines
        .iter()
        .filter(|line| line.starts_with("composing "))
        .collect();
    assert_eq!(
        composing,
        ["composing \"\u{b7}\"", "composing \"a\"", "composing \"\""]
    );
}

#[test]
fn ctrl_shift_u_and_digits_type_the_code_point_s_character() {
    let mut world = World::new(60_000);
    resolving(&mut world);
    world.key(KEY_LEFTCTRL, true);
    world.key(KEY_LEFTSHIFT, true);
    world.tap(KEY_U);
    world.key(KEY_LEFTSHIFT, false);
    world.key(KEY_LEFTCTRL, false);
    for key in [KEY_1, KEY_F, KEY_6, KEY_0, KEY_0, KEY_SPACE] {
        world.tap(key);
    }
    let lines = heard_keys(&mut world);
    assert_eq!(typed_by_presses(&lines), "\u{1f600}");
    let composing: Vec<&str> = lines
        .iter()
        .filter_map(|line| line.strip_prefix("composing "))
        .collect();
    assert_eq!(
        composing,
        [
            "\"u\"",
            "\"u1\"",
            "\"u1f\"",
            "\"u1f6\"",
            "\"u1f60\"",
            "\"u1f600\"",
            "\"\""
        ]
    );
    // Control's own press is the client's, and Space's the composer's.
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("resolved 29 0xffe3 0xffe3 0x0 0x0 client")),
        "{lines:?}"
    );
    assert!(
        lines.contains(&String::from(
            "resolved 57 0x20 0x20 0x0 0x0 composer \"\u{1f600}\""
        )),
        "{lines:?}"
    );
}

#[test]
fn the_composer_starts_anew_for_the_window_the_focus_moves_to() {
    let mut world = on(de());
    let (_seat, keyboard, _pointer) = world.seat();
    let _resolving = world.resolving(&keyboard);
    let _first = world.shown(40, 30, 0xff00_ff00);
    world.tap(KEY_GRAVE);
    // A second window takes the focus with the dead key pending.
    let _second = world.shown(40, 30, 0xff00_00ff);
    let _ = world.told.take_heard();
    world.tap(KEY_E);
    let lines = heard_keys(&mut world);
    assert_eq!(typed_by_presses(&lines), "e");
    assert!(
        !lines.iter().any(|line| line.starts_with("composing ")),
        "{lines:?}"
    );
}

#[test]
fn a_composition_pending_ends_where_the_layout_changes() {
    let mut world = on(de_and_us());
    resolving(&mut world);
    world.tap(KEY_GRAVE);
    let lines = heard_keys(&mut world);
    assert!(
        lines.contains(&String::from("composing \"^\"")),
        "{lines:?}"
    );
    // Alt and Shift together: the US layout, and the dead key's sequence
    // ends with the layout it was begun in, told as nothing pending.
    world.key(KEY_LEFTALT, true);
    world.key(KEY_LEFTSHIFT, true);
    world.key(KEY_LEFTSHIFT, false);
    world.key(KEY_LEFTALT, false);
    let lines = heard_keys(&mut world);
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.starts_with("composing "))
            .collect::<Vec<_>>(),
        ["composing \"\""]
    );
    // The next key types itself alone.
    world.tap(KEY_E);
    let lines = heard_keys(&mut world);
    assert!(
        lines.contains(&String::from("resolved 18 0x65 0x65 0x0 0x0 client \"e\"")),
        "{lines:?}"
    );
}

#[test]
fn a_composition_pending_ends_where_the_session_leaves_the_front() {
    let bus = system_bus();
    let stand_in = LogindStandIn::start(&bus, Keeping::default());
    let mut world = World::on_seat(seat_with(&bus, FakeDevices::none()));
    resolving(&mut world);
    world.tap(KEY_COMPOSE);
    assert!(
        heard_keys(&mut world).contains(&String::from("composing \"\u{b7}\"")),
        "the compose key pending"
    );
    // The keyboards taken away with the sequence pending: the focus
    // leaves the window, which drops what it shows, and the composer
    // starts anew.
    stand_in.say(Say::Active(false, true));
    let _said = said_by_logind(&mut world.session);
    stand_in.say(Say::Active(true, true));
    let _said = said_by_logind(&mut world.session);
    let _ = world.told.take_heard();
    // Back, the next keys type themselves alone.
    world.tap(KEY_A);
    world.tap(KEY_E);
    let lines = heard_keys(&mut world);
    assert_eq!(typed_by_presses(&lines), "ae");
    assert!(
        !lines.iter().any(|line| line.starts_with("composing ")),
        "{lines:?}"
    );
}
