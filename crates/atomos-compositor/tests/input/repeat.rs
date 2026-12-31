// SPDX-License-Identifier: GPL-3.0-or-later

//! A held key's repeats (roadmap M22.155, `wl_seat` version 10): kept by
//! the compositor for a client whose keyboard is of version 10, at GNOME's
//! delay and interval on the session's own clock, stopped when the key is
//! let go, another key is pressed -- a modifier among them --, the
//! keyboard's focus moves, or the client no longer holds it; never for a
//! modifier, a key the compositor took, or a client that repeats itself.

use atomos_compositor::input::repeat::{DELAY_US, INTERVAL_US};

use super::common::lock::{lock_client_at, lock_screen};
use super::common::world::{World, id};
use super::{KEY_A, KEY_LEFTMETA, KEY_LEFTSHIFT, KEY_UP, RED, keyboard};

/// `KEY_B`, as the kernel numbers it.
const KEY_B: u32 = 48;

/// A world whose client bound the seat at `version` and shows a window
/// with the keyboard's focus, nothing heard yet.
fn with_a_window_focused(version: u32) -> World {
    let mut world = World::new(60_000);
    let _seat = world.seat_at(version);
    let _window = world.shown(100, 60, RED);
    let _ = world.told.take_heard();
    world
}

/// The keyboard's lines heard once the session's clock is at `at_us`.
fn heard_at(world: &mut World, at_us: i64) -> Vec<String> {
    world.reach(at_us);
    world.pump();
    keyboard(world)
}

/// Whether `line` is a repeat of the key `code`.
fn is_repeat(line: &str, code: u32) -> bool {
    line.starts_with(&format!("key {code} repeated "))
}

/// Verifies: M22.155. Technique: boundary values on the session's clock.
/// Oracle: GNOME's `org.gnome.desktop.peripherals.keyboard` defaults
/// (`delay` 500, `repeat-interval` 30) and `wl_keyboard`'s version 10
/// (`repeat_info` with a rate of nought, then `repeated` keys).
#[test]
fn a_held_key_repeats_for_a_client_of_version_ten_from_gnome_s_delay_until_let_go() {
    let mut world = World::new(60_000);
    let _seat = world.seat_at(10);
    let heard = world.told.take_heard();
    assert!(heard.contains(&"repeat 0 500".to_owned()), "{heard:?}");
    let _window = world.shown(100, 60, RED);
    let _ = world.told.take_heard();
    let pressed_us = world.now_us();
    world.key(KEY_A, true);
    assert_eq!(keyboard(&mut world), ["key 30 pressed"]);
    // Not a microsecond before the delay.
    assert_eq!(
        heard_at(&mut world, pressed_us + DELAY_US - 1),
        Vec::<String>::new()
    );
    let first = heard_at(&mut world, pressed_us + DELAY_US);
    assert!(first.len() == 1 && is_repeat(&first[0], KEY_A), "{first:?}");
    assert_eq!(
        heard_at(&mut world, pressed_us + DELAY_US + INTERVAL_US - 1),
        Vec::<String>::new()
    );
    let second = heard_at(&mut world, pressed_us + DELAY_US + INTERVAL_US);
    assert!(
        second.len() == 1 && is_repeat(&second[0], KEY_A),
        "{second:?}"
    );
    // Each repeat its own serial, after the one before.
    assert_ne!(first, second);
    world.key(KEY_A, false);
    assert_eq!(keyboard(&mut world), ["key 30 released"]);
    assert_eq!(
        heard_at(&mut world, pressed_us + 10 * DELAY_US),
        Vec::<String>::new()
    );
}

/// Verifies: M22.155. Technique: decision table (modifier or not; the
/// newest key pressed). Oracle: `xkb_keymap_key_repeats` and Mutter's
/// native seat, which repeats the last key pressed alone.
#[test]
fn a_modifier_never_repeats_and_the_last_key_pressed_repeats_alone() {
    let mut world = with_a_window_focused(10);
    let start_us = world.now_us();
    world.key(KEY_LEFTSHIFT, true);
    let shifted = heard_at(&mut world, start_us + 2 * DELAY_US);
    assert_eq!(shifted, ["key 42 pressed", "modifiers 1 0 0 0"]);
    world.key(KEY_A, true);
    let a_us = world.now_us();
    let _ = keyboard(&mut world);
    assert!(
        heard_at(&mut world, a_us + DELAY_US)
            .iter()
            .all(|line| is_repeat(line, KEY_A))
    );
    // B pressed with A held: B repeats from its own delay, A no more.
    world.key(KEY_B, true);
    let b_us = world.now_us();
    assert_eq!(keyboard(&mut world), ["key 48 pressed"]);
    assert_eq!(
        heard_at(&mut world, b_us + DELAY_US - 1),
        Vec::<String>::new()
    );
    let b_repeats = heard_at(&mut world, b_us + DELAY_US);
    assert!(
        b_repeats.len() == 1 && is_repeat(&b_repeats[0], KEY_B),
        "{b_repeats:?}"
    );
    // B let go: A, still held, does not repeat again.
    world.key(KEY_B, false);
    let _ = keyboard(&mut world);
    assert_eq!(
        heard_at(&mut world, b_us + 4 * DELAY_US),
        Vec::<String>::new()
    );
}

/// Verifies: M22.155. Technique: equivalence partitioning by the client's
/// version. Oracle: `wl_keyboard.repeat_info` (a client of version 9 is
/// told GNOME's rate and repeats itself).
#[test]
fn a_client_of_version_nine_is_told_the_rate_and_hears_no_repeat() {
    let mut world = World::new(60_000);
    let _seat = world.seat_at(9);
    let heard = world.told.take_heard();
    // GNOME's rate, 1000 / 30 repeats a second, and its delay.
    assert!(heard.contains(&"repeat 33 500".to_owned()), "{heard:?}");
    let _window = world.shown(100, 60, RED);
    let _ = world.told.take_heard();
    let pressed_us = world.now_us();
    world.key(KEY_A, true);
    assert_eq!(
        heard_at(&mut world, pressed_us + 4 * DELAY_US),
        ["key 30 pressed"]
    );
}

/// Verifies: M22.155. Technique: state transition. Oracle: decision 0116
/// (a key whose press the compositor took never reaches a client) and
/// `wl_keyboard.key` (no repeat of a key not logically down).
#[test]
fn a_key_the_compositor_takes_and_a_key_whose_window_went_do_not_repeat() {
    let mut world = with_a_window_focused(10);
    let start_us = world.now_us();
    // Super and Up: the window maximised, Up never the client's.
    world.key(KEY_LEFTMETA, true);
    world.key(KEY_UP, true);
    let heard = heard_at(&mut world, start_us + 3 * DELAY_US);
    assert!(
        !heard.iter().any(|line| line.starts_with("key 103")),
        "{heard:?}"
    );
    world.key(KEY_UP, false);
    world.key(KEY_LEFTMETA, false);
    let _ = keyboard(&mut world);
    // A held as its window, the only one, goes: the keyboard's focus is
    // nowhere, the repeat finds no client holding the key, and stops.
    let mut world = World::new(60_000);
    let _seat = world.seat_at(10);
    let window = world.shown(100, 60, RED);
    world.key(KEY_A, true);
    let pressed_us = world.now_us();
    window.toplevel.destroy();
    window.surface.destroy();
    world.pump();
    let _ = world.told.take_heard();
    let after = heard_at(&mut world, pressed_us + 3 * DELAY_US);
    assert!(
        !after.iter().any(|line| line.contains("repeated")),
        "{after:?}"
    );
}

/// Verifies: M22.155. Technique: decision table (the key pressed while
/// another repeats: a modifier). Oracle: decision 0116 (what repeats is
/// the last key pressed; any press ends it, a modifier's too, which would
/// change midway what the held key types).
#[test]
fn a_modifier_pressed_while_a_key_repeats_stops_it() {
    let mut world = with_a_window_focused(10);
    world.key(KEY_A, true);
    let a_us = world.now_us();
    let _ = keyboard(&mut world);
    let first = heard_at(&mut world, a_us + DELAY_US);
    assert!(first.len() == 1 && is_repeat(&first[0], KEY_A), "{first:?}");
    world.key(KEY_LEFTSHIFT, true);
    assert_eq!(
        keyboard(&mut world),
        ["key 42 pressed", "modifiers 1 0 0 0"]
    );
    assert_eq!(
        heard_at(&mut world, a_us + 4 * DELAY_US),
        Vec::<String>::new()
    );
}

/// Verifies: M22.155. Technique: state transition of a held key's repeat
/// as the keyboard's focus moves: to another window as the one it was
/// pressed in closes -- Ctrl+W held --, and to the lock screen. Oracle: a
/// client that repeats itself (`wl_keyboard` before version 10) stops at
/// its keyboard's `leave` and starts no repeat for the keys of an `enter`:
/// a key held as the focus moves repeats for nobody, one pressed after it
/// repeats where the focus is.
#[test]
fn a_key_held_as_the_keyboard_s_focus_moves_repeats_for_nobody() {
    let mut world = World::new(60_000);
    let _seat = world.seat_at(10);
    let first = world.shown(100, 60, RED);
    let second = world.shown(100, 60, RED);
    world.key(KEY_A, true);
    let pressed_us = world.now_us();
    // Its window closes: the keyboard goes to the other.
    second.toplevel.destroy();
    second.surface.destroy();
    world.pump();
    let entered = keyboard(&mut world);
    let enter = format!("keyboard enter {}", id(&first.surface));
    assert!(
        entered.iter().any(|line| line.starts_with(&enter)),
        "{entered:?}"
    );
    let after = heard_at(&mut world, pressed_us + 3 * DELAY_US);
    assert!(
        !after.iter().any(|line| line.contains("repeated")),
        "{after:?}"
    );
    // A key pressed after the focus came repeats there.
    world.key(KEY_B, true);
    let b_us = world.now_us();
    let _ = keyboard(&mut world);
    let b_repeats = heard_at(&mut world, b_us + DELAY_US);
    assert!(
        b_repeats.len() == 1 && is_repeat(&b_repeats[0], KEY_B),
        "{b_repeats:?}"
    );
    world.key(KEY_B, false);
    world.key(KEY_A, false);
    // Held as the session locks: the lock screen, whose keyboard is of
    // version 10, hears no repeat of it.
    world.key(KEY_A, true);
    let held_us = world.now_us();
    let mut locker = lock_client_at(&mut world, 10);
    let _lock_surface = lock_screen(&mut world, &mut locker);
    let on_the_lock = world.as_guest(&mut locker.guest, |world| {
        heard_at(world, held_us + 3 * DELAY_US)
    });
    assert!(
        !on_the_lock.iter().any(|line| line.contains("repeated")),
        "{on_the_lock:?}"
    );
}
