// SPDX-License-Identifier: GPL-3.0-or-later

//! The keys a test counts (roadmap M0.622): every press and release of a
//! key read from the seat's keyboards, and every one handed on to the
//! client with the keyboard's focus or to the input method that holds the
//! keyboard, said after each turn that changed them as an
//! entry whose fields a test reads -- counts alone, on a test's word alone.

use std::rc::Rc;

use atomos_compositor::input::Event;
use atomos_compositor::session::KeysCounted;
use atomos_journal::entry::Entry;
use atomos_journal::message::compositor::{COMPOSITOR_KEYS_COUNTED, KEYS_HANDED, KEYS_READ};
use atomos_journal::{Journal as _, Recording};

use super::common::devices::{FakeDevices, Queued};
use super::common::logind::{Keeping, LogindStandIn, seat_with, system_bus};
use super::common::world::World;
use super::{KEY_A, KEY_ESC, KEY_LEFTALT, RED, keyboard, seated_on};

/// The key `code` pressed and let go at `time_us`, as the devices read it.
fn tapped_on_the_devices(code: u32, time_us: i64) -> [Queued; 2] {
    [true, false].map(|pressed| {
        Queued::Event(Event::Key {
            time_us,
            code,
            pressed,
        })
    })
}

/// What `world`'s session says of the keys it counted as its turn ends,
/// each entry's two counts as its fields give them.
fn counts_said(world: &mut World) -> Vec<(String, String)> {
    let mut recording = Recording::default();
    world.session.say_said(
        &mut |entry: &Entry<'_>| recording.record(entry),
        &mut std::io::sink(),
    );
    let field = |fields: &[(String, String)], name: &str| {
        fields
            .iter()
            .find(|(word, _)| word == name)
            .map_or_default(|(_, value)| value.clone())
    };
    recording
        .of(&COMPOSITOR_KEYS_COUNTED)
        .into_iter()
        .map(|entry| {
            (
                field(&entry.fields, KEYS_READ.word()),
                field(&entry.fields, KEYS_HANDED.word()),
            )
        })
        .collect()
}

/// The counts as [`counts_said`] writes them.
fn counts(read: u64, handed: u64) -> (String, String) {
    (read.to_string(), handed.to_string())
}

/// Verifies: roadmap M0.622 (a desktop test's red says how far its keys
/// came). Technique: keys typed at each place a key can stop -- with no
/// window, at a window with the focus, and a binding the compositor keeps
/// -- read through the seat's devices as libinput hands them. Oracle: the
/// counts as the client heard its keys; the entry said once a turn changed
/// them, and its two fields; nothing counted or said where no test asked.
#[test]
fn the_keys_read_and_handed_on_are_counted_on_a_test_s_word_and_said_as_they_change() {
    let bus = system_bus();
    let _stand_in = LogindStandIn::start(&bus, Keeping::default());
    let devices = FakeDevices::none();
    let played = Rc::clone(&devices.played);
    let (mut world, _seated) = seated_on(seat_with(&bus, devices));
    // Asked for nothing, it counts and says nothing.
    played
        .borrow_mut()
        .queue
        .extend(tapped_on_the_devices(KEY_A, world.now_us()));
    world.session.read_devices(world.now_us()).expect("read");
    assert_eq!(world.session.keys_counted(), None);
    assert_eq!(counts_said(&mut world), Vec::<(String, String)>::new());
    // Asked, its first turn says where it starts.
    world.session.count_keys();
    assert_eq!(counts_said(&mut world), [counts(0, 0)]);
    assert_eq!(counts_said(&mut world), Vec::<(String, String)>::new());
    // With no window, a key is read and handed to nobody.
    played
        .borrow_mut()
        .queue
        .extend(tapped_on_the_devices(KEY_A, world.now_us()));
    world.session.read_devices(world.now_us()).expect("read");
    assert_eq!(
        world.session.keys_counted(),
        Some(KeysCounted { read: 2, handed: 0 })
    );
    assert_eq!(counts_said(&mut world), [counts(2, 0)]);
    // A window with the focus is handed its press and its release.
    let _window = world.shown(100, 60, RED);
    let _entered = keyboard(&mut world);
    played
        .borrow_mut()
        .queue
        .extend(tapped_on_the_devices(KEY_A, world.now_us()));
    world.session.read_devices(world.now_us()).expect("read");
    world.pump();
    assert_eq!(keyboard(&mut world), ["key 30 pressed", "key 30 released"]);
    assert_eq!(counts_said(&mut world), [counts(4, 2)]);
    // Alt and Escape, the compositor's binding that raises the next
    // window: Alt is handed on, Escape's press and release are kept.
    let now_us = world.now_us();
    played.borrow_mut().queue.extend(
        [
            (KEY_LEFTALT, true),
            (KEY_ESC, true),
            (KEY_ESC, false),
            (KEY_LEFTALT, false),
        ]
        .map(|(code, pressed)| {
            Queued::Event(Event::Key {
                time_us: now_us,
                code,
                pressed,
            })
        }),
    );
    world.session.read_devices(world.now_us()).expect("read");
    world.pump();
    assert_eq!(
        keyboard(&mut world)
            .into_iter()
            .filter(|line| line.starts_with("key "))
            .collect::<Vec<_>>(),
        ["key 56 pressed", "key 56 released"]
    );
    assert_eq!(counts_said(&mut world), [counts(8, 4)]);
    // A turn that read nothing says nothing.
    world.session.read_devices(world.now_us()).expect("read");
    assert_eq!(counts_said(&mut world), Vec::<(String, String)>::new());
}
