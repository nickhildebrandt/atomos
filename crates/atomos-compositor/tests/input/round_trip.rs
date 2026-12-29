// SPDX-License-Identifier: GPL-3.0-or-later

//! A client's round trip and the keys the seat's devices brought before
//! the session read it (roadmap M0.622): what they brought is handed on
//! before the round trip is answered, whichever of the two the session's
//! loop finds ready first -- GTK repeats a key held past its delay only
//! once such a round trip is answered.

use std::io::Write as _;
use std::rc::Rc;

use atomos_compositor::input::Event;

use super::common::devices::{FakeDevices, Queued};
use super::common::logind::{Keeping, LogindStandIn, seat_with, system_bus};
use super::common::world::RoundTrip;
use super::{KEY_A, RED, keyboard, seated_on};

/// The key `A` pressed or let go at `time_us`, as the devices read it.
fn key_a_on_the_devices(pressed: bool, time_us: i64) -> Queued {
    Queued::Event(Event::Key {
        time_us,
        code: KEY_A,
        pressed,
    })
}

/// Verifies: roadmap M0.622 (typed letters are never lost, nor doubled).
/// Technique: a key pressed and handed to the window with the focus; its
/// release brought by the devices, their descriptor readable, while the
/// client asks a round trip, and the clients read before the devices, as
/// the loop may after a frame that held it past GTK's delay. Oracle: the
/// client hears the release before the round trip's answer.
#[test]
fn a_key_let_go_before_a_client_s_round_trip_is_read_reaches_it_before_the_answer() {
    let bus = system_bus();
    let _stand_in = LogindStandIn::start(&bus, Keeping::default());
    let devices = FakeDevices::none();
    let played = Rc::clone(&devices.played);
    let mut waker = devices.waker.try_clone().expect("the waker");
    let (mut world, _seated) = seated_on(seat_with(&bus, devices));
    let _window = world.shown(100, 60, RED);
    let _entered = keyboard(&mut world);
    let pressed_us = world.now_us();
    played
        .borrow_mut()
        .queue
        .push(key_a_on_the_devices(true, pressed_us));
    world.session.read_devices(pressed_us).expect("read");
    world.pump();
    assert_eq!(keyboard(&mut world), ["key 30 pressed"]);
    // Let go 10 ms later, while the session's loop was held; the client,
    // its delay past, asks its round trip before it repeats the key.
    played
        .borrow_mut()
        .queue
        .push(key_a_on_the_devices(false, pressed_us + 10_000));
    waker.write_all(b"x").expect("woken");
    let _round_trip = world.connection.display().sync(&world.handle(), RoundTrip);
    world.until(
        |told| told.heard.iter().any(|line| line == "round trip answered"),
        "the round trip's answer",
    );
    let heard: Vec<String> = world
        .told
        .take_heard()
        .into_iter()
        .filter(|line| line.starts_with("key ") || line.starts_with("round trip"))
        .collect();
    assert_eq!(heard, ["key 30 released", "round trip answered"]);
}
