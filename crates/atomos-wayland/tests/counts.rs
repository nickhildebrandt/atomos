// SPDX-License-Identifier: Apache-2.0

//! The objects of a kind a client may hold at most so many of, counted over
//! the wire by the ticket each is held with (`quota::Count`, rules R22.33):
//! whatever a client makes and destroys, what it may still make is the
//! bound less the objects it holds alive -- never less, as a count that
//! outlived its object would leave it, nor more, as one given back twice
//! would.

mod common;

use atomos_wayland::quota;
use atomos_wayland::seat::SEAT_VERSION;
use proptest::prelude::*;
use wayland_client::protocol::wl_keyboard::WlKeyboard;
use wayland_client::protocol::wl_pointer::WlPointer;
use wayland_client::protocol::wl_seat::WlSeat;

use common::World;

/// `wl_display.error.no_memory`.
const NO_MEMORY: u32 = 2;

/// A seat object the test holds: a keyboard or a pointer.
enum Held {
    Keyboard(WlKeyboard),
    Pointer(WlPointer),
}

impl Held {
    /// Released: destroyed, as its client does.
    fn release(&self) {
        match self {
            Self::Keyboard(keyboard) => keyboard.release(),
            Self::Pointer(pointer) => pointer.release(),
        }
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: R22.33. Technique: property, state-transition -- any
    /// sequence of makes and releases of keyboards and pointers, the
    /// oldest or the newest let go. Oracle: invariant -- the seat objects
    /// the client may still make are `quota::SEAT_OBJECTS` less those it
    /// holds alive: that many more are served, and the next ends it with
    /// `wl_display.no_memory`, told the bound.
    #[test]
    fn the_seat_objects_a_client_may_still_make_are_the_bound_less_those_alive(
        steps in prop::collection::vec((0u8..4, any::<bool>()), 0..96),
    ) {
        let mut world = World::new();
        let seat: WlSeat = world.bind(SEAT_VERSION);
        // The world's own binding and this one count.
        let bound = quota::SEAT_OBJECTS - 2;
        let mut alive: Vec<Held> = Vec::new();
        for (step, keyboard) in steps {
            match step {
                0 | 1 if alive.len() < bound => alive.push(if keyboard {
                    Held::Keyboard(seat.get_keyboard(&world.queue(), ()))
                } else {
                    Held::Pointer(seat.get_pointer(&world.queue(), ()))
                }),
                2 if !alive.is_empty() => alive.remove(0).release(),
                _ => {
                    if let Some(newest) = alive.pop() {
                        newest.release();
                    }
                }
            }
        }
        world.assert_served();
        while alive.len() < bound {
            alive.push(Held::Pointer(seat.get_pointer(&world.queue(), ())));
        }
        world.assert_served();
        let _past = seat.get_pointer(&world.queue(), ());
        let said = world.assert_refused("wl_display", NO_MEMORY);
        prop_assert!(said.starts_with(&format!("at most {} seats", quota::SEAT_OBJECTS)), "{}", said);
    }
}
