// SPDX-License-Identifier: Apache-2.0

//! pointer-gestures, driven from a client's side (§7: every parser
//! boundary; decision 0112): swipe, pinch and hold objects made of any
//! object the client holds, released and destroyed, while the reference
//! compositor gives a surface the pointer and takes it away, and plays a
//! swipe, a pinch and a hold to it step by step -- each request well
//! framed but of any value, read from the input by
//! `atomos_wayland::harness::wire`. Whatever they are, every request is
//! served or ends the client with a protocol error of an interface it
//! holds, never a panic, and a second client of the display is still
//! served.
//!
//! The client may stop reading what it is sent across any number of
//! records (the driver's `WITHHOLD`), and what the display holds for it is
//! held after every turn to the server's bounds, `OUTGOING_BYTES` and
//! `OUTGOING_DESCRIPTORS` (`atomos_fuzz::wayland`).
//!
//! Checksums: none.

use atomos_wayland::access::Access;
use atomos_wayland::harness::wire::{Driver, Ending};

/// The interfaces the target's client holds or makes.
const HELD: [&str; 10] = [
    "wl_compositor",
    "wl_surface",
    "wl_seat",
    "wl_pointer",
    "wl_keyboard",
    "wl_touch",
    "zwp_pointer_gestures_v1",
    "zwp_pointer_gesture_swipe_v1",
    "zwp_pointer_gesture_pinch_v1",
    "zwp_pointer_gesture_hold_v1",
];

/// One run.
fn exercise(data: &[u8]) {
    let mut driver = Driver::new(
        Access::Public,
        &["wl_compositor", "wl_seat", "zwp_pointer_gestures_v1"],
    )
    .expect("the harness");
    match atomos_fuzz::wayland::played(&mut driver, data) {
        Ending::Served | Ending::Ended(None) => {}
        Ending::Ended(Some((interface, _code))) => {
            assert!(
                HELD.contains(&interface.as_str()) || interface == "wl_display",
                "an error of {interface}, which the client never held"
            );
        }
    }
    assert!(driver.is_still_serving(), "a second client was not served");
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
