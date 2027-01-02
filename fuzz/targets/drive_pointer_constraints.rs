// SPDX-License-Identifier: Apache-2.0

//! pointer-constraints and relative-pointer, driven from a client's side
//! (§7: every parser boundary; decision 0112): locks and confinements of
//! any surface, pointer, region and lifetime, their regions and cursor
//! hints set and committed, relative pointers made and destroyed, surfaces
//! and regions gone under them, while the reference compositor gives the
//! last surface the keyboard and the pointer and takes them away, and moves
//! the pointer a step at a time -- each request well framed but of any
//! value, read from the input by `atomos_wayland::harness::wire`. Whatever
//! they are, every request is served or ends the client with a protocol
//! error of an interface it holds, never a panic, and a second client of
//! the display is still served.
//!
//! Its seeds are a lock held, ended, held again and let go of, the pointer
//! put at its committed hint, with relative motion told; a confinement held
//! to the region its commit applied; and a second constraint of a surface.
//! Its input comes from: a Wayland client.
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
const HELD: [&str; 15] = [
    "wl_compositor",
    "wl_surface",
    "wl_region",
    "wl_shm",
    "wl_shm_pool",
    "wl_buffer",
    "wl_seat",
    "wl_pointer",
    "wl_keyboard",
    "wl_touch",
    "zwp_pointer_constraints_v1",
    "zwp_locked_pointer_v1",
    "zwp_confined_pointer_v1",
    "zwp_relative_pointer_manager_v1",
    "zwp_relative_pointer_v1",
];

/// One run.
fn exercise(data: &[u8]) {
    let mut driver = Driver::new(
        Access::Public,
        &[
            "wl_compositor",
            "wl_shm",
            "wl_seat",
            "zwp_pointer_constraints_v1",
            "zwp_relative_pointer_manager_v1",
        ],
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
