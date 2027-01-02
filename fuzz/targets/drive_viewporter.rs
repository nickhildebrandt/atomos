// SPDX-License-Identifier: Apache-2.0

//! viewporter, driven from a client's side (§7: every parser boundary;
//! decision 0112): `wp_viewport`'s sources and destinations of any value,
//! buffers of any size attached, turned and scaled, surfaces destroyed
//! under their viewports -- each request well framed but of any value,
//! read from the input by `atomos_wayland::harness::wire`. Whatever they
//! are, every request and commit is served or ends the client with a
//! protocol error of an interface it holds, never a panic, and a second
//! client of the display is still served.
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
    "wl_subcompositor",
    "wl_subsurface",
    "wl_shm",
    "wl_shm_pool",
    "wl_buffer",
    "wl_region",
    "wp_viewporter",
    "wp_viewport",
];

/// One run.
fn exercise(data: &[u8]) {
    let mut driver = Driver::new(
        Access::Public,
        &[
            "wl_compositor",
            "wl_subcompositor",
            "wl_shm",
            "wp_viewporter",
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
