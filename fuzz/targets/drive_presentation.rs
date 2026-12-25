// SPDX-License-Identifier: Apache-2.0

//! presentation-time, driven from a client's side (§7: every parser
//! boundary; decision 0112): `wp_presentation.feedback` on surfaces and
//! synchronised subsurfaces with buffers of their own, commits that
//! replace feedback unseen, surfaces destroyed with feedback held, and the
//! reference compositor presenting frames between them -- each request
//! well framed but of any value, read from the input by
//! `atomos_wayland::harness::wire`. Whatever they are, every request is
//! served or ends the client with a protocol error of an interface it
//! holds -- the per-surface bound with `wl_display.no_memory` -- never a
//! panic, and a second client of the display is still served.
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
    "wp_presentation",
    "wp_presentation_feedback",
];

/// One run.
fn exercise(data: &[u8]) {
    let mut driver = Driver::new(
        Access::Public,
        &[
            "wl_compositor",
            "wl_subcompositor",
            "wl_shm",
            "wp_presentation",
        ],
    )
    .expect("the harness");
    match driver.run(data) {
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

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("drive_presentation: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
