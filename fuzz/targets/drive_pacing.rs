// SPDX-License-Identifier: Apache-2.0

//! Verifies: R22.62. Technique: property. Oracle: invariant.
//! fifo-v1, commit-timing-v1 and tearing-control-v1, driven from a
//! client's side (§7: every parser boundary; rules R22.62): barriers set
//! and waited for, times of any value set once or twice, presentation
//! hints, on surfaces and synchronised subsurfaces whose content updates
//! wait in their queues, surfaces destroyed with updates waiting and
//! subsurfaces' commits claimed, and the reference compositor presenting
//! frames between them that release what is due and clear the barriers
//! -- each request well framed but of any value, read from the input by
//! `atomos_wayland::harness::wire`. Whatever they are, every request is
//! served or ends the client with a protocol error of an interface it
//! holds -- the per-surface bound of waiting updates with
//! `wl_display.no_memory` -- never a panic, and a second client of the
//! display is still served.

use atomos_wayland::access::Access;
use atomos_wayland::harness::wire::{Driver, Ending};

/// The interfaces the target's client holds or makes.
const HELD: [&str; 14] = [
    "wl_compositor",
    "wl_surface",
    "wl_subcompositor",
    "wl_subsurface",
    "wl_shm",
    "wl_shm_pool",
    "wl_buffer",
    "wl_region",
    "wp_fifo_manager_v1",
    "wp_fifo_v1",
    "wp_commit_timing_manager_v1",
    "wp_commit_timer_v1",
    "wp_tearing_control_manager_v1",
    "wp_tearing_control_v1",
];

/// One run.
fn exercise(data: &[u8]) {
    let mut driver = Driver::new(
        Access::Public,
        &[
            "wl_compositor",
            "wl_subcompositor",
            "wl_shm",
            "wp_fifo_manager_v1",
            "wp_commit_timing_manager_v1",
            "wp_tearing_control_manager_v1",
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
        eprintln!("drive_pacing: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
