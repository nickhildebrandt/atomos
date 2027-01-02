// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-COMPOSITOR-25, REQ-COMPOSITOR-26. Technique: fuzz.
//! Oracle: invariant.
//!
//! The protected surfaces (`atomos_protected_surface_v1`, decision 0393)
//! driven from a client's side (§7: every parser boundary; decision 0112):
//! protection objects made for any surface, marks and clears asked with
//! and without a password's field having the focus -- the harness's
//! sensitive field, which the input's act turns --, surfaces committed,
//! subsurfaces made and destroyed under them, objects destroyed -- each
//! request well framed but of any value, read from the input by
//! `atomos_wayland::harness::wire`, between the compositor's acts.
//! Whatever they are, every request and commit is served or ends the
//! client with a protocol error of an interface it holds, never a panic;
//! no surface carries a mark no grant gave it, and none is granted while
//! no field of a secret ever had the focus; and a second client of the
//! display is still served.
//!
//! The client may stop reading what it is sent across any number of
//! records (the driver's `WITHHOLD`), and what the display holds for it is
//! held after every turn to the server's bounds, `OUTGOING_BYTES` and
//! `OUTGOING_DESCRIPTORS` (`atomos_fuzz::wayland`).
//!
//! Checksums: none.

use atomos_wayland::access::Access;
use atomos_wayland::harness::Act;
use atomos_wayland::harness::wire::{ACT_BASE, Driver, Ending};
use atomos_wayland::protected_surface::is_marked;

/// The interfaces the target's client holds or makes.
const HELD: [&str; 8] = [
    "wl_compositor",
    "wl_surface",
    "wl_subcompositor",
    "wl_subsurface",
    "wl_region",
    "atomos_protected_surface_manager_v1",
    "atomos_protected_surface_v1",
    "wl_callback",
];

/// One run.
fn exercise(data: &[u8]) {
    let mut driver = Driver::new(
        Access::Public,
        &[
            "wl_compositor",
            "wl_subcompositor",
            "atomos_protected_surface_manager_v1",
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
    // A mark is granted only while a secret's field has the focus: an input
    // with no byte that could be the act turning it on marks nothing. (A
    // turn on and off again may leave a mark granted while it was on, as
    // the protocol keeps it; a byte of an argument is counted too, so the
    // check passes over more inputs than it must, never fewer.)
    let sensitive = Act::ALL
        .iter()
        .position(|act| matches!(act, Act::Sensitive))
        .expect("the act");
    let secret_ever = data.iter().any(|byte| {
        *byte >= ACT_BASE && usize::from(*byte - ACT_BASE) % Act::ALL.len() == sensitive
    });
    let harness = driver.harness();
    let marked = harness
        .surfaces
        .iter()
        .filter(|surface| is_marked(surface))
        .count();
    assert!(
        marked == 0 || harness.protections_granted > 0,
        "a surface marked with no mark granted"
    );
    if !secret_ever {
        assert_eq!(
            harness.protections_granted, 0,
            "a mark granted with no secret's field"
        );
    }
    assert!(driver.is_still_serving(), "a second client was not served");
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
