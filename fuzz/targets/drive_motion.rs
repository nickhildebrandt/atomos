// SPDX-License-Identifier: Apache-2.0

//! The desktop's motions an app's layers run in the compositor
//! (`atomos_motion_v1`, decision 0393), with the buffers of one colour and
//! the factors its layers are made and drawn with
//! (`wp_single_pixel_buffer_v1`, `wp_alpha_modifier_v1`), driven from a
//! client's side (§7: every parser boundary; decision 0112): runs of any
//! motion number, start and offset on any surface, motions stopped,
//! surfaces destroyed under them, colours and factors of any value --
//! each request well framed but of any value, read from the input by
//! `atomos_wayland::harness::wire`, between the compositor's acts.
//! Whatever they are, every request and commit is served or ends the
//! client with a protocol error of an interface it holds, never a panic;
//! the client's repeating motions stay within their bound; and a second
//! client of the display is still served.
//!
//! Its seeds are a fade run and ended, a pulse shown and stopped, a layer
//! drawn at half, an unknown motion, a run on a window's own surface, and
//! a move from nowhere.
//!
//! The client may stop reading what it is sent across any number of
//! records (the driver's `WITHHOLD`), and what the display holds for it is
//! held after every turn to the server's bounds, `OUTGOING_BYTES` and
//! `OUTGOING_DESCRIPTORS` (`atomos_fuzz::wayland`).
//!
//! Checksums: none.

use atomos_wayland::access::Access;
use atomos_wayland::harness::wire::{Driver, Ending};
use atomos_wayland::quota::REPEATING_MOTIONS;

/// The interfaces the target's client holds or makes.
const HELD: [&str; 12] = [
    "wl_compositor",
    "wl_surface",
    "wl_subcompositor",
    "wl_subsurface",
    "wl_buffer",
    "wl_region",
    "wp_single_pixel_buffer_manager_v1",
    "wp_alpha_modifier_v1",
    "wp_alpha_modifier_surface_v1",
    "atomos_motion_manager_v1",
    "atomos_motion_v1",
    "wl_callback",
];

/// One run.
fn exercise(data: &[u8]) {
    let mut driver = Driver::new(
        Access::Public,
        &[
            "wl_compositor",
            "wl_subcompositor",
            "wp_single_pixel_buffer_manager_v1",
            "wp_alpha_modifier_v1",
            "atomos_motion_manager_v1",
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
    let repeating = driver
        .harness()
        .motions
        .iter()
        .filter(|(_, running)| running.request.motion.ends_us().is_none())
        .count();
    assert!(
        repeating <= REPEATING_MOTIONS,
        "{repeating} repeating motions held"
    );
    assert!(driver.is_still_serving(), "a second client was not served");
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
