// SPDX-License-Identifier: Apache-2.0

//! wlr-layer-shell, driven from a client's side (§7: every parser
//! boundary; decision 0112): the requests of `zwlr_layer_shell_v1` and
//! `zwlr_layer_surface_v1` -- with `wl_compositor`, `wl_surface` and
//! xdg-shell's, whose popups a layer surface parents -- each well framed on
//! an object the client holds but with arguments of any value, read from
//! the input by `atomos_wayland::harness::wire`, from a client of the
//! panel's role, the one that sees the global; and the reference
//! compositor's acts between them, which arrange, configure and close the
//! layer surfaces. Whatever they are, the compositor serves the request or
//! ends the client with a protocol error of an interface the client holds
//! -- never a panic -- and a second client of the display is still served.
//!
//! Checksums: none.

use atomos_wayland::access::Access;
use atomos_wayland::harness::wire::{Driver, Ending};
use atomos_wayland_protocols::role::ShellRole;

/// The interfaces a client of layer-shell holds or makes.
const HELD: [&str; 10] = [
    "wl_compositor",
    "wl_surface",
    "xdg_wm_base",
    "xdg_positioner",
    "xdg_surface",
    "xdg_toplevel",
    "xdg_popup",
    "zwlr_layer_shell_v1",
    "zwlr_layer_surface_v1",
    "wl_display",
];

/// One run.
fn exercise(data: &[u8]) {
    let mut driver = Driver::new(
        Access::Shell(ShellRole::Panel),
        &["wl_compositor", "xdg_wm_base", "zwlr_layer_shell_v1"],
    )
    .expect("the harness");
    if let Ending::Ended(Some((interface, _code))) = driver.run(data) {
        assert!(
            HELD.contains(&interface.as_str()),
            "an error of {interface}, which the client never held"
        );
    }
    // A surface the compositor configured is one it may show: its
    // acknowledged size is one it sent, never negative.
    for surface in driver.harness().layer_shell.surfaces() {
        if let Some(size) = surface.acknowledged() {
            assert!(size.width >= 0 && size.height >= 0, "{size:?} acknowledged");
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
        eprintln!("drive_layer_shell: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
