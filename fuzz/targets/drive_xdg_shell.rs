// SPDX-License-Identifier: Apache-2.0

//! xdg-shell, driven from a client's side (§7: every parser boundary;
//! decision 0112): the requests of `wl_compositor`, `wl_surface`,
//! `xdg_wm_base`, `xdg_positioner`, `xdg_surface`, `xdg_toplevel` and
//! `xdg_popup`, each well framed on an object the client holds but with
//! arguments of any value, read from the input by
//! `atomos_wayland::harness::wire`, and the reference compositor's acts
//! between them. Whatever they are, the compositor serves the request or
//! ends the client with a protocol error of an interface the client
//! holds -- never a panic -- and a second client of the display is still
//! served.
//!
//! Checksums: none.

use atomos_wayland::access::Access;
use atomos_wayland::harness::wire::{Driver, Ending};

/// The interfaces a client of xdg-shell holds or makes.
const HELD: [&str; 9] = [
    "wl_compositor",
    "wl_surface",
    "wl_shm",
    "wl_shm_pool",
    "xdg_wm_base",
    "xdg_positioner",
    "xdg_surface",
    "xdg_toplevel",
    "xdg_popup",
];

/// One run.
fn exercise(data: &[u8]) {
    let mut driver = Driver::new(Access::Public, &["wl_compositor", "wl_shm", "xdg_wm_base"])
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
        eprintln!("drive_xdg_shell: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
