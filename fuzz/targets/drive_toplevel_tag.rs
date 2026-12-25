// SPDX-License-Identifier: Apache-2.0

//! xdg-toplevel-tag, driven from a client's side (§7: every parser
//! boundary; decision 0361): the requests of `xdg_toplevel_tag_manager_v1`
//! -- with `wl_compositor` and xdg-shell, whose windows it tags -- each well
//! framed on an object the client holds but with arguments of any value,
//! read from the input by `atomos_wayland::harness::wire`; and the
//! reference compositor's acts between them. Whatever they are, the
//! compositor serves the request or ends the client with a protocol error
//! of an interface the client holds -- never a panic --; every tag a window
//! holds is within its bound; and a second client of the display is still
//! served.

use atomos_wayland::access::Access;
use atomos_wayland::harness::wire::{Driver, Ending};
use atomos_wayland::quota;

/// The interfaces a client of the protocol holds or makes: xdg-shell's
/// positioner and popup among them, made from what it binds.
const HELD: [&str; 9] = [
    "wl_display",
    "wl_compositor",
    "wl_surface",
    "xdg_wm_base",
    "xdg_positioner",
    "xdg_surface",
    "xdg_popup",
    "xdg_toplevel",
    "xdg_toplevel_tag_manager_v1",
];

/// One run.
fn exercise(data: &[u8]) {
    let mut driver = Driver::new(
        Access::Public,
        &["wl_compositor", "xdg_wm_base", "xdg_toplevel_tag_manager_v1"],
    )
    .expect("the harness");
    let ending = driver.run(data);
    if let Ending::Ended(Some((interface, _code))) = &ending {
        assert!(
            HELD.contains(&interface.as_str()),
            "an error of {interface}, which the client never held"
        );
    }
    for toplevel in &driver.harness().toplevels {
        if let Some(tag) = toplevel.tag() {
            assert!(tag.len() <= quota::TAG_BYTES, "a tag of {} bytes", tag.len());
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
        eprintln!("drive_toplevel_tag: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
