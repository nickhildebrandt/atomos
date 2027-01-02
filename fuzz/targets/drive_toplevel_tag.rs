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
//!
//! The client may stop reading what it is sent across any number of
//! records (the driver's `WITHHOLD`), and what the display holds for it is
//! held after every turn to the server's bounds, `OUTGOING_BYTES` and
//! `OUTGOING_DESCRIPTORS` (`atomos_fuzz::wayland`).
//!
//! Checksums: none.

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
        &[
            "wl_compositor",
            "xdg_wm_base",
            "xdg_toplevel_tag_manager_v1",
        ],
    )
    .expect("the harness");
    let ending = atomos_fuzz::wayland::played(&mut driver, data);
    if let Ending::Ended(Some((interface, _code))) = &ending {
        assert!(
            HELD.contains(&interface.as_str()),
            "an error of {interface}, which the client never held"
        );
    }
    for toplevel in &driver.harness().toplevels {
        if let Some(tag) = toplevel.tag() {
            assert!(
                tag.len() <= quota::TAG_BYTES,
                "a tag of {} bytes",
                tag.len()
            );
        }
    }
    assert!(driver.is_still_serving(), "a second client was not served");
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
