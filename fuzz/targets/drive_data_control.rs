// SPDX-License-Identifier: Apache-2.0

//! The clipboard history's data-control, driven from a client's side (§7:
//! a protocol a server keeps state for is driven; roadmap M22.161): the
//! requests of `ext_data_control_manager_v1` and its source, device and
//! offer, by a client of the clipboard history's role, beside the
//! clipboard's and the primary selection's own -- `wl_data_device_manager`
//! and `zwp_primary_selection_device_manager_v1` with their sources,
//! devices and offers, `wl_compositor` and `wl_surface`, and `wl_seat` --
//! each well framed on an object the client holds, the offers the
//! compositor makes included, but with arguments of any value, read from
//! the input by `atomos_wayland::harness::wire`; and the reference
//! compositor's acts between them, which give the keyboard to the
//! client's surface and take it away. The harness grants a selection for
//! the latest serial and the history's requests while the session is not
//! locked, so the input reaches the devices told each selection, the
//! offers received from, the history's own source set as either selection
//! and the protocol's errors (`used_source`, `invalid_offer`). Whatever
//! they are, the compositor serves the request or ends the client with a
//! protocol error of an interface the client holds -- never a panic --,
//! and a second client of the display is still served.

use atomos_wayland::access::Access;
use atomos_wayland::harness::wire::{Driver, Ending};
use atomos_wayland_protocols::role::ShellRole;

/// The interfaces the history's client holds or makes, and `wl_display`,
/// whose errors end any client.
const HELD: [&str; 21] = [
    "wl_display",
    "wl_compositor",
    "wl_surface",
    "wl_region",
    "wl_callback",
    "wl_seat",
    "wl_pointer",
    "wl_keyboard",
    "wl_touch",
    "wl_data_device_manager",
    "wl_data_source",
    "wl_data_device",
    "wl_data_offer",
    "zwp_primary_selection_device_manager_v1",
    "zwp_primary_selection_source_v1",
    "zwp_primary_selection_device_v1",
    "zwp_primary_selection_offer_v1",
    "ext_data_control_manager_v1",
    "ext_data_control_source_v1",
    "ext_data_control_device_v1",
    "ext_data_control_offer_v1",
];

/// One run.
fn exercise(data: &[u8]) {
    let mut driver = Driver::new(
        Access::Shell(ShellRole::ClipboardHistory),
        &[
            "wl_compositor",
            "wl_seat",
            "wl_data_device_manager",
            "zwp_primary_selection_device_manager_v1",
            "ext_data_control_manager_v1",
        ],
    )
    .expect("the harness");
    let ending = driver.run(data);
    if let Ending::Ended(Some((interface, _code))) = &ending {
        assert!(
            HELD.contains(&interface.as_str()),
            "an error of {interface}, which the client never held"
        );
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
        eprintln!("drive_data_control: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
