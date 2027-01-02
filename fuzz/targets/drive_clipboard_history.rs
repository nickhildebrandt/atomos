// SPDX-License-Identifier: Apache-2.0

//! The clipboard history's own `atomos_clipboard_history_v1`, driven from
//! a client's side (§7: a protocol a server keeps state for is driven;
//! D-20261224-1413-13): its `keep` of a data-control source as the stand-in
//! of the selection an offer is of, beside data-control's manager, sources,
//! devices and offers and `wl_seat`, by a client of the clipboard history's
//! role -- each request well framed on an object the client holds, the
//! offers the compositor makes included, but with arguments of any value,
//! read from the input by `atomos_wayland::harness::wire`; and the
//! reference compositor's acts between them. The input reaches a stand-in
//! kept, ended by a selection set anew, and made the selection as its
//! selection's source goes, and the protocols' errors (`used_source` of
//! both, `invalid_offer`). Whatever they are, the compositor serves the
//! request or ends the client with a protocol error of an interface the
//! client holds -- never a panic --, and a second client of the display is
//! still served.
//!
//! The client may stop reading what it is sent across any number of
//! records (the driver's `WITHHOLD`), and what the display holds for it is
//! held after every turn to the server's bounds, `OUTGOING_BYTES` and
//! `OUTGOING_DESCRIPTORS` (`atomos_fuzz::wayland`).
//!
//! Checksums: none.

use atomos_wayland::access::Access;
use atomos_wayland::harness::wire::{Driver, Ending};
use atomos_wayland_protocols::role::ShellRole;

/// The interfaces the history's client holds or makes, and `wl_display`,
/// whose errors end any client.
const HELD: [&str; 10] = [
    "wl_display",
    "wl_seat",
    "wl_pointer",
    "wl_keyboard",
    "wl_touch",
    "ext_data_control_manager_v1",
    "ext_data_control_source_v1",
    "ext_data_control_device_v1",
    "ext_data_control_offer_v1",
    "atomos_clipboard_history_v1",
];

/// One run.
fn exercise(data: &[u8]) {
    let mut driver = Driver::new(
        Access::Shell(ShellRole::ClipboardHistory),
        &[
            "wl_seat",
            "ext_data_control_manager_v1",
            "atomos_clipboard_history_v1",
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
    assert!(driver.is_still_serving(), "a second client was not served");
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
