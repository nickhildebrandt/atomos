// SPDX-License-Identifier: Apache-2.0

//! xdg-activation, driven from a client's side (§7: every parser boundary;
//! decision 0112): the requests of `xdg_activation_v1` and
//! `xdg_activation_token_v1`, with the surfaces and the seat a token names,
//! each well framed on an object the client holds but with arguments of any
//! value, read from the input by `atomos_wayland::harness::wire`, and the
//! reference compositor's acts between them -- among them the focus whose
//! serial the harness grants a token for. Whatever they are, the compositor
//! serves the request or ends the client with a protocol error of an
//! interface the client holds -- never a panic --, holds no more tokens
//! than its bound, and still serves a second client.
//!
//! Checksums: none.

use atomos_wayland::access::Access;
use atomos_wayland::harness::wire::{Driver, Ending};
use atomos_wayland::quota;

/// The interfaces a client of xdg-activation holds or makes here.
const HELD: [&str; 9] = [
    "wl_compositor",
    "wl_surface",
    "wl_region",
    "wl_seat",
    "wl_pointer",
    "wl_keyboard",
    "wl_touch",
    "xdg_activation_v1",
    "xdg_activation_token_v1",
];

/// One run.
fn exercise(data: &[u8]) {
    let mut driver = Driver::new(
        Access::Public,
        &["wl_compositor", "wl_seat", "xdg_activation_v1"],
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
    let now_us = driver.harness().now_us;
    assert!(driver.harness().activation.held(now_us) <= quota::ACTIVATION_TOKENS_PER_CLIENT);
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
        eprintln!("drive_xdg_activation: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
