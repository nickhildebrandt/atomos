// SPDX-License-Identifier: Apache-2.0

//! ext-session-lock-v1, driven from a client's side (§7: every parser
//! boundary; decision 0112): the requests of
//! `ext_session_lock_manager_v1`, `ext_session_lock_v1` and
//! `ext_session_lock_surface_v1` -- with `wl_compositor`, `wl_surface`,
//! `wl_shm` and its pools, whose buffers a lock surface shows, and
//! `wl_output`, which a lock surface covers -- each well framed on an
//! object the client holds but with arguments of any value, read from the
//! input by `atomos_wayland::harness::wire`, from a client of the lock
//! role, the one that sees the global; and the reference compositor's acts
//! between them, which accept each lock, tell it `locked` at the next frame
//! and configure its surfaces again. Whatever they are, the compositor
//! serves the request or ends the client with a protocol error of an
//! interface the client holds -- never a panic --; the session, once a lock
//! was accepted, is unlocked only by an unlock of the lock that holds it,
//! never by the client's end; and a second client of the display is still
//! served.
//!
//! Checksums: none.

use atomos_wayland::access::Access;
use atomos_wayland::harness::wire::{Driver, Ending};
use atomos_wayland_protocols::role::ShellRole;

/// The interfaces a client of the session lock holds or makes.
const HELD: [&str; 10] = [
    "wl_display",
    "wl_compositor",
    "wl_surface",
    "wl_shm",
    "wl_shm_pool",
    "wl_buffer",
    "wl_output",
    "ext_session_lock_manager_v1",
    "ext_session_lock_v1",
    "ext_session_lock_surface_v1",
];

/// One run.
fn exercise(data: &[u8]) {
    let mut driver = Driver::new(
        Access::Shell(ShellRole::Lock),
        &[
            "wl_compositor",
            "wl_shm",
            "wl_output",
            "ext_session_lock_manager_v1",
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
    // Fail closed: whatever the client did or how it ended, a session
    // that is unlocked has no lock holding it, and a holder keeps it
    // locked.
    let lock = &driver.harness().session_lock;
    if lock.holder().is_some() {
        assert!(lock.is_locked(), "a lock holds a session that is unlocked");
    }
    for surface in lock.lock_surfaces() {
        if surface.is_mapped() {
            assert!(surface.acknowledged().is_some(), "shown unconfigured");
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
        eprintln!("drive_session_lock: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
