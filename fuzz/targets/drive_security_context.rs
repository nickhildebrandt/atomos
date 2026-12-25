// SPDX-License-Identifier: Apache-2.0

//! wp-security-context-v1, driven from a client's side (§7: every parser
//! boundary; decision 0112): the requests of
//! `wp_security_context_manager_v1` and `wp_security_context_v1`, each well
//! framed on an object the client holds but with arguments of any value --
//! the listening descriptor a memfd, a listening Unix socket, a pipe or
//! one end of a socket pair, as the input picks; the names any bytes --
//! read from the input by `atomos_wayland::harness::wire`, from a client of
//! the launcher role, the one that sees the global. Whatever they are, the
//! compositor serves the request or ends the client with a protocol error
//! of an interface the client holds -- never a panic --; every context it
//! was handed listens on a Unix stream socket, with names within their
//! bound; and a second client of the display is still served.
//!
//! Checksums: none.

use atomos_syscall::net::SocketType;
use atomos_syscall::net::sockopt::{socket_is_listening, socket_type};
use atomos_wayland::access::Access;
use atomos_wayland::harness::wire::{Driver, Ending};
use atomos_wayland::quota;
use atomos_wayland_protocols::role::ShellRole;

/// The interfaces a client of security contexts holds or makes.
const HELD: [&str; 3] = [
    "wl_display",
    "wp_security_context_manager_v1",
    "wp_security_context_v1",
];

/// One run.
fn exercise(data: &[u8]) {
    let mut driver = Driver::new(
        Access::Shell(ShellRole::Launcher),
        &["wp_security_context_manager_v1"],
    )
    .expect("the harness");
    if let Ending::Ended(Some((interface, _code))) = driver.run(data) {
        assert!(
            HELD.contains(&interface.as_str()),
            "an error of {interface}, which the client never held"
        );
    }
    for context in &driver.harness().contexts {
        assert_eq!(socket_type(context.listener()), Ok(SocketType::STREAM));
        assert_eq!(socket_is_listening(context.listener()), Ok(true));
        let identity = context.identity();
        for name in [&identity.engine, &identity.app_id, &identity.instance_id]
            .into_iter()
            .flatten()
        {
            assert!(name.len() <= quota::SANDBOX_METADATA_BYTES, "{name:?}");
        }
    }
    assert!(
        driver.harness().security_context.live() <= quota::SECURITY_CONTEXTS_PER_CLIENT,
        "more contexts than one client may hold"
    );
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
        eprintln!("drive_security_context: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
