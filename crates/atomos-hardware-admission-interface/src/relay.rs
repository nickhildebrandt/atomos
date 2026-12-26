// SPDX-License-Identifier: Apache-2.0

//! The relay of logind's word to the USB admission service (roadmap
//! M4.176), as the service, the relay, the hardening module that lays their
//! units and the test daemon all name it: the account the relay runs as,
//! and the socket it tells the service on (C-DEPS-3: a socket's place is
//! the interface crate's, never a program's library).

/// The relay's account: a system account of its own, whose group -- made
/// with it, holding nobody else (CONTRIBUTING §12b) -- the service runs in
/// and judges each connection by.
pub const ACCOUNT: &str = "atomos-hotplug-relay";

/// The directory of the service's runtime directory the socket is in,
/// below it, `/run` its root's: a directory of its own, so that the
/// relay's unit is shown it, and through it the socket the service binds
/// again at each start, and nothing else of what the service keeps.
pub const DIRECTORY: &str = "atomos-hotplug/relay";

/// The socket, below `/run`: the interface's name in [`DIRECTORY`].
pub const SOCKET: &str = concat!(
    "atomos-hotplug/relay/",
    atomos_namespace::reverse_domain!("Hotplug", "Presence")
);
