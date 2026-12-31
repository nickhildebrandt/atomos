// SPDX-License-Identifier: Apache-2.0

//! The networks and ports of a test's own, built on the test kit's one way
//! of running a program (`atomos_testkit::run`).
//!
//! A network of a test process's own, the loopback alone, with the world's
//! resolvers stood in for on it, and one of a single test's own, where the
//! ports a protocol fixes are the test's: [`network_namespace`]; a network
//! [`card`] of a test's own namespace, waited for until a frame sent out of
//! it leaves it, and the cards a test makes there; and the message udev
//! sends of a device it has handled, as a test sends it: [`udev`]; each a
//! target's [`namespaces::Test`]s run once its namespaces are entered:
//! [`namespaces`] -- a control group namespace's among them
//! (`atomos_testkit_bus::peers::run_rooted`).
//!
//! A server a test starts, proven to be [`listening`] on a port of its own,
//! by the [`sockets`] the kernel lists on the port; whether the client's
//! end of a TCP connection is held open, as the kernel's socket diagnostics
//! and the client's descriptors say; a server that says something before
//! its first word, [`prefaced`], and a [`mod@line`] to one, metered and cut
//! where a test asks; and whether a program a test started is [`accepting`]
//! on its Unix stream socket. And a neighbour's connections that say
//! nothing, opened at a rate from many addresses of the loopback and held
//! until the server ends them, with a client's beside them: [`silent`].
//!
//! The message udev sends of a block device it has added:
//!
//! ```
//! use atomos_testkit_network::udev;
//!
//! let event = udev::event("block", &[b"ACTION=add"]);
//! assert!(!event.is_empty());
//! ```

#![forbid(unsafe_code)]

pub mod accepting;
pub mod card;
pub mod line;
pub mod listening;
pub mod namespaces;
pub mod network_namespace;
pub mod prefaced;
pub mod silent;
pub mod sockets;
pub mod udev;
