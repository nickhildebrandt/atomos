// SPDX-License-Identifier: Apache-2.0

//! A bus of the test's own: atomos-testkit-bus', atomos's own broker,
//! listening once it is started and reading nothing of the machine's; and
//! a connection to it.

use std::time::Duration;

use atomos_dbus::connection::Connection;
use atomos_testkit::timeout::Timeout;

pub(crate) use atomos_testkit_bus::bus::Bus;

/// How long every answer on a bus is waited for.
pub(crate) const PATIENCE: Duration = Timeout::Answer.duration();

/// A connection to `bus`.
pub(crate) fn connected(bus: &Bus) -> Connection {
    Connection::open(bus.address(), PATIENCE)
        .unwrap_or_else(|error| panic!("a connection: {}", atomos_error::said(&error)))
}
