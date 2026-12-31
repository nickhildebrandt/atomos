// SPDX-License-Identifier: Apache-2.0

//! What the keyring's tests on a bus share: the bus, atomos-testkit-bus' -- a
//! system bus of atomos's own broker -- and a connection to it.

use atomos_dbus::connection::Connection;
use atomos_testkit::timeout::Timeout;

pub(crate) use atomos_testkit_bus::bus::Bus;

/// A connection to the bus at `address`.
pub(crate) fn connected(address: &str) -> Connection {
    Connection::open(address, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("a connection to the bus: {}", atomos_error::said(&error)))
}
