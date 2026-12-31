// SPDX-License-Identifier: Apache-2.0

//! A bus of the test's own: atomos's own broker hosted by
//! atomos-testkit-bus, listening once it is started and reading nothing of the machine's; and
//! a connection to it.

use atomos_dbus::connection::{Connection, QUEUED_BYTES};
use atomos_testkit::timeout::Timeout;
use atomos_testkit_bus::bus::Configuration;

pub(crate) use atomos_testkit_bus::bus::Bus;

/// A bus of a Bluetooth test's own, listening, with room for a flood of
/// more than the client's connection keeps while a call waits: eight times
/// [`QUEUED_BYTES`], a lone sender's quarter of it twice what the client
/// keeps, where the images' budget lets one sender fill no more than a
/// quarter of 8 MiB and passes over the rest (decision 0240) -- for the
/// tests of what the client does with messages let go, BlueZ's or a
/// stranger's.
pub(crate) fn started() -> Bus {
    Bus::configured(
        "bluetooth",
        Configuration::session().outbox_budget(8 * QUEUED_BYTES),
    )
}

/// A connection to `bus`.
pub(crate) fn connected(bus: &Bus) -> Connection {
    Connection::open(bus.address(), Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("a connection: {}", atomos_error::said(&error)))
}
