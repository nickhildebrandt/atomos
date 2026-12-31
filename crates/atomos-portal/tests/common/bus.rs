// SPDX-License-Identifier: Apache-2.0

//! A bus of the test's own: atomos-testkit-bus', atomos's own broker as a
//! person's session bus, which the portal is on -- listening once it is
//! started, and nothing of the machine's read --, and a call's refusal on
//! it.

use std::time::Duration;

use atomos_dbus::connection::{Connection, Error};
use atomos_dbus::message::Message;
use atomos_testkit::timeout::Timeout;

pub(crate) use atomos_testkit_bus::bus::Bus;

/// How long every answer on a bus is waited for.
pub(crate) const PATIENCE: Duration = Timeout::Answer.duration();

/// The name of the error `call` was refused with on `connection`.
pub(crate) fn refusal(connection: &mut Connection, call: &Message) -> String {
    match connection.call(call, PATIENCE) {
        Err(Error::Refused { name, .. }) => name,
        other => panic!("refused, not {other:?}"),
    }
}
