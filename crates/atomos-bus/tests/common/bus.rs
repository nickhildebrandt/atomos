// SPDX-License-Identifier: Apache-2.0

//! The broker on a socket of the test's own: atomos-testkit's bus -- the
//! broker's event loop on a thread of the test's own, stopped when the
//! test is done with it -- made with the options the broker's own tests
//! hold it to.

use std::os::unix::net::UnixStream;
use std::time::Duration;

use atomos_bus::broker::{Limits, Monitoring, Options};
use atomos_bus_policy::{Ownership, Unlisted};
use atomos_dbus::authentication::Guid;
use atomos_testkit::timeout::Timeout;

pub(crate) use atomos_testkit::bus::{Bus, listening};

/// How long an answer is waited for.
pub(crate) const PATIENCE: Duration = Timeout::Answer.duration();

/// The bus's GUID in the tests.
pub(crate) const GUID: Guid = Guid::new([0x5a; 16]);

/// The options of a bus that lets `monitoring` monitor it.
pub(crate) fn options(monitoring: Monitoring) -> Options {
    Options {
        guid: GUID,
        machine_id: Some("0123456789abcdef0123456789abcdef".to_owned()),
        monitoring,
        ownership: Ownership {
            unlisted: Unlisted::Permitted,
            grants: std::collections::BTreeMap::new(),
        },
        limits: Limits::default(),
        activatable: std::collections::BTreeSet::new(),
        own_uid: atomos_syscall::process::getuid().as_raw(),
        own_pid: std::process::id(),
    }
}

/// A bus listening once this returns, letting nobody monitor it.
pub(crate) fn started() -> Bus {
    Bus::configured("bus", options(Monitoring::Refused).into())
}

/// A socket connected to `bus`, nothing said.
pub(crate) fn socket(bus: &Bus) -> UnixStream {
    UnixStream::connect(bus.path()).expect("connected")
}
