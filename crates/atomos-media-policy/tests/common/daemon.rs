// SPDX-License-Identifier: Apache-2.0

//! PipeWire's own daemon, the testkit's ([`atomos_testkit::pipewire`]),
//! with no session manager beside it: the policy is the one under test.
//! Its configuration holds what a policy makes its objects through, as the
//! image's daemon holds it -- `adapter`, `link-factory`, `client-node` (a
//! program's stream), `client-device` and the `default` metadata -- on the
//! two sockets of the image's daemon, the clients' and the manager's,
//! handed to it so that a client connects the moment it is started.

use std::ops::Deref;

use atomos_pipewire::connection::Connection;
use atomos_pipewire::pod::Text;
use atomos_pipewire::properties::Properties;
use atomos_testkit::timeout::Timeout;

pub(crate) use atomos_testkit::pipewire::MANAGER;

/// The testkit's daemon, with its clients made by atomos-pipewire; it ends
/// with this.
pub(crate) struct Daemon(atomos_testkit::pipewire::Daemon);

impl Daemon {
    /// A daemon started on a runtime directory of its own, both its
    /// sockets accepting.
    pub(crate) fn started() -> Self {
        Self(atomos_testkit::pipewire::Daemon::started())
    }

    /// A client connected to the manager's socket, its application named
    /// `application`.
    pub(crate) fn client(&self, application: &str) -> Connection {
        Connection::open(
            self.directory(),
            MANAGER,
            &properties(&[("application.name", application)]),
            Timeout::Answer.duration(),
        )
        .unwrap_or_else(|error| {
            panic!(
                "{}; the daemon said: {}",
                atomos_error::said(&error),
                self.log()
            )
        })
    }
}

impl Deref for Daemon {
    type Target = atomos_testkit::pipewire::Daemon;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// `text` as a protocol's string.
pub(crate) fn text(text: &str) -> Text {
    Text::new(text).expect("no zero")
}

/// `items` as properties.
pub(crate) fn properties(items: &[(&str, &str)]) -> Properties {
    items
        .iter()
        .fold(Properties::new(), |properties, (key, value)| {
            properties.with(text(key), text(value))
        })
}
