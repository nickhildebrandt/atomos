// SPDX-License-Identifier: Apache-2.0

//! A person's session started: systemd asked over the system bus to start
//! the session unit's instance for the account (`StartUnit`, mode
//! `replace`). The unit is a system unit with `User=` and `PAMName=`
//! (desktop-quality DQ-3), which opens the session in logind -- the class,
//! the seat and the devices the compositor takes -- and runs the person's
//! compositor under the unit baseline; it conflicts with the greeter's
//! unit, so its start ends the greeter, and its end starts the greeter
//! again. The daemon starts nothing itself: no process of its own runs as
//! the person.
//!
//! systemd lets a caller that is not root start a unit only where polkit
//! allows it: the image's rule allows the daemon's account
//! `org.freedesktop.systemd1.manage-units` for the session unit's
//! instances, and nothing else.

use std::time::Duration;

use atomos_dbus::connection::{Connection, Error, REPLY_TIMEOUT};
use atomos_dbus::message::Message;
use atomos_namespace::{ReverseDomainName, Standard};

use crate::caller::session_unit;

/// systemd's name on the bus.
const SYSTEMD: &str = "org.freedesktop.systemd1";

/// Its object.
const SYSTEMD_PATH: &str = "/org/freedesktop/systemd1";

/// Its manager's interface.
const MANAGER: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.systemd1.Manager");

/// How long systemd is waited on: it answers with the job at once, before
/// the unit has started. Every D-Bus library's patience by default,
/// [`REPLY_TIMEOUT`].
const PATIENCE: Duration = REPLY_TIMEOUT;

/// What starts a person's session.
pub trait Sessions {
    /// Starts the session of `account`.
    ///
    /// # Errors
    ///
    /// What the bus or systemd said.
    fn start(&self, account: &str) -> Result<(), Error>;
}

/// systemd, on the bus at an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Systemd {
    /// The bus's address: the system bus's, or a test's.
    pub address: String,
}

impl Sessions for Systemd {
    fn start(&self, account: &str) -> Result<(), Error> {
        let mut connection = Connection::open(&self.address, PATIENCE)?;
        let call = Message::method_call(SYSTEMD_PATH, "StartUnit")?
            .with_interface(MANAGER)?
            .with_destination(SYSTEMD)?
            .with_body(vec![session_unit(account).into(), "replace".into()])?;
        connection.call(&call, PATIENCE)?;
        Ok(())
    }
}
