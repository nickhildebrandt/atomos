// SPDX-License-Identifier: Apache-2.0

//! The Power Profile Monitor portal,
//! `org.freedesktop.portal.PowerProfileMonitor` version 1: its property
//! `power-saver-enabled`, whether the machine saves power, so that a
//! program does less in the background while it does.
//!
//! **Why it is served.** Under `GIO_USE_PORTALS=1` (decision 0298) GLib
//! takes this portal for its `GPowerProfileMonitor` wherever the portal's
//! name has an owner. Measured on Debian 13's GLib 2.84.4 (the block
//! envportals, 2026-12-30): with a portal that does not serve the
//! interface, power saving is never enabled for the program.
//!
//! **From atomos's power service** (decision 0202: "The portal front end
//! serves `PowerProfileMonitor` from `de.ts13.atomos.Power`"): the
//! portal subscribes to its state on its socket, which anyone may read,
//! asked and read by the interface's own crate, `atomos-power-interface`,
//! which the service writes by (CONTRIBUTING §5d rule 4),
//! and power saving is enabled while the profile in force is
//! `power-saver` -- the person's choice, a program's hold or the low
//! battery's -- as power-profiles-daemon's `ActiveProfile` gives GLib's
//! own monitor. Each change of it is said as the property's change
//! (`PropertiesChanged`). The subscription is asked and its replies read
//! as they come, never waited for, so a service slow to start holds up no
//! caller; its connect is bounded as every Varlink client's is, by
//! `atomos_varlink::client::connected` (decision 0136 point 2, amended
//! 2026-12-30), so a socket whose queue stays full holds the portal no
//! longer than five seconds. Where the service cannot be reached, or ends the subscription,
//! power saving is not enabled, which is said; a subscription whose state
//! was read once is made again at once, as the service's socket is
//! systemd's and holds a connection until the service runs again, while
//! one that ended before a state of it was read is not -- the service
//! refused it, or answered in a form the portal does not read, and asking
//! again would only end the same way, without end.

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use atomos_namespace::{ReverseDomainName, Standard};
use atomos_power_interface::profile::Profile;
use atomos_power_interface::state::{State, Unread};
use atomos_varlink::client::{self, Client};
use atomos_varlink::message::Reply;

/// The interface.
pub const INTERFACE: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.portal.PowerProfileMonitor",
);

/// The version served.
pub const VERSION: u32 = 1;

/// Its property.
pub const PROPERTY: &str = "power-saver-enabled";

/// The longest reply of the power service read: its state, with every
/// hold's application and reason at their longest, is far below.
const LONGEST: usize = 64 * 1024;

/// How long the service's socket is given to take the connection, and the
/// call.
const PATIENCE: Duration = Duration::from_secs(5);

/// Why the power service's state was not followed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The socket could not be connected to within five seconds.
    #[error("the power service's socket {socket} could not be reached")]
    Unreached {
        /// The socket.
        socket: String,
        /// Why.
        #[source]
        source: atomos_varlink::connection::Error,
    },
    /// The connection could not be made non-blocking, or shared with the
    /// loop that waits on it.
    #[error("the power service's connection could not be held")]
    Unheld(#[source] std::io::Error),
    /// The subscription was refused or ended.
    #[error("the power service's subscription failed")]
    Connection(#[from] atomos_varlink::connection::Error),
    /// A reply held no state: an error, or a state of another form.
    #[error("the power service's reply was not read")]
    Unread(#[from] Unread),
}

/// The power service's state, subscribed to.
#[derive(Debug)]
pub struct Subscription {
    client: Client,
    stream: UnixStream,
    /// Whether the service answered it once.
    answered: bool,
}

impl Subscription {
    /// A subscription to the state of the service at `socket`, asked and
    /// not yet answered.
    ///
    /// # Errors
    ///
    /// [`Error::Unreached`] where the socket cannot be connected to within
    /// five seconds, [`Error::Unheld`] where the connection cannot be held,
    /// and what sending the call failed with.
    pub fn asked(socket: &Path) -> Result<Self, Error> {
        let stream = client::connected(socket, PATIENCE).map_err(|source| Error::Unreached {
            socket: socket.display().to_string(),
            source,
        })?;
        stream.set_nonblocking(true).map_err(Error::Unheld)?;
        let mut client = Client::over(stream.try_clone().map_err(Error::Unheld)?, LONGEST);
        client.send(
            &atomos_power_interface::call::subscribe(),
            Vec::new(),
            PATIENCE,
        )?;
        Ok(Self {
            client,
            stream,
            answered: false,
        })
    }

    /// Whether a state of it was read once: a subscription worth making
    /// again where it ends.
    #[must_use]
    pub const fn answered(&self) -> bool {
        self.answered
    }

    /// The socket its replies come on, for a loop to wait on.
    #[must_use]
    pub const fn socket(&self) -> &UnixStream {
        &self.stream
    }

    /// Whether power is saved, as the replies that came say -- the last of
    /// them; none where none came.
    ///
    /// # Errors
    ///
    /// [`Error`] where the subscription ended, was refused, or a reply
    /// holds no profile.
    pub fn saving(&mut self) -> Result<Option<bool>, Error> {
        let mut saving = None;
        loop {
            match self.client.receive(Duration::ZERO) {
                Ok(answer) => {
                    saving = Some(saves(&answer.reply)?);
                    self.answered = true;
                }
                Err(atomos_varlink::connection::Error::TimedOut(_)) => return Ok(saving),
                Err(error) => return Err(error.into()),
            }
        }
    }
}

/// Whether the state `reply` says saves power: its profile in force is
/// `power-saver`.
///
/// # Errors
///
/// [`Error::Unread`] for an error, or a reply whose state is not of the
/// interface's form.
pub fn saves(reply: &Reply) -> Result<bool, Error> {
    Ok(State::read(reply)?.profile == Profile::PowerSaver)
}

#[cfg(test)]
mod tests {
    use atomos_json::Map;
    use atomos_power_interface::profile::Profile;
    use atomos_power_interface::state::{State, Unread};
    use atomos_varlink::message::Reply;

    use super::{Error, Subscription, saves};

    /// The interface's example with `profile` in force, written by the
    /// interface's own writer.
    fn state(profile: Profile) -> Reply {
        let example: atomos_json::Value = atomos_json::from_slice(include_bytes!(
            "../../atomos-power-interface/data/examples/state.json"
        ))
        .expect("the example reads");
        let atomos_json::Value::Object(fields) = example else {
            panic!("an object");
        };
        State {
            profile,
            ..State::of(&fields).expect("the example is a state")
        }
        .reply()
    }

    /// Verifies: REQ-ENV-39. Technique: partition -- each profile, a state
    /// of another form, an error. Oracle: specification -- decision 0202
    /// (the state's `profile` is the profile in force) and the Power
    /// Profile Monitor portal (`power-saver-enabled` while power is saved).
    #[test]
    fn power_is_saved_while_the_profile_in_force_is_power_saver() {
        assert!(saves(&state(Profile::PowerSaver)).expect("read"));
        assert!(!saves(&state(Profile::Balanced)).expect("read"));
        assert!(!saves(&state(Profile::Performance)).expect("read"));
        let mut numbered = state(Profile::Balanced);
        numbered
            .parameters
            .get_mut("state")
            .and_then(atomos_json::Value::as_object_mut)
            .expect("an object")
            .insert("profile".to_owned(), atomos_json::json!(3));
        assert!(matches!(
            saves(&numbered),
            Err(Error::Unread(Unread::Field("profile")))
        ));
        let refused = Reply::failed("org.varlink.service.MethodNotFound", Map::new());
        assert!(matches!(
            saves(&refused),
            Err(Error::Unread(Unread::Refused(name))) if name == "org.varlink.service.MethodNotFound"
        ));
    }

    /// Verifies: REQ-ENV-39. Technique: error guessing -- the power
    /// service's socket is not there. Oracle: specification -- decision
    /// 0136 point 2 as amended 2026-12-30 (a client's connect is the one
    /// bounded connect, `atomos_varlink::client::connected`, whose refusal
    /// is the kernel's) and the portal's own contract (unreached, said with
    /// the socket's path).
    #[test]
    fn a_power_service_socket_that_is_not_there_is_unreached_by_the_one_bounded_connect() {
        let directory = tempfile::tempdir().expect("a directory");
        let missing = directory.path().join("power");
        let asked = Subscription::asked(&missing);
        assert!(
            matches!(
                &asked,
                Err(Error::Unreached {
                    socket,
                    source: atomos_varlink::connection::Error::Socket(_),
                }) if *socket == missing.display().to_string()
            ),
            "{asked:?}"
        );
    }
}
