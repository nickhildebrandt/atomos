// SPDX-License-Identifier: GPL-3.0-or-later

//! A greeter's session: the greeter it starts on a socket it connected
//! itself, served as its one client, and ended with it
//! (`crate::shell::greeter`).

use std::io;
use std::os::unix::net::UnixStream;
use std::path::Path;

use atomos_journal::Priority;
use atomos_journal::message::compositor::{
    COMPOSITOR_GREETER_ENDED, COMPOSITOR_GREETER_NOT_STARTED, COMPOSITOR_GREETER_STARTED,
};
use atomos_syscall::process::ChildStatus;
use atomos_wayland::clients::Unserved;

use super::{Screen, Session, SessionLocations};
use crate::input::bindings::Keys;
use crate::shell::HandedRole;
use crate::shell::greeter::{Ended, Greeter};

impl<S: Screen> Session<S> {
    /// Ends the greeter, where it runs: the session stops.
    pub fn stop_greeter(&mut self) {
        if let Some(greeter) = self.greeter.take() {
            greeter.stop();
        }
    }

    /// Starts the greeter from `program` on `login`, the login daemon's
    /// connection, told the session's `locations`, as the session's one
    /// client: the near end of its Wayland
    /// socket served in the greeter's role ([`HandedRole::Greeter`]), its
    /// pidfd watched from the next [`turn`](super::turn). Where it cannot be started, that
    /// is said and the session stops, ended as a greeter that failed.
    pub fn start_greeter(
        &mut self,
        program: &Path,
        login: UnixStream,
        locations: &SessionLocations,
    ) {
        // Served before it is started: no greeter runs that is not served.
        // Where it cannot be started, the near end's peer is gone and the
        // client is let go as any whose peer closed.
        let started = UnixStream::pair().and_then(|(near, far)| {
            self.serve_greeter(near).map_err(io::Error::other)?;
            Greeter::start(program, login, far, std::env::vars_os(), locations)
        });
        match started {
            Ok(greeter) => {
                self.greeter_unwatched = Some(greeter.process());
                self.greeter = Some(greeter);
                self.said.push((
                    Priority::Info,
                    &COMPOSITOR_GREETER_STARTED,
                    format!("started the greeter from {}", program.display()),
                ));
            }
            Err(error) => {
                self.said.push((
                    Priority::Error,
                    &COMPOSITOR_GREETER_NOT_STARTED,
                    format!(
                        "the greeter could not be started from {}: {}; the compositor ends",
                        program.display(),
                        atomos_error::said(&error)
                    ),
                ));
                self.greeter_ended = Some(Ended(ChildStatus::Exited(1)));
                self.stopping = true;
            }
        }
    }

    /// Serves `stream` as the greeter's connection, in the greeter's role
    /// ([`HandedRole::Greeter`], which holds no privileged global), and keeps
    /// the virtual terminals' keys alone from here on, as GNOME's login
    /// screen does ([`Keys::Greeter`]).
    ///
    /// # Errors
    ///
    /// [`Unserved`]: past a bound of the connections, or when the stream
    /// cannot be duplicated or made non-blocking.
    pub fn serve_greeter(&mut self, stream: UnixStream) -> Result<(), Unserved> {
        self.input.set_keys(Keys::Greeter);
        // Served before its program starts, which is handed the other end:
        // no process is named for it yet, so a greeter that stops answering
        // has its connection closed rather than its process ended.
        self.insert_shell_client(stream, HandedRole::Greeter, None)
    }

    /// How the greeter ended, where the session stopped with it: the
    /// compositor's own exit status is its.
    #[must_use]
    pub const fn greeter_ended(&self) -> Option<Ended> {
        self.greeter_ended
    }

    /// Waits for the greeter, whose pidfd became readable: it ended, and the
    /// session stops with it -- as a greeter that failed where how it ended
    /// cannot be read, which only another's wait for it could make so, and
    /// nothing in the compositor waits for it ([`Greeter::ended`]).
    pub(super) fn reap_greeter(&mut self) {
        let ended = self
            .greeter
            .take()
            .and_then(|greeter| greeter.ended())
            .unwrap_or(Ended(ChildStatus::Exited(1)));
        self.greeter_ended = Some(ended);
        self.stopping = true;
        self.said
            .push((Priority::Notice, &COMPOSITOR_GREETER_ENDED, ended.said()));
    }
}
