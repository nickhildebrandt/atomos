// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The session observed (the session road, D-20261227-1526-4;
//! [`crate::observation`]): its observers accepted and read in the loop,
//! and told at the end of each turn what the session shows -- the
//! desktop's windows, focus, lock and overview, and whether the
//! compositor is idle, which is the session's to say.

use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};

use atomos_event_loop::{Generic, LoopHandle, PostAction};
use atomos_journal::Priority;
use atomos_journal::message::compositor::{COMPOSITOR_OBSERVATION_NOT_SERVED, COMPOSITOR_OBSERVED};
use atomos_peer::{Refusal, Roots};
use atomos_serving::accepting::{Accepted, Accepting};
use atomos_wayland_server::ClientId;

use atomos_wayland::geometry::{Logical, Rectangle};

use super::{Error, Screen, Session};
use crate::observation::{Observation, admission};

impl<S: Screen> Session<S> {
    /// The windows a frame drawn on `area` shows, which its observers are
    /// told of once it is presented ([`Session::observed_presented`]): none
    /// where nobody observes, so that an unobserved session asks nothing.
    pub(super) fn observed_windows(&self, area: Rectangle<Logical>) -> Vec<u32> {
        if self.observation.is_some() {
            self.desktop.windows_drawn_on(area)
        } else {
            Vec::new()
        }
    }

    /// Tells the observers the windows a frame showed, presented at
    /// `at_us`; nothing where nobody observes.
    pub(super) fn observed_presented(&mut self, windows: &[u32], at_us: i64) {
        if let Some(observation) = &mut self.observation {
            observation.presented(windows.iter().copied(), at_us);
        }
    }

    /// Tells `observation`'s observers what the session shows from now on.
    pub fn observe(&mut self, observation: Observation) {
        self.observation = Some(observation);
    }

    /// Whether the session is observed.
    #[must_use]
    pub const fn is_observed(&self) -> bool {
        self.observation.is_some()
    }

    /// Whether the compositor is idle: no configure waits for its client,
    /// nothing moves, no frame is wanted, no head has a frame on its way to
    /// the screen or a change still to draw, and no capture's flash shows.
    #[must_use]
    pub fn is_idle(&self) -> bool {
        !self.desktop.awaits_acknowledgement()
            && !self.desktop.is_animating()
            && !self.desktop.wants_frame()
            && self.flash.is_none()
            && self
                .heads
                .iter()
                .all(|head| head.waiting.is_empty() && !head.dirty)
    }

    /// Tells the observers what the session shows now, where it is
    /// observed: each window's client's unit read once, through its
    /// process's pidfd and the person's own manager's groups; and each
    /// input device its seat took since, by its event node.
    pub(super) fn follow_observation(&mut self) {
        // The devices taken are taken each turn, observed or not, so that
        // they stay bounded; an unobserved session says them to nobody.
        let taken = self
            .seat
            .as_mut()
            .map_or_default(|seat| seat.devices.take_taken());
        // Idleness is read only for observers: an unobserved session -- a
        // shipped image's -- walks no window and no head for it per turn.
        let idle = self.observation.is_some() && self.is_idle();
        let Some(observation) = &mut self.observation else {
            return;
        };
        for node in taken {
            observation.attached(node);
        }
        let clients = &self.clients;
        let mut seen = self
            .desktop
            .observed(|number, client| observation.unit(number, || unit_of(clients, client)));
        seen.idle = idle;
        let said = observation.tell(seen);
        self.said.extend(said);
    }

    /// Takes the observer that connected on `stream`: judged by `judged`
    /// before a byte of it is read -- on a machine by its user and the test
    /// agent's unit as the machine's groups list it
    /// ([`admission::admitted`], [`observe_where_declared`]) --, and served
    /// or closed unread, said. Served, by its number, with its socket for
    /// the loop to watch; none where it is not, or nothing is observed.
    pub fn admit_observer(
        &mut self,
        stream: UnixStream,
        judged: impl Fn(&UnixStream) -> Result<u32, Refusal>,
    ) -> Option<(u64, Result<OwnedFd, io::Error>)> {
        let observation = self.observation.as_mut()?;
        match observation.admit(stream, judged) {
            Ok(number) => Some((number, observation.descriptor(number)?)),
            Err(said) => {
                self.said.push(said);
                None
            }
        }
    }

    /// Reads and answers what the observer numbered `number` asked:
    /// whether it is still served.
    pub fn read_observer(&mut self, number: u64) -> bool {
        let Some(observation) = &mut self.observation else {
            return false;
        };
        if let Some(said) = observation.read(number) {
            self.said.push(said);
        }
        observation.serves(number)
    }

    /// What becomes of the observer numbered `number` once the loop was
    /// asked to watch it: one it could not watch, `watched` saying why, is
    /// given up, said -- the session goes on whatever becomes of one.
    pub fn watched_observer(&mut self, number: u64, watched: Result<(), io::Error>) {
        if let Err(why) = watched {
            self.give_up_observer(number, &atomos_error::said(&why));
        }
    }

    /// The observer numbered `number` given up because of `why`, said.
    pub fn give_up_observer(&mut self, number: u64, why: &str) {
        if let Some(observation) = &mut self.observation
            && let Some(said) = observation.give_up(number, why)
        {
            self.said.push(said);
        }
    }

    /// The accepting of the observation's listening socket, where the
    /// session is observed: what the loop watches ([`watch_observation`]).
    ///
    /// # Errors
    ///
    /// When it cannot be duplicated.
    pub fn observation_accepting(&self) -> Option<Result<Accepting<UnixListener>, io::Error>> {
        self.observation.as_ref().map(Observation::accepting)
    }
}

/// The unit of the person's own manager the process of `client` runs in,
/// through its pidfd: none where it cannot be told.
fn unit_of(clients: &atomos_wayland::clients::Clients, client: &ClientId) -> Option<String> {
    let pidfd = clients.peer_pidfd(client)?.ok()?;
    let uid = atomos_syscall::process::getuid().as_raw();
    atomos_peer::unit::placed(&pidfd, uid, std::path::Path::new("/proc"))
        .ok()
        .flatten()
        .map(|placement| placement.unit)
}

/// Serves the observation where the road under `root` -- `/` on a
/// machine, the marker read from its test layer's path alone
/// ([`admission::declared`]) -- is declared: bound in `directory`, the
/// compositor's runtime directory, and its socket added to the loop of
/// `handle` ([`watch_observation`]). Said with the session's lines: where
/// it is served and to which unit, or why it could not be; nothing where
/// nothing is declared.
///
/// # Errors
///
/// When the loop refuses its socket.
pub fn observe_where_declared<S: Screen + 'static>(
    handle: &LoopHandle<Session<S>>,
    session: &mut Session<S>,
    root: &std::path::Path,
    directory: &std::path::Path,
) -> Result<(), Error> {
    let Some(agent) = admission::declared(root) else {
        return Ok(());
    };
    let observation = match Observation::listen(directory, agent.clone()) {
        Ok(observation) => observation,
        Err(unbound) => {
            session.said.push((
                Priority::Error,
                &COMPOSITOR_OBSERVATION_NOT_SERVED,
                atomos_error::said(&unbound),
            ));
            return Ok(());
        }
    };
    session.said.push((
        Priority::Notice,
        &COMPOSITOR_OBSERVED,
        format!(
            "the session is observed: what it shows is told at {} to the test agent's unit {} \
             alone",
            observation.path().display(),
            observation.agent().unit
        ),
    ));
    session.observe(observation);
    let roots = Roots::machine();
    let judged = move |stream: &UnixStream| admission::admitted(stream, &agent, &roots);
    watch_observation(handle, session, judged)
}

/// Adds the observation's listening socket to the loop of `handle`, where
/// the session is observed, on the accepting path of atomos's serving loop
/// ([`atomos_serving::accepting`]: a failure to accept pauses the socket
/// and is said, never spun on): each observer `judged` admits
/// ([`Session::admit_observer`]) added in turn, read when it asked
/// something, and taken out once it is no longer served.
///
/// # Errors
///
/// When a descriptor cannot be duplicated, or the loop refuses it.
pub fn watch_observation<S: Screen + 'static>(
    handle: &LoopHandle<Session<S>>,
    session: &Session<S>,
    judged: impl Fn(&UnixStream) -> Result<u32, Refusal> + 'static,
) -> Result<(), Error> {
    let Some(accepting) = session.observation_accepting() else {
        return Ok(());
    };
    let observers = handle.clone();
    let accepted = move |accepted, session: &mut Session<S>| {
        match accepted {
            Accepted::Connection(stream) => {
                if let Some((number, descriptor)) = session.admit_observer(stream, &judged) {
                    let watched = descriptor.and_then(|descriptor| {
                        watch_observer(&observers, number, descriptor).map_err(io::Error::other)
                    });
                    session.watched_observer(number, watched);
                }
            }
            Accepted::Resumed(said)
            | Accepted::Refused {
                said: Some(said), ..
            }
            | Accepted::Shut(said) => session.said.push(said),
            Accepted::Refused { said: None, .. } => {}
        }
        session.flush();
    };
    handle.insert_source(accepting?, accepted)?;
    Ok(())
}

/// The socket `descriptor` of the observer numbered `number` added to the
/// loop of `handle`: read when it asked something, and taken out once it
/// is no longer served.
///
/// # Errors
///
/// When the loop refuses it.
fn watch_observer<S: Screen + 'static>(
    handle: &LoopHandle<Session<S>>,
    number: u64,
    descriptor: OwnedFd,
) -> Result<(), atomos_event_loop::Error> {
    let read = move |_, session: &mut Session<S>| {
        let served = session.read_observer(number);
        // An observer that asked to observe is told the whole of what the
        // session shows at once, not at the session's next turn of its own.
        session.flush();
        Ok(if served {
            PostAction::Continue
        } else {
            PostAction::Remove
        })
    };
    handle.insert_source(
        Generic::<_, std::convert::Infallible>::new(descriptor),
        read,
    )?;
    Ok(())
}
