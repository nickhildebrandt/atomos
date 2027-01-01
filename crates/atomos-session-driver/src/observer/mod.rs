// SPDX-License-Identifier: Apache-2.0

//! The compositor's observation read: one connection to its socket, its
//! `Observe` called with `more`, and every reply read as one event
//! (`atomos_compositor_interface::observation::read`) into what is seen of
//! the session so far ([`Seen`]).
//!
//! The compositor tells the whole of what it shows first, and from then
//! on each change as it makes it, the first frame of a window once it was
//! presented. A wait for something it tells ([`Observer::until`]) reads
//! event after event until what is seen holds it, each read bounded by
//! what is left of the wait's deadline -- never a look again after a
//! pause. Each event is stamped with the moment it was read, on the
//! monotonic clock the compositor's presentation times are on.

use std::collections::BTreeMap;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_compositor_interface::observation::{
    self, Acknowledgement, Event, Focus, LIMIT, Malformed, OBSERVE, Overview, Presentation, Window,
};
use atomos_json::Map;
use atomos_syscall::time::{self, ClockId};
use atomos_syscall_process::Errno;
use atomos_varlink::client::Client;
use atomos_varlink::connection;
use atomos_varlink::message::Call;

/// Where the compositor of a person's session serves its observation.
pub const SOCKET: &str = observation::SOCKET;

atomos_error::error! {
    /// Why the observation was not read, or did not tell what was waited for.
    #[derive(Debug)]
    pub enum Error {
        /// Its socket could not be connected to: no compositor serves it --
        /// the image declares no test agent, or no session runs.
        #[error("the compositor's observation at {} could not be reached", path.display())]
        Unreached {
            /// The socket.
            path: PathBuf,
            /// Why.
            #[source]
            source: connection::Error,
        },
        /// The connection failed while it was read or written.
        #[error("the compositor's observation failed")]
        Connection(#[source] connection::Error),
        /// The compositor answered with an error: it refused the observer.
        #[error("the compositor refused the observation with {0}")]
        Refused(String),
        /// The compositor ended the observation: it ended, or closed an
        /// observer it does not serve.
        #[error("the compositor ended the observation")]
        Ended,
        /// A reply carried no event the driver reads.
        #[error("the compositor told what is no event")]
        Malformed(#[source] Malformed),
        /// The monotonic clock was not read.
        #[error("the monotonic clock was not read")]
        Clock(#[source] Errno),
        /// What a wait waited for was not told within its bound.
        #[error("not told within {} ms: {what}", within.as_millis())]
        Untold {
            /// What was waited for.
            what: String,
            /// The wait's bound.
            within: Duration,
        },
    }
}

/// A moment on the monotonic clock, from the clock's start.
pub type Moment = Duration;

/// The monotonic clock now.
///
/// # Errors
///
/// [`Error::Clock`].
pub fn now() -> Result<Moment, Error> {
    let now = time::clock_gettime(ClockId::Monotonic).map_err(Error::Clock)?;
    Ok(Duration::new(
        u64::try_from(now.tv_sec).unwrap_or(0),
        u32::try_from(now.tv_nsec).unwrap_or(0),
    ))
}

/// What is seen of the session: everything the compositor told so far, a
/// value unknown until it told it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Seen {
    /// The app windows mapped, by their numbers.
    pub windows: BTreeMap<u32, Window>,
    /// Each window's first frame presented, by its number.
    pub presented: BTreeMap<u32, Presentation>,
    /// Each window's last configure it acknowledged, by its number.
    pub acknowledged: BTreeMap<u32, Acknowledgement>,
    /// What has the keyboard.
    pub focus: Option<Focus>,
    /// Whether the session is locked.
    pub locked: Option<bool>,
    /// Whether the overview is open, and its search has the keyboard.
    pub overview: Option<Overview>,
    /// Whether the compositor is idle.
    pub idle: Option<bool>,
    /// The event nodes of the input devices the session took while this
    /// observer observed, `event<N>`, in the order told: told by the
    /// compositor once libinput added it, and to the observers observing
    /// then alone.
    pub attached: Vec<String>,
}

impl Seen {
    /// What is seen once `event` was told.
    pub fn apply(&mut self, event: &Event) {
        match event {
            Event::Mapped(window) | Event::Placed(window) => {
                self.windows.insert(window.number, window.clone());
            }
            Event::Unmapped(number) => {
                self.windows.remove(number);
                self.presented.remove(number);
                self.acknowledged.remove(number);
            }
            Event::Presented(presentation) => {
                self.presented.insert(presentation.number, *presentation);
            }
            Event::Acknowledged(acknowledgement) => {
                self.acknowledged
                    .insert(acknowledgement.number, *acknowledgement);
            }
            Event::Focus(focus) => self.focus = Some(focus.clone()),
            Event::Locked(locked) => self.locked = Some(*locked),
            Event::Overview(overview) => self.overview = Some(*overview),
            Event::Idle(idle) => self.idle = Some(*idle),
            Event::Attached(node) => self.attached.push(node.clone()),
        }
    }

    /// The windows mapped of the app `app`.
    pub fn windows_of<'seen>(&'seen self, app: &'seen str) -> impl Iterator<Item = &'seen Window> {
        self.windows
            .values()
            .filter(move |window| window.app.as_deref() == Some(app))
    }
}

/// An event told, with the moment it was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Told {
    /// The event.
    pub event: Event,
    /// When it was read.
    pub at: Moment,
}

/// One observer of the compositor's observation.
#[derive(Debug)]
pub struct Observer {
    client: Client,
    seen: Seen,
}

impl Observer {
    /// The observation at `path` (the compositor's is [`SOCKET`]) asked
    /// for, `within` at most.
    ///
    /// # Errors
    ///
    /// [`Error::Unreached`] where no compositor serves it, and what
    /// [`Observer::over`] fails with.
    pub fn connect(path: &Path, within: Duration) -> Result<Self, Error> {
        let client = Client::connect(path, LIMIT, within).map_err(|source| Error::Unreached {
            path: path.to_owned(),
            source,
        })?;
        Self::asked(client, within)
    }

    /// The observation asked for over the connected `stream`, `within` at
    /// most.
    ///
    /// # Errors
    ///
    /// [`Error::Connection`] where the call was not sent.
    pub fn over(stream: UnixStream, within: Duration) -> Result<Self, Error> {
        Self::asked(Client::over(stream, LIMIT), within)
    }

    /// `client`'s observation asked for.
    fn asked(mut client: Client, within: Duration) -> Result<Self, Error> {
        let mut call = Call::new(OBSERVE, Map::new());
        call.more = true;
        client
            .send(&call, Vec::new(), within)
            .map_err(Error::Connection)?;
        Ok(Self {
            client,
            seen: Seen::default(),
        })
    }

    /// What is seen so far.
    #[must_use]
    pub const fn seen(&self) -> &Seen {
        &self.seen
    }

    /// The next event told, `within` at most, and what is seen with it.
    ///
    /// # Errors
    ///
    /// [`Error::Untold`] with `what` where none came within it,
    /// [`Error::Refused`], [`Error::Ended`], [`Error::Malformed`],
    /// [`Error::Connection`] and [`Error::Clock`].
    pub fn next(&mut self, what: &str, within: Duration) -> Result<Told, Error> {
        let answer = self.client.receive(within).map_err(|error| match error {
            connection::Error::TimedOut(_) => Error::Untold {
                what: what.to_owned(),
                within,
            },
            // A compositor that ended with the call unread resets the
            // connection rather than closing it.
            connection::Error::Ended | connection::Error::Socket(Errno::CONNRESET) => Error::Ended,
            error => Error::Connection(error),
        })?;
        let at = now()?;
        if let Some(error) = answer.reply.error {
            return Err(Error::Refused(error));
        }
        let event = observation::read(&answer.reply.parameters).map_err(Error::Malformed)?;
        if !answer.reply.continues {
            return Err(Error::Ended);
        }
        self.seen.apply(&event);
        Ok(Told { event, at })
    }

    /// Every event told already read into what is seen, none waited for:
    /// the session as it is now, as far as the compositor told it.
    ///
    /// # Errors
    ///
    /// What [`Observer::next`] fails with but [`Error::Untold`], which
    /// ends the reading.
    pub fn caught_up(&mut self) -> Result<(), Error> {
        loop {
            match self.next("what was told already", Duration::ZERO) {
                Ok(_) => {}
                Err(Error::Untold { .. }) => return Ok(()),
                Err(error) => return Err(error),
            }
        }
    }

    /// Waits until the compositor told the session as it is, `within` at
    /// most: its first words end with whether it is idle, and it tells
    /// every input device the session takes from then on.
    ///
    /// # Errors
    ///
    /// What [`Observer::until`] fails with.
    pub fn observing(&mut self, within: Duration) -> Result<(), Error> {
        self.until("the session as it is", within, |seen| seen.idle.map(|_| ()))
    }

    /// Waits until the compositor told that the session took the input
    /// device of the event node `node` (`event5`) -- a take told after the
    /// first `told_before` of [`Seen::attached`], so that a device of the
    /// same node taken and gone before is not it --, `within` at most.
    ///
    /// # Errors
    ///
    /// What [`Observer::until`] fails with: [`Error::Untold`] naming the
    /// node where the bound passed first.
    pub fn took(&mut self, node: &str, told_before: usize, within: Duration) -> Result<(), Error> {
        self.until(&format!("the session's take of {node}"), within, |seen| {
            seen.attached
                .get(told_before..)
                .unwrap_or_default()
                .iter()
                .any(|taken| taken == node)
                .then_some(())
        })
    }

    /// What `found` finds in what is seen, waited for by every event told
    /// until it finds it, `within` at most -- `what` naming it where it was
    /// not told.
    ///
    /// # Errors
    ///
    /// What [`Observer::next`] fails with: [`Error::Untold`] where the
    /// bound passed first.
    pub fn until<T>(
        &mut self,
        what: &str,
        within: Duration,
        mut found: impl FnMut(&Seen) -> Option<T>,
    ) -> Result<T, Error> {
        let deadline = Instant::now() + within;
        loop {
            if let Some(found) = found(&self.seen) {
                return Ok(found);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            self.next(what, left).map_err(|error| match error {
                Error::Untold { what, .. } => Error::Untold { what, within },
                error => error,
            })?;
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
