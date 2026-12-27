// SPDX-License-Identifier: Apache-2.0
//
// From Smithay (commit c1328901) by Victor Berger, Victoria Brekenfeld and
// the Smithay contributors, under the MIT licence, whose notice is in this
// crate's ATTRIBUTION.md; changed for atomos as decision 0112 records.

//! The listening socket clients connect to, as a source of the event loop.
//!
//! **A failure to accept is never fatal** (desktop-quality ST-7, rules
//! R22.33). Smithay's source returned `accept(2)`'s error to the event loop,
//! which ended `run()`: a client that filled the compositor's descriptors
//! (`EMFILE`) ended the session for every client -- measured against
//! cosmic-comp with one client, against niri with five. Here the socket is
//! accepted from on the accepting path of atomos's serving loop,
//! [`atomos_serving::accepting`]: a failure pauses it -- 10 ms doubling to a
//! second while failures last, said at each doubling -- and the clients
//! already connected never notice.

use std::convert::Infallible;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_event_loop::{EventSource, Poll, PostAction, Readiness, Token, TokenFactory};
use atomos_journal::Said;
use atomos_serving::accepting::{self, Accepting};
use atomos_syscall::net::sockopt::socket_peerpidfd;
use wayland_server::ListeningSocket;

/// What the socket hands the compositor.
#[derive(Debug)]
pub enum Accepted {
    /// A client connected: its end of the connection, and a pidfd of the
    /// process that connected, as the kernel named it when the connection
    /// was accepted (`SO_PEERPIDFD`) -- what the compositor ends the client's
    /// program by, at the person's word, whatever has taken its process ID
    /// since. `None` where the kernel names none: the process ended before
    /// its connection was accepted. Only a connection made by `connect(2)`
    /// names its maker: both ends of a pair from `socketpair(2)` name the
    /// process that made the pair, so a client the compositor connected
    /// itself is never one of these (mutter#4038 ended gnome-shell itself
    /// so).
    Client {
        /// The connection.
        stream: UnixStream,
        /// The process that connected.
        process: Option<OwnedFd>,
    },
    /// Connections are accepted again after a run of failures: the line
    /// that says so, with its message of the journal's catalogue.
    Resumed(Said),
    /// A connection could not be accepted; the socket waits `pause` before
    /// it asks again, and `said` is the line to say, where this failure is
    /// one of those a run of them says.
    Refused {
        /// How long the socket waits.
        pause: Duration,
        /// The line, with its message of the journal's catalogue, where
        /// there is one.
        said: Option<Said>,
    },
    /// The socket was shut for reading, and left the loop: the line that
    /// says so.
    Shut(Said),
}

impl From<accepting::Accepted<UnixStream>> for Accepted {
    /// A connection named by the process that made it.
    fn from(accepted: accepting::Accepted<UnixStream>) -> Self {
        match accepted {
            accepting::Accepted::Connection(stream) => {
                let process = socket_peerpidfd(&stream).ok();
                Self::Client { stream, process }
            }
            accepting::Accepted::Resumed(said) => Self::Resumed(said),
            accepting::Accepted::Refused { pause, said } => Self::Refused { pause, said },
            accepting::Accepted::Shut(said) => Self::Shut(said),
        }
    }
}

/// The compositor's public socket, as the serving loop's accepting path takes a
/// listener: wayland-server's, which does not wait.
#[derive(Debug)]
pub(crate) struct Public(ListeningSocket);

impl AsFd for Public {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl accepting::Listener for Public {
    type Stream = UnixStream;

    fn accept_stream(&self) -> Result<Option<UnixStream>, io::Error> {
        self.0.accept()
    }
}

/// The accepting of `listener`'s connections, each handed to `callback` as
/// the compositor takes it.
pub(crate) fn process<L>(
    accepting: &mut Accepting<L>,
    readiness: Readiness,
    token: Token,
    mut callback: impl FnMut(Accepted),
) -> Result<PostAction, Infallible>
where
    L: accepting::Listener<Stream = UnixStream>,
{
    accepting.process_events(readiness, token, |accepted| callback(accepted.into()))
}

/// A listening socket in the directory its caller names, locked against a
/// second compositor on the same name, as an event source.
///
/// The directory is always the caller's to name, never read from the
/// process's environment: a compositor started in a login session is
/// handed `XDG_RUNTIME_DIR` by PAM, last of all, and inside its unit's
/// confinement that directory is not there (`atomos-compositor` binds in
/// the runtime directory its unit is given, `$RUNTIME_DIRECTORY`).
#[derive(Debug)]
pub struct ListeningSocketSource {
    accepting: Accepting<Public>,
}

/// The numbers [`ListeningSocketSource::bind_free`] tries, `wayland-1` to
/// `wayland-32`, as Smithay's did: libwayland's `wl_display_add_socket_auto`
/// starts at `wayland-0`, which this leaves to a compositor that names it
/// (a kiosk's).
const FREE: std::ops::Range<u8> = 1..33;

/// What [`ListeningSocketSource::bind_free`] tried, said when every name
/// was taken.
const FREE_NAMES: &str = "every name of wayland-1 to wayland-32";

/// Why a socket was not bound in its directory. wayland-server's own error
/// keeps no errno of the lock file it could not open and names
/// `XDG_RUNTIME_DIR` whatever directory was asked; this names the
/// directory and the name.
#[derive(Debug, thiserror::Error)]
pub enum Unbound {
    /// The socket's lock file could not be made in the directory: the
    /// directory is not there, or is not the process's to write in.
    #[error("the lock file of a socket could not be made in {}", .0.display())]
    Unwritable(PathBuf),
    /// The name is held by another compositor, whose lock is on its file.
    #[error("{0} is held by another compositor")]
    Taken(String),
    /// The socket itself could not be bound, or an old one removed.
    #[error("{} could not be bound", .path.display())]
    Io {
        /// The socket's path.
        path: PathBuf,
        /// What the kernel answered.
        #[source]
        source: io::Error,
    },
}

impl ListeningSocketSource {
    /// Binds `name` in the directory `runtime`.
    ///
    /// # Errors
    ///
    /// [`Unbound`] where the directory cannot be written in -- or is not
    /// there -- or the name is taken.
    pub fn bind(runtime: &Path, name: &str) -> Result<Self, Unbound> {
        let path = runtime.join(name);
        match ListeningSocket::bind_absolute(path.clone()) {
            Ok(socket) => Ok(Self::of(socket, name)),
            // bind_absolute never reads the environment: an unset runtime
            // directory is a directory it could not write in, as it is.
            Err(
                wayland_server::BindError::PermissionDenied
                | wayland_server::BindError::RuntimeDirNotSet,
            ) => Err(Unbound::Unwritable(runtime.to_owned())),
            Err(wayland_server::BindError::AlreadyInUse) => Err(Unbound::Taken(name.to_owned())),
            Err(wayland_server::BindError::Io(source)) => Err(Unbound::Io { path, source }),
        }
    }

    /// Binds the first free name of `wayland-1` to `wayland-32` in the
    /// directory `runtime`.
    ///
    /// # Errors
    ///
    /// [`Unbound`] where the directory cannot be written in, or every
    /// name is taken.
    pub fn bind_free(runtime: &Path) -> Result<Self, Unbound> {
        for number in FREE {
            match Self::bind(runtime, &format!("wayland-{number}")) {
                Err(Unbound::Taken(_)) => {}
                bound => return bound,
            }
        }
        Err(Unbound::Taken(FREE_NAMES.to_owned()))
    }

    fn of(socket: ListeningSocket, name: &str) -> Self {
        Self {
            accepting: Accepting::new(Public(socket), name),
        }
    }

    /// The socket's name: what a client finds in `WAYLAND_DISPLAY`.
    #[must_use]
    pub fn name(&self) -> &str {
        self.accepting.name()
    }
}

impl EventSource for ListeningSocketSource {
    type Event = Accepted;
    type Ret = ();
    /// A failure to accept pauses the socket, and fails nothing.
    type Error = Infallible;

    fn process_events<F>(
        &mut self,
        readiness: Readiness,
        token: Token,
        callback: F,
    ) -> Result<PostAction, Infallible>
    where
        F: FnMut(Accepted),
    {
        process(&mut self.accepting, readiness, token, callback)
    }

    fn register(
        &mut self,
        poll: &mut Poll,
        token_factory: &mut TokenFactory,
    ) -> Result<(), atomos_event_loop::Error> {
        self.accepting.register(poll, token_factory)
    }

    fn reregister(
        &mut self,
        poll: &mut Poll,
        token_factory: &mut TokenFactory,
    ) -> Result<(), atomos_event_loop::Error> {
        self.accepting.register(poll, token_factory)
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), atomos_event_loop::Error> {
        self.accepting.unregister(poll)
    }
}
