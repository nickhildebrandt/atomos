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
//! cosmic-comp with one client, against niri with five. Here a failure
//! pauses the socket as `atomos_journal::accepting` decides -- 10 ms
//! doubling to a second while failures last, said at each doubling -- and
//! the clients already connected never notice.

use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_event_loop::{
    EventSource, Generic, Poll, PostAction, TimeoutAction, Timer, Token, TokenFactory,
};
use atomos_journal::Priority;
use atomos_journal::accepting::Backoff;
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
    /// that says so.
    Resumed((Priority, String)),
    /// A connection could not be accepted; the socket waits `pause` before
    /// it asks again, and `said` is the line to say, where this failure is
    /// one of those a run of them says.
    Refused {
        /// How long the socket waits.
        pause: Duration,
        /// The line, where there is one.
        said: Option<(Priority, String)>,
    },
}

/// A listening socket the event loop accepts from: the compositor's own,
/// or a sandbox's ([`crate::security_context`]).
pub(crate) trait Listener: AsFd + std::fmt::Debug {
    /// The next waiting connection; `None` where none waits.
    ///
    /// # Errors
    ///
    /// What `accept(2)` answered other than that nothing waits.
    fn accept_stream(&self) -> Result<Option<UnixStream>, io::Error>;
}

impl Listener for ListeningSocket {
    fn accept_stream(&self) -> Result<Option<UnixStream>, io::Error> {
        self.accept()
    }
}

impl Listener for UnixListener {
    // The listener does not wait: its owner made it so (`set_nonblocking`).
    fn accept_stream(&self) -> Result<Option<UnixStream>, io::Error> {
        match self.accept() {
            Ok((stream, _address)) => Ok(Some(stream)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error),
        }
    }
}

/// The accepting of a listening socket, paused and backed off after a
/// failure: the one path every listening source of the crate accepts by.
#[derive(Debug)]
pub(crate) struct Accepting<L: Listener> {
    /// What the journal calls the socket.
    name: String,
    socket: Generic<L>,
    pause: Option<Timer>,
    backoff: Backoff,
    /// Whether the socket's last readiness held nothing to accept.
    empty: bool,
}

impl<L: Listener> Accepting<L> {
    /// `listener`, called `name` in what is said of it.
    pub(crate) fn new(listener: L, name: &str) -> Self {
        Self {
            name: name.to_owned(),
            socket: Generic::new(listener),
            pause: None,
            backoff: Backoff::default(),
            empty: false,
        }
    }

    /// Whether the socket's last readiness held nothing to accept: a
    /// listening socket another holder of it shut for reading is ready for
    /// ever, and has nothing (`accept(2)` answers `EAGAIN`). Only the
    /// compositor holds its public socket; a sandbox holds its own.
    pub(crate) const fn was_empty(&self) -> bool {
        self.empty
    }

    /// The listening socket accepted on, for its state to be asked.
    pub(crate) fn listener(&self) -> &L {
        self.socket.get_ref()
    }

    /// The name the socket is said by: for the public socket, what a
    /// client finds in `WAYLAND_DISPLAY`.
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// The accepting of one readiness: every waiting client, until the
    /// socket has none or fails.
    fn accepted(
        &mut self,
        result: Result<Option<UnixStream>, io::Error>,
        callback: &mut impl FnMut(Accepted),
    ) -> Option<PostAction> {
        match result {
            Ok(Some(stream)) => {
                if let Some(said) = self.backoff.accepted(&self.name) {
                    callback(Accepted::Resumed(said));
                }
                let process = socket_peerpidfd(&stream).ok();
                callback(Accepted::Client { stream, process });
                None
            }
            // Nothing waits: Linux answers so only where it had a
            // descriptor to give, which ends a run of failures.
            Ok(None) => {
                if let Some(said) = self.backoff.nothing_waiting(&self.name) {
                    callback(Accepted::Resumed(said));
                }
                Some(PostAction::Continue)
            }
            Err(error) => {
                let (pause, said) = self.backoff.failed(&self.name, &error);
                callback(Accepted::Refused { pause, said });
                self.pause = Some(Timer::from_duration(pause));
                // The socket stops asking until the pause has passed.
                self.socket.pause();
                Some(PostAction::Reregister)
            }
        }
    }

    /// One readiness of the event loop: the pause ended, or every waiting
    /// connection accepted and handed to `callback`.
    ///
    /// Only the readiness's first `accept(2)` was told by the socket that a
    /// connection waits. Each later one asks whether another came, and
    /// Linux takes the new descriptor -- and the file and the socket behind
    /// it -- before it looks: in a process at its descriptor limit the one
    /// after a connection accepted fails with `EMFILE` though none waits.
    /// So a later failure ends the readiness and is no refusal. The socket
    /// is watched level-triggered: where a connection does wait, it is
    /// ready again at once, and the next readiness's first `accept(2)`
    /// fails for it and is counted.
    pub(crate) fn process_events(
        &mut self,
        token: Token,
        mut callback: impl FnMut(Accepted),
    ) -> Result<PostAction, io::Error> {
        if let Some(pause) = self.pause.as_mut() {
            let mut elapsed = false;
            pause.process_events(token, |_| {
                elapsed = true;
                TimeoutAction::Drop
            })?;
            if elapsed {
                self.pause = None;
                self.socket.resume();
                return Ok(PostAction::Reregister);
            }
        }
        // The socket's own source says whether the event is its own.
        let mut readable = false;
        self.socket.process_events(token, |()| {
            readable = true;
            Ok(PostAction::Continue)
        })?;
        if !readable {
            return Ok(PostAction::Continue);
        }
        let mut first = true;
        loop {
            let result = self.socket.get_ref().accept_stream();
            if !first && result.is_err() {
                return Ok(PostAction::Continue);
            }
            self.empty = first && matches!(result, Ok(None));
            first = false;
            if let Some(action) = self.accepted(result, &mut callback) {
                return Ok(action);
            }
        }
    }

    /// Registers the socket, and the pause where one runs, with the event
    /// loop: what the event source that holds this socket does when it is
    /// inserted.
    pub(crate) fn register(
        &mut self,
        poll: &mut Poll,
        token_factory: &mut TokenFactory,
    ) -> Result<(), atomos_event_loop::Error> {
        self.socket.register(poll, token_factory)?;
        if let Some(pause) = self.pause.as_mut() {
            pause.register(poll, token_factory)?;
        }
        Ok(())
    }

    /// Registers the socket again with its interest of now -- none while a
    /// pause runs -- and the pause anew: what the holding event source does
    /// when the loop asks it to.
    pub(crate) fn reregister(
        &mut self,
        poll: &mut Poll,
        token_factory: &mut TokenFactory,
    ) -> Result<(), atomos_event_loop::Error> {
        self.socket.reregister(poll, token_factory)?;
        if let Some(pause) = self.pause.as_mut() {
            pause.unregister(poll)?;
            pause.register(poll, token_factory)?;
        }
        Ok(())
    }

    /// Takes the socket and its pause out of the event loop: what the
    /// holding event source does when it is removed.
    pub(crate) fn unregister(&mut self, poll: &mut Poll) -> Result<(), atomos_event_loop::Error> {
        self.socket.unregister(poll)?;
        if let Some(pause) = self.pause.as_mut() {
            pause.unregister(poll)?;
        }
        Ok(())
    }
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
    accepting: Accepting<ListeningSocket>,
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
            accepting: Accepting::new(socket, name),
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

    fn process_events<F>(&mut self, token: Token, callback: F) -> Result<PostAction, io::Error>
    where
        F: FnMut(Accepted),
    {
        self.accepting.process_events(token, callback)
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
        self.accepting.reregister(poll, token_factory)
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), atomos_event_loop::Error> {
        self.accepting.unregister(poll)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;
    use std::time::Instant;

    use atomos_journal::Priority;
    use atomos_journal::accepting::{LONGEST_PAUSE, Listening, Said};
    use atomos_testkit::descriptors::Full;
    use atomos_testkit::run::Run;
    use atomos_testkit::timeout::Timeout;

    use super::{Accepted, Accepting, Listener as _};

    /// The test that runs alone in a child, its table of descriptors full.
    const CHILD: &str = "ATOMOS_WAYLAND_SOCKET_ACCEPTING_CHILD";

    /// A listening socket of the test's own in `directory`, made not to
    /// wait, as each of the three is.
    fn bound(directory: &tempfile::TempDir, name: &str) -> UnixListener {
        let listener = UnixListener::bind(directory.path().join(name)).expect("bound");
        listener.set_nonblocking(true).expect("made not to wait");
        listener
    }

    /// One run out of descriptors, the same for each form of the policy:
    /// `accept` asked three times while the table is full -- `EMFILE`
    /// each time, nothing waiting --, and once more after a descriptor is
    /// freed, which finds nothing waiting. What each asking said, in turn.
    fn episode(mut accept: impl FnMut() -> Vec<Said>) -> Vec<Said> {
        let mut full = Full::held();
        let mut said: Vec<Said> = (0..3).flat_map(|_| accept()).collect();
        full.free();
        said.extend(accept());
        said
    }

    #[test]
    fn one_run_out_of_descriptors_is_said_alike_by_every_form_of_the_one_policy() {
        let name = "socket::tests::one_run_out_of_descriptors_is_said_alike_by_every_form_of_the_one_policy";
        if std::env::var_os(CHILD).is_none() {
            let output = Run::new(std::env::current_exe().expect("the test binary"))
                .args(["--exact", name, "--test-threads=1"])
                .env(CHILD, "1")
                .timeout(Timeout::Answer)
                .stderr_to_stdout()
                .output()
                .expect("the test again");
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
            return;
        }
        let directory = tempfile::tempdir().expect("a directory");
        // A poll loop's: each asking after the pause before it has passed.
        let mut listening =
            Listening::new(bound(&directory, "listening"), "socket").expect("made not to wait");
        let mut now = Instant::now();
        let polled = episode(|| {
            now += LONGEST_PAUSE;
            listening.accept(now).1.into_iter().collect()
        });
        // A thread's that waits in accept(2): each answer one of the
        // connections it serves.
        let served = {
            let listener = bound(&directory, "served");
            let mut said = Vec::new();
            let mut asked = 0;
            let mut full: Option<Full> = None;
            atomos_journal::accepting::serve(
                std::iter::from_fn(|| {
                    asked += 1;
                    match asked {
                        1 => full = Some(Full::held()),
                        4 => full.iter_mut().for_each(Full::free),
                        5 => return None,
                        _ => {}
                    }
                    Some(listener.accept().map(|(stream, _)| stream))
                }),
                "socket",
                drop,
                drop,
                |priority, line: &str| said.push((priority, line.to_owned())),
            );
            drop(full);
            said
        };
        // The compositor's: each answer of the socket handed on as its
        // event source hands it.
        let mut accepting = Accepting::new(bound(&directory, "compositor"), "socket");
        let handed = episode(|| {
            let mut said = Vec::new();
            let answer = accepting.listener().accept_stream();
            accepting.accepted(answer, &mut |accepted| match accepted {
                Accepted::Resumed(line)
                | Accepted::Refused {
                    said: Some(line), ..
                } => said.push(line),
                Accepted::Refused { said: None, .. } | Accepted::Client { .. } => {}
            });
            said
        });
        // The first and second failure said, not the third; the run's end
        // said once a descriptor was to be had, though nothing waited.
        assert_eq!(polled.len(), 3, "{polled:?}");
        for (number, (priority, line)) in polled.iter().take(2).enumerate() {
            assert_eq!(*priority, Priority::Error);
            let times = number + 1;
            assert!(
                line.starts_with(&format!(
                    "socket: a connection could not be accepted, {times} time(s) in a row: "
                )) && line.contains("(os error 24)"),
                "{line}"
            );
        }
        assert_eq!(
            polled[2],
            (
                Priority::Info,
                "socket: accepting again, after 3 failure(s) in a row".to_owned()
            )
        );
        assert_eq!(served, polled);
        assert_eq!(handed, polled);
    }
}
