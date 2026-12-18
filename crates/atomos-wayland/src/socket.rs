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
use std::os::unix::net::UnixStream;
use std::time::Duration;

use atomos_journal::Priority;
use atomos_journal::accepting::Backoff;
use calloop::generic::Generic;
use calloop::timer::{TimeoutAction, Timer};
use calloop::{EventSource, Interest, Mode, Poll, PostAction, Readiness, Token, TokenFactory};
use wayland_server::{BindError, ListeningSocket};

/// What the socket hands the compositor.
#[derive(Debug)]
pub enum Accepted {
    /// A client connected.
    Client(UnixStream),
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

/// A listening socket under `$XDG_RUNTIME_DIR`, locked against a second
/// compositor on the same name, as an event source.
#[derive(Debug)]
pub struct ListeningSocketSource {
    name: String,
    socket: Generic<ListeningSocket>,
    pause: Option<Timer>,
    backoff: Backoff,
}

impl ListeningSocketSource {
    /// Binds `name` in `$XDG_RUNTIME_DIR`.
    ///
    /// # Errors
    ///
    /// [`BindError`] where the directory is unset or the name is taken.
    pub fn bind(name: &str) -> Result<Self, BindError> {
        Ok(Self::of(ListeningSocket::bind(name)?, name))
    }

    /// Binds the first free name of `wayland-1` to `wayland-32`.
    ///
    /// # Errors
    ///
    /// [`BindError`] where the directory is unset or every name is taken.
    pub fn bind_free() -> Result<Self, BindError> {
        let socket = ListeningSocket::bind_auto("wayland", 1..33)?;
        let name = socket
            .socket_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        Ok(Self::of(socket, &name))
    }

    fn of(socket: ListeningSocket, name: &str) -> Self {
        Self {
            name: name.to_owned(),
            socket: Generic::new(socket, Interest::READ, Mode::Level),
            pause: None,
            backoff: Backoff::default(),
        }
    }

    /// The socket's name: what a client finds in `WAYLAND_DISPLAY`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The accepting of one readiness: every waiting client, until the
    /// socket has none or fails.
    fn accepted(
        &mut self,
        result: io::Result<Option<UnixStream>>,
        callback: &mut impl FnMut(Accepted, &mut ()),
    ) -> Option<PostAction> {
        match result {
            Ok(Some(stream)) => {
                if let Some(said) = self.backoff.accepted(&self.name) {
                    callback(Accepted::Resumed(said), &mut ());
                }
                callback(Accepted::Client(stream), &mut ());
                None
            }
            Ok(None) => Some(PostAction::Continue),
            Err(error) => {
                let (pause, said) = self.backoff.failed(&self.name, &error);
                callback(Accepted::Refused { pause, said }, &mut ());
                self.pause = Some(Timer::from_duration(pause));
                // The socket stops asking until the pause has passed.
                self.socket.interest = Interest::EMPTY;
                Some(PostAction::Reregister)
            }
        }
    }
}

impl EventSource for ListeningSocketSource {
    type Event = Accepted;
    type Metadata = ();
    type Ret = ();
    type Error = io::Error;

    fn process_events<F>(
        &mut self,
        readiness: Readiness,
        token: Token,
        mut callback: F,
    ) -> io::Result<PostAction>
    where
        F: FnMut(Self::Event, &mut Self::Metadata) -> Self::Ret,
    {
        if let Some(pause) = self.pause.as_mut() {
            let mut elapsed = false;
            pause.process_events(readiness, token, |_, ()| {
                elapsed = true;
                TimeoutAction::Drop
            })?;
            if elapsed {
                self.pause = None;
                self.socket.interest = Interest::READ;
                return Ok(PostAction::Reregister);
            }
        }
        // The socket's own source says whether the event is its own.
        let mut readable = false;
        self.socket.process_events(readiness, token, |_, _| {
            readable = true;
            Ok(PostAction::Continue)
        })?;
        if !readable {
            return Ok(PostAction::Continue);
        }
        loop {
            let result = self.socket.get_ref().accept();
            if let Some(action) = self.accepted(result, &mut callback) {
                return Ok(action);
            }
        }
    }

    fn register(
        &mut self,
        poll: &mut Poll,
        token_factory: &mut TokenFactory,
    ) -> calloop::Result<()> {
        self.socket.register(poll, token_factory)?;
        if let Some(pause) = self.pause.as_mut() {
            pause.register(poll, token_factory)?;
        }
        Ok(())
    }

    fn reregister(
        &mut self,
        poll: &mut Poll,
        token_factory: &mut TokenFactory,
    ) -> calloop::Result<()> {
        self.socket.reregister(poll, token_factory)?;
        if let Some(pause) = self.pause.as_mut() {
            pause.unregister(poll)?;
            pause.register(poll, token_factory)?;
        }
        Ok(())
    }

    fn unregister(&mut self, poll: &mut Poll) -> calloop::Result<()> {
        self.socket.unregister(poll)?;
        if let Some(pause) = self.pause.as_mut() {
            pause.unregister(poll)?;
        }
        Ok(())
    }
}
