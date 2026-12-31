// SPDX-License-Identifier: GPL-3.0-or-later

//! The session's own loop, for a test that serves a session in its own
//! thread: the compositor's event loop over the clients' sockets
//! ([`serve_clients`]), over its captures' read backs
//! ([`watch_read_backs`]) and over what the test watches beside them -- a
//! listening socket, a counter its peers in other threads add to once they
//! said something the test waits on -- waited on as the compositor waits
//! ([`atomos_compositor::session::turn`]): blocked until one of them has
//! something or the session's deadline comes, never past the test's bound.
//! A test so waits on what comes, never for a while (§5d rule 44).

use std::fs::File;
use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use atomos_compositor::session::{Screen, Session, serve_clients, watch_read_backs};
use atomos_event_loop::{EventLoop, Generic, PostAction};

/// The session's loop of a test.
pub(crate) struct SessionLoop<S: Screen> {
    event_loop: EventLoop<Session<S>>,
}

impl<S: Screen + 'static> SessionLoop<S> {
    /// The loop over `session`'s clients' sockets, the room of their
    /// connections and its captures' read backs, as the compositor's own
    /// watches them.
    pub(crate) fn new(session: &mut Session<S>) -> Self {
        let event_loop = EventLoop::new().expect("an event loop");
        serve_clients(&event_loop.handle(), session).expect("the clients' sockets watched");
        watch_read_backs(&event_loop.handle(), session).expect("the read backs watched");
        Self { event_loop }
    }
}

impl<S: Screen> SessionLoop<S> {
    /// `file` watched beside the clients' sockets: a wait ends once it has
    /// something to read, which the test takes itself where it turns the
    /// session -- a listening socket's next client.
    pub(crate) fn woken_by(&self, file: OwnedFd) {
        self.event_loop
            .handle()
            .insert_source(
                Generic::<_, std::io::Error>::new(file),
                |_, _: &mut Session<S>| Ok(PostAction::Continue),
            )
            .expect("the file watched");
    }

    /// `counter`, an eventfd a peer in another thread adds to once it said
    /// something the test waits on, watched beside the clients' sockets: a
    /// wait ends once it was added to, and what it counted is read away.
    pub(crate) fn woken_by_count(&self, counter: File) {
        let read = counter.try_clone().expect("a copy of the counter");
        self.event_loop
            .handle()
            .insert_source(
                Generic::<_, std::io::Error>::new(counter),
                move |_, _: &mut Session<S>| {
                    let mut count = [0; 8];
                    (&read).read_exact(&mut count)?;
                    Ok(PostAction::Continue)
                },
            )
            .expect("the counter watched");
    }

    /// Waits until one of the loop's sources has something -- a client's
    /// request, which is read then, a connection's room, a read back's
    /// step, which is taken on then, a peer's count --
    /// or the session's deadline on its clock comes, but not past `until`.
    /// Nothing else of a turn is done: the test does that as it does it.
    pub(crate) fn wait(&mut self, session: &mut Session<S>, until: Instant) {
        let left = until.saturating_duration_since(Instant::now());
        let now_us = session.now_us().expect("the clock");
        let wait = session.deadline().map_or(left, |deadline| {
            Duration::from_micros(u64::try_from(deadline.saturating_sub(now_us)).unwrap_or(0))
                .min(left)
        });
        self.event_loop
            .dispatch(Some(wait), session)
            .expect("the session's loop waited");
    }
}
