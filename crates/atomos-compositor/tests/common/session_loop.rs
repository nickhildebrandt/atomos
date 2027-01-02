// SPDX-License-Identifier: GPL-3.0-or-later

//! The session's own loop, for a test that serves a session in its own
//! thread: the compositor's event loop over the clients' sockets
//! ([`serve_clients`]), whose one wait names the clients ready -- a test
//! that dispatches the session's clients itself looks first
//! ([`SessionLoop::dispatched`]) --, and over a wakeup the test's peers in other threads
//! ping once they said something the test waits on -- turned as the compositor
//! turns it ([`atomos_compositor::session::turn`]): blocked until one of
//! them has something or the session's deadline comes, never past the
//! test's bound. A test so waits on what comes, never for a while (§5d
//! rule 44).

use std::fs::File;
use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use atomos_compositor::session::{Screen, Session, serve_clients, turn};
use atomos_event_loop::{EventLoop, Generic, Ping, PostAction, make_ping};

/// The session's loop of a test.
pub(crate) struct SessionLoop<S: Screen> {
    event_loop: EventLoop<Session<S>>,
    /// What a peer of the test pings once it said something.
    waker: Ping,
}

impl<S: Screen + 'static> SessionLoop<S> {
    /// The loop over `session`'s clients' sockets and the room of their
    /// connections, as the compositor's own watches them, and a wakeup:
    /// the clients' sockets are its sources from now on, moved from a loop
    /// they were sources of before.
    pub(crate) fn new(session: &mut Session<S>) -> Self {
        let event_loop = EventLoop::new().expect("an event loop");
        serve_clients(&event_loop.handle(), session).expect("the clients' sockets watched");
        let (waker, woken) = make_ping().expect("a wakeup");
        event_loop
            .handle()
            .insert_source(woken, |(), _: &mut Session<S>| {})
            .expect("the wakeup watched");
        Self { event_loop, waker }
    }

    /// One turn of the session's loop, as the compositor turns it: blocked
    /// until a source has something or the session's deadline comes, but
    /// not past `until`; then what is due done.
    pub(crate) fn turn(&mut self, session: &mut Session<S>, until: Instant) {
        turn(
            &mut self.event_loop,
            session,
            until.saturating_duration_since(Instant::now()),
        )
        .expect("a turn of the session");
    }

    /// Turns the session until `done` holds of it or `until` passed:
    /// whether it held.
    #[must_use]
    pub(crate) fn until(
        &mut self,
        session: &mut Session<S>,
        until: Instant,
        mut done: impl FnMut(&mut Session<S>) -> bool,
    ) -> bool {
        loop {
            if done(session) {
                return true;
            }
            if Instant::now() >= until {
                return false;
            }
            self.turn(session, until);
        }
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

    /// The loop turned without a wait, as the compositor's turn begins: the
    /// clients whose sockets are ready named, and the other sources'
    /// callbacks run. Whether it named a client readable.
    pub(crate) fn look(&mut self, session: &mut Session<S>) -> bool {
        self.event_loop
            .dispatch(Some(Duration::ZERO), session)
            .expect("the session's loop looked");
        session.clients_ready()
    }

    /// The clients the loop names ready dispatched at `now_us`, as a turn
    /// of the compositor's dispatches them ([`Session::dispatch_clients`]):
    /// the loop looked at first.
    pub(crate) fn dispatched(&mut self, session: &mut Session<S>, now_us: i64) {
        let _ready = self.look(session);
        session.dispatch_clients(now_us).expect("the clients read");
    }

    /// What a peer in another thread pings once it said something the test
    /// waits on: the turn waiting then ends.
    pub(crate) fn waker(&self) -> Ping {
        self.waker.clone()
    }

    /// Waits until one of the loop's sources has something -- a client's
    /// request, which is read then, a connection's room, a peer's ping --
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
