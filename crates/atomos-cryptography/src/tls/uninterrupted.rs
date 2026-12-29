// SPDX-License-Identifier: Apache-2.0

//! A socket read and written within a bound and never ended sooner by a
//! signal: [`Uninterrupted`], what every socket of atomos's that is given a
//! timeout is read through (CONTRIBUTING.md §5d rule 38) -- the stream a TLS
//! connection is made over above all, which is why it is here.
//!
//! **The flaw this ends.** A socket given a timeout (`SO_RCVTIMEO`,
//! `SO_SNDTIMEO`, which `set_read_timeout` and `set_write_timeout` set) is
//! never restarted after a signal: a read on it that a signal interrupts
//! fails as interrupted (`EINTR`), whether the signal has a handler or not
//! -- a stop and a continue do it to a process with none (signal(7),
//! "Interruption of system calls and library functions by stop signals").
//! The standard library's `read_exact`, `read_line`, `read_to_end`,
//! `io::copy` and `write_all` make such a read again. OpenSSL does not: its
//! BIO over a Rust stream takes an interrupted read for a failed one and
//! ends the handshake or the connection, and takes a timeout's `WouldBlock`
//! for "ask again", which ends a blocking handshake half-way. Nor does a
//! loop of bare `read`s or `recv`s that ends on any error. Measured here:
//! with the process stopped and continued by another, 180 of 200 parallel
//! reads on sockets with a timeout failed as interrupted; a test HTTPS
//! server lost 57 of 180 handshakes under
//! parallel load (2026-12-14). On a machine that is a pull, a fetch or a
//! claim failed by `Ctrl-Z` and `fg`, a debugger, or a cgroup's freezer.
//!
//! **What [`Uninterrupted`] does.** It holds a bound, how long one read or
//! one write may wait for the peer: an idle bound, as a socket's own
//! timeout is, so that a long transfer that keeps moving is never cut off.
//! Each read and write is given the bound from when it is asked, and made
//! again where a signal interrupts it, given only what is left of that
//! bound -- so that no number of signals stretches one wait past it. A
//! `WouldBlock`, which is how the kernel says its timeout passed, is asked
//! again while time is left (the kernel counts in its own ticks); once none
//! is, the read or write fails as `TimedOut`, which OpenSSL and the
//! standard library both take as final. A `TimedOut` from the kernel is
//! `ETIMEDOUT`, a connection that died -- keepalive or retransmission gave
//! up -- and is handed on, never asked again: asked again, it would read as
//! a clean end. Everything else is handed on as it came. A datagram
//! socket's receive is bounded and made again the same way by
//! [`Uninterrupted::received`].
//!
//! An exchange that must end by a time, however its bytes trickle in,
//! is given a deadline besides ([`Uninterrupted::set_deadline`]): no read
//! or write waits past it, so that a peer sending a byte just inside each
//! bound cannot hold one exchange for longer than its whole time.
//!
//! **The clock.** A bound and a deadline are reckoned on a [`Clock`]: the
//! machine's monotonic one, [`Monotonic`], unless a test hands in another
//! ([`Uninterrupted::with_clock`]) -- a test's, which moves only as the
//! test moves it, so that a peer slower than the bound, or a server's own
//! work longer than it, is one the test dates past it, not one the test
//! waits for on the machine's clock (CONTRIBUTING.md §5d rule 44). The
//! socket's own timeout is what is left on that clock.
//!
//! An exchange its owner may be asked to end -- a job of the CI's driver a
//! run stops, whose fetch must leave nothing behind -- is handed a stop
//! besides ([`Uninterrupted::set_stop`]): while it is held, no wait is
//! longer than [`HEARD`], and a read or write that finds the stop set fails
//! as [`Stopped`] at once, however much of its bound is left -- a peer
//! that says nothing never holds a stopped owner past that.
//!
//! **One user at a time.** A socket's timeout is the socket's, not a
//! handle's: every handle to it -- a borrow, a `try_clone` -- sees what was
//! last set. Each read or write sets what is left of its bound, and puts
//! the socket's timeout back to the bound itself when it is done -- none,
//! where it has none -- so that a remainder as short as a microsecond is
//! never left for another read to inherit. Two threads must not read, or
//! write, one socket through it at once: each would set the timeout the
//! other waits by.
//!
//! **What it does not cover.** A socket set non-blocking with a bound given
//! would be asked again until the bound passes; none of atomos's is, and
//! one with no bound has its `WouldBlock` handed on. A listener's `accept`
//! needs nothing: the standard library makes an interrupted one again, and
//! a listener is given no timeout.
//!
//! **The breaker.** `atomos-https`'s `tests/interrupted.rs`, a binary of its
//! own: a shell of the test's own stops the test's process and lets it
//! continue while a thread of it waits to read. A TLS server's and a
//! client's handshake over a bare socket with a timeout fail; atomos's HTTPS
//! client and a [`super::Server`] over an [`Uninterrupted`] one are made,
//! one at a time and many at once.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// The longest a wait lasts while a stop is held: how soon a stop set is
/// heard by a read or a write waiting for its peer.
pub const HEARD: Duration = Duration::from_millis(50);

/// What a read or a write fails with once its stop is set
/// ([`Uninterrupted::set_stop`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("it was asked to stop")]
pub struct Stopped;

/// A socket whose reads and writes the kernel bounds in time.
pub trait Socket {
    /// The longest a read may wait, as `SO_RCVTIMEO` says it; none, for as
    /// long as it takes.
    ///
    /// # Errors
    ///
    /// Where the kernel refuses the option.
    fn set_read_timeout(&self, within: Option<Duration>) -> Result<(), std::io::Error>;

    /// The longest a write may wait, as `SO_SNDTIMEO` says it.
    ///
    /// # Errors
    ///
    /// Where the kernel refuses the option.
    fn set_write_timeout(&self, within: Option<Duration>) -> Result<(), std::io::Error>;
}

/// [`Socket`] for each of the standard library's sockets, by its own
/// methods of the same names.
macro_rules! socket {
    ($($kind:ty),+) => {$(
        impl Socket for $kind {
            #[expect(clippy::disallowed_methods, reason = "Uninterrupted sets a socket's timeout through this one implementation, read by read (CONTRIBUTING.md §5d rule 38)")]
            fn set_read_timeout(&self, within: Option<Duration>) -> std::io::Result<()> {
                Self::set_read_timeout(self, within)
            }

            #[expect(clippy::disallowed_methods, reason = "Uninterrupted sets a socket's timeout through this one implementation, read by read (CONTRIBUTING.md §5d rule 38)")]
            fn set_write_timeout(&self, within: Option<Duration>) -> std::io::Result<()> {
                Self::set_write_timeout(self, within)
            }
        }
    )+};
}

socket!(TcpStream, UnixStream, UdpSocket, UnixDatagram);

/// A socket borrowed: what a datagram socket shared by threads, or a stream
/// read and written by two, is bounded through.
impl<S: Socket + ?Sized> Socket for &S {
    fn set_read_timeout(&self, within: Option<Duration>) -> Result<(), std::io::Error> {
        (**self).set_read_timeout(within)
    }

    fn set_write_timeout(&self, within: Option<Duration>) -> Result<(), std::io::Error> {
        (**self).set_write_timeout(within)
    }
}

/// The clock a bound and a deadline are reckoned on.
pub trait Clock {
    /// Now.
    fn now(&self) -> Instant;
}

/// The machine's monotonic clock, as the standard library reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Monotonic;

impl Clock for Monotonic {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// A socket each read and write of which waits for the peer no longer than
/// its bound, nor past its deadline, a signal that interrupts one never
/// ending it; both reckoned on `C`.
#[derive(Debug)]
pub struct Uninterrupted<S, C = Monotonic> {
    socket: S,
    within: Option<Duration>,
    deadline: Option<Instant>,
    clock: C,
    stop: Option<Arc<AtomicBool>>,
}

/// Which way a read, a receive or a write waits: what it is said as where
/// its bound passed, and how the socket is given what is left of it.
struct Direction<S> {
    /// What did not happen in time, as an error says it.
    unmet: &'static str,
    /// The socket given what is left of the bound.
    bounded: fn(&S, Option<Duration>) -> std::io::Result<()>,
}

impl<S: Socket> Uninterrupted<S> {
    /// `socket`, each of its reads and writes waiting no longer than
    /// `within`.
    #[must_use]
    pub fn new(socket: S, within: Duration) -> Self {
        Self {
            socket,
            within: Some(within),
            deadline: None,
            clock: Monotonic,
            stop: None,
        }
    }

    /// `socket`, its reads and writes given no bound of their own -- as long
    /// as they take, until a deadline says otherwise; a signal still never
    /// ends one.
    #[must_use]
    pub fn unbounded(socket: S) -> Self {
        Self {
            socket,
            within: None,
            deadline: None,
            clock: Monotonic,
            stop: None,
        }
    }
}

impl<S: Socket, C: Clock> Uninterrupted<S, C> {
    /// The same socket and bound, reckoned on `clock` from now on, and no
    /// deadline: one set before was a time of the clock it leaves, and a
    /// deadline set after is a time of `clock`'s. A program's socket is
    /// reckoned on the machine's clock; a server that takes a clock hands
    /// it on here, so that its test moves the time its work takes
    /// (`atomos-device-signer`'s serving).
    #[must_use]
    pub fn with_clock<D: Clock>(self, clock: D) -> Uninterrupted<S, D> {
        Uninterrupted {
            socket: self.socket,
            within: self.within,
            deadline: None,
            clock,
            stop: self.stop,
        }
    }

    /// The time no read or write from now on waits past, whatever its
    /// bound; none, for the bound alone.
    pub fn set_deadline(&mut self, deadline: Option<Instant>) {
        self.deadline = deadline;
    }

    /// The deadline it was last given; none, for the bound alone.
    #[must_use]
    pub const fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// The stop every read and write from now on heeds: once it is set,
    /// each fails as [`Stopped`] within [`HEARD`]; none, for none.
    pub fn set_stop(&mut self, stop: Option<Arc<AtomicBool>>) {
        self.stop = stop;
    }

    /// Whether its stop is set.
    fn stopped(&self) -> bool {
        self.stop
            .as_ref()
            .is_some_and(|stop| stop.load(Ordering::SeqCst))
    }

    /// What an attempt is given of `left`: all of it, or no more than
    /// [`HEARD`] while a stop is held, so that the stop is heard.
    fn given(&self, left: Option<Duration>) -> Option<Duration> {
        match (&self.stop, left) {
            (None, left) => left,
            (Some(_), Some(left)) => Some(left.min(HEARD)),
            (Some(_), None) => Some(HEARD),
        }
    }

    /// The socket under it, for what is no read or write: an address, a
    /// shutdown, a look that must not wait.
    #[must_use]
    pub fn get_ref(&self) -> &S {
        &self.socket
    }

    /// `receive` -- a datagram socket's `recv` or `recv_from` -- made within
    /// the bound, and again where a signal interrupts it, as a read is.
    ///
    /// # Errors
    ///
    /// `TimedOut` where nothing arrived within the bound; whatever else
    /// `receive` failed with.
    pub fn received<T>(
        &mut self,
        receive: impl FnMut(&mut S) -> Result<T, std::io::Error>,
    ) -> Result<T, std::io::Error> {
        self.retried(&Self::READ, receive)
    }

    /// `send` -- a datagram socket's `send` or `send_to` -- made within the
    /// bound, and again where a signal interrupts it, as a write is.
    ///
    /// # Errors
    ///
    /// `TimedOut` where the peer took nothing within the bound -- a full
    /// queue it does not read; whatever else `send` failed with.
    pub fn sent<T>(
        &mut self,
        send: impl FnMut(&mut S) -> Result<T, std::io::Error>,
    ) -> Result<T, std::io::Error> {
        self.retried(&Self::WRITE, send)
    }

    /// A read's, or a receive's, way.
    const READ: Direction<S> = Direction {
        unmet: "nothing arrived",
        bounded: S::set_read_timeout,
    };

    /// A write's way.
    const WRITE: Direction<S> = Direction {
        unmet: "nothing could be sent",
        bounded: S::set_write_timeout,
    };

    /// The time an attempt begun at `started` must end by, and how long
    /// that gives it: the nearer of its bound and the deadline.
    fn ends(&self, started: Instant) -> Option<(Instant, Duration)> {
        let bounded = self.within.map(|within| started + within);
        let at = match (bounded, self.deadline) {
            (Some(bounded), Some(deadline)) => bounded.min(deadline),
            (at, None) | (None, at) => at?,
        };
        Some((at, at.saturating_duration_since(started)))
    }

    /// `attempt` made, the socket first given what is left of the bound,
    /// and made again for as long as it comes back interrupted, or timed
    /// out by the socket's own timeout before the bound passed; the
    /// socket's timeout put back to the bound itself once it is done.
    fn retried<T>(
        &mut self,
        way: &Direction<S>,
        mut attempt: impl FnMut(&mut S) -> Result<T, std::io::Error>,
    ) -> Result<T, std::io::Error> {
        let ends = self.ends(self.clock.now());
        // The first attempt is given the whole of what it has, as it was
        // reckoned: where that is the bound, the socket is left as it is.
        let mut left = ends.map(|(_, allowed)| allowed);
        // Whether the socket was last given here something other than its
        // bound: a remainder, to be put back.
        let mut remainder = false;
        loop {
            if self.stopped() {
                self.rest(way, remainder);
                return Err(std::io::Error::other(Stopped));
            }
            if left.is_some_and(|left| left.is_zero()) {
                self.rest(way, remainder);
                let allowed = ends.map_or(Duration::ZERO, |(_, allowed)| allowed);
                return Err(std::io::Error::new(
                    ErrorKind::TimedOut,
                    format!("{} within {allowed:?}", way.unmet),
                ));
            }
            let given = self.given(left);
            (way.bounded)(&self.socket, given)?;
            remainder = given != self.within;
            match attempt(&mut self.socket) {
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) if error.kind() == ErrorKind::WouldBlock && given.is_some() => {}
                done => {
                    self.rest(way, remainder);
                    return done;
                }
            }
            left = ends.map(|(at, _)| at.saturating_duration_since(self.clock.now()));
        }
    }

    /// The socket's timeout put back to the bound itself where the last it
    /// was set to here was a `remainder` of it: what another read through
    /// the socket waits by is never a remainder this one left.
    ///
    /// A failure to put it back is not said: what was read or written stands
    /// -- an error in its place would lose it -- and the next read or write
    /// sets the timeout again before it waits. It is the option the kernel
    /// took a moment before, on the same socket.
    fn rest(&self, way: &Direction<S>, remainder: bool) {
        if remainder {
            let _ = (way.bounded)(&self.socket, self.within);
        }
    }
}

impl<S: Socket + Read, C: Clock> Read for Uninterrupted<S, C> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.retried(&Self::READ, |socket| socket.read(buffer))
    }
}

impl<S: Socket + Write, C: Clock> Write for Uninterrupted<S, C> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.retried(&Self::WRITE, |socket| socket.write(bytes))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.retried(&Self::WRITE, Write::flush)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::collections::VecDeque;
    use std::io::{ErrorKind, Read as _, Write as _};
    use std::rc::Rc;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use atomos_testkit::timeout::Timeout;

    use super::{Clock, HEARD, Monotonic, Socket, Stopped, Uninterrupted};

    /// A clock that moves only as the test moves it: what a socket's peer
    /// takes is dated on it, never waited for.
    #[derive(Debug, Clone)]
    struct Moved(Rc<Cell<Instant>>);

    impl Default for Moved {
        fn default() -> Self {
            Self(Rc::new(Cell::new(Instant::now())))
        }
    }

    impl Moved {
        /// The clock moved on by `by`.
        fn on(&self, by: Duration) {
            self.0.set(self.0.get() + by);
        }
    }

    impl Clock for Moved {
        fn now(&self) -> Instant {
            self.0.get()
        }
    }

    /// A socket that answers each read, write or receive with the next of
    /// `answers`, noting each timeout it is given: each answer `pause` on
    /// its clock after it was asked for, as a slow peer's comes.
    #[derive(Debug, Default)]
    struct Scripted {
        answers: VecDeque<std::io::Result<usize>>,
        given: std::cell::RefCell<Vec<(&'static str, Option<Duration>)>>,
        refused: bool,
        pause: Duration,
        clock: Moved,
    }

    impl Scripted {
        fn answering(answers: impl IntoIterator<Item = std::io::Result<usize>>) -> Self {
            Self {
                answers: answers.into_iter().collect(),
                ..Self::default()
            }
        }

        fn next(&mut self) -> std::io::Result<usize> {
            self.clock.on(self.pause);
            self.answers.pop_front().expect("an answer left")
        }

        fn given(&self, side: &'static str, within: Option<Duration>) -> std::io::Result<()> {
            if self.refused {
                return Err(std::io::Error::from(ErrorKind::InvalidInput));
            }
            self.given.borrow_mut().push((side, within));
            Ok(())
        }

        fn taken(&self) -> Vec<(&'static str, Option<Duration>)> {
            self.given.borrow().clone()
        }
    }

    impl Socket for Scripted {
        fn set_read_timeout(&self, within: Option<Duration>) -> std::io::Result<()> {
            self.given("read", within)
        }

        fn set_write_timeout(&self, within: Option<Duration>) -> std::io::Result<()> {
            self.given("write", within)
        }
    }

    impl std::io::Read for Scripted {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            self.next()
        }
    }

    impl std::io::Write for Scripted {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            self.next()
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.next().map(drop)
        }
    }

    fn kind(kind: ErrorKind) -> std::io::Result<usize> {
        Err(std::io::Error::from(kind))
    }

    #[test]
    fn a_read_interrupted_or_out_of_the_kernels_time_early_is_made_again() {
        let mut socket = Uninterrupted::new(
            Scripted::answering([
                kind(ErrorKind::Interrupted),
                kind(ErrorKind::WouldBlock),
                kind(ErrorKind::Interrupted),
                Ok(3),
                Ok(0),
            ]),
            Timeout::Answer.duration(),
        );
        assert_eq!(socket.read(&mut [0; 8]).expect("read on"), 3);
        assert_eq!(socket.read(&mut [0; 8]).expect("the end"), 0);
        let given = socket.get_ref().taken();
        let whole = Some(Timeout::Answer.duration());
        assert_eq!(
            given.len(),
            6,
            "one timeout for each attempt, and the bound put back: {given:?}"
        );
        assert!(given.iter().all(|(side, _)| *side == "read"), "{given:?}");
        // The first read's first attempt is given the whole bound, the
        // others what is left of it, which only shrinks; then the socket is
        // given its bound back, never a remainder.
        assert_eq!(given[0].1, whole);
        let mut last = Timeout::Answer.duration();
        for (_, within) in &given[1..4] {
            let within = within.expect("a timeout, never none");
            assert!(within <= last, "what is left only shrinks: {within:?}");
            last = within;
        }
        assert!(last < Timeout::Answer.duration(), "{given:?}");
        assert_eq!(given[4].1, whole, "the bound put back: {given:?}");
        // The second read, made at its first attempt, leaves the bound as
        // it gave it.
        assert_eq!(given[5].1, whole, "a read of its own: {given:?}");
    }

    #[test]
    fn a_dead_connection_a_reset_and_an_end_are_handed_on_at_once() {
        // ETIMEDOUT is a connection keepalive or retransmission gave up
        // on: asked again, it would read as a clean end.
        let mut socket = Uninterrupted::new(
            Scripted::answering([
                kind(ErrorKind::TimedOut),
                kind(ErrorKind::ConnectionReset),
                Ok(0),
            ]),
            Timeout::Answer.duration(),
        );
        let dead = socket.read(&mut [0; 8]).expect_err("handed on");
        assert_eq!(dead.kind(), ErrorKind::TimedOut);
        let reset = socket.read(&mut [0; 8]).expect_err("handed on");
        assert_eq!(reset.kind(), ErrorKind::ConnectionReset);
        assert_eq!(socket.read(&mut [0; 8]).expect("the end"), 0);
        assert_eq!(socket.get_ref().taken().len(), 3, "each asked once");
    }

    #[test]
    fn a_write_a_flush_and_a_receive_are_made_again_in_the_same_way() {
        let mut socket = Uninterrupted::new(
            Scripted::answering([
                kind(ErrorKind::Interrupted),
                Ok(5),
                kind(ErrorKind::Interrupted),
                Ok(0),
                kind(ErrorKind::BrokenPipe),
                kind(ErrorKind::Interrupted),
                Ok(7),
            ]),
            Timeout::Answer.duration(),
        );
        assert_eq!(socket.write(b"hello").expect("written on"), 5);
        socket.flush().expect("flushed on");
        let broken = socket.write(b"x").expect_err("handed on");
        assert_eq!(broken.kind(), ErrorKind::BrokenPipe);
        let received = socket.received(Scripted::next).expect("received on");
        assert_eq!(received, 7);
        let sides: Vec<_> = socket
            .get_ref()
            .taken()
            .into_iter()
            .map(|(side, _)| side)
            .collect();
        // Each that was made again gives the socket its bound back.
        assert_eq!(
            sides,
            [
                "write", "write", "write", "write", "write", "write", "write", "read", "read",
                "read"
            ]
        );
    }

    #[test]
    fn once_the_bound_has_passed_a_read_a_write_and_a_receive_time_out() {
        // The kernel's timeout said once the bound has passed by this
        // clock too: not asked again -- the script has nothing more. The
        // peer answers 40 ms on the socket's clock after it was asked.
        let mut late = Scripted::answering([kind(ErrorKind::WouldBlock)]);
        late.pause = Duration::from_millis(40);
        let clock = late.clock.clone();
        let mut socket = Uninterrupted::new(late, Duration::from_millis(30)).with_clock(clock);
        let read = socket.read(&mut [0; 1]).expect_err("timed out");
        assert_eq!(read.kind(), ErrorKind::TimedOut);
        assert_eq!(read.to_string(), "nothing arrived within 30ms");
        assert_eq!(socket.get_ref().answers.len(), 0, "asked once");
        let bound = Some(Duration::from_millis(30));
        assert_eq!(
            socket.get_ref().taken(),
            [("read", bound)],
            "given its bound, which is what it rests at"
        );

        let mut socket = Uninterrupted::new(Scripted::default(), Duration::ZERO);
        let written = socket.write(b"x").expect_err("timed out");
        assert_eq!(written.kind(), ErrorKind::TimedOut);
        assert_eq!(written.to_string(), "nothing could be sent within 0ns");
        let received = socket.received(Scripted::next).expect_err("timed out");
        assert_eq!(received.to_string(), "nothing arrived within 0ns");
        assert!(socket.get_ref().taken().is_empty(), "never asked");
    }

    #[test]
    fn with_no_bound_a_signal_is_still_waited_out_and_a_would_block_handed_on() {
        let mut socket = Uninterrupted::unbounded(Scripted::answering([
            kind(ErrorKind::Interrupted),
            Ok(2),
            kind(ErrorKind::WouldBlock),
        ]));
        assert_eq!(socket.read(&mut [0; 8]).expect("read on"), 2);
        let blocked = socket.read(&mut [0; 8]).expect_err("handed on");
        assert_eq!(blocked.kind(), ErrorKind::WouldBlock);
        assert_eq!(
            socket.get_ref().taken(),
            [("read", None), ("read", None), ("read", None)]
        );
    }

    #[test]
    fn a_deadline_ends_an_exchange_whose_every_read_is_within_its_bound() {
        // A peer that sends a byte every 20 ms on the socket's clock, well
        // within each read's bound: the deadline, 50 ms on, ends the
        // exchange all the same, after the third byte.
        let mut dripping = Scripted::answering((0..1000).map(|_| Ok(1)));
        dripping.pause = Duration::from_millis(20);
        let clock = dripping.clock.clone();
        let mut socket =
            Uninterrupted::new(dripping, Timeout::Answer.duration()).with_clock(clock.clone());
        let deadline = clock.now() + Duration::from_millis(50);
        socket.set_deadline(Some(deadline));
        assert_eq!(socket.deadline(), Some(deadline));
        let mut read = 0;
        let ended = loop {
            match socket.read(&mut [0; 1]) {
                Ok(amount) => read += amount,
                Err(error) => break error,
            }
        };
        assert_eq!(ended.kind(), ErrorKind::TimedOut);
        assert_eq!(ended.to_string(), "nothing arrived within 0ns");
        assert_eq!(read, 3, "bytes read before the deadline");
        // Each read was given what was left to the deadline when it began
        // -- 50, 30 and 10 ms -- and gave the socket its bound back; the
        // fourth, begun past it, was given nothing and never asked.
        let bound = Some(Timeout::Answer.duration());
        let left = |milliseconds| Some(Duration::from_millis(milliseconds));
        assert_eq!(
            socket.get_ref().taken(),
            [
                ("read", left(50)),
                ("read", bound),
                ("read", left(30)),
                ("read", bound),
                ("read", left(10)),
                ("read", bound)
            ]
        );
        // Without it, the bound is the only limit again.
        socket.set_deadline(None);
        assert_eq!(socket.deadline(), None);
        assert_eq!(socket.read(&mut [0; 1]).expect("read on"), 1);
        assert_eq!(
            socket.get_ref().taken().last(),
            Some(&("read", Some(Timeout::Answer.duration())))
        );
    }

    #[test]
    fn a_socket_read_by_a_deadline_alone_is_left_with_no_timeout() {
        let (mine, theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
        (&mine).write_all(b"z").expect("written");
        let mut reading = Uninterrupted::unbounded(&theirs);
        reading.set_deadline(Some(std::time::Instant::now() + Timeout::Answer.duration()));
        let mut heard = [0_u8; 1];
        reading.read_exact(&mut heard).expect("read");
        assert_eq!(&heard, b"z");
        // Given what was left of the deadline while it read; no remainder
        // left on the socket for a bare read through another handle.
        assert_eq!(theirs.read_timeout().expect("read back"), None);
    }

    #[test]
    fn a_timeout_the_kernel_refuses_is_said_and_nothing_is_read() {
        let mut refusing = Scripted::answering([Ok(1)]);
        refusing.refused = true;
        let mut socket = Uninterrupted::new(refusing, Timeout::Answer.duration());
        let refused = socket.read(&mut [0; 1]).expect_err("refused");
        assert_eq!(refused.kind(), ErrorKind::InvalidInput);
        assert_eq!(socket.get_ref().answers.len(), 1, "never read");
    }

    /// That `timeout`, read back from a socket, is a bound no longer than
    /// `within`.
    fn bounded(timeout: std::io::Result<Option<Duration>>, within: Duration) {
        let timeout = timeout.expect("read back").expect("a timeout");
        assert!(timeout <= within, "{timeout:?}");
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn the_standard_librarys_streams_are_given_what_is_left_of_the_bound() {
        let within = Timeout::Answer.duration();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let mut client = std::net::TcpStream::connect(listener.local_addr().expect("its address"))
            .expect("connected");
        let (accepted, _) = listener.accept().expect("accepted");
        let mut served = Uninterrupted::new(accepted, within);
        client.write_all(b"asked").expect("asked");
        let mut asked = [0_u8; 5];
        served.read_exact(&mut asked).expect("heard");
        assert_eq!(&asked, b"asked");
        served.write_all(b"told").expect("told");
        served.flush().expect("flushed");
        bounded(served.get_ref().read_timeout(), within);
        bounded(served.get_ref().write_timeout(), within);
        let mut told = [0_u8; 4];
        client.read_exact(&mut told).expect("heard back");
        assert_eq!(&told, b"told");

        // Owned on one end, borrowed on the other, as a stream two threads
        // share is.
        let (mine, theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
        let mut mine = Uninterrupted::new(mine, within);
        mine.write_all(b"x").expect("written");
        let mut heard = [0_u8; 1];
        Uninterrupted::new(&theirs, within)
            .read_exact(&mut heard)
            .expect("read");
        assert_eq!(&heard, b"x");
        bounded(mine.get_ref().write_timeout(), within);
        bounded(theirs.read_timeout(), within);
        Uninterrupted::new(&theirs, within)
            .write_all(b"y")
            .expect("written back");
        mine.read_exact(&mut heard).expect("read back");
        assert_eq!(&heard, b"y");
        bounded(theirs.write_timeout(), within);
    }

    #[test]
    fn the_standard_librarys_datagram_sockets_are_bounded_and_received_from() {
        let within = Timeout::Answer.duration();
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("a port");
        udp.send_to(b"u", udp.local_addr().expect("its address"))
            .expect("sent");
        let mut frame = [0_u8; 1];
        let length = Uninterrupted::new(&udp, within)
            .received(|socket| socket.recv(&mut frame))
            .expect("received");
        assert_eq!(&frame[..length], b"u");
        bounded(udp.read_timeout(), within);
        Socket::set_write_timeout(&udp, Some(within)).expect("a write timeout");
        bounded(udp.write_timeout(), within);

        let (one, other) = std::os::unix::net::UnixDatagram::pair().expect("a pair");
        one.send(b"d").expect("sent");
        Socket::set_write_timeout(&one, Some(within)).expect("a write timeout");
        bounded(one.write_timeout(), within);
        let mut other = Uninterrupted::new(other, Duration::from_millis(20));
        let length = other
            .received(|socket| socket.recv(&mut frame))
            .expect("received");
        assert_eq!(&frame[..length], b"d");
        let nothing = other
            .received(|socket| socket.recv(&mut frame))
            .expect_err("nothing more");
        assert_eq!(nothing.kind(), ErrorKind::TimedOut);
        assert_eq!(nothing.to_string(), "nothing arrived within 20ms");

        // A datagram sent where the peer reads, and none where its queue
        // is full and it does not: the send waits out the bound, and no
        // longer.
        let (one, other) = std::os::unix::net::UnixDatagram::pair().expect("a pair");
        let mut one = Uninterrupted::new(one, Duration::from_millis(20));
        assert_eq!(one.sent(|socket| socket.send(b"s")).expect("sent"), 1);
        assert_eq!(other.recv(&mut frame).expect("received"), 1);
        one.get_ref().set_nonblocking(true).expect("not waiting");
        while one.get_ref().send(b"f").is_ok() {}
        one.get_ref().set_nonblocking(false).expect("waiting");
        let full = one
            .sent(|socket| socket.send(b"f"))
            .expect_err("nothing taken");
        assert_eq!(full.kind(), ErrorKind::TimedOut);
        assert_eq!(full.to_string(), "nothing could be sent within 20ms");
    }

    #[test]
    fn a_clock_handed_in_keeps_the_bound_and_takes_no_deadline_of_the_clock_before() {
        let scripted = Scripted::answering([Ok(1)]);
        let clock = scripted.clock.clone();
        let mut socket = Uninterrupted::new(scripted, Timeout::Answer.duration());
        // Passed already, on the machine's clock.
        socket.set_deadline(Some(Instant::now()));
        let mut socket = socket.with_clock(clock);
        assert_eq!(socket.read(&mut [0; 1]).expect("read within its bound"), 1);
        assert_eq!(
            socket.get_ref().taken(),
            [("read", Some(Timeout::Answer.duration()))]
        );
    }

    #[test]
    fn the_machine_s_clock_is_the_monotonic_one_the_standard_library_reads() {
        let before = Instant::now();
        let read = Monotonic.now();
        assert!(before <= read && read <= Instant::now(), "{read:?}");
    }

    /// A peer that sends nothing: each read waits out the time it is given
    /// -- as the kernel says it, `WouldBlock` -- and the second sets `stop`,
    /// as an owner asks its exchange to end while it waits.
    struct Silent {
        stop: Arc<AtomicBool>,
        asked: usize,
    }

    impl Socket for Silent {
        fn set_read_timeout(&self, _: Option<Duration>) -> std::io::Result<()> {
            Ok(())
        }

        fn set_write_timeout(&self, _: Option<Duration>) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl std::io::Read for Silent {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            self.asked += 1;
            if self.asked == 2 {
                self.stop.store(true, Ordering::SeqCst);
            }
            kind(ErrorKind::WouldBlock)
        }
    }

    /// Whether `error` is a stop's.
    fn stopped(error: &std::io::Error) -> bool {
        error
            .get_ref()
            .is_some_and(|inner| inner.downcast_ref::<Stopped>().is_some())
    }

    /// Verifies: the module's rule of a stop (decision 0200, amended
    /// 2026-12-29). Technique: state transition -- a stop held and unset
    /// over a bounded and an unbounded socket, then set while a read waits
    /// on a peer that sends nothing, and set before a write. Oracle: each
    /// wait is given [`HEARD`] at most while the stop is held, and the
    /// bound put back after; a stop set while a read waits ends it as
    /// [`Stopped`] at its next wait, its bound far from spent; a write
    /// after it asks nothing of the socket.
    #[test]
    fn a_held_stop_bounds_each_wait_and_a_set_one_ends_the_exchange() {
        let stop = Arc::new(AtomicBool::new(false));
        let mut socket = Uninterrupted::new(
            Scripted::answering([kind(ErrorKind::WouldBlock), Ok(2)]),
            Timeout::Answer.duration(),
        );
        socket.set_stop(Some(Arc::clone(&stop)));
        assert_eq!(socket.read(&mut [0; 8]).expect("read on"), 2);
        let given = socket.get_ref().taken();
        assert_eq!(given.len(), 3, "{given:?}");
        assert_eq!(given[0].1, Some(HEARD), "{given:?}");
        assert!(
            given[1].1.is_some_and(|within| within <= HEARD),
            "{given:?}"
        );
        assert_eq!(given[2].1, Some(Timeout::Answer.duration()), "{given:?}");
        stop.store(true, Ordering::SeqCst);
        let refused = socket.write(&[1]).expect_err("stopped");
        assert!(stopped(&refused), "{refused:?}");
        assert_eq!(refused.to_string(), "it was asked to stop");
        assert_eq!(socket.get_ref().taken().len(), 3, "nothing asked of it");
        let mut unbounded =
            Uninterrupted::unbounded(Scripted::answering([kind(ErrorKind::WouldBlock), Ok(1)]));
        unbounded.set_stop(Some(Arc::new(AtomicBool::new(false))));
        assert_eq!(unbounded.read(&mut [0; 1]).expect("read on"), 1);
        assert_eq!(
            unbounded.get_ref().taken()[..2],
            [("read", Some(HEARD)), ("read", Some(HEARD))]
        );
        let stop = Arc::new(AtomicBool::new(false));
        let mut silent = Uninterrupted::new(
            Silent {
                stop: Arc::clone(&stop),
                asked: 0,
            },
            Timeout::Answer.duration(),
        );
        silent.set_stop(Some(stop));
        let begun = std::time::Instant::now();
        let ended = silent.read(&mut [0; 1]).expect_err("stopped");
        assert!(stopped(&ended), "{ended:?}");
        assert_eq!(
            silent.get_ref().asked,
            2,
            "ended at the wait after the stop"
        );
        assert!(
            begun.elapsed() < Timeout::Answer.duration(),
            "its bound far from spent"
        );
    }
}
