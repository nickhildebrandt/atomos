// SPDX-License-Identifier: Apache-2.0

//! A client's connection carried to Unbound: each query the client sends
//! written to Unbound, and Unbound's answer to it written back, one at a
//! time, until the client closes. DNS over a stream answers each query with
//! one message (RFC 7766 section 6.2.1.1), so a query is answered before
//! the next is read: a client that sends several at once has them answered
//! in turn. That departs from RFC 7766's SHOULD of concurrent processing
//! (sections 6.2.1.1 and 7) until atomos-resolver serves DNS over TLS
//! itself (01-dnsservice2; the coordinator's ruling D-20261230-1800-3,
//! dotfront-1). Each message is read and written
//! by DNS's one reader of a stream ([`atomos_dns::tcp`]), and passed on
//! untouched.
//!
//! **Each frame within one deadline.** A stream's own bound holds each
//! read and write alone, so that a side that sends a byte just inside it
//! could hold one message, and the connection's slot, for as long as it
//! likes. So every frame -- a query and an answer alike, read or written,
//! on either side -- is given one deadline from its first byte to its last
//! ([`Deadlined`]), as the handshake is: a frame read is given it once its
//! first byte has arrived, the wait for that byte being the stream's bound
//! alone (the silence between two queries, or Unbound's time to answer); a
//! frame written, as its writing begins. Between frames the stream has its
//! bound alone again.

use std::io::{ErrorKind, Read, Write};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::{Socket, Stream, Uninterrupted};
use atomos_dns::tcp;

/// A stream whose reads and writes can be given a deadline besides their
/// own bound: what a frame is held to.
pub trait Deadlined {
    /// No read or write from now on waits past `within` from now; with
    /// none, each its own bound alone again.
    fn bounded_within(&mut self, within: Option<Duration>);
}

/// A socket of atomos's, by [`Uninterrupted::set_deadline`].
impl<S: Socket> Deadlined for Uninterrupted<S> {
    fn bounded_within(&mut self, within: Option<Duration>) {
        self.set_deadline(within.map(|within| Instant::now() + within));
    }
}

/// A TLS connection, by the stream it is made over.
impl<S: Deadlined> Deadlined for Stream<S> {
    fn bounded_within(&mut self, within: Option<Duration>) {
        self.get_mut().bounded_within(within);
    }
}

atomos_error::error! {
    /// Why a connection ended before its client closed it.
    #[derive(Debug)]
    pub enum Unrelayed {
        /// The client's side failed: it cut a message short, or went silent
        /// past the stream's bound, or cut the connection.
        #[error("from the client")]
        Client(#[source] std::io::Error),
        /// Unbound's side failed.
        #[error("to Unbound")]
        Unbound(#[source] std::io::Error),
        /// Unbound closed the connection with a query unanswered.
        #[error("Unbound closed the connection without an answer")]
        Unanswered,
    }
}

impl Unrelayed {
    /// Whether the client caused the end: what a client may do, said as a
    /// notice, never as a fault of the service.
    #[must_use]
    pub const fn the_client_s(&self) -> bool {
        matches!(self, Self::Client(_))
    }
}

/// What a relay is given besides its two ends.
pub struct Ways<'w, U> {
    /// How long every frame may take from its first byte to its last.
    pub framed: Duration,
    /// A new connection to Unbound, begun as the first was: for a query
    /// Unbound ended its connection on before any byte of its answer.
    pub reconnected: &'w mut dyn FnMut() -> Result<U, std::io::Error>,
    /// Told, with `true`, that the connection waits for its client's next
    /// query, and with `false`, that one began: what a new connection of its
    /// network's may close it in.
    pub waiting: &'w dyn Fn(bool),
}

impl<U> std::fmt::Debug for Ways<'_, U> {
    /// The bound alone: the two callbacks say nothing of themselves.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ways")
            .field("framed", &self.framed)
            .finish_non_exhaustive()
    }
}

/// The queries `client` sends, each carried to `unbound` -- asked once
/// more on a new connection where Unbound ended its connection before any
/// byte of its answer -- and answered back, every frame read or written
/// within [`Ways::framed`] of its first byte: how many were, once the
/// client closed between two.
///
/// # Errors
///
/// [`Unrelayed`] for the side that failed.
pub fn relayed<C: Read + Write + Deadlined, U: Read + Write + Deadlined>(
    client: &mut C,
    unbound: &mut U,
    ways: &mut Ways<'_, U>,
) -> Result<u64, Unrelayed> {
    let mut answered = 0;
    loop {
        (ways.waiting)(true);
        let first = first_byte(client).map_err(Unrelayed::Client)?;
        (ways.waiting)(false);
        let Some(first) = first else {
            return Ok(answered);
        };
        let query = frame_rest(client, first, ways.framed).map_err(Unrelayed::Client)?;
        let answer = answered_by(unbound, &query, ways)?;
        frame_written(client, &answer, ways.framed).map_err(Unrelayed::Client)?;
        answered += 1;
    }
}

/// Unbound's answer to `query`, asked on `unbound`; and asked once more, on
/// a new connection, where Unbound ended the first -- closed or reset it --
/// before any byte of its answer came. Unbound closes a connection that
/// waits for a query after a fraction of its `tcp-idle-timeout` where more
/// than half its connections are in use, as low as 0.2 s (measured on
/// Unbound 1.26.3, 2026-12-29): the front's connection of a client that
/// paused between two queries may be gone when the next comes. Never a
/// second time, and never once a byte of the answer came: a query is
/// asked twice at most, and an answer is never pieced together from two.
fn answered_by<U: Read + Write + Deadlined>(
    unbound: &mut U,
    query: &[u8],
    ways: &mut Ways<'_, U>,
) -> Result<Vec<u8>, Unrelayed> {
    let mut asked_again = false;
    loop {
        let begun = frame_written(unbound, query, ways.framed).and_then(|()| first_byte(unbound));
        let ended = match begun {
            Ok(Some(first)) => {
                return frame_rest(unbound, first, ways.framed).map_err(Unrelayed::Unbound);
            }
            Ok(None) => Unrelayed::Unanswered,
            Err(error) if ended_by_its_peer(&error) => Unrelayed::Unbound(error),
            Err(error) => return Err(Unrelayed::Unbound(error)),
        };
        if asked_again {
            return Err(ended);
        }
        asked_again = true;
        *unbound = (ways.reconnected)().map_err(Unrelayed::Unbound)?;
    }
}

/// Whether `error` says the other end ended the connection: closed or
/// reset it.
fn ended_by_its_peer(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
            | ErrorKind::NotConnected
    )
}

/// The first byte of the next message on `stream`, waited for by the
/// stream's bound alone; none where the stream ended before another began.
fn first_byte<S: Read>(stream: &mut S) -> Result<Option<u8>, std::io::Error> {
    let mut first = [0_u8; 1];
    loop {
        match stream.read(&mut first) {
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Ok(0) => return Ok(None),
            Ok(_) => {
                let [byte] = first;
                return Ok(Some(byte));
            }
            Err(error) => return Err(error),
        }
    }
}

/// The message on `stream` whose first byte was `first`, the rest of its
/// frame given `framed` from then.
fn frame_rest<S: Read + Deadlined>(
    stream: &mut S,
    first: u8,
    framed: Duration,
) -> Result<Vec<u8>, std::io::Error> {
    stream.bounded_within(Some(framed));
    let read = tcp::read(&mut [first].as_slice().chain(&mut *stream));
    stream.bounded_within(None);
    // The first byte is there: the stream cannot have ended before the
    // message began.
    read?.ok_or_else(|| {
        std::io::Error::new(
            ErrorKind::UnexpectedEof,
            "the stream ended within a message",
        )
    })
}

/// `message` written to `stream`, the whole frame within `framed`.
fn frame_written<S: Write + Deadlined>(
    stream: &mut S,
    message: &[u8],
    framed: Duration,
) -> Result<(), std::io::Error> {
    stream.bounded_within(Some(framed));
    let written = tcp::write(stream, message);
    stream.bounded_within(None);
    written
}

#[cfg(test)]
mod tests {
    //! The relay held to RFC 7766's one answer for one query (technique:
    //! state transitions of a connection -- queries answered in turn, the
    //! client's close between two, Unbound's close with a query open, a
    //! client cut short inside a frame -- with a scripted Unbound as the
    //! oracle), and every frame to its deadline (technique: boundary values
    //! -- a frame whose last byte comes at the deadline and one a step past
    //! it, a query trickled just inside each read's bound, an answer read
    //! and written late -- on a scripted side's own clock), and a query
    //! Unbound ended its connection on asked once more (technique: state
    //! transitions -- closed, reset or refusing the query before any byte of
    //! its answer, then again; and after one).

    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::io::{BufRead, Cursor, ErrorKind, Read, Write};
    use std::time::Duration;

    use atomos_dns::tcp;

    use super::{Deadlined, Unrelayed, Ways, relayed};
    use crate::serve::{FRAMED_WITHIN, IDLE};

    /// One side of a connection: what it will send, and what it was sent.
    /// Given a `step`, it sends and takes a byte at a time, each a step of
    /// its own clock after the last, as a peer that trickles; a byte that
    /// would come past the deadline it was given, or after a step longer
    /// than a read's own bound ([`IDLE`]), times out, as atomos's socket
    /// times it out (`Uninterrupted`).
    struct Side {
        sends: Cursor<Vec<u8>>,
        sent: Vec<u8>,
        step: Duration,
        now: Duration,
        deadline: Option<Duration>,
        given: Vec<Option<Duration>>,
        /// How it ends once it has sent everything: closed, where none, or
        /// reset.
        ends: Option<ErrorKind>,
        /// How every write to it fails, where one does.
        refuses: Option<ErrorKind>,
    }

    impl Side {
        fn sending(messages: &[&[u8]]) -> Self {
            let mut sends = Vec::new();
            for message in messages {
                tcp::write(&mut sends, message).expect("framed");
            }
            Self {
                sends: Cursor::new(sends),
                sent: Vec::new(),
                step: Duration::ZERO,
                now: Duration::ZERO,
                deadline: None,
                given: Vec::new(),
                ends: None,
                refuses: None,
            }
        }

        fn ending(messages: &[&[u8]], ends: Option<ErrorKind>) -> Self {
            Self {
                ends,
                ..Self::sending(messages)
            }
        }

        fn trickling(messages: &[&[u8]], step: Duration) -> Self {
            Self {
                step,
                ..Self::sending(messages)
            }
        }

        /// Its clock moved on by a step, for one byte that comes in time.
        fn ticked(&mut self) -> Result<(), std::io::Error> {
            let at = self.now + self.step;
            if self.step > IDLE || self.deadline.is_some_and(|deadline| at > deadline) {
                return Err(std::io::Error::new(ErrorKind::TimedOut, "not in time"));
            }
            self.now = at;
            Ok(())
        }

        fn received(&self) -> Vec<Vec<u8>> {
            let mut stream = Cursor::new(self.sent.clone());
            let mut out = Vec::new();
            while let Some(message) = tcp::read(&mut stream).expect("framed") {
                out.push(message);
            }
            out
        }
    }

    impl Read for Side {
        fn read(&mut self, buffer: &mut [u8]) -> Result<usize, std::io::Error> {
            if let Some(ends) = self.ends
                && self.sends.fill_buf()?.is_empty()
            {
                return Err(std::io::Error::from(ends));
            }
            if self.step.is_zero() {
                return self.sends.read(buffer);
            }
            let Some(one) = buffer.get_mut(..1) else {
                return Ok(0);
            };
            if self.sends.fill_buf()?.is_empty() {
                return Ok(0);
            }
            self.ticked()?;
            self.sends.read(one)
        }
    }

    impl Write for Side {
        fn write(&mut self, buffer: &[u8]) -> Result<usize, std::io::Error> {
            if let Some(refuses) = self.refuses {
                return Err(std::io::Error::from(refuses));
            }
            if self.step.is_zero() {
                self.sent.extend_from_slice(buffer);
                return Ok(buffer.len());
            }
            let Some(one) = buffer.get(..1) else {
                return Ok(0);
            };
            self.ticked()?;
            self.sent.extend_from_slice(one);
            Ok(1)
        }

        fn flush(&mut self) -> Result<(), std::io::Error> {
            Ok(())
        }
    }

    impl Deadlined for Side {
        fn bounded_within(&mut self, within: Option<Duration>) {
            self.deadline = within.map(|within| self.now + within);
            self.given.push(within);
        }
    }

    /// `relayed` over `client` and `unbound`, `spares` the connections to
    /// Unbound it may make anew: how it ended, how many it made, and what it
    /// said of its connection's waiting.
    fn relay(
        client: &mut Side,
        unbound: &mut Side,
        spares: Vec<Side>,
    ) -> (Result<u64, Unrelayed>, usize, Vec<bool>) {
        let mut spares: VecDeque<Side> = spares.into();
        let mut made = 0;
        let said = RefCell::new(Vec::new());
        let ended = {
            let mut reconnected = || {
                made += 1;
                spares
                    .pop_front()
                    .ok_or_else(|| std::io::Error::other("no connection left to make"))
            };
            let waiting = |waiting| said.borrow_mut().push(waiting);
            relayed(
                client,
                unbound,
                &mut Ways {
                    framed: FRAMED_WITHIN,
                    reconnected: &mut reconnected,
                    waiting: &waiting,
                },
            )
        };
        (ended, made, said.into_inner())
    }

    /// A message whose frame -- its two bytes of length, and itself -- is
    /// `bytes` long.
    fn framed(bytes: usize) -> Vec<u8> {
        vec![7; bytes - 2]
    }

    /// Whether `ended` timed out, the client's side where `client` says so
    /// and Unbound's elsewhere.
    fn timed_out(ended: &Unrelayed, client: bool) -> bool {
        match ended {
            Unrelayed::Client(late) => client && late.kind() == ErrorKind::TimedOut,
            Unrelayed::Unbound(late) => !client && late.kind() == ErrorKind::TimedOut,
            Unrelayed::Unanswered => false,
        }
    }

    #[test]
    fn a_query_whose_last_byte_comes_at_its_frame_s_deadline_is_carried() {
        // Six bytes, five steps after the first, each a fifth of the
        // deadline: the last comes at it exactly. The answer, five bytes
        // written back to the client a byte a step from when its writing
        // began, ends at its own deadline exactly as well.
        let query = framed(6);
        let mut client = Side::trickling(&[query.as_slice()], FRAMED_WITHIN / 5);
        let mut unbound = Side::sending(&[framed(5).as_slice()]);
        let (answered, made, waited) = relay(&mut client, &mut unbound, Vec::new());
        assert_eq!(answered.expect("relayed"), 1);
        assert_eq!(made, 0);
        // Waiting for the query, carrying it, waiting for the next, which
        // the client's close ended.
        assert_eq!(waited, [true, false, true, false]);
        assert_eq!(unbound.received(), [query]);
        assert_eq!(client.received(), [framed(5)]);
        // Given its deadline once a frame began, and its bound alone again
        // after it: the query read, the answer written; nothing for the
        // wait for a next query, which the client's close ended.
        assert_eq!(
            client.given,
            [Some(FRAMED_WITHIN), None, Some(FRAMED_WITHIN), None]
        );
    }

    #[test]
    fn a_query_one_step_past_its_frame_s_deadline_ends_the_connection_as_the_client_s() {
        let mut client = Side::trickling(&[framed(7).as_slice()], FRAMED_WITHIN / 5);
        let mut unbound = Side::sending(&[b"one"]);
        let ended = relay(&mut client, &mut unbound, Vec::new())
            .0
            .expect_err("ended");
        assert!(timed_out(&ended, true), "{}", atomos_error::said(&ended));
        assert_eq!(unbound.sent, Vec::<u8>::new(), "nothing of it carried");
    }

    #[test]
    fn a_query_trickled_just_inside_each_read_s_bound_ends_at_its_frame_s_deadline() {
        // Each byte a little inside a read's own bound: no read waits too
        // long, and the frame's second byte still comes in time; its third
        // comes past the frame's deadline.
        let step = IDLE.saturating_sub(IDLE / 30);
        assert!(step < IDLE);
        let mut client = Side::trickling(&[framed(3).as_slice()], step);
        let mut unbound = Side::sending(&[b"one"]);
        let ended = relay(&mut client, &mut unbound, Vec::new())
            .0
            .expect_err("ended");
        assert!(timed_out(&ended, true), "{}", atomos_error::said(&ended));
        assert_eq!(unbound.sent, Vec::<u8>::new(), "nothing of it carried");
    }

    #[test]
    fn an_answer_is_held_to_the_same_deadline_read_from_unbound_and_written_to_the_client() {
        // Unbound's answer a step past its deadline -- the query, five
        // bytes, written to it at its deadline exactly: ended as Unbound's,
        // nothing of it written to the client.
        let mut client = Side::sending(&[b"abc"]);
        let mut unbound = Side::trickling(&[framed(7).as_slice()], FRAMED_WITHIN / 5);
        let ended = relay(&mut client, &mut unbound, Vec::new())
            .0
            .expect_err("ended");
        assert!(timed_out(&ended, false), "{}", atomos_error::said(&ended));
        assert_eq!(client.sent, Vec::<u8>::new());
        // A client that takes its answer a byte a step, the answer's last
        // byte a step past the deadline: ended as the client's, its query
        // carried.
        let mut client = Side::trickling(&[framed(6).as_slice()], FRAMED_WITHIN / 5);
        let mut unbound = Side::sending(&[framed(6).as_slice()]);
        let ended = relay(&mut client, &mut unbound, Vec::new())
            .0
            .expect_err("ended");
        assert!(timed_out(&ended, true), "{}", atomos_error::said(&ended));
        assert_eq!(unbound.received(), [framed(6)]);
    }

    #[test]
    fn each_query_is_carried_and_its_answer_carried_back_in_turn() {
        let mut client = Side::sending(&[b"first", b"second"]);
        let mut unbound = Side::sending(&[b"one", b"two"]);
        assert_eq!(
            relay(&mut client, &mut unbound, Vec::new())
                .0
                .expect("relayed"),
            2
        );
        assert_eq!(unbound.received(), [b"first".to_vec(), b"second".to_vec()]);
        assert_eq!(client.received(), [b"one".to_vec(), b"two".to_vec()]);
    }

    #[test]
    fn a_client_that_asks_nothing_is_closed_with_nothing_carried() {
        let mut client = Side::sending(&[]);
        let mut unbound = Side::sending(&[]);
        assert_eq!(
            relay(&mut client, &mut unbound, Vec::new())
                .0
                .expect("relayed"),
            0
        );
        assert_eq!(unbound.sent, Vec::<u8>::new());
    }

    #[test]
    fn unbound_closing_with_a_query_open_twice_ends_the_connection_as_unbound_s() {
        // Its first connection closed after the first answer, the one made
        // anew closed before any byte of the second's.
        let mut client = Side::sending(&[b"first", b"second"]);
        let mut unbound = Side::sending(&[b"one"]);
        let (ended, made, _) = relay(&mut client, &mut unbound, vec![Side::sending(&[])]);
        let ended = ended.expect_err("ended");
        assert!(
            matches!(ended, Unrelayed::Unanswered),
            "{}",
            atomos_error::said(&ended)
        );
        assert!(!ended.the_client_s());
        assert_eq!(made, 1);
        assert_eq!(client.received(), [b"one".to_vec()]);
    }

    #[test]
    fn a_query_unbound_ended_its_connection_on_is_asked_once_more_on_a_new_one() {
        // Closed, reset, and refusing the query written to it: each before
        // any byte of the answer.
        let ended = |ends, refuses| Side {
            refuses,
            ..Side::ending(&[], ends)
        };
        for gone in [
            ended(None, None),
            ended(Some(ErrorKind::ConnectionReset), None),
            ended(None, Some(ErrorKind::BrokenPipe)),
        ] {
            let said = format!("{:?} {:?}", gone.ends, gone.refuses);
            let mut client = Side::sending(&[b"first"]);
            let mut unbound = gone;
            let (answered, made, _) =
                relay(&mut client, &mut unbound, vec![Side::sending(&[b"one"])]);
            assert_eq!(answered.expect("relayed"), 1, "{said}");
            assert_eq!(made, 1, "{said}");
            assert_eq!(unbound.received(), [b"first".to_vec()], "{said}");
            assert_eq!(client.received(), [b"one".to_vec()], "{said}");
        }
    }

    #[test]
    fn a_query_is_asked_once_more_at_most() {
        let mut client = Side::sending(&[b"first"]);
        let mut unbound = Side::ending(&[], Some(ErrorKind::ConnectionReset));
        let (ended, made, _) = relay(
            &mut client,
            &mut unbound,
            vec![
                Side::ending(&[], Some(ErrorKind::ConnectionReset)),
                Side::sending(&[b"one"]),
            ],
        );
        let ended = ended.expect_err("ended");
        assert!(
            matches!(&ended, Unrelayed::Unbound(reset) if reset.kind() == ErrorKind::ConnectionReset),
            "{}",
            atomos_error::said(&ended)
        );
        assert_eq!(made, 1, "never a second time");
        assert_eq!(client.sent, Vec::<u8>::new());
    }

    #[test]
    fn a_query_whose_answer_had_begun_is_never_asked_again() {
        // Unbound's end after the first byte of its answer: the answer cut
        // short, said as Unbound's, and no connection made anew.
        for ends in [None, Some(ErrorKind::ConnectionReset)] {
            let mut client = Side::sending(&[b"first"]);
            let mut unbound = Side {
                sends: Cursor::new(vec![0]),
                ..Side::ending(&[], ends)
            };
            let (ended, made, _) = relay(&mut client, &mut unbound, vec![Side::sending(&[b"one"])]);
            let ended = ended.expect_err("ended");
            assert!(
                matches!(&ended, Unrelayed::Unbound(_)),
                "{ends:?}: {}",
                atomos_error::said(&ended)
            );
            assert_eq!(made, 0, "{ends:?}");
            assert_eq!(client.sent, Vec::<u8>::new(), "{ends:?}");
        }
    }

    #[test]
    fn a_client_cut_short_inside_a_frame_ends_the_connection_as_the_client_s() {
        let mut client = Side {
            sends: Cursor::new(vec![0, 9, 1]),
            ..Side::sending(&[])
        };
        let mut unbound = Side::sending(&[]);
        let ended = relay(&mut client, &mut unbound, Vec::new())
            .0
            .expect_err("ended");
        assert!(ended.the_client_s(), "{}", atomos_error::said(&ended));
        assert!(
            matches!(&ended, Unrelayed::Client(cut) if cut.kind() == std::io::ErrorKind::UnexpectedEof),
            "{}",
            atomos_error::said(&ended)
        );
        assert_eq!(unbound.sent, Vec::<u8>::new());
    }
}
