// SPDX-License-Identifier: Apache-2.0

//! Varlink's stream cut into its messages, with no socket of its own
//! (decision 0136): the bytes a reader took from its socket are held, and
//! each message -- the bytes before a NUL -- is taken out once its NUL
//! has come. Every reader of a Varlink stream cuts it here, on one of two
//! sides that share the cut, one rule of where a message ends and when it
//! is too long:
//!
//! - [`Framer`], the ordinary side: the bytes a reader took are pushed, and
//!   each message popped as bytes of its own. This crate's
//!   [`Connection`](crate::connection::Connection) over a socket it reads
//!   without waiting, and the Settings' client over GIO's reads on GLib's
//!   main loop, cut their streams so.
//! - [`SecretFramer`], the secret side, for a stream that carries secrets
//!   -- a password a person typed, on its way to the login daemon: its
//!   reader reads straight into secret memory ([`atomos_secret::Buffer`],
//!   wiped and locked), one message at a time, and each message is lent
//!   where it lies and wiped as it goes, so that no byte of it is ever
//!   copied into ordinary memory.
//!
//! **Bounds.** A message is at most the framer's limit long, its NUL not
//! counted. A message past it is refused at the bytes that make it so,
//! before it is held whole, or, where its NUL came with them, when it is
//! taken out. The ordinary side holds what came ahead of being popped up to
//! [`AHEAD`] messages of the longest, their NULs counted: a reader asks
//! [`Framer::room`] how much its next read may take, so that a peer is
//! never read without bound, and a push past it is refused. The secret side
//! holds one message of the longest and its NUL, the room it was made with
//! once, and never offers its reader more than what is left of that room:
//! no byte past the bound is ever read.
//!
//! **Places.** On the ordinary side each byte has its place in the stream,
//! the first byte's 0. A push says where the last message that begins in it
//! begins, and a message popped says where it began: what the kernel hands
//! beside a read's bytes -- descriptors, `SCM_RIGHTS` -- is matched by them
//! to the message it came with.

use atomos_secret::Buffer;

/// How many messages of the longest a framer holds ahead of their being
/// popped at most.
pub const AHEAD: usize = 4;

atomos_error::error! {
    /// Why a stream is no Varlink stream a framer takes: each ends the
    /// connection it came on.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// A message longer than the framer's limit.
        #[error("a message is longer than the {0} bytes the connection takes")]
        TooLong(usize),
        /// More bytes came ahead of their messages' being popped than [`AHEAD`]
        /// messages of the longest.
        #[error("more than {0} bytes were sent ahead of their answers")]
        Ahead(usize),
    }
}

atomos_error::error! {
    /// Why the secret side received no message: each ends the connection.
    #[derive(Debug)]
    pub enum Unreceived {
        /// A message longer than the framer's limit.
        #[error(transparent)]
        Framing(#[from] Error),
        /// The reader failed: the socket, or a silence past its deadline.
        #[error("the stream could not be read")]
        Read(#[source] std::io::Error),
    }
}

/// The cut both sides share: where the bytes held end in whole messages,
/// where the first of them ends, and whether a message is too long.
#[derive(Debug)]
struct Cut {
    /// The longest message, its NUL not counted.
    limit: usize,
    /// How many of the bytes held are whole messages: up to and with their
    /// last NUL, none where they hold none.
    ended: usize,
}

impl Cut {
    /// A cut of messages at most `limit` bytes long, holding none.
    const fn new(limit: usize) -> Self {
        Self { limit, ended: 0 }
    }

    /// `held`'s bytes from `start` on came: the whole messages among them
    /// counted.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] where the message not ended is longer than the
    /// limit after them.
    fn came(&mut self, held: &[u8], start: usize) -> Result<(), Error> {
        if let Some(last) = held[start..].iter().rposition(|byte| *byte == 0) {
            self.ended = start + last + 1;
        }
        if held.len() - self.ended > self.limit {
            return Err(Error::TooLong(self.limit));
        }
        Ok(())
    }

    /// Where the first whole message of `held` ends: the place of its NUL;
    /// none where no NUL came. Searched among the whole messages alone, so
    /// never through an unended message's bytes again.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] for a message longer than the limit, which came
    /// with its NUL at once.
    fn first(&self, held: &[u8]) -> Result<Option<usize>, Error> {
        let Some(end) = held[..self.ended].iter().position(|byte| *byte == 0) else {
            return Ok(None);
        };
        if end > self.limit {
            return Err(Error::TooLong(self.limit));
        }
        Ok(Some(end))
    }

    /// The message that ended at `end` was taken out with its NUL.
    const fn taken(&mut self, end: usize) {
        self.ended -= end + 1;
    }
}

/// A message popped: its bytes, without its NUL, and the place in the
/// stream of its first byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Framed {
    /// Where it began.
    pub place: u64,
    /// Its bytes: a JSON object for [`message::read`](crate::message::read).
    pub message: Vec<u8>,
}

/// One stream's bytes, held from a message's first byte until it is
/// popped.
#[derive(Debug)]
pub struct Framer {
    /// Where the bytes held end in messages.
    cut: Cut,
    /// The bytes pushed and not popped: they begin with a message's first
    /// byte.
    held: Vec<u8>,
    /// The place in the stream of `held`'s first byte.
    place: u64,
}

impl Framer {
    /// A framer of messages at most `limit` bytes long, at the stream's
    /// first byte.
    #[must_use]
    pub const fn new(limit: usize) -> Self {
        Self {
            cut: Cut::new(limit),
            held: Vec::new(),
            place: 0,
        }
    }

    /// The most a framer holds: [`AHEAD`] messages of the longest, each
    /// with its NUL.
    const fn most(&self) -> usize {
        AHEAD.saturating_mul(self.cut.limit.saturating_add(1))
    }

    /// How many bytes the next push may take at most: never none.
    ///
    /// # Errors
    ///
    /// [`Error::Ahead`] where the framer holds all it may: its peer sent
    /// more than [`AHEAD`] messages of the longest ahead of their answers.
    pub const fn room(&self) -> Result<usize, Error> {
        match self.most().saturating_sub(self.held.len()) {
            0 => Err(Error::Ahead(self.most())),
            room => Ok(room),
        }
    }

    /// `bytes`, the stream's next, held; and the place of the last message
    /// that begins in them, none where every byte of them continues a
    /// message begun before.
    ///
    /// # Errors
    ///
    /// [`Error::Ahead`] for more bytes than [`Framer::room`] says, none of
    /// which are held, and [`Error::TooLong`] where a message not ended is
    /// longer than the limit after them.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Option<u64>, Error> {
        if bytes.len() > self.most().saturating_sub(self.held.len()) {
            return Err(Error::Ahead(self.most()));
        }
        let start = self.held.len();
        self.held.extend_from_slice(bytes);
        self.cut.came(&self.held, start)?;
        // A message begins at the held bytes' first, and after each NUL.
        Ok((start..self.held.len())
            .rev()
            .find(|&at| at == 0 || self.held[at - 1] == 0)
            .map(|at| self.place + at as u64))
    }

    /// The next message whose NUL has come, taken out; none where no NUL
    /// has.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] for a message longer than the limit, which came
    /// with its NUL in one push.
    pub fn pop(&mut self) -> Result<Option<Framed>, Error> {
        let Some(end) = self.cut.first(&self.held)? else {
            return Ok(None);
        };
        let mut message: Vec<u8> = self.held.drain(..=end).collect();
        message.pop();
        let place = self.place;
        self.place += end as u64 + 1;
        self.cut.taken(end);
        Ok(Some(Framed { place, message }))
    }

    /// How many bytes the messages popped so far were on the stream, each's
    /// NUL among them: the place of the next message's first byte.
    #[must_use]
    pub const fn consumed(&self) -> u64 {
        self.place
    }

    /// Whether a message whose NUL has come waits to be popped.
    #[must_use]
    pub const fn holds_message(&self) -> bool {
        self.cut.ended > 0
    }

    /// Whether it holds no byte: the stream is between two messages.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    /// Whether every byte it holds is of a message whose NUL has come: the
    /// stream is between two messages, though messages may wait to be
    /// popped.
    #[must_use]
    pub const fn between_messages(&self) -> bool {
        self.cut.ended == self.held.len()
    }

    /// The bytes held and not popped: after a reply that upgraded the
    /// connection, the first of the protocol it carries from then on.
    #[must_use]
    pub fn into_held(self) -> Vec<u8> {
        self.held
    }
}

/// One stream that carries secrets, read into secret memory a message at a
/// time: the bytes of the message it receives, and those of the next that
/// came with its end, held in one [`Buffer`] made at once with room for one
/// message of the longest and its NUL, which it never outgrows -- every read
/// is offered what is left of that room and no more -- and wiped as each
/// message goes and when the framer goes.
#[derive(Debug)]
pub struct SecretFramer {
    /// Where the bytes held end in messages.
    cut: Cut,
    /// The bytes read and not taken out: they begin with a message's first
    /// byte.
    held: Buffer,
}

impl SecretFramer {
    /// A framer of messages at most `limit` bytes long, its room made at
    /// once in secret memory.
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self {
            cut: Cut::new(limit),
            held: Buffer::with_capacity(limit.saturating_add(1)),
        }
    }

    /// How many bytes it holds at most: one message of the longest and its
    /// NUL, the room it was made with.
    #[must_use]
    pub const fn most(&self) -> usize {
        self.cut.limit.saturating_add(1)
    }

    /// The next message, read from `reader` as far as it takes to come
    /// whole: lent where it lies, and wiped as it goes. None where the
    /// stream ends first; the bytes of a message it ended in the middle of
    /// are wiped with the framer.
    ///
    /// Each read is offered the room left of [`SecretFramer::most`], never
    /// more, and none while a message that came whole waits: a read
    /// interrupted by a signal is made again.
    ///
    /// # Errors
    ///
    /// [`Unreceived::Framing`] for a message longer than the limit,
    /// refused once the bytes held say so, with no byte past the room read,
    /// and refused alike at every later call;
    /// [`Unreceived::Read`] for what `reader` failed with -- the bytes held
    /// stay, and a later call goes on where it stopped.
    ///
    /// # Panics
    ///
    /// Where its room grew in a read: a programming error, as no read is
    /// offered more than the room it was made with has left.
    pub fn next(
        &mut self,
        reader: &mut impl std::io::Read,
    ) -> Result<Option<SecretFrame<'_>>, Unreceived> {
        loop {
            if let Some(end) = self.cut.first(self.held.expose_secret())? {
                return Ok(Some(SecretFrame { framer: self, end }));
            }
            // A message not ended holds at most the limit's bytes -- one
            // more is refused as it comes --, so room is left for the next
            // read, of at least one byte; none only after that refusal,
            // which stands.
            let start = self.held.len();
            let room = self.most() - start;
            if room == 0 {
                return Err(Error::TooLong(self.cut.limit).into());
            }
            let read = self.held.fill_from(reader, room);
            // The room is the one it was made with, never grown: a buffer
            // grown would move the bytes held -- a copy -- and hold more
            // secret memory than one message of the longest.
            assert_eq!(
                self.held.capacity(),
                self.most(),
                "a read was offered no more room than the framer was made with"
            );
            match read {
                Ok(0) => return Ok(None),
                Ok(_) => self.cut.came(self.held.expose_secret(), start)?,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(Unreceived::Read(error)),
            }
        }
    }

    /// Whether it holds no byte: the stream is between two messages.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    /// How many bytes its room holds: [`SecretFramer::most`], as it was
    /// made, whatever came.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.held.capacity()
    }
}

/// A message the secret side received, lent where it lies in secret memory:
/// read only by naming [`SecretFrame::expose_secret`], and wiped with its
/// NUL as it goes, the bytes that came after it moved to the front of the
/// framer's room for the next.
#[derive(Debug)]
pub struct SecretFrame<'framer> {
    /// The framer whose room it lies in, at its start.
    framer: &'framer mut SecretFramer,
    /// Where its NUL lies.
    end: usize,
}

impl SecretFrame<'_> {
    /// The message's bytes, without its NUL: the one way to them.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        &self.framer.held.expose_secret()[..self.end]
    }
}

impl Drop for SecretFrame<'_> {
    fn drop(&mut self) {
        let framer = &mut *self.framer;
        let length = framer.held.len();
        let taken = self.end + 1;
        // The bytes after it to the front, it and its NUL behind them --
        // wiped as the bytes held are cut to those that came after.
        framer.held.expose_secret_mut().rotate_left(taken);
        framer.held.truncate(length - taken);
        framer.cut.taken(self.end);
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{AHEAD, Error, Framed, Framer};

    /// `messages`, each followed by its NUL: a stream as Varlink sends it.
    fn stream(messages: &[Vec<u8>]) -> Vec<u8> {
        messages
            .iter()
            .flat_map(|message| message.iter().copied().chain([0]))
            .collect()
    }

    /// Every message `framer` holds, popped in turn.
    fn popped(framer: &mut Framer) -> Vec<Framed> {
        std::iter::from_fn(|| framer.pop().expect("within the limit")).collect()
    }

    /// Boundary value analysis on the limit (decision 0136: a message is at
    /// most the connection's limit, its NUL not counted): one of the limit
    /// is popped whole, one a byte longer refused -- when its NUL comes in
    /// the same push, at the pop; when it does not, at the push, before it
    /// is held whole.
    #[test]
    fn a_message_of_the_limit_is_popped_and_one_a_byte_longer_is_refused() {
        let mut framer = Framer::new(8);
        assert_eq!(framer.push(b"12345678\0"), Ok(Some(0)));
        assert_eq!(
            framer.pop(),
            Ok(Some(Framed {
                place: 0,
                message: b"12345678".to_vec()
            }))
        );
        let mut framer = Framer::new(8);
        assert_eq!(framer.push(b"123456789\0"), Ok(Some(0)));
        assert_eq!(framer.pop(), Err(Error::TooLong(8)));
        let mut framer = Framer::new(8);
        assert_eq!(framer.push(b"12345678"), Ok(Some(0)));
        assert_eq!(framer.push(b"9"), Err(Error::TooLong(8)));
        assert_eq!(
            Error::TooLong(8).to_string(),
            "a message is longer than the 8 bytes the connection takes"
        );
    }

    /// Equivalence partitioning of a push: several messages in one are
    /// popped in the order they were sent, each with its place, and the
    /// message begun last is held until its NUL comes in a later push --
    /// one that begins none says so.
    #[test]
    fn several_messages_in_one_push_are_popped_in_order_with_their_places() {
        let mut framer = Framer::new(64);
        assert!(framer.is_empty());
        assert_eq!(framer.push(b"{\"a\":1}\0{}\0{\"b"), Ok(Some(11)));
        assert!(framer.holds_message());
        assert_eq!(
            popped(&mut framer),
            [
                Framed {
                    place: 0,
                    message: b"{\"a\":1}".to_vec()
                },
                Framed {
                    place: 8,
                    message: b"{}".to_vec()
                },
            ]
        );
        assert!(!framer.holds_message());
        assert!(!framer.is_empty());
        // The two popped with their NULs, the third's bytes held.
        assert_eq!(framer.consumed(), 11);
        assert_eq!(framer.push(b"\":2"), Ok(None));
        assert_eq!(framer.pop(), Ok(None));
        assert_eq!(framer.push(b"}\0"), Ok(None));
        assert_eq!(
            framer.pop(),
            Ok(Some(Framed {
                place: 11,
                message: b"{\"b\":2}".to_vec()
            }))
        );
        assert!(framer.is_empty());
        assert_eq!(framer.consumed(), 19);
        // The next message begins at the next push's first byte.
        assert_eq!(framer.push(b"{}"), Ok(Some(19)));
        assert_eq!(framer.into_held(), b"{}");
    }

    /// Boundary value analysis on what is held ahead (decision 0136: a
    /// peer is never read without bound): [`AHEAD`] messages of the
    /// longest, NULs counted, are held; the room says how much more, and a
    /// push past it, or any once it is full, is refused with nothing of it
    /// held.
    #[test]
    fn what_is_held_ahead_of_its_popping_is_bounded() {
        let most = AHEAD * 9;
        let mut framer = Framer::new(8);
        assert_eq!(framer.room(), Ok(most));
        assert_eq!(framer.push(&b"1234567\0".repeat(AHEAD)), Ok(Some(24)));
        assert_eq!(framer.room(), Ok(most - AHEAD * 8));
        assert_eq!(framer.push(&[b'{'; AHEAD + 1]), Err(Error::Ahead(most)));
        assert_eq!(framer.push(&[b'{'; AHEAD]), Ok(Some(32)));
        assert_eq!(framer.room(), Err(Error::Ahead(most)));
        assert_eq!(framer.push(b"}"), Err(Error::Ahead(most)));
        assert_eq!(
            Error::Ahead(most).to_string(),
            "more than 36 bytes were sent ahead of their answers"
        );
        // Popping makes room again.
        assert_eq!(popped(&mut framer).len(), AHEAD);
        assert_eq!(framer.room(), Ok(most - AHEAD));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Metamorphic: a stream of messages within the limit, pushed in
        /// pieces cut anywhere, pops the same messages at the same places
        /// as the stream pushed whole -- each message as it was sent, and
        /// its place the sum of those before it, NULs counted (oracle: the
        /// stream's definition, a message and its NUL in turn).
        #[test]
        fn any_cut_of_a_stream_pops_the_messages_it_carries(
            messages in prop::collection::vec(
                prop::collection::vec(1u8..=255, 0..=12), 0..=AHEAD
            ),
            cuts in prop::collection::vec(any::<prop::sample::Index>(), 0..8),
        ) {
            let bytes = stream(&messages);
            let mut places = Vec::new();
            let mut at = 0u64;
            for message in &messages {
                places.push(at);
                at += message.len() as u64 + 1;
            }
            let mut cuts: Vec<usize> = cuts.iter().map(|cut| cut.index(bytes.len() + 1)).collect();
            cuts.push(0);
            cuts.push(bytes.len());
            cuts.sort_unstable();
            // At most AHEAD messages of the longest: the whole stream fits
            // in one push.
            let mut framer = Framer::new(12);
            let mut framed = Vec::new();
            for piece in cuts.windows(2) {
                let begun = framer.push(&bytes[piece[0]..piece[1]]).expect("within the bounds");
                // The last message that begins in the piece is the last
                // whose place lies in it.
                let expected = places
                    .iter()
                    .rev()
                    .copied()
                    .find(|place| (piece[0] as u64..piece[1] as u64).contains(place));
                prop_assert_eq!(begun, expected);
                framed.extend(popped(&mut framer));
            }
            prop_assert!(framer.is_empty());
            prop_assert_eq!(
                framed.iter().map(|framed| framed.place).collect::<Vec<_>>(),
                places
            );
            prop_assert_eq!(
                framed.into_iter().map(|framed| framed.message).collect::<Vec<_>>(),
                messages
            );
        }
    }

    /// The secret side ([`SecretFramer`]).
    mod secret {
        use std::collections::VecDeque;

        use proptest::prelude::*;

        use super::super::{AHEAD, Error, Framer, SecretFramer, Unreceived};
        use super::stream;

        /// A stand-in for a socket: it gives its pieces one read each --
        /// as much of the piece as the read is offered, the rest at the
        /// next --, interrupted by a signal before each where asked, and
        /// then the end or a failure; and it notes every room it was
        /// offered, beside how many bytes it had given before, so that a
        /// test holds the framer to its bound.
        struct Peer {
            pieces: VecDeque<Vec<u8>>,
            interrupting: bool,
            interrupted: bool,
            failure: Option<std::io::ErrorKind>,
            given: usize,
            rooms: Vec<(usize, usize)>,
        }

        impl Peer {
            /// A peer of `pieces`: an empty one is none, as a socket reads
            /// nothing only at its end.
            fn of(pieces: &[&[u8]]) -> Self {
                Self {
                    pieces: pieces
                        .iter()
                        .filter(|piece| !piece.is_empty())
                        .map(|piece| piece.to_vec())
                        .collect(),
                    interrupting: false,
                    interrupted: false,
                    failure: None,
                    given: 0,
                    rooms: Vec::new(),
                }
            }

            /// Every room it was offered, in turn.
            fn offered(&self) -> Vec<usize> {
                self.rooms.iter().map(|(room, _)| *room).collect()
            }
        }

        impl std::io::Read for Peer {
            fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
                self.rooms.push((into.len(), self.given));
                if self.interrupting {
                    self.interrupted = !self.interrupted;
                    if self.interrupted {
                        return Err(std::io::ErrorKind::Interrupted.into());
                    }
                }
                let Some(mut piece) = self.pieces.pop_front() else {
                    return self.failure.map_or(Ok(0), |kind| Err(kind.into()));
                };
                let count = piece.len().min(into.len());
                into[..count].copy_from_slice(&piece[..count]);
                if count < piece.len() {
                    self.pieces.push_front(piece.split_off(count));
                }
                self.given += count;
                Ok(count)
            }
        }

        /// Every message `framer` receives from `peer` to the stream's end
        /// or a refusal, each copied out to be compared, and how it ended.
        fn received(
            framer: &mut SecretFramer,
            peer: &mut Peer,
        ) -> (Vec<Vec<u8>>, Option<Unreceived>) {
            let mut messages = Vec::new();
            loop {
                match framer.next(peer) {
                    Ok(Some(frame)) => messages.push(frame.expose_secret().to_vec()),
                    Ok(None) => return (messages, None),
                    Err(error) => return (messages, Some(error)),
                }
                assert_eq!(framer.capacity(), framer.most(), "never grown");
            }
        }

        /// Boundary value analysis on the limit, as the ordinary side's
        /// (decision 0136): a message of the limit is received whole, one a
        /// byte longer refused -- its NUL in the same read or not -- with
        /// the ordinary side's error, and the room never grown past the
        /// message of the limit and its NUL it was made with.
        #[test]
        fn a_message_of_the_limit_is_received_and_one_a_byte_longer_is_refused() {
            let mut framer = SecretFramer::new(8);
            assert_eq!(framer.most(), 9);
            assert_eq!(framer.capacity(), 9);
            let (messages, ended) = received(&mut framer, &mut Peer::of(&[b"12345678\0"]));
            assert_eq!(messages, [b"12345678"]);
            assert!(ended.is_none());
            assert!(framer.is_empty());
            for pieces in [&[b"123456789\0".as_slice()][..], &[b"12345678", b"9\0"]] {
                let mut framer = SecretFramer::new(8);
                let mut peer = Peer::of(pieces);
                let (messages, ended) = received(&mut framer, &mut peer);
                assert_eq!(messages, Vec::<Vec<u8>>::new());
                assert!(
                    matches!(ended, Some(Unreceived::Framing(Error::TooLong(8)))),
                    "{ended:?}"
                );
                assert_eq!(
                    ended.map(|error| error.to_string()).as_deref(),
                    Some("a message is longer than the 8 bytes the connection takes")
                );
                // Refused alike at every later call, with nothing read.
                let reads = peer.rooms.len();
                assert!(matches!(
                    framer.next(&mut peer),
                    Err(Unreceived::Framing(Error::TooLong(8)))
                ));
                assert_eq!(peer.rooms.len(), reads);
                assert_eq!(framer.capacity(), 9);
            }
        }

        /// Requirement: a stream that announces more than the bound without
        /// a NUL is refused once the bound is reached, with no byte past it
        /// read (the coordinator's test of 2026-12-27, 02-loginframes item
        /// 4b). Technique: a peer that would send without end, in reads of
        /// any length. Oracle: the rooms it was offered -- each at most
        /// what the bound leaves of the bytes it gave, and together exactly
        /// the bound and one byte.
        #[test]
        fn the_bound_is_refused_before_a_byte_past_it_is_read() {
            for piece in [1, 3, 9, 64] {
                let mut framer = SecretFramer::new(8);
                let endless = vec![b'{'; piece];
                let mut peer = Peer::of(&vec![endless.as_slice(); 64]);
                let (messages, ended) = received(&mut framer, &mut peer);
                assert_eq!(messages, Vec::<Vec<u8>>::new());
                assert!(matches!(
                    ended,
                    Some(Unreceived::Framing(Error::TooLong(8)))
                ));
                assert!(
                    peer.rooms.iter().all(|(room, given)| room + given <= 9),
                    "{piece}: {:?}",
                    peer.rooms
                );
                assert_eq!(peer.given, 9, "{piece}: {:?}", peer.rooms);
            }
        }

        /// Requirement: the framer itself holds its room to the one it was
        /// made with, so that no later change to the room it offers, or to
        /// how secret memory grows, lets it grow unseen (02-loginframes,
        /// "asserted unchanged after every push, so the framer enforces
        /// it"). Technique: error guessing -- a framer whose buffer holds
        /// less than its room, as a wrong room would leave it, read once.
        /// Oracle: the framer's own assertion, which ends the read.
        #[test]
        #[should_panic(expected = "a read was offered no more room than the framer was made with")]
        fn a_room_grown_in_a_read_is_a_programming_error_the_framer_stops_at() {
            let mut framer = SecretFramer::new(8);
            framer.held = atomos_secret::Buffer::with_capacity(5);
            drop(framer.next(&mut Peer::of(&[b"{}\0"])));
        }

        /// Equivalence partitioning of a read: several messages and the
        /// beginning of another in one are lent one at a time, in order,
        /// none read further while one waits; each goes wiped, the bytes
        /// after it moved to the front, and the room past them all zero.
        #[test]
        fn messages_that_came_together_are_lent_in_order_and_wiped_as_they_go() {
            let mut framer = SecretFramer::new(16);
            let mut peer = Peer::of(&[b"{\"a\":1}\0{}\0{\"b", b"\":2}\0"]);
            {
                let frame = framer.next(&mut peer).expect("read").expect("a message");
                assert_eq!(frame.expose_secret(), b"{\"a\":1}");
            }
            assert_eq!(peer.offered(), [17]);
            assert_eq!(framer.held.expose_secret(), b"{}\0{\"b");
            let length = framer.held.len();
            framer.held.resize(framer.capacity());
            assert!(
                framer.held.expose_secret()[length..]
                    .iter()
                    .all(|byte| *byte == 0)
            );
            framer.held.truncate(length);
            let frame = framer.next(&mut peer).expect("read").expect("a message");
            assert_eq!(frame.expose_secret(), b"{}");
            drop(frame);
            assert_eq!(peer.offered(), [17], "nothing read while a message waited");
            let frame = framer.next(&mut peer).expect("read").expect("a message");
            assert_eq!(frame.expose_secret(), b"{\"b\":2}");
            drop(frame);
            assert_eq!(peer.offered(), [17, 14]);
            assert!(framer.is_empty());
            framer.held.resize(framer.capacity());
            assert!(framer.held.expose_secret().iter().all(|byte| *byte == 0));
        }

        /// Equivalence partitioning of a read's failure: an interruption
        /// by a signal is read again; any other failure is the reader's,
        /// with the bytes held kept, and a later call goes on where it
        /// stopped -- a socket that would block, read without waiting; at
        /// the stream's end in the middle of a message, none.
        #[test]
        fn a_failed_read_keeps_what_came_and_an_interrupted_one_is_made_again() {
            let mut framer = SecretFramer::new(16);
            let mut peer = Peer::of(&[b"{\"a\"", b":1}\0{"]);
            peer.interrupting = true;
            peer.failure = Some(std::io::ErrorKind::WouldBlock);
            let frame = framer.next(&mut peer).expect("read").expect("a message");
            assert_eq!(frame.expose_secret(), b"{\"a\":1}");
            drop(frame);
            let failed = framer.next(&mut peer).expect_err("the reader's failure");
            assert!(
                matches!(
                    &failed,
                    Unreceived::Read(error) if error.kind() == std::io::ErrorKind::WouldBlock
                ),
                "{failed:?}"
            );
            assert_eq!(failed.to_string(), "the stream could not be read");
            assert_eq!(framer.held.expose_secret(), b"{");
            peer.pieces.push_back(b"}\0".to_vec());
            let frame = framer.next(&mut peer).expect("read").expect("a message");
            assert_eq!(frame.expose_secret(), b"{}");
            drop(frame);
            peer.pieces.push_back(b"{\"c".to_vec());
            peer.failure = None;
            assert!(framer.next(&mut peer).expect("read").is_none());
            assert!(!framer.is_empty());
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]

            /// Metamorphic and differential: a stream of messages within
            /// the limit, read in pieces cut anywhere, is received as the
            /// messages it carries, in order -- what the ordinary side pops
            /// of the same stream pushed whole (oracles: the stream's
            /// definition, and the ordinary side) -- and no read is offered
            /// more than the bound leaves.
            #[test]
            fn any_cut_of_a_stream_is_received_as_the_messages_it_carries(
                messages in prop::collection::vec(
                    prop::collection::vec(1u8..=255, 0..=12), 0..=AHEAD
                ),
                cuts in prop::collection::vec(any::<prop::sample::Index>(), 0..8),
            ) {
                let bytes = stream(&messages);
                let mut cuts: Vec<usize> = cuts.iter().map(|cut| cut.index(bytes.len() + 1)).collect();
                cuts.push(0);
                cuts.push(bytes.len());
                cuts.sort_unstable();
                let pieces: Vec<&[u8]> = cuts.windows(2).map(|piece| &bytes[piece[0]..piece[1]]).collect();
                let mut framer = SecretFramer::new(12);
                let mut peer = Peer::of(&pieces);
                let (received, ended) = received(&mut framer, &mut peer);
                prop_assert!(ended.is_none());
                prop_assert!(framer.is_empty());
                prop_assert_eq!(&received, &messages);
                prop_assert!(peer.offered().iter().all(|offered| *offered <= 13));
                let mut ordinary = Framer::new(12);
                ordinary.push(&bytes).expect("within the bounds");
                let popped: Vec<Vec<u8>> = std::iter::from_fn(|| ordinary.pop().expect("within the limit"))
                    .map(|framed| framed.message)
                    .collect();
                prop_assert_eq!(received, popped);
            }
        }
    }
}
