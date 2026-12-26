// SPDX-License-Identifier: Apache-2.0

//! Varlink's stream cut into its messages, with no input or output of its
//! own (decision 0136): the bytes a reader took from its socket are pushed,
//! and each message -- the bytes before a NUL -- is popped once its NUL has
//! come. Every reader of a Varlink stream cuts it here: this crate's
//! [`Connection`](crate::connection::Connection) over a socket it reads
//! without waiting, and the Settings' client over GIO's reads on GLib's
//! main loop.
//!
//! **Bounds.** A message is at most the framer's limit long, its NUL not
//! counted. A message past it is refused at the push that makes it so,
//! before it is held whole, or, where its NUL came in that push too, when
//! it is popped. What came ahead of being popped is held up to [`AHEAD`]
//! messages of the longest, their NULs counted: a reader asks
//! [`Framer::room`] how much its next read may take, so that a peer is
//! never read without bound, and a push past it is refused.
//!
//! **Places.** Each byte has its place in the stream, the first byte's 0.
//! A push says where the last message that begins in it begins, and a
//! message popped says where it began: what the kernel hands beside a
//! read's bytes -- descriptors, `SCM_RIGHTS` -- is matched by them to the
//! message it came with.

/// How many messages of the longest a framer holds ahead of their being
/// popped at most.
pub const AHEAD: usize = 4;

/// Why a stream is no Varlink stream a framer takes: each ends the
/// connection it came on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A message longer than the framer's limit.
    #[error("a message is longer than the {0} bytes the connection takes")]
    TooLong(usize),
    /// More bytes came ahead of their messages' being popped than [`AHEAD`]
    /// messages of the longest.
    #[error("more than {0} bytes were sent ahead of their answers")]
    Ahead(usize),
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
    /// The longest message, its NUL not counted.
    limit: usize,
    /// The bytes pushed and not popped: they begin with a message's first
    /// byte.
    held: Vec<u8>,
    /// The place in the stream of `held`'s first byte.
    place: u64,
    /// How many of `held`'s bytes are whole messages: up to and with its
    /// last NUL, none where it holds none.
    ended: usize,
}

impl Framer {
    /// A framer of messages at most `limit` bytes long, at the stream's
    /// first byte.
    #[must_use]
    pub const fn new(limit: usize) -> Self {
        Self {
            limit,
            held: Vec::new(),
            place: 0,
            ended: 0,
        }
    }

    /// The most a framer holds: [`AHEAD`] messages of the longest, each
    /// with its NUL.
    const fn most(&self) -> usize {
        AHEAD.saturating_mul(self.limit.saturating_add(1))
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
        if let Some(last) = bytes.iter().rposition(|byte| *byte == 0) {
            self.ended = start + last + 1;
        }
        if self.held.len() - self.ended > self.limit {
            return Err(Error::TooLong(self.limit));
        }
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
        // Searched among the whole messages alone: none where no NUL came,
        // and never through an unended message's bytes again.
        let Some(end) = self.held[..self.ended].iter().position(|byte| *byte == 0) else {
            return Ok(None);
        };
        if end > self.limit {
            return Err(Error::TooLong(self.limit));
        }
        let mut message: Vec<u8> = self.held.drain(..=end).collect();
        message.pop();
        let place = self.place;
        self.place += end as u64 + 1;
        self.ended -= end + 1;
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
        self.ended > 0
    }

    /// Whether it holds no byte: the stream is between two messages.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    /// Whether every byte it holds is of a message whose NUL has come: the
    /// stream is between two messages, though some may wait to be popped.
    #[must_use]
    pub const fn between_messages(&self) -> bool {
        self.ended == self.held.len()
    }

    /// The bytes held and not popped: after a reply that upgraded the
    /// connection, the first of the protocol it carries from then on.
    #[must_use]
    pub fn into_held(self) -> Vec<u8> {
        self.held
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
}
