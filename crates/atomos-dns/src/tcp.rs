// SPDX-License-Identifier: Apache-2.0

//! A DNS message on a stream: two octets of its length, in network order,
//! and the message after them (RFC 1035 section 4.2.2). What DNS over TCP
//! carries (RFC 7766 section 8) and DNS over TLS inside its connection (RFC
//! 7858 section 3.3): the dynamic DNS client's update and its zone's
//! question, and the test world's resolvers and zone server, each read and
//! write their messages so, by [`read()`] and [`write()`] alone; the intrusion
//! detection engine, which is handed a stream's bytes as they cross a wire,
//! splits them off what it holds by [`split()`].
//!
//! The functions read and write the stream they are handed and nothing
//! else: whose socket it is, its TLS and its deadline are the caller's (the
//! crate opens none, [`crate`]). What is read may come from anybody on the
//! other end of a wire, so its fuzz target reads it from anything
//! (`read_dns_frames`, CONTRIBUTING §7).
//!
//! A stream that ends where a message would begin has said everything; one
//! that ends within a length or a message was cut short, and is an error,
//! never a shorter message. A message is never longer than its length can
//! say, and one that would be is refused before anything of it is written,
//! never sent under a length that is not its own.

use std::io::{ErrorKind, Read, Write};

/// The longest message a length can say: 65535 octets.
pub const LONGEST: usize = u16::MAX as usize;

/// The next message on `stream`, or none where the stream ended before
/// another began.
///
/// # Errors
///
/// [`ErrorKind::UnexpectedEof`] where the stream ended within a length or a
/// message, and whatever reading `stream` failed with.
pub fn read<R: Read>(stream: &mut R) -> Result<Option<Vec<u8>>, std::io::Error> {
    let mut length = [0_u8; 2];
    let mut had = 0;
    while had < length.len() {
        match stream.read(&mut length[had..]) {
            Ok(0) if had == 0 => return Ok(None),
            Ok(0) => {
                return Err(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "the stream ended within a message's length",
                ));
            }
            Ok(read) => had += read,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    let mut message = vec![0_u8; usize::from(u16::from_be_bytes(length))];
    stream.read_exact(&mut message).map_err(|error| {
        if error.kind() == ErrorKind::UnexpectedEof {
            std::io::Error::new(
                ErrorKind::UnexpectedEof,
                format!(
                    "the stream ended within a message of {} octets",
                    message.len()
                ),
            )
        } else {
            error
        }
    })?;
    Ok(Some(message))
}

/// The first message of `held` -- the bytes of a stream held so far, by
/// an observer that is handed them as they cross a wire, not a stream it
/// reads -- and the bytes after it; none until the message is whole.
#[must_use]
pub fn split(held: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = held.split_first_chunk::<2>()?;
    let length = usize::from(u16::from_be_bytes(*length));
    (rest.len() >= length).then(|| rest.split_at(length))
}

/// `message` written to `stream` after its length, both in one write, so
/// that neither goes out in a segment of its own (RFC 7766, 8).
///
/// # Errors
///
/// [`ErrorKind::InvalidInput`] for a message longer than [`LONGEST`],
/// nothing of which is written; and whatever writing `stream` failed with.
pub fn write<W: Write>(stream: &mut W, message: &[u8]) -> Result<(), std::io::Error> {
    let length = u16::try_from(message.len()).map_err(|_| {
        std::io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "a message of {} octets, longer than the {LONGEST} a length says",
                message.len()
            ),
        )
    })?;
    let mut framed = Vec::with_capacity(2 + message.len());
    framed.extend_from_slice(&length.to_be_bytes());
    framed.extend_from_slice(message);
    stream.write_all(&framed)?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, ErrorKind, Read};

    use proptest::prelude::*;

    use super::{LONGEST, read, split, write};

    /// A reader handing out what it holds `step` octets at a time at most,
    /// interrupted once before each: a stream as a socket delivers it.
    struct Trickling {
        held: Cursor<Vec<u8>>,
        step: usize,
        interrupted: bool,
    }

    impl Read for Trickling {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.interrupted = !self.interrupted;
            if self.interrupted {
                return Err(std::io::Error::from(ErrorKind::Interrupted));
            }
            let most = buffer.len().min(self.step);
            self.held.read(&mut buffer[..most])
        }
    }

    /// Every message on `bytes`, read as [`read`] reads them, until the
    /// stream ends or is refused: the messages, and why it was refused.
    fn every_message(stream: &mut impl Read) -> (Vec<Vec<u8>>, Option<ErrorKind>) {
        let mut out = Vec::new();
        loop {
            match read(stream) {
                Ok(Some(message)) => out.push(message),
                Ok(None) => return (out, None),
                Err(error) => return (out, Some(error.kind())),
            }
        }
    }

    /// `messages`, each written as [`write`] writes it.
    fn framed(messages: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for message in messages {
            write(&mut out, message).expect("written");
        }
        out
    }

    /// Verifies: REQ-IDS-28. Technique: partition. Oracle: specification.
    #[test]
    fn a_held_message_is_split_off_once_whole_and_what_follows_it_kept() {
        // Partition: no length yet, half a length, a length and part of its
        // message, the message whole, the message and more, an empty one.
        assert_eq!(split(b""), None);
        assert_eq!(split(&[0]), None);
        assert_eq!(split(&[0, 3, 1, 2]), None);
        assert_eq!(split(&[0, 3, 1, 2, 3]), Some((&[1, 2, 3][..], &[][..])));
        assert_eq!(split(&[0, 1, 9, 0, 2]), Some((&[9][..], &[0, 2][..])));
        assert_eq!(split(&[0, 0, 7]), Some((&[][..], &[7][..])));
    }

    #[test]
    fn a_message_is_its_length_in_network_order_and_then_itself() {
        let mut out = Vec::new();
        write(&mut out, b"\x12\x34query").expect("written");
        assert_eq!(out, b"\x00\x07\x12\x34query");
        let mut stream = Cursor::new(out);
        assert_eq!(
            read(&mut stream).expect("read"),
            Some(b"\x12\x34query".to_vec())
        );
        assert_eq!(read(&mut stream).expect("the end"), None);
        // The empty message is one, which the reader of DNS refuses.
        assert_eq!(
            read(&mut Cursor::new(vec![0, 0])).expect("read"),
            Some(Vec::new())
        );
    }

    #[test]
    fn a_stream_cut_within_a_length_or_a_message_is_an_error_and_no_message() {
        for (cut, said) in [
            (&[0_u8][..], "the stream ended within a message's length"),
            (
                &[0, 5, 1, 2][..],
                "the stream ended within a message of 5 octets",
            ),
        ] {
            let refused = read(&mut Cursor::new(cut.to_vec())).expect_err("cut");
            assert_eq!(refused.kind(), ErrorKind::UnexpectedEof, "{cut:?}");
            assert_eq!(refused.to_string(), said);
        }
    }

    /// Boundary values of RFC 1035 section 4.2.2's two octets: 65,535
    /// written and read back whole, 65,536 refused before a byte is written.
    #[test]
    fn a_message_longer_than_a_length_says_is_refused_and_nothing_written() {
        let mut out = Vec::new();
        write(&mut out, &vec![7_u8; LONGEST]).expect("the longest there is");
        assert_eq!(&out[..2], &[0xff, 0xff]);
        assert_eq!(
            read(&mut Cursor::new(out)).expect("read"),
            Some(vec![7_u8; LONGEST]),
            "the longest read back whole"
        );
        let mut out = Vec::new();
        let refused = write(&mut out, &vec![7_u8; LONGEST + 1]).expect_err("too long");
        assert_eq!(refused.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            refused.to_string(),
            "a message of 65536 octets, longer than the 65535 a length says"
        );
        assert!(out.is_empty(), "nothing of it written");
    }

    #[test]
    fn a_reader_that_fails_is_said_as_it_failed() {
        struct Failing;
        impl Read for Failing {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::from(ErrorKind::ConnectionReset))
            }
        }
        assert_eq!(
            read(&mut Failing).expect_err("failed").kind(),
            ErrorKind::ConnectionReset
        );
        // And within a message: the reader's own error, not a cut.
        let mut failing = Cursor::new(vec![0, 3]).chain(Failing);
        assert_eq!(
            read(&mut failing).expect_err("failed").kind(),
            ErrorKind::ConnectionReset
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_message_written_is_read_back_whole_however_the_stream_trickles(
            messages in proptest::collection::vec(
                proptest::collection::vec(any::<u8>(), 0..600),
                0..8,
            ),
            step in 1_usize..9,
        ) {
            let mut stream = Trickling {
                held: Cursor::new(framed(&messages)),
                step,
                interrupted: false,
            };
            prop_assert_eq!(every_message(&mut stream), (messages, None));
        }

        #[test]
        fn a_stream_cut_anywhere_but_between_messages_is_refused(
            messages in proptest::collection::vec(
                proptest::collection::vec(any::<u8>(), 0..64),
                1..6,
            ),
            cut in any::<prop::sample::Index>(),
        ) {
            let whole = framed(&messages);
            let at = cut.index(whole.len());
            let (read, refused) = every_message(&mut Cursor::new(whole[..at].to_vec()));
            // The messages before the cut, whole; and the end between two
            // messages, or a refusal within one.
            let ends: Vec<usize> = messages
                .iter()
                .scan(0, |end, message| {
                    *end += 2 + message.len();
                    Some(*end)
                })
                .collect();
            let whole_before = ends.iter().take_while(|end| **end <= at).count();
            prop_assert_eq!(&read[..], &messages[..whole_before]);
            let between = at == 0 || ends.contains(&at);
            prop_assert_eq!(refused, (!between).then_some(ErrorKind::UnexpectedEof));
        }

        #[test]
        fn whatever_a_stream_holds_is_read_as_messages_it_frames_exactly(
            bytes in proptest::collection::vec(any::<u8>(), 0..2048),
        ) {
            // Read from anything, what was read is what the stream began
            // with, framed again: no octet invented, lost or moved.
            let (read, refused) = every_message(&mut Cursor::new(bytes.clone()));
            let again = framed(&read);
            prop_assert_eq!(&bytes[..again.len()], &again[..]);
            prop_assert_eq!(refused.is_none(), again.len() == bytes.len());
        }
    }
}
