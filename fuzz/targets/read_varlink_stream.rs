// SPDX-License-Identifier: Apache-2.0

//! A Varlink stream as `atomos-varlink`'s framer cuts it (§7: every parser
//! boundary; decision 0136), on both its sides: the bytes any peer of a
//! Varlink socket sends, pushed in pieces as reads deliver them and popped
//! as messages at their NULs by the ordinary side -- a service's connection
//! and the Settings' client alike --, and read straight into secret memory
//! a message at a time by the secret side -- the login daemon's every
//! caller's calls, passwords among them.
//!
//! The first three bytes choose the framer's limit, how long a piece is,
//! and after how many pushes the ordinary side's messages are popped; the
//! rest is the stream. Each side ends it read or refused by a bound, never
//! in a panic. On the ordinary side, what is popped, each message framed
//! again with its NUL, is what the stream began with, each message no
//! longer than the limit, holding no NUL and popped at its place; a refusal
//! is the limit's or the bound on what is held ahead; a stream read to its
//! end leaves exactly the bytes after its last NUL held. On the secret side,
//! the messages received are the stream's own, in order, up to the first
//! longer than the limit, which is refused, never grown into; no read is
//! offered more room than the bound leaves of what it holds; and its room
//! is the one it was made with after every read.
//!
//! Checksums: none.

use atomos_varlink::framer::{AHEAD, Error, Framer, SecretFramer, Unreceived};

/// Every message `framer` holds, popped, checked and framed again onto
/// `again`.
fn popped(framer: &mut Framer, again: &mut Vec<u8>, limit: usize) -> Result<(), Error> {
    while let Some(framed) = framer.pop()? {
        assert_eq!(framed.place, again.len() as u64, "a message at its place");
        assert!(framed.message.len() <= limit, "a message within the limit");
        assert!(!framed.message.contains(&0), "a message holds no NUL");
        // What a reader does next with it: read or refused, never a panic.
        let _ = atomos_varlink::message::read(&framed.message);
        again.extend_from_slice(&framed.message);
        again.push(0);
    }
    Ok(())
}

/// The ordinary side over `stream`, pushed `piece` bytes at a time and
/// popped every `patience` pushes.
fn ordinary(stream: &[u8], limit: usize, piece: usize, patience: usize) {
    let mut framer = Framer::new(limit);
    let mut again = Vec::new();
    let mut pushed = 0;
    let mut pushes = 0;
    let refused = loop {
        if pushed == stream.len() {
            break popped(&mut framer, &mut again, limit).err();
        }
        let end = (pushed + piece).min(stream.len());
        if let Err(error) = framer.push(&stream[pushed..end]) {
            break Some(error);
        }
        pushed = end;
        pushes += 1;
        if pushes % patience == 0
            && let Err(error) = popped(&mut framer, &mut again, limit)
        {
            break Some(error);
        }
    };
    // Compared, never printed: a frame's bytes may be a password.
    assert!(
        stream[..again.len()] == again[..],
        "what was popped, framed again"
    );
    match refused {
        None => assert!(
            framer.into_held() == stream[again.len()..],
            "the bytes after the last NUL held"
        ),
        Some(Error::TooLong(said)) => assert_eq!(said, limit),
        Some(Error::Ahead(said)) => assert_eq!(said, AHEAD * (limit + 1)),
    }
}

/// The peer of the secret side: it gives the stream at most `piece` bytes a
/// read, and holds every room it is offered to the bound -- the framer's
/// room less the bytes it gave and the framer has not taken out.
struct Peer<'stream> {
    /// The stream.
    stream: &'stream [u8],
    /// How many of its bytes it gave.
    given: usize,
    /// How many of them were taken out, as messages and their NULs.
    taken: usize,
    /// The most a read gives.
    piece: usize,
    /// The framer's room: one message of the longest and its NUL.
    most: usize,
}

impl std::io::Read for Peer<'_> {
    fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
        let held = self.given - self.taken;
        assert!(
            into.len() <= self.most - held,
            "no read is offered more than the bound leaves"
        );
        assert!(!into.is_empty(), "a read is offered room");
        let count = self
            .piece
            .min(into.len())
            .min(self.stream.len() - self.given);
        into[..count].copy_from_slice(&self.stream[self.given..self.given + count]);
        self.given += count;
        Ok(count)
    }
}

/// What the secret side is to make of `stream`: its messages, in order,
/// up to the first longer than `limit`; and whether that one is refused.
fn expected(stream: &[u8], limit: usize) -> (Vec<&[u8]>, bool) {
    let mut messages = Vec::new();
    let mut rest = stream;
    while let Some(end) = rest.iter().position(|byte| *byte == 0) {
        if end > limit {
            return (messages, true);
        }
        messages.push(&rest[..end]);
        rest = &rest[end + 1..];
    }
    (messages, rest.len() > limit)
}

/// The secret side over `stream`, read `piece` bytes at a time at most.
fn secret(stream: &[u8], limit: usize, piece: usize) {
    let mut framer = SecretFramer::new(limit);
    let most = framer.most();
    assert_eq!(most, limit + 1);
    let mut peer = Peer {
        stream,
        given: 0,
        taken: 0,
        piece,
        most,
    };
    let (messages, refused) = expected(stream, limit);
    let mut received = 0;
    let ended = loop {
        let frame = match framer.next(&mut peer) {
            Ok(Some(frame)) => frame,
            Ok(None) => break None,
            Err(error) => break Some(error),
        };
        let message = frame.expose_secret();
        assert!(message.len() <= limit, "a message within the limit");
        // Compared, never printed: a frame's bytes may be a password.
        assert!(
            messages.get(received) == Some(&message),
            "message {received} is the stream's next"
        );
        // What the login daemon does next with it: read or refused, never
        // a panic.
        let _ = atomos_varlink::message::read(message);
        let length = message.len();
        drop(frame);
        peer.taken += length + 1;
        received += 1;
        assert_eq!(framer.capacity(), most, "a room never grown");
    };
    assert_eq!(framer.capacity(), most, "a room never grown");
    assert_eq!(received, messages.len(), "every message within the limit");
    match ended {
        None => {
            assert!(!refused, "a message past the limit refused");
            assert_eq!(peer.given, stream.len(), "read to its end");
            assert_eq!(
                framer.is_empty(),
                peer.taken == stream.len(),
                "the bytes after the last NUL held"
            );
        }
        Some(Unreceived::Framing(Error::TooLong(said))) => {
            assert!(refused, "refused for a message past the limit alone");
            assert_eq!(said, limit);
            assert_eq!(
                peer.given - peer.taken,
                most,
                "refused once the bound was reached, and not before"
            );
        }
        Some(error) => panic!("no other refusal: {error}"),
    }
}

/// One run.
fn exercise(data: &[u8]) {
    let [limit, piece, patience, stream @ ..] = data else {
        return;
    };
    let limit = usize::from(*limit);
    let piece = usize::from(*piece % 16) + 1;
    let patience = usize::from(*patience % 4) + 1;
    ordinary(stream, limit, piece, patience);
    secret(stream, limit, piece);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
