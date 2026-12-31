// SPDX-License-Identifier: Apache-2.0

//! The outermost reader of HTTP/1.1's heads, `atomos_http::receive` (§7:
//! every outermost reader is fuzzed raw, C-FUZZ-2; archreview-r98 R98-9):
//! a head taken off a buffered stream whose every byte is the input, as the
//! tests' clients and servers take a head off a socket and leave what
//! follows it in the buffer. The input's first byte says how the stream is
//! read:
//!
//! - bit 0: a request's head or a response's;
//! - bits 1 to 3: the most bytes one fill of the buffer gives -- 1, 2, 3,
//!   7, 16, 64, 512 or 4,096 -- so that a head comes whole or cut anywhere;
//! - bit 4: a fill a signal interrupted before every other;
//! - bits 5 and 6: the limits -- [`Limits::STANDARD`], or small ones the
//!   input reaches: a line of 40 bytes and a head of 200, or a line of 200
//!   and a head of 120 with two fields.
//!
//! The rest is the stream. What is checked, and nothing more: nothing
//! panics; what `receive` answers is what the one reader answers of the
//! whole stream -- the same head, its bytes and no more consumed; the same
//! refusal; an end inside a head where the reading waits; none only on an
//! empty stream -- and never more than the head's limit and one byte is
//! consumed.
//!
//! Its seeds are a request and a response with what follows them, and
//! archreview-r98's 108 finds (`r98-*`), on each of which the reader of a
//! byte at a time answered otherwise than the reading of the whole.
//!
//! Checksums: none.

use std::fmt::Debug;
use std::io::{BufRead, Read};

use atomos_http::{Head, Limits, Request, Response, Unreceived, receive};

/// The stream: `bytes`, `most` of them at a fill, `consumed` of them taken.
struct Stream<'input> {
    bytes: &'input [u8],
    consumed: usize,
    most: usize,
    interrupting: bool,
    interrupted: bool,
}

impl Read for Stream<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let available = self.fill_buf()?;
        let length = available.len().min(buffer.len());
        buffer[..length].copy_from_slice(&available[..length]);
        self.consume(length);
        Ok(length)
    }
}

impl BufRead for Stream<'_> {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        if self.interrupting {
            self.interrupted = !self.interrupted;
            if self.interrupted {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
        }
        let rest = &self.bytes[self.consumed..];
        Ok(&rest[..rest.len().min(self.most)])
    }

    fn consume(&mut self, amount: usize) {
        assert!(
            self.consumed + amount <= self.bytes.len(),
            "{amount} consumed of {} left",
            self.bytes.len() - self.consumed
        );
        self.consumed += amount;
    }
}

/// The laws of one head of `H`'s kind received off `bytes`.
fn lawful<H: Head + PartialEq + Debug>(
    bytes: &[u8],
    most: usize,
    interrupting: bool,
    limits: &Limits,
) {
    let mut stream = Stream {
        bytes,
        consumed: 0,
        most,
        interrupting,
        interrupted: false,
    };
    let received = receive::<H>(&mut stream, limits);
    let consumed = stream.consumed;
    let whole = H::read(bytes, limits);
    match (&received, &whole) {
        (Ok(None), _) => assert!(bytes.is_empty(), "none of {} bytes", bytes.len()),
        (Ok(Some(head)), Ok(Some(read))) => {
            assert_eq!(head, &read.head);
            assert_eq!(consumed, read.length, "a head of {} bytes", read.length);
        }
        (Err(Unreceived::Malformed(refused)), Err(read)) => {
            assert_eq!(refused, read, "after {consumed} bytes");
        }
        (Err(Unreceived::Ended { read }), Ok(None)) => {
            assert_eq!(*read, bytes.len());
            assert_eq!(consumed, bytes.len());
        }
        (received, whole) => {
            panic!("received {received:?} after {consumed} bytes, the whole read {whole:?}")
        }
    }
    assert!(
        consumed <= limits.head + 1,
        "{consumed} bytes consumed past a head of {}",
        limits.head
    );
}

/// One run: the first byte's choices, the rest the stream.
fn exercise(data: &[u8]) {
    let Some((&choice, bytes)) = data.split_first() else {
        return;
    };
    let most = [1, 2, 3, 7, 16, 64, 512, 4096][usize::from((choice >> 1) & 7)];
    let interrupting = choice & 16 != 0;
    let limits = match (choice >> 5) & 3 {
        1 => Limits {
            line: 40,
            fields: 4,
            head: 200,
        },
        2 => Limits {
            line: 200,
            fields: 2,
            head: 120,
        },
        _ => Limits::STANDARD,
    };
    if choice & 1 == 0 {
        lawful::<Request>(bytes, most, interrupting, &limits);
    } else {
        lawful::<Response>(bytes, most, interrupting, &limits);
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
