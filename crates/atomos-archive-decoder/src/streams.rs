// SPDX-License-Identifier: Apache-2.0

//! The one reader of the libraries atomos binds itself -- zlib, libbzip2 --
//! whose streams are driven call by call: a piece of the input handed to
//! the library, what it decodes handed on, and, for a format of several
//! members, the stream begun again where one ended and more input follows,
//! as gzip(1) and bzip2(1) read a file of several. What the library decoded
//! before it found a stream broken is handed on, and the fault said at the
//! read after: a reader that keeps what was decoded keeps that too (the
//! PDF engine, REQ-PDF-5).

use std::io::{self, Read};

use super::library::{Library, Tapped, Want};

/// The piece of the input a library is handed at a time: deflate's window.
const INPUT_PIECE: usize = 32 << 10;

/// A library's stream, as [`Streams`] drives it.
pub(crate) trait Stream {
    /// One call: as much of `input` as decodes into `output` -- the bytes
    /// it took, the bytes it wrote, and whether the stream ended or why it
    /// cannot go on.
    fn step(&mut self, input: &[u8], output: &mut [u8]) -> (usize, usize, Result<bool, io::Error>);

    /// The stream begun again, for the member after the one that ended.
    ///
    /// # Errors
    ///
    /// Why the library could not begin it.
    fn again(&mut self) -> Result<(), io::Error>;

    /// What `error`, the library's own, says of memory, where it says
    /// anything.
    fn want(&self, error: &io::Error) -> Option<Want>;
}

/// How many streams an input holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Members {
    /// One, whose end is the reader's: zlib's, raw deflate's and ZIP's.
    One,
    /// As many members as the input holds, read to its end: gzip's and
    /// bzip2's.
    Several,
}

/// A library's [`Stream`] over its input.
pub(crate) struct Streams<R, S> {
    /// The input.
    input: Tapped<R>,
    /// The piece of it read and not yet all taken.
    piece: Vec<u8>,
    /// Where in the piece the library goes on.
    start: usize,
    /// How much of the piece was read.
    end: usize,
    /// Whether the input has ended.
    input_ended: bool,
    /// The library's stream.
    stream: S,
    /// How many streams the input holds.
    members: Members,
    /// Whether a member ended and the next is not yet begun.
    between: bool,
    /// The bytes of the input the library took.
    taken: u64,
    /// The fault found after the last bytes handed on, said next.
    fault: Option<io::Error>,
    /// Whether the stream, or the input after its last member, ended.
    ended: bool,
}

impl<R, S> Streams<R, S> {
    /// `stream` over `input`, not yet read: one stream, or as many members
    /// as the input holds, as `members` says.
    pub(crate) fn new(input: Tapped<R>, stream: S, members: Members) -> Self {
        Self {
            input,
            piece: vec![0; INPUT_PIECE],
            start: 0,
            end: 0,
            input_ended: false,
            stream,
            members,
            between: false,
            taken: 0,
            fault: None,
            ended: false,
        }
    }
}

impl<R: Read, S: Stream> Read for Streams<R, S> {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, io::Error> {
        if let Some(fault) = self.fault.take() {
            return Err(fault);
        }
        if self.ended || buffer.is_empty() {
            return Ok(0);
        }
        loop {
            if self.start == self.end && !self.input_ended {
                let read = self.input.read(&mut self.piece)?;
                (self.start, self.end, self.input_ended) = (0, read, read == 0);
            }
            if self.between {
                if self.start == self.end {
                    self.ended = true;
                    return Ok(0);
                }
                self.stream.again()?;
                self.between = false;
            }
            let (taken, made, said) = self.stream.step(&self.piece[self.start..self.end], buffer);
            self.start = self.start.saturating_add(taken).min(self.end);
            self.taken += taken as u64;
            match said {
                Ok(true) => {
                    self.between = self.members == Members::Several;
                    self.ended = self.members == Members::One;
                    if made > 0 || self.ended {
                        return Ok(made);
                    }
                }
                Ok(false) if made > 0 => return Ok(made),
                Ok(false) if self.input_ended => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "the stream ends before its last block",
                    ));
                }
                Ok(false) => {}
                Err(fault) => {
                    if made == 0 {
                        return Err(fault);
                    }
                    self.fault = Some(fault);
                    return Ok(made);
                }
            }
        }
    }
}

impl<R: Read, S: Stream> Library for Streams<R, S> {
    fn input_failed(&self) -> bool {
        self.input.failed()
    }

    fn consumed(&self) -> Option<u64> {
        (self.members == Members::One).then_some(self.taken)
    }

    fn want(&self, error: &io::Error) -> Option<Want> {
        self.stream.want(error)
    }
}
