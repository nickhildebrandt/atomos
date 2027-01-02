// SPDX-License-Identifier: Apache-2.0

//! What was asked, as the endpoint gives it after `given` ([`Answer`]):
//! in frames, each its length's line -- its bytes in decimal, with no
//! leading zero -- and that many bytes, [`LONGEST_FRAME`] at most, ended by
//! a frame of none: one definition of every given answer's end, a list's
//! and a stream's alike (the coordinator's ruling D-20270101-1455-7). An
//! answer ends where its last frame says, never where the connection
//! does -- a list cut at a line's end would read as a shorter list, and
//! TLS's close, at a run's end, proves no one answer whole; a connection
//! that ends before that frame cut the answer short, and no part of one is
//! taken for the whole. The clients read answers through [`Taking`] alone.
//!
//! [`Giving`] writes an answer so, [`Taking`] reads one, and
//! [`frame_length`] reads a frame's length line alone -- fuzzed with the
//! answer's line (`read_backup_answer`).
//!
//! [`Answer`]: crate::Answer

use std::io::{self, BufRead, Read, Write};

use crate::Answer;

/// The most bytes one frame holds: a pipe's buffer four times over, so
/// that a snapshot's stream costs a length's line every 64 KiB.
pub const LONGEST_FRAME: usize = 1 << 16;

/// The longest length's line, its line feed included: the digits of
/// [`LONGEST_FRAME`] and the line feed.
const LONGEST_LENGTH: usize = 6;

/// Why a line is no frame's length.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misframed {
    /// Not the decimal digits of a number with no leading zero.
    #[error("a frame's length is its decimal digits, with no leading zero")]
    Unshaped,
    /// More than [`LONGEST_FRAME`].
    #[error("a frame holds {LONGEST_FRAME} bytes at most")]
    Long,
}

/// The length a frame's line -- without its line feed -- says.
///
/// # Errors
///
/// [`Misframed`]: no number in decimal digits with no leading zero, or one
/// past [`LONGEST_FRAME`].
pub fn frame_length(line: &str) -> Result<usize, Misframed> {
    let digits = !line.is_empty() && line.bytes().all(|byte| byte.is_ascii_digit());
    if !digits || (line.len() > 1 && line.starts_with('0')) {
        return Err(Misframed::Unshaped);
    }
    line.parse::<usize>()
        .ok()
        .filter(|length| *length <= LONGEST_FRAME)
        .ok_or(Misframed::Long)
}

/// An answer given, written into `W`: [`Answer::Given`]'s line before its
/// first byte -- never before, so that what fails before anything is given
/// can still be refused -- then each write a frame, and [`Giving::end`]
/// the frame of none.
#[derive(Debug)]
pub struct Giving<W: Write> {
    /// Where the answer goes.
    inner: W,
    /// Whether `given` was written.
    begun: bool,
}

impl<W: Write> Giving<W> {
    /// An answer to be given into `inner`, nothing of it written yet.
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            begun: false,
        }
    }

    /// Whether any of it was written: `given` at least.
    pub fn begun(&self) -> bool {
        self.begun
    }

    /// `given`, where nothing was written yet.
    fn begin(&mut self) -> Result<(), io::Error> {
        if !self.begun {
            self.inner.write_all(Answer::Given.line().as_bytes())?;
            self.begun = true;
        }
        Ok(())
    }

    /// The answer ended whole: `given` if nothing was, then the frame of
    /// none, flushed; and what it was written into.
    ///
    /// # Errors
    ///
    /// What writing answered.
    pub fn end(mut self) -> Result<W, io::Error> {
        self.begin()?;
        self.inner.write_all(b"0\n")?;
        self.inner.flush()?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for Giving<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        self.begin()?;
        let framed = &bytes[..bytes.len().min(LONGEST_FRAME)];
        self.inner
            .write_all(format!("{}\n", framed.len()).as_bytes())?;
        self.inner.write_all(framed)?;
        Ok(framed.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// What an answer given holds, read from `R` after its `given` line, frame
/// by frame: it ends -- a read of nothing -- at the frame of none, and
/// fails where a length's line is none ([`Misframed`], as
/// [`io::ErrorKind::InvalidData`]) or the connection ended before that
/// frame ([`io::ErrorKind::UnexpectedEof`]). Nothing past the frame of none
/// is read: the next answer's.
#[derive(Debug)]
pub struct Taking<R: BufRead> {
    /// Where the answer comes from.
    inner: R,
    /// What is left of the frame being read.
    left: usize,
    /// Whether the frame of none was read.
    ended: bool,
}

impl<R: BufRead> Taking<R> {
    /// The answer `inner` holds next, its `given` line read already.
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            left: 0,
            ended: false,
        }
    }

    /// Whether the frame of none was read: the answer is whole.
    pub fn ended(&self) -> bool {
        self.ended
    }

    /// The next frame's length, read.
    fn length(&mut self) -> Result<usize, io::Error> {
        let mut line = Vec::new();
        Read::by_ref(&mut self.inner)
            .take(LONGEST_LENGTH as u64)
            .read_until(b'\n', &mut line)?;
        let Some(said) = line.strip_suffix(b"\n") else {
            return Err(if line.len() < LONGEST_LENGTH {
                io::Error::from(io::ErrorKind::UnexpectedEof)
            } else {
                io::Error::new(io::ErrorKind::InvalidData, Misframed::Long)
            });
        };
        let said = std::str::from_utf8(said)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, Misframed::Unshaped))?;
        frame_length(said)
            .map_err(|misframed| io::Error::new(io::ErrorKind::InvalidData, misframed))
    }
}

impl<R: BufRead> Read for Taking<R> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        if self.ended || into.is_empty() {
            return Ok(0);
        }
        if self.left == 0 {
            self.left = self.length()?;
            if self.left == 0 {
                self.ended = true;
                return Ok(0);
            }
        }
        let wanted = into.len().min(self.left);
        let read = self.inner.read(&mut into[..wanted])?;
        if read == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        self.left -= read;
        Ok(read)
    }
}
