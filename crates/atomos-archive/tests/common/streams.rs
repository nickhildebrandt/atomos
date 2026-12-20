// SPDX-License-Identifier: Apache-2.0

//! Streams that fail: a reader that fails at once or after some bytes, one
//! interrupted before every read, a writer with no room, and one that
//! cannot flush.

use std::io::{self, Read, Seek, SeekFrom, Write};

/// A reader, and a writer, that fails at once.
#[derive(Debug)]
pub(crate) struct Failing;

impl Read for Failing {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("the disk failed"))
    }
}

impl Write for Failing {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("the disk failed"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::other("the disk failed"))
    }
}

impl Seek for Failing {
    fn seek(&mut self, _: SeekFrom) -> io::Result<u64> {
        Err(io::Error::other("the disk failed"))
    }
}

/// A reader of some bytes that fails once it has handed `after` of them on.
#[derive(Debug)]
pub(crate) struct FailingAfter<'a> {
    bytes: io::Cursor<&'a [u8]>,
    after: u64,
}

impl<'a> FailingAfter<'a> {
    /// `bytes`, failing after `after` of them.
    pub(crate) fn new(bytes: &'a [u8], after: u64) -> Self {
        Self {
            bytes: io::Cursor::new(bytes),
            after,
        }
    }
}

impl Read for FailingAfter<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let left = self.after.saturating_sub(self.bytes.position());
        if left == 0 {
            return Err(io::Error::other("the disk failed"));
        }
        let room = buffer
            .len()
            .min(usize::try_from(left).unwrap_or(usize::MAX));
        self.bytes.read(&mut buffer[..room])
    }
}

impl Seek for FailingAfter<'_> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.bytes.seek(to)
    }
}

/// A reader of some bytes interrupted before each read: a signal that came
/// in while it waited.
#[derive(Debug)]
pub(crate) struct Interrupted<'a> {
    bytes: io::Cursor<&'a [u8]>,
    interrupted: bool,
}

impl<'a> Interrupted<'a> {
    /// `bytes`, each read of them interrupted once.
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes: io::Cursor::new(bytes),
            interrupted: false,
        }
    }
}

impl Read for Interrupted<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.interrupted = !self.interrupted;
        if self.interrupted {
            return Err(io::ErrorKind::Interrupted.into());
        }
        self.bytes.read(buffer)
    }
}

impl Seek for Interrupted<'_> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.bytes.seek(to)
    }
}

/// A writer with no room: a full disk.
#[derive(Debug)]
pub(crate) struct Full;

impl Write for Full {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::from_raw_os_error(28))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Seek for Full {
    fn seek(&mut self, _: SeekFrom) -> io::Result<u64> {
        Ok(0)
    }
}

/// A writer that takes every byte and cannot flush them: a disk that
/// fails as the data reaches it.
#[derive(Debug, Default)]
pub(crate) struct Unflushable(io::Cursor<Vec<u8>>);

impl Write for Unflushable {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::from_raw_os_error(5))
    }
}

impl Seek for Unflushable {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.0.seek(to)
    }
}
