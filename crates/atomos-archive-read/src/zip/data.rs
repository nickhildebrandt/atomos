// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! An entry's data: its stored bytes, and what they decode to, held to the
//! size and the CRC-32 its directory names.

use std::borrow::Cow;
use std::io::{self, Read, Seek, SeekFrom};

use atomos_archive_decoder::{Decoder, PRESET_MEMORY};
use atomos_archive_methods::Deflate;

use super::{Entry, Error, Method};
use crate::limits::Budget;

/// Data held to a size and a CRC-32: it hands on no byte past the size,
/// and fails, as [`io::ErrorKind::InvalidData`], where the data ends before
/// the size, goes on past it, or does not sum to the CRC-32.
#[derive(Debug)]
pub struct Checked<R> {
    /// The data.
    inner: R,
    /// The entry's name, for an error.
    name: String,
    /// The size the data must be.
    size: u64,
    /// The sum it must have.
    crc32: u32,
    /// How much was read.
    read: u64,
    /// The CRC-32's register over what was read.
    sum: u32,
}

impl<R: Read> Read for Checked<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let failed = |why| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                Error::Contents {
                    name: self.name.clone(),
                    why,
                },
            )
        };
        if self.read == self.size {
            // At the size: the data must end, and sum to the CRC-32.
            if self.inner.read(&mut [0u8; 1])? != 0 {
                return Err(failed("goes on past the size its directory names"));
            }
            if !self.sum != self.crc32 {
                return Err(failed("is not the CRC-32 its directory names"));
            }
            return Ok(0);
        }
        let room = usize::try_from(self.size - self.read).unwrap_or(usize::MAX);
        let room = room.min(buffer.len());
        let got = self.inner.read(&mut buffer[..room])?;
        if got == 0 {
            return Err(failed("ends before the size its directory names"));
        }
        self.sum = atomos_checksum::IEEE.update(self.sum, &buffer[..got]);
        self.read += got as u64;
        Ok(got)
    }
}

impl Entry {
    /// Its stored bytes in `input`, the archive it was read from: as they
    /// are, compressed or encrypted.
    ///
    /// # Errors
    ///
    /// [`Error::Read`], where `input` cannot be read.
    pub fn raw<'a, R: Read + Seek>(&self, input: &'a mut R) -> Result<io::Take<&'a mut R>, Error> {
        input.seek(SeekFrom::Start(self.at))?;
        Ok(input.take(self.compressed))
    }

    /// `inner`, data said to be this entry's, held to its size and its
    /// CRC-32: for a decoder of a method [`Entry::data`] does not decode.
    pub fn checked<T: Read>(&self, inner: T) -> Checked<T> {
        Checked {
            inner,
            name: self.name.clone(),
            size: self.size,
            crc32: self.crc32,
            read: 0,
            sum: !0,
        }
    }

    /// Its data from `input`, the archive it was read from: stored, or
    /// inflated by Debian's zlib, and checked.
    ///
    /// # Errors
    ///
    /// [`Error::Encrypted`] for an encrypted entry, [`Error::Method`] for
    /// another method, and [`Error::Read`] where `input` cannot be read.
    pub fn data<'a, R: Read + Seek>(
        &self,
        input: &'a mut R,
    ) -> Result<Checked<Box<dyn Read + 'a>>, Error> {
        if let Some(encryption) = self.encryption {
            return Err(Error::Encrypted {
                name: self.name.clone(),
                encryption,
            });
        }
        let inner: Box<dyn Read + 'a> = match self.method {
            Method::Stored => Box::new(self.raw(input)?),
            Method::Deflated => Box::new(Decoder::new(
                Deflate::default(),
                self.raw(input)?,
                atomos_archive_decoder::Bounds {
                    expanded_bytes: self.size,
                    memory_bytes: PRESET_MEMORY,
                },
            )),
            method => {
                return Err(Error::Method {
                    name: self.name.clone(),
                    method,
                });
            }
        };
        Ok(self.checked(inner))
    }

    /// The first `length` bytes of its data from `input`, or all of it
    /// where it is shorter, read as [`Entry::data`] reads it: what a caller
    /// judges an entry by -- a picture's header -- before it holds the
    /// entry whole. Its CRC-32 is checked only where the data is shorter
    /// than `length`, since it sums the whole data.
    ///
    /// # Errors
    ///
    /// As [`Entry::contents`], but for the budget, which a head is not
    /// charged to: it is at most `length` bytes, the caller's own figure.
    pub fn head(&self, input: &mut (impl Read + Seek), length: usize) -> Result<Vec<u8>, Error> {
        let mut head = Vec::new();
        self.data(input)?
            .take(length as u64)
            .read_to_end(&mut head)
            .map_err(|error| self.failed(error))?;
        Ok(head)
    }

    /// Its data from `input` whole, as [`Entry::data`] reads it, its size
    /// charged to `budget` before a byte of it is read, and read into a
    /// buffer of exactly that size: the data is held to the size, so what
    /// is held is what was charged.
    ///
    /// # Errors
    ///
    /// What [`Entry::data`] says; [`Error::Budget`] where its size is more
    /// than `budget` has left, and [`Error::Contents`] for data that does
    /// not decode, or not to what the directory says.
    pub fn contents(
        &self,
        input: &mut (impl Read + Seek),
        budget: &mut Budget,
    ) -> Result<Vec<u8>, Error> {
        let mut data = self.data(input)?;
        budget.charge(self.size).map_err(|spent| Error::Budget {
            name: self.name.clone(),
            spent,
        })?;
        // A size no address space of this machine holds reserves nothing,
        // and the read fails as memory does.
        let mut out = Vec::with_capacity(usize::try_from(self.size).unwrap_or(0));
        data.read_to_end(&mut out)
            .map_err(|error| self.failed(error))?;
        Ok(out)
    }

    /// Its data within `archive`, the bytes it was read from, as
    /// [`Entry::contents`] reads it -- but borrowed, without a copy, where it
    /// is stored: an archive of pictures held in memory, whose entries are
    /// stored because a picture is compressed already, is then held once,
    /// not twice. The borrowed bytes are held to the size and the CRC-32 as
    /// [`Checked`] holds them, and charge `budget` nothing: they are the
    /// caller's already. Data that is expanded is charged to it as
    /// [`Entry::contents`] charges it.
    ///
    /// # Errors
    ///
    /// What [`Entry::contents`] says; [`Error::Short`] where the stored
    /// bytes lie beyond `archive`, and [`Error::Contents`] where they are not
    /// the size or do not sum to the CRC-32 the directory names.
    pub fn bytes<'a>(
        &self,
        archive: &'a [u8],
        budget: &mut Budget,
    ) -> Result<Cow<'a, [u8]>, Error> {
        if self.method != Method::Stored || self.encryption.is_some() {
            return self
                .contents(&mut io::Cursor::new(archive), budget)
                .map(Cow::Owned);
        }
        let stored = usize::try_from(self.at)
            .ok()
            .zip(usize::try_from(self.compressed).ok())
            .and_then(|(at, length)| archive.get(at..at.checked_add(length)?))
            .ok_or(Error::Short("entry"))?;
        // Held by the one check every entry's data is held by, read through
        // and passed over: what it hands back is the bytes it was handed.
        io::copy(&mut self.checked(stored), &mut io::sink()).map_err(|error| self.failed(error))?;
        Ok(Cow::Borrowed(stored))
    }

    /// What a failure to read this entry's data is: the archive's file
    /// failing, or the data -- a check of [`Checked`]'s, or an inflation
    /// zlib refused.
    fn failed(&self, error: io::Error) -> Error {
        if !matches!(
            error.kind(),
            io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput
        ) {
            return Error::Read(error);
        }
        // The decoder is held to the size: past it, the data goes on.
        if let Some(atomos_archive_decoder::Error::Expanded { .. }) =
            atomos_archive_decoder::Error::of(&error)
        {
            return Error::Contents {
                name: self.name.clone(),
                why: "goes on past the size its directory names",
            };
        }
        match error
            .into_inner()
            .map(<dyn std::error::Error + Send + Sync>::downcast::<Error>)
        {
            Some(Ok(checked)) => *checked,
            _ => Error::Contents {
                name: self.name.clone(),
                why: "does not decode",
            },
        }
    }
}
