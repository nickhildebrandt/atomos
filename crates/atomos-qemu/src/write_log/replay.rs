// SPDX-License-Identifier: Apache-2.0

//! A recorded disk rebuilt to a point ([`super::Point`]): its image as it
//! was when the record began, each entry of its log up to the point
//! applied in order -- a write's data written, a discard's bytes zeroed --
//! and none after it, as xfstests' `replay-log` replays a dm-log-writes
//! log to a mark (roadmap M0.136).
//!
//! **One image, carried forward.** The replay holds how far it has come
//! and goes on from there: rebuilding the disk at each of a log's points in
//! turn applies each entry once, never the whole log again for each.
//! What judges a point reads the image as it is then -- through a copy, or
//! a machine whose writes are thrown away
//! ([`crate::machine::Written::Discarded`]) -- and never writes it.
//!
//! **A discard reads as zeros.** What a medium returns for a discarded
//! sector is its own (zeros, the old bytes, or either by turns); the
//! replay zeroes them, so that a writer whose state relied on a discarded
//! sector's old bytes is found, and so that the pools' replay holds as
//! OpenZFS #20273 notes it needs (a replay that leaves the old bytes lets a
//! pool read a block it freed as if it were still written).

use std::io;

use super::{Bytes, Log, Point, Request};

/// The most bytes moved in one read or write: a write's data is copied in
/// pieces of this, never read whole into memory.
const PIECE: usize = 1 << 20;

/// An image a disk is rebuilt in: a file, or bytes in memory, of the
/// disk's size.
pub trait Image {
    /// Its bytes: the disk's.
    ///
    /// # Errors
    ///
    /// It cannot be asked.
    fn length(&self) -> Result<u64, io::Error>;

    /// `bytes` written at `offset`, within its length.
    ///
    /// # Errors
    ///
    /// It cannot be written.
    fn write_at(&mut self, bytes: &[u8], offset: u64) -> Result<(), io::Error>;
}

impl Image for Vec<u8> {
    fn length(&self) -> Result<u64, io::Error> {
        Ok(self.len() as u64)
    }

    fn write_at(&mut self, bytes: &[u8], offset: u64) -> Result<(), io::Error> {
        let slice = usize::try_from(offset)
            .ok()
            .and_then(|start| self.get_mut(start..start.checked_add(bytes.len())?))
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        slice.copy_from_slice(bytes);
        Ok(())
    }
}

/// A file or a block device, as long as its end, where a seek finds it
/// -- a block device's metadata says it holds none.
impl Image for std::fs::File {
    fn length(&self) -> Result<u64, io::Error> {
        io::Seek::seek(&mut &*self, io::SeekFrom::End(0))
    }

    fn write_at(&mut self, bytes: &[u8], offset: u64) -> Result<(), io::Error> {
        std::os::unix::fs::FileExt::write_all_at(self, bytes, offset)
    }
}

atomos_error::error! {
    /// Why a disk could not be rebuilt.
    #[derive(Debug)]
    pub enum Error {
        /// The log's data could not be read.
        #[error("the data of entry {entry} could not be read from the log")]
        Unread {
            /// The entry, from 0.
            entry: usize,
            /// Why.
            #[source]
            cause: io::Error,
        },
        /// The image could not be asked or written.
        #[error("entry {entry} could not be applied to the image")]
        Unwritten {
            /// The entry, from 0.
            entry: usize,
            /// Why.
            #[source]
            cause: io::Error,
        },
        /// An entry ends past the disk: the log is of another disk.
        #[error("entry {entry} ends at byte {end}, past the disk's {length}")]
        Beyond {
            /// The entry, from 0.
            entry: usize,
            /// The byte it ends at.
            end: u64,
            /// The disk's bytes.
            length: u64,
        },
        /// A point before the one the replay has come to: an image is
        /// rebuilt forward alone.
        #[error("the replay has applied {applied} entries, and the point asked is at {asked}")]
        Behind {
            /// The entries applied.
            applied: usize,
            /// The point's.
            asked: usize,
        },
        /// A point past the log's end.
        #[error("the point asked is at {asked} entries, and the log holds {held}")]
        Past {
            /// The point's.
            asked: usize,
            /// The log's entries.
            held: usize,
        },
    }
}

/// A replay of `log` into an image, and how far it has come.
#[derive(Debug)]
pub struct Replay<'log> {
    /// The log replayed.
    log: &'log Log,
    /// How many of its entries are applied.
    applied: usize,
}

impl<'log> Replay<'log> {
    /// A replay of `log` from its first entry, into an image as the disk
    /// was when the record began.
    #[must_use]
    pub const fn of(log: &'log Log) -> Self {
        Self { log, applied: 0 }
    }

    /// How many entries are applied.
    #[must_use]
    pub const fn applied(&self) -> usize {
        self.applied
    }

    /// `image` brought to `point`: each entry after those applied, up to
    /// the point, applied in order, its data read from `bytes`, the log's.
    ///
    /// # Errors
    ///
    /// [`Error`]: the point is behind the replay or past the log; an
    /// entry ends past the image; the log or the image cannot be read or
    /// written -- the entries before the one named applied.
    pub fn to(
        &mut self,
        point: Point,
        bytes: &(impl Bytes + ?Sized),
        image: &mut impl Image,
    ) -> Result<(), Error> {
        let held = self.log.entries.len();
        if point.entries > held {
            return Err(Error::Past {
                asked: point.entries,
                held,
            });
        }
        if point.entries < self.applied {
            return Err(Error::Behind {
                applied: self.applied,
                asked: point.entries,
            });
        }
        let length = image.length().map_err(|cause| Error::Unwritten {
            entry: self.applied,
            cause,
        })?;
        let entries = self
            .log
            .entries
            .get(self.applied..point.entries)
            .unwrap_or_default();
        let mut piece = Vec::new();
        for (entry, applied) in entries.iter().zip(self.applied..) {
            match entry.request {
                Request::Nothing | Request::Mark(_) => {}
                Request::Write {
                    offset,
                    length: bytes_written,
                    data,
                } => {
                    within(applied, offset, bytes_written, length)?;
                    copied(
                        applied,
                        (data, offset, bytes_written),
                        bytes,
                        image,
                        &mut piece,
                    )?;
                }
                Request::Discard {
                    offset,
                    length: discarded,
                } => {
                    within(applied, offset, discarded, length)?;
                    zeroed(applied, offset, discarded, image, &mut piece)?;
                }
            }
            self.applied = applied + 1;
        }
        Ok(())
    }
}

/// Whether `bytes` at `offset`, of the entry `entry`, lie within a disk
/// of `length` bytes.
///
/// # Errors
///
/// [`Error::Beyond`] where they end past it.
fn within(entry: usize, offset: u64, bytes: u64, length: u64) -> Result<(), Error> {
    // The reader bounded the sum.
    let end = offset.saturating_add(bytes);
    if end > length {
        return Err(Error::Beyond { entry, end, length });
    }
    Ok(())
}

/// The data of the entry `entry` -- `(data, offset, length)`: `length`
/// bytes from `data` in `bytes` -- written to `image` at `offset`, a piece
/// at a time through `piece`.
///
/// # Errors
///
/// The log cannot be read or the image written.
fn copied(
    entry: usize,
    (data, offset, length): (u64, u64, u64),
    bytes: &(impl Bytes + ?Sized),
    image: &mut impl Image,
    piece: &mut Vec<u8>,
) -> Result<(), Error> {
    let mut done = 0;
    while done < length {
        let size = pieced(length - done);
        piece.resize(size, 0);
        bytes
            .read_at(piece, data + done)
            .map_err(|cause| Error::Unread { entry, cause })?;
        image
            .write_at(piece, offset + done)
            .map_err(|cause| Error::Unwritten { entry, cause })?;
        done += size as u64;
    }
    Ok(())
}

/// `length` bytes of `image` at `offset`, of the entry `entry`, zeroed a
/// piece at a time through `piece`.
///
/// # Errors
///
/// The image cannot be written.
fn zeroed(
    entry: usize,
    offset: u64,
    length: u64,
    image: &mut impl Image,
    piece: &mut Vec<u8>,
) -> Result<(), Error> {
    let mut done = 0;
    while done < length {
        let size = pieced(length - done);
        piece.clear();
        piece.resize(size, 0);
        image
            .write_at(piece, offset + done)
            .map_err(|cause| Error::Unwritten { entry, cause })?;
        done += size as u64;
    }
    Ok(())
}

/// The bytes of the next piece of `left`: a [`PIECE`] at most.
fn pieced(left: u64) -> usize {
    usize::try_from(left).map_or(PIECE, |left| left.min(PIECE))
}
