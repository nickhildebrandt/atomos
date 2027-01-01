// SPDX-License-Identifier: Apache-2.0

//! A disk as what is on it: how large it is, and the few pieces of it that hold
//! anything.
//!
//! A disk this project writes -- the raw image the installer writes for a
//! virtual machine (decision 0141 as amended, Q-427), or the qcow2 `atomos
//! test` starts a machine from -- is the GUID partition table, the ESP with
//! the UKI on it, the slots, and empty partitions, and most of it is
//! nothing: an ESP of a gibibyte holds a UKI and its tables, a pool's
//! partition holds nothing at all until the machine creates its pool on it
//! at its first start. So the disk is described as its pieces, and each
//! format decides how to say that the rest is zeroes: `qcow2` does not store
//! it, and a `raw` file leaves it as a hole the filesystem does not store
//! either.

use std::io::{Seek, Write};

/// The unit the disk image formats count a disk's size and their own
/// structures in: 512 bytes, in qcow2, a raw file and a VMDK descriptor alike,
/// whatever the logical sector of the disk inside them is
/// ([`crate::sector::Size`]) -- a hypervisor is told that apart from the
/// file.
pub const SECTOR: u64 = 512;

/// A piece of the disk that has something in it.
///
/// Byte offsets rather than sectors, because what a caller has is a filesystem
/// and a table and it knows where each one goes.
#[derive(Debug, Clone, Copy)]
pub struct Extent<'a> {
    /// Where it starts on the virtual disk, in bytes.
    pub at: u64,
    /// What is there.
    pub bytes: &'a [u8],
}

/// A disk: how large it is, and what is on it.
#[derive(Debug, Clone)]
pub struct Disk<'a> {
    /// The virtual size, in units of [`SECTOR`]: the bytes a guest sees,
    /// counted as the formats count them.
    pub sectors: u64,
    /// What is on it, in order and not overlapping.
    pub extents: &'a [Extent<'a>],
}

atomos_error::error! {
    /// A disk that could not be described.
    #[derive(Debug)]
    pub enum Error {
        /// A disk of no size.
        #[error("a disk of no sectors is not a disk")]
        Empty,

        /// A disk larger than a byte count can say.
        #[error("a disk of {sectors} sectors is larger than a 64-bit byte count")]
        TooLarge {
            /// How many sectors were asked for.
            sectors: u64,
        },

        /// Something that does not fit on the disk it is on.
        #[error(
            "an extent at byte {at} is {length} bytes long, and the disk holds {bytes}. A disk \
             image that says it contains something past its own end is one a guest reads as \
             truncated"
        )]
        OutOfRange {
            /// Where it starts.
            at: u64,
            /// How long it is.
            length: usize,
            /// How large the disk is, in bytes.
            bytes: u64,
        },

        /// Two things in the same place.
        #[error(
            "the extent at byte {at} starts inside the one before it, which ends at {ends}. Two \
             extents on one byte is a disk whose contents depend on the order they were written in"
        )]
        Overlap {
            /// Where the second one starts.
            at: u64,
            /// Where the first one ends.
            ends: u64,
        },

        /// Extents given out of order, which is the same fault as an overlap and
        /// worth a different message.
        #[error(
            "the extent at byte {at} comes after one that starts at {previous}. They are written \
             in the order they are given, so the order has to be the disk's"
        )]
        OutOfOrder {
            /// Where this one starts.
            at: u64,
            /// Where the previous one did.
            previous: u64,
        },
    }
}

/// Where a disk with holes in it is written: a file, which can be sought
/// through and given its length without writing what lies between.
pub trait Sink: Write + Seek {
    /// Make the file this long; what was not written reads as zeroes.
    ///
    /// # Errors
    ///
    /// What the file said.
    fn set_len(&mut self, bytes: u64) -> Result<(), std::io::Error>;
}

impl Sink for std::fs::File {
    fn set_len(&mut self, bytes: u64) -> Result<(), std::io::Error> {
        std::fs::File::set_len(self, bytes)
    }
}

impl Sink for std::io::Cursor<Vec<u8>> {
    fn set_len(&mut self, bytes: u64) -> Result<(), std::io::Error> {
        let bytes = usize::try_from(bytes).map_err(std::io::Error::other)?;
        let disk = self.get_mut();
        if bytes <= disk.len() {
            disk.truncate(bytes);
            return Ok(());
        }
        // A disk's length, zeroed as it is allocated and what was written
        // copied in: `Vec::resize` writes each zero alone, checked one by
        // one in a build with debug assertions since Rust 1.101.
        let mut grown = vec![0; bytes];
        grown[..disk.len()].copy_from_slice(disk);
        *disk = grown;
        Ok(())
    }
}

impl<'a> Disk<'a> {
    /// How large the disk is in bytes, once it is shown to be one: extents in
    /// order, none on another, none past the end.
    ///
    /// # Errors
    ///
    /// [`Error`], naming the extent that is wrong.
    pub fn checked(&self) -> Result<u64, Error> {
        if self.sectors == 0 {
            return Err(Error::Empty);
        }
        let bytes = self.sectors.checked_mul(SECTOR).ok_or(Error::TooLarge {
            sectors: self.sectors,
        })?;
        let mut previous: Option<(u64, u64)> = None;
        for extent in self.extents {
            let length = u64::try_from(extent.bytes.len()).unwrap_or(u64::MAX);
            if extent.at.checked_add(length).is_none_or(|end| end > bytes) {
                return Err(Error::OutOfRange {
                    at: extent.at,
                    length: extent.bytes.len(),
                    bytes,
                });
            }
            if let Some((started, ends)) = previous {
                if extent.at < started {
                    return Err(Error::OutOfOrder {
                        at: extent.at,
                        previous: started,
                    });
                }
                if extent.at < ends {
                    return Err(Error::Overlap {
                        at: extent.at,
                        ends,
                    });
                }
            }
            previous = Some((extent.at, extent.at + length));
        }
        Ok(bytes)
    }

    /// Which chunks of this size hold a byte that is not zero, by index.
    #[must_use]
    pub fn chunks_with_something_in_them(&self, chunk: u64) -> Vec<u64> {
        let mut used: Vec<u64> = Vec::new();
        let last = (self.sectors * SECTOR).div_ceil(chunk);
        for extent in self.extents {
            let length = u64::try_from(extent.bytes.len()).unwrap_or(0);
            if length == 0 {
                continue;
            }
            let first = extent.at / chunk;
            let ends = (extent.at + length - 1) / chunk;
            for index in first..=ends.min(last.saturating_sub(1)) {
                if used.last() == Some(&index) {
                    continue;
                }
                // Zeroes are left out: every format here says, one way or
                // another, that what it does not store reads as zeroes. This
                // is what keeps an ESP's free space and an empty data
                // partition out of the file.
                if self.holds_anything(index * chunk, chunk) {
                    used.push(index);
                }
            }
        }
        used.sort_unstable();
        used.dedup();
        used
    }

    /// Whether this stretch of the disk holds a byte that is not zero.
    fn holds_anything(&self, start: u64, length: u64) -> bool {
        let end = start + length;
        self.extents.iter().any(|extent| {
            let size = u64::try_from(extent.bytes.len()).unwrap_or(0);
            let from = extent.at.max(start);
            let to = (extent.at + size).min(end);
            if from >= to {
                return false;
            }
            let at = usize::try_from(from - extent.at).unwrap_or(0);
            let until = usize::try_from(to - extent.at).unwrap_or(0);
            extent.bytes[at..until].iter().any(|byte| *byte != 0)
        })
    }

    /// A stretch of the disk that lies wholly inside one extent, as that
    /// extent's bytes.
    #[must_use]
    pub fn within_one(&self, start: u64, length: u64) -> Option<&'a [u8]> {
        self.extents.iter().find_map(|extent| {
            let from = usize::try_from(start.checked_sub(extent.at)?).ok()?;
            extent.bytes.get(from..from + usize::try_from(length).ok()?)
        })
    }

    /// A stretch of the disk, as bytes, into a buffer of its length.
    pub fn fill(&self, start: u64, buffer: &mut [u8]) {
        buffer.fill(0);
        let end = start + u64::try_from(buffer.len()).unwrap_or(0);
        for extent in self.extents {
            let length = u64::try_from(extent.bytes.len()).unwrap_or(0);
            let from = extent.at.max(start);
            let to = (extent.at + length).min(end);
            if from >= to {
                continue;
            }
            let at = usize::try_from(from - extent.at).unwrap_or(0);
            let until = usize::try_from(to - extent.at).unwrap_or(0);
            let into = usize::try_from(from - start).unwrap_or(0);
            let piece = &extent.bytes[at..until];
            buffer[into..into + piece.len()].copy_from_slice(piece);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write as _};

    use super::Sink;

    /// An in-memory disk made longer keeps what was written and reads as
    /// zeroes past it; made shorter, it keeps what lies before its new end
    /// (boundary: longer, as long, shorter, empty).
    #[test]
    fn an_in_memory_disk_keeps_what_was_written_whatever_its_new_length() {
        let mut disk = Cursor::new(Vec::new());
        disk.write_all(b"atomos").expect("written");
        Sink::set_len(&mut disk, 10).expect("longer");
        assert_eq!(disk.get_ref().as_slice(), b"atomos\0\0\0\0");
        Sink::set_len(&mut disk, 10).expect("as long");
        assert_eq!(disk.get_ref().as_slice(), b"atomos\0\0\0\0");
        Sink::set_len(&mut disk, 3).expect("shorter");
        assert_eq!(disk.get_ref().as_slice(), b"ato");
        Sink::set_len(&mut disk, 0).expect("empty");
        assert_eq!(disk.get_ref().as_slice(), b"");
    }
}
