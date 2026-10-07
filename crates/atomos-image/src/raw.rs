// SPDX-License-Identifier: Apache-2.0

//! A disk as itself, byte for byte: what every hypervisor imports and what a
//! machine boots once it is written onto a stick or a disk (Q-085).
//!
//! Written **sparse**: each piece that holds anything where it goes, and the
//! file given the disk's length, so that the rest is a hole the filesystem does
//! not store and reads as zeroes. A disk of five gibibytes is then a file of a
//! few hundred megabytes on the disk it was built on, and five gibibytes to
//! anybody who reads it.

use std::io::SeekFrom;

use crate::sparse::{Disk, Sink};

/// Why a disk could not be written.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A disk that could not be described.
    #[error(transparent)]
    Disk(#[from] crate::sparse::Error),

    /// The output could not be written.
    #[error("writing the disk image")]
    Io(#[from] std::io::Error),
}

/// Write the disk into an empty file; answers how large it is.
///
/// # Errors
///
/// [`Error`] for a disk that could not be described, or what the file said.
pub fn write(disk: &Disk<'_>, out: &mut (impl Sink + ?Sized)) -> Result<u64, Error> {
    let bytes = disk.checked()?;
    for extent in disk.extents {
        out.seek(SeekFrom::Start(extent.at))?;
        out.write_all(extent.bytes)?;
    }
    out.set_len(bytes)?;
    Ok(bytes)
}
