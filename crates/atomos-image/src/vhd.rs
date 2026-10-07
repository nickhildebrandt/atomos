// SPDX-License-Identifier: Apache-2.0

//! A fixed VHD: the raw disk and a footer of 512 bytes (Q-085).
//!
//! The format Hyper-V takes, and the only one Azure does: the disk byte for
//! byte, then a footer that says how large it is and what geometry an old BIOS
//! would see. Everything in the footer is big-endian, as the specification
//! (Microsoft's *Virtual Hard Disk Image Format Specification*, 2006) has it.
//!
//! **Nothing in it changes from one build to the next.** The specification
//! asks for the time it was made and an identifier nobody else has; the time is
//! the format's epoch, and the identifier is derived from the configuration by
//! the caller, as a partition's GUID is -- two builds of one machine are one
//! file (§13).

use std::io::SeekFrom;

use crate::sparse::{Disk, Sink};

/// How long the footer is.
pub const FOOTER: u64 = 512;

/// The largest disk the format describes: 2040 GiB, the specification's own
/// limit.
pub const LARGEST: u64 = 2040 << 30;

/// Why a disk could not be written.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The disk under the footer could not be written.
    #[error(transparent)]
    Raw(#[from] crate::raw::Error),

    /// A disk past what the format can say.
    #[error("a disk of {bytes} bytes is larger than the {LARGEST} a VHD can describe")]
    TooLarge {
        /// How large it is.
        bytes: u64,
    },

    /// The output could not be written.
    #[error("writing the disk image")]
    Io(#[from] std::io::Error),
}

/// Write the disk and its footer into an empty file; answers the file's length.
///
/// # Errors
///
/// [`Error`] for a disk that could not be described or is too large, or what
/// the file said.
pub fn write(disk: &Disk<'_>, id: [u8; 16], out: &mut (impl Sink + ?Sized)) -> Result<u64, Error> {
    let bytes = disk.checked().map_err(crate::raw::Error::from)?;
    if bytes > LARGEST {
        return Err(Error::TooLarge { bytes });
    }
    crate::raw::write(disk, out)?;
    out.seek(SeekFrom::Start(bytes))?;
    out.write_all(&footer(bytes, id))?;
    Ok(bytes + FOOTER)
}

/// The footer of a fixed disk of this many bytes.
#[must_use]
pub fn footer(bytes: u64, id: [u8; 16]) -> [u8; 512] {
    let mut footer = [0u8; 512];
    footer[0..8].copy_from_slice(b"conectix");
    // Features: the one the specification says is always set.
    footer[8..12].copy_from_slice(&2u32.to_be_bytes());
    footer[12..16].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    // No dynamic header: a fixed disk's data offset is all ones.
    footer[16..24].copy_from_slice(&u64::MAX.to_be_bytes());
    // 24..28: made at the format's epoch, 2000-01-01, so that two builds are
    // one file.
    footer[28..32].copy_from_slice(b"atom");
    footer[32..36].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    // The host it was made on: the specification knows two, and every tool
    // that writes one says Windows.
    footer[36..40].copy_from_slice(b"Wi2k");
    footer[40..48].copy_from_slice(&bytes.to_be_bytes());
    footer[48..56].copy_from_slice(&bytes.to_be_bytes());
    footer[56..60].copy_from_slice(&geometry(bytes / crate::sparse::SECTOR));
    // Fixed.
    footer[60..64].copy_from_slice(&2u32.to_be_bytes());
    footer[68..84].copy_from_slice(&id);
    let sum = footer
        .iter()
        .fold(0u32, |sum, byte| sum.wrapping_add(u32::from(*byte)));
    footer[64..68].copy_from_slice(&(!sum).to_be_bytes());
    footer
}

/// The cylinders, heads and sectors per track an old BIOS sees, as the
/// specification's appendix works them out: two bytes, one, one.
fn geometry(sectors: u64) -> [u8; 4] {
    let sectors = sectors.min(65_535 * 16 * 255);
    let (per_track, heads, cylinders_times_heads) = if sectors >= 65_535 * 16 * 63 {
        (255, 16, sectors / 255)
    } else {
        let mut per_track = 17;
        let mut cylinders_times_heads = sectors / per_track;
        let mut heads = cylinders_times_heads.div_ceil(1024).max(4);
        if cylinders_times_heads >= heads * 1024 || heads > 16 {
            per_track = 31;
            heads = 16;
            cylinders_times_heads = sectors / per_track;
        }
        if cylinders_times_heads >= heads * 1024 {
            per_track = 63;
            heads = 16;
            cylinders_times_heads = sectors / per_track;
        }
        (per_track, heads, cylinders_times_heads)
    };
    let cylinders = u16::try_from(cylinders_times_heads / heads).unwrap_or(u16::MAX);
    let [high, low] = cylinders.to_be_bytes();
    [
        high,
        low,
        u8::try_from(heads).unwrap_or(u8::MAX),
        u8::try_from(per_track).unwrap_or(u8::MAX),
    ]
}

#[cfg(test)]
mod tests {
    use super::{footer, geometry};

    #[test]
    fn the_geometry_is_the_specifications() {
        // A disk past the largest geometry says the largest.
        assert_eq!(geometry(u64::MAX >> 10), [0xff, 0xff, 16, 255]);
        // 64 MiB: 131 072 sectors, 17 to a track, 8 heads.
        assert_eq!(geometry(131_072), [0x03, 0xc3, 8, 17]);
        // 4 GiB and a bit: 63 to a track, 16 heads.
        let sectors = (4u64 << 30) / 512;
        let cylinders = u16::try_from(sectors / 63 / 16).expect("fits");
        let [high, low] = cylinders.to_be_bytes();
        assert_eq!(geometry(sectors), [high, low, 16, 63]);
    }

    #[test]
    fn the_checksum_makes_the_footer_add_up() {
        let footer = footer(64 << 20, [7; 16]);
        let mut zeroed = footer;
        zeroed[64..68].fill(0);
        let sum = zeroed
            .iter()
            .fold(0u32, |sum, byte| sum.wrapping_add(u32::from(*byte)));
        assert_eq!(footer[64..68], (!sum).to_be_bytes());
        assert_eq!(&footer[..8], b"conectix");
    }
}
