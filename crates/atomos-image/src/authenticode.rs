// SPDX-License-Identifier: Apache-2.0

//! Authenticode: what of a PE image a signature covers, and where the
//! signature goes (Q-137).
//!
//! Firmware under Secure Boot hashes an image the way Microsoft's Authenticode
//! format defines, and compares the hash with the one a signature in the
//! image's certificate table vouches for: the headers but their checksum and
//! the certificate table's own entry; each section's bytes, in the order they
//! lie in the file; and what follows the last section, up to the certificate
//! table -- zero-padded to a multiple of eight bytes, with the table after
//! the padding. This module is the format's half: those ranges, and the table
//! appended with the headers pointing at it. Making the signature is the
//! build's, which has the key.
//!
//! **Signed once, whole.** An image with a certificate table already is
//! refused rather than signed beside it: the UKI is made from the unsigned
//! stub and signed as one file, and a second signature added later would be
//! one somebody else's tool decided on.

use std::ops::Range;

use crate::uki::{MAX_IMAGE_SIZE, rechecksum};

/// `WIN_CERTIFICATE`'s revision 2.0, the one there is.
const REVISION: u16 = 0x0200;

/// `WIN_CERT_TYPE_PKCS_SIGNED_DATA`: the certificate is a PKCS #7
/// `SignedData`.
const PKCS_SIGNED_DATA: u16 = 0x0002;

/// The certificate table's index among the optional header's data
/// directories.
const CERTIFICATE_TABLE: usize = 4;

/// What could not be signed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Not a PE image whose headers say where everything is.
    #[error("authenticode: not an image a signature can cover: {0}")]
    NotAnImage(String),

    /// A certificate table is there already.
    #[error(
        "authenticode: the image is signed already; a UKI is made from the unsigned stub and \
         signed once, whole"
    )]
    Signed,

    /// No signature where one is looked for.
    #[error("authenticode: the image is not signed")]
    Unsigned,

    /// With its signature, the image would be past what its headers can say.
    #[error(
        "authenticode: signed, the image would be {size} bytes and the limit is \
         {MAX_IMAGE_SIZE}, what a PE image's 32-bit offsets can say"
    )]
    TooLarge {
        /// The size it would have had.
        size: u64,
    },
}

/// An image read for signing: padded as the signature will find it, with the
/// ranges a signature covers.
#[derive(Debug)]
pub struct Unsigned {
    image: Vec<u8>,
    /// Where the optional header's checksum is.
    checksum: usize,
    /// Where the certificate table's data-directory entry is.
    entry: usize,
    ranges: Vec<Range<usize>>,
}

/// A signed image read apart: the image as it was signed, with the ranges
/// the signature covers, and the signature -- the `SignedData` its
/// certificate table holds, as `WIN_CERTIFICATE` says how long it is.
///
/// # Errors
///
/// [`Error::NotAnImage`] for headers that do not describe the file, or a
/// table that is not at its end or no `SignedData`, and
/// [`Error::Unsigned`] for an image without one.
pub fn signed(image: &[u8]) -> Result<(Unsigned, Vec<u8>), Error> {
    let not = |why: &str| Error::NotAnImage(why.to_owned());
    let entry = match unsigned(image.to_vec()) {
        Ok(_) => return Err(Error::Unsigned),
        Err(Error::Signed) => certificate_entry(image),
        Err(other) => return Err(other),
    };
    // Each read where the headers [`unsigned`] read already say it is, and
    // the table's own within the file its end is held to.
    let word = |at: usize| {
        image.get(at..at + 4).map_or(0, |bytes| {
            u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize
        })
    };
    let (offset, size) = (word(entry), word(entry + 4));
    if offset.checked_add(size) != Some(image.len()) || size < 8 {
        return Err(not("a certificate table that is not the file's end"));
    }
    let length = word(offset);
    let header = image.get(offset + 4..offset + 8).unwrap_or_default();
    let mut kind = REVISION.to_le_bytes().to_vec();
    kind.extend_from_slice(&PKCS_SIGNED_DATA.to_le_bytes());
    if header != kind || length < 8 || length > size {
        return Err(not("a certificate table that holds no PKCS #7 SignedData"));
    }
    let signature = image[offset + 8..offset + length].to_vec();
    let mut before = image[..offset].to_vec();
    before[entry..entry + 8].fill(0);
    Ok((unsigned(before)?, signature))
}

/// Where the certificate table's data-directory entry of `image` is: an
/// image [`unsigned`] refused as signed has one.
fn certificate_entry(image: &[u8]) -> usize {
    let at = |from: usize, width: usize| {
        image.get(from..from + width).map_or(0, |bytes| {
            bytes
                .iter()
                .rev()
                .fold(0usize, |sum, byte| sum << 8 | usize::from(*byte))
        })
    };
    let optional = at(0x3C, 4) + 24;
    let directories = if at(optional, 2) == 0x20B {
        optional + 112
    } else {
        optional + 96
    };
    directories + CERTIFICATE_TABLE * 8
}

/// Read `image` for signing.
///
/// # Errors
///
/// [`Error::NotAnImage`] for headers that do not describe the file,
/// [`Error::Signed`] for an image with a certificate table already.
pub fn unsigned(mut image: Vec<u8>) -> Result<Unsigned, Error> {
    let not = |why: &str| Error::NotAnImage(why.to_owned());
    let u16_at = |image: &[u8], at: usize| {
        image
            .get(at..at + 2)
            .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
            .ok_or_else(|| not(&format!("cut short at byte {at}")))
    };
    let u32_at = |image: &[u8], at: usize| {
        image
            .get(at..at + 4)
            .map(|bytes| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
            .ok_or_else(|| not(&format!("cut short at byte {at}")))
    };
    if image.get(..2) != Some(b"MZ".as_slice()) {
        return Err(not("no DOS header"));
    }
    let pe = u32_at(&image, 0x3C)? as usize;
    if image.get(pe..pe + 4) != Some(b"PE\0\0".as_slice()) {
        return Err(not("no PE signature where the DOS header points"));
    }
    let coff = pe + 4;
    let sections = usize::from(u16_at(&image, coff + 2)?);
    let optional_size = usize::from(u16_at(&image, coff + 16)?);
    let optional = coff + 20;
    // Where the data directories start, and where their count is: the two
    // shapes of the optional header differ in the width of four fields
    // before them.
    let (directories, count) = match u16_at(&image, optional)? {
        0x20B => (optional + 112, optional + 108),
        0x10B => (optional + 96, optional + 92),
        magic => return Err(not(&format!("an optional header of kind {magic:#x}"))),
    };
    let entry = directories + CERTIFICATE_TABLE * 8;
    if (u32_at(&image, count)? as usize) <= CERTIFICATE_TABLE
        || entry + 8 > optional + optional_size
    {
        return Err(not("no data-directory entry for a certificate table"));
    }
    if u32_at(&image, entry)? != 0 || u32_at(&image, entry + 4)? != 0 {
        return Err(Error::Signed);
    }
    let headers = u32_at(&image, optional + 60)? as usize;
    let table = optional + optional_size;
    if headers < table + sections * 40 || headers > image.len() {
        return Err(not(
            "headers that do not hold the section table, or run past the file",
        ));
    }

    // Padded first: a signature covers the image as the firmware will find
    // it, which is with the table eight-byte aligned after the padding.
    image.resize(image.len().next_multiple_of(8), 0);

    let checksum = optional + 64;
    let mut ranges = vec![0..checksum, checksum + 4..entry, entry + 8..headers];
    let mut raw = Vec::with_capacity(sections);
    for index in 0..sections {
        let header = table + index * 40;
        let size = u32_at(&image, header + 16)? as usize;
        let start = u32_at(&image, header + 20)? as usize;
        if size == 0 {
            continue;
        }
        if start.checked_add(size).is_none_or(|end| end > image.len()) {
            return Err(not(&format!("section {index} runs past the file")));
        }
        raw.push(start..start + size);
    }
    raw.sort_by_key(|range| range.start);
    // What follows the sections begins where headers and sections add up to,
    // as the format counts it.
    let hashed = headers + raw.iter().map(ExactSizeIterator::len).sum::<usize>();
    ranges.extend(raw);
    if hashed < image.len() {
        ranges.push(hashed..image.len());
    }
    Ok(Unsigned {
        image,
        checksum,
        entry,
        ranges,
    })
}

impl Unsigned {
    /// What a signature covers, in order.
    pub fn covered(&self) -> impl Iterator<Item = &[u8]> {
        self.ranges.iter().map(|range| &self.image[range.clone()])
    }

    /// The image with `signature` -- a DER-encoded PKCS #7 `SignedData` over
    /// [`Self::covered`] -- in its certificate table.
    ///
    /// # Errors
    ///
    /// [`Error::TooLarge`] where the signed image would not fit on an EFI
    /// System Partition.
    pub fn signed(self, signature: &[u8]) -> Result<Vec<u8>, Error> {
        let Self {
            mut image,
            checksum,
            entry,
            ..
        } = self;
        let at = image.len();
        let table = Table::placed(at, signature.len())?;
        image.extend_from_slice(&table.length.to_le_bytes());
        image.extend_from_slice(&REVISION.to_le_bytes());
        image.extend_from_slice(&PKCS_SIGNED_DATA.to_le_bytes());
        image.extend_from_slice(signature);
        image.resize(at + table.padded as usize, 0);
        image[entry..entry + 4].copy_from_slice(&table.offset.to_le_bytes());
        image[entry + 4..entry + 8].copy_from_slice(&table.padded.to_le_bytes());
        rechecksum(&mut image, checksum);
        Ok(image)
    }
}

/// Where the certificate table goes, as the image's 32-bit fields say it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Table {
    /// Its offset in the file: the end of the image before it.
    offset: u32,
    /// Its `WIN_CERTIFICATE`'s length: the eight bytes of its header and the
    /// signature.
    length: u32,
    /// That length padded to a multiple of eight: the size the data
    /// directory gives it.
    padded: u32,
}

impl Table {
    /// The table after `at` bytes of image, holding a signature of
    /// `signature` bytes.
    ///
    /// # Errors
    ///
    /// [`Error::TooLarge`] where the image with it would be larger than
    /// [`MAX_IMAGE_SIZE`], or a field would not fit in 32 bits.
    fn placed(at: usize, signature: usize) -> Result<Self, Error> {
        let length = 8 + signature;
        let padded = length.next_multiple_of(8);
        let size = (at + padded) as u64;
        let (Ok(offset), Ok(length), Ok(padded)) = (
            u32::try_from(at),
            u32::try_from(length),
            u32::try_from(padded),
        ) else {
            return Err(Error::TooLarge { size });
        };
        if size > MAX_IMAGE_SIZE {
            return Err(Error::TooLarge { size });
        }
        Ok(Self {
            offset,
            length,
            padded,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, MAX_IMAGE_SIZE, Table};

    /// The PE format's certificate table (Microsoft, "PE Format", "The
    /// Attribute Certificate Table") as the oracle: the table starts where
    /// the image ends, its `dwLength` is the eight bytes of its header and
    /// the signature, and the data directory's size is that length rounded
    /// up to eight. Boundary values of the size: the last image that fits,
    /// one byte more, and an image whose own offset needs more than 32 bits.
    #[test]
    fn the_table_is_placed_after_the_image_where_32_bits_can_say_it() {
        assert_eq!(
            Table::placed(0x1000, 13).ok(),
            Some(Table {
                offset: 0x1000,
                length: 21,
                padded: 24,
            })
        );
        let limit = usize::try_from(MAX_IMAGE_SIZE).expect("a size on this machine");
        assert_eq!(
            Table::placed(limit - 16, 8).ok(),
            Some(Table {
                offset: u32::MAX - 16,
                length: 16,
                padded: 16,
            })
        );
        assert!(matches!(
            Table::placed(limit - 15, 8),
            Err(Error::TooLarge { size }) if size == MAX_IMAGE_SIZE + 1
        ));
        let beyond = limit + 1;
        assert!(matches!(
            Table::placed(beyond, 0),
            Err(Error::TooLarge { size }) if size == MAX_IMAGE_SIZE + 9
        ));
    }
}
