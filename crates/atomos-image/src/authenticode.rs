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
//! appended with the headers pointing at it, both on the headers the one PE
//! reader reads ([`atomos_pe`]). The signature itself, made and believed,
//! is [`crate::signed_data`]'s; the key is the build's.
//!
//! **Signed once, whole.** An image with a certificate table already is
//! refused rather than signed beside it: the UKI is made from the unsigned
//! stub and signed as one file, and a second signature added later would be
//! one somebody else's tool decided on.

use std::ops::Range;

use crate::pe::{self, CERTIFICATE_TABLE, Headers};
use crate::uki::{MAX_IMAGE_SIZE, rechecksum};

/// `WIN_CERTIFICATE`'s revision 2.0, the one there is.
const REVISION: u16 = 0x0200;

/// `WIN_CERTIFICATE_TYPE_PKCS_SIGNED_DATA`: the certificate is a PKCS #7
/// `SignedData`.
const PKCS_SIGNED_DATA: u16 = 0x0002;

/// What the certificate table and each entry in it are aligned to: "a set
/// of contiguous, quadword-aligned attribute certificate entries" (the PE
/// format's "The Attribute Certificate Table (Image Only)").
const QUADWORD: usize = 8;

atomos_error::error! {
    /// What could not be signed.
    #[derive(Debug)]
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

/// A signed image read apart, borrowed: the image as it was signed -- up to
/// its certificate table -- with the ranges the signature covers.
#[derive(Debug)]
pub struct Covered<'a> {
    image: &'a [u8],
    /// Where the optional header's checksum is.
    checksum: usize,
    /// Where the certificate table's data-directory entry is.
    entry: usize,
    ranges: Vec<Range<usize>>,
}

impl Covered<'_> {
    /// What the signature covers, in order.
    pub fn covered(&self) -> impl Iterator<Item = &[u8]> {
        self.ranges.iter().map(|range| &self.image[range.clone()])
    }

    /// The image signed again with `signature`, copied: what
    /// [`Unsigned::signed`] makes of the image as it was before it was
    /// signed.
    ///
    /// # Errors
    ///
    /// [`Error::TooLarge`] where the signed image would not fit on an EFI
    /// System Partition.
    pub fn signed(&self, signature: &[u8]) -> Result<Vec<u8>, Error> {
        Unsigned {
            image: self.image.to_vec(),
            checksum: self.checksum,
            entry: self.entry,
            ranges: self.ranges.clone(),
        }
        .signed(signature)
    }
}

/// A signed image read apart, nothing of it copied: the image as it was
/// signed, with the ranges the signature covers, and the signature -- the
/// `SignedData` its certificate table holds, as `WIN_CERTIFICATE` says how
/// long it is. The image before the table is read again as it was signed,
/// so every section lies before the table.
///
/// # Errors
///
/// [`Error::NotAnImage`] for headers that do not describe the file, or a
/// table that is not at its end, not aligned to eight bytes, begun inside
/// the headers, no `SignedData`, or anything but its one `WIN_CERTIFICATE`
/// and the zeros that pad it to eight bytes, and [`Error::Unsigned`] for an
/// image without one.
pub fn signed(image: &[u8]) -> Result<(Covered<'_>, &[u8]), Error> {
    let not = |why: &str| Error::NotAnImage(why.to_owned());
    let table = certificate_table(&read(image)?)?;
    if table.virtual_address == 0 && table.size == 0 {
        return Err(Error::Unsigned);
    }
    // The table's address is a file offset, not an address in memory; it
    // holds one `WIN_CERTIFICATE`, its length and its kind the first eight
    // bytes, padded with zeros "to the next quadword boundary", and ends
    // the file.
    let (offset, size) = (table.virtual_address as usize, table.size as usize);
    let end = || not("a certificate table that is not the file's end");
    if offset.checked_add(size) != Some(image.len()) {
        return Err(end());
    }
    let Some((before, (header, after))) = image
        .split_at_checked(offset)
        .and_then(|(before, table)| Some((before, table.split_first_chunk::<8>()?)))
    else {
        return Err(end());
    };
    if offset % QUADWORD != 0 {
        return Err(not(
            "a certificate table that is not aligned to eight bytes, as the PE format aligns it",
        ));
    }
    let [l0, l1, l2, l3, r0, r1, k0, k1] = *header;
    let length = u32::from_le_bytes([l0, l1, l2, l3]) as usize;
    let kind = u16::from_le_bytes([r0, r1]) == REVISION
        && u16::from_le_bytes([k0, k1]) == PKCS_SIGNED_DATA;
    let (signature, padding) = length
        .checked_sub(header.len())
        .filter(|_| kind)
        .and_then(|signature| after.split_at_checked(signature))
        .ok_or_else(|| not("a certificate table that holds no PKCS #7 SignedData"))?;
    if table.at + 8 > before.len() {
        return Err(not(
            "a certificate table that begins inside the image's headers",
        ));
    }
    // No byte of the table but the certificate's own: the signature covers
    // none of them, so one more would be a byte anybody could change or
    // hide data in under a signature that still holds (CVE-2013-3900). The
    // format says as much: the table's size is the sum of its entries'
    // `dwLength`s, each "rounded up to an 8-byte multiple", and an entry
    // that ends short of a quadword is "padded with zeros" up to it. One
    // entry, as the image is signed once. `length` lies within the table,
    // so its rounding cannot overflow.
    if length.next_multiple_of(QUADWORD) != size {
        return Err(not(
            "a certificate table that is more or less than its one certificate, padded to eight \
             bytes",
        ));
    }
    if padding.iter().any(|&byte| byte != 0) {
        return Err(not(
            "a certificate padded to eight bytes with other bytes than zeros",
        ));
    }
    // The image before the table read again as it was signed: its headers
    // and sections within it.
    let Layout {
        checksum,
        entry,
        ranges,
    } = layout(before, false)?;
    Ok((
        Covered {
            image: before,
            checksum,
            entry,
            ranges,
        },
        signature,
    ))
}

/// The headers of `image`, as this module says what refused them.
fn read(image: &[u8]) -> Result<Headers<'_>, Error> {
    pe::read(image).map_err(|error| Error::NotAnImage(atomos_error::said(&error)))
}

/// The certificate table's data directory of `headers`.
fn certificate_table(headers: &Headers<'_>) -> Result<pe::Directory, Error> {
    headers
        .optional_header
        .directories
        .get(CERTIFICATE_TABLE)
        .copied()
        .ok_or_else(|| {
            Error::NotAnImage("no data-directory entry for a certificate table".to_owned())
        })
}

/// Read `image` for signing.
///
/// # Errors
///
/// [`Error::NotAnImage`] for headers that do not describe the file or a
/// section whose bytes begin inside them, [`Error::Signed`] for an image
/// with a certificate table already.
pub fn unsigned(mut image: Vec<u8>) -> Result<Unsigned, Error> {
    let Layout {
        checksum,
        entry,
        ranges,
    } = layout(&image, true)?;
    // Padded: a signature covers the image as the firmware will find it,
    // which is with the table eight-byte aligned after the padding.
    image.resize(image.len().next_multiple_of(QUADWORD), 0);
    Ok(Unsigned {
        image,
        checksum,
        entry,
        ranges,
    })
}

/// Where a signature's fields are in an image, and what it covers.
struct Layout {
    /// Where the optional header's checksum is.
    checksum: usize,
    /// Where the certificate table's data-directory entry is.
    entry: usize,
    ranges: Vec<Range<usize>>,
}

/// Where a signature's fields are in `image`, and what it covers once the
/// image is padded to eight bytes: [`Error::Signed`] where `unsigned` asks
/// for an image whose certificate table's entry is empty and it is not.
fn layout(image: &[u8], unsigned: bool) -> Result<Layout, Error> {
    let not = |why: &str| Error::NotAnImage(why.to_owned());
    let (checksum, entry, headers, mut raw) = {
        let found = read(image)?;
        let table = certificate_table(&found)?;
        if unsigned && (table.virtual_address != 0 || table.size != 0) {
            return Err(Error::Signed);
        }
        let headers = found.optional_header.size_of_headers as usize;
        if headers < found.section_table_end() || headers > image.len() {
            return Err(not(
                "headers that do not hold the section table, or run past the file",
            ));
        }
        // A section's bytes come after the headers: one inside them would be
        // covered twice, its checksum among them, which signing rewrites --
        // the signature would no longer cover what it was made over.
        if let Some(index) = found.sections.iter().position(|section| {
            !section.data.is_empty() && (section.pointer_to_raw_data as usize) < headers
        }) {
            return Err(Error::NotAnImage(format!(
                "section {index}'s bytes begin inside the headers"
            )));
        }
        let raw: Vec<Range<usize>> = found
            .sections
            .iter()
            .filter(|section| !section.data.is_empty())
            .map(pe::Section::range)
            .collect();
        (
            found.optional_header.at + pe::CHECKSUM,
            table.at,
            headers,
            raw,
        )
    };

    let end = image.len().next_multiple_of(QUADWORD);
    let mut ranges = vec![0..checksum, checksum + 4..entry, entry + 8..headers];
    raw.sort_by_key(|range| range.start);
    // What follows the sections begins where headers and sections add up to,
    // as the format counts it.
    let hashed = headers + raw.iter().map(ExactSizeIterator::len).sum::<usize>();
    ranges.extend(raw);
    if hashed < end {
        ranges.push(hashed..end);
    }
    Ok(Layout {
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
    /// That length padded to a quadword: the size the data directory gives
    /// it.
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
        let padded = length.next_multiple_of(QUADWORD);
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
