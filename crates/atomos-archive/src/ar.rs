// SPDX-License-Identifier: Apache-2.0

//! The common `ar` archive, as `deb(5)` has a Debian package be one and
//! dpkg-deb and GNU `ar` write it: the magic, `!<arch>` and a line feed,
//! then each member as a header of sixty bytes and its contents, and a line
//! feed after contents of an odd length, so that every header starts at an
//! even offset.
//!
//! A header is five numbers and a name, each written from its field's
//! first byte and padded with spaces, and two bytes that end it:
//!
//! | Bytes | Field | Read as |
//! | --- | --- | --- |
//! | 0 to 15 | the name | its bytes, the padding and the one slash GNU `ar` ends it with taken off |
//! | 16 to 27 | the modification time | decimal digits |
//! | 28 to 33 | the owner's id | decimal digits |
//! | 34 to 39 | the group's id | decimal digits |
//! | 40 to 47 | the mode | octal digits |
//! | 48 to 57 | the contents' size | decimal digits |
//! | 58 and 59 | the end | a grave accent and a line feed |
//!
//! **What is refused.** Everything dpkg-deb and GNU `ar` both refuse: a
//! file that does not begin with the magic, a header that does not end with
//! its two bytes, a size whose first byte after the spaces before it is no
//! decimal digit, and contents that reach past the archive's end. And
//! besides, where either reads on:
//!
//! - a header, or the line feed after odd contents, cut short by the
//!   archive's end, which GNU `ar` takes for the end;
//! - a size with spaces before its digits, which both pass over, and a
//!   size of spaces alone, which dpkg-deb reads as nought;
//! - a size whose digits more than spaces follow, where dpkg-deb stops at
//!   the first space and GNU `ar` at the first byte that is no digit;
//! - a time, an id or a mode that is not a number of its field's digits,
//!   which neither reads;
//! - a name that is empty or holds a slash once GNU's one is taken off --
//!   the symbol table `/`, GNU's table of long names `//` and a reference
//!   into it `/N`, BSD's `#1/N` -- the "long file name extensions" `deb(5)`
//!   says the format of a package has none of;
//! - a name that holds a space or a NUL before its padding, which GNU `ar`
//!   ends the name at and dpkg-deb keeps;
//! - padding other than the line feed both of them write.
//!
//! So where the two would read the same bytes as different members, this
//! reader reads none: what it hands over is what both of them read.
//!
//! **Bounds.** The archive is read from memory and nothing of it is
//! copied: a member is its name and its contents as parts of the input, and
//! there is at most one per sixty bytes. Nothing expands, so the bounds the
//! streaming readers are held to ([`crate::limits::Limits`]) have nothing
//! to hold here; the caller bounds the input it reads in.
//!
//! What the members mean is the caller's: a Debian package's layout of
//! them is atomos-debian's (decision 0273).

/// The magic an archive begins with.
const MAGIC: &[u8; 8] = b"!<arch>\n";

/// The length of a member's header.
const HEADER: usize = 60;

/// The two bytes a header ends with.
const HEADER_END: &[u8; 2] = b"`\n";

/// One member of an archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Member<'a> {
    /// Its name, without its padding and the slash GNU `ar` ends one with.
    pub name: &'a [u8],
    /// Its contents.
    pub contents: &'a [u8],
}

/// Why an archive does not read. Each refusal but the first names the byte
/// its member's header begins at.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It does not begin with the magic.
    #[error("not an ar archive: it does not begin with !<arch> and a line feed")]
    Magic,
    /// A header cut short by the archive's end.
    #[error("the ar archive ends inside the header at byte {at}")]
    CutHeader {
        /// Where the header begins.
        at: usize,
    },
    /// A header that does not end with a grave accent and a line feed.
    #[error("the ar archive's header at byte {at} does not end as a header does")]
    HeaderEnd {
        /// Where the header begins.
        at: usize,
    },
    /// A number that is not its field's digits and then spaces.
    #[error("the ar archive's header at byte {at} has a {field} that is not a number")]
    Number {
        /// Where the header begins.
        at: usize,
        /// The field: `modification time`, `owner`, `group`, `mode` or
        /// `size`.
        field: &'static str,
    },
    /// A name that is empty, or one of the long-name extensions.
    #[error(
        "the ar archive's header at byte {at} names its member {name:?}: empty, or a long-name \
         extension, which the common format has none of"
    )]
    Name {
        /// Where the header begins.
        at: usize,
        /// The name, as the header writes it without its padding.
        name: String,
    },
    /// Contents that reach past the archive's end.
    #[error(
        "the ar archive's member at byte {at} says it has {size} bytes, past the archive's end"
    )]
    PastTheEnd {
        /// Where the member's header begins.
        at: usize,
        /// The size its header says.
        size: u64,
    },
    /// Contents of an odd length not followed by a line feed.
    #[error(
        "the ar archive's member at byte {at} is of an odd length and not padded by a line feed"
    )]
    Padding {
        /// Where the member's header begins.
        at: usize,
    },
}

/// Every member of `archive`, in its order.
///
/// # Errors
///
/// [`Error`], for an archive that is not of the common format whole, to
/// its last byte.
pub fn read(archive: &[u8]) -> Result<Vec<Member<'_>>, Error> {
    let mut rest = archive.strip_prefix(MAGIC).ok_or(Error::Magic)?;
    let mut members = Vec::new();
    while !rest.is_empty() {
        let at = archive.len() - rest.len();
        let (header, after) = rest
            .split_first_chunk::<HEADER>()
            .ok_or(Error::CutHeader { at })?;
        let (fields, end) = header.split_at(HEADER - HEADER_END.len());
        if end != HEADER_END {
            return Err(Error::HeaderEnd { at });
        }
        let (name, numbers) = fields.split_at(16);
        let name = named(name).ok_or_else(|| Error::Name {
            at,
            name: String::from_utf8_lossy(unpadded(name)).into_owned(),
        })?;
        for (range, field, radix) in [
            (0..12, "modification time", 10),
            (12..18, "owner", 10),
            (18..24, "group", 10),
            (24..32, "mode", 8),
        ] {
            number(&numbers[range], radix).ok_or(Error::Number { at, field })?;
        }
        let size = number(&numbers[32..], 10).ok_or(Error::Number { at, field: "size" })?;
        let (contents, after) = usize::try_from(size)
            .ok()
            .and_then(|length| after.split_at_checked(length))
            .ok_or(Error::PastTheEnd { at, size })?;
        rest = if contents.len() % 2 == 1 {
            after.strip_prefix(b"\n").ok_or(Error::Padding { at })?
        } else {
            after
        };
        members.push(Member { name, contents });
    }
    Ok(members)
}

/// A field without the spaces that pad it.
fn unpadded(field: &[u8]) -> &[u8] {
    let length = field
        .iter()
        .rposition(|byte| *byte != b' ')
        .map_or(0, |last| last + 1);
    field.split_at(length).0
}

/// The name a header's field writes: its padding and one slash taken off,
/// none where that leaves it empty, or with a slash, a space or a NUL --
/// where GNU `ar` would end it, and dpkg-deb not.
fn named(field: &[u8]) -> Option<&[u8]> {
    let name = unpadded(field);
    let name = name.strip_suffix(b"/").unwrap_or(name);
    (!name.is_empty() && !name.iter().any(|byte| matches!(byte, b'/' | b' ' | b'\0')))
        .then_some(name)
}

/// The number a field writes in `radix`: one digit or more from its first
/// byte, then spaces alone.
fn number(field: &[u8], radix: u32) -> Option<u64> {
    let digits = unpadded(field);
    if digits.is_empty() {
        return None;
    }
    // Twelve digits at most, the longest field's: far below what a u64
    // holds, so nothing here overflows.
    digits.iter().try_fold(0_u64, |value, byte| {
        let digit = char::from(*byte).to_digit(radix)?;
        Some(value * u64::from(radix) + u64::from(digit))
    })
}

#[cfg(test)]
mod tests {
    use super::{named, number};

    /// Verifies: REQ-FORMAT-250. Technique: partition of a field's bytes.
    /// Oracle: specification -- the header's fields as GNU ar's ar.h and
    /// deb(5) write them.
    #[test]
    fn a_number_is_digits_from_its_first_byte_then_spaces() {
        assert_eq!(number(b"1234      ", 10), Some(1234));
        assert_eq!(number(b"0", 10), Some(0));
        assert_eq!(number(b"100644  ", 8), Some(0o100_644));
        for refused in [
            &b"          "[..],
            b" 12       ",
            b"12 3      ",
            b"12\t       ",
            b"1a        ",
            b"-1        ",
        ] {
            assert_eq!(number(refused, 10), None, "{refused:?}");
        }
        assert_eq!(number(b"100648  ", 8), None, "an eight is no octal digit");
    }

    /// Verifies: REQ-FORMAT-249, REQ-FORMAT-250. Technique: partition of
    /// a field's bytes. Oracle: specification -- the name field as GNU
    /// ar's ar.h and deb(5) write it.
    #[test]
    fn a_name_loses_its_padding_and_one_slash_and_no_more() {
        assert_eq!(named(b"debian-binary   "), Some(&b"debian-binary"[..]));
        assert_eq!(named(b"data.tar.xz/    "), Some(&b"data.tar.xz"[..]));
        assert_eq!(named(b"sixteen-bytes-ab"), Some(&b"sixteen-bytes-ab"[..]));
        for refused in [
            &b"/               "[..],
            b"//              ",
            b"/42             ",
            b"#1/20           ",
            b"a//             ",
            b"                ",
            // GNU ar ends a name at its first space or NUL, dpkg-deb not.
            b"a b             ",
            b" ab             ",
            b"a\0b            ",
        ] {
            assert_eq!(named(refused), None, "{refused:?}");
        }
    }
}
