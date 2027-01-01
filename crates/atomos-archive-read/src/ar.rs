// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The `ar` archive, read in one of its two dialects ([`Dialect`]), each
//! caller naming the one it reads: the common format `deb(5)` has a Debian
//! package be, as dpkg-deb and GNU `ar` write it, and a static library as
//! GNU `ar` writes one. Both are the magic, `!<arch>` and a line feed, then
//! each member as a header of sixty bytes and its contents, and a line feed
//! after contents of an odd length, so that every header starts at an even
//! offset.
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
//! **What the Debian dialect refuses.** Everything dpkg-deb and GNU `ar`
//! both refuse: a file that does not begin with the magic, a header that
//! does not end with its two bytes, a size whose first byte after the
//! spaces before it is no decimal digit, and contents that reach past the
//! archive's end. And besides, where either reads on:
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
//! **What the static-library dialect reads besides.** A static library is
//! read as the linker's binutils read one (`bfd/archive.c`), for the leak
//! check of what the toolchain built: GNU's tables are members, kept by
//! their names -- the symbol table `/` (`/SYM64` where its offsets take 64
//! bits), the table of long names `//`, and a member named by its place
//! in that table, `/` and the place's decimal digits (`/123`), which keeps
//! that name; the time, the ids and the mode may be spaces alone, as GNU
//! `ar` writes them in the table of long names' header; and the last
//! member's line feed may be left off, as binutils reads the archive's end
//! there. A thin archive, `!<thin>` and a line feed, whose members are
//! files outside it that it only names, is refused as one. Every other
//! rule is the Debian dialect's.
//!
//! **Bounds.** The archive is read from memory and nothing of it is
//! copied: a member is its name and its contents as parts of the input, and
//! there is at most one per sixty bytes. Nothing expands, so the bounds the
//! streaming readers are held to ([`crate::limits::Limits`]) have nothing
//! to hold here; the caller bounds the input it reads in.
//!
//! What the members mean is the caller's: a Debian package's layout of
//! them is atomos-debian's (decision 0273), a static library's objects the
//! engine's leak check's.

/// The magic an archive begins with.
pub const MAGIC: &[u8; 8] = b"!<arch>\n";

/// The magic a thin archive begins with: GNU `ar`'s archive whose members
/// are files outside it, named by their paths.
pub const THIN: &[u8; 8] = b"!<thin>\n";

/// The length of a member's header.
const HEADER: usize = 60;

/// The two bytes a header ends with.
const HEADER_END: &[u8; 2] = b"`\n";

/// Which `ar` an archive is read as: what it may name a member, and how
/// strictly its header's other fields and its end are read. A caller names
/// it; there is no default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    /// A Debian package's container: `deb(5)`'s common format, read as
    /// dpkg-deb and GNU `ar` both read it, no long-name extension among it.
    Debian,
    /// A static library as GNU `ar` writes it, read as binutils read it:
    /// its symbol table, its table of long names and the members named by
    /// a place in it kept by those names.
    StaticLibrary,
}

/// One member of an archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Member<'a> {
    /// Its name, without its padding and the slash GNU `ar` ends one with:
    /// in a static library, a table's own name (`/`, `//`, `/SYM64`) and a
    /// place in the table of long names (`/123`) as the header writes them.
    pub name: &'a [u8],
    /// Its contents.
    pub contents: &'a [u8],
}

atomos_error::error! {
    /// Why an archive does not read. Each refusal but the first two names the
    /// byte its member's header begins at.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// It does not begin with the magic.
        #[error("not an ar archive: it does not begin with !<arch> and a line feed")]
        Magic,
        /// A thin archive, whose members are not in it, read as a static
        /// library.
        #[error("a thin ar archive: its members are files outside it, which it only names")]
        Thin,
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
        /// A name that is empty, or one its dialect does not hold: in a Debian
        /// package any long-name extension, in a static library one other than
        /// GNU's.
        #[error(
            "the ar archive's header at byte {at} names its member {name:?}: empty, or a long-name \
             extension its dialect has none of"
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
}

/// Every member of `archive`, read in `dialect`, in its order.
///
/// # Errors
///
/// [`Error`], for an archive that is not of its dialect whole, to its last
/// byte.
pub fn read(archive: &[u8], dialect: Dialect) -> Result<Vec<Member<'_>>, Error> {
    if dialect == Dialect::StaticLibrary && archive.starts_with(THIN) {
        return Err(Error::Thin);
    }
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
        let name = named(name, dialect).ok_or_else(|| Error::Name {
            at,
            name: String::from_utf8_lossy(unpadded(name)).into_owned(),
        })?;
        for (range, field, radix) in [
            (0..12, "modification time", 10),
            (12..18, "owner", 10),
            (18..24, "group", 10),
            (24..32, "mode", 8),
        ] {
            let written = &numbers[range];
            // GNU `ar` leaves them spaces in a static library's table of
            // long names.
            let blank = dialect == Dialect::StaticLibrary && unpadded(written).is_empty();
            if !blank {
                number(written, radix).ok_or(Error::Number { at, field })?;
            }
        }
        let size = number(&numbers[32..], 10).ok_or(Error::Number { at, field: "size" })?;
        let (contents, after) = usize::try_from(size)
            .ok()
            .and_then(|length| after.split_at_checked(length))
            .ok_or(Error::PastTheEnd { at, size })?;
        rest = if contents.len() % 2 == 0 {
            after
        } else if let Some(padded) = after.strip_prefix(b"\n") {
            padded
        } else if dialect == Dialect::StaticLibrary && after.is_empty() {
            // The last member's line feed left off, which binutils reads
            // as the archive's end.
            after
        } else {
            return Err(Error::Padding { at });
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

/// The name a header's field writes in `dialect`: its padding and one
/// slash taken off, none where that leaves it empty, or with a slash, a
/// space or a NUL -- where GNU `ar` would end it, and dpkg-deb not -- but
/// for a static library's own names of GNU's tables and places in its
/// table of long names, which keep theirs.
fn named(field: &[u8], dialect: Dialect) -> Option<&[u8]> {
    let written = unpadded(field);
    if dialect == Dialect::StaticLibrary && is_gnu_table_or_place(written) {
        return Some(
            written
                .strip_suffix(b"/")
                .filter(|name| name.len() > 1)
                .unwrap_or(written),
        );
    }
    let name = written.strip_suffix(b"/").unwrap_or(written);
    (!name.is_empty() && !name.iter().any(|byte| matches!(byte, b'/' | b' ' | b'\0')))
        .then_some(name)
}

/// Whether a name, without its padding, is one of GNU `ar`'s own: the
/// symbol table `/`, its 64-bit form `/SYM64/`, the table of long names
/// `//`, or a place in that table, `/` and decimal digits.
fn is_gnu_table_or_place(name: &[u8]) -> bool {
    matches!(name, b"/" | b"//" | b"/SYM64/")
        || name
            .strip_prefix(b"/")
            .is_some_and(|place| !place.is_empty() && place.iter().all(u8::is_ascii_digit))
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
    use super::{Dialect, Error, Member, named, number, read};

    /// A member's header as GNU `ar` writes it in a static library, for a
    /// name and a size.
    fn header(name: &str, size: usize) -> String {
        format!(
            "{name:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n",
            0, 0, 0, 100_644
        )
    }

    /// A member, for the expected lists.
    fn member<'a>(name: &'a [u8], contents: &'a [u8]) -> Member<'a> {
        Member { name, contents }
    }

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

    /// Verifies: REQ-FORMAT-249, REQ-FORMAT-250, REQ-FORMAT-254.
    /// Technique: partition of a field's bytes, in each dialect. Oracle:
    /// specification -- the name field as GNU ar's ar.h and deb(5) write
    /// it, and binutils' `bfd/archive.c` for GNU's own names.
    #[test]
    fn a_name_loses_its_padding_and_one_slash_and_no_more() {
        for dialect in [Dialect::Debian, Dialect::StaticLibrary] {
            assert_eq!(
                named(b"debian-binary   ", dialect),
                Some(&b"debian-binary"[..])
            );
            assert_eq!(
                named(b"data.tar.xz/    ", dialect),
                Some(&b"data.tar.xz"[..])
            );
            assert_eq!(
                named(b"sixteen-bytes-ab", dialect),
                Some(&b"sixteen-bytes-ab"[..])
            );
            for refused in [
                &b"#1/20           "[..],
                b"a//             ",
                b"/a              ",
                b"/12a            ",
                b"                ",
                // GNU ar ends a name at its first space or NUL, dpkg-deb not.
                b"a b             ",
                b" ab             ",
                b"a\0b            ",
            ] {
                assert_eq!(named(refused, dialect), None, "{dialect:?} {refused:?}");
            }
        }
        // GNU's own names: a package's format has none of them, a static
        // library keeps each as it is written.
        for (written, kept) in [
            (&b"/               "[..], &b"/"[..]),
            (b"//              ", b"//"),
            (b"/SYM64/         ", b"/SYM64"),
            (b"/42             ", b"/42"),
        ] {
            assert_eq!(named(written, Dialect::Debian), None, "{written:?}");
            assert_eq!(
                named(written, Dialect::StaticLibrary),
                Some(kept),
                "{written:?}"
            );
        }
    }

    /// Requirement: a static library's members are read by their names --
    /// GNU's closing slash taken off, its tables kept by theirs -- each
    /// padded to an even offset, and an archive that is none, a size that
    /// does not read and a member past the end are refused (REQ-FORMAT-254).
    /// Technique: equivalence partitioning and boundary value analysis (the
    /// odd member's padding, a size one past the end). Oracle: GNU `ar`'s
    /// layout.
    #[test]
    fn each_member_is_read_by_its_name_and_nothing_past_the_end() {
        let mut archive = super::MAGIC.to_vec();
        archive.extend_from_slice(header("/", 2).as_bytes());
        archive.extend_from_slice(b"ab");
        archive.extend_from_slice(header("//", 2).as_bytes());
        archive.extend_from_slice(b"cd");
        archive.extend_from_slice(header("odd.o/", 1).as_bytes());
        archive.extend_from_slice(b"o\n");
        archive.extend_from_slice(header("debian-binary", 4).as_bytes());
        archive.extend_from_slice(b"2.0\n");
        archive.extend_from_slice(header("data.tar.xz/", 3).as_bytes());
        archive.extend_from_slice(b"abc\n");
        assert_eq!(
            read(&archive, Dialect::StaticLibrary),
            Ok(vec![
                member(b"/", b"ab"),
                member(b"//", b"cd"),
                member(b"odd.o", b"o"),
                member(b"debian-binary", b"2.0\n"),
                member(b"data.tar.xz", b"abc")
            ]),
            "the odd members padded, GNU ar's slash taken off, the tables kept"
        );
        assert_eq!(
            read(b"not an archive", Dialect::StaticLibrary),
            Err(Error::Magic)
        );
        assert_eq!(read(b"!<thin>\n", Dialect::StaticLibrary), Err(Error::Thin));
        // Cut inside the last member's header: nothing of it is dropped
        // unsaid.
        let last = archive.len() - 4 - 60;
        assert_eq!(
            read(&archive[..archive.len() - 4 - 30], Dialect::StaticLibrary),
            Err(Error::CutHeader { at: last })
        );
        let mut unended = super::MAGIC.to_vec();
        let mut wrong = header("a.o", 1);
        wrong.replace_range(58..60, "\n\n");
        unended.extend_from_slice(wrong.as_bytes());
        unended.extend_from_slice(b"a\n");
        assert_eq!(
            read(&unended, Dialect::StaticLibrary),
            Err(Error::HeaderEnd { at: 8 })
        );
        let mut short = super::MAGIC.to_vec();
        short.extend_from_slice(header("data.tar.xz", 4).as_bytes());
        short.extend_from_slice(b"abc");
        assert_eq!(
            read(&short, Dialect::StaticLibrary),
            Err(Error::PastTheEnd { at: 8, size: 4 })
        );
        // The last member's line feed left off, as binutils reads the end.
        let mut exact = super::MAGIC.to_vec();
        exact.extend_from_slice(header("a.o/", 3).as_bytes());
        exact.extend_from_slice(b"abc");
        assert_eq!(
            read(&exact, Dialect::StaticLibrary),
            Ok(vec![member(b"a.o", b"abc")])
        );
        let mut unreadable = super::MAGIC.to_vec();
        let mut bad = header("data.tar.xz", 3);
        bad.replace_range(48..58, "three     ");
        unreadable.extend_from_slice(bad.as_bytes());
        assert_eq!(
            read(&unreadable, Dialect::StaticLibrary),
            Err(Error::Number {
                at: 8,
                field: "size"
            })
        );
    }

    /// Verifies: REQ-FORMAT-250, REQ-FORMAT-254. Technique: breakers, one
    /// for each dialect at each rule the two do not share. Oracle:
    /// reference -- the headers of the static libraries Debian ships, as
    /// GNU `ar` writes them (`/usr/lib/x86_64-linux-gnu/libc_nonshared.a`:
    /// the symbol table `/` with its numbers nought, the table of long
    /// names `//` with its time, ids and mode spaces, the members `/0` and
    /// on), and deb(5) for the package.
    #[test]
    fn each_dialect_reads_what_the_other_refuses_where_they_differ() {
        // A static library as GNU ar lays one out: the symbol table, the
        // table of long names -- its time, ids and mode left spaces -- and
        // a member named by its place in that table.
        let mut library = super::MAGIC.to_vec();
        library.extend_from_slice(header("/", 4).as_bytes());
        library.extend_from_slice(b"\0\0\0\0");
        let long_names = format!("{:<48}{:<10}`\n", "//", 22);
        library.extend_from_slice(long_names.as_bytes());
        library.extend_from_slice(b"a-very-long-name.o/\n\n\n");
        library.extend_from_slice(header("/0", 1).as_bytes());
        library.extend_from_slice(b"o\n");
        assert_eq!(
            read(&library, Dialect::StaticLibrary),
            Ok(vec![
                member(b"/", b"\0\0\0\0"),
                member(b"//", b"a-very-long-name.o/\n\n\n"),
                member(b"/0", b"o"),
            ])
        );
        // The Debian dialect's breaker: the same bytes are no package.
        assert_eq!(
            read(&library, Dialect::Debian),
            Err(Error::Name {
                at: 8,
                name: "/".to_owned()
            })
        );
        // And with the tables gone, the long names' blank numbers.
        let mut blank = super::MAGIC.to_vec();
        blank.extend_from_slice(format!("{:<48}{:<10}`\n", "a.o/", 2).as_bytes());
        blank.extend_from_slice(b"ab");
        assert_eq!(
            read(&blank, Dialect::Debian),
            Err(Error::Number {
                at: 8,
                field: "modification time"
            })
        );
        assert_eq!(
            read(&blank, Dialect::StaticLibrary),
            Ok(vec![member(b"a.o", b"ab")])
        );
        // The last member's line feed left off, and a thin archive.
        let mut unpadded = super::MAGIC.to_vec();
        unpadded.extend_from_slice(header("a.o/", 1).as_bytes());
        unpadded.extend_from_slice(b"a");
        assert_eq!(
            read(&unpadded, Dialect::Debian),
            Err(Error::Padding { at: 8 })
        );
        assert_eq!(
            read(&unpadded, Dialect::StaticLibrary),
            Ok(vec![member(b"a.o", b"a")])
        );
        assert_eq!(read(b"!<thin>\n", Dialect::Debian), Err(Error::Magic));
        // The static library's breakers: what is not GNU's is refused
        // there too -- a name with a slash that is no table's, a size of
        // spaces, padding other than a line feed before the next member.
        let mut slashed = super::MAGIC.to_vec();
        slashed.extend_from_slice(header("/sym", 2).as_bytes());
        slashed.extend_from_slice(b"ab");
        assert_eq!(
            read(&slashed, Dialect::StaticLibrary),
            Err(Error::Name {
                at: 8,
                name: "/sym".to_owned()
            })
        );
        let mut sizeless = super::MAGIC.to_vec();
        sizeless.extend_from_slice(format!("{:<58}`\n", "a.o/").as_bytes());
        assert_eq!(
            read(&sizeless, Dialect::StaticLibrary),
            Err(Error::Number {
                at: 8,
                field: "size"
            })
        );
        let mut padded_wrong = super::MAGIC.to_vec();
        padded_wrong.extend_from_slice(header("a.o/", 1).as_bytes());
        padded_wrong.extend_from_slice(b"a ");
        padded_wrong.extend_from_slice(header("b.o/", 2).as_bytes());
        padded_wrong.extend_from_slice(b"bb");
        assert_eq!(
            read(&padded_wrong, Dialect::StaticLibrary),
            Err(Error::Padding { at: 8 })
        );
    }
}
