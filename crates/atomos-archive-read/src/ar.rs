// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The `ar` archive, as GNU `ar` writes it: a Debian package's container
//! (`deb(5)`) and a static library (`libc_nonshared.a`) alike. The global
//! header `!<arch>\n`, then each member as a 60-byte header -- its name in
//! the first 16 bytes, its size in decimal at 48..58 -- and its contents,
//! padded to an even offset.
//!
//! Members are handed over as the archive holds them, by their names as
//! written, GNU's closing slash taken off: a static library's symbol table
//! (`/`) and table of long names (`//`) are members like any other, and a
//! member named by its place in that table (`/123`) keeps that name. Every
//! size is checked against what is left of the archive before a byte of the
//! member is read.

/// One member: its name, without the slash GNU `ar` ends one with, and its
/// contents.
pub type Member<'a> = (&'a [u8], &'a [u8]);

/// The archive's global header.
pub const MAGIC: &[u8] = b"!<arch>\n";

/// A thin archive's global header: GNU `ar`'s archive whose members are
/// files outside it, named by their paths.
pub const THIN: &[u8] = b"!<thin>\n";

/// A member's header: name, date, owner, group, mode, size and its end.
const HEADER: usize = 60;

/// How a member's header ends.
const HEADER_END: &[u8] = b"`\n";

/// Why an archive does not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It does not start as an `ar` archive does.
    #[error("not an ar archive: it does not begin with !<arch>")]
    NotAnArchive,
    /// A thin archive, whose members are not in it.
    #[error("a thin ar archive: its members are files outside it, which it only names")]
    Thin,
    /// A member's header gives no size that reads as a number.
    #[error("an ar member whose size does not read")]
    UnreadableSize,
    /// A member's header that does not end as one does.
    #[error("an ar member's header that does not end with `\\n")]
    UnendedHeader,
    /// A member's header, or its contents, past the end of the archive.
    #[error("an ar member past the end of the archive")]
    PastTheEnd,
}

/// Every member of the `ar` archive `archive`, in order.
///
/// # Errors
///
/// [`Error`]: no archive or a thin one, or a member whose header is cut,
/// does not end as one does or gives a size that does not read, or whose
/// contents reach past the archive's end.
pub fn members(archive: &[u8]) -> Result<Vec<Member<'_>>, Error> {
    if archive.starts_with(THIN) {
        return Err(Error::Thin);
    }
    let mut rest = archive.strip_prefix(MAGIC).ok_or(Error::NotAnArchive)?;
    let mut out = Vec::new();
    while !rest.is_empty() {
        let (header, after) = rest.split_at_checked(HEADER).ok_or(Error::PastTheEnd)?;
        if !header.ends_with(HEADER_END) {
            return Err(Error::UnendedHeader);
        }
        let size: usize = std::str::from_utf8(&header[48..58])
            .ok()
            .and_then(|size| size.trim_end().parse().ok())
            .ok_or(Error::UnreadableSize)?;
        let contents = after.get(..size).ok_or(Error::PastTheEnd)?;
        let name = header[..16].trim_ascii_end();
        // GNU's closing slash, but not a table's own name (`/`, `//`).
        let name = match name.strip_suffix(b"/") {
            Some(stripped) if !stripped.is_empty() && stripped != b"/" => stripped,
            _ => name,
        };
        out.push((name, contents));
        // Members start on even offsets; the last one's padding may be
        // left off.
        rest = after.get(size + (size & 1)..).unwrap_or_default();
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{Error, members};

    /// A member's header as GNU `ar` writes it, for a name and a size.
    fn header(name: &str, size: usize) -> String {
        format!(
            "{name:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n",
            0, 0, 0, 100_644
        )
    }

    /// Requirement: an `ar` archive's members are read by their names --
    /// GNU's closing slash taken off, a static library's tables kept by
    /// theirs -- each padded to an even offset, and an archive that is
    /// none, a size that does not read and a member past the end are
    /// refused. Technique: equivalence partitioning and boundary value
    /// analysis (the odd member's padding, a size one past the end).
    /// Oracle: GNU `ar`'s layout.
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
            members(&archive),
            Ok(vec![
                (&b"/"[..], &b"ab"[..]),
                (&b"//"[..], &b"cd"[..]),
                (&b"odd.o"[..], &b"o"[..]),
                (&b"debian-binary"[..], &b"2.0\n"[..]),
                (&b"data.tar.xz"[..], &b"abc"[..])
            ]),
            "the odd members padded, GNU ar's slash taken off, the tables kept"
        );
        assert_eq!(members(b"not an archive"), Err(Error::NotAnArchive));
        assert_eq!(members(b"!<thin>\n"), Err(Error::Thin));
        // Cut inside the last member's header: nothing of it is dropped
        // unsaid.
        assert_eq!(
            members(&archive[..archive.len() - 4 - 30]),
            Err(Error::PastTheEnd)
        );
        let mut unended = super::MAGIC.to_vec();
        let mut wrong = header("a.o", 1);
        wrong.replace_range(58..60, "\n\n");
        unended.extend_from_slice(wrong.as_bytes());
        unended.extend_from_slice(b"a\n");
        assert_eq!(members(&unended), Err(Error::UnendedHeader));
        let mut short = super::MAGIC.to_vec();
        short.extend_from_slice(header("data.tar.xz", 4).as_bytes());
        short.extend_from_slice(b"abc");
        assert_eq!(members(&short), Err(Error::PastTheEnd));
        let mut exact = super::MAGIC.to_vec();
        exact.extend_from_slice(header("a.o/", 3).as_bytes());
        exact.extend_from_slice(b"abc");
        assert_eq!(members(&exact), Ok(vec![(&b"a.o"[..], &b"abc"[..])]));
        let mut unreadable = super::MAGIC.to_vec();
        let mut bad = header("data.tar.xz", 3);
        bad.replace_range(48..58, "three     ");
        unreadable.extend_from_slice(bad.as_bytes());
        assert_eq!(members(&unreadable), Err(Error::UnreadableSize));
    }
}
