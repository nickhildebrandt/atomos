// SPDX-License-Identifier: Apache-2.0

//! The `ar` reader (decision 0135, amended 2026-12-25; `deb(5)`), held to
//! what is not it (§7): what dpkg-deb built read as its members, every
//! refusal of dpkg-deb and GNU `ar` refused and each further refusal of the
//! common format's own, members laid out as the format says read back as
//! themselves, and dpkg-deb's own verdict on the same bytes (the oracle).

#[expect(
    unused_imports,
    reason = "the failing streams the tar and ZIP tests share, which an archive read from memory does not need"
)]
mod common;

use atomos_archive::ar::{self, Dialect, Error, Member};
use proptest::prelude::*;

/// A member's header, as dpkg-deb writes one: the name, the time, the
/// owner, the group, the mode and the size, each from its field's first
/// byte and padded with spaces, and the two bytes that end it.
fn header(name: &str, size: usize) -> Vec<u8> {
    format!(
        "{name:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n",
        1_797_724_800, 0, 0, "100644"
    )
    .into_bytes()
}

/// `members` laid out as the format says: the magic, then each member's
/// header and contents, and a line feed after contents of an odd length.
fn laid(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut archive = b"!<arch>\n".to_vec();
    for (name, contents) in members {
        archive.extend(header(name, contents.len()));
        archive.extend_from_slice(contents);
        if contents.len() % 2 == 1 {
            archive.push(b'\n');
        }
    }
    archive
}

/// The names of `members`, as text.
fn names(members: &[Member<'_>]) -> Vec<String> {
    members
        .iter()
        .map(|member| String::from_utf8_lossy(member.name).into_owned())
        .collect()
}

/// `archive` with its header at `at` changed at `field`, its bytes from
/// the header's start, to `bytes`.
fn changed(archive: &[u8], at: usize, field: usize, bytes: &[u8]) -> Vec<u8> {
    let mut changed = archive.to_vec();
    changed[at + field..at + field + bytes.len()].copy_from_slice(bytes);
    changed
}

/// The data member of [`package`]: 27 bytes, an odd length, so that its
/// padding counts.
const DATA: &[u8] = b"the data, of an odd length.";

/// A package of three members as deb(5) lays them out.
fn package() -> Vec<u8> {
    laid(&[
        ("debian-binary", b"2.0\n"),
        ("control.tar", &[0x0c; 10]),
        ("data.tar", DATA),
    ])
}

/// Where the second member's header begins in [`package`]: after the
/// magic, `debian-binary`'s header and its four bytes.
const SECOND: usize = 8 + 60 + 4;

/// Where the third member's header begins in [`package`]: after the
/// second's header and its ten bytes.
const THIRD: usize = SECOND + 60 + 10;

/// Verifies: REQ-FORMAT-249.
/// Technique: partition, a package in each compression dpkg-deb writes.
/// Oracle: reference -- the bytes dpkg-deb 1.22 wrote
/// (`--root-owner-group`, -Zxz, -Zgzip, -Znone and -Zzstd: the fuzz
/// target `read_deb`'s seeds), and each compression's magic.
#[test]
fn what_dpkg_deb_builds_reads_as_its_three_members_whole() {
    let magic = |suffix: &str| -> &[u8] {
        match suffix {
            ".xz" => b"\xfd7zXZ\0",
            ".gz" => b"\x1f\x8b",
            ".zst" => b"\x28\xb5\x2f\xfd",
            _ => b"",
        }
    };
    for (form, suffix) in [
        ("xz", ".xz"),
        ("gzip", ".gz"),
        ("none", ""),
        ("zstd", ".zst"),
    ] {
        let path = format!(
            "{}/../../fuzz/corpus/read_deb/seed-{form}.deb",
            env!("CARGO_MANIFEST_DIR")
        );
        let deb = std::fs::read(&path)
            .unwrap_or_else(|error| panic!("{path}: {}", atomos_error::said(&error)));
        let members = ar::read(&deb, Dialect::Debian)
            .unwrap_or_else(|error| panic!("{form}: {}", atomos_error::said(&error)));
        assert_eq!(
            names(&members),
            [
                "debian-binary".to_owned(),
                format!("control.tar{suffix}"),
                format!("data.tar{suffix}")
            ],
            "{form}"
        );
        assert_eq!(members[0].contents, b"2.0\n", "{form}");
        for member in &members[1..] {
            if suffix.is_empty() {
                // An uncompressed tar: POSIX's magic at byte 257.
                assert_eq!(&member.contents[257..262], b"ustar", "{form}");
            } else {
                assert!(member.contents.starts_with(magic(suffix)), "{form}");
            }
        }
        // The members are the archive whole: each header and its padded
        // contents after the one before, to the last byte.
        let laid: usize = members
            .iter()
            .map(|member| 60 + member.contents.len() + member.contents.len() % 2)
            .sum();
        assert_eq!(8 + laid, deb.len(), "{form}");
    }
}

/// Verifies: REQ-FORMAT-249.
/// Technique: boundary -- no member, a member of no byte, of one and of
/// two, a name of all sixteen bytes and one with GNU's slash. Oracle:
/// specification, the common format as deb(5) and GNU ar's ar.h say it.
#[test]
fn members_at_the_format_s_edges_read_as_they_were_laid() {
    assert_eq!(ar::read(b"!<arch>\n", Dialect::Debian), Ok(Vec::new()));
    let archive = laid(&[
        ("empty", b""),
        ("one", b"1"),
        ("two", b"22"),
        ("sixteen-bytes-ab", b"x"),
        ("data.tar.xz/", b"abc"),
    ]);
    let members = ar::read(&archive, Dialect::Debian).expect("the archive reads");
    assert_eq!(
        names(&members),
        ["empty", "one", "two", "sixteen-bytes-ab", "data.tar.xz"]
    );
    let contents: Vec<&[u8]> = members.iter().map(|member| member.contents).collect();
    assert_eq!(contents, [&b""[..], b"1", b"22", b"x", b"abc"]);
}

/// Verifies: REQ-FORMAT-250.
/// Technique: partition, one case per refusal of dpkg-deb and GNU ar.
/// Oracle: reference -- dpkg's `lib/dpkg/ar.c` and `dpkg-deb/extract.c`,
/// and binutils' `bfd/archive.c`, each of which refuses it; their own
/// verdict on the same bytes is `dpkg_deb_refuses_what_the_reader_refuses_
/// and_reads_what_it_reads`.
#[test]
fn every_refusal_of_dpkg_deb_and_gnu_ar_is_the_reader_s_too() {
    // Not the magic: dpkg-deb's "not a Debian format archive", GNU ar's
    // "file format not recognized" -- a thin archive among them, which
    // holds no member's contents.
    for refused in [&b""[..], b"!<arch>", b"!<thin>\n", b"!<arch>\r\n"] {
        assert_eq!(
            ar::read(refused, Dialect::Debian),
            Err(Error::Magic),
            "{refused:?}"
        );
    }
    let archive = package();
    // A header that does not end with a grave accent and a line feed:
    // dpkg-deb's "bad archive header magic", GNU ar's malformed archive.
    for end in [&b"``"[..], b"`\r", b"\n`"] {
        assert_eq!(
            ar::read(&changed(&archive, SECOND, 58, end), Dialect::Debian),
            Err(Error::HeaderEnd { at: SECOND }),
            "{end:?}"
        );
    }
    // A size whose first byte after the spaces before it is no decimal
    // digit: dpkg-deb's "invalid character in size", GNU ar's sscanf that
    // reads no number.
    for size in [&b"ten       "[..], b"-1        ", b"  x       "] {
        assert_eq!(
            ar::read(&changed(&archive, SECOND, 48, size), Dialect::Debian),
            Err(Error::Number {
                at: SECOND,
                field: "size"
            }),
            "{size:?}"
        );
    }
    // Contents past the end: dpkg-deb's "unexpected end of file", GNU ar's
    // truncated member.
    for size in [&b"999       "[..], b"9999999999"] {
        assert!(
            matches!(
                ar::read(&changed(&archive, SECOND, 48, size), Dialect::Debian),
                Err(Error::PastTheEnd { at: SECOND, .. })
            ),
            "{size:?}"
        );
    }
}

/// Verifies: REQ-FORMAT-250.
/// Technique: partition, one case per refusal the format's definition
/// adds where dpkg-deb and GNU ar read on. Oracle: specification --
/// deb(5) ("only the common ar archive format is supported, with no long
/// file name extensions") and the header GNU ar's ar.h lays out; that
/// dpkg-deb reads on is the oracle test's.
#[test]
fn what_the_common_format_does_not_write_is_refused_where_others_read_on() {
    let archive = package();
    assert_eq!(archive.len(), THIRD + 60 + DATA.len() + 1);
    // A header cut short, which GNU ar takes for the archive's end; and,
    // for contrast, contents cut short, which both refuse.
    for (cut, refused) in [
        (8 + 1, Error::CutHeader { at: 8 }),
        (8 + 59, Error::CutHeader { at: 8 }),
        (THIRD + 30, Error::CutHeader { at: THIRD }),
        (
            THIRD + 60 + 5,
            Error::PastTheEnd {
                at: THIRD,
                size: 27,
            },
        ),
    ] {
        assert_eq!(
            ar::read(&archive[..cut], Dialect::Debian),
            Err(refused),
            "cut at {cut}"
        );
    }
    // A size with spaces before its digits, which both pass over; one of
    // spaces alone, which dpkg-deb reads as nought; and digits that more
    // than spaces follow, where dpkg-deb stops at the first space and GNU
    // ar at the first byte that is no digit.
    for size in [
        &b" 10       "[..],
        b"          ",
        b"10 x      ",
        b"10x       ",
        b"10\t       ",
    ] {
        assert_eq!(
            ar::read(&changed(&archive, SECOND, 48, size), Dialect::Debian),
            Err(Error::Number {
                at: SECOND,
                field: "size"
            }),
            "{size:?}"
        );
    }
    // A time, an owner, a group or a mode that is not a number of its
    // digits, which neither reads.
    for (field, at, bytes) in [
        ("modification time", 16, &b"tomorrow    "[..]),
        ("owner", 28, b"root  "),
        ("group", 34, b"      "),
        ("mode", 40, b"100648  "),
    ] {
        assert_eq!(
            ar::read(&changed(&archive, SECOND, at, bytes), Dialect::Debian),
            Err(Error::Number { at: SECOND, field }),
            "{field}"
        );
    }
    // A name empty or of a long-name extension: GNU's symbol table, its
    // table of long names and a reference into it, BSD's long name; and one
    // GNU ar ends at a space or a NUL where dpkg-deb reads on.
    for name in ["/", "//", "/42", "#1/20", "a//", "", "a b", "a\0b"] {
        let named = laid(&[(name, b"x")]);
        assert_eq!(
            ar::read(&named, Dialect::Debian),
            Err(Error::Name {
                at: 8,
                name: name.to_owned()
            }),
            "{name:?}"
        );
    }
    // Odd contents without the line feed after them, or with another byte.
    let end = archive.len() - 1;
    assert_eq!(
        ar::read(&archive[..end], Dialect::Debian),
        Err(Error::Padding { at: THIRD })
    );
    let mut padded = archive.clone();
    padded[end] = b' ';
    assert_eq!(
        ar::read(&padded, Dialect::Debian),
        Err(Error::Padding { at: THIRD })
    );
}

/// Verifies: REQ-FORMAT-250.
/// Technique: partition, one error of each kind. Oracle: specification --
/// a refusal names the byte its member's header begins at (§6).
#[test]
fn every_refusal_says_what_and_where() {
    for (error, said) in [
        (Error::Magic, "!<arch>"),
        (Error::CutHeader { at: 8 }, "byte 8"),
        (Error::HeaderEnd { at: 72 }, "byte 72"),
        (
            Error::Number {
                at: 72,
                field: "mode",
            },
            "mode",
        ),
        (
            Error::Name {
                at: 8,
                name: "//".to_owned(),
            },
            "\"//\"",
        ),
        (Error::PastTheEnd { at: 8, size: 999 }, "999 bytes"),
        (Error::Padding { at: 8 }, "odd length"),
    ] {
        assert!(
            error.to_string().contains(said),
            "{}",
            atomos_error::said(&error)
        );
    }
}

/// A member's name the common format holds: one to fifteen bytes of no
/// slash and no space at its end -- sixteen without GNU's slash.
fn name() -> impl Strategy<Value = String> {
    "[a-z0-9._+-]{1,15}"
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-FORMAT-249.
    /// Technique: property. Oracle: relation -- members laid out by the
    /// format's definition, written in this test, read back as themselves.
    #[test]
    fn members_laid_out_as_the_format_says_read_back_as_themselves(
        members in proptest::collection::vec(
            (name(), proptest::collection::vec(any::<u8>(), 0..64)),
            0..6,
        ),
    ) {
        let written: Vec<(&str, &[u8])> = members
            .iter()
            .map(|(name, contents)| (name.as_str(), contents.as_slice()))
            .collect();
        let archive = laid(&written);
        let read = ar::read(&archive, Dialect::Debian).expect("the archive reads");
        let again: Vec<(&[u8], &[u8])> = read
            .iter()
            .map(|member| (member.name, member.contents))
            .collect();
        let written: Vec<(&[u8], &[u8])> = written
            .iter()
            .map(|(name, contents)| (name.as_bytes(), *contents))
            .collect();
        prop_assert_eq!(again, written);
    }

    /// Verifies: REQ-FORMAT-250.
    /// Technique: property. Oracle: invariant -- an archive cut anywhere
    /// but between two members is refused, never read as fewer members;
    /// cut between two, it is the members before the cut.
    #[test]
    fn an_archive_cut_short_is_refused_unless_cut_between_members(
        members in proptest::collection::vec(
            (name(), proptest::collection::vec(any::<u8>(), 0..32)),
            1..4,
        ),
        cut in any::<prop::sample::Index>(),
    ) {
        let written: Vec<(&str, &[u8])> = members
            .iter()
            .map(|(name, contents)| (name.as_str(), contents.as_slice()))
            .collect();
        let archive = laid(&written);
        let cut = 8 + cut.index(archive.len() - 8);
        let boundaries: Vec<usize> = (0..written.len())
            .map(|count| laid(&written[..count]).len())
            .collect();
        match boundaries.iter().position(|boundary| *boundary == cut) {
            Some(count) => {
                prop_assert_eq!(
                    ar::read(&archive[..cut], Dialect::Debian).map(|read| read.len()),
                    Ok(count)
                );
            }
            None => {
                prop_assert!(ar::read(&archive[..cut], Dialect::Debian).is_err());
            }
        }
    }
}

/// What dpkg-deb hands over as a package's data member, or how it refused
/// it: its exit status 2, dpkg's for an error, told from a timeout's.
fn data_by_dpkg_deb(place: &std::path::Path, archive: &[u8]) -> Result<Vec<u8>, String> {
    std::fs::write(place.join("package.deb"), archive)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let output = common::oracle::answered(
        &common::oracle::DPKG_DEB,
        &["--fsys-tarfile", "package.deb"],
        place,
    );
    match output.status.code() {
        Some(0) => Ok(output.stdout),
        Some(2) => Err(String::from_utf8_lossy(&output.stderr).into_owned()),
        _ => panic!(
            "dpkg-deb ended with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ),
    }
}

/// Verifies: REQ-FORMAT-249, REQ-FORMAT-250.
/// Technique: differential, every refusal of the reader dpkg-deb reaches
/// before a package's data and a package of each form the format allows.
/// Oracle: reference -- the pinned dpkg-deb (decision 0077), whose
/// `--fsys-tarfile` reads the archive up to the data member and hands it
/// over: what it hands over is the reader's data member, what it refuses
/// the reader refuses, and where the reader is the stricter, dpkg-deb
/// reads on, as the module says.
#[test]
#[ignore = "an oracle: needs the pinned dpkg-deb, and unshare, and the mechanism stage runs it"]
fn dpkg_deb_refuses_what_the_reader_refuses_and_reads_what_it_reads() {
    let place = common::place("ar-oracle");
    let data = |archive: &[u8]| {
        ar::read(archive, Dialect::Debian).map(|members| {
            members
                .iter()
                .find(|member| member.name == b"data.tar")
                .map(|member| member.contents.to_vec())
        })
    };
    let archive = package();
    let slashed = laid(&[
        ("debian-binary/", b"2.0\n"),
        ("control.tar/", &[0x0c; 10]),
        ("_odd/", b"odd"),
        ("data.tar/", DATA),
    ]);
    // A member of no byte between the control and the data, which dpkg-deb
    // passes over by its `_`.
    let empty = laid(&[
        ("debian-binary", b"2.0\n"),
        ("control.tar", &[0x0c; 10]),
        ("_empty", b""),
        ("data.tar", DATA),
    ]);
    for read in [&archive, &slashed, &empty] {
        assert_eq!(
            data_by_dpkg_deb(place.path(), read).ok(),
            data(read).ok().flatten(),
            "{}",
            String::from_utf8_lossy(read)
        );
    }
    // Refused by both: no magic, a cut header, a header's end, a size that
    // is no number, contents past the end.
    for refused in [
        b"!<thin>\n".to_vec(),
        archive[..8 + 30].to_vec(),
        changed(&archive, SECOND, 58, b"``"),
        changed(&archive, SECOND, 48, b"ten       "),
        changed(&archive, SECOND, 48, b"999       "),
    ] {
        assert!(ar::read(&refused, Dialect::Debian).is_err());
        assert!(
            data_by_dpkg_deb(place.path(), &refused).is_err(),
            "dpkg-deb read {}",
            String::from_utf8_lossy(&refused)
        );
    }
    // Refused by the reader alone: a size padded before its digits, or
    // followed by more than spaces; the size of a member of no byte written
    // as spaces alone, which dpkg-deb reads as nought; a mode that is no
    // number; padding that is not a line feed.
    let mut padded = slashed.clone();
    let odd = slashed
        .windows(4)
        .position(|window| window == b"odd\n")
        .expect("the odd member");
    padded[odd + 3] = b' ';
    for read_on in [
        changed(&archive, SECOND, 48, b" 10       "),
        changed(&archive, SECOND, 48, b"10 x      "),
        changed(&empty, THIRD, 48, b"          "),
        changed(&archive, SECOND, 40, b"mode    "),
        padded,
    ] {
        assert!(ar::read(&read_on, Dialect::Debian).is_err());
        assert!(
            data_by_dpkg_deb(place.path(), &read_on).is_ok(),
            "dpkg-deb refused {}",
            String::from_utf8_lossy(&read_on)
        );
    }
}
