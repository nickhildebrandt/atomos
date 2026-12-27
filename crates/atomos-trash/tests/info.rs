// SPDX-License-Identifier: Apache-2.0

//! A trash's information file, read and written (`src/info.rs`): the
//! specification's example, GIO's form, a key file's freedoms, every
//! refusal, and a property over generated paths and dates.

use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use atomos_desktop_entry::keyfile;
use atomos_trash::info::{Info, Malformed, PATH_MAX};
use jiff::civil::DateTime;
use proptest::prelude::*;

/// A fixture's text.
fn fixture(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/info")
        .join(name);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)))
}

/// The information file `info` writes.
fn written(info: &Info) -> String {
    info.text()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The date and time `text`, `YYYY-MM-DDThh:mm:ss`.
fn at(text: &str) -> DateTime {
    text.parse()
        .unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
}

/// Verifies: the Trash Specification 1.0's information file, its example
/// read as written, and what GIO writes.
/// Technique: equivalence partitioning -- a relative path of a top
/// directory's trash, an absolute one with escaped bytes and a blank.
/// Oracle: the specification's section "Contents of a trash directory",
/// and GIO's `escape_trash_name`.
#[test]
fn the_specification_s_example_and_gio_s_file_read() {
    let example = Info::read(&fixture("specification.trashinfo"));
    assert_eq!(
        example,
        Ok(Info {
            path: PathBuf::from("foo/bar/meow.bow-wow"),
            deleted: at("2004-08-31T22:32:08"),
        })
    );
    let gio = Info {
        path: PathBuf::from("/home/someone/My Documents/r\u{e9}sum\u{e9}.txt"),
        deleted: at("2026-12-21T06:30:00"),
    };
    assert_eq!(Info::read(&fixture("gio.trashinfo")), Ok(gio.clone()));
    assert_eq!(
        written(&gio),
        "[Trash Info]\nPath=/home/someone/My%20Documents/r%C3%A9sum%C3%A9.txt\nDeletionDate=2026-12-21T06:30:00\n"
    );
}

/// An information file is read by the key file's one reader, as GLib
/// reads it, so that what another implementation writes reads: comments,
/// blanks, blanks around a key and before a value, other keys, a key's
/// translation and other groups passed over, a key file's escapes and
/// upper-case percent escapes taken out.
///
/// Verifies: REQ-SEC-18. Technique: partition. Oracle: specification.
#[test]
fn an_information_file_is_read_as_a_key_file_is_read() {
    let text = "# a comment\n\n  [Trash Info]  \n  Path = /a%2fb%41\nOther=x\nDeletionDate=  2026-01-02T03:04:05\n[Another]\nPath=ignored\n";
    assert_eq!(
        Info::read(text),
        Ok(Info {
            path: PathBuf::from("/a/bA"),
            deleted: at("2026-01-02T03:04:05"),
        })
    );
    let escaped = "  # a comment\n\n[Trash Info]\n Path = /a\\sb\n DeletionDate=  2026-02-28T23:59:59\nOther=x\nPath[de]=/c\n[Other]\nPath=/b\n";
    assert_eq!(
        Info::read(escaped),
        Ok(Info {
            path: PathBuf::from("/a b"),
            deleted: at("2026-02-28T23:59:59"),
        })
    );
}

/// Verifies: what is no information file is refused, saying why.
/// Technique: equivalence partitioning of the refusals, and the boundary of
/// the longest file read. Oracle: the specification's format.
#[test]
fn what_is_no_information_file_is_refused_saying_why() {
    let date = "DeletionDate=2026-01-02T03:04:05\n";
    let cases: Vec<(String, Malformed)> = vec![
        (String::new(), Malformed::Header),
        ("# only a comment\n".to_owned(), Malformed::Header),
        (
            "Path=/a\n".to_owned(),
            Malformed::KeyFile(keyfile::Error::Ungrouped { line: 1 }),
        ),
        ("[Other]\nPath=/a\n".to_owned(), Malformed::Header),
        ("[Other]\n[Trash Info]\n".to_owned(), Malformed::Header),
        (
            format!("[Trash Info\nPath=/a\n{date}"),
            Malformed::KeyFile(keyfile::Error::Unreadable { line: 1 }),
        ),
        (
            format!("[Trash Info]\nPath\n{date}"),
            Malformed::KeyFile(keyfile::Error::Unreadable { line: 2 }),
        ),
        (format!("[Trash Info]\nPath=/a\\q\n{date}"), Malformed::Path),
        (
            "[Trash Info]\nPath=/a\nDeletionDate=2026-01-01\\T00:00:00\n".to_owned(),
            Malformed::Date,
        ),
        (
            format!("[Trash Info]\nPath=/a\n[Other]\n[Trash Info]\nPath=/b\n{date}"),
            Malformed::Repeated { key: "Path" },
        ),
        (
            format!("[Trash Info]\n{date}"),
            Malformed::Missing { key: "Path" },
        ),
        (
            "[Trash Info]\nPath=/a\n".to_owned(),
            Malformed::Missing {
                key: "DeletionDate",
            },
        ),
        (
            format!("[Trash Info]\nPath=/a\nPath=/b\n{date}"),
            Malformed::Repeated { key: "Path" },
        ),
        (
            format!("[Trash Info]\nPath=/a\n{date}{date}"),
            Malformed::Repeated {
                key: "DeletionDate",
            },
        ),
        (format!("[Trash Info]\nPath=\n{date}"), Malformed::Path),
        (format!("[Trash Info]\nPath=/a%0\n{date}"), Malformed::Path),
        (format!("[Trash Info]\nPath=/a%zz\n{date}"), Malformed::Path),
        (
            format!("[Trash Info]\nPath=/a%00b\n{date}"),
            Malformed::Path,
        ),
        (
            "[Trash Info]\nPath=/a\nDeletionDate=2026-01-02 03:04:05\n".to_owned(),
            Malformed::Date,
        ),
        (
            "[Trash Info]\nPath=/a\nDeletionDate=2026-13-02T03:04:05\n".to_owned(),
            Malformed::Date,
        ),
        (
            "[Trash Info]\nPath=/a\nDeletionDate=2026-01-02T03:04:5\n".to_owned(),
            Malformed::Date,
        ),
    ];
    for (text, refusal) in cases {
        assert_eq!(Info::read(&text), Err(refusal.clone()), "{text:?}");
        assert_ne!(refusal.to_string(), "");
    }
    let longest = format!("[Trash Info]\nPath=/{}\n{date}", "a".repeat(Info::LONGEST));
    assert_eq!(
        Info::read(&longest),
        Err(Malformed::TooLong {
            length: longest.len()
        })
    );
}

/// Verifies: a `Path` is a path the kernel takes, shorter than its
/// `PATH_MAX`, so that every information file read is written again
/// within [`Info::LONGEST`] and reads back (the fuzz target's round trip:
/// 8,000 unescaped `\u{e9}` read, and written three times as long).
/// Technique: boundary value analysis -- the longest path, one byte more,
/// and the round trip's case. Oracle: `path_resolution(7)`'s `PATH_MAX`.
#[test]
fn a_path_longer_than_the_kernel_takes_is_refused_and_every_path_read_is_written_back() {
    let date = "DeletionDate=2026-01-02T03:04:05\n";
    let longest = format!("/{}", "a".repeat(PATH_MAX - 2));
    let read = Info::read(&format!("[Trash Info]\nPath={longest}\n{date}"));
    let info = read.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(info.path, PathBuf::from(&longest));
    assert_eq!(Info::read(&written(&info)), Ok(info));
    let escaped = format!("/{}", "%C3%A9".repeat(PATH_MAX / 2));
    assert_eq!(
        Info::read(&format!("[Trash Info]\nPath={escaped}\n{date}")),
        Err(Malformed::PathTooLong {
            length: PATH_MAX + 1
        })
    );
    let raw = format!("/{}", "\u{e9}".repeat(8_000));
    assert_eq!(
        Info::read(&format!("[Trash Info]\nPath={raw}\n{date}")),
        Err(Malformed::PathTooLong { length: raw.len() })
    );
}

/// Verifies: an information file is written as the specification writes
/// it: "escaped in the same way as a URI". Technique: equivalence
/// partitioning -- the unreserved characters and `/` kept, every other
/// byte escaped. Oracle: RFC 3986's unreserved set.
#[test]
fn an_information_file_is_written_with_its_path_escaped_as_a_uri() {
    let info = Info {
        path: PathBuf::from("/home/a b/R\u{e9}sum\u{e9}~-_.txt%"),
        deleted: at("2026-12-21T06:30:09"),
    };
    assert_eq!(
        written(&info),
        "[Trash Info]\nPath=/home/a%20b/R%C3%A9sum%C3%A9~-_.txt%25\nDeletionDate=2026-12-21T06:30:09\n"
    );
}

/// The information file is written by the key file's one writer and
/// reads back as written: a blank and a `;`, which a key file's list would
/// split at, escaped in the path.
///
/// Verifies: REQ-SEC-19. Technique: partition. Oracle: specification.
#[test]
fn an_information_file_is_written_by_the_key_file_s_one_writer() {
    let info = Info {
        path: PathBuf::from("/home/p/a b;c"),
        deleted: at("2026-12-24T11:50:00"),
    };
    let text = written(&info);
    assert_eq!(
        text,
        "[Trash Info]\nPath=/home/p/a%20b%3Bc\nDeletionDate=2026-12-24T11:50:00\n"
    );
    let file =
        keyfile::read(&text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(file.start_group(), Some("Trash Info"));
    assert_eq!(Info::read(&text), Ok(info));
}

/// A deletion date to the second.
fn deleted() -> impl Strategy<Value = DateTime> {
    (
        1970_i16..=2999,
        1_i8..=12,
        1_i8..=28,
        0_i8..=23,
        0_i8..=59,
        0_i8..=59,
    )
        .prop_map(|(year, month, day, hour, minute, second)| {
            DateTime::new(year, month, day, hour, minute, second, 0)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: what is written reads back. Technique: property over
    /// generated paths of any byte but nought, and dates. Oracle: the
    /// round trip.
    #[test]
    fn an_information_file_reads_back_as_it_was_written(
        path in proptest::collection::vec(1_u8..=255, 1..64),
        deleted in deleted(),
    ) {
        let info = Info {
            path: PathBuf::from(std::ffi::OsStr::from_bytes(&path)),
            deleted,
        };
        prop_assert_eq!(Info::read(&written(&info)), Ok(info));
    }

    /// Verifies: no text panics the reader. Technique: property over
    /// generated texts. Oracle: an answer, never a panic.
    #[test]
    fn no_text_panics_the_reader(text in ".{0,200}") {
        let _ = Info::read(&text);
    }
}
