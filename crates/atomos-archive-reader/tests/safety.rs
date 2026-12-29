// SPDX-License-Identifier: GPL-3.0-or-later

//! Archives made to escape their destination, and what extraction does with
//! them: nothing is ever written outside the destination, a link already in
//! it is never followed (GNOME issue 326, CVE-2020-11736, CVE-2020-36314), a
//! name that climbs out is listed as refused and never made
//! (CVE-2019-16680), no file is given a set-user-ID bit, no device is made,
//! and a size the destination cannot hold is refused before a byte is
//! written.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use atomos_archive::tar::{self, Format, Header, Writer};
use atomos_archive::zip;
use atomos_archive_manager_model::codec::Level;
use atomos_archive_manager_model::control::{Control, Limits};
use atomos_archive_manager_model::destination::{Destination, Kind};
use atomos_archive_manager_model::entry::EntryKind;
use atomos_archive_manager_model::error::Error;
use atomos_archive_manager_model::extraction::{self, Replace, Request, Skip};
use atomos_archive_manager_model::path::Refusal;
use atomos_archive_manager_model::reading;
use atomos_archive_manager_model::time::Utc;
use atomos_archive_manager_model::writing;

use common::{Node, entry_path, opened, said, tree};

/// One member of a tar archive made by hand: its name as raw bytes.
struct Member<'a> {
    /// The name, as written.
    name: &'a [u8],
    /// What it is.
    kind: tar::Kind,
    /// Its link's target, for a link.
    link: &'a [u8],
    /// Its permission bits.
    mode: u32,
    /// Its data.
    data: &'a [u8],
}

/// A file member.
fn file<'a>(name: &'a [u8], data: &'a [u8]) -> Member<'a> {
    Member {
        name,
        kind: tar::Kind::Regular,
        link: b"",
        mode: 0o644,
        data,
    }
}

/// A tar archive of `members` at `path`.
fn tar_of(path: &Path, members: &[Member<'_>]) {
    let mut writer = Writer::new(Vec::new(), Format::Pax);
    for member in members {
        let header = Header {
            kind: member.kind,
            mode: member.mode,
            mtime: 1_700_000_000,
            link: member.link,
            ..Header::file(member.name, u64::try_from(member.data.len()).unwrap_or(0))
        };
        writer
            .put(&header, &mut &*member.data)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    let bytes = writer
        .finish()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    fs::write(path, bytes).unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// Extracts everything of the archive at `path` into `into`, keeping
/// folders.
fn extract_all(path: &Path, into: &Path) -> Result<extraction::Report, Error> {
    let archive = opened(path);
    let destination = Destination::open(into).unwrap_or_else(|error| panic!("{}", said(&error)));
    let request = Request {
        keep_structure: true,
        ..Request::default()
    };
    extraction::extract(&archive, &request, &destination, &Utc, &Control::new())
}

#[test]
fn a_name_that_climbs_out_is_refused_and_never_made() {
    let root = atomos_testkit::directory!();
    let path = root.path().join("climb.tar");
    tar_of(
        &path,
        &[
            file(b"../outside.txt", b"x"),
            file(b"a/../../outside.txt", b"x"),
            file(b"/absolute.txt", b"kept"),
            file(b"./plain.txt", b"kept"),
        ],
    );
    let archive = opened(&path);
    let refused: Vec<(String, Refusal)> = archive
        .listing
        .refused()
        .iter()
        .map(|refused| (refused.name.clone(), refused.refusal))
        .collect();
    assert_eq!(
        refused,
        [
            ("../outside.txt".to_owned(), Refusal::Parent),
            ("a/../../outside.txt".to_owned(), Refusal::Parent)
        ]
    );
    let out = root.path().join("out/inside");
    fs::create_dir_all(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    extract_all(&path, &out).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        tree(&root.path().join("out"))
            .keys()
            .cloned()
            .collect::<Vec<_>>(),
        ["inside", "inside/absolute.txt", "inside/plain.txt"]
    );
    // An archive with refused names is only read: a change would drop them.
    let deleted = writing::delete(&archive, &[3], Level::Normal, &Utc, &Control::new());
    assert!(
        matches!(deleted, Err(Error::HasRefused { count: 2 })),
        "{deleted:?}"
    );
}

#[test]
fn a_link_already_in_the_destination_is_never_followed() {
    let root = atomos_testkit::directory!();
    let outside = root.path().join("outside");
    let out = root.path().join("out");
    fs::create_dir_all(&outside).unwrap_or_else(|error| panic!("{}", said(&error)));
    fs::create_dir_all(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::os::unix::fs::symlink(&outside, out.join("docs"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let path = root.path().join("through.tar");
    tar_of(&path, &[file(b"docs/evil.txt", b"x")]);
    let result = extract_all(&path, &out);
    assert!(matches!(result, Err(Error::Write { .. })), "{result:?}");
    assert_eq!(tree(&outside), BTreeMap::new());
}

#[test]
fn a_link_the_archive_makes_is_never_written_through() {
    let root = atomos_testkit::directory!();
    let outside = root.path().join("outside");
    let out = root.path().join("out");
    fs::create_dir_all(&outside).unwrap_or_else(|error| panic!("{}", said(&error)));
    fs::create_dir_all(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let target = outside.to_string_lossy().into_owned();
    let path = root.path().join("made.tar");
    tar_of(
        &path,
        &[
            Member {
                name: b"escape",
                kind: tar::Kind::Symlink,
                link: target.as_bytes(),
                mode: 0o777,
                data: b"",
            },
            file(b"escape/evil.txt", b"x"),
        ],
    );
    let report = extract_all(&path, &out).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(report.skipped, vec![(entry_path("escape"), Skip::Folder)]);
    assert_eq!(tree(&outside), BTreeMap::new());
    assert_eq!(
        tree(&out),
        BTreeMap::from([
            ("escape".to_owned(), Node::Folder),
            ("escape/evil.txt".to_owned(), Node::File(b"x".to_vec())),
        ])
    );
}

#[test]
fn no_file_gets_a_set_user_id_bit_and_no_device_is_made() {
    let root = atomos_testkit::directory!();
    let path = root.path().join("bits.tar");
    tar_of(
        &path,
        &[
            Member {
                mode: 0o6755,
                ..file(b"tool", b"#!")
            },
            Member {
                mode: 0o000,
                ..file(b"locked", b"secret")
            },
            Member {
                name: b"null",
                kind: tar::Kind::CharacterDevice,
                link: b"",
                mode: 0o666,
                data: b"",
            },
            Member {
                name: b"pipe",
                kind: tar::Kind::Fifo,
                link: b"",
                mode: 0o666,
                data: b"",
            },
        ],
    );
    let out = root.path().join("out");
    fs::create_dir_all(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let report = extract_all(&path, &out).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        report.skipped,
        vec![
            (entry_path("null"), Skip::Special),
            (entry_path("pipe"), Skip::Special)
        ]
    );
    assert_eq!(common::mode(&out.join("tool")) & 0o7000, 0);
    assert_eq!(common::mode(&out.join("locked")) & 0o600, 0o600);
    assert_eq!(tree(&out).len(), 2);
}

#[test]
fn a_hard_link_out_of_the_archive_is_never_made() {
    let root = atomos_testkit::directory!();
    let path = root.path().join("hard.tar");
    tar_of(
        &path,
        &[Member {
            name: b"passwd",
            kind: tar::Kind::HardLink,
            link: b"../../etc/passwd",
            mode: 0o644,
            data: b"",
        }],
    );
    let archive = opened(&path);
    assert_eq!(archive.listing.entries()[0].kind, EntryKind::Special);
    let out = root.path().join("out");
    fs::create_dir_all(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let report = extract_all(&path, &out).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(report.skipped, vec![(entry_path("passwd"), Skip::Special)]);
    assert_eq!(tree(&out), BTreeMap::new());
}

#[test]
fn a_zip_name_that_climbs_out_is_refused() {
    let root = atomos_testkit::directory!();
    let path = root.path().join("climb.zip");
    let mut writer = zip::Writer::new(
        fs::File::create(&path).unwrap_or_else(|error| panic!("{}", said(&error))),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    for name in ["../evil.txt", "fine.txt"] {
        writer
            .put(&zip::Header::file(name), &mut &b"x"[..], 1)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    writer
        .finish()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let archive = opened(&path);
    assert_eq!(archive.listing.refused().len(), 1);
    assert_eq!(archive.listing.entries().len(), 1);
}

#[test]
fn a_size_the_destination_cannot_hold_is_refused_before_anything_is_written() {
    let root = atomos_testkit::directory!();
    let path = root.path().join("bomb.zip");
    fs::write(&path, declaring("huge.bin", b"tiny", 1 << 62))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let archive = opened(&path);
    assert_eq!(archive.listing.entries()[0].size, Some(1 << 62));
    let out = root.path().join("out");
    fs::create_dir_all(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let result = extract_all(&path, &out);
    assert!(
        matches!(result, Err(Error::NoSpace { needed, .. }) if needed == 1 << 62),
        "{result:?}"
    );
    assert_eq!(tree(&out), BTreeMap::new());
}

/// A ZIP archive of one entry, `name`, whose header says it expands to
/// `size` bytes, its sizes in ZIP64's fields, and which holds `data`,
/// compressed by Zstandard as it says: a bomb no writer would make.
fn declaring(name: &str, data: &[u8], size: u64) -> Vec<u8> {
    /// ZIP64's extra field: its tag, its length, then the uncompressed
    /// and the compressed size.
    fn wide(size: u64, compressed: u64) -> Vec<u8> {
        [
            &1u16.to_le_bytes()[..],
            &16u16.to_le_bytes(),
            &size.to_le_bytes(),
            &compressed.to_le_bytes(),
        ]
        .concat()
    }
    let length = |bytes: usize| u16::try_from(bytes).unwrap_or(u16::MAX).to_le_bytes();
    let compressed = u64::try_from(data.len()).unwrap_or(u64::MAX);
    let extra = wide(size, compressed);
    // Version 4.5, no flags, method 93 (Zstandard), 1980-01-01 00:00, no
    // CRC-32, both sizes in the ZIP64 field.
    let common = [
        &45u16.to_le_bytes()[..],
        &0u16.to_le_bytes(),
        &93u16.to_le_bytes(),
        &0u16.to_le_bytes(),
        &0x21u16.to_le_bytes(),
        &0u32.to_le_bytes(),
        &u32::MAX.to_le_bytes(),
        &u32::MAX.to_le_bytes(),
        &length(name.len()),
        &length(extra.len()),
    ]
    .concat();
    let local = [&b"PK\x03\x04"[..], &common, name.as_bytes(), &extra, data].concat();
    let central = [
        &b"PK\x01\x02"[..],
        // Made on Unix (3), by version 4.5.
        &[45u8, 3],
        &common,
        &0u16.to_le_bytes(),
        &0u16.to_le_bytes(),
        &0u16.to_le_bytes(),
        &(0o100_644u32 << 16).to_le_bytes(),
        &0u32.to_le_bytes(),
        name.as_bytes(),
        &extra,
    ]
    .concat();
    let offset = u32::try_from(local.len()).unwrap_or(u32::MAX);
    let end = [
        &b"PK\x05\x06"[..],
        &0u16.to_le_bytes(),
        &0u16.to_le_bytes(),
        &1u16.to_le_bytes(),
        &1u16.to_le_bytes(),
        &u32::try_from(central.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
        &offset.to_le_bytes(),
        &0u16.to_le_bytes(),
    ]
    .concat();
    [local, central, end].concat()
}

#[test]
fn an_archive_of_more_entries_than_the_limit_is_refused() {
    let root = atomos_testkit::directory!();
    let path = root.path().join("many.tar");
    tar_of(&path, &[file(b"a", b""), file(b"b", b""), file(b"c", b"")]);
    let limits = Limits {
        entries: 2,
        ..Limits::default()
    };
    let result = reading::open(&common::reader(), &path, &limits, &Control::new());
    assert!(
        matches!(result, Err(Error::TooManyEntries { limit: 2 })),
        "{result:?}"
    );
}

/// What is handed to another program is held to a regular file through no
/// link: a member that is a link to a file outside the archive -- a secret
/// key, say -- is found as the link, never as the file it names; a link on
/// the way to a name is no way at all.
#[test]
fn a_member_is_found_as_what_it_is_through_no_link() {
    let root = atomos_testkit::directory!();
    let secret = root.path().join("id_ed25519");
    fs::write(&secret, b"secret").unwrap_or_else(|error| panic!("{}", said(&error)));
    let out = root.path().join("out");
    fs::create_dir_all(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let target = secret.to_string_lossy().into_owned();
    let path = root.path().join("members.tar");
    tar_of(
        &path,
        &[
            file(b"docs/notes.txt", b"notes"),
            Member {
                name: b"notes.pdf",
                kind: tar::Kind::Symlink,
                link: target.as_bytes(),
                mode: 0o777,
                data: b"",
            },
            Member {
                name: b"docs-link",
                kind: tar::Kind::Symlink,
                link: b"docs",
                mode: 0o777,
                data: b"",
            },
        ],
    );
    extract_all(&path, &out).unwrap_or_else(|error| panic!("{}", said(&error)));
    atomos_syscall::fs::mknodat(
        atomos_syscall::fs::CWD,
        out.join("pipe"),
        atomos_syscall::fs::FileType::Fifo,
        atomos_syscall::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap_or_else(|error| panic!("{}", said(&std::io::Error::from(error))));
    let destination = Destination::open(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let kind = |name: &str| destination.kind(&entry_path(name));
    assert_eq!(kind("docs/notes.txt").ok(), Some(Kind::File));
    assert_eq!(kind("docs").ok(), Some(Kind::Folder));
    assert_eq!(kind("notes.pdf").ok(), Some(Kind::Link));
    assert_eq!(kind("pipe").ok(), Some(Kind::Special));
    assert_eq!(
        kind("missing.txt").map_err(|error| error.kind()),
        Err(std::io::ErrorKind::NotFound)
    );
    // The file a link's folder holds is not reached through the link.
    assert!(kind("docs-link/notes.txt").is_err());
}

/// A link that replaces a file already in the destination, as every one
/// is replaced when asked: the file goes, the link is made, and what it
/// names is never written.
#[test]
fn a_link_replaces_a_file_and_is_never_written_through() {
    let root = atomos_testkit::directory!();
    let secret = root.path().join("id_ed25519");
    fs::write(&secret, b"secret").unwrap_or_else(|error| panic!("{}", said(&error)));
    let out = root.path().join("out");
    fs::create_dir_all(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    fs::write(out.join("notes.pdf"), b"old").unwrap_or_else(|error| panic!("{}", said(&error)));
    let target = secret.to_string_lossy().into_owned();
    let path = root.path().join("replacing.tar");
    tar_of(
        &path,
        &[Member {
            name: b"notes.pdf",
            kind: tar::Kind::Symlink,
            link: target.as_bytes(),
            mode: 0o777,
            data: b"",
        }],
    );
    let archive = opened(&path);
    let destination = Destination::open(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let request = Request {
        keep_structure: true,
        replace: Replace::All,
        ..Request::default()
    };
    extraction::extract(&archive, &request, &destination, &Utc, &Control::new())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        destination.kind(&entry_path("notes.pdf")).ok(),
        Some(Kind::Link)
    );
    assert_eq!(fs::read(&secret).ok(), Some(b"secret".to_vec()));
}
