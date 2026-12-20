// SPDX-License-Identifier: GPL-3.0-or-later

//! What the engine says where the file system or the archive fails it: a
//! destination it may not write into or look into, an archive whose data is
//! damaged or encrypted, files to add that changed or went away, a new
//! archive it may not write -- each said as what it is, nothing left
//! half-written behind.

#[expect(
    dead_code,
    reason = "the helpers of the other test targets, which this one does not need"
)]
mod common;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use atomos_archive_manager_model::codec::Level;
use atomos_archive_manager_model::control::{Control, Limits};
use atomos_archive_manager_model::destination::Destination;
use atomos_archive_manager_model::entry::EntryKind;
use atomos_archive_manager_model::error::Error;
use atomos_archive_manager_model::extraction::{self, Replace, Request, Skip};
use atomos_archive_manager_model::format::{Compression, Container, Format};
use atomos_archive_manager_model::path::EntryPath;
use atomos_archive_manager_model::reading;
use atomos_archive_manager_model::sources::{self, AdditionKind};
use atomos_archive_manager_model::time::{Civil, Modified, Utc};
use atomos_archive_manager_model::writing;

use common::{Node, created, entry_path, lay_out, opened, said, scratch, tree};

/// A ZIP archive.
const ZIP: Format = Format {
    container: Container::Zip,
    compression: Compression::None,
};

/// A plain tar archive.
const TAR: Format = Format {
    container: Container::Tar,
    compression: Compression::None,
};

/// Sets the permission bits of `path`.
fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// An archive of `format` at `root/<name>` holding `nodes`, laid out under
/// `root/in` and added from its top.
fn archive_of(root: &Path, name: &str, format: Format, nodes: &[(&str, &str)]) -> PathBuf {
    let source = root.join(format!("in-{name}"));
    lay_out(&source, nodes);
    let mut tops: Vec<PathBuf> = fs::read_dir(&source)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .map(|child| child.map(|child| child.path()))
        .collect::<Result<_, _>>()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    tops.sort();
    let path = root.join(name);
    created(&path, format, &tops);
    path
}

/// Extraction of everything, keeping folders.
fn everything() -> Request {
    Request {
        keep_structure: true,
        ..Request::default()
    }
}

/// Extracts the archive at `path` into `into` as `request` says.
fn extract(path: &Path, into: &Path, request: &Request) -> Result<extraction::Report, Error> {
    let destination = Destination::open(into).unwrap_or_else(|error| panic!("{}", said(&error)));
    extraction::extract(&opened(path), request, &destination, &Utc, &Control::new())
}

#[test]
fn a_destination_that_cannot_be_opened_is_said() {
    let root = scratch();
    let result = Destination::open(&root.path().join("missing"));
    assert!(matches!(result, Err(Error::Open { .. })), "{result:?}");
}

#[test]
fn a_folder_one_may_not_write_into_fails_every_kind_of_entry() {
    let root = scratch();
    let out = root.path().join("out");
    fs::create_dir_all(out.join("ro")).unwrap_or_else(|error| panic!("{}", said(&error)));
    chmod(&out.join("ro"), 0o555);
    let cases = [
        (
            "file.zip",
            ZIP,
            vec![("ro/", ""), ("ro/sub/", ""), ("ro/sub/a.txt", "a")],
        ),
        (
            "deep.tar",
            TAR,
            vec![("ro/", ""), ("ro/sub/", ""), ("ro/sub/a.txt", "a")],
        ),
        (
            "link.tar",
            TAR,
            vec![("ro/", ""), ("ro/link", "-> elsewhere")],
        ),
    ];
    for (name, format, nodes) in &cases {
        let path = archive_of(root.path(), name, *format, nodes);
        let mut request = everything();
        // Only the file: no folder entry made first.
        if *name == "file.zip" {
            let archive = opened(&path);
            request.positions = archive.listing.contents(&[entry_path("ro/sub/a.txt")]);
        }
        let result = extract(&path, &out, &request);
        assert!(
            matches!(result, Err(Error::Write { .. })),
            "{name}: {result:?}"
        );
    }
    let hard = root.path().join("hard.tar");
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(1);
    header.set_cksum();
    builder
        .append_data(&mut header, "data", &b"x"[..])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let mut link = tar::Header::new_gnu();
    link.set_entry_type(tar::EntryType::Link);
    link.set_size(0);
    builder
        .append_link(&mut link, "ro/again", "data")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    fs::write(
        &hard,
        builder
            .into_inner()
            .unwrap_or_else(|error| panic!("{}", said(&error))),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let result = extract(&hard, &out, &everything());
    assert!(matches!(result, Err(Error::Write { .. })), "{result:?}");
    chmod(&out.join("ro"), 0o755);
}

#[test]
fn a_folder_one_may_not_look_into_is_said_before_and_during_extraction() {
    let root = scratch();
    let path = archive_of(root.path(), "a.zip", ZIP, &[("locked/a.txt", "a")]);
    for mode in [0o000, 0o444] {
        let out = root.path().join(format!("out-{mode:o}"));
        fs::create_dir_all(out.join("locked")).unwrap_or_else(|error| panic!("{}", said(&error)));
        chmod(&out.join("locked"), mode);
        let destination =
            Destination::open(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
        let archive = opened(&path);
        let looked = extraction::conflicts(&archive, &everything(), &destination, &Utc);
        assert!(
            matches!(looked, Err(Error::Open { .. })),
            "{mode:o}: {looked:?}"
        );
        let request = Request {
            positions: archive.listing.contents(&[entry_path("locked/a.txt")]),
            ..everything()
        };
        let result = extraction::extract(&archive, &request, &destination, &Utc, &Control::new());
        assert!(
            matches!(result, Err(Error::Open { .. })),
            "{mode:o}: {result:?}"
        );
        chmod(&out.join("locked"), 0o755);
    }
}

#[test]
fn a_link_on_the_way_hides_what_lies_behind_it_from_the_conflicts() {
    let root = scratch();
    let path = archive_of(root.path(), "a.zip", ZIP, &[("docs/a.txt", "a")]);
    let out = root.path().join("out");
    fs::create_dir_all(root.path().join("elsewhere"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    fs::write(root.path().join("elsewhere/a.txt"), "theirs")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    fs::create_dir_all(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::os::unix::fs::symlink(root.path().join("elsewhere"), out.join("docs"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let destination = Destination::open(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let conflicts = extraction::conflicts(&opened(&path), &everything(), &destination, &Utc)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(conflicts, Vec::new());
}

#[test]
fn the_destination_s_own_calls_refuse_what_they_must() {
    let root = scratch();
    lay_out(
        root.path(),
        &[("folder/", ""), ("data", "x"), ("pointer", "-> data")],
    );
    let destination =
        Destination::open(root.path()).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(
        destination
            .file(&entry_path("folder"), 0o644, true)
            .is_err()
    );
    let linked = destination.hard_link(&entry_path("again"), &entry_path("pointer"), false);
    assert_eq!(
        linked.map_err(|error| error.kind()),
        Err(std::io::ErrorKind::InvalidInput)
    );
    destination
        .hard_link(&entry_path("data"), &entry_path("data"), true)
        .err()
        .unwrap_or_else(|| panic!("a file linked to itself after its removal"));
    assert!(destination.available().is_some());
}

/// A ZIP archive of one stored file, `a.txt`, its bytes as written.
fn stored_zip(path: &Path, data: &[u8]) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(
        fs::File::create(path).unwrap_or_else(|error| panic!("{}", said(&error))),
    );
    writer
        .start_file(
            "a.txt",
            zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    std::io::Write::write_all(&mut writer, data).unwrap_or_else(|error| panic!("{}", said(&error)));
    writer
        .finish()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    fs::read(path).unwrap_or_else(|error| panic!("{}", said(&error)))
}

#[test]
fn damaged_data_is_said_and_its_half_written_file_removed() {
    let root = scratch();
    let path = root.path().join("damaged.zip");
    let mut bytes = stored_zip(&path, &vec![b'x'; 100_000]);
    let at = bytes
        .windows(8)
        .position(|window| window == [b'x'; 8])
        .unwrap_or_else(|| panic!("no data"));
    bytes[at + 50_000] = b'y';
    fs::write(&path, &bytes).unwrap_or_else(|error| panic!("{}", said(&error)));
    let out = root.path().join("out");
    fs::create_dir_all(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let result = extract(&path, &out, &everything());
    assert!(matches!(result, Err(Error::Damaged { .. })), "{result:?}");
    assert_eq!(tree(&out), BTreeMap::new());
    let tested = reading::test(&opened(&path), &Control::new());
    assert!(matches!(tested, Err(Error::Damaged { .. })), "{tested:?}");
}

#[test]
fn an_encrypted_entry_is_listed_skipped_and_copied_as_it_is_stored() {
    let root = scratch();
    let path = root.path().join("locked.zip");
    let mut bytes = stored_zip(&path, b"secret");
    // The general purpose flag's bit 0, in the local header and the
    // central directory: the entry says it is encrypted.
    bytes[6] |= 1;
    let central = bytes
        .windows(4)
        .position(|window| window == b"PK\x01\x02")
        .unwrap_or_else(|| panic!("no central directory"));
    bytes[central + 8] |= 1;
    fs::write(&path, &bytes).unwrap_or_else(|error| panic!("{}", said(&error)));
    let archive = opened(&path);
    assert!(archive.listing.entries()[0].encrypted);
    let out = root.path().join("out");
    fs::create_dir_all(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let report =
        extract(&path, &out, &everything()).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(report.skipped, vec![(entry_path("a.txt"), Skip::Encrypted)]);
    let tested = reading::test(&archive, &Control::new());
    assert!(matches!(tested, Err(Error::Encrypted { .. })), "{tested:?}");
    writing::rename(
        &archive,
        &entry_path("a.txt"),
        "b.txt",
        Level::Normal,
        &Utc,
        &Control::new(),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let renamed = opened(&path);
    assert_eq!(renamed.listing.entries()[0].path, entry_path("b.txt"));
    assert!(renamed.listing.entries()[0].encrypted);
}

#[test]
fn a_zip_name_said_to_be_utf8_that_is_not_is_read_as_cp437() {
    let root = scratch();
    let path = root.path().join("names.zip");
    let mut bytes = stored_zip(&path, b"x");
    for (index, signature) in [(0, b"PK\x03\x04"), (1, b"PK\x01\x02")] {
        let at = bytes
            .windows(4)
            .position(|window| window == signature)
            .unwrap_or_else(|| panic!("no header"));
        let (flags, name) = if index == 0 {
            (at + 6, at + 30)
        } else {
            (at + 8, at + 46)
        };
        bytes[flags + 1] |= 0x08;
        bytes[name] = 0xff;
    }
    fs::write(&path, &bytes).unwrap_or_else(|error| panic!("{}", said(&error)));
    let archive = opened(&path);
    assert_eq!(archive.listing.entries()[0].path.to_string(), "\u{a0}.txt");
}

#[test]
fn damaged_and_unnamed_compressed_files_are_said() {
    let root = scratch();
    let garbage = root.path().join("broken.gz");
    fs::write(
        &garbage,
        b"\x1f\x8b\x08\x00garbage that inflates to nothing",
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let result = reading::open(&garbage, &Limits::default(), &Control::new());
    assert!(matches!(result, Err(Error::Damaged { .. })), "{result:?}");
    let source = root.path().join("x");
    fs::write(&source, b"x").unwrap_or_else(|error| panic!("{}", said(&error)));
    let dotted = root.path().join("..gz");
    created(
        &dotted,
        Format {
            container: Container::Single,
            compression: Compression::Gzip,
        },
        &[source],
    );
    let result = reading::open(&dotted, &Limits::default(), &Control::new());
    assert!(
        matches!(result, Err(Error::Unsupported { .. })),
        "{result:?}"
    );
}

#[test]
fn unusual_tar_members_are_listed_as_what_they_are() {
    let root = scratch();
    let path = root.path().join("odd.tar");
    let mut builder = tar::Builder::new(Vec::new());
    let mut global = tar::Header::new_ustar();
    global.set_entry_type(tar::EntryType::XGlobalHeader);
    global.set_size(0);
    global.set_cksum();
    builder
        .append_data(&mut global, "pax_global_header", &b""[..])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let mut empty_link = tar::Header::new_gnu();
    empty_link.set_entry_type(tar::EntryType::Symlink);
    empty_link.set_size(0);
    empty_link.set_cksum();
    builder
        .append_data(&mut empty_link, "nowhere", &b""[..])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let mut timeless = tar::Header::new_gnu();
    timeless.set_size(1);
    timeless.set_mtime(u64::MAX);
    timeless.set_cksum();
    builder
        .append_data(&mut timeless, "timeless", &b"t"[..])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    for _ in 0..2 {
        let mut twice = tar::Header::new_gnu();
        twice.set_size(5);
        twice.set_cksum();
        builder
            .append_data(&mut twice, "twice", &b"again"[..])
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    fs::write(
        &path,
        builder
            .into_inner()
            .unwrap_or_else(|error| panic!("{}", said(&error))),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let archive = opened(&path);
    let kinds: Vec<(String, EntryKind)> = archive
        .listing
        .entries()
        .iter()
        .map(|entry| (entry.path.to_string(), entry.kind.clone()))
        .collect();
    assert_eq!(
        kinds,
        [
            ("nowhere".to_owned(), EntryKind::Special),
            ("timeless".to_owned(), EntryKind::File),
            ("twice".to_owned(), EntryKind::File),
            ("twice".to_owned(), EntryKind::File),
        ]
    );
    assert_eq!(archive.listing.entries()[1].modified, None);
    let out = root.path().join("out");
    fs::create_dir_all(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let report =
        extract(&path, &out, &everything()).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(report.made, 3);
    assert_eq!(
        tree(&out).get("twice"),
        Some(&Node::File(b"again".to_vec()))
    );
    // Extracted again, nothing replaced: every file is there.
    let again =
        extract(&path, &out, &everything()).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        again
            .skipped
            .iter()
            .filter(|(_, skip)| *skip == Skip::Exists)
            .count(),
        3
    );
}

#[test]
fn a_link_whose_name_is_taken_is_skipped_or_replaced() {
    let root = scratch();
    let path = archive_of(
        root.path(),
        "links.tar",
        TAR,
        &[("data", "x"), ("pointer", "-> data")],
    );
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(1);
    header.set_cksum();
    builder
        .append_data(&mut header, "data", &b"x"[..])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let mut link = tar::Header::new_gnu();
    link.set_entry_type(tar::EntryType::Link);
    link.set_size(0);
    builder
        .append_link(&mut link, "again", "data")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let hard = root.path().join("hard.tar");
    fs::write(
        &hard,
        builder
            .into_inner()
            .unwrap_or_else(|error| panic!("{}", said(&error))),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let out = root.path().join("out");
    lay_out(&out, &[("pointer", "mine")]);
    let kept =
        extract(&path, &out, &everything()).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(kept.skipped, vec![(entry_path("pointer"), Skip::Exists)]);
    // The file a hard link names not made here: the link is not made.
    let kept =
        extract(&hard, &out, &everything()).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(
        kept.skipped
            .contains(&(entry_path("again"), Skip::LinkTarget))
    );
    let out = root.path().join("hard");
    lay_out(&out, &[("again", "mine")]);
    let kept = extract(
        &hard,
        &out,
        &Request {
            replace: Replace::Nothing,
            ..everything()
        },
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(kept.skipped, vec![(entry_path("again"), Skip::Exists)]);
    let replaced = extract(
        &hard,
        &out,
        &Request {
            replace: Replace::All,
            ..everything()
        },
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(replaced.skipped, Vec::new());
    assert_eq!(tree(&out).get("again"), Some(&Node::File(b"x".to_vec())));
}

#[test]
fn an_entry_outside_the_folder_one_is_in_keeps_its_whole_name() {
    let root = scratch();
    let path = archive_of(
        root.path(),
        "a.tar",
        TAR,
        &[("docs/a.txt", "a"), ("top.txt", "t")],
    );
    let out = root.path().join("out");
    fs::create_dir_all(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let request = Request {
        base: entry_path("docs"),
        ..everything()
    };
    extract(&path, &out, &request).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        tree(&out).keys().cloned().collect::<Vec<_>>(),
        ["a.txt", "docs", "top.txt"]
    );
}

#[test]
fn a_zip_archive_of_more_entries_than_the_limit_is_refused() {
    let root = scratch();
    let path = archive_of(root.path(), "two.zip", ZIP, &[("a", "a"), ("b", "b")]);
    let limits = Limits {
        entries: 1,
        ..Limits::default()
    };
    let result = reading::open(&path, &limits, &Control::new());
    assert!(
        matches!(result, Err(Error::TooManyEntries { limit: 1 })),
        "{result:?}"
    );
}

#[test]
fn a_zip_link_without_a_target_or_with_a_damaged_one_is_said() {
    let root = scratch();
    let path = root.path().join("links.zip");
    let mut writer = zip::ZipWriter::new(
        fs::File::create(&path).unwrap_or_else(|error| panic!("{}", said(&error))),
    );
    let options =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    writer
        .add_symlink("empty", "", options)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    writer
        .add_symlink("pointer", "xxxxxxxxxxxxxxxx", options)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    writer
        .finish()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let archive = opened(&path);
    assert_eq!(archive.listing.entries()[0].kind, EntryKind::Special);
    assert_eq!(
        archive.listing.entries()[1].kind,
        EntryKind::SymbolicLink(b"xxxxxxxxxxxxxxxx".to_vec())
    );
    let mut bytes = fs::read(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
    let at = bytes
        .windows(16)
        .position(|window| window == [b'x'; 16])
        .unwrap_or_else(|| panic!("no target"));
    bytes[at] = b'y';
    fs::write(&path, &bytes).unwrap_or_else(|error| panic!("{}", said(&error)));
    let result = reading::open(&path, &Limits::default(), &Control::new());
    assert!(matches!(result, Err(Error::Damaged { .. })), "{result:?}");
}

#[test]
fn files_to_add_that_cannot_be_named_or_read_are_said() {
    let root = scratch();
    lay_out(
        root.path(),
        &[
            ("folder/a/b/c.txt", "c"),
            ("folder/d.txt", "d"),
            ("loop/", ""),
            ("data", "x"),
        ],
    );
    std::os::unix::fs::symlink(root.path().join("loop"), root.path().join("loop/again"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    atomos_syscall::fs::mknodat(
        atomos_syscall::fs::CWD,
        root.path().join("folder/pipe"),
        atomos_syscall::fs::FileType::Fifo,
        atomos_syscall::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let gathered = |paths: &[PathBuf], limits: &Limits| {
        sources::gathered(paths, &EntryPath::root(), limits, &Control::new())
    };
    let folder = vec![root.path().join("folder")];
    let found =
        gathered(&folder, &Limits::default()).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(
        found
            .iter()
            .all(|addition| !addition.path.to_string().ends_with("pipe"))
    );
    // A link to the folder it lies in is stored as the link it is, never
    // walked into.
    let looped = gathered(&[root.path().join("loop")], &Limits::default())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        looped
            .iter()
            .map(|addition| (addition.path.to_string(), addition.kind.clone()))
            .collect::<Vec<_>>(),
        [
            ("loop".to_owned(), AdditionKind::Folder),
            (
                "loop/again".to_owned(),
                AdditionKind::Link(root.path().join("loop").as_os_str().as_bytes().to_vec())
            ),
        ]
    );
    for (paths, limits, expected) in [
        (vec![PathBuf::from("/")], Limits::default(), "InvalidName"),
        (
            folder.clone(),
            Limits {
                entries: 2,
                ..Limits::default()
            },
            "TooManyEntries",
        ),
        (
            folder.clone(),
            Limits {
                depth: 2,
                ..Limits::default()
            },
            "InvalidName",
        ),
        (vec![root.path().join("gone")], Limits::default(), "Source"),
    ] {
        let result = gathered(&paths, &limits);
        match (expected, &result) {
            ("InvalidName", Err(Error::InvalidName { .. }))
            | ("TooManyEntries", Err(Error::TooManyEntries { .. }))
            | ("Source", Err(Error::Source { .. })) => {}
            _ => panic!("{paths:?}: {result:?}"),
        }
    }
    let control = Control::new();
    control.cancel();
    let stopped = sources::gathered(&folder, &EntryPath::root(), &Limits::default(), &control);
    assert!(matches!(stopped, Err(Error::Cancelled)), "{stopped:?}");
}

#[test]
fn a_file_that_changed_or_went_after_it_was_chosen_is_said() {
    let root = scratch();
    lay_out(root.path(), &[("data", "x"), ("gone", "y")]);
    let additions = sources::gathered(
        &[root.path().join("data"), root.path().join("gone")],
        &EntryPath::root(),
        &Limits::default(),
        &Control::new(),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    fs::write(root.path().join("data"), "longer now")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    fs::remove_file(root.path().join("gone")).unwrap_or_else(|error| panic!("{}", said(&error)));
    for (one, format) in [(&additions[..1], TAR), (&additions[1..], ZIP)] {
        let result = writing::create(
            &root.path().join("new"),
            format,
            Level::Normal,
            one,
            &Utc,
            &Control::new(),
        );
        assert!(matches!(result, Err(Error::Source { .. })), "{result:?}");
    }
    let single = Format {
        container: Container::Single,
        compression: Compression::Xz,
    };
    let result = writing::create(
        &root.path().join("new.xz"),
        single,
        Level::Normal,
        &additions[..1],
        &Utc,
        &Control::new(),
    );
    assert!(matches!(result, Err(Error::Source { .. })), "{result:?}");
}

#[test]
fn a_new_archive_where_none_may_be_written_is_said() {
    let root = scratch();
    lay_out(root.path(), &[("data", "x"), ("ro/", ""), ("taken/", "")]);
    chmod(&root.path().join("ro"), 0o555);
    let additions = sources::gathered(
        &[root.path().join("data")],
        &EntryPath::root(),
        &Limits::default(),
        &Control::new(),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    for target in [root.path().join("ro/new.tar"), root.path().join("taken")] {
        let result = writing::create(
            &target,
            TAR,
            Level::Normal,
            &additions,
            &Utc,
            &Control::new(),
        );
        assert!(
            matches!(result, Err(Error::Write { .. })),
            "{}: {result:?}",
            target.display()
        );
    }
    chmod(&root.path().join("ro"), 0o755);
}

#[test]
fn two_files_of_one_name_cannot_both_be_in_a_zip_archive() {
    let root = scratch();
    lay_out(
        root.path(),
        &[
            ("one/same.txt", "1"),
            ("two/same.txt", "2"),
            ("one/dir/", ""),
            ("two/dir/", ""),
            ("one/link", "-> x"),
            ("two/link", "-> y"),
        ],
    );
    for name in ["same.txt", "dir", "link"] {
        let additions = sources::gathered(
            &[
                root.path().join("one").join(name),
                root.path().join("two").join(name),
            ],
            &EntryPath::root(),
            &Limits::default(),
            &Control::new(),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
        let result = writing::create(
            &root.path().join("x.zip"),
            ZIP,
            Level::Normal,
            &additions,
            &Utc,
            &Control::new(),
        );
        assert!(
            matches!(result, Err(Error::Write { .. })),
            "{name}: {result:?}"
        );
    }
}

#[test]
fn an_archive_gone_before_a_change_is_said() {
    let root = scratch();
    let path = archive_of(root.path(), "a.tar", TAR, &[("a", "a")]);
    let archive = opened(&path);
    fs::remove_file(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
    let additions = sources::gathered(
        &[root.path().join("in-a.tar/a")],
        &EntryPath::root(),
        &Limits::default(),
        &Control::new(),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let result = writing::add(&archive, &additions, Level::Normal, &Utc, &Control::new());
    assert!(matches!(result, Err(Error::Open { .. })), "{result:?}");
}

#[test]
fn hard_links_and_special_members_survive_or_leave_a_rewrite_as_they_must() {
    let root = scratch();
    let path = root.path().join("links.tar");
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(1);
    header.set_cksum();
    builder
        .append_data(&mut header, "data", &b"x"[..])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    for name in ["again", "more"] {
        let mut link = tar::Header::new_gnu();
        link.set_entry_type(tar::EntryType::Link);
        link.set_size(0);
        builder
            .append_link(&mut link, name, "data")
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    let mut fifo = tar::Header::new_gnu();
    fifo.set_entry_type(tar::EntryType::Fifo);
    fifo.set_size(0);
    fifo.set_cksum();
    builder
        .append_data(&mut fifo, "pipe", &b""[..])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    fs::write(
        &path,
        builder
            .into_inner()
            .unwrap_or_else(|error| panic!("{}", said(&error))),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let archive = opened(&path);
    writing::delete(&archive, &[2], Level::Normal, &Utc, &Control::new())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let kinds: Vec<EntryKind> = opened(&path)
        .listing
        .entries()
        .iter()
        .map(|entry| entry.kind.clone())
        .collect();
    assert_eq!(
        kinds,
        [EntryKind::File, EntryKind::HardLink(entry_path("data"))]
    );
    // The file the link names deleted: the link goes with it.
    writing::delete(&opened(&path), &[0], Level::Normal, &Utc, &Control::new())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(opened(&path).listing.entries(), &[]);
}

/// A tar archive at `path` of the file `data` and the hard links `again`
/// and `more` to it.
fn linked(path: &Path) {
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(3);
    header.set_mode(0o644);
    header.set_cksum();
    builder
        .append_data(&mut header, "data", &b"old"[..])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    for name in ["again", "more"] {
        let mut link = tar::Header::new_gnu();
        link.set_entry_type(tar::EntryType::Link);
        link.set_size(0);
        builder
            .append_link(&mut link, name, "data")
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    fs::write(
        path,
        builder
            .into_inner()
            .unwrap_or_else(|error| panic!("{}", said(&error))),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// A file added over the one hard links name keeps the links, to the new
/// file, rather than dropping them without a word.
#[test]
fn hard_links_to_a_file_replaced_link_the_new_file() {
    let root = scratch();
    let path = root.path().join("links.tar");
    linked(&path);
    lay_out(root.path(), &[("in/data", "new")]);
    let additions = sources::gathered(
        &[root.path().join("in/data")],
        &EntryPath::root(),
        &Limits::default(),
        &Control::new(),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    writing::add(
        &opened(&path),
        &additions,
        Level::Normal,
        &Utc,
        &Control::new(),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let kinds: Vec<(String, EntryKind)> = opened(&path)
        .listing
        .entries()
        .iter()
        .map(|entry| (entry.path.to_string(), entry.kind.clone()))
        .collect();
    assert_eq!(
        kinds,
        [
            ("data".to_owned(), EntryKind::File),
            ("again".to_owned(), EntryKind::HardLink(entry_path("data"))),
            ("more".to_owned(), EntryKind::HardLink(entry_path("data"))),
        ]
    );
    let out = root.path().join("out");
    fs::create_dir(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    extract(&path, &out, &everything()).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        tree(&out),
        BTreeMap::from(
            ["again", "data", "more"].map(|name| (name.to_owned(), Node::File(b"new".to_vec())))
        )
    );
}

/// Two hard links chosen without their file: the first gets the file's
/// data, the second links it.
#[test]
fn hard_links_chosen_without_their_file_share_one_copy() {
    let root = scratch();
    let path = root.path().join("links.tar");
    linked(&path);
    let out = root.path().join("out");
    fs::create_dir(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let report = extract(
        &path,
        &out,
        &Request {
            positions: vec![1, 2],
            ..everything()
        },
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!((report.made, report.skipped), (2, Vec::new()));
    let inode = |name: &str| {
        std::os::unix::fs::MetadataExt::ino(
            &fs::metadata(out.join(name)).unwrap_or_else(|error| panic!("{}", said(&error))),
        )
    };
    assert_eq!(inode("again"), inode("more"));
    assert_eq!(
        tree(&out),
        BTreeMap::from(
            ["again", "more"].map(|name| (name.to_owned(), Node::File(b"old".to_vec())))
        )
    );
}

/// A hard link to a file the archive holds again after it -- appended, as
/// `tar -r` does -- links the file as it is last written, and is never
/// lost between a copy and a link.
#[test]
fn a_hard_link_to_a_file_appended_again_links_its_last() {
    let root = scratch();
    let path = root.path().join("appended.tar");
    let mut builder = tar::Builder::new(Vec::new());
    let file = |builder: &mut tar::Builder<Vec<u8>>, data: &[u8]| {
        let mut header = tar::Header::new_gnu();
        header.set_size(u64::try_from(data.len()).unwrap_or(0));
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, "data", data)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    };
    file(&mut builder, b"old");
    let mut link = tar::Header::new_gnu();
    link.set_entry_type(tar::EntryType::Link);
    link.set_size(0);
    builder
        .append_link(&mut link, "again", "data")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    file(&mut builder, b"new");
    fs::write(
        &path,
        builder
            .into_inner()
            .unwrap_or_else(|error| panic!("{}", said(&error))),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let out = root.path().join("out");
    fs::create_dir(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let report =
        extract(&path, &out, &everything()).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(report.skipped, Vec::new());
    assert_eq!(
        tree(&out),
        BTreeMap::from(
            ["again", "data"].map(|name| (name.to_owned(), Node::File(b"new".to_vec())))
        )
    );
}

#[test]
fn a_time_before_a_zip_archive_s_era_becomes_its_first_day() {
    let root = scratch();
    lay_out(root.path(), &[("old.txt", "o")]);
    let long_ago = std::time::UNIX_EPOCH - std::time::Duration::from_hours(24 * 3650);
    fs::File::options()
        .write(true)
        .open(root.path().join("old.txt"))
        .and_then(|file| file.set_modified(long_ago))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let path = root.path().join("old.zip");
    created(&path, ZIP, &[root.path().join("old.txt")]);
    fs::File::options()
        .write(true)
        .open(&path)
        .and_then(|file| file.set_modified(long_ago))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let archive = opened(&path);
    // The archive's own file, before 1970, has no time said.
    assert_eq!(archive.modified, None);
    // Neither the DOS time nor the extended timestamp holds a time before
    // 1970: the entry gets the first day DOS knows, as Info-ZIP gives it.
    let first = Civil {
        year: 1980,
        month: 1,
        day: 1,
        hour: 0,
        minute: 0,
        second: 0,
    };
    assert_eq!(
        archive.listing.entries()[0].modified,
        Some(Modified::Local(first))
    );
}

#[test]
fn a_header_that_does_not_hold_is_said_as_damage() {
    let root = scratch();
    let tarred = archive_of(root.path(), "a.tar", TAR, &[("a", "a"), ("b", "b")]);
    let mut bytes = fs::read(&tarred).unwrap_or_else(|error| panic!("{}", said(&error)));
    // The second header's name, its checksum now wrong.
    bytes[1024] ^= 1;
    fs::write(&tarred, &bytes).unwrap_or_else(|error| panic!("{}", said(&error)));
    let zipped = root.path().join("a.zip");
    let mut bytes = stored_zip(&zipped, b"data");
    // Where the central directory says the local header is: past it.
    let central = bytes
        .windows(4)
        .position(|window| window == b"PK\x01\x02")
        .unwrap_or_else(|| panic!("no central directory"));
    bytes[central + 42] = 1;
    fs::write(&zipped, &bytes).unwrap_or_else(|error| panic!("{}", said(&error)));
    for path in [tarred, zipped] {
        let result = reading::open(&path, &Limits::default(), &Control::new());
        assert!(
            matches!(result, Err(Error::Damaged { .. })),
            "{}: {result:?}",
            path.display()
        );
    }
}

#[test]
fn an_archive_replaced_by_garbage_after_it_was_opened_is_said_as_damage() {
    let root = scratch();
    for (name, format) in [("a.tar", TAR), ("a.zip", ZIP)] {
        let path = archive_of(root.path(), name, format, &[("a", "a")]);
        let archive = opened(&path);
        fs::write(&path, [0xa5_u8; 4096]).unwrap_or_else(|error| panic!("{}", said(&error)));
        let out = root.path().join(format!("out-{name}"));
        fs::create_dir_all(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
        let destination =
            Destination::open(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
        let result =
            extraction::extract(&archive, &everything(), &destination, &Utc, &Control::new());
        assert!(
            matches!(result, Err(Error::Damaged { .. })),
            "{name}: {result:?}"
        );
        let result = writing::rename(
            &archive,
            &entry_path("a"),
            "b",
            Level::Normal,
            &Utc,
            &Control::new(),
        );
        assert!(
            matches!(result, Err(Error::Damaged { .. })),
            "{name}: {result:?}"
        );
    }
    // A ZIP archive whose directory still holds, its entry's data not.
    let path = archive_of(root.path(), "b.zip", ZIP, &[("a", "a")]);
    let archive = opened(&path);
    let mut bytes = fs::read(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
    bytes[0] = b'Q';
    fs::write(&path, &bytes).unwrap_or_else(|error| panic!("{}", said(&error)));
    let out = root.path().join("out-b");
    fs::create_dir_all(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let destination = Destination::open(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let result = extraction::extract(&archive, &everything(), &destination, &Utc, &Control::new());
    assert!(matches!(result, Err(Error::Damaged { .. })), "{result:?}");
    let tested = reading::test(&archive, &Control::new());
    assert!(matches!(tested, Err(Error::Damaged { .. })), "{tested:?}");
}

/// A ZIP archive of one entry, `name`, whose data is `data` compressed by
/// bzip2 (APPNOTE.TXT method 12), its CRC-32 `crc`: written by hand, as
/// this program writes no bzip2 entry.
fn bzip2_zip(path: &Path, name: &str, data: &[u8], crc: u32) {
    let mut packed = Vec::new();
    std::io::Read::read_to_end(
        &mut bzip2::read::BzEncoder::new(data, bzip2::Compression::default()),
        &mut packed,
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let small =
        |value: usize| u16::try_from(value).unwrap_or_else(|error| panic!("{}", said(&error)));
    let large =
        |value: usize| u32::try_from(value).unwrap_or_else(|error| panic!("{}", said(&error)));
    let mut local = Vec::new();
    local.extend_from_slice(b"PK\x03\x04");
    local.extend_from_slice(&46_u16.to_le_bytes());
    local.extend_from_slice(&0_u16.to_le_bytes());
    local.extend_from_slice(&12_u16.to_le_bytes());
    local.extend_from_slice(&[0, 0, 0x21, 0]);
    local.extend_from_slice(&crc.to_le_bytes());
    local.extend_from_slice(&large(packed.len()).to_le_bytes());
    local.extend_from_slice(&large(data.len()).to_le_bytes());
    local.extend_from_slice(&small(name.len()).to_le_bytes());
    local.extend_from_slice(&0_u16.to_le_bytes());
    local.extend_from_slice(name.as_bytes());
    local.extend_from_slice(&packed);
    let mut central = Vec::new();
    central.extend_from_slice(b"PK\x01\x02");
    central.extend_from_slice(&0x031e_u16.to_le_bytes());
    central.extend_from_slice(&local[4..30]);
    central.extend_from_slice(&[0; 6]);
    central.extend_from_slice(&(0o100_644_u32 << 16).to_le_bytes());
    central.extend_from_slice(&0_u32.to_le_bytes());
    central.extend_from_slice(name.as_bytes());
    let mut end = Vec::new();
    end.extend_from_slice(b"PK\x05\x06");
    end.extend_from_slice(&[0; 4]);
    end.extend_from_slice(&1_u16.to_le_bytes());
    end.extend_from_slice(&1_u16.to_le_bytes());
    end.extend_from_slice(&large(central.len()).to_le_bytes());
    end.extend_from_slice(&large(local.len()).to_le_bytes());
    end.extend_from_slice(&0_u16.to_le_bytes());
    fs::write(path, [local, central, end].concat())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

#[test]
fn a_bzip2_zip_entry_is_read_and_held_to_its_checksum() {
    let root = scratch();
    let data = b"bzip2 inside a ZIP archive, as Info-ZIP's zip -Z bzip2 writes it";
    let mut sum = flate2::Crc::new();
    sum.update(data);
    let good = root.path().join("good.zip");
    bzip2_zip(&good, "a.txt", data, sum.sum());
    let out = root.path().join("out");
    fs::create_dir_all(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    extract(&good, &out, &everything()).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(tree(&out).get("a.txt"), Some(&Node::File(data.to_vec())));
    let bad = root.path().join("bad.zip");
    bzip2_zip(&bad, "a.txt", data, sum.sum() ^ 1);
    let tested = reading::test(&opened(&bad), &Control::new());
    assert!(matches!(tested, Err(Error::Damaged { .. })), "{tested:?}");
}
