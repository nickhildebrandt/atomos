// SPDX-License-Identifier: GPL-3.0-or-later

//! Every type the engine writes, made from a tree of files, read back,
//! listed, tested and extracted to the same tree; and every change --
//! adding, deleting, renaming, saving as another type -- leaving the
//! archive it changed whole.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use atomos_archive::name::Name;
use atomos_archive::{tar, zip};
use atomos_archive_decoder::{Bounds, Decoder, PRESET_MEMORY};
use atomos_archive_manager_model::codec::Level;
use atomos_archive_manager_model::control::{Control, Limits};
use atomos_archive_manager_model::destination::Destination;
use atomos_archive_manager_model::entry::EntryKind;
use atomos_archive_manager_model::error::Error;
use atomos_archive_manager_model::extraction::{self, Replace, Request, Skip};
use atomos_archive_manager_model::format::{self, Compression, Container, Format, TYPES};
use atomos_archive_manager_model::reading;
use atomos_archive_manager_model::sources;
use atomos_archive_manager_model::time::Utc;
use atomos_archive_manager_model::writing;
use atomos_archive_methods::Gzip;

use common::{Node, created, lay_out, member_name, opened, said, scratch, tar_at, tree, zip_at};

/// The tree every round trip starts from.
const TREE: [(&str, &str); 7] = [
    ("project/", ""),
    ("project/README.md", "# A project\n"),
    ("project/src/main.rs", "fn main() {}\n"),
    ("project/src/empty/", ""),
    ("project/notes/today.txt", "bread, milk\n"),
    ("project/latest", "-> notes/today.txt"),
    ("project/big.bin", ""),
];

/// Lays the tree out under `root`, with a file large enough to cross the
/// copy's pieces, and returns the folder to add.
fn laid_out(root: &Path) -> PathBuf {
    lay_out(root, &TREE);
    let big: Vec<u8> = (0..200_000_u32).map(|value| (value % 251) as u8).collect();
    fs::write(root.join("project/big.bin"), &big)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    root.join("project")
}

/// Extracts everything of the archive at `path` into a new folder under
/// `root` and returns that folder.
fn extracted_all(path: &Path, root: &Path) -> PathBuf {
    let archive = opened(path);
    let into = root.join("out");
    fs::create_dir_all(&into).unwrap_or_else(|error| panic!("{}", said(&error)));
    let destination = Destination::open(&into).unwrap_or_else(|error| panic!("{}", said(&error)));
    let request = Request {
        keep_structure: true,
        ..Request::default()
    };
    let report = extraction::extract(&archive, &request, &destination, &Utc, &Control::new())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(report.skipped, Vec::new(), "{}", path.display());
    into
}

#[test]
fn every_type_with_folders_round_trips_its_tree() {
    for kind in TYPES.iter().filter(|kind| kind.creatable) {
        if kind.format.container == Container::Single {
            continue;
        }
        let root = scratch();
        let source = laid_out(&root.path().join("in"));
        let path = root.path().join(format!("archive{}", kind.extensions[0]));
        created(&path, kind.format, std::slice::from_ref(&source));
        let archive = opened(&path);
        assert_eq!(archive.format, kind.format, "{}", kind.mime);
        assert_eq!(archive.listing.refused(), []);
        assert_eq!(archive.listing.file_count(), 5, "{}", kind.mime);
        assert_eq!(
            archive.listing.total_size(),
            200_000 + 12 + 13 + 12,
            "{}",
            kind.mime
        );
        reading::test(&archive, &Control::new())
            .unwrap_or_else(|error| panic!("{}: {}", kind.mime, said(&error)));
        let out = extracted_all(&path, root.path());
        assert_eq!(tree(&out), tree(&root.path().join("in")), "{}", kind.mime);
    }
}

/// A file of three times the reader's progress interval -- a mebibyte of
/// the archive read (`channel::PROGRESS_EVERY`) -- extracted whole: the
/// reader says its progress between the file's pieces, which
/// `serving::an_entry_past_the_progress_interval_says_its_progress_between_its_data`
/// counts on the channel, and the engine takes it there and reads the file
/// on.
#[test]
fn a_file_past_the_reader_s_progress_interval_is_extracted_whole() {
    let root = scratch();
    let file = root.path().join("large.bin");
    let content: Vec<u8> = (0..3_u32 << 20).map(|value| (value % 251) as u8).collect();
    fs::write(&file, &content).unwrap_or_else(|error| panic!("{}", said(&error)));
    let path = root.path().join("large.tar");
    let plain = Format {
        container: Container::Tar,
        compression: Compression::None,
    };
    created(&path, plain, std::slice::from_ref(&file));
    let out = extracted_all(&path, root.path());
    let extracted =
        fs::read(out.join("large.bin")).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(
        extracted == content,
        "the file extracted holds {} bytes, not the {} written, or others",
        extracted.len(),
        content.len()
    );
}

#[test]
fn a_single_file_is_compressed_and_extracted_by_its_name() {
    for kind in TYPES
        .iter()
        .filter(|kind| kind.creatable && kind.format.container == Container::Single)
    {
        let root = scratch();
        let file = root.path().join("notes.txt");
        fs::write(&file, b"one line\n").unwrap_or_else(|error| panic!("{}", said(&error)));
        let path = root.path().join(format!("notes.txt{}", kind.extensions[0]));
        created(&path, kind.format, std::slice::from_ref(&file));
        let archive = opened(&path);
        assert_eq!(archive.format, kind.format, "{}", kind.mime);
        let entries = archive.listing.entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, member_name("notes.txt"));
        assert_eq!(entries[0].size, None);
        reading::test(&archive, &Control::new()).unwrap_or_else(|error| panic!("{}", said(&error)));
        let out = root.path().join("out");
        fs::create_dir(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
        let destination =
            Destination::open(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
        extraction::extract(
            &archive,
            &Request::default(),
            &destination,
            &Utc,
            &Control::new(),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
        assert_eq!(
            fs::read(out.join("notes.txt")).ok(),
            Some(b"one line\n".to_vec())
        );
    }
}

#[test]
fn a_single_file_type_holds_one_file_and_nothing_else() {
    let root = scratch();
    lay_out(
        root.path(),
        &[("a.txt", "a"), ("b.txt", "b"), ("folder/", "")],
    );
    let gzip = Format {
        container: Container::Single,
        compression: Compression::Gzip,
    };
    for paths in [
        vec![root.path().join("a.txt"), root.path().join("b.txt")],
        vec![root.path().join("folder")],
    ] {
        let additions =
            sources::gathered(&paths, &Name::root(), &Limits::default(), &Control::new())
                .unwrap_or_else(|error| panic!("{}", said(&error)))
                .additions;
        let result = writing::create(
            &root.path().join("x.gz"),
            gzip,
            Level::Normal,
            &additions,
            &Utc,
            &Control::new(),
        );
        assert!(
            matches!(result, Err(Error::SingleFile { .. })),
            "{result:?}"
        );
    }
}

/// A tar.gz archive of the tree, made under `root`.
fn project_archive(root: &Path, extension: &str) -> PathBuf {
    let source = laid_out(&root.join("in"));
    let path = root.join(format!("project{extension}"));
    let (kind, _) = atomos_archive_manager_model::format::by_name(&path.to_string_lossy())
        .unwrap_or_else(|| panic!("no type"));
    created(&path, kind.format, &[source]);
    path
}

/// The names of what an archive's listing holds, sorted.
fn entry_names(path: &Path) -> BTreeSet<String> {
    opened(path)
        .listing
        .entries()
        .iter()
        .map(|entry| entry.path.to_string())
        .collect()
}

#[test]
fn added_files_join_the_archive_and_replace_their_namesakes() {
    for extension in [".tar.gz", ".zip", ".tar.zst"] {
        let root = scratch();
        let path = project_archive(root.path(), extension);
        lay_out(
            &root.path().join("more"),
            &[("README.md", "replaced\n"), ("extra/new.txt", "new\n")],
        );
        let into = member_name("project");
        let additions = sources::gathered(
            &[
                root.path().join("more/README.md"),
                root.path().join("more/extra"),
            ],
            &into,
            &Limits::default(),
            &Control::new(),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .additions;
        writing::add(
            &opened(&path),
            &additions,
            Level::Normal,
            &Utc,
            &Control::new(),
        )
        .unwrap_or_else(|error| panic!("{extension}: {}", said(&error)));
        let archive = opened(&path);
        let readme: Vec<_> = archive
            .listing
            .entries()
            .iter()
            .filter(|entry| entry.path == member_name("project/README.md"))
            .collect();
        assert_eq!(readme.len(), 1, "{extension}");
        assert_eq!(readme[0].size, Some(9));
        assert!(
            entry_names(&path).contains("project/extra/new.txt"),
            "{extension}"
        );
        let out = extracted_all(&path, root.path());
        assert_eq!(
            fs::read_to_string(out.join("project/README.md"))
                .ok()
                .as_deref(),
            Some("replaced\n")
        );
        assert_eq!(
            fs::read(out.join("project/big.bin"))
                .map(|data| data.len())
                .ok(),
            Some(200_000)
        );
    }
}

#[test]
fn an_archive_is_never_added_to_itself() {
    let root = scratch();
    let path = project_archive(root.path(), ".tar");
    let additions = sources::gathered(
        std::slice::from_ref(&path),
        &Name::root(),
        &Limits::default(),
        &Control::new(),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)))
    .additions;
    let result = writing::add(
        &opened(&path),
        &additions,
        Level::Normal,
        &Utc,
        &Control::new(),
    );
    assert!(matches!(result, Err(Error::AddedToItself)), "{result:?}");
}

#[test]
fn deleted_entries_and_folders_leave_the_rest() {
    for extension in [".tar.xz", ".zip"] {
        let root = scratch();
        let path = project_archive(root.path(), extension);
        let archive = opened(&path);
        let positions = archive
            .listing
            .contents(
                &[member_name("project/src"), member_name("project/big.bin")],
                &Control::new(),
            )
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        writing::delete(&archive, &positions, Level::Normal, &Utc, &Control::new())
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        let left = entry_names(&path);
        assert!(
            !left.iter().any(|name| name.starts_with("project/src")),
            "{left:?}"
        );
        assert!(!left.contains("project/big.bin"));
        assert!(left.contains("project/notes/today.txt"));
        assert!(left.contains("project/latest"));
    }
}

#[test]
fn a_renamed_folder_takes_its_contents_along() {
    for extension in [".tar.bz2", ".zip"] {
        let root = scratch();
        let path = project_archive(root.path(), extension);
        writing::rename(
            &opened(&path),
            &member_name("project/notes"),
            "journal",
            Level::Normal,
            &Utc,
            &Control::new(),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
        let left = entry_names(&path);
        assert!(left.contains("project/journal/today.txt"), "{left:?}");
        assert!(!left.iter().any(|name| name.starts_with("project/notes")));
        let archive = opened(&path);
        for (name, refusal) in [
            ("README.md", "NameTaken"),
            ("a/b", "InvalidName"),
            ("", "InvalidName"),
        ] {
            let result = writing::rename(
                &archive,
                &member_name("project/journal"),
                name,
                Level::Normal,
                &Utc,
                &Control::new(),
            );
            match (refusal, &result) {
                ("NameTaken", Err(Error::NameTaken { .. }))
                | ("InvalidName", Err(Error::InvalidName { .. })) => {}
                _ => panic!("{name}: {result:?}"),
            }
        }
        // A rename to the same name changes nothing.
        writing::rename(
            &archive,
            &member_name("project/journal"),
            "journal",
            Level::Normal,
            &Utc,
            &Control::new(),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
}

#[test]
fn saved_as_another_type_the_tree_is_the_same() {
    let pairs = [
        (".tar.gz", ".zip"),
        (".zip", ".tar.xz"),
        (".tar", ".tar.lzma"),
    ];
    for (from, to) in pairs {
        let root = scratch();
        let path = project_archive(root.path(), from);
        let target = root.path().join(format!("converted{to}"));
        let (kind, _) = atomos_archive_manager_model::format::by_name(&target.to_string_lossy())
            .unwrap_or_else(|| panic!("no type"));
        writing::convert(
            &opened(&path),
            &target,
            kind.format,
            Level::VeryFast,
            &Utc,
            &Control::new(),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
        let out = extracted_all(&target, root.path());
        assert_eq!(tree(&out), tree(&root.path().join("in")), "{from} to {to}");
    }
}

#[test]
fn a_single_file_cannot_be_changed_or_saved_as_another_type() {
    let root = scratch();
    let file = root.path().join("notes.txt");
    fs::write(&file, b"x").unwrap_or_else(|error| panic!("{}", said(&error)));
    let path = root.path().join("notes.txt.gz");
    created(
        &path,
        Format {
            container: Container::Single,
            compression: Compression::Gzip,
        },
        &[file],
    );
    let archive = opened(&path);
    let tar = Format {
        container: Container::Tar,
        compression: Compression::None,
    };
    let converted = writing::convert(
        &archive,
        &root.path().join("x.tar"),
        tar,
        Level::Normal,
        &Utc,
        &Control::new(),
    );
    assert!(
        matches!(converted, Err(Error::NotModifiable { .. })),
        "{converted:?}"
    );
    let deleted = writing::delete(&archive, &[0], Level::Normal, &Utc, &Control::new());
    assert!(
        matches!(deleted, Err(Error::NotModifiable { .. })),
        "{deleted:?}"
    );
}

#[test]
fn an_archive_written_names_no_owner_whoever_writes_it() {
    // The entries carry their permission bits and times, and no owner --
    // the fields of its number and its name left empty, as the writer
    // sets none: an archive, and every golden that shows one, its size
    // among them, is the same byte for byte whether root on a build VM
    // wrote it or a person of ID 1000.
    let root = scratch();
    let path = project_archive(root.path(), ".tar.gz");
    let file = fs::File::open(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
    let bounds = Bounds {
        expanded_bytes: u64::MAX,
        memory_bytes: PRESET_MEMORY,
    };
    let mut archive =
        atomos_archive_read::tar::Reader::new(Decoder::new(Gzip::default(), file, bounds));
    let mut seen = 0;
    while let Some(member) = archive
        .next_member()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
    {
        assert_eq!((member.uid, member.gid), (0, 0), "{:?}", member.name);
        assert!(
            member.user.is_empty() && member.group.is_empty(),
            "{:?}",
            member.name
        );
        seen += 1;
    }
    assert!(seen >= TREE.len(), "{seen}");
}

#[test]
fn a_changed_archive_keeps_its_permission_bits() {
    let root = scratch();
    let path = project_archive(root.path(), ".zip");
    // Bits no new archive has, so that only the old one's can give them.
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test gives its own archive bits no new archive has"
    )]
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let archive = opened(&path);
    let positions = archive
        .listing
        .contents(&[member_name("project/big.bin")], &Control::new())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    writing::delete(&archive, &positions, Level::Normal, &Utc, &Control::new())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(common::mode(&path), 0o640);
}

#[test]
fn a_damaged_archive_is_left_as_it_was_when_a_change_fails() {
    let root = scratch();
    let path = project_archive(root.path(), ".tar.gz");
    let whole = fs::read(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
    let archive = opened(&path);
    let cut = &whole[..whole.len() / 2];
    fs::write(&path, cut).unwrap_or_else(|error| panic!("{}", said(&error)));
    let names = || {
        let mut names: Vec<_> = fs::read_dir(root.path())
            .unwrap_or_else(|error| panic!("{}", said(&error)))
            .map(|child| {
                child
                    .unwrap_or_else(|error| panic!("{}", said(&error)))
                    .file_name()
            })
            .collect();
        names.sort();
        names
    };
    let before = names();
    let result = writing::delete(&archive, &[1], Level::Normal, &Utc, &Control::new());
    assert!(matches!(result, Err(Error::Damaged { .. })), "{result:?}");
    assert_eq!(fs::read(&path).ok().as_deref(), Some(cut));
    // The folder holds what it held, and nothing the failed change began.
    assert_eq!(names(), before);
}

#[test]
fn a_stopped_operation_leaves_nothing_half_written() {
    let root = scratch();
    for extension in [".tar", ".zip"] {
        let path = project_archive(&root.path().join(extension), extension);
        let archive = opened(&path);
        let control = Control::new();
        control.cancel();
        let out = root.path().join(format!("out{extension}"));
        fs::create_dir(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
        let destination =
            Destination::open(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
        let request = Request {
            keep_structure: true,
            ..Request::default()
        };
        let result = extraction::extract(&archive, &request, &destination, &Utc, &control);
        assert!(
            matches!(result, Err(Error::Cancelled)),
            "{extension}: {result:?}"
        );
        assert_eq!(tree(&out), BTreeMap::new());
        let deleted = writing::delete(&archive, &[1], Level::Normal, &Utc, &control);
        assert!(
            matches!(deleted, Err(Error::Cancelled)),
            "{extension}: {deleted:?}"
        );
        assert_eq!(opened(&path).listing, archive.listing);
        assert!(matches!(
            reading::test(&archive, &control),
            Err(Error::Cancelled)
        ));
        let listed = reading::open(&common::reader(), &path, &Limits::default(), &control);
        assert!(
            matches!(listed, Err(Error::Cancelled)),
            "{extension}: {listed:?}"
        );
    }
}

#[test]
fn extraction_keeps_or_flattens_folders_and_strips_the_folder_one_is_in() {
    let root = scratch();
    let path = project_archive(root.path(), ".tar");
    let archive = opened(&path);
    let chosen = archive
        .listing
        .contents(&[member_name("project/notes")], &Control::new())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    for (keep_structure, base, expected) in [
        (true, "project", vec!["notes", "notes/today.txt"]),
        (
            true,
            "",
            vec!["project", "project/notes", "project/notes/today.txt"],
        ),
        (false, "project", vec!["today.txt"]),
    ] {
        let out = root.path().join(format!("out-{keep_structure}-{base}"));
        fs::create_dir(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
        let destination =
            Destination::open(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
        let request = Request {
            positions: chosen.clone(),
            base: if base.is_empty() {
                Name::root()
            } else {
                member_name(base)
            },
            keep_structure,
            ..Request::default()
        };
        extraction::extract(&archive, &request, &destination, &Utc, &Control::new())
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        assert_eq!(
            tree(&out).keys().cloned().collect::<Vec<_>>(),
            expected,
            "{keep_structure} {base}"
        );
    }
}

#[test]
fn files_already_there_are_replaced_as_chosen_and_newer_ones_kept() {
    let root = scratch();
    let path = project_archive(root.path(), ".zip");
    let archive = opened(&path);
    let out = root.path().join("out");
    lay_out(
        &out,
        &[
            ("project/README.md", "mine\n"),
            ("project/src/main.rs", "mine\n"),
        ],
    );
    let tomorrow = std::time::SystemTime::now() + std::time::Duration::from_hours(24);
    for name in ["project/README.md", "project/src/main.rs"] {
        fs::File::options()
            .write(true)
            .open(out.join(name))
            .and_then(|file| file.set_modified(tomorrow))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    let destination = Destination::open(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let request = Request {
        keep_structure: true,
        ..Request::default()
    };
    let conflicts = extraction::conflicts(&archive, &request, &destination, &Utc)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let mut targets: Vec<String> = conflicts
        .iter()
        .map(|conflict| conflict.target.to_string())
        .collect();
    targets.sort();
    assert_eq!(targets, ["project/README.md", "project/src/main.rs"]);
    assert!(conflicts.iter().all(|conflict| conflict.newer));
    let chosen: std::collections::BTreeSet<Name> =
        [member_name("project/README.md")].into_iter().collect();
    let report = extraction::extract(
        &archive,
        &Request {
            replace: Replace::Chosen(chosen),
            ..request.clone()
        },
        &destination,
        &Utc,
        &Control::new(),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        fs::read_to_string(out.join("project/README.md"))
            .ok()
            .as_deref(),
        Some("# A project\n")
    );
    assert_eq!(
        fs::read_to_string(out.join("project/src/main.rs"))
            .ok()
            .as_deref(),
        Some("mine\n")
    );
    assert!(
        report
            .skipped
            .contains(&(member_name("project/src/main.rs"), Skip::Exists))
    );
    let kept = extraction::extract(
        &archive,
        &Request {
            replace: Replace::All,
            skip_newer: true,
            ..request
        },
        &destination,
        &Utc,
        &Control::new(),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(
        kept.skipped
            .contains(&(member_name("project/src/main.rs"), Skip::Newer))
    );
}

#[test]
fn an_archive_is_told_by_its_content_and_raw_lzma_by_its_name() {
    let root = scratch();
    let path = project_archive(root.path(), ".tar.gz");
    let misnamed = root.path().join("project.zip");
    fs::copy(&path, &misnamed).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(opened(&misnamed).format.compression, Compression::Gzip);
    let text = root.path().join("notes.txt");
    fs::write(&text, b"no archive at all").unwrap_or_else(|error| panic!("{}", said(&error)));
    let empty = root.path().join("empty.tar");
    fs::write(&empty, b"").unwrap_or_else(|error| panic!("{}", said(&error)));
    for unsupported in [text, empty] {
        let result = reading::open(
            &common::reader(),
            &unsupported,
            &Limits::default(),
            &Control::new(),
        );
        assert!(matches!(result, Err(Error::Unsupported)), "{result:?}");
    }
    let missing = reading::open(
        &common::reader(),
        &root.path().join("gone.zip"),
        &Limits::default(),
        &Control::new(),
    );
    assert!(matches!(missing, Err(Error::Open { .. })), "{missing:?}");
    let lzma = project_archive(&root.path().join("lzma"), ".tar.lzma");
    assert_eq!(
        opened(&lzma).format,
        Format {
            container: Container::Tar,
            compression: Compression::Lzma
        }
    );
}

#[test]
fn a_link_and_a_hard_link_are_extracted_as_links() {
    let root = scratch();
    let path = root.path().join("links.tar");
    tar_at(
        &path,
        &[
            (
                tar::Header {
                    mode: 0o640,
                    ..tar::Header::file(b"data.txt", 5)
                },
                b"hello",
            ),
            (tar::Header::hard_link(b"again.txt", b"data.txt"), b""),
            (tar::Header::symlink(b"pointer", b"data.txt"), b""),
        ],
    );
    let archive = opened(&path);
    assert!(matches!(
        archive.listing.entries()[1].kind,
        EntryKind::HardLink(_)
    ));
    let out = root.path().join("out");
    fs::create_dir(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let destination = Destination::open(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let request = Request {
        keep_structure: true,
        ..Request::default()
    };
    extraction::extract(&archive, &request, &destination, &Utc, &Control::new())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        tree(&out),
        BTreeMap::from([
            ("again.txt".to_owned(), Node::File(b"hello".to_vec())),
            ("data.txt".to_owned(), Node::File(b"hello".to_vec())),
            ("pointer".to_owned(), Node::Link(b"data.txt".to_vec())),
        ])
    );
    assert_eq!(common::mode(&out.join("data.txt")) & 0o640, 0o640);
    // Only the link chosen, as a member opened alone is: it gets its file's
    // data under its own name.
    let alone = root.path().join("alone");
    fs::create_dir(&alone).unwrap_or_else(|error| panic!("{}", said(&error)));
    let destination = Destination::open(&alone).unwrap_or_else(|error| panic!("{}", said(&error)));
    let report = extraction::extract(
        &archive,
        &Request {
            positions: vec![1],
            ..request.clone()
        },
        &destination,
        &Utc,
        &Control::new(),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!((report.made, report.skipped), (1, Vec::new()));
    assert_eq!(
        tree(&alone),
        BTreeMap::from([("again.txt".to_owned(), Node::File(b"hello".to_vec()))])
    );
    // Saved as ZIP, which holds no hard link, the link becomes a copy.
    let zip = root.path().join("links.zip");
    writing::convert(
        &archive,
        &zip,
        Format {
            container: Container::Zip,
            compression: Compression::None,
        },
        Level::Normal,
        &Utc,
        &Control::new(),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let copied = extracted_all(&zip, &root.path().join("z"));
    assert_eq!(
        tree(&copied).get("again.txt"),
        Some(&Node::File(b"hello".to_vec()))
    );
}

/// A 7z archive as 7-Zip writes it, one of the read crate's fixtures,
/// copied under `root` as `name`.
fn seven_zip(root: &Path, name: &str) -> PathBuf {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../atomos-archive-read/data/7z")
        .join(name);
    let path = root.join(name);
    fs::copy(&fixture, &path).unwrap_or_else(|error| panic!("{name}: {}", said(&error)));
    path
}

/// Verifies: M12.29 (7z read in the confined reader, a folder decoded
/// once). Technique: partition (LZMA2 solid, BCJ2 over three LZMA coders,
/// PPMd). Oracle: reference -- atomos's 7z reader in the test's own
/// process, which `atomos-archive-read`'s tests hold to 7-Zip's sources.
#[test]
fn a_7z_archive_is_told_by_its_content_listed_and_extracted_through_the_reader() {
    let root = scratch();
    for name in ["lzma2.7z", "bcj2.7z", "ppmd.7z"] {
        let path = seven_zip(root.path(), name);
        let misnamed = root.path().join(format!("{name}.zip"));
        fs::copy(&path, &misnamed).unwrap_or_else(|error| panic!("{}", said(&error)));
        let archive = opened(&misnamed);
        assert_eq!(
            archive.format,
            Format {
                container: Container::SevenZ,
                compression: Compression::None,
            }
        );
        assert!(!archive.modifiable, "7z is read, not yet written");
        let bytes = fs::read(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
        let read = atomos_archive_read::sevenz::read(
            &mut std::io::Cursor::new(&bytes),
            &atomos_archive_read::limits::Limits {
                ratio: u64::MAX,
                ..atomos_archive_read::limits::Limits::default()
            },
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
        let mut wanted = BTreeMap::new();
        let all: Vec<usize> = (0..read.entries().len()).collect();
        read.extract(&mut std::io::Cursor::new(&bytes), &all, |number, data| {
            let entry = &read.entries()[number];
            let mut out = Vec::new();
            data.read_to_end(&mut out)?;
            let node = match entry.kind {
                atomos_archive_read::sevenz::Kind::Directory => Node::Folder,
                atomos_archive_read::sevenz::Kind::SymbolicLink => Node::Link(out),
                _ => Node::File(out),
            };
            wanted.insert(entry.name.clone(), node);
            Ok::<(), atomos_archive_read::sevenz::Error>(())
        })
        .unwrap_or_else(|error| panic!("{}", said(&error)));
        let named: Vec<String> = wanted.keys().cloned().collect();
        for entry in named {
            for (end, _) in entry.match_indices('/') {
                wanted
                    .entry(entry[..end].to_owned())
                    .or_insert(Node::Folder);
            }
        }
        let out = extracted_all(&path, &root.path().join(format!("{name}-out")));
        assert_eq!(tree(&out), wanted, "{name}");
    }
}

/// Verifies: M12.29 (encrypted 7z said as encrypted). Technique:
/// partition. Oracle: specification.
#[test]
fn an_encrypted_7z_archive_is_listed_as_encrypted_or_refused_where_its_names_are_hidden() {
    let root = scratch();
    let archive = opened(&seven_zip(root.path(), "encrypted.7z"));
    assert!(
        archive
            .listing
            .entries()
            .iter()
            .any(|entry| entry.encrypted),
        "its files said encrypted"
    );
    let into = root.path().join("out");
    fs::create_dir_all(&into).unwrap_or_else(|error| panic!("{}", said(&error)));
    let destination = Destination::open(&into).unwrap_or_else(|error| panic!("{}", said(&error)));
    let report = extraction::extract(
        &archive,
        &Request::default(),
        &destination,
        &Utc,
        &Control::new(),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(
        report
            .skipped
            .iter()
            .any(|(_, skip)| *skip == Skip::Encrypted),
        "{:?}",
        report.skipped
    );
    let hidden = reading::open(
        &common::reader(),
        &seven_zip(root.path(), "hidden.7z"),
        &Limits::default(),
        &Control::new(),
    );
    assert!(
        matches!(&hidden, Err(Error::NamesEncrypted { path: said }) if said.ends_with("hidden.7z")),
        "{hidden:?}"
    );
}

/// Whether an archive may be changed goes by the type its name says, and
/// by the person's right to write it and its folder (D1, F18).
#[test]
fn an_archive_is_modifiable_by_its_type_and_the_rights_to_it() {
    let root = scratch();
    lay_out(root.path(), &[("in/a.txt", "a"), ("locked/", "")]);
    let source = [root.path().join("in/a.txt")];
    let zip = root.path().join("plain.zip");
    created(
        &zip,
        Format {
            container: Container::Zip,
            compression: Compression::None,
        },
        &source,
    );
    let gz = root.path().join("plain.tar.gz");
    created(
        &gz,
        Format {
            container: Container::Tar,
            compression: Compression::Gzip,
        },
        &source,
    );
    let jar = root.path().join("program.jar");
    fs::copy(&zip, &jar).unwrap_or_else(|error| panic!("{}", said(&error)));
    let locked = root.path().join("locked/held.zip");
    fs::copy(&zip, &locked).unwrap_or_else(|error| panic!("{}", said(&error)));
    let folder = root.path().join("locked");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test closes its own folder to provoke a refusal"
    )]
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o555))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let modifiable: Vec<bool> = [&zip, &gz, &jar, &locked]
        .iter()
        .map(|path| opened(path).modifiable)
        .collect();
    let rights = (reading::may_write(&locked), reading::may_write(&folder));
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test opens its own folder again for cleanup"
    )]
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o755))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(modifiable, [true, true, false, false]);
    assert_eq!(rights, (true, false));
    assert!(!reading::may_write(&root.path().join("missing")));
    // A name in the current folder is looked at there.
    assert!(!reading::is_modifiable(
        Path::new("missing.zip"),
        Format {
            container: Container::Zip,
            compression: Compression::None,
        }
    ));
    // An archive's file's time is said as the system says it.
    let modified = fs::metadata(&zip)
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .and_then(|since| i64::try_from(since.as_secs()).ok());
    assert!(modified.is_some());
    assert_eq!(opened(&zip).modified, modified);
}

#[test]
fn names_keep_their_bytes_and_their_separators() {
    const TAR: Format = Format {
        container: Container::Tar,
        compression: Compression::None,
    };
    const ZIP: Format = Format {
        container: Container::Zip,
        compression: Compression::None,
    };
    let root = scratch();
    // A ZIP archive made on Windows, its folder parted by a backslash, and
    // one made on Unix, whose backslash is part of a name.
    let path = root.path().join("windows.zip");
    zip_at(
        &path,
        &[
            (zip::Header::file("docs\\a.txt"), b""),
            (zip::Header::file("odd\\name"), b""),
        ],
    );
    let mut bytes = fs::read(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
    let central = bytes
        .windows(4)
        .position(|window| window == b"PK\x01\x02")
        .unwrap_or_else(|| panic!("no central directory"));
    // The first entry's "version made by": MS-DOS.
    bytes[central + 5] = 0;
    fs::write(&path, &bytes).unwrap_or_else(|error| panic!("{}", said(&error)));
    let names: Vec<String> = opened(&path)
        .listing
        .entries()
        .iter()
        .map(|entry| entry.path.to_string())
        .collect();
    assert_eq!(names, ["docs/a.txt", "odd\\name"]);

    // A file name that is no UTF-8: a tar archive holds it as it is, a
    // ZIP archive, whose names are UTF-8, refuses it.
    let source = root.path().join("in");
    fs::create_dir_all(&source).unwrap_or_else(|error| panic!("{}", said(&error)));
    let odd = source.join(OsStr::from_bytes(b"caf\xe9"));
    fs::write(&odd, "x").unwrap_or_else(|error| panic!("{}", said(&error)));
    let tarred = root.path().join("odd.tar");
    created(&tarred, TAR, std::slice::from_ref(&odd));
    assert_eq!(
        opened(&tarred).listing.entries()[0].path.as_bytes(),
        b"caf\xe9"
    );
    let additions = sources::gathered(&[odd], &Name::root(), &Limits::default(), &Control::new())
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .additions;
    let result = writing::create(
        &root.path().join("odd.zip"),
        ZIP,
        Level::Normal,
        &additions,
        &Utc,
        &Control::new(),
    );
    assert!(matches!(result, Err(Error::NotUtf8 { .. })), "{result:?}");

    // A link whose target is no UTF-8: a tar archive holds it, and saving
    // it as ZIP refuses it rather than writing another target, the file
    // there left as it was (F23).
    let pointer = source.join("pointer");
    std::os::unix::fs::symlink(OsStr::from_bytes(b"caf\xe9"), &pointer)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let linked = root.path().join("linked.tar");
    created(&linked, TAR, &[pointer]);
    let kept = root.path().join("kept.zip");
    fs::write(&kept, "before").unwrap_or_else(|error| panic!("{}", said(&error)));
    let result = writing::convert(
        &opened(&linked),
        &kept,
        ZIP,
        Level::Normal,
        &Utc,
        &Control::new(),
    );
    assert!(
        matches!(
            &result,
            Err(Error::NotUtf8 { name }) if name == "pointer"
        ),
        "{result:?}"
    );
    assert_eq!(
        fs::read(&kept).unwrap_or_else(|error| panic!("{}", said(&error))),
        b"before"
    );
}

/// The tree under `root`'s `project` folder, by its paths from `root`.
fn project(root: &Path) -> BTreeMap<String, Node> {
    tree(root)
        .into_iter()
        .filter(|(name, _)| name == "project" || name.starts_with("project/"))
        .collect()
}

/// The programs the oracles below ask, each with the programs it runs in
/// turn, where Debian's packages install them: GNU tar, with gzip and xz,
/// which it runs for `-z` and `-J`, and Info-ZIP's unzip.
const ASKED: [(&str, &[&str]); 2] = [
    ("tar", &["/usr/bin/tar", "/usr/bin/gzip", "/usr/bin/xz"]),
    ("unzip", &["/usr/bin/unzip"]),
];

/// The variables of the caller's environment the programs of [`ASKED`]
/// take options from: none of them is the oracle's to inherit.
const OPTIONS: [&str; 7] = [
    "TAR_OPTIONS",
    "GZIP",
    "XZ_DEFAULTS",
    "XZ_OPT",
    "UNZIP",
    "UNZIPOPT",
    "ZIPINFO",
];

/// What `program` -- one of [`ASKED`] -- says when run with `arguments` in
/// `folder`; the test fails where it fails, with how it ended.
///
/// The programs are Debian's, as an image installs them, laid over the
/// machine's in namespaces of the test's own (decision 0077): nothing of
/// them is installed where the tests run. The machine's `/usr` is the
/// overlay's lowest layer, so each is looked for in the environment
/// itself first -- a pin that is missing fails here rather than being
/// masked by a program the machine happens to have. GNU tar runs as root
/// of the namespace there, and is told to extract as a user's tar does,
/// owning what it writes: the namespace maps root alone, and an owner an
/// archive records other than root would be one tar cannot give.
fn asked(program: &str, arguments: &[&str], folder: &Path) -> String {
    let script = format!(
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin; {}; exec \"$@\"",
        atomos_testkit::oracle::laid_over()
    );
    // Named, and a directory with its usr: laid_over has seen to both.
    let environment =
        std::env::var_os(atomos_testkit::oracle::ENVIRONMENT).map_or_default(PathBuf::from);
    let (_, runs) = ASKED
        .iter()
        .find(|(name, _)| *name == program)
        .unwrap_or_else(|| panic!("{program} is none of the programs the oracles ask"));
    for pinned in *runs {
        assert!(
            environment.join(pinned.trim_start_matches('/')).is_file(),
            "{pinned} is not in the pinned environment {}: name its package in \
             ci/oracles/packages, and run `cargo xtask oracle update`",
            environment.display()
        );
    }
    // A program the test starts runs through within its category's bound,
    // the namespaces' first process ended with it.
    let bound = atomos_testkit::timeout::Timeout::Start
        .duration()
        .as_secs()
        .to_string();
    let mut command = atomos_testkit::run::command("unshare");
    for option in OPTIONS {
        command.env_remove(option);
    }
    let output = command
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "--net",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "timeout",
            &bound,
            "sh",
            "-c",
            &script,
            "oracle",
            program,
        ])
        .args(arguments)
        .current_dir(folder)
        .env("LC_ALL", "C.UTF-8")
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "unshare runs: util-linux's, which every Debian machine has: {}",
                said(&error)
            )
        });
    assert!(
        output.status.success(),
        "{program} {arguments:?} ended with {} (timeout's 124: past {bound} s): {}{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// GNU tar, unzip, gzip and xz are Debian's, pinned and laid over the
/// machine's in namespaces of the test's own (decision 0077), see
/// [`asked`].
#[test]
#[ignore = "an oracle: needs the pinned GNU tar, gzip, xz and Info-ZIP's unzip, and unshare, and the mechanism stage runs it"]
fn gnu_tar_and_unzip_read_what_the_engine_writes() {
    let root = scratch();
    let source = laid_out(root.path());
    let expected = project(root.path());
    for name in ["made.tar", "made.tar.gz", "made.tar.xz", "made.zip"] {
        let format = format::by_name(name)
            .map_or_else(|| panic!("{name}: no type"), |(found, _)| found.format);
        let path = root.path().join(name);
        created(&path, format, std::slice::from_ref(&source));
        let out = root.path().join(format!("out-{name}"));
        fs::create_dir_all(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
        let archive = path.to_string_lossy().into_owned();
        if format.container == Container::Zip {
            // unzip tests every entry's CRC-32, then extracts.
            asked("unzip", &["-tq", &archive], &out);
            asked("unzip", &["-q", &archive], &out);
        } else {
            asked("tar", &["--no-same-owner", "-xf", &archive], &out);
        }
        assert_eq!(tree(&out), expected, "{name}");
    }
}

/// GNU tar, gzip and xz are Debian's, pinned and laid over the machine's
/// in namespaces of the test's own (decision 0077), see [`asked`].
#[test]
#[ignore = "an oracle: needs the pinned GNU tar, gzip and xz, and unshare, and the mechanism stage runs it"]
fn the_engine_reads_what_gnu_tar_writes() {
    let root = scratch();
    laid_out(root.path());
    // A name longer than ustar's 100 bytes, and a hard link.
    let long = format!("project/{}.txt", "long".repeat(40));
    fs::write(root.path().join(&long), "long\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    atomos_testkit::links::hard(
        root.path().join("project/README.md"),
        root.path().join("project/again.md"),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let expected = project(root.path());
    for (name, flags) in [
        ("gnu.tar", "-cf"),
        ("posix.tar.gz", "-czf"),
        ("gnu.tar.xz", "-cJf"),
    ] {
        let path = root.path().join(name);
        let archive = path.to_string_lossy().into_owned();
        let mut arguments = vec![flags, &archive, "project"];
        if name.starts_with("posix") {
            arguments.insert(0, "--format=posix");
        }
        asked("tar", &arguments, root.path());
        let out = root.path().join(format!("out-{name}"));
        fs::create_dir_all(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
        let destination =
            Destination::open(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
        let request = Request {
            keep_structure: true,
            ..Request::default()
        };
        extraction::extract(
            &opened(&path),
            &request,
            &destination,
            &Utc,
            &Control::new(),
        )
        .unwrap_or_else(|error| panic!("{name}: {}", said(&error)));
        assert_eq!(tree(&out), expected, "{name}");
    }
}
