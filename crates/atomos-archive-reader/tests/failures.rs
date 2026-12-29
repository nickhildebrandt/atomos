// SPDX-License-Identifier: GPL-3.0-or-later

//! What the engine says where the file system or the archive fails it: a
//! destination it may not write into or look into, an archive whose data is
//! damaged or encrypted, files to add that changed or went away, a new
//! archive it may not write -- each said as what it is, nothing left
//! half-written behind.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use atomos_archive::name::{Bounds, Name};
use atomos_archive::{tar, zip};
use atomos_archive_manager_model::codec::Level;
use atomos_archive_manager_model::control::{Control, Limits};
use atomos_archive_manager_model::destination::{Batch, Destination};
use atomos_archive_manager_model::entry::EntryKind;
use atomos_archive_manager_model::error::Error;
use atomos_archive_manager_model::extraction::{self, Replace, Request, Skip};
use atomos_archive_manager_model::format::{Compression, Container, Format};
use atomos_archive_manager_model::reading;
use atomos_archive_manager_model::register::{Partial, Register};
use atomos_archive_manager_model::sources::{self, AdditionKind};
use atomos_archive_manager_model::time::{Civil, Modified, Utc};
use atomos_archive_manager_model::writing;
use atomos_syscall_process::replacement::{self, Existing, moved};

use common::{Node, created, lay_out, member_name, opened, said, tar_at, tree, zip_at};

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
    let root = atomos_testkit::directory!();
    let result = Destination::open(&root.path().join("missing"));
    assert!(matches!(result, Err(Error::Open { .. })), "{result:?}");
}

#[test]
fn a_folder_one_may_not_write_into_fails_every_kind_of_entry() {
    let root = atomos_testkit::directory!();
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
            request.positions = archive
                .listing
                .contents(&[member_name("ro/sub/a.txt")], &Control::new())
                .unwrap_or_else(|error| panic!("{}", said(&error)));
        }
        let result = extract(&path, &out, &request);
        assert!(
            matches!(result, Err(Error::Write { .. })),
            "{name}: {result:?}"
        );
    }
    let hard = root.path().join("hard.tar");
    tar_at(
        &hard,
        &[
            (tar::Header::file(b"data", 1), b"x"),
            (tar::Header::hard_link(b"ro/again", b"data"), b""),
        ],
    );
    let result = extract(&hard, &out, &everything());
    assert!(matches!(result, Err(Error::Write { .. })), "{result:?}");
    chmod(&out.join("ro"), 0o755);
}

#[test]
fn a_folder_one_may_not_look_into_is_said_before_and_during_extraction() {
    let root = atomos_testkit::directory!();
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
            positions: archive
                .listing
                .contents(&[member_name("locked/a.txt")], &Control::new())
                .unwrap_or_else(|error| panic!("{}", said(&error))),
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
    let root = atomos_testkit::directory!();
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
    let root = atomos_testkit::directory!();
    lay_out(
        root.path(),
        &[("folder/", ""), ("data", "x"), ("pointer", "-> data")],
    );
    let destination =
        Destination::open(root.path()).unwrap_or_else(|error| panic!("{}", said(&error)));
    // A file replaces no folder: it is refused as it takes the name, and
    // its hidden name goes with its batch.
    let mut batch = destination.batch(None);
    batch
        .add(
            destination
                .file(&member_name("folder"), 0o644, true, None)
                .unwrap_or_else(|error| panic!("{}", said(&error))),
        )
        .unwrap_or_else(|unpublished| panic!("{}", said(&unpublished.source)));
    let refused = batch
        .publish()
        .err()
        .unwrap_or_else(|| panic!("a folder replaced"));
    assert_eq!(refused.path, member_name("folder"));
    drop(batch);
    assert!(root.path().join("folder").is_dir());
    assert_eq!(partials(root.path()), Vec::<PathBuf>::new());
    let mut batch = destination.batch(None);
    let linked = batch.hard_link(&member_name("again"), &member_name("pointer"), false);
    assert_eq!(
        linked.map_err(|unpublished| unpublished.source.kind()),
        Err(std::io::ErrorKind::InvalidInput)
    );
    // A file linked over itself stays, and nothing hidden with it.
    batch
        .hard_link(&member_name("data"), &member_name("data"), true)
        .and_then(|()| batch.publish())
        .unwrap_or_else(|unpublished| panic!("{}", said(&unpublished.source)));
    drop(batch);
    assert_eq!(fs::read(root.path().join("data")).ok(), Some(b"x".to_vec()));
    assert_eq!(partials(root.path()), Vec::<PathBuf>::new());
    assert!(destination.available().is_some());
}

/// A ZIP archive of one stored file, `a.txt`, its bytes as written.
fn stored_zip(path: &Path, data: &[u8]) -> Vec<u8> {
    zip_at(
        path,
        &[(
            zip::Header {
                method: zip::Method::Stored,
                ..zip::Header::file("a.txt")
            },
            data,
        )],
    );
    fs::read(path).unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// Gives the tar header `block` the type `flag`, and the checksum that
/// makes it whole again.
fn retyped(block: &mut [u8], flag: u8) {
    block[156] = flag;
    block[148..156].fill(b' ');
    let sum: u32 = block.iter().map(|byte| u32::from(*byte)).sum();
    block[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
}

#[test]
fn damaged_data_is_said_and_its_half_written_file_removed() {
    let root = atomos_testkit::directory!();
    let path = root.path().join("damaged.zip");
    damaged_zip(&path);
    let out = root.path().join("out");
    fs::create_dir_all(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let result = extract(&path, &out, &everything());
    assert!(matches!(result, Err(Error::Damaged { .. })), "{result:?}");
    assert_eq!(tree(&out), BTreeMap::new());
    let tested = reading::test(&opened(&path), &Control::new());
    assert!(matches!(tested, Err(Error::Damaged { .. })), "{tested:?}");
}

/// A ZIP archive at `path` of one stored file, `a.txt`, whose data is
/// damaged half-way.
fn damaged_zip(path: &Path) {
    let mut bytes = stored_zip(path, &vec![b'x'; 100_000]);
    let at = bytes
        .windows(8)
        .position(|window| window == [b'x'; 8])
        .unwrap_or_else(|| panic!("no data"));
    bytes[at + 50_000] = b'y';
    fs::write(path, &bytes).unwrap_or_else(|error| panic!("{}", said(&error)));
}

#[test]
fn a_file_replaced_by_damaged_data_stays_as_it_was() {
    let root = atomos_testkit::directory!();
    let path = root.path().join("damaged.zip");
    damaged_zip(&path);
    let out = root.path().join("out");
    lay_out(&out, &[("a.txt", "old")]);
    let result = extract(
        &path,
        &out,
        &Request {
            replace: Replace::All,
            ..everything()
        },
    );
    assert!(matches!(result, Err(Error::Damaged { .. })), "{result:?}");
    assert_eq!(
        tree(&out),
        BTreeMap::from([("a.txt".to_owned(), Node::File(b"old".to_vec()))])
    );
}

/// The names in the register folder `folder`: its marks.
fn marks(folder: &Path) -> Vec<String> {
    // No folder yet is no mark.
    let mut marks: Vec<String> = fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    marks.sort();
    marks
}

/// The hidden files in `folder` an extraction writes until they are whole.
fn partials(folder: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = fs::read_dir(folder)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(std::ffi::OsStr::to_str)
                .is_some_and(|name| name.starts_with(".atomos-extract-"))
        })
        .collect();
    found.sort();
    found
}

/// Verifies: REQ-FILE-1, REQ-FILE-2, REQ-FILE-4. Technique: state
/// transition -- files staged and added to a batch, the batch named, a name
/// taken meanwhile, a file dropped before it is whole, and what a writer
/// killed between a file's two names leaves. Oracle: specification -- the
/// folder is in the holder's mark before a file is made there; no file has
/// its name, and what it replaces stays, until its batch is named; a name
/// taken meanwhile stops the batch and nothing of what it did not name
/// stays; a hidden name of the mark's token is swept once its holder ended.
#[test]
fn a_file_takes_its_name_only_once_whole_and_a_killed_one_is_swept() {
    let root = atomos_testkit::directory!();
    let out = root.path().join("out");
    lay_out(&out, &[("in/kept.txt", "old")]);
    let folder = out.join("in");
    let register_folder = root.path().join("register");
    let register = Register::at(&register_folder);
    let destination = Destination::open(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let staged = |name: &str, replace: bool, data: &[u8]| {
        let mut staged = destination
            .file(&member_name(name), 0o644, replace, Some(&register))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        std::io::Write::write_all(staged.file(), data)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        staged
    };
    let added = |batch: &mut Batch<'_>, staged| {
        batch
            .add(staged)
            .unwrap_or_else(|unpublished| panic!("{}", said(&unpublished.source)));
    };
    // Written, it is unnamed or under a hidden name of the register's token,
    // its folder marked before; its own name is not there, and not in its
    // batch either.
    let mut batch = destination.batch(Some(&register));
    added(&mut batch, staged("in/new.txt", false, b"new"));
    let token = marks(&register_folder)
        .pop()
        .unwrap_or_else(|| panic!("no mark"));
    let prefix = Partial::Extracted.prefix(&token);
    for hidden in partials(&folder) {
        let name = hidden
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        assert!(name.starts_with(&prefix), "{name}");
    }
    let mut listed = vec![0];
    listed.extend_from_slice(folder.as_os_str().as_bytes());
    listed.push(0);
    assert_eq!(
        fs::read(register_folder.join(&token)).ok(),
        Some(listed.clone())
    );
    assert!(!folder.join("new.txt").exists());
    // What it replaces is there until the batch gives the new file its
    // place.
    added(&mut batch, staged("in/kept.txt", true, b"newer"));
    assert_eq!(
        fs::read(folder.join("kept.txt")).ok(),
        Some(b"old".to_vec())
    );
    batch
        .publish()
        .unwrap_or_else(|unpublished| panic!("{}", said(&unpublished.source)));
    assert_eq!(fs::read(folder.join("new.txt")).ok(), Some(b"new".to_vec()));
    assert_eq!(
        fs::read(folder.join("kept.txt")).ok(),
        Some(b"newer".to_vec())
    );
    assert_eq!(partials(&folder), Vec::<PathBuf>::new());
    // A file that appeared at the name meanwhile is not replaced: the
    // batch stops there, and what it did not name goes with it.
    added(&mut batch, staged("in/late.txt", false, b"mine"));
    added(&mut batch, staged("in/after.txt", false, b"after"));
    fs::write(folder.join("late.txt"), "theirs").unwrap_or_else(|error| panic!("{}", said(&error)));
    let stopped = batch
        .publish()
        .err()
        .unwrap_or_else(|| panic!("a file replaced"));
    assert_eq!(stopped.path, member_name("in/late.txt"));
    assert_eq!(stopped.source.kind(), std::io::ErrorKind::AlreadyExists);
    drop(batch);
    assert_eq!(
        fs::read(folder.join("late.txt")).ok(),
        Some(b"theirs".to_vec())
    );
    assert!(!folder.join("after.txt").exists());
    assert_eq!(partials(&folder), Vec::<PathBuf>::new());
    // One stopped before it is whole is removed.
    drop(staged("in/stopped.txt", false, b"half"));
    assert_eq!(partials(&folder), Vec::<PathBuf>::new());
    // One whose process is killed between its two names leaves a file of
    // a hidden name of its own, and its mark with it, which a living
    // holder's lock keeps from any sweep.
    let killed = folder.join(format!("{prefix}00000000000000f1"));
    fs::write(&killed, b"half").unwrap_or_else(|error| panic!("{}", said(&error)));
    let left = partials(&folder);
    assert_eq!(left, [killed]);
    assert_eq!(
        Register::at(&register_folder).swept().ok(),
        Some(Vec::new())
    );
    // Killed, the holder leaves its mark unlocked: what the next start
    // finds, and sweeps.
    let mark =
        fs::read(register_folder.join(&token)).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(mark, listed);
    drop(register);
    assert_eq!(marks(&register_folder), Vec::<String>::new());
    fs::write(register_folder.join(&token), &mark)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(Register::at(&register_folder).swept().ok(), Some(left));
    assert_eq!(partials(&folder), Vec::<PathBuf>::new());
    assert_eq!(marks(&register_folder), Vec::<String>::new());
    assert_eq!(
        tree(&out).keys().collect::<Vec<_>>(),
        ["in", "in/kept.txt", "in/late.txt", "in/new.txt"]
    );
}

/// Verifies: REQ-FILE-2. Technique: boundary value -- a batch one file
/// short of full, and full. Oracle: specification -- no file of a batch
/// has its name before its 128th is added, every one once it is, whole.
#[test]
fn a_batch_names_its_files_the_moment_it_is_full() {
    let root = atomos_testkit::directory!();
    let destination =
        Destination::open(root.path()).unwrap_or_else(|error| panic!("{}", said(&error)));
    let mut batch = destination.batch(None);
    let names: Vec<String> = (0..128).map(|index| format!("{index:03}.txt")).collect();
    for (index, name) in names.iter().enumerate() {
        let mut staged = destination
            .file(&member_name(name), 0o644, false, None)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        std::io::Write::write_all(staged.file(), name.as_bytes())
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        batch
            .add(staged)
            .unwrap_or_else(|unpublished| panic!("{}", said(&unpublished.source)));
        // Before its 128th file, none is named; with it, every one is.
        let first_shown = root.path().join(&names[0]).exists();
        assert_eq!(first_shown, index == 127, "after {} files", index + 1);
    }
    assert_eq!(partials(root.path()), Vec::<PathBuf>::new());
    for name in &names {
        assert_eq!(
            fs::read(root.path().join(name)).ok(),
            Some(name.clone().into_bytes())
        );
    }
}

#[test]
fn a_batch_names_its_files_of_an_extraction_however_many() {
    let root = atomos_testkit::directory!();
    let nodes: Vec<(String, String)> = (0..300)
        .map(|index| (format!("many/{index:03}.txt"), index.to_string()))
        .collect();
    let borrowed: Vec<(&str, &str)> = nodes
        .iter()
        .map(|(name, content)| (name.as_str(), content.as_str()))
        .collect();
    let path = archive_of(root.path(), "many.tar", TAR, &borrowed);
    let out = root.path().join("out");
    fs::create_dir_all(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let report =
        extract(&path, &out, &everything()).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(report.made, 300);
    assert_eq!(partials(&out.join("many")), Vec::<PathBuf>::new());
    let found = tree(&out);
    for (name, content) in &nodes {
        assert_eq!(
            found.get(name),
            Some(&Node::File(content.clone().into_bytes())),
            "{name}"
        );
    }
}

/// A tar archive at `path` of the file `x`, then the file `x/y`, then
/// `more` files beside them.
fn file_then_folder_of_its_name(path: &Path, more: usize) {
    let names: Vec<String> = ["x".to_owned(), "x/y".to_owned()]
        .into_iter()
        .chain((0..more).map(|index| format!("z{index}")))
        .collect();
    let members: Vec<(tar::Header<'_>, &[u8])> = names
        .iter()
        .map(|name| (tar::Header::file(name.as_bytes(), 1), &b"d"[..]))
        .collect();
    tar_at(path, &members);
}

#[test]
fn a_file_whose_name_a_later_entry_made_a_folder_is_said_and_nothing_hidden_left() {
    let root = atomos_testkit::directory!();
    // Said when the files are named at the end, and when a full batch is
    // named on the way.
    for more in [0, 300] {
        let path = root.path().join(format!("clash-{more}.tar"));
        file_then_folder_of_its_name(&path, more);
        let out = root.path().join(format!("out-{more}"));
        fs::create_dir_all(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
        let result = extract(&path, &out, &everything());
        let Err(Error::Write { path: said_of, .. }) = &result else {
            panic!("{result:?}");
        };
        assert_eq!(said_of, &out.join("x"));
        assert_eq!(partials(&out), Vec::<PathBuf>::new());
        assert_eq!(partials(&out.join("x")), Vec::<PathBuf>::new());
        assert!(!out.join("x/y").exists());
    }
}

#[test]
fn the_whole_files_before_a_damaged_entry_are_kept_as_they_were_written() {
    let root = atomos_testkit::directory!();
    let path = root.path().join("second-damaged.zip");
    let second = vec![b'x'; 100_000];
    let stored = |name| zip::Header {
        method: zip::Method::Stored,
        ..zip::Header::file(name)
    };
    zip_at(
        &path,
        &[
            (stored("a.txt"), &b"first"[..]),
            (stored("b.txt"), &second[..]),
        ],
    );
    // The second file's data damaged half-way: its checksum fails.
    let mut bytes = fs::read(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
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
    assert_eq!(
        tree(&out),
        BTreeMap::from([("a.txt".to_owned(), Node::File(b"first".to_vec()))])
    );
}

/// Verifies: REQ-FILE-4. Technique: fault injection -- a link waiting
/// under a hidden name in a batch dropped while its folder may not be
/// written, with no register and with one, and while its folder was moved
/// away. Oracle: specification -- the hidden name stays, unrecorded with
/// no register; with one the mark is kept, and the next start sweeps the
/// hidden name and the mark; a folder that cannot be looked in keeps the
/// mark too.
#[test]
fn a_hidden_file_that_cannot_be_removed_keeps_its_mark_for_the_next_start() {
    let root = atomos_testkit::directory!();
    let register_folder = root.path().join("register");
    let out = root.path().join("out");
    lay_out(&out, &[("in/", "")]);
    let folder = out.join("in");
    let destination = Destination::open(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let linked = |batch: &mut Batch<'_>| {
        batch
            .link(&member_name("in/a.txt"), b"elsewhere", true)
            .unwrap_or_else(|unpublished| panic!("{}", said(&unpublished.source)));
    };
    // With no register, nothing is kept: the hidden link stays, unrecorded.
    let mut unrecorded = destination.batch(None);
    linked(&mut unrecorded);
    chmod(&folder, 0o555);
    drop(unrecorded);
    chmod(&folder, 0o755);
    let left = partials(&folder);
    assert_eq!(left.len(), 1, "{left:?}");
    for left in left {
        fs::remove_file(left).unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    assert_eq!(marks(&register_folder), Vec::<String>::new());
    // With a register, the hidden link stays, and so does the mark naming it.
    let register = Register::at(&register_folder);
    let mut batch = destination.batch(Some(&register));
    linked(&mut batch);
    chmod(&folder, 0o555);
    drop(batch);
    chmod(&folder, 0o755);
    let left = partials(&folder);
    assert_eq!(left.len(), 1, "{left:?}");
    drop(register);
    assert_eq!(marks(&register_folder).len(), 1);
    assert_eq!(Register::at(&register_folder).swept().ok(), Some(left));
    assert_eq!(marks(&register_folder), Vec::<String>::new());
    // A folder moved away meanwhile cannot be looked in: the mark is kept,
    // and the next start finds nothing left where it was.
    let register = Register::at(&register_folder);
    let mut batch = destination.batch(Some(&register));
    linked(&mut batch);
    let away = out.join("away");
    moved(
        replacement::Name::path(&folder),
        replacement::Name::path(&away),
        Existing::Refused,
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    drop(batch);
    assert_eq!(partials(&away), Vec::<PathBuf>::new());
    drop(register);
    assert_eq!(marks(&register_folder).len(), 1);
    assert_eq!(
        Register::at(&register_folder).swept().ok(),
        Some(Vec::new())
    );
    assert_eq!(marks(&register_folder), Vec::<String>::new());
}

/// Verifies: REQ-FILE-4. Technique: state transition -- a dead holder's
/// mark whose lock another process holds, then lets go. Oracle:
/// specification -- its hidden file stays while the lock is held, and is
/// swept once it is not.
#[test]
fn a_mark_another_process_holds_is_left_to_it() {
    let root = atomos_testkit::directory!();
    let register_folder = root.path().join("register");
    fs::create_dir_all(&register_folder).unwrap_or_else(|error| panic!("{}", said(&error)));
    let token = "4294967295.00000000000000e1";
    let writing = root.path().join(format!(
        "{}00000000000000e2",
        Partial::Extracted.prefix(token)
    ));
    fs::write(&writing, "half").unwrap_or_else(|error| panic!("{}", said(&error)));
    let mut listed = vec![0];
    listed.extend_from_slice(root.path().as_os_str().as_bytes());
    listed.push(0);
    fs::write(register_folder.join(token), &listed)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    // Its lock, as another process holds it: on a descriptor of its own.
    let held = atomos_syscall_process::locked::Locked::try_exclusive(
        fs::File::open(register_folder.join(token))
            .unwrap_or_else(|error| panic!("{}", said(&error))),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        Register::at(&register_folder).swept().ok(),
        Some(Vec::new())
    );
    assert!(writing.exists());
    drop(held);
    assert_eq!(
        Register::at(&register_folder).swept().ok(),
        Some(vec![writing])
    );
}

#[test]
fn an_extraction_stopped_part_way_leaves_no_file_and_no_record() {
    let root = atomos_testkit::directory!();
    let path = root.path().join("damaged.zip");
    damaged_zip(&path);
    let out = root.path().join("out");
    fs::create_dir_all(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let register = root.path().join("register");
    let destination = Destination::open(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let result = extraction::extract(
        &opened(&path),
        &everything(),
        &destination,
        &Utc,
        &Control::new().recorded_in(Register::at(&register)),
    );
    assert!(matches!(result, Err(Error::Damaged { .. })), "{result:?}");
    assert_eq!(tree(&out), BTreeMap::new());
    assert_eq!(marks(&register), Vec::<String>::new());
}

#[test]
fn a_link_that_cannot_replace_what_is_there_leaves_nothing_hidden() {
    let root = atomos_testkit::directory!();
    lay_out(root.path(), &[("folder/inner", "x"), ("data", "x")]);
    let destination =
        Destination::open(root.path()).unwrap_or_else(|error| panic!("{}", said(&error)));
    // Each waits under a hidden name until its batch names it, and goes
    // with the batch where the name is a folder's.
    for linked in [true, false] {
        let mut batch = destination.batch(None);
        if linked {
            batch.link(&member_name("folder"), b"data", true)
        } else {
            batch.hard_link(&member_name("folder"), &member_name("data"), true)
        }
        .unwrap_or_else(|unpublished| panic!("{}", said(&unpublished.source)));
        assert_eq!(partials(root.path()).len(), 1);
        let refused = batch
            .publish()
            .err()
            .unwrap_or_else(|| panic!("a folder replaced"));
        assert_eq!(refused.path, member_name("folder"));
        drop(batch);
        assert_eq!(partials(root.path()), Vec::<PathBuf>::new());
    }
    assert_eq!(
        tree(root.path()).keys().collect::<Vec<_>>(),
        ["data", "folder", "folder/inner"]
    );
}

#[test]
fn an_encrypted_entry_is_listed_skipped_and_copied_as_it_is_stored() {
    let root = atomos_testkit::directory!();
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
    assert_eq!(
        report.skipped,
        vec![(member_name("a.txt"), Skip::Encrypted)]
    );
    let tested = reading::test(&archive, &Control::new());
    assert!(matches!(tested, Err(Error::Encrypted { .. })), "{tested:?}");
    writing::rename(
        &archive,
        &member_name("a.txt"),
        "b.txt",
        Level::Normal,
        &Utc,
        &Control::new(),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let renamed = opened(&path);
    assert_eq!(renamed.listing.entries()[0].path, member_name("b.txt"));
    assert!(renamed.listing.entries()[0].encrypted);
}

#[test]
fn a_zip_name_said_to_be_utf8_that_is_not_is_read_as_cp437() {
    let root = atomos_testkit::directory!();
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
    let root = atomos_testkit::directory!();
    let garbage = root.path().join("broken.gz");
    fs::write(
        &garbage,
        b"\x1f\x8b\x08\x00garbage that inflates to nothing",
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let result = reading::open(
        &common::reader(),
        &garbage,
        &Limits::default(),
        &Control::new(),
    );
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
    let result = reading::open(
        &common::reader(),
        &dotted,
        &Limits::default(),
        &Control::new(),
    );
    assert!(
        matches!(result, Err(Error::Unsupported { .. })),
        "{result:?}"
    );
}

#[test]
fn unusual_tar_members_are_listed_as_what_they_are() {
    let root = atomos_testkit::directory!();
    let path = root.path().join("odd.tar");
    tar_at(
        &path,
        &[
            (tar::Header::file(b"pax_global_header", 0), b""),
            (tar::Header::symlink(b"nowhere", b""), b""),
            (
                tar::Header {
                    mtime: i64::MAX,
                    ..tar::Header::file(b"late", 1)
                },
                b"t",
            ),
            (tar::Header::file(b"twice", 5), b"again"),
            (tar::Header::file(b"twice", 5), b"again"),
        ],
    );
    // The first member made a global PAX header, which no writer writes.
    let mut bytes = fs::read(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
    retyped(&mut bytes[..512], b'g');
    fs::write(&path, &bytes).unwrap_or_else(|error| panic!("{}", said(&error)));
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
            ("late".to_owned(), EntryKind::File),
            ("twice".to_owned(), EntryKind::File),
            ("twice".to_owned(), EntryKind::File),
        ]
    );
    // A time later than any file system holds is listed as said.
    assert_eq!(
        archive.listing.entries()[1].modified,
        Some(Modified::Unix(i64::MAX))
    );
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
    let root = atomos_testkit::directory!();
    let path = archive_of(
        root.path(),
        "links.tar",
        TAR,
        &[("data", "x"), ("pointer", "-> data")],
    );
    let hard = root.path().join("hard.tar");
    tar_at(
        &hard,
        &[
            (tar::Header::file(b"data", 1), b"x"),
            (tar::Header::hard_link(b"again", b"data"), b""),
        ],
    );
    let out = root.path().join("out");
    lay_out(&out, &[("pointer", "mine")]);
    let kept =
        extract(&path, &out, &everything()).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(kept.skipped, vec![(member_name("pointer"), Skip::Exists)]);
    // The file a hard link names not made here: the link is not made.
    let kept =
        extract(&hard, &out, &everything()).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(
        kept.skipped
            .contains(&(member_name("again"), Skip::LinkTarget))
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
    assert_eq!(kept.skipped, vec![(member_name("again"), Skip::Exists)]);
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
    let root = atomos_testkit::directory!();
    let path = archive_of(
        root.path(),
        "a.tar",
        TAR,
        &[("docs/a.txt", "a"), ("top.txt", "t")],
    );
    let out = root.path().join("out");
    fs::create_dir_all(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let request = Request {
        base: member_name("docs"),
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
    let root = atomos_testkit::directory!();
    let path = archive_of(root.path(), "two.zip", ZIP, &[("a", "a"), ("b", "b")]);
    let limits = Limits {
        entries: 1,
        ..Limits::default()
    };
    let result = reading::open(&common::reader(), &path, &limits, &Control::new());
    assert!(
        matches!(result, Err(Error::TooManyEntries { limit: 1 })),
        "{result:?}"
    );
}

#[test]
fn a_zip_link_without_a_target_or_with_a_damaged_one_is_said() {
    let root = atomos_testkit::directory!();
    let path = root.path().join("links.zip");
    zip_at(
        &path,
        &[
            (zip::Header::symlink("empty"), b""),
            (zip::Header::symlink("pointer"), b"xxxxxxxxxxxxxxxx"),
        ],
    );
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
    let result = reading::open(
        &common::reader(),
        &path,
        &Limits::default(),
        &Control::new(),
    );
    assert!(matches!(result, Err(Error::Damaged { .. })), "{result:?}");
}

/// A ZIP archive whose link the engine lists as a special file -- its
/// target empty -- is changed with that entry copied as it is stored: the
/// reader's record of a link matches the special file it was listed as.
#[test]
fn a_zip_link_listed_as_special_survives_a_change_of_its_archive() {
    let root = atomos_testkit::directory!();
    let path = root.path().join("kept.zip");
    zip_at(
        &path,
        &[
            (zip::Header::symlink("empty"), b""),
            (zip::Header::file("gone.txt"), b"gone"),
        ],
    );
    let archive = opened(&path);
    assert_eq!(archive.listing.entries()[0].kind, EntryKind::Special);
    writing::delete(&archive, &[1], Level::Normal, &Utc, &Control::new())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let changed = opened(&path);
    let kept: Vec<_> = changed
        .listing
        .entries()
        .iter()
        .map(|entry| (entry.path.as_bytes().to_vec(), entry.kind.clone()))
        .collect();
    assert_eq!(kept, [(b"empty".to_vec(), EntryKind::Special)]);
}

#[test]
fn files_to_add_that_cannot_be_named_or_read_are_said() {
    let root = atomos_testkit::directory!();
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
        sources::gathered(paths, &Name::root(), limits, &Control::new())
            .map(|found| found.additions)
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
                names: Bounds {
                    depth: 2,
                    ..Bounds::default()
                },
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
    let stopped = sources::gathered(&folder, &Name::root(), &Limits::default(), &control);
    assert!(matches!(stopped, Err(Error::Cancelled)), "{stopped:?}");
}

#[test]
fn a_file_that_changed_or_went_after_it_was_chosen_is_said() {
    let root = atomos_testkit::directory!();
    lay_out(root.path(), &[("data", "x"), ("gone", "y")]);
    let additions = sources::gathered(
        &[root.path().join("data"), root.path().join("gone")],
        &Name::root(),
        &Limits::default(),
        &Control::new(),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)))
    .additions;
    fs::write(root.path().join("data"), "longer now")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    fs::remove_file(root.path().join("gone")).unwrap_or_else(|error| panic!("{}", said(&error)));
    // The one of another size changed; the one gone cannot be read.
    for (one, format, changed) in [(&additions[..1], TAR, true), (&additions[1..], ZIP, false)] {
        let result = writing::create(
            &root.path().join("new"),
            format,
            Level::Normal,
            one,
            &Utc,
            &Control::new(),
        );
        assert!(
            if changed {
                matches!(result, Err(Error::Changed { .. }))
            } else {
                matches!(result, Err(Error::Source { .. }))
            },
            "{result:?}"
        );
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
    assert!(matches!(result, Err(Error::Changed { .. })), "{result:?}");
}

/// Requirement: a file is read only where it is still the very file
/// gathered: another file put in its place, of the same size, is refused
/// as changed (technique: state transition; oracle: the device and inode
/// gathered, `Addition::identity`).
#[test]
fn a_file_replaced_by_another_of_its_size_is_said_as_changed() {
    let root = atomos_testkit::directory!();
    lay_out(root.path(), &[("data", "x"), ("other", "y")]);
    let additions = sources::gathered(
        &[root.path().join("data")],
        &Name::root(),
        &Limits::default(),
        &Control::new(),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)))
    .additions;
    atomos_syscall_process::replacement::moved(
        atomos_syscall_process::replacement::Name::path(&root.path().join("other")),
        atomos_syscall_process::replacement::Name::path(&root.path().join("data")),
        atomos_syscall_process::replacement::Existing::Replaced,
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    for format in [TAR, ZIP] {
        let result = writing::create(
            &root.path().join("new"),
            format,
            Level::Normal,
            &additions,
            &Utc,
            &Control::new(),
        );
        match result {
            Err(Error::Changed { path }) => assert_eq!(path, root.path().join("data")),
            other => panic!("not refused: {other:?}"),
        }
    }
}

#[test]
fn a_new_archive_where_none_may_be_written_is_said() {
    let root = atomos_testkit::directory!();
    lay_out(root.path(), &[("data", "x"), ("ro/", ""), ("taken/", "")]);
    chmod(&root.path().join("ro"), 0o555);
    let additions = sources::gathered(
        &[root.path().join("data")],
        &Name::root(),
        &Limits::default(),
        &Control::new(),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)))
    .additions;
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
    let root = atomos_testkit::directory!();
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
            &Name::root(),
            &Limits::default(),
            &Control::new(),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .additions;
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
    let root = atomos_testkit::directory!();
    let path = archive_of(root.path(), "a.tar", TAR, &[("a", "a")]);
    let archive = opened(&path);
    fs::remove_file(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
    let additions = sources::gathered(
        &[root.path().join("in-a.tar/a")],
        &Name::root(),
        &Limits::default(),
        &Control::new(),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)))
    .additions;
    let result = writing::add(&archive, &additions, Level::Normal, &Utc, &Control::new());
    assert!(matches!(result, Err(Error::Open { .. })), "{result:?}");
}

#[test]
fn hard_links_and_special_members_survive_or_leave_a_rewrite_as_they_must() {
    let root = atomos_testkit::directory!();
    let path = root.path().join("links.tar");
    tar_at(
        &path,
        &[
            (tar::Header::file(b"data", 1), b"x"),
            (tar::Header::hard_link(b"again", b"data"), b""),
            (tar::Header::hard_link(b"more", b"data"), b""),
            (
                tar::Header {
                    kind: tar::Kind::Fifo,
                    ..tar::Header::file(b"pipe", 0)
                },
                b"",
            ),
        ],
    );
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
        [EntryKind::File, EntryKind::HardLink(member_name("data"))]
    );
    // The file the link names deleted: the link goes with it.
    writing::delete(&opened(&path), &[0], Level::Normal, &Utc, &Control::new())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(opened(&path).listing.entries(), &[]);
}

/// A tar archive at `path` of the file `data` and the hard links `again`
/// and `more` to it.
fn tar_with_hard_links(path: &Path) {
    tar_at(
        path,
        &[
            (tar::Header::file(b"data", 3), b"old"),
            (tar::Header::hard_link(b"again", b"data"), b""),
            (tar::Header::hard_link(b"more", b"data"), b""),
        ],
    );
}

/// A file added over the one hard links name keeps the links, to the new
/// file, rather than dropping them without a word.
#[test]
fn hard_links_to_a_file_replaced_link_the_new_file() {
    let root = atomos_testkit::directory!();
    let path = root.path().join("links.tar");
    tar_with_hard_links(&path);
    lay_out(root.path(), &[("in/data", "new")]);
    let additions = sources::gathered(
        &[root.path().join("in/data")],
        &Name::root(),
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
            ("again".to_owned(), EntryKind::HardLink(member_name("data"))),
            ("more".to_owned(), EntryKind::HardLink(member_name("data"))),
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
    let root = atomos_testkit::directory!();
    let path = root.path().join("links.tar");
    tar_with_hard_links(&path);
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
    let root = atomos_testkit::directory!();
    let path = root.path().join("appended.tar");
    tar_at(
        &path,
        &[
            (tar::Header::file(b"data", 3), b"old"),
            (tar::Header::hard_link(b"again", b"data"), b""),
            (tar::Header::file(b"data", 3), b"new"),
        ],
    );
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
    let root = atomos_testkit::directory!();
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
    let root = atomos_testkit::directory!();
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
        let result = reading::open(
            &common::reader(),
            &path,
            &Limits::default(),
            &Control::new(),
        );
        assert!(
            matches!(result, Err(Error::Damaged { .. })),
            "{}: {result:?}",
            path.display()
        );
    }
}

#[test]
fn an_archive_replaced_by_garbage_after_it_was_opened_is_said_as_damage() {
    let root = atomos_testkit::directory!();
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
            &member_name("a"),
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
/// `method` -- bzip2 (APPNOTE.TXT method 12) or Zstandard (93) -- its
/// CRC-32 `crc`: written by hand, as this program writes neither.
fn packed_zip(path: &Path, name: &str, method: u16, data: &[u8], crc: u32) {
    let mut packed = Vec::new();
    match method {
        12 => std::io::Read::read_to_end(
            &mut bzip2::read::BzEncoder::new(data, bzip2::Compression::default()),
            &mut packed,
        )
        .map(drop),
        _ => zstd::stream::copy_encode(data, &mut packed, 3),
    }
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let small =
        |value: usize| u16::try_from(value).unwrap_or_else(|error| panic!("{}", said(&error)));
    let large =
        |value: usize| u32::try_from(value).unwrap_or_else(|error| panic!("{}", said(&error)));
    let mut local = Vec::new();
    local.extend_from_slice(b"PK\x03\x04");
    local.extend_from_slice(&46_u16.to_le_bytes());
    local.extend_from_slice(&0_u16.to_le_bytes());
    local.extend_from_slice(&method.to_le_bytes());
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
fn bzip2_and_zstandard_zip_entries_are_read_and_held_to_their_checksums() {
    let root = atomos_testkit::directory!();
    for (method, data) in [
        (
            12,
            &b"bzip2 inside a ZIP archive, as Info-ZIP's zip -Z bzip2 writes it"[..],
        ),
        (93, b"Zstandard inside a ZIP archive, as 7-Zip writes it"),
    ] {
        let sum = atomos_checksum::IEEE.checksum(data);
        let good = root.path().join(format!("good-{method}.zip"));
        packed_zip(&good, "a.txt", method, data, sum);
        let out = root.path().join(format!("out-{method}"));
        fs::create_dir_all(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
        extract(&good, &out, &everything()).unwrap_or_else(|error| panic!("{}", said(&error)));
        assert_eq!(tree(&out).get("a.txt"), Some(&Node::File(data.to_vec())));
        let bad = root.path().join(format!("bad-{method}.zip"));
        packed_zip(&bad, "a.txt", method, data, sum ^ 1);
        let tested = reading::test(&opened(&bad), &Control::new());
        assert!(
            matches!(tested, Err(Error::Damaged { .. })),
            "{method}: {tested:?}"
        );
    }
}

/// An archive that lost an entry since it was listed is said as damaged,
/// whether its entries are extracted or copied into a changed archive:
/// never a success that left the entry out.
#[test]
fn an_archive_that_lost_an_entry_since_it_was_listed_is_said_as_damaged() {
    let root = atomos_testkit::directory!();
    for (format, name) in [(TAR, "lost.tar"), (ZIP, "lost.zip")] {
        let path = archive_of(root.path(), name, format, &[("a", "a"), ("b", "b")]);
        let archive = opened(&path);
        let shorter = archive_of(root.path(), &format!("short-{name}"), format, &[("a", "a")]);
        // The archive replaced by another, as a person's other program may.
        moved(
            replacement::Name::path(&shorter),
            replacement::Name::path(&path),
            Existing::Replaced,
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
        let out = root.path().join(format!("out-{name}"));
        fs::create_dir_all(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
        let destination =
            Destination::open(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
        let extracted =
            extraction::extract(&archive, &everything(), &destination, &Utc, &Control::new());
        assert!(
            matches!(&extracted, Err(Error::Damaged { path: said, .. }) if *said == path),
            "{name}: {extracted:?}"
        );
        let deleted = writing::delete(&archive, &[0], Level::Normal, &Utc, &Control::new());
        assert!(
            matches!(&deleted, Err(Error::Damaged { path: said, .. }) if *said == path),
            "{name}: {deleted:?}"
        );
        // The archive is left as it was found.
        assert_eq!(opened(&path).listing.entries().len(), 1);
    }
}

/// A member dated before 1970 is listed with its time, and extracted
/// without it: a file system's time is no earlier than the epoch here.
#[test]
fn a_time_before_the_epoch_is_listed_and_not_given_to_the_file() {
    let root = atomos_testkit::directory!();
    let path = root.path().join("old.tar");
    tar_at(
        &path,
        &[(
            tar::Header {
                mtime: -86_400,
                ..tar::Header::file(b"old.txt", 3)
            },
            b"old",
        )],
    );
    let archive = opened(&path);
    assert_eq!(
        archive.listing.entries()[0].modified,
        Some(Modified::Unix(-86_400))
    );
    let out = root.path().join("out");
    fs::create_dir_all(&out).unwrap_or_else(|error| panic!("{}", said(&error)));
    extract(&path, &out, &everything()).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        tree(&out).get("old.txt"),
        Some(&Node::File(b"old".to_vec()))
    );
    let modified = fs::metadata(out.join("old.txt"))
        .and_then(|metadata| metadata.modified())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(modified > std::time::UNIX_EPOCH, "{modified:?}");
}
