// SPDX-License-Identifier: Apache-2.0

//! The store's writes stopped before each of their steps, as a crash
//! stops them, and what a reader meets after; the steps' order; and each
//! refusal of the store said as itself.

use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::Path;

use atomos_syscall_process::locked::{self, Locked};

use super::{
    Confirmation, Content, Ending, Error, INDEX, Kept, LOCK, LOCKS, Newer, STAGING, Step, Store,
    Swept, Version, Written,
};
use crate::index::MOST_PARTS;
use crate::names::{DraftName, Label, Part};

/// The directory at `path` made, with every one above it, the person's
/// alone whatever the umask: a directory of the store that its group or
/// others may write in is refused, as a test that makes one means it to be
/// only where it says so.
fn made_alone(path: impl AsRef<Path>) -> Result<(), io::Error> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
}

/// The name `word`.
fn draft(word: &str) -> DraftName {
    word.parse().expect("a draft's name")
}

/// The label `word`.
fn label(word: &str) -> Label {
    word.parse().expect("a label")
}

/// A store in a directory of the test's own, and the directory.
fn store() -> (tempfile::TempDir, Store) {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let store = Store::in_directory(directory.path().join("drafts"));
    (directory, store)
}

/// What a reader meets of `name`: each part's label and bytes, in order.
fn met(store: &Store, name: &DraftName) -> Option<Vec<(String, Vec<u8>)>> {
    store
        .read(name, 1 << 20)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .map(|kept: Kept| {
            kept.parts
                .into_iter()
                .map(|held| (held.label.to_string(), held.bytes))
                .collect()
        })
}

/// The names in the draft's directory, in order.
fn files(store: &Store, name: &DraftName) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(store.directory().join(name.word()))
        .expect("listed")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .into_string()
                .expect("UTF-8")
        })
        .collect();
    names.sort();
    names
}

/// What `swept` removed, as numbers to compare: its drafts never begun,
/// its files, its endings set aside, and how many it passed over.
fn counted(swept: &Swept) -> (Vec<DraftName>, usize, usize, usize) {
    (
        swept.unbegun.clone(),
        swept.files,
        swept.aside,
        swept.unswept.len(),
    )
}

/// The newer version of a draft its app saved.
fn saved() -> Ending {
    Ending::Superseded(Newer::File("/home/ada/notes.txt".to_owned()))
}

/// The scanner's case, written once: a record and two pages.
fn first_version(store: &Store, name: &DraftName) -> Written {
    store
        .write(
            name,
            &Version::new()
                .with(label("record"), Content::New(b"record one"))
                .with(label("page"), Content::New(b"page a"))
                .with(label("page"), Content::New(b"page b")),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// What the first version reads as.
fn first_read() -> Vec<(String, Vec<u8>)> {
    vec![
        ("record".to_owned(), b"record one".to_vec()),
        ("page".to_owned(), b"page a".to_vec()),
        ("page".to_owned(), b"page b".to_vec()),
    ]
}

/// What the second version reads as: a new record, the first page kept, a
/// new page in the second's place.
fn second_read() -> Vec<(String, Vec<u8>)> {
    vec![
        ("record".to_owned(), b"record two".to_vec()),
        ("page".to_owned(), b"page a".to_vec()),
        ("page".to_owned(), b"page c".to_vec()),
    ]
}

/// Verifies: R22.13; REQ-FILE-1 across the files of one version.
/// Technique: state transition -- a version of a new record, a page kept
/// and a page new, stopped before each step of its write as a crash stops
/// it (the replacement module's own crash injection covers each file's
/// steps). Oracle: invariant -- every page an index names reads whole:
/// the old index with its whole pages before the new index is named, the
/// new one with its own after; and the next sweep leaves the files the
/// index names alone.
#[test]
fn a_crash_at_each_step_of_a_version_leaves_one_version_whole() {
    let steps = [Step::Part(0), Step::Part(1), Step::Index, Step::Unnamed];
    for stop in steps {
        let (_directory, store) = store();
        let name = draft("document");
        let first = first_version(&store, &name);
        let kept = *first.parts.get(1).expect("the first page");
        let first_page = store.directory().join("document").join(kept.to_string());
        let inode = fs::metadata(&first_page).expect("the first page").ino();
        let second = Version::new()
            .with(label("record"), Content::New(b"record two"))
            .with(label("page"), Content::Kept(kept))
            .with(label("page"), Content::New(b"page c"));
        let mut told = Vec::new();
        let crashed = store.written(&name, &second, &mut |step| {
            told.push(step);
            if step == stop {
                Err(io::Error::other("crashed"))
            } else {
                Ok(())
            }
        });
        assert!(matches!(crashed, Err(Error::Write { .. })), "{stop:?}");
        assert_eq!(told.last(), Some(&stop));
        let expected = if matches!(stop, Step::Part(_) | Step::Index) {
            first_read()
        } else {
            second_read()
        };
        assert_eq!(met(&store, &name), Some(expected.clone()), "{stop:?}");
        // The page kept was never written again: the same file.
        assert_eq!(fs::metadata(&first_page).expect("kept").ino(), inode);
        // What the stopped write left goes at the sweep, and the version
        // read stays as it was.
        store.swept().expect("swept");
        assert_eq!(met(&store, &name), Some(expected), "{stop:?}");
        let index_and_parts = files(&store, &name);
        assert_eq!(index_and_parts.len(), 4, "{stop:?}: {index_and_parts:?}");
        // And the next write goes through as though nothing had stopped.
        let after = store.write(&name, &second).expect("written");
        assert_eq!(met(&store, &name), Some(second_read()));
        assert_eq!(files(&store, &name).len(), 4);
        assert_eq!(after.left, 0);
    }
}

/// Verifies: R22.13; REQ-FILE-2. Technique: scenario -- a whole write
/// watched. Oracle: specification -- the new parts each synced and named
/// in the version's order, the index last, and only then what no index
/// names removed; no step that syncs the file system whole.
#[test]
fn a_version_names_its_parts_each_synced_before_its_index() {
    let (_directory, store) = store();
    let name = draft("document");
    let first = first_version(&store, &name);
    let mut told = Vec::new();
    let second = Version::new()
        .with(label("page"), Content::New(b"page c"))
        .with(
            label("page"),
            Content::Kept(*first.parts.get(2).expect("a page")),
        )
        .with(label("page"), Content::New(b"page d"));
    let written = store
        .written(&name, &second, &mut |step| {
            told.push(step);
            Ok(())
        })
        .expect("written");
    assert_eq!(
        told,
        [Step::Part(0), Step::Part(1), Step::Index, Step::Unnamed]
    );
    // Numbers never given before: the first version took 1 to 3.
    assert_eq!(
        written
            .parts
            .iter()
            .map(|part| part.number())
            .collect::<Vec<_>>(),
        [4, 3, 5]
    );
    let mut expected = vec![
        "3".to_owned(),
        "4".to_owned(),
        "5".to_owned(),
        INDEX.to_owned(),
    ];
    expected.sort();
    assert_eq!(files(&store, &name), expected);
    for file in files(&store, &name) {
        let mode = fs::metadata(store.directory().join("document").join(&file))
            .expect("a file")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "{file}");
    }
    let directory_mode = fs::metadata(store.directory().join("document"))
        .expect("the draft")
        .permissions()
        .mode();
    assert_eq!(directory_mode & 0o777, 0o700);
}

/// Verifies: R22.13. Technique: state transition -- the first write of a
/// draft stopped before its index was named. Oracle: specification -- no
/// draft is read, none is listed, and the sweep takes its directory away
/// as one never begun.
#[test]
fn a_first_write_stopped_before_its_index_is_no_draft_and_goes_at_the_sweep() {
    let (_directory, store) = store();
    let name = draft("notes");
    let version = Version::new().with(label("text"), Content::New(b"Dear Ada,"));
    let stopped = store.written(&name, &version, &mut |step| {
        if step == Step::Index {
            Err(io::Error::other("crashed"))
        } else {
            Ok(())
        }
    });
    assert!(stopped.is_err());
    assert_eq!(met(&store, &name), None);
    assert_eq!(store.listed().expect("listed"), []);
    assert_eq!(
        counted(&store.swept().expect("swept")),
        (vec![name.clone()], 0, 0, 0)
    );
    assert!(!store.directory().join("notes").exists());
}

/// Verifies: R22.13. Technique: equivalence partitioning -- a part kept
/// that the index does not name, one kept twice, too many parts, no
/// number left. Oracle: specification -- each refused as itself, the
/// draft as it was.
#[test]
fn a_version_the_draft_cannot_take_is_refused_and_the_draft_kept() {
    let (_directory, store) = store();
    let name = draft("document");
    let first = first_version(&store, &name);
    let unknown = Part::numbered(99).expect("a number");
    let refused = store.write(
        &name,
        &Version::new().with(label("page"), Content::Kept(unknown)),
    );
    assert!(
        matches!(refused, Err(Error::NotKept { part, .. }) if part == unknown),
        "{refused:?}"
    );
    let twice = *first.parts.first().expect("a part");
    let refused = store.write(
        &name,
        &Version::new()
            .with(label("page"), Content::Kept(twice))
            .with(label("page"), Content::Kept(twice)),
    );
    assert!(matches!(refused, Err(Error::Index { .. })), "{refused:?}");
    let mut many = Version::new();
    for _ in 0..=MOST_PARTS {
        many.push(label("page"), Content::New(b""));
    }
    assert!(matches!(
        store.write(&name, &many),
        Err(Error::TooManyParts { count }) if count == MOST_PARTS + 1
    ));
    assert_eq!(met(&store, &name), Some(first_read()));
    // A file under the largest number: no number is left after it.
    fs::write(
        store
            .directory()
            .join("document")
            .join(u64::MAX.to_string()),
        b"",
    )
    .expect("written");
    assert!(matches!(
        store.write(
            &name,
            &Version::new().with(label("page"), Content::New(b"x"))
        ),
        Err(Error::Numbers { .. })
    ));
    assert_eq!(met(&store, &name), Some(first_read()));
}

/// Verifies: R22.13 (nothing lost to the store's own rule). Technique:
/// equivalence partitioning -- every kind of thing a store's directory may
/// hold. Oracle: specification -- the one rule of retention: the sweep
/// removes what a stopped write or ending left and says so, and keeps
/// every draft with an index, however old, a draft whose index is
/// refused, and what is no draft's name.
#[test]
fn the_sweep_removes_what_it_says_and_keeps_every_draft() {
    let (_directory, store) = store();
    let kept = draft("document");
    first_version(&store, &kept);
    let at = |path: &str| store.directory().join(path);
    // A stopped write's leftovers in a kept draft.
    fs::write(at("document/9"), b"half").expect("written");
    fs::write(at(&format!("document/{STAGING}0123456789abcdef")), b"half").expect("written");
    // Of no write: left alone.
    fs::write(at("document/notes.txt"), b"the person's").expect("written");
    // A draft never begun, an ending stopped, a refused index, a stranger.
    made_alone(at("unbegun")).expect("made");
    fs::write(at("unbegun/1"), b"half").expect("written");
    made_alone(at("ended.gone")).expect("made");
    made_alone(at("refused")).expect("made");
    fs::write(at("refused/index"), b"no index").expect("written");
    fs::write(at("refused/1"), b"a part").expect("written");
    made_alone(at("Not a draft")).expect("made");
    fs::write(at("loose-file"), b"").expect("written");
    let swept = store.swept().expect("swept");
    assert_eq!(counted(&swept), (vec![draft("unbegun")], 2, 1, 0));
    assert_eq!(met(&store, &kept), Some(first_read()));
    assert!(at("document/notes.txt").exists());
    assert!(at("refused/1").exists());
    assert!(at("Not a draft").exists());
    assert!(at("loose-file").exists());
    assert!(!at("unbegun").exists());
    assert!(!at("ended.gone").exists());
    // Swept again: nothing more.
    assert_eq!(counted(&store.swept().expect("swept")), (vec![], 0, 0, 0));
    // A store never written holds nothing to sweep, list or read.
    let (_other, empty) = self::store();
    assert_eq!(counted(&empty.swept().expect("swept")), (vec![], 0, 0, 0));
    assert_eq!(empty.listed().expect("listed"), []);
    assert_eq!(met(&empty, &kept), None);
    empty.end(&kept, saved()).expect("nothing to end");
}

/// Verifies: R22.13. Technique: equivalence partitioning -- a part longer
/// than its reader takes, an index refused, an index that is no file, a
/// draft's place that is no directory, a part that cannot be removed.
/// Oracle: specification -- each said as itself, nothing changed.
#[test]
fn what_the_store_cannot_read_or_write_is_said_as_itself() {
    let (_directory, store) = store();
    let name = draft("document");
    first_version(&store, &name);
    assert!(matches!(
        store.read(&name, 5),
        Err(Error::TooLong { largest: 5, .. })
    ));
    let at = |path: &str| store.directory().join(path);
    // An index that is a directory: neither read nor swept.
    made_alone(at("folder/index")).expect("made");
    assert!(matches!(
        store.read(&draft("folder"), 1),
        Err(Error::Read { .. })
    ));
    assert!(matches!(
        store.write(&draft("folder"), &Version::new()),
        Err(Error::Write { .. })
    ));
    let swept = store.swept().expect("swept");
    assert!(
        matches!(swept.unswept.as_slice(), [Error::Read { .. }]),
        "{swept:?}"
    );
    fs::remove_dir_all(at("folder")).expect("removed");
    // A refused index is said by the reader.
    made_alone(at("refused")).expect("made");
    fs::write(at("refused/index"), b"no index").expect("written");
    assert!(matches!(
        store.read(&draft("refused"), 1),
        Err(Error::Index { .. })
    ));
    // A version replaces it: what it named goes as no index's.
    fs::write(at("refused/1"), b"old").expect("written");
    store
        .write(
            &draft("refused"),
            &Version::new().with(label("text"), Content::New(b"new")),
        )
        .expect("written");
    assert_eq!(
        met(&store, &draft("refused")),
        Some(vec![("text".to_owned(), b"new".to_vec())])
    );
    // A draft's place that holds a file.
    fs::write(at("file"), b"").expect("written");
    assert!(matches!(
        store.write(&draft("file"), &Version::new()),
        Err(Error::Write { .. })
    ));
    assert!(matches!(
        store.holds(&draft("file")),
        Err(Error::Read { .. })
    ));
    // A leftover that cannot be removed: the version is written, and it
    // is counted as left.
    made_alone(at("document/7/inner")).expect("made");
    let written = store
        .write(
            &name,
            &Version::new().with(label("text"), Content::New(b"t")),
        )
        .expect("written");
    assert_eq!(written.left, 1);
    let swept = store.swept().expect("swept");
    assert!(
        matches!(swept.unswept.as_slice(), [Error::Unremoved { .. }]),
        "{swept:?}"
    );
    fs::remove_dir_all(at("document/7")).expect("removed");
    // A store whose place is a file.
    let blocked = Store::in_directory(at("loose"));
    fs::write(at("loose"), b"").expect("written");
    assert!(matches!(
        blocked.write(&name, &Version::new()),
        Err(Error::Place { .. })
    ));
    assert!(matches!(blocked.read(&name, 1), Err(Error::Place { .. })));
    assert!(matches!(blocked.holds(&name), Err(Error::Place { .. })));
    assert!(!Store::in_directory(at("none")).holds(&name).expect("asked"));
}

/// Verifies: REQ-FILE-1. Technique: fault injection -- a part replaced by
/// a FIFO no one writes, an index replaced by a symbolic link to a whole
/// index. Oracle: specification -- each read answers at once with
/// [`Error::Read`]: no read waits for a writer while it holds the store's
/// lock, and no link is followed out of the store.
#[test]
fn a_part_or_index_that_is_no_regular_file_is_refused_at_once() {
    let (_directory, store) = store();
    let name = draft("document");
    let written = first_version(&store, &name);
    let part = store
        .directory()
        .join("document")
        .join(written.parts[0].to_string());
    fs::remove_file(&part).expect("removed");
    atomos_syscall::fs::mknodat(
        atomos_syscall::fs::CWD,
        part.as_path(),
        atomos_syscall::fs::FileType::Fifo,
        atomos_syscall::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .expect("made");
    assert!(matches!(store.read(&name, 1024), Err(Error::Read { .. })));
    let other = draft("other");
    first_version(&store, &other);
    let index = store.directory().join("document").join(INDEX);
    fs::remove_file(&index).expect("removed");
    std::os::unix::fs::symlink(store.directory().join("other").join(INDEX), &index)
        .expect("linked");
    assert!(matches!(store.read(&name, 1024), Err(Error::Read { .. })));
}

/// Verifies: R22.13. Technique: scenario -- a draft ended both ways, and
/// one whose directory cannot be taken away. Oracle: specification -- an
/// ended draft is neither read nor listed; one that could not be taken
/// away is said and kept.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn a_draft_ended_is_gone_and_one_that_cannot_go_is_kept() {
    let (_directory, store) = store();
    let name = draft("document");
    first_version(&store, &name);
    first_version(&store, &draft("notes"));
    assert!(store.holds(&name).expect("asked"));
    store.end(&name, saved()).expect("ended");
    assert_eq!(met(&store, &name), None);
    assert!(!store.holds(&name).expect("asked"));
    store
        .end(&draft("notes"), Ending::Confirmed(Confirmation::given()))
        .expect("ended");
    assert_eq!(store.listed().expect("listed"), []);
    first_version(&store, &name);
    let writable = |mode: u32| {
        fs::set_permissions(store.directory(), fs::Permissions::from_mode(mode)).expect("set");
    };
    writable(0o500);
    let refused = store.end(&name, saved());
    writable(0o700);
    if rootless(store.directory()) {
        assert!(matches!(refused, Err(Error::Removal { .. })), "{refused:?}");
        assert_eq!(met(&store, &name), Some(first_read()));
    }
}

/// Verifies: R22.13; REQ-FILE-1. Technique: fault injection -- a part's
/// number taken by another file just before the part is named, and the
/// draft's directory refused just before the index is named. Oracle:
/// specification -- the version is refused as unwritten, and the version
/// before it reads whole.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn a_naming_refused_leaves_the_version_before_whole() {
    let (_directory, store) = store();
    let name = draft("document");
    first_version(&store, &name);
    let place = store.directory().join("document");
    let second = Version::new()
        .with(label("record"), Content::New(b"record two"))
        .with(label("page"), Content::New(b"page c"));
    // The first version took 1 to 3, so the first new part is 4.
    let taken = store.written(&name, &second, &mut |step| {
        if step == Step::Part(0) {
            fs::write(place.join("4"), b"another writer's")?;
        }
        Ok(())
    });
    assert!(matches!(taken, Err(Error::Write { .. })), "{taken:?}");
    assert_eq!(met(&store, &name), Some(first_read()));
    if rootless(&place) {
        let refused = store.written(&name, &second, &mut |step| {
            if step == Step::Index {
                fs::set_permissions(&place, fs::Permissions::from_mode(0o500))?;
            }
            Ok(())
        });
        fs::set_permissions(&place, fs::Permissions::from_mode(0o700)).expect("set");
        assert!(matches!(refused, Err(Error::Write { .. })), "{refused:?}");
        assert_eq!(met(&store, &name), Some(first_read()));
    }
}

/// Verifies: R22.13. Technique: fault injection -- a store whose
/// directory cannot be listed, and a draft never begun that cannot be
/// taken away. Oracle: specification -- the sweep and the listing say
/// [`Error::Listing`], the sweep names the draft's [`Error::Removal`] as
/// passed over and takes it away once it can, and nothing a draft holds
/// is removed.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn a_sweep_that_cannot_list_or_remove_says_so() {
    let (_directory, store) = store();
    let name = draft("document");
    first_version(&store, &name);
    if !rootless(store.directory()) {
        return;
    }
    fs::set_permissions(store.directory(), fs::Permissions::from_mode(0o300)).expect("set");
    let swept = store.swept();
    let listed = store.listed();
    fs::set_permissions(store.directory(), fs::Permissions::from_mode(0o700)).expect("set");
    assert!(matches!(swept, Err(Error::Listing { .. })), "{swept:?}");
    assert!(matches!(listed, Err(Error::Listing { .. })), "{listed:?}");
    made_alone(store.directory().join("unbegun")).expect("made");
    fs::set_permissions(store.directory(), fs::Permissions::from_mode(0o500)).expect("set");
    let swept = store.swept();
    fs::set_permissions(store.directory(), fs::Permissions::from_mode(0o700)).expect("set");
    let swept = swept.expect("swept");
    assert!(
        matches!(swept.unswept.as_slice(), [Error::Removal { .. }]),
        "{swept:?}"
    );
    assert_eq!(met(&store, &name), Some(first_read()));
    // Once it can be, the next sweep takes the draft never begun away.
    let swept = store.swept().expect("swept");
    assert_eq!(swept.unbegun, [draft("unbegun")]);
    assert_eq!(met(&store, &name), Some(first_read()));
}

/// Verifies: R22.13 -- retention removes what it says. Technique: fault
/// injection -- a draft whose index is a FIFO no one writes, and one whose
/// index is a directory, each listed before a draft with a leftover part
/// and before a draft never begun. Oracle: specification -- the sweep
/// passes each over, names it, and still removes the leftover and the
/// draft never begun after them; each draft passed over is kept as it is.
#[test]
fn a_draft_the_sweep_cannot_read_is_passed_over_and_the_rest_swept() {
    let (_directory, store) = store();
    let at = |path: &str| store.directory().join(path);
    // Listed in the order of their names: "a-fifo" and "b-folder" first.
    made_alone(at("a-fifo")).expect("made");
    atomos_syscall::fs::mknodat(
        atomos_syscall::fs::CWD,
        at("a-fifo/index").as_path(),
        atomos_syscall::fs::FileType::Fifo,
        atomos_syscall::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .expect("made");
    fs::write(at("a-fifo/9"), b"kept").expect("written");
    made_alone(at("b-folder/index")).expect("made");
    let name = draft("c-document");
    first_version(&store, &name);
    fs::write(at("c-document/9"), b"a stopped write's").expect("written");
    made_alone(at("d-unbegun")).expect("made");
    let swept = store.swept().expect("swept");
    assert_eq!(counted(&swept), (vec![draft("d-unbegun")], 1, 0, 2));
    assert!(
        matches!(
            swept.unswept.as_slice(),
            [Error::Read { draft: first, .. }, Error::Read { draft: second, .. }]
                if *first == draft("a-fifo") && *second == draft("b-folder")
        ),
        "{swept:?}"
    );
    assert!(!at("c-document/9").exists());
    assert!(!at("d-unbegun").exists());
    assert!(at("a-fifo/9").exists());
    assert!(at("b-folder/index").is_dir());
    assert_eq!(met(&store, &name), Some(first_read()));
}

/// Verifies: R22.13 -- a draft ends only as a newer version holds its work
/// or the person agreed. Technique: equivalence partitioning -- superseded
/// by a file of no address, by a file, by the person's emptying, and
/// confirmed. Oracle: specification -- the first is refused and the draft
/// kept; each other ends it.
#[test]
fn a_draft_superseded_by_nothing_named_is_kept() {
    let (_directory, store) = store();
    let name = draft("document");
    first_version(&store, &name);
    let refused = store.end(&name, Ending::Superseded(Newer::File(String::new())));
    assert!(
        matches!(&refused, Err(Error::Unaddressed { draft }) if *draft == name),
        "{refused:?}"
    );
    assert_eq!(met(&store, &name), Some(first_read()));
    for ending in [
        saved(),
        Ending::Superseded(Newer::Emptied),
        Ending::Confirmed(Confirmation::given()),
    ] {
        first_version(&store, &name);
        store.end(&name, ending).expect("ended");
        assert_eq!(met(&store, &name), None);
    }
}

/// Whether the test runs without the right to write past a directory's
/// mode, as a person's process does: a test run as root writes anyway.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn rootless(directory: &Path) -> bool {
    let probe = directory.join("probe");
    fs::set_permissions(directory, fs::Permissions::from_mode(0o500)).expect("set");
    let written = fs::write(&probe, b"").is_err();
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).expect("set");
    let _ = fs::remove_file(probe);
    written
}

/// Verifies: R22.13. Technique: scenario. Oracle: specification -- the
/// errors' words name the draft and the part.
#[test]
fn each_refusal_names_what_it_is_about() {
    let name = draft("notes");
    let part = Part::numbered(3).expect("a number");
    assert_eq!(
        Error::NotKept {
            draft: name.clone(),
            part
        }
        .to_string(),
        "the draft notes has no part 3 to keep"
    );
    assert_eq!(
        Error::TooLong {
            draft: name.clone(),
            part,
            largest: 5
        }
        .to_string(),
        "part 3 of the draft notes is longer than the 5 bytes it may be"
    );
    assert_eq!(
        Error::Numbers {
            draft: name.clone()
        }
        .to_string(),
        "the draft notes has no number left to give a part"
    );
    assert_eq!(
        Error::Unaddressed { draft: name }.to_string(),
        "the draft notes is not ended: the file that supersedes it has no address"
    );
}

/// Whether the lock at `path` can be taken as `try_take` takes it now.
fn free(path: &Path, try_take: fn(fs::File) -> Result<Locked, locked::Untaken>) -> bool {
    try_take(locked::opened(path, false).expect("a lock")).is_ok()
}

/// Verifies: R22.13; the coordinator's ruling of 2026-12-28 on the
/// store's lock. Technique: scenario -- a write of one draft stopped at
/// its index, the locks asked and another draft written meanwhile.
/// Oracle: specification -- the store's lock held with the others (a
/// sweep waits, a reader or writer of another draft does not), the
/// draft's own held alone, and the other draft written whole.
#[test]
fn the_writes_of_two_drafts_never_wait_for_each_other() {
    let (_directory, store) = store();
    let (letter, notes) = (draft("letter"), draft("notes"));
    let version = Version::new().with(label("text"), Content::New(b"Dear Ada,"));
    let mut asked = false;
    store
        .written(&letter, &version, &mut |step| {
            if step == Step::Index {
                asked = true;
                let at = store.directory();
                assert!(!free(&at.join(LOCK), Locked::try_exclusive), "a sweep");
                assert!(free(&at.join(LOCK), Locked::try_shared), "another draft");
                let own = at.join(LOCKS).join(letter.word());
                assert!(!free(&own, Locked::try_shared), "the draft's own reader");
                store
                    .write(&notes, &version)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            }
            Ok(())
        })
        .expect("written");
    assert!(asked);
    let read = Some(vec![("text".to_owned(), b"Dear Ada,".to_vec())]);
    assert_eq!(met(&store, &notes), read);
    assert_eq!(met(&store, &letter), read);
}

/// The names in the store's directory of the drafts' locks, in order.
fn locks(store: &Store) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(store.directory().join(LOCKS))
        .expect("listed")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .into_string()
                .expect("UTF-8")
        })
        .collect();
    names.sort();
    names
}

/// Verifies: R22.13 -- retention removes what it says. Technique: state
/// transition -- two drafts written, one ended, a file in the locks'
/// directory that is no draft's lock. Oracle: specification -- the sweep
/// takes away the ended draft's lock and the stray file, keeps the held
/// draft's, and the ended draft is written again afterwards.
#[test]
fn the_sweep_takes_away_the_locks_of_drafts_no_longer_held() {
    let (_directory, store) = store();
    let (letter, notes) = (draft("letter"), draft("notes"));
    first_version(&store, &letter);
    first_version(&store, &notes);
    store.end(&letter, saved()).expect("ended");
    fs::write(store.directory().join(LOCKS).join("Stray"), b"").expect("written");
    assert_eq!(locks(&store), ["Stray", "letter", "notes"]);
    let swept = store.swept().expect("swept");
    assert!(swept.unswept.is_empty(), "{swept:?}");
    assert_eq!(locks(&store), ["notes"]);
    assert_eq!(met(&store, &notes), Some(first_read()));
    first_version(&store, &letter);
    assert_eq!(met(&store, &letter), Some(first_read()));
}

/// Verifies: R22.13. Technique: fault injection -- the locks' place a
/// file, then a locks' directory nothing can be removed from. Oracle:
/// specification -- a write refused for the draft's lock's place; a sweep
/// that names the listing it could not make and each lock it could not
/// take away, and still sweeps the rest.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn a_lock_the_sweep_cannot_list_or_take_away_is_said() {
    let (_directory, store) = store();
    let name = draft("document");
    first_version(&store, &name);
    store.end(&name, saved()).expect("ended");
    let locks_at = store.directory().join(LOCKS);
    fs::remove_file(locks_at.join("document")).expect("removed");
    fs::remove_dir(&locks_at).expect("removed");
    fs::write(&locks_at, b"").expect("written");
    let refused = store.write(&name, &Version::new());
    assert!(
        matches!(&refused, Err(Error::Place { path, .. }) if *path == locks_at),
        "{refused:?}"
    );
    made_alone(store.directory().join("unbegun")).expect("made");
    let swept = store.swept().expect("swept");
    assert_eq!(swept.unbegun, [draft("unbegun")]);
    assert!(
        matches!(swept.unswept.as_slice(), [Error::Listing { path, .. }] if *path == locks_at),
        "{swept:?}"
    );
    fs::remove_file(&locks_at).expect("removed");
    first_version(&store, &name);
    store.end(&name, saved()).expect("ended");
    if !rootless(store.directory()) {
        return;
    }
    fs::set_permissions(&locks_at, fs::Permissions::from_mode(0o500)).expect("set");
    let swept = store.swept();
    fs::set_permissions(&locks_at, fs::Permissions::from_mode(0o700)).expect("set");
    let swept = swept.expect("swept");
    assert!(
        matches!(swept.unswept.as_slice(), [Error::Unremoved { path, .. }] if *path == locks_at.join("document")),
        "{swept:?}"
    );
    assert!(store.swept().expect("swept").unswept.is_empty());
    assert_eq!(locks(&store), Vec::<String>::new());
}

/// Verifies: R22.13 -- retention removes what it says. Technique: fault
/// injection -- what an ending set aside, which cannot be taken away.
/// Oracle: specification -- the sweep names it, keeps it, and sweeps the
/// draft never begun after it; once it can be, the next sweep takes it
/// away.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn an_ending_set_aside_that_cannot_go_is_said_and_the_rest_swept() {
    let (_directory, store) = store();
    let name = draft("document");
    first_version(&store, &name);
    if !rootless(store.directory()) {
        return;
    }
    let aside = store.directory().join("notes.gone");
    made_alone(&aside).expect("made");
    fs::write(aside.join("4"), b"ended").expect("written");
    made_alone(store.directory().join("unbegun")).expect("made");
    fs::set_permissions(&aside, fs::Permissions::from_mode(0o500)).expect("set");
    let swept = store.swept();
    fs::set_permissions(&aside, fs::Permissions::from_mode(0o700)).expect("set");
    let swept = swept.expect("swept");
    assert!(
        matches!(swept.unswept.as_slice(), [Error::Aside(_)]),
        "{swept:?}"
    );
    assert_eq!(counted(&swept), (vec![draft("unbegun")], 0, 0, 1));
    assert!(aside.exists());
    let swept = store.swept().expect("swept");
    assert_eq!(counted(&swept), (vec![], 0, 1, 0));
    assert!(!aside.exists());
    assert_eq!(met(&store, &name), Some(first_read()));
}

/// Verifies: R22.13; the coordinator's ruling of 2026-12-28 on an app
/// with no state directory. Technique: equivalence partitioning -- the
/// store of no place, and one whose directory is relative. Oracle:
/// specification -- each write refused with the words that say unsaved
/// work is not kept and why, nothing read, held, listed, ended or swept,
/// and nothing made in the working directory.
#[test]
fn a_store_of_no_place_keeps_nothing_and_says_why() {
    let name = draft("notes");
    let version = Version::new().with(label("text"), Content::New(b"Dear Ada,"));
    for store in [
        Store::nowhere(),
        Store::in_directory(Path::new("relative").join("drafts")),
    ] {
        let refused = store.write(&name, &version);
        assert!(matches!(refused, Err(Error::Unplaced)), "{refused:?}");
        assert!(matches!(store.placed(), Err(Error::Unplaced)));
        assert_eq!(met(&store, &name), None);
        assert!(!store.holds(&name).expect("asked"));
        assert_eq!(store.listed().expect("listed"), []);
        store.end(&name, saved()).expect("ended");
        assert_eq!(counted(&store.swept().expect("swept")), (vec![], 0, 0, 0));
    }
    assert!(!Path::new("relative").exists());
    assert_eq!(
        Error::Unplaced.to_string(),
        "there is no state directory to keep drafts in (no absolute XDG_STATE_HOME and no \
         absolute home)"
    );
    let (_directory, store) = store();
    store.placed().expect("placed");
}

/// Verifies: R22.13; the coordinator's ruling of 2027-01-01 on the
/// drafts' directory (a directory others may write in refuses drafts, one
/// they may only read is taken). Technique: equivalence partitioning --
/// the store's directory and a draft's, each the person's alone, readable
/// by others, writable by the group, writable by others, and a link to a
/// directory of the person's alone. Oracle: specification -- a directory
/// another may write in, or a link, is neither read nor written, the
/// refusal naming it; one others may only read is, and its files stay the
/// person's alone. Escape: ESC-111.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch directories, given the modes the case needs"
)]
fn a_directory_another_may_write_in_keeps_no_draft() {
    let (directory, store) = store();
    let name = draft("document");
    let first = first_version(&store, &name);
    let moded = |path: &Path, mode: u32| {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("set");
    };
    // Others may read the store's directory and the draft's: both taken.
    moded(store.directory(), 0o755);
    moded(&store.directory().join("document"), 0o755);
    let kept = *first.parts.get(1).expect("the first page");
    store
        .write(
            &name,
            &Version::new()
                .with(label("record"), Content::New(b"record two"))
                .with(label("page"), Content::Kept(kept))
                .with(label("page"), Content::New(b"page c")),
        )
        .expect("written where others may only read");
    assert_eq!(met(&store, &name), Some(second_read()));
    for file in listed_files(&store.directory().join("document")) {
        let mode = fs::symlink_metadata(&file).expect("there").mode();
        assert_eq!(mode & 0o777, 0o600, "{}", file.display());
    }
    // The store's directory written in by its group, then by others.
    for mode in [0o770, 0o707, 0o1777] {
        moded(store.directory(), mode);
        let refused = store.write(&name, &first_readable());
        assert!(
            matches!(&refused, Err(Error::Place { path, .. }) if path == store.directory()),
            "{mode:o}: {refused:?}"
        );
        let said = atomos_error::said(&refused.expect_err("refused"));
        assert!(said.contains("may be written in by others"), "{said}");
        let read = store.read(&name, 1 << 20);
        assert!(
            matches!(read, Err(Error::Place { .. })),
            "{mode:o}: {read:?}"
        );
        assert!(
            matches!(store.listed(), Err(Error::Place { .. })),
            "{mode:o}"
        );
        moded(store.directory(), 0o700);
        assert_eq!(met(&store, &name), Some(second_read()), "{mode:o}");
    }
    // A draft's own directory written in by others: that draft's write
    // refused, the version before it kept.
    let draft_directory = store.directory().join("document");
    moded(&draft_directory, 0o722);
    let refused = store.write(&name, &first_readable());
    assert!(matches!(refused, Err(Error::Write { .. })), "{refused:?}");
    moded(&draft_directory, 0o700);
    assert_eq!(met(&store, &name), Some(second_read()));
    // A link in the store's place, to a directory of the person's alone.
    let linked = Store::in_directory(directory.path().join("linked"));
    made_alone(directory.path().join("elsewhere")).expect("made");
    std::os::unix::fs::symlink(directory.path().join("elsewhere"), linked.directory())
        .expect("linked");
    let refused = linked.write(&name, &first_readable());
    assert!(matches!(refused, Err(Error::Place { .. })), "{refused:?}");
    let said = atomos_error::said(&refused.expect_err("refused"));
    assert!(said.contains("is no directory"), "{said}");
    assert_eq!(
        listed_files(&directory.path().join("elsewhere")),
        Vec::<std::path::PathBuf>::new()
    );
}

/// The first version's parts, as a version to write again.
fn first_readable() -> Version<'static> {
    Version::new()
        .with(label("record"), Content::New(b"record one"))
        .with(label("page"), Content::New(b"page a"))
        .with(label("page"), Content::New(b"page b"))
}

/// The paths of the files in the directory at `path`, none where it is
/// not there.
fn listed_files(path: &Path) -> Vec<std::path::PathBuf> {
    fs::read_dir(path).map_or_else(
        |_| Vec::new(),
        |entries| {
            entries
                .map(|entry| entry.expect("listed").path())
                .filter(|path| path.is_file())
                .collect()
        },
    )
}
