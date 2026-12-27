// SPDX-License-Identifier: Apache-2.0

//! The Trash portal's own judgement, file by file: what a confined app may
//! trash by the descriptor it holds and what it may not, a file on another
//! file system, names already taken in the trash, and a trash that cannot
//! be made, written or moved into. The bus around it is `tests/portal.rs`'s;
//! here the descriptors are opened as an app would open them.
//!
//! The cases of a directory the person may not write are judged by the
//! kernel's permission check, which root passes: they assert their runner
//! is not root, as every runner of these tests is (docs/build-vms.md).

use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::Path;

use atomos_portal::caller::App;
use atomos_portal::trash::{Error, trashed};
use atomos_syscall::fs::{CWD, Mode, OFlags, openat};
use atomos_trash::{Error as Refused, Step, Trash};

/// `path` opened with `flags`, as an app opens it.
fn opened(path: &Path, flags: OFlags) -> OwnedFd {
    openat(CWD, path, flags, Mode::empty()).expect("opened")
}

/// A confined app, as the portal tells it.
fn app() -> App {
    App::Confined("org.example.Notes".to_owned())
}

/// A home of the test's own, with one file `notes.txt` in it.
fn home() -> tempfile::TempDir {
    let home = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a home");
    fs::write(home.path().join("notes.txt"), "notes").expect("a file");
    home
}

/// The person's trash with its data directory `data`, no file system
/// mounted beside it: the test's mount table is not there.
fn person(data: &Path) -> Trash {
    Trash::new(
        data,
        atomos_syscall::process::getuid().as_raw(),
        &data.join("no-mountinfo"),
    )
}

/// Fails the test where it runs as root, whom no permission stops.
fn not_root() {
    assert_ne!(
        atomos_syscall::process::geteuid().as_raw(),
        0,
        "the permission cases need a runner that is not root"
    );
}

#[test]
fn a_confined_app_trashes_only_what_it_may_write() {
    let home = home();
    let file = home.path().join("notes.txt");
    let data = home.path().join("data");
    let read_only = opened(&file, OFlags::RDONLY);
    assert!(
        matches!(trashed(Some(&read_only), &app(), &person(&data)), Err(Error::Unwritable(App::Confined(id))) if id == "org.example.Notes")
    );
    assert!(!data.exists(), "nothing is made for a refused file");
    let link = home.path().join("link");
    symlink(&file, &link).expect("a link");
    let itself = opened(&link, OFlags::PATH | OFlags::NOFOLLOW);
    assert!(matches!(
        trashed(Some(&itself), &App::Host, &person(&data)),
        Err(Error::Link)
    ));
    let both = opened(&file, OFlags::RDWR);
    assert_eq!(
        trashed(Some(&both), &app(), &person(&data)).expect("trashed"),
        "notes.txt"
    );
    assert!(data.join("Trash/files/notes.txt").exists() && !file.exists());
}

#[test]
fn a_confined_app_holding_a_path_trashes_what_the_kernel_lets_it_write() {
    not_root();
    let home = home();
    let file = home.path().join("notes.txt");
    let data = home.path().join("data");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the file of this test's home, read-only to provoke"
    )]
    fs::set_permissions(&file, fs::Permissions::from_mode(0o400)).expect("read-only");
    let held = opened(&file, OFlags::PATH);
    assert!(matches!(
        trashed(Some(&held), &app(), &person(&data)),
        Err(Error::Unwritable(_))
    ));
    // The host may trash what the person may remove, writable or not.
    assert_eq!(
        trashed(Some(&held), &App::Host, &person(&data)).expect("trashed"),
        "notes.txt"
    );
    fs::write(&file, "again").expect("a second file");
    let held = opened(&file, OFlags::PATH);
    assert_eq!(
        trashed(Some(&held), &app(), &person(&data)).expect("trashed"),
        "notes (2).txt"
    );
}

#[test]
fn a_file_with_no_place_of_its_own_is_not_trashed() {
    let data = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let root = opened(Path::new("/"), OFlags::PATH | OFlags::DIRECTORY);
    assert!(matches!(
        trashed(Some(&root), &App::Host, &person(data.path())),
        Err(Error::Unresolved)
    ));
}

#[test]
fn a_file_on_a_file_system_of_the_system_s_own_is_not_trashed() {
    // Under /dev/shm, not CARGO_TARGET_TMPDIR: the case is a file on
    // another file system than the person's trash, which the check below
    // holds, and one of the system's own, which keeps no trash.
    let elsewhere = tempfile::tempdir_in("/dev/shm").expect("a directory in shared memory");
    let file = elsewhere.path().join("notes.txt");
    fs::write(&file, "notes").expect("a file");
    let data = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    assert_ne!(
        fs::metadata(&file).expect("its status").dev(),
        fs::metadata(data.path()).expect("its status").dev(),
        "the two directories are on two file systems"
    );
    // A mount table that says of /dev/shm what the machine's says: shared
    // memory, which GIO's rule keeps no trash on.
    let table = data.path().join("mountinfo");
    fs::write(
        &table,
        "1 0 0:26 / /dev/shm rw,nosuid,nodev - tmpfs tmpfs rw\n",
    )
    .expect("a table");
    let held = opened(&file, OFlags::RDWR);
    assert!(matches!(
        trashed(
            Some(&held),
            &App::Host,
            &Trash::new(
                data.path(),
                atomos_syscall::process::getuid().as_raw(),
                &table,
            ),
        ),
        Err(Error::Trash(Refused::NoTrash { .. }))
    ));
    assert!(file.exists());
}

#[test]
fn names_taken_in_the_trash_are_passed_over_until_none_is_left() {
    let home = home();
    let file = home.path().join("notes.txt");
    let data = home.path().join("data");
    let files = data.join("Trash/files");
    let info = data.join("Trash/info");
    fs::create_dir_all(&files).expect("the trash's files");
    fs::create_dir_all(&info).expect("the trash's records");
    // A file without a record, as a crash between the two leaves it.
    fs::write(files.join("notes.txt"), "older").expect("a trashed file");
    let held = opened(&file, OFlags::RDWR);
    assert_eq!(
        trashed(Some(&held), &App::Host, &person(&data)).expect("trashed"),
        "notes (2).txt"
    );
    assert!(
        !info.join("notes.txt.trashinfo").exists(),
        "the passed-over record is removed"
    );
    let record = fs::read_to_string(info.join("notes (2).txt.trashinfo")).expect("its record");
    assert!(
        record.starts_with(&format!(
            "[Trash Info]\nPath={}\nDeletionDate=",
            file.display()
        )),
        "{record}"
    );
    fs::write(&file, "again").expect("a second file");
    for attempt in 1..=10_000 {
        let name = if attempt == 1 {
            "notes.txt.trashinfo".to_owned()
        } else {
            format!("notes ({attempt}).txt.trashinfo")
        };
        fs::write(info.join(name), "").expect("a record");
    }
    let held = opened(&file, OFlags::RDWR);
    assert!(
        matches!(trashed(Some(&held), &App::Host, &person(&data)), Err(Error::Trash(Refused::NoFreeName { path })) if path == file)
    );
    assert!(file.exists());
}

#[test]
fn a_trash_that_cannot_be_made_or_opened_trashes_nothing() {
    not_root();
    let home = home();
    let file = home.path().join("notes.txt");
    let held = opened(&file, OFlags::RDWR);
    // The data directory's own place a file.
    let data = home.path().join("plain");
    fs::write(&data, "").expect("a file");
    assert!(
        matches!(trashed(Some(&held), &App::Host, &person(&data)), Err(Error::Trash(Refused::Io { path, .. })) if path == data)
    );
    // The trash's own place a file.
    let data = home.path().join("flat");
    fs::create_dir(&data).expect("a data directory");
    fs::write(data.join("Trash"), "").expect("a file");
    assert!(
        matches!(trashed(Some(&held), &App::Host, &person(&data)), Err(Error::Trash(Refused::Unusable { path, .. })) if path == data.join("Trash"))
    );
    // The trash a directory nobody may write.
    let data = home.path().join("closed");
    fs::create_dir_all(data.join("Trash")).expect("a trash");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the trash this test made, closed to provoke"
    )]
    fs::set_permissions(data.join("Trash"), fs::Permissions::from_mode(0o500)).expect("closed");
    assert!(matches!(
        trashed(Some(&held), &App::Host, &person(&data)),
        Err(Error::Trash(Refused::Io { .. }))
    ));
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the trash this test made, opened again"
    )]
    fs::set_permissions(data.join("Trash"), fs::Permissions::from_mode(0o700)).expect("opened");
    // The trash's files a link elsewhere.
    let data = home.path().join("linked");
    fs::create_dir_all(data.join("Trash")).expect("a trash");
    symlink(home.path(), data.join("Trash/files")).expect("a link");
    assert!(
        matches!(trashed(Some(&held), &App::Host, &person(&data)), Err(Error::Trash(Refused::Unusable { path, .. })) if path == data.join("Trash/files"))
    );
    assert!(file.exists());
}

#[test]
fn a_trash_planted_as_a_link_is_not_followed_and_nothing_is_written_through_it() {
    let home = home();
    let file = home.path().join("notes.txt");
    let held = opened(&file, OFlags::RDWR);
    // A whole trash elsewhere, its files and records ready, and the
    // person's trash a link to it.
    let elsewhere = home.path().join("elsewhere");
    fs::create_dir_all(elsewhere.join("files")).expect("its files");
    fs::create_dir_all(elsewhere.join("info")).expect("its records");
    let data = home.path().join("data");
    fs::create_dir(&data).expect("a data directory");
    symlink(&elsewhere, data.join("Trash")).expect("a link");
    assert!(
        matches!(trashed(Some(&held), &App::Host, &person(&data)), Err(Error::Trash(Refused::Unusable { path, .. })) if path == data.join("Trash"))
    );
    assert!(file.exists());
    assert_eq!(
        fs::read_dir(elsewhere.join("files"))
            .expect("listed")
            .count(),
        0
    );
    assert_eq!(
        fs::read_dir(elsewhere.join("info"))
            .expect("listed")
            .count(),
        0
    );
}

#[test]
fn a_file_that_cannot_be_recorded_or_moved_stays_where_it_is() {
    not_root();
    let home = home();
    let file = home.path().join("notes.txt");
    let held = opened(&file, OFlags::RDWR);
    let data = home.path().join("data");
    let info = data.join("Trash/info");
    fs::create_dir_all(&info).expect("the trash's records");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the records' directory this test made, closed to provoke"
    )]
    fs::set_permissions(&info, fs::Permissions::from_mode(0o500)).expect("closed");
    assert!(
        matches!(trashed(Some(&held), &App::Host, &person(&data)), Err(Error::Trash(Refused::Io { path, .. })) if path == info.join("notes.txt.trashinfo"))
    );
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the records' directory this test made, opened again"
    )]
    fs::set_permissions(&info, fs::Permissions::from_mode(0o700)).expect("opened");
    // A directory holding the trash, moved into the trash: the kernel
    // refuses to move a directory into itself, and the record goes again.
    let ancestor = opened(home.path(), OFlags::RDONLY | OFlags::DIRECTORY);
    assert!(matches!(
        trashed(Some(&ancestor), &App::Host, &person(&data)),
        Err(Error::Trash(Refused::Io { path, .. })) if path == home.path()
    ));
    assert_eq!(fs::read_dir(&info).expect("the records").count(), 0);
    assert!(file.exists());
}

#[test]
fn a_file_whose_name_is_another_s_or_out_of_reach_is_not_trashed() {
    not_root();
    let home = home();
    let file = home.path().join("notes.txt");
    let data = home.path().join("data");
    // Removed once opened: the kernel names it "notes.txt (deleted)", and
    // a file of that very name is another.
    let held = opened(&file, OFlags::RDWR);
    fs::remove_file(&file).expect("removed");
    let impostor = home.path().join("notes.txt (deleted)");
    fs::write(&impostor, "another").expect("another file");
    assert!(
        matches!(trashed(Some(&held), &App::Host, &person(&data)), Err(Error::Moved(path)) if path == impostor)
    );
    assert!(impostor.exists());
    // A directory on the way that the portal may not search.
    let deep = home.path().join("closed/inner");
    fs::create_dir_all(&deep).expect("directories");
    fs::write(deep.join("notes.txt"), "notes").expect("a file");
    let held = opened(&deep.join("notes.txt"), OFlags::RDWR);
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the directory this test made, closed to provoke"
    )]
    fs::set_permissions(
        home.path().join("closed"),
        fs::Permissions::from_mode(0o000),
    )
    .expect("closed");
    let refused = trashed(Some(&held), &App::Host, &person(&data));
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the directory this test made, opened again"
    )]
    fs::set_permissions(
        home.path().join("closed"),
        fs::Permissions::from_mode(0o700),
    )
    .expect("opened");
    assert!(matches!(refused, Err(Error::Moved(_))), "{refused:?}");
    assert!(deep.join("notes.txt").exists());
}

#[test]
fn links_planted_in_the_trash_are_passed_over_and_never_followed() {
    let home = home();
    let file = home.path().join("notes.txt");
    let data = home.path().join("data");
    let files = data.join("Trash/files");
    let info = data.join("Trash/info");
    fs::create_dir_all(&files).expect("the trash's files");
    fs::create_dir_all(&info).expect("the trash's records");
    // A record's name a link to a file of the person's, and a trashed
    // name a link to a directory of theirs: written through, either would
    // change what the link names.
    let target = home.path().join("kept");
    fs::write(&target, "kept").expect("a file");
    symlink(&target, info.join("notes.txt.trashinfo")).expect("a link");
    let directory = home.path().join("elsewhere");
    fs::create_dir(&directory).expect("a directory");
    symlink(&directory, files.join("notes (2).txt")).expect("a link");
    let held = opened(&file, OFlags::RDWR);
    assert_eq!(
        trashed(Some(&held), &App::Host, &person(&data)).expect("trashed"),
        "notes (3).txt"
    );
    assert_eq!(fs::read_to_string(&target).expect("read"), "kept");
    assert_eq!(fs::read_dir(&directory).expect("listed").count(), 0);
    assert!(
        !info.join("notes (2).txt.trashinfo").exists(),
        "the passed-over record is removed"
    );
    assert!(files.join("notes (3).txt").exists() && info.join("notes (3).txt.trashinfo").exists());
}

#[test]
fn a_refusal_s_cause_names_no_path_of_the_file_or_the_trash() {
    // Requirement: what the journal says of a file the portal did not
    // trash names the cause by its kind, never the document's path nor the
    // trash's, though the error holds them for its caller -- no document's
    // name enters the journal (D-20261230-0006-2). Technique: partition,
    // each error that holds a path. Oracle: the decision.
    let file = Path::new("/home/ada/Documents/plans for june.odt");
    for error in [
        Error::Moved(file.to_owned()),
        Error::Trash(Refused::NoFreeName {
            path: file.to_owned(),
        }),
        Error::Trash(Refused::Unusable {
            step: Step::Put,
            path: file.to_owned(),
        }),
        Error::Trash(Refused::Io {
            step: Step::Put,
            path: file.to_owned(),
            source: std::io::Error::other("refused"),
        }),
    ] {
        for said in [error.cause().to_owned(), atomos_error::said(&error)] {
            assert!(!said.contains("plans for june"), "{said}");
            assert!(!said.contains('/'), "{said}");
        }
    }
}
