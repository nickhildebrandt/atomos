// SPDX-License-Identifier: Apache-2.0

//! An app's view as the kernel serves it (decision 0334): the store's file
//! system mounted with no privilege, attached where an app would see it,
//! and every file operation the test makes answered by the view -- what an
//! app may and may not reach of the documents it was given, and of the
//! person's files beside them, while the person changes those files.
//!
//! Each test traces to the store's requirements: an app sees its own
//! documents and no other (partition by grant), a permission bounds what
//! each request may (state transition: granted, taken back), and a name is
//! reached as it is now, never through a link (path confusion, symlink and
//! rename races). The oracle is the file on the host side, read or written
//! there, and the error the kernel answers.
//!
//! The namespaces are entered by `main` before any thread is made, which
//! the kernel requires; a libtest harness starts its threads first.

mod common;

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{FileExt as _, PermissionsExt as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::ExitCode;
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use atomos_document_store::documents::{Changes, Documents, Error, Permissions, Target};
use atomos_document_store::mount;
use atomos_peer::unit::Principal;
use atomos_syscall::fs::{CWD, FileType, Mode, mknodat};
use atomos_syscall::mount::{MountAttributes, fsconfig_create, fsmount, fsopen, move_mount_attach};
use atomos_syscall::net::{RecvFlags, SendFlags, recvmsg, sendmsg};
use atomos_syscall::thread::CapabilitySet;
use atomos_syscall_process::replacement::{self, Existing, Name, exchanged};
use atomos_test_harness::{Failed, Threads, Trial};

use common::served::Served;

/// The app the tests' views are of.
const EDITOR: &str = "org.example.Editor";

/// Another app.
const VIEWER: &str = "org.example.Viewer";

/// The argument that makes this program the store's side of
/// [`a_view_made_in_the_store_s_namespaces_is_used_in_an_app_s_sibling_ones`].
const STORE_SIDE: &str = "--the-store-s-side";

/// The argument that makes it the app's side.
const APP_SIDE: &str = "--the-app-s-side";

fn main() -> ExitCode {
    // Started again as one side of the test of sibling namespaces.
    let mut sides = std::env::args_os().skip(1);
    if let (Some(side), Some(home)) = (sides.next(), sides.next()) {
        let home = Path::new(&home);
        if side == STORE_SIDE {
            return the_store_s_side(home);
        }
        if side == APP_SIDE {
            return the_app_s_side(home);
        }
    }
    // Every test runs on this thread: the namespaces are the process's.
    atomos_test_harness::main(Threads::Main, |arguments| {
        let entered = if arguments.lists() {
            Ok(())
        } else {
            common::entered()
        };
        let tests: [(&str, fn()); 14] = [
            (
                "the_store_s_namespaces_leave_it_one_capability_no_new_privilege_and_no_dump",
                the_store_s_namespaces_leave_it_one_capability_no_new_privilege_and_no_dump,
            ),
            (
                "an_app_sees_the_documents_it_was_granted_and_no_other",
                an_app_sees_the_documents_it_was_granted_and_no_other,
            ),
            (
                "read_alone_reads_and_writes_nothing",
                read_alone_reads_and_writes_nothing,
            ),
            (
                "write_writes_the_person_s_file_and_truncates_it",
                write_writes_the_person_s_file_and_truncates_it,
            ),
            (
                "a_permission_taken_back_ends_reads_through_a_file_already_open",
                a_permission_taken_back_ends_reads_through_a_file_already_open,
            ),
            (
                "a_link_planted_as_the_document_is_never_followed",
                a_link_planted_as_the_document_is_never_followed,
            ),
            (
                "a_file_renamed_over_the_name_is_the_document_and_a_moved_directory_takes_it_along",
                a_file_renamed_over_the_name_is_the_document_and_a_moved_directory_takes_it_along,
            ),
            (
                "a_document_not_yet_there_is_made_by_its_name_alone",
                a_document_not_yet_there_is_made_by_its_name_alone,
            ),
            (
                "nothing_changes_the_tree_a_mode_or_an_owner",
                nothing_changes_the_tree_a_mode_or_an_owner,
            ),
            (
                "a_deleted_document_is_gone_from_the_view",
                a_deleted_document_is_gone_from_the_view,
            ),
            (
                "a_name_swapped_while_the_view_reads_it_never_reaches_another_file",
                a_name_swapped_while_the_view_reads_it_never_reaches_another_file,
            ),
            (
                "a_view_made_in_the_store_s_namespaces_is_used_in_an_app_s_sibling_ones",
                a_view_made_in_the_store_s_namespaces_is_used_in_an_app_s_sibling_ones,
            ),
            (
                "a_descriptor_whose_path_names_another_file_is_refused_as_moved",
                a_descriptor_whose_path_names_another_file_is_refused_as_moved,
            ),
            (
                "a_name_an_app_gives_is_made_beneath_a_directory_whose_path_names_another",
                a_name_an_app_gives_is_made_beneath_a_directory_whose_path_names_another,
            ),
        ];
        tests
            .into_iter()
            .map(|(name, test)| {
                let entered = entered.clone();
                Trial::test(name, move || {
                    entered.map_err(|why| {
                        Failed::from(format!("no namespaces of the test's own: {why}"))
                    })?;
                    test();
                    Ok(())
                })
            })
            .collect()
    })
}

/// A table of documents the test and the views share.
fn table() -> Arc<Mutex<Documents>> {
    Arc::new(Mutex::new(Documents::new()))
}

/// The document of the file at `path`, made by the host, granted to `app`
/// with `permissions`: its id.
fn added(documents: &Mutex<Documents>, path: &Path, app: &str, permissions: Permissions) -> String {
    let file = File::open(path).expect("opened");
    let target = Target::of_file(&file.into()).expect("a file");
    let mut counter = 0x1000_u32;
    let mut random = || {
        counter += 1;
        Ok(counter)
    };
    documents
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .add(
            target,
            false,
            &Principal::Host,
            &[(app.to_owned(), permissions)],
            &mut random,
            &mut Changes::default(),
        )
        .expect("added")
}

/// The names in the directory at `path`, sorted.
fn names(path: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(path)
        .expect("listed")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

/// The kind of error `result` failed with.
fn kind<T: std::fmt::Debug>(result: Result<T, std::io::Error>) -> ErrorKind {
    result.expect_err("refused").kind()
}

/// The error number `result` failed with.
fn errno<T: std::fmt::Debug>(result: Result<T, std::io::Error>) -> Option<i32> {
    result.expect_err("refused").raw_os_error()
}

/// Verifies: REQ-DOC-9. Technique: partition. Oracle: observation.
fn the_store_s_namespaces_leave_it_one_capability_no_new_privilege_and_no_dump() {
    // This process entered them as the store does (`mount::enter`).
    let held = atomos_syscall::thread::capabilities().expect("asked");
    assert_eq!(held.effective, CapabilitySet::SYS_ADMIN);
    assert_eq!(held.permitted, CapabilitySet::SYS_ADMIN);
    assert_eq!(held.inheritable, CapabilitySet::empty());
    assert_eq!(atomos_syscall::thread::no_new_privs(), Ok(true));
    assert_eq!(atomos_syscall::process::dumpable(), Ok(false));
    // Its own descriptors it still reaches through /proc/self/fd, as the
    // table reaches where a caller's descriptor is.
    let home = common::directory();
    let folder = File::open(home.path()).expect("opened");
    let link = format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&folder));
    assert_eq!(fs::read_link(&link).expect("read"), home.path());
}

/// Verifies: REQ-DOC-5. Technique: partition. Oracle: observation.
fn an_app_sees_the_documents_it_was_granted_and_no_other() {
    let home = common::directory();
    let (mine, theirs) = (home.path().join("mine.txt"), home.path().join("theirs.txt"));
    fs::write(&mine, b"mine").expect("written");
    fs::write(&theirs, b"theirs").expect("written");
    fs::write(home.path().join("beside.txt"), b"beside").expect("written");
    let documents = table();
    let my_id = added(&documents, &mine, EDITOR, Permissions::READ);
    let their_id = added(&documents, &theirs, VIEWER, Permissions::READ);
    let view = Served::new(EDITOR, &documents, &home.path().join("view"));
    // The root lists the editor's document alone.
    assert_eq!(names(view.place()), std::slice::from_ref(&my_id));
    assert_eq!(names(&view.place().join(&my_id)), ["mine.txt"]);
    assert_eq!(
        fs::read(view.place().join(&my_id).join("mine.txt")).expect("read"),
        b"mine"
    );
    // Another app's document, named by its id, is not there; nor is a file
    // beside the document under the document's directory.
    assert_eq!(
        kind(fs::metadata(view.place().join(&their_id))),
        ErrorKind::NotFound
    );
    assert_eq!(
        kind(fs::metadata(view.place().join(&my_id).join("beside.txt"))),
        ErrorKind::NotFound
    );
    assert_eq!(
        kind(fs::metadata(
            view.place().join(&my_id).join("..").join(&their_id)
        )),
        ErrorKind::NotFound
    );
    // The file is the person's, readable as its permission says.
    let status = fs::metadata(view.place().join(&my_id).join("mine.txt")).expect("status");
    assert_eq!(status.permissions().mode() & 0o777, 0o400);
    assert_eq!(status.len(), 4);
    assert_eq!(
        fs::metadata(view.place().join(&my_id))
            .expect("status")
            .permissions()
            .mode()
            & 0o777,
        0o500
    );
    // Granted later, the viewer's document shows at the next look.
    documents
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .grant(&their_id, EDITOR, Permissions::READ, &Principal::Host)
        .expect("granted");
    let mut both = vec![my_id, their_id];
    both.sort();
    assert_eq!(names(view.place()), both);
}

/// Verifies: REQ-DOC-6. Technique: partition. Oracle: observation.
fn read_alone_reads_and_writes_nothing() {
    let home = common::directory();
    let path = home.path().join("notes.txt");
    fs::write(&path, b"first").expect("written");
    let documents = table();
    let id = added(&documents, &path, EDITOR, Permissions::READ);
    let view = Served::new(EDITOR, &documents, &home.path().join("view"));
    let seen = view.place().join(&id).join("notes.txt");
    assert_eq!(fs::read(&seen).expect("read"), b"first");
    for options in [
        OpenOptions::new().write(true).clone(),
        OpenOptions::new().read(true).write(true).clone(),
        OpenOptions::new().write(true).truncate(true).clone(),
    ] {
        assert_eq!(
            kind(options.open(&seen)),
            ErrorKind::PermissionDenied,
            "{options:?}"
        );
    }
    assert_eq!(fs::read(&path).expect("read"), b"first");
}

/// Verifies: REQ-DOC-6. Technique: partition. Oracle: observation.
fn write_writes_the_person_s_file_and_truncates_it() {
    let home = common::directory();
    let path = home.path().join("draft.txt");
    fs::write(&path, b"0123456789").expect("written");
    let documents = table();
    let id = added(
        &documents,
        &path,
        EDITOR,
        Permissions::READ | Permissions::WRITE,
    );
    let view = Served::new(EDITOR, &documents, &home.path().join("view"));
    let seen = view.place().join(&id).join("draft.txt");
    assert_eq!(
        fs::metadata(&seen).expect("status").permissions().mode() & 0o777,
        0o600
    );
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&seen)
        .expect("opened");
    file.write_all_at(b"AB", 3).expect("written");
    file.sync_all().expect("synced");
    assert_eq!(fs::read(&path).expect("read"), b"012AB56789");
    file.set_len(4).expect("truncated");
    assert_eq!(fs::read(&path).expect("read"), b"012A");
    drop(file);
    // Opened to be written anew, as an editor saves in place.
    let mut file = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&seen)
        .expect("opened");
    file.write_all(b"saved").expect("written");
    drop(file);
    assert_eq!(fs::read(&path).expect("read"), b"saved");
    // Its times set, as a copy that keeps them sets them.
    let moment = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    File::options()
        .write(true)
        .open(&seen)
        .expect("opened")
        .set_modified(moment)
        .expect("set");
    assert_eq!(
        fs::metadata(&path)
            .expect("status")
            .modified()
            .expect("a time"),
        moment
    );
}

/// Verifies: REQ-DOC-6. Technique: state-transition. Oracle: observation.
fn a_permission_taken_back_ends_reads_through_a_file_already_open() {
    let home = common::directory();
    let path = home.path().join("large.bin");
    // Larger than what the kernel reads ahead of a first read, so that a
    // read far into it asks the view.
    let bytes: Vec<u8> = (0..4 * 1024 * 1024_u32)
        .map(|index| index.to_le_bytes()[0])
        .collect();
    fs::write(&path, &bytes).expect("written");
    let documents = table();
    let id = added(&documents, &path, EDITOR, Permissions::READ);
    let view = Served::new(EDITOR, &documents, &home.path().join("view"));
    let file = File::open(view.place().join(&id).join("large.bin")).expect("opened");
    let mut first = [0_u8; 16];
    file.read_exact_at(&mut first, 0).expect("read");
    assert_eq!(first, bytes[..16]);
    documents
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .revoke(&id, EDITOR, Permissions::READ, &Principal::Host)
        .expect("taken back");
    let mut far = [0_u8; 16];
    assert_eq!(
        errno(file.read_exact_at(&mut far, 3 * 1024 * 1024)),
        Some(libc_eacces())
    );
    // And the document is gone from the view, which lists what the table
    // holds at every look.
    assert_eq!(names(view.place()), Vec::<String>::new());
}

/// `EACCES`.
fn libc_eacces() -> i32 {
    atomos_syscall_process::Errno::ACCESS.raw_os_error()
}

/// Verifies: REQ-DOC-7. Technique: partition. Oracle: observation.
fn a_link_planted_as_the_document_is_never_followed() {
    let home = common::directory();
    let path = home.path().join("letter.txt");
    let secret = home.path().join("secret.txt");
    fs::write(&path, b"letter").expect("written");
    fs::write(&secret, b"secret").expect("written");
    let documents = table();
    let id = added(
        &documents,
        &path,
        EDITOR,
        Permissions::READ | Permissions::WRITE,
    );
    let view = Served::new(EDITOR, &documents, &home.path().join("view"));
    let seen = view.place().join(&id).join("letter.txt");
    assert_eq!(fs::read(&seen).expect("read"), b"letter");
    // Something of the person's -- or an app with the directory -- puts a
    // link where the document was. The kernel still holds the name it was
    // told, a regular file: the open reaches the store, which opens the name
    // as it is now and refuses what is no regular file.
    fs::remove_file(&path).expect("removed");
    std::os::unix::fs::symlink(&secret, &path).expect("linked");
    assert_eq!(errno(fs::read(&seen)), Some(libc_eacces()));
    assert_eq!(
        errno(OpenOptions::new().write(true).truncate(true).open(&seen)),
        Some(libc_eacces())
    );
    assert_eq!(fs::read(&secret).expect("read"), b"secret");
    // A directory there, or a named pipe -- which, opened as one, would
    // wait for a writer for ever -- is no document either.
    fs::remove_file(&path).expect("removed");
    fs::create_dir(&path).expect("made");
    assert_eq!(errno(fs::read(&seen)), Some(libc_eacces()));
    fs::remove_dir(&path).expect("removed");
    mknodat(CWD, &path, FileType::Fifo, Mode::from_raw_mode(0o600), 0).expect("made");
    assert_eq!(errno(fs::read(&seen)), Some(libc_eacces()));
    assert_eq!(
        errno(OpenOptions::new().write(true).open(&seen)),
        Some(libc_eacces())
    );
}

/// Verifies: REQ-DOC-7. Technique: scenario. Oracle: invariant.
fn a_name_swapped_while_the_view_reads_it_never_reaches_another_file() {
    let home = common::directory();
    let path = home.path().join("letter.txt");
    fs::write(&path, b"letter").expect("written");
    fs::write(home.path().join("secret.txt"), b"secret").expect("written");
    let link = home.path().join("link");
    std::os::unix::fs::symlink(home.path().join("secret.txt"), &link).expect("linked");
    let pipe = home.path().join("pipe");
    mknodat(CWD, &pipe, FileType::Fifo, Mode::from_raw_mode(0o600), 0).expect("made");
    let documents = table();
    let id = added(&documents, &path, EDITOR, Permissions::READ);
    let view = Served::new(EDITOR, &documents, &home.path().join("view"));
    let seen = view.place().join(&id).join("letter.txt");
    // A thread of the person's swaps the name, at once each time, between
    // the letter, a link to the secret and a named pipe, as fast as it can,
    // while the app reads the document: every read is the letter or
    // refused, never the secret, and none waits on the pipe.
    let stop = Arc::new(AtomicBool::new(false));
    let swapping = {
        let (stop, path) = (Arc::clone(&stop), path.clone());
        std::thread::spawn(move || {
            loop {
                for other in [&link, &pipe] {
                    for _ in 0..2 {
                        exchanged(Name::path(&path), Name::path(other)).expect("swapped");
                    }
                }
                if stop.load(Ordering::SeqCst) {
                    break;
                }
            }
        })
    };
    for _ in 0..2_000 {
        match fs::read(&seen) {
            Ok(read) => assert_eq!(read, b"letter"),
            Err(error) => assert_eq!(
                error.raw_os_error(),
                Some(libc_eacces()),
                "{}",
                atomos_error::said(&error)
            ),
        }
    }
    stop.store(true, Ordering::SeqCst);
    swapping.join().expect("swapped");
    // Swapped back an even number of times: the letter is at its name.
    assert_eq!(fs::read(&path).expect("read"), b"letter");
}

/// Verifies: REQ-DOC-7. Technique: state-transition. Oracle: observation.
fn a_file_renamed_over_the_name_is_the_document_and_a_moved_directory_takes_it_along() {
    let home = common::directory();
    let folder = home.path().join("folder");
    fs::create_dir(&folder).expect("made");
    let path = folder.join("report.txt");
    fs::write(&path, b"version 1").expect("written");
    let documents = table();
    let id = added(&documents, &path, EDITOR, Permissions::READ);
    let view = Served::new(EDITOR, &documents, &home.path().join("view"));
    let seen = view.place().join(&id).join("report.txt");
    assert_eq!(fs::read(&seen).expect("read"), b"version 1");
    // Saved as editors save: written anew beside it, renamed over it.
    let fresh = folder.join(".report.txt.new");
    fs::write(&fresh, b"version 2").expect("written");
    replacement::moved(Name::path(&fresh), Name::path(&path), Existing::Replaced).expect("renamed");
    let mut read = String::new();
    File::open(&seen)
        .expect("opened")
        .read_to_string(&mut read)
        .expect("read");
    assert_eq!(read, "version 2");
    // The folder moved, and a link put where it was: the document is the
    // name in the folder it was made in, wherever that is now.
    let moved = home.path().join("moved");
    replacement::moved(Name::path(&folder), Name::path(&moved), Existing::Replaced).expect("moved");
    fs::create_dir(home.path().join("decoy")).expect("made");
    fs::write(home.path().join("decoy/report.txt"), b"decoy").expect("written");
    std::os::unix::fs::symlink(home.path().join("decoy"), &folder).expect("linked");
    assert_eq!(fs::read(&seen).expect("read"), b"version 2");
}

/// Verifies: REQ-DOC-7. Technique: partition. Oracle: observation.
fn a_document_not_yet_there_is_made_by_its_name_alone() {
    let home = common::directory();
    let folder = home.path().join("folder");
    fs::create_dir(&folder).expect("made");
    let documents = table();
    let target = Target::of_directory(
        &File::open(&folder).expect("opened").into(),
        OsStr::from_bytes(b"new \xff file.txt"),
    )
    .expect("a name");
    let mut random = || Ok(7_u32);
    let id = documents
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .add(
            target,
            false,
            &Principal::Host,
            &[(EDITOR.to_owned(), Permissions::READ | Permissions::WRITE)],
            &mut random,
            &mut Changes::default(),
        )
        .expect("added");
    let view = Served::new(EDITOR, &documents, &home.path().join("view"));
    let directory = view.place().join(&id);
    assert_eq!(names(&directory), Vec::<String>::new());
    let seen = directory.join(OsStr::from_bytes(b"new \xff file.txt"));
    fs::write(&seen, b"made").expect("made");
    assert_eq!(
        fs::read(folder.join(OsStr::from_bytes(b"new \xff file.txt"))).expect("read"),
        b"made"
    );
    // Any other name in the document's directory is refused.
    assert_eq!(
        kind(fs::write(directory.join("other.txt"), b"x")),
        ErrorKind::PermissionDenied
    );
    assert!(!folder.join("other.txt").exists());
}

/// Verifies: REQ-DOC-8. Technique: partition. Oracle: observation.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn nothing_changes_the_tree_a_mode_or_an_owner() {
    let home = common::directory();
    let path = home.path().join("kept.txt");
    fs::write(&path, b"kept").expect("written");
    let documents = table();
    let id = added(
        &documents,
        &path,
        EDITOR,
        Permissions::READ | Permissions::WRITE,
    );
    let view = Served::new(EDITOR, &documents, &home.path().join("view"));
    let directory = view.place().join(&id);
    let seen = directory.join("kept.txt");
    let not_permitted = Some(atomos_syscall_process::Errno::PERM.raw_os_error());
    assert_eq!(errno(fs::remove_file(&seen)), not_permitted);
    assert_eq!(
        errno(replacement::moved(
            Name::path(&seen),
            Name::path(&directory.join("renamed.txt")),
            Existing::Replaced
        )),
        not_permitted
    );
    assert_eq!(
        errno(fs::create_dir(directory.join("folder"))),
        not_permitted
    );
    assert_eq!(
        errno(std::os::unix::fs::symlink(
            "/etc/passwd",
            directory.join("link")
        )),
        not_permitted
    );
    assert_eq!(
        errno(atomos_testkit::links::hard(&seen, directory.join("linked"))),
        not_permitted
    );
    assert_eq!(
        errno(fs::set_permissions(
            &seen,
            fs::Permissions::from_mode(0o777)
        )),
        not_permitted
    );
    assert_eq!(fs::read(&path).expect("read"), b"kept");
    // Nothing is made at the root either.
    assert!(fs::create_dir(view.place().join("folder")).is_err());
}

/// Verifies: REQ-DOC-6. Technique: state-transition. Oracle: observation.
fn a_deleted_document_is_gone_from_the_view() {
    let home = common::directory();
    let path = home.path().join("gone.txt");
    fs::write(&path, b"gone").expect("written");
    let documents = table();
    let id = added(&documents, &path, EDITOR, Permissions::READ);
    let view = Served::new(EDITOR, &documents, &home.path().join("view"));
    let seen = view.place().join(&id).join("gone.txt");
    assert_eq!(fs::read(&seen).expect("read"), b"gone");
    documents
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .delete(&id, &Principal::Host)
        .expect("deleted");
    assert_eq!(kind(fs::read(&seen)), ErrorKind::NotFound);
    // The document went, never the file.
    assert_eq!(fs::read(&path).expect("read"), b"gone");
}

/// Verifies: REQ-DOC-9. Technique: scenario. Oracle: observation.
fn a_view_made_in_the_store_s_namespaces_is_used_in_an_app_s_sibling_ones() {
    // As on the machine: the store makes the view in a user and mount
    // namespace of its own and hands it over detached; the app's side, in
    // sibling namespaces of its own, attaches it and reads, writes and
    // makes the documents through it. Each side is this program started
    // again, each entering its namespaces before its first thread.
    let home = common::directory();
    fs::write(home.path().join("letter.txt"), b"letter").expect("written");
    let program = std::env::current_exe().expect("this program");
    let side = |name: &str, end: UnixStream| {
        atomos_testkit::run::command(&program)
            .arg(name)
            .arg(home.path())
            .stdin(Stdio::from(OwnedFd::from(end)))
            .spawn()
            .expect("started")
    };
    let (theirs, ours) = UnixStream::pair().expect("a pair");
    let store = side(STORE_SIDE, theirs);
    let mut byte = [0_u8; 1];
    let mut received = recvmsg(&ours, &mut byte, RecvFlags::empty()).expect("received");
    let mount = received.descriptors.pop().expect("the view");
    let (theirs, ours) = UnixStream::pair().expect("a pair");
    let app = side(APP_SIDE, theirs);
    sendmsg(&ours, b"v", &[mount.as_fd()], SendFlags::empty()).expect("sent");
    // The app's side holds the view alone: it goes with its namespaces.
    drop(mount);
    assert!(ended(app).success(), "the app's side failed");
    assert!(ended(store).success(), "the store's side failed");
    assert_eq!(
        fs::read(home.path().join("letter.txt")).expect("read"),
        b"written by the app"
    );
    assert_eq!(
        fs::read(home.path().join("made.txt")).expect("read"),
        b"made by the app"
    );
}

/// How `child` ended, waited for -- by its pidfd -- no longer than the
/// store's patience.
fn ended(mut child: Child) -> std::process::ExitStatus {
    assert!(
        atomos_testkit::processes::ended_within(
            child.id(),
            atomos_document_store::service::PATIENCE
        )
        .expect("waited for"),
        "a side never ended"
    );
    child.wait().expect("reaped")
}

/// The store's side: the letter and a document not yet there, made by
/// their names under `home`; the view made in namespaces of its own, handed
/// over on its standard input, and served until it is gone.
#[expect(
    clippy::print_stderr,
    reason = "a side the test starts says why it failed on its standard error, which the test shows with its own; no tool's output (CONTRIBUTING.md §6b)"
)]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn the_store_s_side(home: &Path) -> ExitCode {
    let served = common::entered().map(|()| {
        let documents = Mutex::new(Documents::new());
        let both = Permissions::READ | Permissions::WRITE;
        let folder: OwnedFd = File::open(home).expect("opened").into();
        let mut serial = 0_u32;
        let mut random = || {
            serial += 1;
            Ok(serial)
        };
        for name in ["letter.txt", "made.txt"] {
            let target = Target::of_directory(&folder, OsStr::new(name)).expect("a name");
            documents
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .add(
                    target,
                    false,
                    &Principal::Host,
                    &[(EDITOR.to_owned(), both)],
                    &mut random,
                    &mut Changes::default(),
                )
                .expect("added");
        }
        let owner = common::person();
        let connected = mount::connected(owner.0, owner.1).expect("a view");
        let stdin = std::io::stdin();
        sendmsg(&stdin, b"v", &[connected.mount.as_fd()], SendFlags::empty()).expect("sent");
        drop(connected.mount);
        let device = File::from(connected.device);
        common::served::serve(EDITOR, &device, &documents, &AtomicBool::new(false));
    });
    match served {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("the store's side has no namespaces of its own: {why}");
            ExitCode::FAILURE
        }
    }
}

/// The app's side: the view received on its standard input, attached in
/// namespaces of its own, and its documents read, written and made.
#[expect(
    clippy::print_stderr,
    reason = "a side the test starts says why it failed on its standard error, which the test shows with its own; no tool's output (CONTRIBUTING.md §6b)"
)]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn the_app_s_side(home: &Path) -> ExitCode {
    let used = common::entered().map(|()| {
        let mut byte = [0_u8; 1];
        let mut received =
            recvmsg(std::io::stdin(), &mut byte, RecvFlags::empty()).expect("received");
        let mount = received.descriptors.pop().expect("the view");
        let place = home.join("app's view");
        fs::create_dir(&place).expect("made");
        move_mount_attach(&mount, CWD, &place).expect("attached");
        let letter = place.join("00000001").join("letter.txt");
        assert_eq!(fs::read(&letter).expect("read"), b"letter");
        fs::write(&letter, b"written by the app").expect("written");
        fs::write(place.join("00000002").join("made.txt"), b"made by the app").expect("made");
    });
    match used {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("the app's side has no namespaces of its own: {why}");
            ExitCode::FAILURE
        }
    }
}

/// Verifies: REQ-DOC-4. Technique: fault-injection. Oracle: specification.
///
/// A file on a mount attached nowhere is named by the kernel as if its
/// mount's root were `/`: `dev/null` there reads `/dev/null`. The store
/// reaches that path, finds the machine's own, and refuses the file and
/// the directory as moved, never taking the other for them.
fn a_descriptor_whose_path_names_another_file_is_refused_as_moved() {
    let context = fsopen("tmpfs").expect("a context");
    fsconfig_create(&context).expect("made");
    let detached = fsmount(&context, MountAttributes::NOSUID | MountAttributes::NODEV)
        .expect("mounted nowhere");
    let root = Path::new("/proc/self/fd").join(detached.as_raw_fd().to_string());
    fs::create_dir(root.join("dev")).expect("made");
    fs::write(root.join("dev/null"), b"not the machine's").expect("written");
    let file: OwnedFd = File::open(root.join("dev/null")).expect("opened").into();
    match Target::of_file(&file) {
        Err(Error::Moved(path)) => assert_eq!(path, Path::new("/dev/null")),
        other => panic!("moved, not {other:?}"),
    }
    let directory: OwnedFd = File::open(root.join("dev")).expect("opened").into();
    match Target::of_directory(&directory, OsStr::new("x")) {
        Err(Error::Moved(path)) => assert_eq!(path, Path::new("/dev")),
        other => panic!("moved, not {other:?}"),
    }
}

/// Verifies: REQ-DOC-14. Technique: fault-injection. Oracle: specification.
///
/// A directory of a mount attached nowhere, named `/dev` by the kernel as
/// above: a name an app gives in it is looked up beneath the descriptor,
/// never at that path, and the file the app's view makes is made there --
/// never in the machine's `/dev`, whose `null` the path names.
fn a_name_an_app_gives_is_made_beneath_a_directory_whose_path_names_another() {
    let context = fsopen("tmpfs").expect("a context");
    fsconfig_create(&context).expect("made");
    let detached = fsmount(&context, MountAttributes::NOSUID | MountAttributes::NODEV)
        .expect("mounted nowhere");
    let root = Path::new("/proc/self/fd").join(detached.as_raw_fd().to_string());
    fs::create_dir(root.join("dev")).expect("made");
    let directory: OwnedFd = File::open(root.join("dev")).expect("opened").into();
    let target = Target::beneath(&directory, OsStr::new("null")).expect("not there beneath it");
    assert_eq!(target.path(), Path::new("/dev/null"));
    let documents = table();
    let mut random = || Ok(7_u32);
    let id = documents
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .add(
            target,
            false,
            &Principal::App(EDITOR.to_owned()),
            &[(EDITOR.to_owned(), Permissions::READ | Permissions::WRITE)],
            &mut random,
            &mut Changes::default(),
        )
        .expect("added");
    let home = common::directory();
    let view = Served::new(EDITOR, &documents, &home.path().join("view"));
    fs::write(view.place().join(&id).join("null"), b"made beneath").expect("made");
    assert_eq!(
        fs::read(root.join("dev/null")).expect("read"),
        b"made beneath"
    );
    match Target::beneath(&directory, OsStr::new("null")) {
        Err(Error::Exists(path)) => assert_eq!(path, Path::new("/dev/null")),
        other => panic!("there already, not {other:?}"),
    }
}
