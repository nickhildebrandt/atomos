// SPDX-License-Identifier: Apache-2.0

//! The table's tests: which entry an ID is, what is refused, what is
//! shown, the bounds of a read, and the follow on the event loop -- a
//! module of its own, beside the table it holds.

use std::cell::RefCell;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_event_loop::EventLoop;
use atomos_testkit::timeout::Timeout;

use super::{
    APPLICATIONS, DEPTH, Installed, Refusal, current_desktops, directories, existing_above, follow,
    found_program, reads, watched,
};
use crate::keyfile::{self, Locale};

/// An application's entry named `name`, with `more` lines.
fn application(name: &str, more: &str) -> String {
    format!("[Desktop Entry]\nType=Application\nName={name}\nExec=true\n{more}")
}

/// `text` written at `path`, its directories made.
fn written(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    std::fs::write(path, text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// The IDs of `installed`, in order.
fn ids(installed: &Installed) -> Vec<&str> {
    installed.apps().iter().map(super::App::id).collect()
}

/// Verifies: REQ-SEC-20. Technique: partition (an ID in two directories,
/// one hidden above, one refused above, a link, a subdirectory, a name that
/// is no entry's, a name that is no UTF-8, a link to nothing). Oracle:
/// specification (the Desktop Entry Specification's desktop file IDs and
/// `Hidden`; the XDG Base Directory Specification's precedence).
#[test]
fn the_first_directory_s_entry_is_an_id_s_and_a_hidden_or_refused_one_masks_it() {
    let root = tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let home = root.path().join("home");
    let system = root.path().join("system");
    let applications = |data: &Path| data.join(APPLICATIONS);
    written(
        &applications(&home).join("a.desktop"),
        &application("Home A", ""),
    );
    written(
        &applications(&home).join("b.desktop"),
        &application("Gone", "Hidden=true\n"),
    );
    written(&applications(&home).join("c.desktop"), "not an entry\n");
    for name in ["a", "b", "c", "d"] {
        written(
            &applications(&system).join(format!("{name}.desktop")),
            &application(&format!("System {name}"), ""),
        );
    }
    written(
        &applications(&system).join("link.desktop"),
        "[Desktop Entry]\nType=Link\nName=Web\nURL=https://example.org\n",
    );
    written(
        &applications(&system).join("sub").join("e.desktop"),
        &application("E", "Implements=org.example.One;org.example.Two;\n"),
    );
    written(&applications(&system).join("README"), "no entry\n");
    written(
        &applications(&system).join(".desktop"),
        &application("No ID", ""),
    );
    written(
        &applications(&system).join(OsStr::from_bytes(b"\xff.desktop")),
        &application("No UTF-8", ""),
    );
    std::os::unix::fs::symlink(
        root.path().join("nowhere"),
        applications(&system).join("gone.desktop"),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let before = reads();
    let (installed, refused) = Installed::read(&directories(&[&home, &system]));
    assert_eq!(ids(&installed), ["a.desktop", "d.desktop", "sub-e.desktop"]);
    assert_eq!(reads() - before, 7, "each ID's file read once");
    let a = installed.app("a.desktop").unwrap_or_else(|| panic!("a"));
    assert_eq!(a.name(None), "Home A");
    assert_eq!(a.file(), applications(&home).join("a.desktop"));
    assert_eq!(
        installed
            .app("sub-e.desktop")
            .map(|app| app.entry().list(crate::entry::List::Implements)),
        Some(vec![
            "org.example.One".to_owned(),
            "org.example.Two".to_owned()
        ])
    );
    assert!(installed.app("b.desktop").is_none());
    assert!(installed.app("zz.desktop").is_none());
    let said: Vec<String> = refused.iter().map(ToString::to_string).collect();
    assert_eq!(said.len(), 2, "{said:?}");
    assert!(matches!(&refused[0], Refusal::Refused { file, .. } if file.ends_with("c.desktop")));
    assert!(matches!(&refused[1], Refusal::Unread { file, .. } if file.ends_with("gone.desktop")));
    assert!(said[0].contains("is refused"), "{said:?}");
    assert!(said[1].contains("could not be read"), "{said:?}");
}

/// Verifies: REQ-SEC-20. Technique: boundary (the key file's bound, the
/// levels of directories, a file that is no regular one). Oracle:
/// specification (the module's bounds).
#[test]
fn an_entry_past_the_key_file_s_bound_or_too_deep_is_not_read() {
    // Shallow: a socket is bound below it, whose address is bounded.
    let root = atomos_testkit::shallow::directory("installed")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let applications = root.path().join(APPLICATIONS);
    let long = format!(
        "{}\n# {}\n",
        application("Long", ""),
        "x".repeat(keyfile::LONGEST)
    );
    written(&applications.join("long.desktop"), &long);
    let mut deep = applications.clone();
    let mut deepest = applications.clone();
    for level in 0..DEPTH {
        deep = deep.join(format!("l{level}"));
        if level + 2 < DEPTH {
            deepest = deep.clone();
        }
    }
    written(&deep.join("below.desktop"), &application("Below", ""));
    written(&deepest.join("within.desktop"), &application("Within", ""));
    // A socket named as an entry, which an open would not read: a pipe's
    // kind, made without a writer's help.
    let _socket = std::os::unix::net::UnixListener::bind(applications.join("socket.desktop"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (installed, refused) = Installed::read(&[applications]);
    assert_eq!(ids(&installed).len(), 1);
    assert!(ids(&installed)[0].ends_with("within.desktop"));
    assert!(matches!(
        &refused[..],
        [Refusal::TooLong { file }, Refusal::NoFile { file: socket }]
            if file.ends_with("long.desktop") && socket.ends_with("socket.desktop")
    ));
    assert!(refused[0].to_string().contains("longer than"));
    assert!(refused[1].to_string().contains("no regular file"));
}

/// Verifies: R22.6. Technique: decision table (`NoDisplay`, `OnlyShowIn`,
/// `NotShowIn`, both, against the session's desktops in their order).
/// Oracle: specification (GIO's `g_app_info_should_show` and the Desktop
/// Entry Specification's keys).
#[test]
fn an_app_is_shown_as_gio_shows_it() {
    let root = tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let applications = root.path().join(APPLICATIONS);
    for (name, more) in [
        ("plain", ""),
        ("nodisplay", "NoDisplay=true\n"),
        ("only", "OnlyShowIn=GNOME;atomos;\n"),
        ("not", "NotShowIn=atomos;\n"),
        ("both", "OnlyShowIn=GNOME;\nNotShowIn=atomos;\n"),
    ] {
        written(
            &applications.join(format!("{name}.desktop")),
            &application(name, more),
        );
    }
    let (installed, _) = Installed::read(&[applications]);
    let shown = |desktops: &[String]| -> Vec<&str> {
        installed
            .apps()
            .iter()
            .filter(|app| app.shown(desktops))
            .map(super::App::id)
            .collect()
    };
    assert_eq!(
        shown(&current_desktops(Some("atomos"))),
        ["only.desktop", "plain.desktop"]
    );
    assert_eq!(
        shown(&current_desktops(Some("KDE"))),
        ["not.desktop", "plain.desktop"]
    );
    assert_eq!(shown(&[]), ["not.desktop", "plain.desktop"]);
    // The session's first desktop either list names decides.
    assert_eq!(
        shown(&current_desktops(Some("GNOME:atomos"))),
        ["both.desktop", "only.desktop", "plain.desktop"]
    );
    assert_eq!(
        shown(&current_desktops(Some("atomos:GNOME"))),
        ["only.desktop", "plain.desktop"]
    );
    assert_eq!(
        current_desktops(Some("atomos:GNOME::")),
        ["atomos", "GNOME"]
    );
    assert_eq!(current_desktops(None), Vec::<String>::new());
}

/// Verifies: R22.6. Technique: example (a translated name). Oracle:
/// specification (the Desktop Entry Specification's localised keys).
#[test]
fn an_app_s_name_is_read_in_the_locale() {
    let root = tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let applications = root.path().join(APPLICATIONS);
    written(
        &applications.join("files.desktop"),
        &application("Files", "Name[de]=Dateien\n"),
    );
    let (installed, _) = Installed::read(&[applications]);
    let app = &installed.apps()[0];
    let german: Locale = "de_DE.UTF-8"
        .parse()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(app.name(Some(&german)), "Dateien");
    assert_eq!(app.name(None), "Files");
}

/// The loop turned until `holds`, within an answer's time: whether it came.
fn until(event_loop: &mut EventLoop<()>, holds: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + Timeout::Answer.duration();
    while !holds() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        event_loop
            .dispatch(Some(left), &mut ())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    true
}

/// Verifies: R12.4. Technique: state transition (read at once; an entry
/// added; a directory made where there was none; a burst of changes;
/// followed no more once dropped). Oracle: specification (the module:
/// renewed once a dispatch, by the file system's word alone).
#[test]
fn the_table_is_read_again_when_a_directory_changes_and_not_after_it_is_dropped() {
    let root = tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let home = root.path().join("home");
    let system = root.path().join("system");
    std::fs::create_dir_all(&home).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    written(
        &system.join(APPLICATIONS).join("a.desktop"),
        &application("A", ""),
    );
    let mut event_loop =
        EventLoop::<()>::new().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let told: Rc<RefCell<Vec<Vec<String>>>> = Rc::default();
    let kept = Rc::clone(&told);
    let following = follow(
        &event_loop.handle(),
        directories(&[&home, &system]),
        move |installed, _| {
            kept.borrow_mut().push(
                installed
                    .apps()
                    .iter()
                    .map(|app| app.id().to_owned())
                    .collect(),
            );
        },
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(format!("{following:?}").contains("Following"));
    assert_eq!(
        *told.borrow(),
        [vec!["a.desktop".to_owned()]],
        "told at once"
    );
    written(
        &system.join(APPLICATIONS).join("b.desktop"),
        &application("B", ""),
    );
    assert!(until(&mut event_loop, || told.borrow().len() == 2));
    assert_eq!(told.borrow()[1], ["a.desktop", "b.desktop"]);
    // The person's own directory, made where there was none, and its entry.
    written(
        &home.join(APPLICATIONS).join("c.desktop"),
        &application("C", ""),
    );
    assert!(until(&mut event_loop, || {
        told.borrow()
            .last()
            .is_some_and(|last| last.contains(&"c.desktop".to_owned()))
    }));
    // A directory made below one followed, then an entry made in it: the
    // directory is followed once it is there.
    written(
        &system.join(APPLICATIONS).join("sub").join("e.desktop"),
        &application("E", ""),
    );
    assert!(until(&mut event_loop, || {
        told.borrow()
            .last()
            .is_some_and(|last| last.contains(&"sub-e.desktop".to_owned()))
    }));
    written(
        &system.join(APPLICATIONS).join("sub").join("f.desktop"),
        &application("F", ""),
    );
    assert!(until(&mut event_loop, || {
        told.borrow()
            .last()
            .is_some_and(|last| last.contains(&"sub-f.desktop".to_owned()))
    }));
    let before = told.borrow().len();
    drop(following);
    written(
        &system.join(APPLICATIONS).join("d.desktop"),
        &application("D", ""),
    );
    event_loop
        .dispatch(Some(Duration::ZERO), &mut ())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(told.borrow().len(), before, "nothing told once dropped");
}

/// Equivalence: a follow watches each directory an ID is read from --
/// the directories below one too, to [`DEPTH`] -- and, for one not there
/// yet, the nearest directory above it that is there: a data directory
/// not there either is never watched by its own path, which GIO's file
/// monitor would poll.
#[test]
fn a_follow_watches_the_directories_below_and_above_a_missing_one() {
    let root = tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (home, system) = (root.path().join("home"), root.path().join("system"));
    std::fs::create_dir_all(&home).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    written(
        &system.join(APPLICATIONS).join("sub").join("a.desktop"),
        &application("A", ""),
    );
    let mut deep = system.join(APPLICATIONS);
    for level in 0..DEPTH {
        deep = deep.join(format!("level{level}"));
    }
    std::fs::create_dir_all(&deep).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let gone = root.path().join("gone").join("share");
    let seen = watched(&directories(&[&home, &system, &gone]));
    assert_eq!(seen[0], home, "the missing directory's parent");
    assert_eq!(
        seen.last(),
        Some(&root.path().to_path_buf()),
        "a data directory not there, by the nearest directory above it"
    );
    assert!(seen.iter().all(|directory| directory.is_dir()), "{seen:?}");
    assert_eq!(existing_above(Path::new("relative")), None);
    assert!(seen.contains(&system.join(APPLICATIONS)));
    assert!(seen.contains(&system.join(APPLICATIONS).join("sub")));
    assert!(!seen.contains(&deep), "no deeper than IDs are read");
    assert!(!seen.contains(&home.join(APPLICATIONS)));
}

/// Verifies: R12.4. Technique: partition (no `TryExec`, an empty one, the
/// test's own program by its path, a file not executable, a path not
/// there, a name not on `PATH`). Oracle: specification (GIO's
/// `g_app_info_get_all` leaves out an entry whose `TryExec` is not found).
#[test]
fn an_entry_whose_try_exec_is_not_found_is_left_out() {
    let root = tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let own =
        std::env::current_exe().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let plain = root.path().join("plain");
    written(&plain, "not a program");
    let applications = root.path().join(APPLICATIONS);
    for (id, try_exec) in [
        ("none", String::new()),
        ("empty", "TryExec=\n".to_owned()),
        ("own", format!("TryExec={}\n", own.display())),
        ("plain", format!("TryExec={}\n", plain.display())),
        (
            "gone",
            format!("TryExec={}\n", root.path().join("gone").display()),
        ),
        (
            "unnamed",
            "TryExec=atomos-no-program-of-this-name\n".to_owned(),
        ),
    ] {
        written(
            &applications.join(format!("{id}.desktop")),
            &application(id, &try_exec),
        );
    }
    let (installed, refused) = Installed::read(&[applications]);
    assert_eq!(refused.len(), 0, "{refused:?}");
    assert_eq!(
        ids(&installed),
        ["empty.desktop", "none.desktop", "own.desktop"]
    );
    // A name is looked for in each directory of `PATH`, in its order.
    let (bin, other) = (root.path().join("bin"), root.path().join("other"));
    std::fs::create_dir_all(&bin).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    atomos_testkit::executable::write(bin.join("tool"), "#!/bin/sh\n", 0o755);
    let path = std::env::join_paths([&other, &bin])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(found_program(Path::new("tool"), Some(&path)));
    assert!(!found_program(Path::new("tool"), Some(other.as_os_str())));
    assert!(!found_program(Path::new("tool"), None));
}

/// Each directory of `data` joined with `applications`.
#[test]
fn the_directories_are_each_data_directory_s_applications() {
    assert_eq!(
        directories(&[Path::new("/home/a/.local/share"), Path::new("/usr/share")]),
        [
            PathBuf::from("/home/a/.local/share/applications"),
            PathBuf::from("/usr/share/applications"),
        ]
    );
}
