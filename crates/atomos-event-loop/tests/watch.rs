// SPDX-License-Identifier: Apache-2.0

//! Files and directories watched as the programs of atomos watch them: a
//! directory of the test's own changed by the test, and the changes its
//! watch tells, in their order, held to what was done.

mod common;

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::Path;
use std::thread;

use atomos_event_loop::{Error, EventLoop, FileChange, FileWatch};
use atomos_syscall_process::Errno;
use atomos_syscall_process::replacement::{self, Attributes, Existing, Name};
use proptest::prelude::{Strategy, prop, prop_assert_eq, prop_oneof, proptest};
use tempfile::TempDir;

use common::Told;

/// A directory of the test's own.
fn scratch() -> TempDir {
    tempfile::Builder::new()
        .prefix("watch-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory")
}

/// `name` as a change's.
fn name(name: &str) -> OsString {
    OsString::from(name)
}

/// A loop with `watch` in it, its changes added to the data dispatched.
fn watching(watch: FileWatch) -> EventLoop<Told<FileChange>> {
    let event_loop = EventLoop::new().expect("a loop");
    event_loop
        .handle()
        .insert_source(watch, |change, told: &mut Told<FileChange>| {
            told.told.push(change);
        })
        .expect("inserted");
    event_loop
}

/// The loop dispatched until the changes told end with `last`, within the
/// bound of [`common::told_until`]; the changes told, `last` among them.
fn told_until(event_loop: &mut EventLoop<Told<FileChange>>, last: &FileChange) -> Vec<FileChange> {
    common::told_until(event_loop, |told| told.last() == Some(last))
}

/// `contents` appended to the file at `path`, opened and closed for it.
fn appended(path: &Path, contents: &[u8]) {
    OpenOptions::new()
        .append(true)
        .open(path)
        .and_then(|mut file| file.write_all(contents))
        .expect("appended");
}

/// The name `from` given to what `to` named, by the one way of moving a
/// name (CONTRIBUTING §5d rule 52).
fn moved(from: &Path, to: &Path) {
    replacement::moved(Name::path(from), Name::path(to), Existing::Replaced).expect("moved");
}

/// `contents` written as the new content of `path` the way a program
/// writes a file of its own: whole, renamed over it.
fn replaced(path: &Path, contents: &[u8]) {
    replacement::replace(
        path,
        Attributes::mode(0o600),
        Existing::Replaced,
        |mut file| file.write_all(contents),
    )
    .expect("replaced");
}

/// Verifies: REQ-WATCH-1, REQ-WATCH-4. Technique: scenario. Oracle:
/// observation. A directory's names made, written, moved and removed are
/// told in the order they were.
#[test]
fn a_directory_s_names_made_written_moved_and_removed_are_told_in_order() {
    let directory = scratch();
    let at = |entry: &str| directory.path().join(entry);
    let mut event_loop = watching(FileWatch::directory(directory.path()).expect("watched"));
    std::fs::write(at("a"), b"first").expect("made");
    appended(&at("a"), b" and more");
    moved(&at("a"), &at("b"));
    std::fs::create_dir(at("d")).expect("made");
    std::fs::remove_dir(at("d")).expect("removed");
    std::fs::remove_file(at("b")).expect("removed");
    assert_eq!(
        told_until(&mut event_loop, &FileChange::Deleted(name("b"))),
        [
            FileChange::Created(name("a")),
            FileChange::Changed(name("a")),
            FileChange::ChangesDone(name("a")),
            FileChange::Changed(name("a")),
            FileChange::ChangesDone(name("a")),
            FileChange::Moved {
                from: name("a"),
                to: name("b"),
            },
            FileChange::Created(name("d")),
            FileChange::Deleted(name("d")),
            FileChange::Deleted(name("b")),
        ]
    );
}

/// Verifies: REQ-WATCH-3. Technique: scenario. Oracle: observation. A
/// file replaced the way atomos writes one -- its new content renamed over
/// it (CONTRIBUTING §5d rule 52) -- is told once, as replaced, and the name
/// it was written under first not at all; removed, as deleted.
#[test]
fn a_file_replaced_the_way_a_replacement_writes_is_told_once_as_replaced() {
    let directory = scratch();
    let path = directory.path().join("preferences");
    std::fs::write(&path, b"old").expect("made");
    let watch = FileWatch::file(&path).expect("watched");
    assert!(format!("{watch:?}").starts_with("FileWatch"));
    let mut event_loop = watching(watch);
    replaced(&path, b"new");
    assert_eq!(
        told_until(&mut event_loop, &FileChange::Replaced(name("preferences"))),
        [FileChange::Replaced(name("preferences"))]
    );
    std::fs::remove_file(&path).expect("removed");
    assert_eq!(
        told_until(&mut event_loop, &FileChange::Deleted(name("preferences"))),
        [FileChange::Deleted(name("preferences"))]
    );
    // Written where there was none: made.
    replaced(&path, b"again");
    assert_eq!(
        told_until(&mut event_loop, &FileChange::Created(name("preferences"))),
        [FileChange::Created(name("preferences"))]
    );
}

/// Verifies: REQ-WATCH-3. Technique: state-transition. Oracle:
/// observation. A watched file moved away is told with its new name, moved
/// back as made, and written as changed; nothing another name of its
/// directory comes to is told.
#[test]
fn a_watched_file_moved_away_and_back_is_told_and_its_neighbours_are_not() {
    let directory = scratch();
    let at = |entry: &str| directory.path().join(entry);
    std::fs::write(at("f"), b"").expect("made");
    let mut event_loop = watching(FileWatch::file(&at("f")).expect("watched"));
    std::fs::write(at("neighbour"), b"x").expect("made");
    moved(&at("f"), &at("g"));
    let away = FileChange::Moved {
        from: name("f"),
        to: name("g"),
    };
    assert_eq!(
        told_until(&mut event_loop, &away),
        std::slice::from_ref(&away)
    );
    std::fs::write(at("other"), b"x").expect("made");
    moved(&at("g"), &at("f"));
    appended(&at("f"), b"x");
    assert_eq!(
        told_until(&mut event_loop, &FileChange::ChangesDone(name("f"))),
        [
            FileChange::Created(name("f")),
            FileChange::Changed(name("f")),
            FileChange::ChangesDone(name("f")),
        ]
    );
}

/// Verifies: REQ-WATCH-2, REQ-WATCH-3. Technique: partition. Oracle:
/// specification. Two names exchanged (`RENAME_EXCHANGE`) are told by a
/// directory's watch as two moves, each to the other's name, and by a
/// file's watch of one of them as its file replaced, once.
#[test]
fn two_names_exchanged_are_two_moves_and_the_watched_file_replaced() {
    let directory = scratch();
    let at = |entry: &str| directory.path().join(entry);
    std::fs::write(at("a"), b"a").expect("made");
    std::fs::write(at("b"), b"b").expect("made");
    let mut names = watching(FileWatch::directory(directory.path()).expect("watched"));
    let mut file = watching(FileWatch::file(&at("b")).expect("watched"));
    replacement::exchanged(Name::path(&at("a")), Name::path(&at("b"))).expect("exchanged");
    let back = FileChange::Moved {
        from: name("b"),
        to: name("a"),
    };
    assert_eq!(
        told_until(&mut names, &back),
        [
            FileChange::Moved {
                from: name("a"),
                to: name("b"),
            },
            back,
        ]
    );
    assert_eq!(
        told_until(&mut file, &FileChange::Replaced(name("b"))),
        [FileChange::Replaced(name("b"))]
    );
}

/// Verifies: REQ-WATCH-4. Technique: boundary. Oracle: observation. Two
/// files written by turns, many times before the loop reads, are told
/// changed once each, then done.
#[test]
fn a_burst_of_writes_to_two_files_is_told_once_for_each() {
    let directory = scratch();
    let at = |entry: &str| directory.path().join(entry);
    let mut first = File::create(at("first")).expect("made");
    let mut second = File::create(at("second")).expect("made");
    let mut event_loop = watching(FileWatch::directory(directory.path()).expect("watched"));
    for _ in 0..100 {
        first.write_all(b"1").expect("written");
        second.write_all(b"2").expect("written");
    }
    drop(first);
    drop(second);
    assert_eq!(
        told_until(&mut event_loop, &FileChange::ChangesDone(name("second"))),
        [
            FileChange::Changed(name("first")),
            FileChange::Changed(name("second")),
            FileChange::ChangesDone(name("first")),
            FileChange::ChangesDone(name("second")),
        ]
    );
}

/// Verifies: REQ-WATCH-5. Technique: boundary, one change past the
/// queue's room. Oracle: observation. The kernel's queue overflowing is
/// told as changes lost, after every change it held, and what follows is
/// told again.
#[test]
fn the_queue_overflowing_is_told_as_changes_lost_after_what_it_held() {
    let room: usize = std::fs::read_to_string("/proc/sys/fs/inotify/max_queued_events")
        .expect("the kernel's bound")
        .trim()
        .parse()
        .expect("a number");
    let directory = scratch();
    let mut event_loop = watching(FileWatch::directory(directory.path()).expect("watched"));
    for number in 0..=room {
        std::fs::create_dir(directory.path().join(number.to_string())).expect("made");
    }
    let told = told_until(&mut event_loop, &FileChange::Lost);
    assert_eq!(told.len(), room + 1);
    for (number, change) in told[..room].iter().enumerate() {
        assert_eq!(change, &FileChange::Created(name(&number.to_string())));
    }
    // What follows is told again.
    std::fs::write(directory.path().join("after"), b"").expect("made");
    assert_eq!(
        told_until(&mut event_loop, &FileChange::ChangesDone(name("after"))),
        [
            FileChange::Created(name("after")),
            FileChange::ChangesDone(name("after")),
        ]
    );
}

/// Verifies: REQ-WATCH-6. Technique: state-transition. Oracle:
/// observation. The watched directory removed, or moved, ends the watch,
/// which leaves the loop -- a file's watch with its directory.
#[test]
fn the_watched_directory_removed_or_moved_ends_the_watch_and_it_leaves_the_loop() {
    let directory = scratch();
    let at = |entry: &str| directory.path().join(entry);
    for (gone, of_a_file) in [("removed", false), ("moved", false), ("removed", true)] {
        let watched = at("watched");
        std::fs::create_dir(&watched).expect("made");
        let watch = if of_a_file {
            FileWatch::file(&watched.join("file"))
        } else {
            FileWatch::directory(&watched)
        };
        let mut event_loop = watching(watch.expect("watched"));
        if gone == "removed" {
            std::fs::remove_dir(&watched).expect("removed");
        } else {
            moved(&watched, &at("elsewhere"));
            std::fs::remove_dir(at("elsewhere")).expect("removed");
        }
        assert_eq!(
            told_until(&mut event_loop, &FileChange::Ended),
            [FileChange::Ended],
            "{gone}, of a file: {of_a_file}"
        );
        assert_eq!(
            format!("{:?}", event_loop.handle()),
            "LoopHandle { sources: 0, .. }"
        );
    }
}

/// Verifies: REQ-WATCH-1. Technique: scenario, renames on another thread
/// as the loop reads (measurement 0448). Oracle: observation. A rename
/// read while it is told -- its two halves on either side of a read -- is
/// still one move, never a name gone and one made.
#[test]
fn a_rename_read_while_it_is_told_is_still_one_move() {
    const RENAMES: usize = 2000;
    let directory = scratch();
    let root = directory.path().to_path_buf();
    std::fs::write(root.join("a"), b"").expect("made");
    let mut event_loop = watching(FileWatch::directory(&root).expect("watched"));
    let renaming = thread::spawn(move || {
        for turn in 0..RENAMES {
            let (from, to) = if turn % 2 == 0 {
                ("a", "b")
            } else {
                ("b", "a")
            };
            moved(&root.join(from), &root.join(to));
        }
        std::fs::create_dir(root.join("done")).expect("made");
    });
    let told = told_until(&mut event_loop, &FileChange::Created(name("done")));
    renaming.join().expect("renamed");
    assert_eq!(told.len(), RENAMES + 1, "{told:?}");
    for (turn, change) in told[..RENAMES].iter().enumerate() {
        let (from, to) = if turn % 2 == 0 {
            ("a", "b")
        } else {
            ("b", "a")
        };
        assert_eq!(
            change,
            &FileChange::Moved {
                from: name(from),
                to: name(to),
            }
        );
    }
}

/// Verifies: REQ-WATCH-10. Technique: boundary, one watch past the
/// instances the kernel allows a user. Oracle: observation. More
/// directories than `max_user_instances` are watched at once in one
/// process -- the thread's watches share one instance -- and a change in
/// any is told to its own watch alone.
#[test]
fn more_directories_than_the_kernel_allows_instances_are_watched_at_once() {
    let instances: usize = std::fs::read_to_string("/proc/sys/fs/inotify/max_user_instances")
        .expect("the kernel's bound")
        .trim()
        .parse()
        .expect("a number");
    let directory = scratch();
    let mut event_loop = EventLoop::<Told<(usize, FileChange)>>::new().expect("a loop");
    for number in 0..=instances {
        let watched = directory.path().join(number.to_string());
        std::fs::create_dir(&watched).expect("made");
        event_loop
            .handle()
            .insert_source(
                FileWatch::directory(&watched).expect("watched"),
                move |change, told: &mut Told<(usize, FileChange)>| {
                    told.told.push((number, change));
                },
            )
            .expect("inserted");
    }
    for number in [0, instances] {
        std::fs::create_dir(directory.path().join(number.to_string()).join("made")).expect("made");
        let made = (number, FileChange::Created(name("made")));
        assert_eq!(
            common::told_until(&mut event_loop, |told| told.last() == Some(&made)),
            std::slice::from_ref(&made)
        );
    }
}

/// Verifies: REQ-WATCH-9. Technique: partition. Oracle: observation. What
/// cannot be watched is refused with the call that refused it and the
/// kernel's answer, or as no file's name.
#[test]
fn what_cannot_be_watched_is_refused_with_its_reason() {
    let directory = scratch();
    let file = directory.path().join("file");
    std::fs::write(&file, b"").expect("made");
    for (path, refused) in [
        (directory.path().join("none"), Errno::NOENT),
        (file.clone(), Errno::NOTDIR),
    ] {
        assert!(
            matches!(
                FileWatch::directory(&path),
                Err(Error::Kernel { call: "inotify_add_watch", errno }) if errno == refused
            ),
            "{path:?}"
        );
    }
    for path in ["/", ".", "", "..", "/srv/.."] {
        assert!(
            matches!(FileWatch::file(Path::new(path)), Err(Error::Unnamed { path: named }) if named == Path::new(path)),
            "{path}"
        );
    }
    assert!(matches!(
        FileWatch::file(&directory.path().join("n".repeat(300))),
        Err(Error::Kernel {
            call: "statx",
            errno: Errno::NAMETOOLONG
        })
    ));
    // A name alone is a file of the working directory.
    assert!(FileWatch::file(Path::new("a-name-of-the-working-directory")).is_ok());
}

/// One change a test makes to the watched directory, of the names it
/// knows, or of one name of the directory beside it.
#[derive(Debug, Clone)]
enum Act {
    /// A file made and written.
    Made(usize),
    /// A file's contents added to.
    Written(usize),
    /// Two files' contents added to by turns, both open.
    Interleaved(usize, usize),
    /// A name moved to another, over what that one held.
    Moved(usize, usize),
    /// A file moved to the directory beside.
    MovedOut(usize),
    /// A file of the directory beside moved in.
    MovedIn(usize),
    /// A file removed.
    Removed(usize),
}

/// The names the acts are of.
const NAMES: [&str; 3] = ["a", "b", "c"];

/// Any act.
fn act() -> impl Strategy<Value = Act> {
    let name = || 0..NAMES.len();
    prop_oneof![
        name().prop_map(Act::Made),
        name().prop_map(Act::Written),
        (name(), name()).prop_map(|(one, other)| Act::Interleaved(one, other)),
        (name(), name()).prop_map(|(from, to)| Act::Moved(from, to)),
        name().prop_map(Act::MovedOut),
        name().prop_map(Act::MovedIn),
        name().prop_map(Act::Removed),
    ]
}

/// `act` done in `watched`, with `beside` the directory beside it, where
/// `present` says it can be; and the changes a watch of `watched` tells
/// of it.
fn done(act: &Act, watched: &Path, beside: &Path, present: &mut [bool; 3]) -> Vec<FileChange> {
    let named = |at: usize| name(NAMES[at]);
    match *act {
        Act::Made(at) if !present[at] => {
            std::fs::write(watched.join(NAMES[at]), b"made").expect("made");
            present[at] = true;
            vec![
                FileChange::Created(named(at)),
                FileChange::Changed(named(at)),
                FileChange::ChangesDone(named(at)),
            ]
        }
        Act::Written(at) if present[at] => {
            appended(&watched.join(NAMES[at]), b"more");
            vec![
                FileChange::Changed(named(at)),
                FileChange::ChangesDone(named(at)),
            ]
        }
        Act::Interleaved(one, other) if present[one] && present[other] && one != other => {
            let open = |at: usize| {
                OpenOptions::new()
                    .append(true)
                    .open(watched.join(NAMES[at]))
                    .expect("opened")
            };
            let (mut first, mut second) = (open(one), open(other));
            for _ in 0..3 {
                first.write_all(b"1").expect("written");
                second.write_all(b"2").expect("written");
            }
            drop(first);
            drop(second);
            vec![
                FileChange::Changed(named(one)),
                FileChange::Changed(named(other)),
                FileChange::ChangesDone(named(one)),
                FileChange::ChangesDone(named(other)),
            ]
        }
        Act::Moved(from, to) if present[from] && from != to => {
            moved(&watched.join(NAMES[from]), &watched.join(NAMES[to]));
            present[from] = false;
            present[to] = true;
            vec![FileChange::Moved {
                from: named(from),
                to: named(to),
            }]
        }
        Act::MovedOut(at) if present[at] => {
            moved(&watched.join(NAMES[at]), &beside.join(NAMES[at]));
            present[at] = false;
            vec![FileChange::Deleted(named(at))]
        }
        Act::MovedIn(at) if !present[at] => {
            std::fs::write(beside.join(NAMES[at]), b"beside").expect("made");
            moved(&beside.join(NAMES[at]), &watched.join(NAMES[at]));
            present[at] = true;
            vec![FileChange::Created(named(at))]
        }
        Act::Removed(at) if present[at] => {
            std::fs::remove_file(watched.join(NAMES[at])).expect("removed");
            present[at] = false;
            vec![FileChange::Deleted(named(at))]
        }
        _ => Vec::new(),
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-WATCH-1, REQ-WATCH-2, REQ-WATCH-4. Technique:
    /// property, a model of the directory's names. Oracle: specification.
    /// Any sequence of files made, written -- alone or two by turns --,
    /// renamed, moved out and in, and removed is told as that sequence,
    /// each rename once as a move, each burst of writes once.
    #[test]
    fn any_sequence_of_changes_is_told_as_that_sequence(acts in prop::collection::vec(act(), 1..24)) {
        let directory = scratch();
        let watched = directory.path().join("watched");
        let beside = directory.path().join("beside");
        std::fs::create_dir(&watched).expect("made");
        std::fs::create_dir(&beside).expect("made");
        let mut event_loop = watching(FileWatch::directory(&watched).expect("watched"));
        let mut present = [false; 3];
        let mut expected: Vec<FileChange> = acts
            .iter()
            .flat_map(|act| done(act, &watched, &beside, &mut present))
            .collect();
        std::fs::create_dir(watched.join("end")).expect("made");
        expected.push(FileChange::Created(name("end")));
        prop_assert_eq!(told_until(&mut event_loop, &FileChange::Created(name("end"))), expected);
    }
}
