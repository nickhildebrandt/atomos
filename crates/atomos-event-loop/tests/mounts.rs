// SPDX-License-Identifier: Apache-2.0

//! The mount table watched while the test changes it: a file system
//! mounted, made read-only and taken away in a user and mount namespace of
//! the test's own, where the test is root and may mount, and where no mount
//! of the machine reaches. The namespaces are unshared by `main` before any
//! thread is made, which the kernel requires, and the tests run on that
//! thread (`Threads::Main`).

mod common;

use std::os::fd::AsRawFd as _;
use std::path::Path;
use std::process::ExitCode;

use atomos_error::said;
use atomos_event_loop::{EventLoop, FileChange, FileWatch, MountWatch, RegistrationToken};
use atomos_mounts::Mount;
use atomos_syscall::mount::{MountFlags, MountPropagationFlags, UnmountFlags};
use atomos_syscall_process::limit::{Resource, Rlimit};
use atomos_syscall_process::thread::UnshareFlags;
use atomos_test_harness::{Failed, Threads, Trial};

use common::Told;

fn main() -> ExitCode {
    // The tests run on this thread: the namespaces are the process's.
    atomos_test_harness::main(Threads::Main, |arguments| {
        let entered = if arguments.lists() {
            Ok(())
        } else {
            namespaces()
        };
        let trial = |name: &'static str, test: fn()| {
            let entered = entered.clone();
            Trial::test(name, move || {
                entered.map_err(|why| {
                    Failed::from(format!("no namespaces of the test's own: {why}"))
                })?;
                test();
                Ok(())
            })
        };
        vec![
            trial(
                "a_file_system_mounted_changed_and_taken_away_is_told_with_the_table_after_each",
                a_file_system_mounted_changed_and_taken_away_is_told_with_the_table_after_each,
            ),
            trial(
                "a_table_that_cannot_be_read_after_a_change_is_told_as_such_and_the_loop_goes_on",
                a_table_that_cannot_be_read_after_a_change_is_told_as_such_and_the_loop_goes_on,
            ),
            trial(
                "a_watched_directory_s_file_system_unmounted_ends_its_watch",
                a_watched_directory_s_file_system_unmounted_ends_its_watch,
            ),
        ]
    })
}

/// This process, which has no other thread yet, given a user namespace in
/// which it is root, mapped to its user and group, and a mount namespace of
/// its own, every mount in it private: no mount of the machine's changes
/// its table.
fn namespaces() -> Result<(), String> {
    let (user, group) = (
        atomos_syscall::process::geteuid().as_raw(),
        atomos_syscall::process::getegid().as_raw(),
    );
    atomos_syscall_process::thread::unshare(UnshareFlags::NEWUSER | UnshareFlags::NEWNS)
        .map_err(|errno| format!("unshare: {}", said(&errno)))?;
    for (file, written) in [
        ("/proc/self/setgroups", "deny".to_owned()),
        ("/proc/self/uid_map", format!("0 {user} 1")),
        ("/proc/self/gid_map", format!("0 {group} 1")),
    ] {
        std::fs::write(file, written).map_err(|error| format!("{file}: {}", said(&error)))?;
    }
    atomos_syscall::mount::mount_change(
        "/",
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )
    .map_err(|errno| format!("/ made private: {}", said(&errno)))
}

/// A directory of the test's own, and in it a directory to mount on.
fn mount_point() -> (tempfile::TempDir, std::path::PathBuf) {
    let directory = tempfile::Builder::new()
        .prefix("mounts-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory");
    let point = directory.path().join("point");
    std::fs::create_dir(&point).expect("made");
    (directory, point)
}

/// A tmpfs mounted at `point`, its source `source`.
fn mounted(source: &str, point: &Path) {
    atomos_syscall::mount::mount(source, point, "tmpfs", MountFlags::empty(), "size=1M")
        .expect("mounted");
}

/// The mount at `point` in `table`, where it holds one.
fn at<'table>(table: &'table [Mount], point: &Path) -> Option<&'table Mount> {
    table.iter().find(|mount| mount.point == point)
}

/// What a mount watch tells of a change: the table after it, or why it
/// could not be read.
type Table = Result<Vec<Mount>, atomos_mounts::Error>;

/// A loop with a mount watch in it, its tables added to the data
/// dispatched; the watch's registration.
fn watching_the_table() -> (EventLoop<Told<Table>>, RegistrationToken) {
    let event_loop = EventLoop::<Told<Table>>::new().expect("a loop");
    let registration = event_loop
        .handle()
        .insert_source(
            MountWatch::new().expect("watched"),
            |table, told: &mut Told<Table>| told.told.push(table),
        )
        .expect("inserted");
    (event_loop, registration)
}

/// The loop dispatched until a change is told, within the bound of
/// [`common::told_until`]; what was told of it, which is the one change
/// told.
fn told(event_loop: &mut EventLoop<Told<Table>>) -> Table {
    let mut tables = common::told_until(event_loop, |tables| !tables.is_empty());
    assert_eq!(tables.len(), 1, "one change, told once");
    tables.remove(0)
}

/// Verifies: REQ-WATCH-7, REQ-WATCH-8. Technique: scenario. Oracle:
/// observation. A file system mounted, made read-only, then taken away, is
/// told each time with the table as it is after it, and nothing more is
/// told once the watch has left the loop.
fn a_file_system_mounted_changed_and_taken_away_is_told_with_the_table_after_each() {
    let (_directory, point) = mount_point();
    // Made before the table is read: no change in between is missed.
    let (mut event_loop, watching) = watching_the_table();
    let before = atomos_mounts::table().expect("the table");
    assert!(at(&before, &point).is_none());
    mounted("watched", &point);
    let table = told(&mut event_loop).expect("the table");
    let made = at(&table, &point).expect("the mount told");
    assert_eq!(
        (made.kind.as_str(), made.source.to_str()),
        ("tmpfs", Some("watched"))
    );
    assert!(made.options.iter().any(|option| option == "rw"), "{made:?}");
    assert_eq!(table.len(), before.len() + 1);
    atomos_syscall::mount::mount_remount_bind(&point, MountFlags::RDONLY).expect("remounted");
    let table = told(&mut event_loop).expect("the table");
    let changed = at(&table, &point).expect("the mount told");
    assert!(
        changed.options.iter().any(|option| option == "ro"),
        "{changed:?}"
    );
    atomos_syscall::mount::unmount(&point, UnmountFlags::empty()).expect("unmounted");
    let table = told(&mut event_loop).expect("the table");
    assert!(at(&table, &point).is_none());
    assert_eq!(table.len(), before.len());
    // Out of the loop, a change is told to nobody.
    event_loop.handle().remove(watching).expect("taken out");
    mounted("unheard", &point);
    let mut unheard = Told::default();
    common::look(&mut event_loop, &mut unheard);
    assert_eq!(unheard.told.len(), 0);
    atomos_syscall::mount::unmount(&point, UnmountFlags::empty()).expect("unmounted");
}

/// Verifies: REQ-WATCH-7. Technique: state-transition, the table made
/// unreadable. Oracle: observation. A change after which the table cannot
/// be read -- the process holding as many descriptors as it may -- is
/// told with why, and the loop goes on: the next change is told with the
/// table.
fn a_table_that_cannot_be_read_after_a_change_is_told_as_such_and_the_loop_goes_on() {
    let (_directory, point) = mount_point();
    let (mut event_loop, _watching) = watching_the_table();
    let limit = atomos_syscall_process::limit::getrlimit(Resource::Nofile).expect("the limit");
    // The lowest descriptor free: none at or above it may be opened.
    let lowest = std::fs::File::open("/dev/null")
        .map(|file| u64::try_from(file.as_raw_fd()).expect("a descriptor"));
    atomos_syscall_process::limit::setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(lowest.expect("opened")),
            ..limit
        },
    )
    .expect("lowered");
    mounted("unread", &point);
    let unread = told(&mut event_loop);
    atomos_syscall_process::limit::setrlimit(Resource::Nofile, limit).expect("restored");
    assert!(
        matches!(unread, Err(atomos_mounts::Error::Unreadable { .. })),
        "{unread:?}"
    );
    atomos_syscall::mount::unmount(&point, UnmountFlags::empty()).expect("unmounted");
    let table = told(&mut event_loop).expect("the table");
    assert!(at(&table, &point).is_none());
}

/// Verifies: REQ-WATCH-6. Technique: state-transition. Oracle:
/// observation. A watched directory whose file system is unmounted is gone
/// for its watch, which tells its end and leaves the loop.
fn a_watched_directory_s_file_system_unmounted_ends_its_watch() {
    let (_directory, point) = mount_point();
    mounted("ended", &point);
    let mut event_loop = EventLoop::<Told<FileChange>>::new().expect("a loop");
    event_loop
        .handle()
        .insert_source(
            FileWatch::directory(&point).expect("watched"),
            |change, told: &mut Told<FileChange>| told.told.push(change),
        )
        .expect("inserted");
    atomos_syscall::mount::unmount(&point, UnmountFlags::empty()).expect("unmounted");
    assert_eq!(
        common::told_until(&mut event_loop, |told| told.last()
            == Some(&FileChange::Ended)),
        [FileChange::Ended]
    );
    assert_eq!(
        format!("{:?}", event_loop.handle()),
        "LoopHandle { sources: 0, .. }"
    );
}
