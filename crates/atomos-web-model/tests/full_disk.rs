// SPDX-License-Identifier: Apache-2.0

//! A history cleared on a full file system (the coordinator's ruling of
//! 2026-12-28 on webmodel's review): where the log cannot be written anew,
//! the clear is recorded at its end, so that what was cleared never comes
//! back, and its bytes go at the next change the log can be written anew
//! at; where not even that record can be written, the clear is refused as
//! a whole, nothing cleared.
//!
//! The clears that are recorded are made by a child -- this test again,
//! told by the environment to clear -- which kills itself (`SIGKILL`) right
//! after them: no destructor runs and nothing more is written, and the next
//! start, the parent's, must find what was cleared still gone.
//!
//! The file system is a small tmpfs of the test's own, filled to its last
//! page, in a user and mount namespace where the test is root and may
//! mount one: a disk's free space is too large to fill, and not the test's
//! to fill. The namespaces are unshared by `main` before any thread is
//! made, which the kernel requires; a libtest harness starts its threads
//! first.

mod common;

use std::fs;
use std::io::{ErrorKind, Write as _};
use std::os::unix::process::ExitStatusExt as _;
use std::path::Path;
use std::process::ExitCode;

use atomos_error::said;
use atomos_syscall::mount::{MountFlags, MountPropagationFlags, UnmountFlags};
use atomos_syscall_process::process::{Pid, Signal, kill_process};
use atomos_syscall_process::thread::UnshareFlags;
use atomos_test_harness::{Failed, Threads, Trial};
use atomos_testkit::timeout::Timeout;
use atomos_web_model::address::Site;
use atomos_web_model::history::{Cleared, History, Transition};
use atomos_web_model::moment::{Moment, Span};
use atomos_web_model::session::{Commit, Kind, PageState, Session, TabId};

use common::{entry, holds};

/// The variable that makes this test the child that clears, naming the
/// history's log.
const CHILD: &str = "ATOMOS_WEB_MODEL_FULL_DISK_CHILD";

/// The room the file system has: sixteen pages.
const ROOM: usize = 16 * PAGE;

/// A page of tmpfs, what a file takes of the room at the least.
const PAGE: usize = 4096;

fn main() -> ExitCode {
    if let Some(log) = std::env::var_os(CHILD) {
        cleared_then_killed(Path::new(&log));
    }
    // The one test runs on this thread: the namespaces are the process's.
    atomos_test_harness::main(Threads::Main, |arguments| {
        let entered = if arguments.lists() {
            Ok(())
        } else {
            namespaces()
        };
        vec![Trial::test(
            "a_clear_on_a_full_file_system_is_recorded_or_refused_and_never_undone",
            move || {
                entered.map_err(|why| {
                    Failed::from(format!("no namespaces of the test's own: {why}"))
                })?;
                a_clear_on_a_full_file_system_is_recorded_or_refused_and_never_undone();
                Ok(())
            },
        )]
    })
}

/// This process, which has no other thread yet, given a user namespace in
/// which it is root, mapped to its user and group, and a mount namespace of
/// its own, every mount in it private.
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
        fs::write(file, written).map_err(|error| format!("{file}: {}", said(&error)))?;
    }
    atomos_syscall::mount::mount_change(
        "/",
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )
    .map_err(|errno| format!("/ made private: {}", said(&errno)))
}

/// The child: the history at `log`, on the full file system its parent
/// left, cleared of the visits from 15 to 25 seconds and of the site
/// `c.example`, both clears recorded; then the process killed. A clear
/// answered otherwise panics, and the child ends by that instead.
fn cleared_then_killed(log: &Path) -> ! {
    let mut history = History::open(log)
        .unwrap_or_else(|error| panic!("opened: {}", said(&error)))
        .history;
    let span = Span {
        start: at(15),
        end: at(25),
    };
    assert_eq!(history.clear(span).ok(), Some(Cleared::Recorded));
    let site = Site::named("c.example").expect("a site");
    assert_eq!(history.clear_site(&site).ok(), Some(Cleared::Recorded));
    let this = i32::try_from(std::process::id())
        .ok()
        .and_then(Pid::from_raw)
        .expect("this process's ID");
    kill_process(this, Signal::KILL).expect("killed");
    // A signal a process sends itself is delivered before kill(2)
    // returns: this is never reached, and would end the process without a
    // destructor all the same.
    std::process::abort()
}

/// The moment `seconds` after the epoch.
fn at(seconds: i64) -> Moment {
    Moment::from_seconds(seconds).expect("a moment")
}

/// `host` visited in `tab` at `seconds`, and recorded.
fn visited(session: &mut Session, history: &mut History, tab: TabId, host: &str, seconds: i64) {
    let visit = session
        .commit(
            tab,
            Commit::New(entry(host, host)),
            Transition::Link,
            at(seconds),
        )
        .expect("committed")
        .expect("a kept window's visit");
    history
        .record(&visit)
        .unwrap_or_else(|error| panic!("recorded: {}", said(&error)));
}

/// The current page of `tab` given `title`, and the title recorded.
fn retitled(session: &mut Session, history: &mut History, tab: TabId, title: String) {
    let retitled = session
        .update(tab, Some(title), PageState::default())
        .expect("updated")
        .expect("a kept window's title");
    history
        .retitle(&retitled)
        .unwrap_or_else(|error| panic!("retitled: {}", said(&error)));
}

/// The hosts of `history`'s visits, in order.
fn hosts(history: &History) -> Vec<String> {
    let index = history.index();
    index
        .visits()
        .iter()
        .map(|visited| index.pages()[visited.page].address().text().to_owned())
        .collect()
}

/// The length of the file at `path`.
fn log_length(path: &Path) -> usize {
    usize::try_from(fs::metadata(path).expect("the log").len()).expect("a length")
}

/// The room filled to its last page by the file `filler`.
fn filled(filler: &Path) {
    let mut file = fs::File::create(filler).expect("the filler made");
    let page = vec![0_u8; PAGE];
    for _ in 0..=ROOM / PAGE {
        if let Err(error) = file.write_all(&page) {
            assert_eq!(error.kind(), ErrorKind::StorageFull, "{}", said(&error));
            return;
        }
    }
    panic!("the room took more than it holds");
}

/// Verifies: REQ-SEC-24. Technique: boundary. Oracle: specification.
fn a_clear_on_a_full_file_system_is_recorded_or_refused_and_never_undone() {
    let scratch = tempfile::tempdir().expect("a directory");
    let room = scratch.path().join("room");
    fs::create_dir(&room).expect("made");
    atomos_syscall::mount::mount(
        "room",
        &room,
        "tmpfs",
        MountFlags::empty(),
        format!("mode=0700,size={ROOM}").as_str(),
    )
    .unwrap_or_else(|errno| panic!("the room mounted: {}", said(&errno)));
    let path = room.join("history");
    let filler = room.join("filler");
    let mut session = Session::new();
    let window = session.open_window(Kind::Kept);
    let tab = session.open_tab(window, None, at(0)).expect("a tab");
    let mut history = History::open(&path)
        .unwrap_or_else(|error| panic!("opened: {}", said(&error)))
        .history;
    for (host, seconds) in [("a.example", 10), ("b.example", 20), ("c.example", 30)] {
        visited(&mut session, &mut history, tab, host, seconds);
    }

    // Full: the log cannot be written anew, and its last page has room
    // for the clears' records.
    filled(&filler);
    drop(history);
    let mut child = atomos_testkit::run::command(std::env::current_exe().expect("this test"))
        .env(CHILD, &path)
        .spawn()
        .expect("the child started");
    assert!(
        atomos_testkit::run::ended(&child, Timeout::Start).expect("the child waited for"),
        "the child ends in time"
    );
    let status = child.wait().expect("the child reaped");
    assert_eq!(
        status.signal(),
        Some(Signal::KILL.as_raw()),
        "the child killed itself after both clears were recorded: {status}"
    );
    // The next start: what was cleared stays gone, though the space is not
    // free yet -- the cleared bytes are still on the disk.
    let opened = History::open(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(opened.torn, None);
    let mut history = opened.history;
    assert_eq!(hosts(&history), ["https://a.example/"]);
    assert!(holds(&fs::read(&path).expect("the log read"), "b.example"));
    // A change while the disk is full is appended after the clears.
    visited(&mut session, &mut history, tab, "d.example", 40);
    drop(history);
    let opened = History::open(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(opened.torn, None);
    let mut history = opened.history;
    assert_eq!(
        hosts(&history),
        ["https://a.example/", "https://d.example/"]
    );

    // Room again: the next change writes the log anew without them.
    fs::remove_file(&filler).expect("the filler removed");
    visited(&mut session, &mut history, tab, "e.example", 50);
    assert!(!holds(&fs::read(&path).expect("the log read"), "b.example"));
    assert!(!holds(&fs::read(&path).expect("the log read"), "c.example"));

    // The log's last page filled to its last byte by a title, then the
    // room: not even a clear's record can be written, and the clear is
    // refused whole.
    let before = log_length(&path);
    retitled(&mut session, &mut history, tab, "x".repeat(300));
    // A title record's bytes beside its title's, the same for every title
    // of 256 bytes to 64 KiB, whose length CBOR says in two bytes.
    let overhead = log_length(&path) - before - 300;
    let mut fill = PAGE - log_length(&path) % PAGE;
    while fill < overhead + 256 {
        fill += PAGE;
    }
    retitled(&mut session, &mut history, tab, "y".repeat(fill - overhead));
    assert_eq!(log_length(&path) % PAGE, 0);
    filled(&filler);
    let refused = history
        .clear(Span::ALL)
        .expect_err("a clear nothing can be written of");
    assert!(
        said(&refused).contains("nothing was cleared"),
        "{}",
        said(&refused)
    );
    let kept = [
        "https://a.example/",
        "https://d.example/",
        "https://e.example/",
    ];
    assert_eq!(hosts(&history), kept);
    drop(history);
    let opened = History::open(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(opened.torn, None);
    assert_eq!(hosts(&opened.history), kept);
    drop(opened);
    atomos_syscall::mount::unmount(&room, UnmountFlags::empty())
        .unwrap_or_else(|errno| panic!("the room unmounted: {}", said(&errno)));
}
