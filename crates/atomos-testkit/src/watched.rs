// SPDX-License-Identifier: Apache-2.0

//! A state of the file system a test waits for -- a file written, a name
//! taken away, a question put in place -- looked at again each time the
//! kernel says its directory changed (`inotify(7)`), never after a pause
//! (CONTRIBUTING.md §5d rule 44).
//!
//! The directory is watched before the first look, so that a change made
//! between a look and the wait is said all the same; what the kernel says
//! is set aside unread, since the next look is what tells. A directory that
//! cannot be watched because it is gone has nothing left to change in it,
//! and the state is looked at once.

use std::path::Path;
use std::process::Child;
use std::time::{Duration, Instant};

use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::fs::inotify::{self, CreateFlags, WatchFlags};
use atomos_syscall::process::{PidfdFlags, pidfd_ended, pidfd_open};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;

/// Whether `holds` holds within `within`: looked at once, and again each
/// time the kernel says one of `changes` happened in `directory`.
///
/// # Panics
///
/// Where the kernel refuses the watch -- but for a directory that is gone
/// -- or the wait: what a test cannot go on from.
pub fn until(
    directory: &Path,
    changes: WatchFlags,
    within: Duration,
    mut holds: impl FnMut() -> bool,
) -> bool {
    let watch =
        inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK).expect("an inotify descriptor");
    match inotify::add_watch(&watch, directory, changes) {
        Err(Errno::NOENT) => return holds(),
        watched => watched.expect("the directory watched"),
    };
    let deadline = Instant::now() + within;
    let mut drained = [0_u8; 4096];
    while !holds() {
        let said = crate::polled::within(deadline, |left| {
            poll(&mut [PollFd::new(&watch, PollFlags::IN)], Some(left))
        })
        .expect("the directory's changes waited for");
        if said == 0 {
            return false;
        }
        while atomos_syscall::io::read(&watch, &mut drained).is_ok_and(|read| read > 0) {}
    }
    true
}

/// Whether a file is at `path` within `within`: looked for once, and again
/// each time the kernel says a name was made in its directory -- created
/// there, or moved in.
///
/// # Panics
///
/// As [`until`]; and where `path` names nothing in a directory.
#[must_use]
pub fn made(path: &Path, within: Duration) -> bool {
    let directory = path.parent().expect("a path in a directory");
    made_in(directory, within, || path.exists())
}

/// Whether `holds` holds within `within`: looked at once, and again each
/// time the kernel says a name was made in `directory` -- created there,
/// or moved in: a wait for one of several files, or for any of a kind.
///
/// # Panics
///
/// As [`until`].
#[must_use]
pub fn made_in(directory: &Path, within: Duration, holds: impl FnMut() -> bool) -> bool {
    until(
        directory,
        WatchFlags::CREATE | WatchFlags::MOVED_TO,
        within,
        holds,
    )
}

/// What became of a wait for a file a process is to make ([`made_by`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Making {
    /// The file is there.
    Made,
    /// The process ended, and the file is not there.
    Ended,
    /// Neither, within the bound.
    Overrun,
}

/// Whether `process` -- a child of the test's, not yet waited for -- made a
/// file at `path` before it ended, within `within`: looked for once, and
/// again each time the kernel says a name was made in its directory --
/// created there, or moved in -- or that the process ended, its descriptor
/// (`pidfd_open(2)`) readable, and once more at the bound. Each look asks
/// the process's end first, so that a file made before the end is made. A
/// server that makes its socket's name only once it listens -- OpenSSH's
/// connection master links its socket into place after `listen(2)` -- is
/// waited for so, and one that gives up first is told at once, never at the
/// bound.
///
/// # Panics
///
/// As [`until`]; where `path` names nothing in a directory; and where the
/// kernel gives no descriptor of the process -- one already waited for, of
/// no ID any more -- or refuses the wait: what a test cannot go on from.
#[must_use]
pub fn made_by(path: &Path, process: &Child, within: Duration) -> Making {
    let directory = path.parent().expect("a path in a directory");
    let watch =
        inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK).expect("an inotify descriptor");
    inotify::add_watch(&watch, directory, WatchFlags::CREATE | WatchFlags::MOVED_TO)
        .expect("the directory watched");
    let pid = Pid::from_child(process.id()).expect("a child's ID is a process's");
    let ended_descriptor =
        pidfd_open(pid, PidfdFlags::empty()).expect("a descriptor of the process");
    let deadline = Instant::now() + within;
    let mut drained = [0_u8; 4096];
    let mut overrun = false;
    loop {
        // The end asked before the file is looked for: a file made before
        // the process ended is there by the look.
        let ended = pidfd_ended(&ended_descriptor).expect("the process's end asked");
        if path.exists() {
            return Making::Made;
        }
        if ended {
            return Making::Ended;
        }
        if overrun {
            return Making::Overrun;
        }
        let said = crate::polled::within(deadline, |left| {
            poll(
                &mut [
                    PollFd::new(&watch, PollFlags::IN),
                    PollFd::new(&ended_descriptor, PollFlags::IN),
                ],
                Some(left),
            )
        })
        .expect("the directory's changes and the process's end waited for");
        overrun = said == 0;
        while atomos_syscall::io::read(&watch, &mut drained).is_ok_and(|read| read > 0) {}
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_syscall::fs::inotify::WatchFlags;
    use atomos_syscall_process::replacement::{Existing, Name, moved};

    use super::{Making, made, made_by, until};
    use crate::timeout::Timeout;

    /// State transitions, oracle `inotify(7)`: a state that holds at the
    /// first look is not waited for; one a thread makes after the watch
    /// wakes the wait by its change; one nothing makes is given up on at its
    /// bound; a directory that is gone is looked at once.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_state_is_looked_at_again_as_its_directory_changes() {
        let directory =
            crate::shallow::directory("watched").expect("a directory of the test's own");
        let at = directory.path().to_owned();
        let file = at.join("written");
        assert!(until(&at, WatchFlags::CLOSE_WRITE, Duration::ZERO, || true));
        assert!(!until(&at, WatchFlags::CLOSE_WRITE, Duration::ZERO, || {
            file.exists()
        }));
        // The file is written only once the first look has not found it,
        // so that the wait is woken by the change, not by the first look.
        let mut looks = 0;
        let mut writer = None;
        assert!(until(
            &at,
            WatchFlags::CLOSE_WRITE,
            Timeout::Answer.duration(),
            || {
                looks += 1;
                if looks == 1 {
                    let writing = file.clone();
                    writer = Some(std::thread::spawn(move || {
                        std::fs::write(writing, "x").expect("written");
                    }));
                    return false;
                }
                file.exists()
            }
        ));
        writer.expect("started").join().expect("the writer ended");
        assert!(looks >= 2, "looked at again after the change: {looks}");
        let gone = at.join("gone");
        assert!(!until(
            &gone,
            WatchFlags::CREATE,
            Timeout::Answer.duration(),
            || false
        ));
        assert!(until(
            &gone,
            WatchFlags::CREATE,
            Timeout::Answer.duration(),
            || true
        ));
    }

    /// Decision table, oracle `inotify(7)`: a file another thread creates
    /// and one it moves in are each found made; a name nothing makes is
    /// not, at its bound.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_file_created_or_moved_in_is_found_made() {
        let directory = crate::shallow::directory("made").expect("a directory of the test's own");
        let at = directory.path().to_owned();
        let created = at.join("created");
        let target = created.clone();
        let creator = std::thread::spawn(move || std::fs::write(target, "x"));
        assert!(made(&created, Timeout::Answer.duration()));
        creator.join().expect("ended").expect("created");
        let aside = at.join("aside");
        std::fs::write(&aside, "x").expect("written aside");
        let arrived = at.join("moved");
        let destination = arrived.clone();
        let renaming = std::thread::spawn(move || {
            moved(
                Name::path(&aside),
                Name::path(&destination),
                Existing::Replaced,
            )
        });
        assert!(made(&arrived, Timeout::Answer.duration()));
        renaming.join().expect("ended").expect("moved in");
        assert!(!made(&at.join("never"), Duration::ZERO));
    }

    /// Decision table, oracle `pidfd_open(2)` and `inotify(7)`: a process
    /// that makes the file and then ends has made it; one that ends without
    /// it is told ended -- at its end: an overrun is the bound's answer --
    /// and one that neither makes it nor ends is given up on at its bound,
    /// and runs on.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_file_a_process_makes_is_told_from_the_process_s_end() {
        let directory =
            crate::shallow::directory("made-by").expect("a directory of the test's own");
        let at = directory.path().to_owned();
        let socket = at.join("socket");
        let mut maker = crate::run::command("touch")
            .arg(&socket)
            .spawn()
            .expect("touch starts");
        assert_eq!(
            made_by(&socket, &maker, Timeout::Answer.duration()),
            Making::Made
        );
        assert!(maker.wait().expect("touch ends").success());
        let never = at.join("never");
        let mut quitter = crate::run::command("true").spawn().expect("true starts");
        assert_eq!(
            made_by(&never, &quitter, Timeout::Answer.duration()),
            Making::Ended
        );
        assert!(quitter.wait().expect("true ends").success());
        let mut waiter = crate::run::command("cat")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .expect("cat starts");
        assert_eq!(made_by(&never, &waiter, Duration::ZERO), Making::Overrun);
        assert_eq!(waiter.try_wait().expect("asked"), None, "it runs on");
        drop(waiter.stdin.take());
        assert!(waiter.wait().expect("cat ends").success());
    }

    /// State transitions, oracle `inotify(7)` and `pidfd_open(2)`: a file
    /// made, and an end, that come after the first look -- each process
    /// waits for its standard input to end, which a thread ends once it is
    /// started, and then starts a program of its own -- are each told by
    /// the kernel's word, not by a look at the bound.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_file_made_or_an_end_after_the_first_look_wakes_the_wait() {
        let directory =
            crate::shallow::directory("made-later").expect("a directory of the test's own");
        let at = directory.path().to_owned();
        let later = at.join("later");
        for (program, path, wanted) in [
            ("touch", later.clone(), Making::Made),
            ("true", at.join("never"), Making::Ended),
        ] {
            let mut waiting = crate::run::command("xargs")
                .arg(program)
                .arg(&later)
                .stdin(std::process::Stdio::piped())
                .spawn()
                .expect("xargs starts");
            let input = waiting.stdin.take();
            let ending = std::thread::spawn(move || drop(input));
            assert_eq!(
                made_by(&path, &waiting, Timeout::Answer.duration()),
                wanted,
                "{program}"
            );
            ending.join().expect("its input ended");
            assert!(waiting.wait().expect("xargs ends").success());
        }
    }
}
