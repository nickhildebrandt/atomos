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
use std::time::{Duration, Instant};

use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::fs::inotify::{self, CreateFlags, WatchFlags};
use atomos_syscall_process::Errno;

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
    until(
        directory,
        WatchFlags::CREATE | WatchFlags::MOVED_TO,
        within,
        || path.exists(),
    )
}

/// Whether a file is at `path` within `within`, its directories made first
/// where they are not there yet: each name missing on the way, from the
/// one nearest the root, waited for as [`made`] waits -- a directory not
/// made yet can be watched for nothing.
///
/// # Panics
///
/// As [`made`].
#[must_use]
pub fn made_with_parents(path: &Path, within: Duration) -> bool {
    let deadline = Instant::now() + within;
    let missing: Vec<&Path> = path.ancestors().take_while(|at| !at.exists()).collect();
    missing
        .into_iter()
        .rev()
        .all(|at| made(at, deadline.saturating_duration_since(Instant::now())))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_syscall::fs::inotify::WatchFlags;

    use super::{made, made_with_parents, until};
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
        let moved = at.join("moved");
        let destination = moved.clone();
        let renaming = std::thread::spawn(move || std::fs::rename(aside, destination));
        assert!(made(&moved, Timeout::Answer.duration()));
        renaming.join().expect("ended").expect("moved in");
        assert!(!made(&at.join("never"), Duration::ZERO));
    }

    /// State transitions, oracle `inotify(7)`: a file whose directories
    /// another thread makes one after another is found made -- which of
    /// the maker's steps come before the wait's first look and which while
    /// it waits is the scheduler's, and either way the answer is the same;
    /// one already there is found at once; one beneath a directory nothing
    /// makes is not, at its bound.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_file_is_found_made_with_the_directories_made_on_its_way() {
        let directory =
            crate::shallow::directory("parents").expect("a directory of the test's own");
        let at = directory.path().to_owned();
        let file = at.join("one").join("two").join("written");
        let target = file.clone();
        let maker = std::thread::spawn(move || {
            let parent = target.parent().expect("a parent");
            std::fs::create_dir_all(parent)?;
            std::fs::write(&target, "x")
        });
        assert!(made_with_parents(&file, Timeout::Answer.duration()));
        maker.join().expect("ended").expect("made");
        assert!(made_with_parents(&file, Duration::ZERO), "there: at once");
        assert!(!made_with_parents(
            &at.join("never").join("written"),
            Duration::ZERO
        ));
    }
}
