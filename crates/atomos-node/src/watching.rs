// SPDX-License-Identifier: Apache-2.0

//! Waiting for journald to write: the journal's directory watched through
//! inotify, so that the shipper sleeps while nothing is said and wakes as
//! soon as something is. journald writes its files through a mapping,
//! which inotify does not see, and so marks each change with a `ftruncate`
//! of the file to its own size (`journal_file_post_change`), which it does;
//! a file made, put away or removed is seen as itself. A wait is bounded
//! all the same, so that a change inotify missed is found by the next look.
//!
//! A directory journald has not made yet -- the machine's own under
//! `/var/log/journal` before the journal is first flushed there -- is
//! waited for by a watch of the directory above it, and watched itself
//! from the first wait after it is there, as `atomos-ingress` waits for
//! Kea's.

use std::os::fd::{AsFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::fs::inotify::{self, CreateFlags, WatchFlags};
use atomos_syscall::io;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

/// The journal's directory, watched.
#[derive(Debug)]
pub struct Watch {
    /// The inotify instance.
    descriptor: OwnedFd,
    /// The directory.
    directory: PathBuf,
    /// Whether the directory itself is watched, rather than the one above.
    watching: bool,
}

impl Watch {
    /// A watch of `directory`: every file in it written, made, moved in or
    /// out, or removed -- or of its making, where it is not there yet.
    ///
    /// # Errors
    ///
    /// Where inotify cannot be had, or the kernel watches neither the
    /// directory nor the one above it.
    pub fn of(directory: &Path) -> Result<Self, std::io::Error> {
        let descriptor = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)?;
        let mut watch = Self {
            descriptor,
            directory: directory.to_path_buf(),
            watching: false,
        };
        if !watch.watched()? {
            inotify::add_watch(
                &watch.descriptor,
                directory.parent().unwrap_or(Path::new("/")),
                WatchFlags::CREATE | WatchFlags::MOVED_TO | WatchFlags::ATTRIB,
            )?;
        }
        Ok(watch)
    }

    /// The directory watched, where it is there now and may be read:
    /// whether it is.
    fn watched(&mut self) -> Result<bool, std::io::Error> {
        if self.watching {
            return Ok(true);
        }
        match inotify::add_watch(
            &self.descriptor,
            &self.directory,
            WatchFlags::MODIFY
                | WatchFlags::CREATE
                | WatchFlags::MOVED_TO
                | WatchFlags::MOVED_FROM
                | WatchFlags::DELETE
                | WatchFlags::CLOSE_WRITE,
        ) {
            Ok(_) => {
                self.watching = true;
                Ok(true)
            }
            Err(Errno::NOENT | Errno::ACCESS) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    /// Until something in the directory changes, or `longest` passes:
    /// whether something changed. What inotify said is read away, so that
    /// the next wait waits for what comes after; a directory made meanwhile
    /// is watched from now on.
    ///
    /// # Errors
    ///
    /// Where the instance cannot be waited on, or the directory made
    /// meanwhile cannot be watched.
    pub fn waited(&mut self, longest: Duration) -> Result<bool, std::io::Error> {
        let timeout = Timespec::from(longest);
        let mut watched = [PollFd::new(&self.descriptor, PollFlags::IN)];
        let ready = atomos_syscall::event::poll(&mut watched, Some(&timeout))?;
        // Whatever it was, the next round reads every file again: the
        // events are drained, not read, until none is left.
        let mut drained = [0_u8; 4096];
        while io::read(self.descriptor.as_fd(), &mut drained).is_ok_and(|read| read > 0) {}
        self.watched()?;
        Ok(ready > 0)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_testkit::timeout::Timeout;

    use super::Watch;

    /// State transition of a watch: quiet, woken by a write, quiet again
    /// once what it said is read away. Oracle: inotify(7) -- the kernel
    /// queues a file's events in the calls that cause them, so once a write
    /// has returned all it causes is said. The quiet is looked at as it is,
    /// without a wait (§5d rule 44): nothing is written before the watch's
    /// first look, and after the write's own events were read away nothing
    /// more is, so no load can make an event arrive within a window.
    #[test]
    fn a_watch_wakes_when_a_file_in_the_directory_is_written() {
        let temporary = tempfile::tempdir().expect("a directory");
        let mut watch = Watch::of(temporary.path()).expect("watched");
        assert!(!watch.waited(Duration::ZERO).expect("waited"));
        std::fs::write(temporary.path().join("system.journal"), b"a").expect("written");
        assert!(watch.waited(Timeout::Answer.duration()).expect("waited"));
        // What was said is read away: nothing more until more is written.
        assert!(!watch.waited(Duration::ZERO).expect("waited"));
    }

    #[test]
    fn a_directory_not_there_yet_is_watched_once_it_is_made() {
        let temporary = tempfile::tempdir().expect("a directory");
        let directory = temporary.path().join("machine");
        let mut watch = Watch::of(&directory).expect("watched above");
        assert!(!watch.watching);
        std::fs::create_dir(&directory).expect("made");
        assert!(watch.waited(Timeout::Answer.duration()).expect("waited"));
        assert!(watch.watching);
        std::fs::write(directory.join("system.journal"), b"a").expect("written");
        assert!(watch.waited(Timeout::Answer.duration()).expect("waited"));
    }

    #[test]
    fn a_directory_above_which_nothing_can_be_watched_is_refused() {
        let refused = Watch::of(std::path::Path::new("/nonexistent/above/machine"))
            .map(drop)
            .expect_err("refused");
        assert_eq!(refused.kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn a_watch_that_cannot_be_added_says_why() {
        // A file is no directory to watch the making of anything in.
        let temporary = tempfile::tempdir().expect("a directory");
        let file = temporary.path().join("file");
        std::fs::write(&file, b"").expect("written");
        let mut watch = Watch::of(&file).expect("a file is watched as it is");
        assert!(watch.watching);
        assert!(!watch.waited(Duration::ZERO).expect("waited"));
        watch.watching = false;
        watch.directory = file.join("below");
        let refused = watch.watched().map(drop).expect_err("refused");
        assert_eq!(
            refused.raw_os_error(),
            Some(20),
            "ENOTDIR: {}",
            atomos_error::said(&refused)
        );
    }
}
