// SPDX-License-Identifier: Apache-2.0

//! Waiting for journald to write: the journal's directory watched through
//! inotify, so that the shipper sleeps while nothing is said and wakes as
//! soon as something is. journald writes its files through a mapping,
//! which inotify does not see, and so marks each change with a `ftruncate`
//! of the file to its own size (`journal_file_post_change`), which it does;
//! a file made, put away or removed is seen as itself. A wait is bounded
//! all the same, at rest too, so that a change inotify missed is found by
//! the next look ([`crate::program::LOOK`]).
//!
//! A directory journald has not made yet -- the machine's own under
//! `/var/log/journal` before the journal is first flushed there -- is
//! waited for by a watch of the directory above it, and watched itself
//! from the first wait after it is there, as `atomos-ingress` waits for
//! Kea's.

#![expect(
    clippy::disallowed_types,
    reason = "a watch of its own of a directory, its mask named until 04-servingusers4 takes it onto atomos-event-loop's FileWatch (ci/owners.tsv, roadmap M22.622)"
)]

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::fs::inotify::{self, CreateFlags, Event, WatchFlags};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

/// The most events a wait keeps of those it read away: the first of them,
/// enough to say what woke it.
pub const KEPT: usize = 16;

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
        #[expect(
            clippy::disallowed_methods,
            reason = "a watch of its own of a directory, granted until 04-servingusers4 takes it onto atomos-event-loop's FileWatch (ci/owners.tsv, roadmap M22.622)"
        )]
        let descriptor = inotify::init(CreateFlags::NONBLOCK)?;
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

    /// Until something in the directory changes, or `longest` passes where
    /// it is one: what changed, the first [`KEPT`] of the events inotify told, none where
    /// nothing did. Every event is read away, so that the next wait waits
    /// for what comes after; a directory made meanwhile is watched from now
    /// on.
    ///
    /// # Errors
    ///
    /// Where the instance cannot be waited on or read, or the directory
    /// made meanwhile cannot be watched.
    #[expect(
        clippy::disallowed_methods,
        reason = "a wait of its own over poll(2), standing when the row came, granted until 04-servingusers4 takes it onto the event loop, by 2027-03-26 (ci/owners.tsv, decision 0149)"
    )]
    pub fn waited(&mut self, longest: Option<Duration>) -> Result<Vec<Event>, std::io::Error> {
        let timeout = longest.map(Timespec::from);
        let mut watched = [PollFd::new(&self.descriptor, PollFlags::IN)];
        atomos_syscall::event::poll(&mut watched, timeout.as_ref())?;
        // Whatever it was, the next round reads every file again; what woke
        // the watch is kept to be said.
        let mut woke = Vec::new();
        inotify::drained(&self.descriptor, |event| {
            if woke.len() < KEPT {
                woke.push(event);
            }
        })?;
        self.watched()?;
        Ok(woke)
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::{OsStr, OsString};
    use std::time::Duration;

    use atomos_syscall::fs::inotify::{Event, EventFlags};
    use atomos_testkit::timeout::Timeout;

    use super::{KEPT, Watch};

    /// Whether `woke` tells `mask` of the name `name`.
    fn tells(woke: &[Event], mask: EventFlags, name: &str) -> bool {
        woke.iter().any(|event| {
            event.mask.contains(mask) && event.name.as_deref() == Some(OsStr::new(name))
        })
    }

    /// Verifies: REQ-OBSERVE-354. Technique: state transition (nothing
    /// written, written, read away). Oracle: specification -- inotify(7):
    /// the events of a file made, written and closed, each its mask and
    /// name, `IN_CLOSE_WRITE` told at the file's last close. A watch wakes
    /// as a file in the directory is written, says what woke it, and reads
    /// it away.
    #[test]
    fn a_watch_wakes_when_a_file_in_the_directory_is_written() {
        let temporary = tempfile::tempdir().expect("a directory");
        let mut watch = Watch::of(temporary.path()).expect("watched");
        let woke = watch.waited(Some(Duration::ZERO)).expect("waited");
        assert_eq!(woke, Vec::new(), "woke with nothing written");
        std::fs::write(temporary.path().join("system.journal"), b"a").expect("written");
        // The write is told whole once its file's last close is. A program
        // another test starts meanwhile holds the file open until it
        // executes -- its child got a copy of every descriptor this process
        // held (clone(2), execve(2)) -- and that close is told then, after
        // the file made and written. It is the fork CONTRIBUTING §5d rule 36
        // and measurement 0242 name for a file a test starts; a probe of
        // 2026-12-30 found it here, 247 late closes in 20,000 rounds beside
        // two threads starting programs, none without them, none once the
        // test waits for the close (roadmap M0.653).
        let mut woke = Vec::new();
        while !tells(&woke, EventFlags::CLOSE_WRITE, "system.journal") {
            let more = watch
                .waited(Some(Timeout::Answer.duration()))
                .expect("waited");
            assert_ne!(more, Vec::new(), "the write's last close untold: {woke:?}");
            woke.extend(more);
        }
        assert!(
            tells(&woke, EventFlags::CREATE, "system.journal"),
            "{woke:?}"
        );
        // What was said is read away: nothing more until more is written.
        let woke = watch.waited(Some(Duration::ZERO)).expect("waited");
        assert_eq!(woke, Vec::new(), "woke again with nothing more written");
    }

    /// Verifies: REQ-OBSERVE-354. Technique: boundary (one more name made
    /// than a wake keeps). Oracle: specification -- inotify(7): a directory
    /// made is told by `IN_CREATE | IN_ISDIR`, in the order they were made.
    /// A wake keeps the first of what woke it, and reads every event away.
    #[test]
    fn a_wake_keeps_the_first_of_its_events_and_reads_all() {
        let temporary = tempfile::tempdir().expect("a directory");
        let mut watch = Watch::of(temporary.path()).expect("watched");
        let names: Vec<String> = (0..=KEPT)
            .map(|number| format!("system@{number:02}.journal"))
            .collect();
        for name in &names {
            std::fs::create_dir(temporary.path().join(name)).expect("made");
        }
        let woke = watch
            .waited(Some(Timeout::Answer.duration()))
            .expect("waited");
        let told: Vec<_> = woke
            .iter()
            .map(|event| (event.mask, event.name.clone()))
            .collect();
        let made: Vec<_> = names[..KEPT]
            .iter()
            .map(|name| {
                (
                    EventFlags::CREATE | EventFlags::ISDIR,
                    Some(OsString::from(name)),
                )
            })
            .collect();
        assert_eq!(told, made);
        let woke = watch.waited(Some(Duration::ZERO)).expect("waited");
        assert_eq!(
            woke,
            Vec::new(),
            "woke again: the events past those kept were not read away"
        );
    }

    /// Verifies: REQ-OBSERVE-354. Technique: state transition (not there,
    /// made, written in). Oracle: specification -- inotify(7): a directory
    /// made is told by `IN_CREATE | IN_ISDIR`. A directory not there yet is
    /// waited for from the one above, and watched once made.
    #[test]
    fn a_directory_not_there_yet_is_watched_once_it_is_made() {
        let temporary = tempfile::tempdir().expect("a directory");
        let directory = temporary.path().join("machine");
        let mut watch = Watch::of(&directory).expect("watched above");
        assert!(!watch.watching);
        std::fs::create_dir(&directory).expect("made");
        let woke = watch
            .waited(Some(Timeout::Answer.duration()))
            .expect("waited");
        assert!(
            tells(&woke, EventFlags::CREATE | EventFlags::ISDIR, "machine"),
            "{woke:?}"
        );
        assert!(watch.watching);
        std::fs::write(directory.join("system.journal"), b"a").expect("written");
        let woke = watch
            .waited(Some(Timeout::Answer.duration()))
            .expect("waited");
        assert!(
            tells(&woke, EventFlags::CREATE, "system.journal"),
            "{woke:?}"
        );
    }

    /// Verifies: REQ-OBSERVE-355. Technique: error guessing (neither the
    /// directory nor the one above it there). Oracle: the kernel itself --
    /// `inotify_add_watch(2)`'s `ENOENT`.
    #[test]
    fn a_directory_above_which_nothing_can_be_watched_is_refused() {
        let refused = Watch::of(std::path::Path::new("/nonexistent/above/machine"))
            .map(drop)
            .expect_err("refused");
        assert_eq!(refused.kind(), std::io::ErrorKind::NotFound);
    }

    /// Verifies: REQ-OBSERVE-355. Technique: error guessing (a directory
    /// beneath a file). Oracle: the kernel itself -- `inotify_add_watch(2)`'s
    /// `ENOTDIR`.
    #[test]
    fn a_watch_that_cannot_be_added_says_why() {
        // A file is no directory to watch the making of anything in.
        let temporary = tempfile::tempdir().expect("a directory");
        let file = temporary.path().join("file");
        std::fs::write(&file, b"").expect("written");
        let mut watch = Watch::of(&file).expect("a file is watched as it is");
        assert!(watch.watching);
        assert_eq!(
            watch.waited(Some(Duration::ZERO)).expect("waited"),
            Vec::new()
        );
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
