// SPDX-License-Identifier: Apache-2.0

//! The machine's journal in this boot, read with the journal's one reader
//! of its format -- the shipper's, `atomos_node::journal` -- from both
//! places journald keeps it: what the compositors said
//! ([`crate::claims::renderer`]), and the devices a compositor took
//! ([`crate::injection`]) -- and, for a claim that reads a component's
//! debug lines, from journald's namespace of the diagnostic record beside
//! them ([`Journals::from_now_and_the_record`], decision 0352).
//!
//! [`Journals`] holds where it read to in each directory, so that each
//! read hands over only what journald wrote since the one before -- from
//! the boot's start, or from the moment it was listened from
//! ([`Journals::from_now`]), with no entry before it read at all -- and
//! [`Journals::first`] waits for an entry the way a reader of the journal
//! does (`sd_journal_wait(3)`): woken by inotify each time journald writes
//! or makes a file of the directories, never by a clock's polling, for at
//! most the bound it is given.

#![expect(
    clippy::disallowed_types,
    reason = "a watch of its own of the journal's directories, its mask named until 03-watchkinds takes it onto atomos-event-loop's FileWatch (ci/owners.tsv, roadmap M22.622)"
)]

use std::collections::BTreeSet;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use atomos_node::journal::Journal;
use atomos_node::journal::cursor::Cursor;
use atomos_node::journal::file::Entry;
use atomos_syscall::event::{self, PollFd, PollFlags};
use atomos_syscall::fs::inotify::{self, CreateFlags, WatchFlags};
use atomos_syscall::malformed::Unreadable;
use atomos_syscall::time::{ClockId, Timespec, clock_gettime};
use atomos_syscall_process::Errno;
use atomos_uuid::Uuid;

use crate::machine::{self, Machine};

/// The file whose line is the machine's identity, which names its
/// journal's directory.
pub const MACHINE_ID: &str = "/etc/machine-id";

/// The file whose line is this boot's identity.
pub const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";

/// Where journald keeps a machine's journal: on its storage, and in memory
/// until the storage is there, or where the journal is kept in memory
/// alone.
pub const JOURNALS: [&str; 2] = ["/var/log/journal", "/run/log/journal"];

/// journald's namespace of the diagnostic record (decision 0352), where a
/// machine whose image raises a component's detail keeps its debug lines:
/// in each of [`JOURNALS`], the directory named by the machine's identity
/// and it (`<machine-id>.atomos-record`), where it keeps one.
pub const RECORD: &str = "atomos-record";

/// The most entries one batch of the reader hands over: the compositor's
/// lines, a few dozen a start, fit in the first.
pub const BATCH: usize = 1024;

/// The most batches read of one directory at a time: a bound on a journal
/// journald writes faster than it is read, far above any machine's whole
/// journal (each batch reads up to [`atomos_node::journal::PASSED_OVER`]
/// times [`BATCH`] entries).
pub const BATCHES: usize = 4096;

/// Why the journal was not read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The machine's or the boot's identity could not be read.
    #[error(transparent)]
    Machine(#[from] machine::Error),
    /// The boot's identity is no boot id.
    #[error("{BOOT_ID} holds no boot id: {0:?}")]
    NoBoot(String),
    /// The machine keeps no journal directory.
    #[error("the machine keeps no journal in {} or {}", JOURNALS[0], JOURNALS[1])]
    NoJournal,
    /// The clock, the directories' watch or the wait for it failed.
    #[error("the journal could not be waited for")]
    Waited(#[source] Errno),
    /// What the directories' watch told could not be read.
    #[error("what the journal's watch told could not be read")]
    Unread(#[source] Unreadable),
}

/// What a read handed over.
#[derive(Debug, Default)]
pub struct Held {
    /// The entries selected, oldest first.
    pub entries: Vec<Entry>,
    /// What of the journal could not be read, a line each.
    pub unread: Vec<String>,
}

/// What a wait for an entry came to.
#[derive(Debug, Default)]
pub struct Waited {
    /// The first entry selected, where one came within the bound.
    pub entry: Option<Entry>,
    /// What of the journal could not be read while it was waited for, a
    /// line each, once each.
    pub unread: Vec<String>,
}

/// The machine's journal in this boot from a moment on -- its start, or
/// when it was listened to -- and where each of its directories was read
/// to.
#[derive(Debug)]
pub struct Journals {
    boot: [u8; 16],
    since_us: u64,
    directories: Vec<(String, PathBuf, Journal, Cursor)>,
    unread: BTreeSet<String>,
}

impl Journals {
    /// The journal of `machine` in this boot, nothing of it read yet.
    ///
    /// # Errors
    ///
    /// [`Error`] where the machine's or the boot's identity does not read,
    /// or it keeps no journal directory at all.
    pub fn of(machine: &Machine) -> Result<Self, Error> {
        Self::kept(machine, false)
    }

    /// The journal of `machine` in this boot, and its diagnostic record
    /// ([`RECORD`]) where `record` and it keeps one, nothing of them read
    /// yet.
    fn kept(machine: &Machine, record: bool) -> Result<Self, Error> {
        let machine_id = machine.text(MACHINE_ID)?;
        let machine_id = machine_id.trim();
        let boot = machine.text(BOOT_ID)?;
        // The kernel writes the boot's id as a UUID's text, in lower case.
        let boot = Uuid::read_lower_case(boot.trim())
            .map_err(|_| Error::NoBoot(boot.trim().to_owned()))?
            .bytes();
        let mut kept: Vec<String> = JOURNALS
            .iter()
            .map(|journals| format!("{journals}/{machine_id}"))
            .collect();
        if record {
            kept.extend(
                JOURNALS
                    .iter()
                    .map(|journals| format!("{journals}/{machine_id}.{RECORD}")),
            );
        }
        let directories: Vec<(String, PathBuf, Journal, Cursor)> = kept
            .into_iter()
            .filter_map(|directory| {
                let path = machine.path(&directory);
                let journal = Journal::of(&path);
                path.is_dir()
                    .then(|| (directory, path, journal, Cursor::default()))
            })
            .collect();
        if directories.is_empty() {
            return Err(Error::NoJournal);
        }
        Ok(Self {
            boot,
            since_us: 0,
            directories,
            unread: BTreeSet::new(),
        })
    }

    /// The journal of `machine` from now on: each directory's files looked
    /// at and every entry they hold passed, unread, and of what journald
    /// writes after, only what it received from now on by the boot's clock
    /// (`CLOCK_MONOTONIC`, its `__MONOTONIC_TIMESTAMP`) -- so that an entry
    /// journald copies from memory to the storage later is no new one.
    ///
    /// # Errors
    ///
    /// As [`Journals::of`], and [`Error::Waited`] where the clock does not
    /// read.
    pub fn from_now(machine: &Machine) -> Result<Self, Error> {
        let now = clock_gettime(ClockId::Monotonic).map_err(Error::Waited)?;
        Self::since(machine, microseconds(now))
    }

    /// The journal of `machine` from the boot's moment `since_us`, in
    /// microseconds of its `CLOCK_MONOTONIC`, as [`Journals::from_now`]
    /// takes it from now.
    ///
    /// # Errors
    ///
    /// As [`Journals::of`].
    pub fn since(machine: &Machine, since_us: u64) -> Result<Self, Error> {
        Ok(Self::of(machine)?.listened_from(since_us))
    }

    /// The journal of `machine` and its diagnostic record ([`RECORD`]),
    /// where it keeps one, from now on, as [`Journals::from_now`] takes the
    /// journal: the debug lines of a component whose detail its image
    /// raises, read beside the journal's entries.
    ///
    /// # Errors
    ///
    /// As [`Journals::from_now`].
    pub fn from_now_and_the_record(machine: &Machine) -> Result<Self, Error> {
        let now = clock_gettime(ClockId::Monotonic).map_err(Error::Waited)?;
        Ok(Self::kept(machine, true)?.listened_from(microseconds(now)))
    }

    /// These journals from the boot's moment `since_us` on, each
    /// directory's files looked at and every entry they hold passed.
    fn listened_from(mut self, since_us: u64) -> Self {
        self.since_us = since_us;
        for (_, _, journal, cursor) in &mut self.directories {
            self.unread.extend(journal.looked_at());
            *cursor = journal.end();
        }
        self
    }

    /// The entries of this boot `wanted` selects that journald wrote since
    /// the last read -- since the start, or the moment listened from, for
    /// the first -- oldest first, read `batch` entries a time and in
    /// `batches` at most a directory: [`BATCH`] and [`BATCHES`] on a
    /// machine.
    pub fn read(
        &mut self,
        wanted: &dyn Fn(&Entry) -> bool,
        (batch, batches): (usize, usize),
    ) -> Held {
        let (boot, since_us) = (self.boot, self.since_us);
        let selected =
            |entry: &Entry| entry.boot_id == boot && entry.monotonic >= since_us && wanted(entry);
        let mut held = Held::default();
        for (directory, _, journal, cursor) in &mut self.directories {
            held.unread.extend(journal.looked_at());
            let mut read_batches = 0;
            loop {
                let read = journal.after(cursor, batch, &selected);
                held.unread.extend(read.said);
                held.entries.extend(read.entries);
                *cursor = read.cursor;
                read_batches += 1;
                if !read.more {
                    break;
                }
                if read_batches == batches {
                    held.unread.push(format!(
                        "{directory}: not read to its end within {batches} batches"
                    ));
                    break;
                }
            }
        }
        // The two directories hold an entry once: journald moves what it
        // kept in memory to the storage.
        held.entries.sort_by_key(|entry| entry.realtime);
        held
    }

    /// The first entry of this boot `wanted` selects, waited for at most
    /// `bound` ([`Journals::selected`]); the others it read with it are
    /// passed over.
    ///
    /// # Errors
    ///
    /// [`Error::Waited`] where inotify refused the watch or the wait, and
    /// [`Error::Unread`] where what it told could not be read.
    pub fn first(
        &mut self,
        wanted: &dyn Fn(&Entry) -> bool,
        bound: Duration,
    ) -> Result<Waited, Error> {
        let (entries, unread) = self.selected(wanted, bound)?;
        Ok(Waited {
            entry: entries.into_iter().next(),
            unread,
        })
    }

    /// The entries of this boot `wanted` selects, oldest first, waited for
    /// at most `bound` until there is one: among what journald wrote since
    /// the last read -- since the start, or the moment listened from, for
    /// the first -- and then among what it writes, read each time inotify
    /// tells that journald wrote or made a file of the directories; every
    /// entry selected by the read that found the first, none passed over;
    /// and what of the journal could not be read meanwhile. No entry, where
    /// none came within the bound.
    ///
    /// The directories are watched before they are read, so that nothing
    /// journald writes between the read and the wait goes unheard; journald
    /// tells a write it made through its map of the file by truncating the
    /// file to its length (`journal_file_post_change`), within a quarter of
    /// a second of it. A directory gone before it was watched -- the
    /// memory's, which journald removes once it moved it to the storage --
    /// is watched no more.
    ///
    /// # Errors
    ///
    /// [`Error::Waited`] where inotify refused the watch or the wait, and
    /// [`Error::Unread`] where what it told could not be read.
    pub fn selected(
        &mut self,
        wanted: &dyn Fn(&Entry) -> bool,
        bound: Duration,
    ) -> Result<(Vec<Entry>, Vec<String>), Error> {
        let started = Instant::now();
        let watch = self.watched().map_err(Error::Waited)?;
        let mut unread = std::mem::take(&mut self.unread);
        let entries = loop {
            let held = self.read(wanted, (BATCH, BATCHES));
            unread.extend(held.unread);
            if !held.entries.is_empty() {
                break held.entries;
            }
            let left = bound.saturating_sub(started.elapsed());
            if left.is_zero() || !told(&watch, left)? {
                break Vec::new();
            }
        };
        Ok((entries, unread.into_iter().collect()))
    }

    /// An inotify descriptor that tells each file of the directories
    /// written, made or moved in.
    fn watched(&self) -> Result<OwnedFd, Errno> {
        #[expect(
            clippy::disallowed_methods,
            reason = "a watch of its own of the journal's directories, granted until 03-watchkinds takes it, with its test's access watch, onto atomos-event-loop's FileWatch (ci/owners.tsv, roadmap M22.622)"
        )]
        let watch = inotify::init(CreateFlags::NONBLOCK)?;
        for (_, path, _, _) in &self.directories {
            inotify::add_watch(
                &watch,
                path.as_path(),
                WatchFlags::MODIFY | WatchFlags::CREATE | WatchFlags::MOVED_TO,
            )
            .map(drop)
            .or_else(gone)?;
        }
        Ok(watch)
    }
}

/// Nothing, where the watch was refused for its directory being gone.
fn gone(error: Errno) -> Result<(), Errno> {
    (error == Errno::NOENT).then_some(()).ok_or(error)
}

/// `time` in whole microseconds.
pub(crate) fn microseconds(time: Timespec) -> u64 {
    let nanoseconds = i128::from(time.tv_sec) * 1_000_000_000 + i128::from(time.tv_nsec);
    u64::try_from(nanoseconds / 1_000).unwrap_or(0)
}

/// Whether `watch` told anything within `left`: what it told read away,
/// so that the next wait waits for what comes after.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted until 03-watchkinds takes it onto atomos-event-loop's FileWatch, by 2027-03-26 (ci/owners.tsv, decision 0149)"
)]
fn told(watch: &OwnedFd, left: Duration) -> Result<bool, Error> {
    let mut ready = [PollFd::new(watch, PollFlags::IN)];
    // Readable, or `left` passed: what was told is read either way, and a
    // descriptor that does not wait has nothing where nothing was.
    let _ready = event::poll(&mut ready, Some(&Timespec::from(left))).map_err(Error::Waited)?;
    Ok(inotify::drained(watch, drop).map_err(Error::Unread)? > 0)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use atomos_node::journal::file::{Entry, File};
    use atomos_syscall::fs::inotify::{self, CreateFlags, WatchFlags};
    use atomos_syscall::malformed::Unreadable;
    use atomos_syscall_process::Errno;
    use atomos_uuid::Uuid;

    use super::{BATCH, BATCHES, BOOT_ID, Error, JOURNALS, Journals, MACHINE_ID};
    use crate::machine::Machine;

    /// The machine's identity, which names its journal's directories.
    const MACHINE: &str = "0fec05e2f2524efb82411d5b5587b4a5";

    /// The boot of the fixture's first entry, as the kernel writes it, and
    /// that entry's sequence number.
    fn first_of(bytes: &[u8]) -> (String, u64) {
        let mut file = File::open(bytes).expect("a journal file");
        let entry = file.entry(0).expect("an entry");
        (Uuid::from_bytes(entry.boot_id).to_string(), entry.seqnum)
    }

    /// The machine under `root` in the boot `boot`, its storage's journal
    /// directory made, empty: where it is.
    fn laid_out(root: &Path, boot: &str) -> (Machine, PathBuf) {
        let machine = Machine::under(root);
        let random = machine.path(BOOT_ID);
        std::fs::create_dir_all(random.parent().expect("a directory")).expect("made");
        std::fs::write(random, format!("{boot}\n")).expect("written");
        std::fs::create_dir_all(machine.path("/etc")).expect("made");
        std::fs::write(machine.path(MACHINE_ID), format!("{MACHINE}\n")).expect("written");
        let journal = machine.path(&format!("{}/{MACHINE}", JOURNALS[0]));
        std::fs::create_dir_all(&journal).expect("made");
        (machine, journal)
    }

    /// An entry is read once: each read hands over what journald wrote
    /// since the read before; and the first entry waited for is found at
    /// once where it is written already, none where none is selected
    /// within the bound.
    ///
    /// Verifies: decision 0263's amendment of 2026-12-26. Technique:
    /// state-transition. Oracle: journald's own file.
    #[test]
    fn each_read_hands_over_what_was_written_since_and_a_written_entry_is_found_at_once() {
        let directory = tempfile::tempdir().expect("a directory");
        let written = atomos_testkit::journal_files::ARCHIVED;
        let (boot, first) = first_of(written);
        let (machine, journal) = laid_out(directory.path(), &boot);
        let mut journals = Journals::of(&machine).expect("a journal");
        let nothing = journals.read(&|_| true, (BATCH, BATCHES));
        assert!(nothing.entries.is_empty(), "nothing is written yet");
        std::fs::write(journal.join("system.journal"), written).expect("written");
        let held = journals.read(&|_| true, (BATCH, BATCHES));
        assert!(held.unread.is_empty(), "{:?}", held.unread);
        assert_eq!(held.entries.first().map(|entry| entry.seqnum), Some(first));
        let again = journals.read(&|_| true, (BATCH, BATCHES));
        assert!(again.entries.is_empty(), "an entry is handed over once");
        // Found at once where it is written, from a reader of its own.
        let wanted = |entry: &Entry| entry.seqnum == first;
        let found = Journals::of(&machine)
            .expect("a journal")
            .first(&wanted, atomos_testkit::timeout::Timeout::Answer.duration())
            .expect("waited");
        assert_eq!(found.entry.map(|entry| entry.seqnum), Some(first));
        assert!(found.unread.is_empty(), "{:?}", found.unread);
        // Every entry of the read that found the first, none passed over:
        // a reader that waits for a program's entries one after the other
        // loses none written together.
        let (every, unread) = Journals::of(&machine)
            .expect("a journal")
            .selected(
                &|_| true,
                atomos_testkit::timeout::Timeout::Answer.duration(),
            )
            .expect("waited");
        assert!(unread.is_empty(), "{unread:?}");
        assert_eq!(
            every.iter().map(|entry| entry.seqnum).collect::<Vec<_>>(),
            held.entries
                .iter()
                .map(|entry| entry.seqnum)
                .collect::<Vec<_>>()
        );
        assert!(every.len() > 1, "{every:?}");
        // None selected: none, once the bound passed.
        let none = Journals::of(&machine)
            .expect("a journal")
            .first(&|_| false, Duration::ZERO)
            .expect("waited");
        assert!(none.entry.is_none(), "{none:?}");
    }

    /// Listened to from a moment, the journal hands over nothing its files
    /// held then, and of what journald writes after, only what it received
    /// from that moment on by the boot's clock.
    ///
    /// Verifies: decision 0263's amendment of 2026-12-26 (a device's word
    /// read from just before it was made). Technique: state-transition, a
    /// boundary at the moment. Oracle: journald's own files, the second
    /// received after the first.
    #[test]
    fn listened_to_from_a_moment_the_journal_hands_over_only_what_came_after() {
        let directory = tempfile::tempdir().expect("a directory");
        let archived = atomos_testkit::journal_files::ARCHIVED;
        let active = atomos_testkit::journal_files::ACTIVE;
        let (boot, _) = first_of(archived);
        let (machine, journal) = laid_out(directory.path(), &boot);
        std::fs::write(journal.join("system.journal"), archived).expect("written");
        let mut from_the_start = Journals::since(&machine, 0).expect("a journal");
        let mut from_the_end = Journals::since(&machine, u64::MAX).expect("a journal");
        std::fs::write(journal.join("user-1000.journal"), active).expect("written");
        let mut file = File::open(archived).expect("a journal file");
        let newest = file.entry(7).expect("its last entry").realtime;
        let found = from_the_start
            .first(
                &|_| true,
                atomos_testkit::timeout::Timeout::Answer.duration(),
            )
            .expect("waited");
        assert!(
            found
                .entry
                .as_ref()
                .is_some_and(|entry| entry.realtime > newest),
            "{found:?}"
        );
        let none = from_the_end
            .first(&|_| true, Duration::ZERO)
            .expect("waited");
        assert!(none.entry.is_none(), "{none:?}");
        // The machine's own clock, read.
        assert!(Journals::from_now(&machine).is_ok());
    }

    /// An entry journald writes while the reader waits wakes it: the file
    /// is written only once the reader read the directory and found
    /// nothing, and it is found.
    ///
    /// Verifies: decision 0263's amendment of 2026-12-26. Technique:
    /// state-transition, the write forced after the first read. Oracle:
    /// journald's own file.
    #[test]
    fn an_entry_written_while_the_reader_waits_wakes_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let written = atomos_testkit::journal_files::ARCHIVED;
        let (boot, first) = first_of(written);
        let (machine, journal) = laid_out(directory.path(), &boot);
        // The directory's listing closed tells that the reader read it.
        #[expect(
            clippy::disallowed_methods,
            reason = "the test's own watch of the listing's close, granted until 03-watchkinds' access watch takes it onto atomos-event-loop's FileWatch (ci/owners.tsv, roadmap M22.622)"
        )]
        let listed = inotify::init(CreateFlags::empty()).expect("inotify");
        inotify::add_watch(&listed, journal.as_path(), WatchFlags::CLOSE_NOWRITE).expect("watched");
        let writer = std::thread::spawn(move || {
            let mut buffer = [0_u8; 4096];
            let told = inotify::read_events(&listed, &mut buffer).expect("told");
            assert!(
                told.iter()
                    .all(|event| event.mask.contains(inotify::EventFlags::CLOSE_NOWRITE)),
                "{told:?}"
            );
            std::fs::write(journal.join("system.journal"), written).expect("written");
        });
        let wanted = |entry: &Entry| entry.seqnum == first;
        let found = Journals::of(&machine)
            .expect("a journal")
            .first(&wanted, atomos_testkit::timeout::Timeout::Answer.duration())
            .expect("waited");
        writer.join().expect("written");
        assert_eq!(found.entry.map(|entry| entry.seqnum), Some(first));
    }

    /// The boot's identity is read as the kernel writes it alone -- a
    /// UUID's text in lower case, the file's newline after it: the same
    /// sixteen bytes without hyphens, in upper case or a character short
    /// are no boot id, and are said as they stand.
    ///
    /// Verifies: decision 0263's amendment of 2026-12-26. Technique:
    /// partition. Oracle: specification (the kernel's
    /// `/proc/sys/kernel/random/boot_id`, `random(4)`, and the journal's
    /// `_BOOT_ID` it is matched with).
    #[test]
    fn a_boot_id_is_read_as_the_kernel_writes_it_and_nothing_else() {
        let boot = "fab35aa1-059f-4d78-8b8d-5abf2eddb9bc";
        for (written, read) in [
            (boot.to_owned(), true),
            (boot.replace('-', ""), false),
            (boot.to_ascii_uppercase(), false),
            (boot[..35].to_owned(), false),
            (format!("{{{boot}}}"), false),
        ] {
            let directory = tempfile::tempdir().expect("a directory");
            let (machine, _) = laid_out(directory.path(), &written);
            match Journals::of(&machine) {
                Ok(journals) => {
                    assert!(read, "{written:?} was read");
                    assert_eq!(journals.boot, Uuid::read(boot).expect("a boot id").bytes());
                }
                Err(Error::NoBoot(said)) => {
                    assert!(!read && said == written, "{written:?}: {said:?}");
                }
                Err(error) => panic!("{written:?}: {}", atomos_error::said(&error)),
            }
        }
    }

    /// A directory gone before it was watched -- the memory's, which
    /// journald removes once it moved it to the storage -- is waited for no
    /// more, and what could not be read of it is said; a machine that
    /// keeps no journal is said so.
    #[test]
    fn a_directory_gone_is_said_unread_and_a_machine_without_a_journal_so() {
        let directory = tempfile::tempdir().expect("a directory");
        let (machine, journal) = laid_out(directory.path(), "fab35aa1-059f-4d78-8b8d-5abf2eddb9bc");
        let mut journals = Journals::of(&machine).expect("a journal");
        std::fs::remove_dir(&journal).expect("removed");
        let gone = journals.first(&|_| true, Duration::ZERO).expect("waited");
        assert!(gone.entry.is_none());
        assert_eq!(gone.unread.len(), 1, "{:?}", gone.unread);
        assert!(
            gone.unread[0].starts_with("the journal's directory "),
            "{:?}",
            gone.unread
        );
        assert_eq!(
            Journals::of(&machine)
                .map(drop)
                .map_err(|error| error.to_string()),
            Err("the machine keeps no journal in /var/log/journal or /run/log/journal".to_owned())
        );
        assert_eq!(
            atomos_error::said(&Error::Waited(Errno::INTR)),
            "the journal could not be waited for: Interrupted system call (os error 4)"
        );
        assert_eq!(
            atomos_error::said(&Error::Unread(Unreadable::Kernel(Errno::BADF))),
            "what the journal's watch told could not be read: the kernel refused the read: Bad \
             file descriptor (os error 9)"
        );
    }
}
