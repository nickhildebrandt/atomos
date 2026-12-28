// SPDX-License-Identifier: Apache-2.0

//! A machine's journal as the shipper reads it: journald's own files in
//! its directory -- `/var/log/journal/<machine ID>` where the journal is
//! kept on a pool, `/run/log/journal/<machine ID>` where it is in memory --
//! read by the journal's one reader of the format, an entry at a time,
//! from where the [`Cursor`] says the receiver has them to.
//!
//! **The journal is the buffer.** Nothing is copied aside while the
//! receiver is away: the entries wait in journald's files, and are read
//! again from the cursor once it is back. What a
//! machine keeps of its journal -- the security evidence's days, which the
//! project's `retention` says (decision 0160), journald's
//! share of the pool, 64 MiB in memory -- is how long an outage can last
//! before journald removes an entry nobody shipped; that loss is counted
//! and said ([`Batch::lost`]), never silent.
//!
//! The files are read together, in the order journald received their
//! entries -- the system's file, each user's, and those journald put away
//! -- so that a batch carries the oldest unshipped entries first.

pub mod cursor;
pub mod file;

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use cursor::Cursor;
use file::Entry;

/// How many entries a batch may read for each it ships: the bound of a
/// batch that passes most of what it reads over.
pub const PASSED_OVER: usize = 16;

/// A file of the journal, open.
#[derive(Debug)]
struct Open {
    /// Its name in the directory, which changes when journald puts it away.
    name: String,
    /// The file.
    file: file::File<std::fs::File>,
}

/// The journal's files in one directory, as they were last looked at.
#[derive(Debug)]
pub struct Journal {
    /// The directory.
    directory: PathBuf,
    /// Each file, by its identity.
    files: BTreeMap<[u8; 16], Open>,
    /// The files journald removed since a batch was last read: the name
    /// each had and how many entries its header counted when it was last
    /// looked at.
    removed: BTreeMap<[u8; 16], (String, u64)>,
    /// Whether the last look saw every file: the directory listed, and
    /// every file in it opened. Only then is a file the cursor names and
    /// the directory does not hold one journald removed.
    complete: bool,
    /// The files whose loss was said, lost or vanished, that a cursor not
    /// yet kept still names: said once, however often a batch the
    /// receiver did not take is read again.
    said_gone: BTreeSet<[u8; 16]>,
    /// The files the cursor named that the last whole look did not find:
    /// forgotten only where the next whole look misses them too.
    missed: BTreeSet<[u8; 16]>,
}

/// Entries to ship, oldest first, and the cursor that says they are.
#[derive(Debug, Default)]
pub struct Batch {
    /// The entries.
    pub entries: Vec<Entry>,
    /// The cursor once they are shipped.
    pub cursor: Cursor,
    /// What could not be read, a line each: a file, an entry passed over.
    pub said: Vec<String>,
    /// Entries journald removed before they were shipped, and from which
    /// file: the outage outlasted what the machine keeps.
    pub lost: Vec<(String, u64)>,
    /// Files the cursor named that journald removed while nothing looked:
    /// how many of their entries were shipped is known, how many they held
    /// is not.
    pub vanished: usize,
    /// Whether more is to be read at once: the batch ended at its bound,
    /// not at the last entry there is.
    pub more: bool,
    /// The bytes read and unpacked of the entries it read, those passed
    /// over too.
    pub spent: u64,
}

/// Whether `name` is one of journald's files: `*.journal`, or a file it
/// found damaged and put aside, `*.journal~`, whose entries are still to be
/// read.
#[must_use]
pub fn journal_file(name: &str) -> bool {
    name.ends_with(".journal") || name.ends_with(".journal~")
}

impl Journal {
    /// The journal in `directory`, nothing looked at yet.
    #[must_use]
    pub fn of(directory: &Path) -> Self {
        Self {
            directory: directory.to_path_buf(),
            files: BTreeMap::new(),
            removed: BTreeMap::new(),
            complete: false,
            said_gone: BTreeSet::new(),
            missed: BTreeSet::new(),
        }
    }

    /// The directory looked at again: files journald made opened, files it
    /// removed closed, and every other opened again, its header read anew.
    /// What could not be opened is said, a line each.
    ///
    /// A file is removed once no name is left it: one the listing does not
    /// name but that still has a name -- a listing made as journald renamed
    /// it may miss it (`readdir(3)`), and one that could not be opened this
    /// time is no less there -- is kept as it was last opened, so that its
    /// entries are neither counted lost nor shipped again.
    pub fn looked_at(&mut self) -> Vec<String> {
        let mut said = Vec::new();
        self.complete = true;
        let mut names: Vec<String> = match std::fs::read_dir(&self.directory) {
            Ok(listing) => listing
                .filter_map(Result::ok)
                .filter_map(|entry| entry.file_name().into_string().ok())
                .filter(|name| journal_file(name))
                .collect(),
            Err(error) => {
                self.complete = false;
                said.push(format!(
                    "the journal's directory {} cannot be read: {}",
                    self.directory.display(),
                    atomos_error::said(&error)
                ));
                Vec::new()
            }
        };
        // Each file judged alone; sorted so that what is said comes in one
        // order (§5d rule 41).
        names.sort();
        let mut present = BTreeMap::new();
        for name in names {
            let path = self.directory.join(&name);
            match std::fs::File::open(&path)
                .map_err(atomos_journal::reader::Error::Unread)
                .and_then(file::File::open)
            {
                Ok(mut opened) => {
                    // A file put aside as damaged, `*.journal~`, is written
                    // no more, whatever its header says: journald renamed
                    // it without closing it.
                    if name.ends_with('~') {
                        opened.put_away();
                    }
                    present.insert(opened.id(), Open { name, file: opened });
                }
                Err(error) => {
                    self.complete = false;
                    said.push(format!("{name}: {}", atomos_error::said(&error)));
                }
            }
        }
        for (id, open) in std::mem::take(&mut self.files) {
            if let Some(again) = present.get_mut(&id) {
                again.file.resume(open.file);
                continue;
            }
            let linked = open
                .file
                .source()
                .metadata()
                .is_ok_and(|metadata| metadata.nlink() > 0);
            if linked {
                present.insert(id, open);
            } else {
                self.removed.insert(id, (open.name, open.file.entries()));
            }
        }
        // A file of the same identity there again -- copied back -- is not
        // removed.
        self.removed.retain(|id, _| !present.contains_key(id));
        self.files = present;
        said
    }

    /// A cursor past every entry of the files as they were last looked at
    /// ([`Journal::looked_at`]): a reader that starts from it is handed only
    /// what journald writes from then on -- entries it adds to those files,
    /// and every entry of a file it makes -- without one entry read to get
    /// there.
    #[must_use]
    pub fn end(&self) -> Cursor {
        let mut cursor = Cursor::default();
        for (id, open) in &self.files {
            cursor.set(*id, open.file.entries());
        }
        cursor
    }

    /// Up to `most` entries after `cursor`, oldest first, and the cursor
    /// once they are shipped. `shipped` says which of them leave the
    /// machine at all; one it passes over is counted as shipped. At most
    /// [`PASSED_OVER`] times `most` entries are read, those passed over and
    /// those that cannot be read in a file journald put away counted too.
    #[must_use]
    pub fn after(
        &mut self,
        cursor: &Cursor,
        most: usize,
        shipped: &dyn Fn(&Entry) -> bool,
    ) -> Batch {
        self.after_within(cursor, (most, u64::MAX), shipped, &mut || {})
    }

    /// [`Journal::after`], the batch also bound to `bytes` read and
    /// unpacked -- for every entry read, those `shipped` passes over too,
    /// the first always taken, however large -- so that one batch costs no
    /// more than one request carries, whoever wrote what it reads; `alive`
    /// told after each entry, as a long batch goes on.
    #[must_use]
    pub fn after_within(
        &mut self,
        cursor: &Cursor,
        (most, bytes): (usize, u64),
        shipped: &dyn Fn(&Entry) -> bool,
        alive: &mut dyn FnMut(),
    ) -> Batch {
        let mut batch = Batch {
            cursor: cursor.clone(),
            ..Batch::default()
        };
        // A file journald removed: what it held past the cursor is gone, as
        // many entries as its header counted when it was last looked at --
        // all of them where none was shipped, and the cursor names it not.
        self.said_gone
            .retain(|id| cursor.ids().any(|named| named == id));
        for (id, (name, entries)) in std::mem::take(&mut self.removed) {
            let shipped = batch.cursor.shipped(&id);
            if entries > shipped {
                batch.lost.push((name, entries - shipped));
            }
            self.said_gone.insert(id);
        }
        // A file the cursor names that the directory, seen whole twice in
        // a row, does not hold: removed while nothing looked -- the shipper
        // not running. Missed once, it may be a file journald renamed as
        // the directory was listed, which a listing may miss (`readdir(3)`)
        // and the next finds under its new name; seen in part, one that did
        // not open this time. Its line is kept until then.
        if self.complete {
            let missing: BTreeSet<[u8; 16]> = batch
                .cursor
                .ids()
                .filter(|id| !self.files.contains_key(*id))
                .copied()
                .collect();
            let vanished: Vec<[u8; 16]> = missing
                .intersection(&self.missed)
                .filter(|id| !self.said_gone.contains(*id))
                .copied()
                .collect();
            batch.vanished = vanished.len();
            self.said_gone.extend(vanished);
            let missed = std::mem::replace(&mut self.missed, missing);
            // Forgotten: what was missed twice, and what journald was seen
            // to remove, whose loss is said already.
            batch.cursor.forget_all_but(&|id| {
                self.files.contains_key(id) || !(missed.contains(id) || self.said_gone.contains(id))
            });
        }
        let mut reading = Reading {
            read: 0,
            bound: most.saturating_mul(PASSED_OVER),
        };
        // When each file's first unshipped entry was received, and the
        // file: only that, not the entry's fields, so that what is held
        // for the files waiting their turn is a few bytes each, however
        // large their next entries are.
        let mut heads: Vec<((u64, u64), [u8; 16], &mut Open)> = Vec::new();
        for (id, open) in &mut self.files {
            if batch.cursor.shipped(id) > open.file.entries() {
                // journald began the file anew under the same identity, or
                // the cursor is of another machine: nothing of it is known
                // shipped.
                batch.cursor.set(*id, 0);
            }
            if let Some(received) = Self::head(open, *id, &mut batch, &mut reading) {
                heads.push((received, *id, open));
            }
        }
        let mut spent = 0u64;
        while batch.entries.len() < most && reading.read < reading.bound && spent < bytes {
            // The oldest: by when journald received it, then by its number
            // and its file's, so that the order is one.
            let Some(at) = (0..heads.len()).min_by_key(|at| {
                let (received, id, _) = &heads[*at];
                (*received, *id)
            }) else {
                break;
            };
            let (_, id, open) = heads.swap_remove(at);
            let index = batch.cursor.shipped(&id);
            let waited = match open.file.selected(index, shipped) {
                Ok(selected) => {
                    reading.read += 1;
                    alive();
                    batch.cursor.set(id, index + 1);
                    spent = spent.saturating_add(selected.cost);
                    if let Some(first) = selected.entry.unread.first() {
                        batch.said.push(format!(
                            "{}, entry {index}: {} of its fields not read, the first: {first}; {}",
                            open.name,
                            selected.entry.unread.len(),
                            if selected.shipped {
                                "shipped without them"
                            } else {
                                "kept on the machine, as one of them may say it is a person's"
                            }
                        ));
                    }
                    if selected.shipped {
                        batch.entries.push(selected.entry);
                    }
                    false
                }
                Err(error) => Self::unreadable(open, id, (index, &error), &mut batch, &mut reading),
            };
            // A file whose entry is waited for has its turn again in the
            // next batch, and none in this.
            if waited {
                continue;
            }
            if let Some(received) = Self::head(open, id, &mut batch, &mut reading) {
                heads.push((received, id, open));
            }
        }
        batch.more = !heads.is_empty() || reading.read >= reading.bound;
        batch.spent = spent;
        batch
    }

    /// When the first entry of the file `id` after the cursor was received,
    /// and its number, where its header counts one and `reading` may read
    /// more. An entry that cannot be had is [`Journal::unreadable`].
    fn head(
        open: &mut Open,
        id: [u8; 16],
        batch: &mut Batch,
        reading: &mut Reading,
    ) -> Option<(u64, u64)> {
        loop {
            let index = batch.cursor.shipped(&id);
            if index >= open.file.entries() || reading.read >= reading.bound {
                return None;
            }
            match open.file.received(index) {
                Ok(received) => return Some(received),
                Err(error) => {
                    if Self::unreadable(open, id, (index, &error), batch, reading) {
                        return None;
                    }
                }
            }
        }
    }

    /// Entry `index` of the file `id`, which cannot be read for `error`, is
    /// said: in a file journald put away it never mends, and is passed over
    /// -- counted shipped and read, so that one damaged entry holds up
    /// nothing behind it -- while in one it still writes, or where the file
    /// could not be read at all, it is waited for. Whether it is.
    fn unreadable(
        open: &Open,
        id: [u8; 16],
        (index, error): (u64, &atomos_journal::reader::Error),
        batch: &mut Batch,
        reading: &mut Reading,
    ) -> bool {
        let waited =
            open.file.written() || matches!(error, atomos_journal::reader::Error::Unread(_));
        batch.said.push(format!(
            "{}, entry {index}: {}, {}",
            open.name,
            atomos_error::said(error),
            if waited {
                "read again later"
            } else {
                "passed over"
            }
        ));
        if !waited {
            reading.read += 1;
            batch.cursor.set(id, index + 1);
        }
        waited
    }
}

/// How many entries a batch has read, and may.
#[derive(Debug)]
struct Reading {
    /// Read so far.
    read: usize,
    /// The most it may read.
    bound: usize,
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::Path;

    use atomos_syscall_process::replacement::{Existing, Name, moved};

    use self::forging::{
        ACTIVE, ARCHIVED, RESTARTED, UNSEALED, WIDE, entries, id, items, put, received_at,
    };
    use super::{Batch, Cursor, Entry, Journal, PASSED_OVER, journal_file};

    /// journald's files changed where a test needs them changed, as nobody
    /// but a test -- or whoever was root -- would: the journal's tests' own
    /// reading of the format, apart from the reader's, so that a mistake in
    /// one is not the other's too.
    pub(crate) mod forging {
        pub(in crate::journal) use atomos_testkit::journal_files::{
            ACTIVE, ARCHIVED, RESTARTED, UNSEALED, WIDE,
        };

        /// `at` as an index into a file in memory.
        fn index(at: u64) -> usize {
            usize::try_from(at).expect("an offset in memory")
        }

        /// The little-endian number of eight bytes at `at`.
        pub(crate) fn number(bytes: &[u8], at: u64) -> u64 {
            let at = index(at);
            u64::from_le_bytes(bytes[at..at + 8].try_into().expect("eight bytes"))
        }

        /// `value` written as eight little-endian bytes at `at`.
        pub(crate) fn put(bytes: &mut [u8], at: u64, value: u64) {
            let at = index(at);
            bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }

        /// `value` written as four little-endian bytes at `at`.
        pub(crate) fn put32(bytes: &mut [u8], at: u64, value: u32) {
            let at = index(at);
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }

        /// Whether the file's offsets in entries and arrays are of 32 bits.
        pub(crate) fn compact(bytes: &[u8]) -> bool {
            bytes[12] & 16 != 0
        }

        /// The file's identity.
        pub(crate) fn id(bytes: &[u8]) -> [u8; 16] {
            bytes[24..40].try_into().expect("sixteen bytes")
        }

        /// The offsets of the file's entries, in the order it holds them:
        /// every object from the header to the tail walked, as journald
        /// appended them.
        pub(crate) fn entries(bytes: &[u8]) -> Vec<u64> {
            let tail = number(bytes, 136);
            let mut at = number(bytes, 88);
            let mut found = Vec::new();
            while at <= tail {
                if bytes[index(at)] == 3 {
                    found.push(at);
                }
                at += (number(bytes, at + 8) + 7) & !7;
            }
            found
        }

        /// Where the entry at `entry` keeps the offset of its item `item`,
        /// and how many bytes it is.
        fn item_at(bytes: &[u8], entry: u64, item: u64) -> (u64, bool) {
            if compact(bytes) {
                (entry + 64 + 4 * item, true)
            } else {
                (entry + 64 + 16 * item, false)
            }
        }

        /// The offsets of the data objects of the entry at `entry`.
        pub(crate) fn items(bytes: &[u8], entry: u64) -> Vec<u64> {
            let size = number(bytes, entry + 8);
            let count = (size - 64) / if compact(bytes) { 4 } else { 16 };
            (0..count)
                .map(|item| match item_at(bytes, entry, item) {
                    (at, true) => number(bytes, at) & 0xffff_ffff,
                    (at, false) => number(bytes, at),
                })
                .collect()
        }

        /// The item `item` of the entry at `entry` pointed at `offset`.
        pub(crate) fn point(bytes: &mut [u8], entry: u64, item: u64, offset: u64) {
            match item_at(bytes, entry, item) {
                (at, true) => put32(bytes, at, u32::try_from(offset).expect("32 bits")),
                (at, false) => put(bytes, at, offset),
            }
        }

        /// `object` put at the end of the file, at a multiple of eight, and
        /// where it is: beyond the tail, where only an offset that names it
        /// reaches it.
        pub(crate) fn appended(bytes: &mut Vec<u8>, object: &[u8]) -> u64 {
            bytes.resize(bytes.len().next_multiple_of(8), 0);
            let at = bytes.len() as u64;
            bytes.extend_from_slice(object);
            bytes.resize(bytes.len().next_multiple_of(8), 0);
            at
        }

        /// The file's first entry made anew, naming the data objects at
        /// `items`, in that order: its object copied with those items, put
        /// at the end of the file, and the first entry array's first item
        /// pointed at it.
        pub(crate) fn naming(bytes: &mut Vec<u8>, items: &[u64]) {
            let first = entries(bytes)[0];
            let start = index(first);
            let mut object = bytes[start..start + 64].to_vec();
            for item in items {
                if compact(bytes) {
                    object.extend_from_slice(&u32::try_from(*item).expect("32 bits").to_le_bytes());
                } else {
                    object.extend_from_slice(&item.to_le_bytes());
                    object.extend_from_slice(&[0u8; 8]);
                }
            }
            let size = object.len() as u64;
            put(&mut object, 8, size);
            let at = appended(bytes, &object);
            let array = number(bytes, 176) + 24;
            if compact(bytes) {
                put32(bytes, array, u32::try_from(at).expect("32 bits"));
            } else {
                put(bytes, array, at);
            }
        }

        /// A data object of the file `bytes` holding `payload`, compressed
        /// as `flags` say.
        pub(crate) fn data(bytes: &[u8], flags: u8, payload: &[u8]) -> Vec<u8> {
            let start = if compact(bytes) { 72 } else { 64 };
            let mut object = vec![0u8; start];
            object[0] = 1;
            object[1] = flags;
            object.extend_from_slice(payload);
            let size = object.len() as u64;
            put(&mut object, 8, size);
            object
        }

        /// The file as its header was when it counted `count` of its
        /// entries: journald writes an entry and links it, then counts it.
        pub(crate) fn counting(bytes: &[u8], count: u64) -> Vec<u8> {
            let mut earlier = bytes.to_vec();
            put(&mut earlier, 152, count);
            let tail_array = number(bytes, 256) >> 32;
            put32(
                &mut earlier,
                260,
                u32::try_from(tail_array.min(count)).expect("32 bits"),
            );
            earlier
        }

        /// The file with its entry `entry` received at `realtime`.
        pub(crate) fn received_at(bytes: &[u8], entry: usize, realtime: u64) -> Vec<u8> {
            let mut changed = bytes.to_vec();
            put(&mut changed, entries(bytes)[entry] + 24, realtime);
            changed
        }
    }

    /// A journal's directory holding `files`.
    fn directory(files: &[(&str, &[u8])]) -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory");
        for (name, bytes) in files {
            std::fs::write(directory.path().join(name), bytes).expect("written");
        }
        directory
    }

    /// The journal in `directory`, looked at, nothing said of it.
    fn looked_at(directory: &Path) -> Journal {
        let mut journal = Journal::of(directory);
        assert_eq!(journal.looked_at(), Vec::<String>::new());
        journal
    }

    /// Every entry it ships.
    fn every(_: &Entry) -> bool {
        true
    }

    /// The entries of `batch`: the first byte of the sequence each is in,
    /// and its number there.
    fn numbered(batch: &Batch) -> Vec<(u8, u64)> {
        batch
            .entries
            .iter()
            .map(|entry| (entry.sequence[0], entry.seqnum))
            .collect()
    }

    #[test]
    fn journald_s_files_are_named_journal_or_put_aside_with_a_tilde() {
        for name in [
            "system.journal",
            "user-1000@0a-1-2.journal",
            "system@x.journal~",
        ] {
            assert!(journal_file(name), "{name}");
        }
        for name in ["system.journal.new", "fss", "system.journals", "journal~x"] {
            assert!(!journal_file(name), "{name}");
        }
    }

    /// A reader from the end is handed what the files held as they were
    /// looked at none of, and a file made since whole.
    ///
    /// Verifies: decision 0263's amendment of 2026-12-26 (a device's word
    /// read from when it was made). Technique: state-transition. Oracle:
    /// the files' own counts.
    #[test]
    fn a_reader_from_the_end_is_handed_only_what_was_written_since() {
        let written = directory(&[("system.journal", ARCHIVED)]);
        let mut journal = looked_at(written.path());
        let end = journal.end();
        assert_eq!(end.ids().count(), 1);
        let none = journal.after(&end, 16, &every);
        assert!(none.entries.is_empty(), "{:?}", numbered(&none));
        assert!(!none.more);
        std::fs::write(written.path().join("user-1000.journal"), ACTIVE).expect("written");
        assert_eq!(journal.looked_at(), Vec::<String>::new());
        let made = journal.after(&end, usize::MAX, &every);
        // What a reader of the new file alone, from its start, is handed.
        let alone = directory(&[("user-1000.journal", ACTIVE)]);
        let whole = looked_at(alone.path()).after(&Cursor::default(), usize::MAX, &every);
        assert!(!whole.entries.is_empty(), "the file holds entries");
        assert_eq!(numbered(&made), numbered(&whole));
    }

    #[test]
    fn a_directory_that_cannot_be_read_is_said_and_holds_no_file() {
        let directory = tempfile::tempdir().expect("a directory");
        let missing = directory.path().join("absent");
        let mut journal = Journal::of(&missing);
        assert_eq!(
            journal.looked_at(),
            [format!(
                "the journal's directory {} cannot be read: No such file or directory (os error \
                 2)",
                missing.display()
            )]
        );
        let batch = journal.after(&Cursor::default(), 10, &every);
        assert!(batch.entries.is_empty() && batch.said.is_empty() && batch.lost.is_empty());
    }

    #[test]
    fn a_file_that_is_no_journal_is_said_and_every_other_read() {
        let directory = directory(&[
            ("bad.journal", b"not a journal".as_slice()),
            ("system.journal", ACTIVE),
            ("notes.txt", b"".as_slice()),
        ]);
        // A name that is no text is no name journald gives.
        let odd = <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(b"\xff.journal");
        std::fs::write(directory.path().join(odd), ARCHIVED).expect("written");
        let mut journal = Journal::of(directory.path());
        assert_eq!(
            journal.looked_at(),
            [
                "bad.journal: its header is not one journalctl reads: shorter than a header (No \
              data available)"
            ]
        );
        let batch = journal.after(&Cursor::default(), 100, &every);
        assert_eq!(numbered(&batch), [(0x77, 9), (0x77, 10), (0x77, 11)]);
        assert_eq!(batch.said, Vec::<String>::new());
    }

    #[test]
    fn the_files_are_merged_in_the_order_journald_received_their_entries() {
        let archived = entries(ARCHIVED);
        let when = |entry: usize| forging::number(ARCHIVED, archived[entry] + 24);
        // The active file's entries between the archived file's, and the
        // wide file's first received at the same instant as the archived
        // file's first, with the same number: the file's identity decides.
        let mut active = ACTIVE.to_vec();
        for (entry, after) in [(0, 1), (1, 4), (2, 7)] {
            active = received_at(&active, entry, when(after) + 1);
        }
        let wide = received_at(WIDE, 0, when(0));
        assert!(id(WIDE) < id(ARCHIVED));
        let directory = directory(&[
            ("system@a.journal", ARCHIVED),
            ("system.journal", &active),
            ("system@w.journal", &wide),
        ]);
        let mut journal = looked_at(directory.path());
        let batch = journal.after(&Cursor::default(), 100, &every);
        let (a, w) = (0x77, 0x24);
        assert_eq!(
            numbered(&batch),
            [
                (w, 1),
                (a, 1),
                (a, 2),
                (a, 9),
                (a, 3),
                (a, 4),
                (a, 5),
                (a, 10),
                (a, 6),
                (a, 7),
                (a, 8),
                (a, 11),
                (w, 2),
                (w, 3),
                (w, 4),
                (w, 5)
            ]
        );
        for (bytes, count) in [(ARCHIVED, 8), (ACTIVE, 3), (WIDE, 5)] {
            assert_eq!(batch.cursor.shipped(&id(bytes)), count);
        }
        assert!(batch.said.is_empty() && batch.lost.is_empty());
        // Nothing after the cursor: nothing again.
        let again = journal.after(&batch.cursor, 100, &every);
        assert_eq!(again.entries, Vec::<Entry>::new());
        assert_eq!(again.cursor, batch.cursor);
    }

    #[test]
    fn a_batch_ends_at_its_most_and_the_next_begins_where_it_ended() {
        let directory = directory(&[("system@a.journal", ARCHIVED), ("system.journal", ACTIVE)]);
        let mut journal = looked_at(directory.path());
        let mut cursor = Cursor::default();
        let mut shipped = Vec::new();
        for size in [3, 3, 3, 3] {
            let batch = journal.after(&cursor, 3, &every);
            assert!(batch.entries.len() <= size);
            shipped.extend(numbered(&batch).into_iter().map(|(_, seqnum)| seqnum));
            cursor = batch.cursor;
        }
        assert_eq!(shipped, (1..=11).collect::<Vec<u64>>());
        assert_eq!(
            journal.after(&cursor, 0, &every).entries,
            Vec::<Entry>::new()
        );
        assert_eq!(journal.after(&cursor, 0, &every).cursor, cursor);
    }

    #[test]
    fn entries_nobody_ships_count_shipped_and_a_batch_reads_a_bound_of_them() {
        let directory = directory(&[
            ("system@a.journal", ARCHIVED),
            ("system@r.journal", RESTARTED),
            ("system@u.journal", UNSEALED),
            ("system@w.journal", WIDE),
            ("system.journal", ACTIVE),
        ]);
        let mut journal = looked_at(directory.path());
        // Only the archived file's lines of atomos leave.
        let atomos = |entry: &Entry| entry.field("SYSLOG_IDENTIFIER") == Some(b"atomos");
        let batch = journal.after(&Cursor::default(), 1, &atomos);
        assert_eq!(numbered(&batch), [(0x77, 3)]);
        assert_eq!(
            batch.cursor.shipped(&id(ARCHIVED)),
            3,
            "two passed over, one shipped"
        );
        // Nothing shipped at all: the batch ends after as many entries as
        // its bound, and the cursor counts them all.
        let batch = journal.after(&Cursor::default(), 1, &|_| false);
        assert_eq!(batch.entries, Vec::<Entry>::new());
        let counted: u64 = [ARCHIVED, ACTIVE, RESTARTED, WIDE, UNSEALED]
            .into_iter()
            .map(|bytes| batch.cursor.shipped(&id(bytes)))
            .sum();
        assert_eq!(counted, PASSED_OVER as u64);
        assert!(counted < 21, "the files hold more");
        let rest = journal.after(&batch.cursor, 1, &|_| false);
        assert_eq!(
            [ARCHIVED, ACTIVE, RESTARTED, WIDE, UNSEALED]
                .into_iter()
                .map(|bytes| rest.cursor.shipped(&id(bytes)))
                .sum::<u64>(),
            21
        );
    }

    #[test]
    fn entries_journald_removed_before_they_were_shipped_are_counted_lost() {
        let directory = directory(&[
            ("system@a.journal", ARCHIVED),
            ("system@r.journal", RESTARTED),
            ("system@w.journal", WIDE),
            ("system.journal", ACTIVE),
        ]);
        let mut journal = looked_at(directory.path());
        // Three of the archived file's shipped, all of the restarted file's,
        // none of the wide file's: the cursor does not name it.
        let mut cursor = Cursor::default();
        cursor.set(id(ARCHIVED), 3);
        cursor.set(id(RESTARTED), 2);
        for name in ["system@a.journal", "system@r.journal", "system@w.journal"] {
            std::fs::remove_file(directory.path().join(name)).expect("removed");
        }
        assert_eq!(journal.looked_at(), Vec::<String>::new());
        let batch = journal.after(&cursor, 100, &every);
        assert_eq!(
            batch.lost,
            [
                ("system@w.journal".to_owned(), 5),
                ("system@a.journal".to_owned(), 5)
            ]
        );
        assert_eq!(numbered(&batch), [(0x77, 9), (0x77, 10), (0x77, 11)]);
        let mut left = Cursor::default();
        left.set(id(ACTIVE), 3);
        assert_eq!(batch.cursor, left, "the removed files forgotten");
        // Said once.
        assert_eq!(
            journal.after(&cursor, 100, &every).lost,
            Vec::<(String, u64)>::new()
        );
    }

    #[test]
    fn a_file_journald_puts_away_keeps_its_cursor_under_its_new_name() {
        let directory = directory(&[("system.journal", ARCHIVED)]);
        let mut journal = looked_at(directory.path());
        let batch = journal.after(&Cursor::default(), 3, &every);
        moved(
            Name::path(&directory.path().join("system.journal")),
            Name::path(&directory.path().join("system@a.journal")),
            Existing::Refused,
        )
        .expect("renamed");
        assert_eq!(journal.looked_at(), Vec::<String>::new());
        let rest = journal.after(&batch.cursor, 100, &every);
        assert_eq!(rest.lost, Vec::<(String, u64)>::new());
        assert_eq!(numbered(&rest).first(), Some(&(0x77, 4)));
        assert_eq!(rest.cursor.shipped(&id(ARCHIVED)), 8);
    }

    #[test]
    fn a_file_still_named_that_a_look_misses_or_cannot_open_is_kept_as_it_was() {
        let directory = directory(&[("system@a.journal", ARCHIVED), ("system@w.journal", WIDE)]);
        let mut journal = looked_at(directory.path());
        // Out of the listing, yet named: as a listing made while journald
        // renamed it may miss it.
        moved(
            Name::path(&directory.path().join("system@a.journal")),
            Name::path(&directory.path().join("elsewhere")),
            Existing::Refused,
        )
        .expect("renamed");
        // Its header made unreadable where it lies: the file opened before
        // is read as it was.
        let wide = directory.path().join("system@w.journal");
        let mut changed = WIDE.to_vec();
        changed[..8].copy_from_slice(b"NOTAJRNL");
        std::fs::write(&wide, &changed).expect("written");
        assert_eq!(
            journal.looked_at(),
            [
                "system@w.journal: its header is not one journalctl reads: no journal file's \
              signature (Bad message)"
            ]
        );
        let batch = journal.after(&Cursor::default(), 100, &every);
        assert_eq!(batch.lost, Vec::<(String, u64)>::new());
        assert_eq!(batch.entries.len(), 13);
        // Copied back under another name after journald removed it: there
        // again, not lost.
        std::fs::remove_file(directory.path().join("elsewhere")).expect("removed");
        assert_eq!(journal.looked_at().len(), 1);
        std::fs::write(directory.path().join("system@b.journal"), ARCHIVED).expect("written");
        assert_eq!(journal.looked_at().len(), 1);
        let batch = journal.after(&batch.cursor, 100, &every);
        assert_eq!(batch.lost, Vec::<(String, u64)>::new());
        assert_eq!(batch.entries, Vec::<Entry>::new());
    }

    #[test]
    fn a_file_begun_anew_under_its_identity_is_read_from_its_first_entry() {
        let directory = directory(&[("system.journal", ACTIVE)]);
        let mut journal = looked_at(directory.path());
        let mut cursor = Cursor::default();
        cursor.set(id(ACTIVE), 40);
        let batch = journal.after(&cursor, 100, &every);
        assert_eq!(numbered(&batch), [(0x77, 9), (0x77, 10), (0x77, 11)]);
        assert_eq!(batch.cursor.shipped(&id(ACTIVE)), 3);
        // Exactly all shipped is nothing more to read.
        cursor.set(id(ACTIVE), 3);
        assert_eq!(
            journal.after(&cursor, 100, &every).entries,
            Vec::<Entry>::new()
        );
    }

    #[test]
    fn a_damaged_entry_is_passed_over_in_a_file_put_away_and_waited_for_in_one_written() {
        // The archived file's third entry numbered nought, which no entry is.
        let mut damaged = ARCHIVED.to_vec();
        let third = entries(ARCHIVED)[2];
        put(&mut damaged, third + 16, 0);
        let directory = directory(&[("system@a.journal", &damaged)]);
        let mut journal = looked_at(directory.path());
        let batch = journal.after(&Cursor::default(), 100, &every);
        assert_eq!(
            batch.said,
            [format!(
                "system@a.journal, entry 2: an object in it is not as the format says: \
                 {third:06x}: invalid entry seqnum: 0, passed over"
            )]
        );
        assert_eq!(
            numbered(&batch)
                .iter()
                .map(|(_, seqnum)| *seqnum)
                .collect::<Vec<_>>(),
            [1, 2, 4, 5, 6, 7, 8]
        );
        assert_eq!(batch.cursor.shipped(&id(ARCHIVED)), 8);
        // The same in a file journald still writes: waited for, and what
        // is behind it with it.
        damaged[16] = 1;
        std::fs::write(directory.path().join("system@a.journal"), &damaged).expect("written");
        assert_eq!(journal.looked_at(), Vec::<String>::new());
        let batch = journal.after(&Cursor::default(), 100, &every);
        assert_eq!(
            batch.said,
            [format!(
                "system@a.journal, entry 2: an object in it is not as the format says: \
                 {third:06x}: invalid entry seqnum: 0, read again later"
            )]
        );
        assert_eq!(numbered(&batch), [(0x77, 1), (0x77, 2)]);
        assert_eq!(batch.cursor.shipped(&id(ARCHIVED)), 2);
    }

    #[test]
    fn an_entry_with_a_field_not_read_is_said_and_one_still_written_waited_for() {
        // A field of the third entry's alone -- its data object no other
        // entry links -- made a field object: in a file put away, the
        // entry is read without it, and says so.
        let mut damaged = ARCHIVED.to_vec();
        let all = entries(ARCHIVED);
        let others: Vec<u64> = all
            .iter()
            .enumerate()
            .filter(|(at, _)| *at != 2)
            .flat_map(|(_, entry)| items(ARCHIVED, *entry))
            .collect();
        let data = items(ARCHIVED, all[2])
            .into_iter()
            .find(|item| !others.contains(item))
            .expect("a field of its own");
        damaged[usize::try_from(data).expect("an offset")] = 2;
        let directory = directory(&[("system@a.journal", &damaged)]);
        let mut journal = looked_at(directory.path());
        let batch = journal.after(&Cursor::default(), 100, &every);
        assert_eq!(batch.said.len(), 1, "{:?}", batch.said);
        assert!(
            batch.said[0]
                .starts_with("system@a.journal, entry 2: 1 of its fields not read, the first: ")
                && batch.said[0].ends_with("; shipped without them"),
            "{}",
            batch.said[0]
        );
        assert_eq!(batch.entries.len(), 8);
        assert_eq!(batch.entries[2].unread.len(), 1);
        // In a file journald still writes, the entry -- whose object reads,
        // so that its turn comes -- is waited for, and what is behind it.
        damaged[16] = 1;
        std::fs::write(directory.path().join("system@a.journal"), &damaged).expect("written");
        assert_eq!(journal.looked_at(), Vec::<String>::new());
        let batch = journal.after(&Cursor::default(), 100, &every);
        assert_eq!(batch.said.len(), 1, "{:?}", batch.said);
        assert!(
            batch.said[0].starts_with("system@a.journal, entry 2: ")
                && batch.said[0].ends_with(", read again later"),
            "{}",
            batch.said[0]
        );
        assert_eq!(numbered(&batch), [(0x77, 1), (0x77, 2)]);
        assert!(!batch.more);
        // The same file put aside as damaged, its header still saying it
        // is written: it is written no more, and the entry is shipped
        // without the field, as in a file put away.
        let aside = self::directory(&[("system@a.journal~", &damaged)]);
        let mut journal = looked_at(aside.path());
        let batch = journal.after(&Cursor::default(), 100, &every);
        assert_eq!(batch.entries.len(), 8);
        assert_eq!(batch.entries[2].unread.len(), 1);
        assert_eq!(batch.said.len(), 1, "{:?}", batch.said);
        assert!(
            batch.said[0].starts_with("system@a.journal~, entry 2: 1 of its fields not read")
                && batch.said[0].ends_with("; shipped without them"),
            "{}",
            batch.said[0]
        );
        // Kept on the machine, the entry is said kept: the field not read
        // may be one that says it is a person's.
        let kept = journal.after(&Cursor::default(), 100, &|entry| entry.unread.is_empty());
        assert_eq!(kept.entries.len(), 7);
        assert_eq!(kept.said.len(), 1, "{:?}", kept.said);
        assert!(
            kept.said[0]
                .ends_with("; kept on the machine, as one of them may say it is a person's"),
            "{}",
            kept.said[0]
        );
    }

    #[test]
    fn only_a_data_object_has_a_payload() {
        // The format's reader, which the shipper reads fields through: an
        // entry object holds the offsets of its fields, and no payload.
        let header =
            atomos_journal::file::Header::read(ARCHIVED, ARCHIVED.len() as u64).expect("a header");
        let first = entries(ARCHIVED)[0];
        let at = usize::try_from(first).expect("an offset");
        let entry = header
            .object(
                first,
                &ARCHIVED[at..],
                Some(atomos_journal::file::Kind::Entry),
            )
            .expect("an entry object");
        assert_eq!(entry.payload(), b"");
        let data = items(ARCHIVED, first)[0];
        let at = usize::try_from(data).expect("an offset");
        let field = header
            .object(
                data,
                &ARCHIVED[at..],
                Some(atomos_journal::file::Kind::Data),
            )
            .expect("a data object");
        assert_ne!(field.payload(), b"");
    }

    /// The archived file with every entry's first field one of 16 MiB,
    /// compressed -- one data object, which every entry links: what a
    /// person can write again and again, deduplicated by journald to almost
    /// nothing on disk.
    fn flooded() -> Vec<u8> {
        let mut bytes = ARCHIVED.to_vec();
        let mut large = b"MESSAGE=".to_vec();
        large.resize(
            usize::try_from(atomos_journal::reader::LARGEST).expect("a size"),
            b'a',
        );
        let packed = atomos_archive_encoder::zstd_frame(atomos_archive_methods::Zstd(0), &large)
            .expect("compressed");
        // Compressed with Zstandard (OBJECT_COMPRESSED_ZSTD).
        let object = forging::data(&bytes, 1 << 2, &packed);
        let at = forging::appended(&mut bytes, &object);
        for entry in entries(ARCHIVED) {
            forging::point(&mut bytes, entry, 0, at);
        }
        bytes
    }

    #[test]
    fn a_round_of_entries_nobody_ships_costs_their_small_fields_alone() {
        // Eight entries a person filled with 16 MiB each, none of which
        // leaves: selected by their small fields, the large one never
        // unpacked -- the whole round a few kilobytes.
        let directory = directory(&[("system@a.journal", &flooded())]);
        let mut journal = looked_at(directory.path());
        let mut alive = 0;
        let batch =
            journal.after_within(&Cursor::default(), (100, u64::MAX), &|_| false, &mut || {
                alive += 1;
            });
        assert_eq!(batch.entries, Vec::<Entry>::new());
        assert_eq!(batch.cursor.shipped(&id(ARCHIVED)), 8);
        assert_eq!(alive, 8);
        assert!(batch.spent < (8 * 64) << 10, "{}", batch.spent);
        assert!(!batch.more);
        // Shipped, the same entries cost what they unpack to: the bound of
        // a round stops it after the first.
        let mut journal = looked_at(directory.path());
        let batch = journal.after_within(
            &Cursor::default(),
            (100, atomos_journal::reader::LARGEST),
            &|_| true,
            &mut || {},
        );
        assert_eq!(batch.entries.len(), 1);
        assert!(
            batch.spent > atomos_journal::reader::LARGEST,
            "{}",
            batch.spent
        );
        assert!(batch.more);
    }

    #[test]
    fn a_round_of_entries_passed_over_ends_at_its_bound_and_moves_the_cursor() {
        // The bound counts what is passed over: a round bound to less than
        // two entries' small fields reads two, ships none, and says there
        // is more.
        let directory = directory(&[("system@a.journal", ARCHIVED)]);
        let mut journal = looked_at(directory.path());
        let batch = journal.after_within(&Cursor::default(), (100, 1), &|_| false, &mut || {});
        assert_eq!(batch.entries, Vec::<Entry>::new());
        assert_eq!(batch.cursor.shipped(&id(ARCHIVED)), 1);
        assert!(batch.more);
    }

    #[test]
    fn damaged_entries_passed_over_count_toward_the_bound_of_a_batch() {
        // Every entry of the archived file damaged.
        let mut damaged = ARCHIVED.to_vec();
        for entry in entries(ARCHIVED) {
            put(&mut damaged, entry + 16, 0);
        }
        let directory = directory(&[("system@a.journal", &damaged), ("system.journal", ACTIVE)]);
        let mut journal = looked_at(directory.path());
        // A batch of one reads sixteen: eight passed over, three shipped
        // would be more than one -- one is.
        let batch = journal.after(&Cursor::default(), 1, &every);
        assert_eq!(batch.said.len(), 8);
        assert_eq!(numbered(&batch), [(0x77, 9)]);
        // A batch of nought reads nothing.
        let none = journal.after(&Cursor::default(), 0, &every);
        assert!(none.said.is_empty() && none.entries.is_empty());
        assert_eq!(none.cursor, Cursor::default());
    }

    #[test]
    fn a_file_journald_writes_on_is_read_again_and_only_its_new_entries_shipped() {
        // The active file as it was when its header counted one entry, and
        // journald writing it.
        let mut earlier = forging::counting(ACTIVE, 1);
        earlier[16] = 1;
        let directory = directory(&[("system.journal", &earlier)]);
        let path = directory.path().join("system.journal");
        let mut journal = looked_at(directory.path());
        let first = journal.after(&Cursor::default(), 100, &every);
        assert_eq!(numbered(&first), [(0x77, 9)]);
        // Nothing new: nothing.
        assert_eq!(journal.looked_at(), Vec::<String>::new());
        assert_eq!(
            journal.after(&first.cursor, 100, &every).entries,
            Vec::<Entry>::new()
        );
        // journald writes two more into the same file, where it lies.
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("opened");
        std::io::Write::write_all(&mut file, ACTIVE).expect("written");
        drop(file);
        // Unseen until the file is looked at again.
        assert_eq!(
            journal.after(&first.cursor, 100, &every).entries,
            Vec::<Entry>::new()
        );
        assert_eq!(journal.looked_at(), Vec::<String>::new());
        let next = journal.after(&first.cursor, 100, &every);
        assert_eq!(numbered(&next), [(0x77, 10), (0x77, 11)]);
        assert_eq!(next.cursor.shipped(&id(ACTIVE)), 3);
    }
}
