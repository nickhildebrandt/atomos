// SPDX-License-Identifier: Apache-2.0

//! The readings of the machine's own metrics that the receiver has not yet
//! taken, kept on disk (Q-366: "a buffer on disk"): each a request of
//! OpenTelemetry's metrics as it is sent, a file of its own in the unit's
//! state directory, named by its place in the order of the readings. They
//! are sent oldest first, and each is taken away once the receiver took
//! it -- or called it malformed, or too large, which asking again cannot
//! change.
//!
//! The buffer holds [`BOUND`] bytes at most: a reading that would pass it
//! drops the oldest kept, as many as it takes, and a reading larger than
//! the bound is not kept at all. What is dropped is counted, for the
//! journal to say once (decision 0122's rule for what is lost: said, never
//! silent).
//!
//! A file is written by the one replacement (CONTRIBUTING.md §5d rule
//! 52) -- beside its name, synced, named, and the directory synced -- so
//! that a reading kept is there whole after a crash or a power cut, or not
//! there; a file left beside its name, under the buffer's own prefix, by a
//! run that ended half way is taken away as the buffer is opened. The
//! directory shares the journal's fate (decision 0094): on the pool where
//! the journal is, in memory where it is.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use atomos_syscall_process::replacement::{Attributes, Existing, Replacement, Unflushed};

/// The most bytes the buffer keeps: a day of the brake's and the feeds'
/// readings at a minute apart, and more.
pub const BOUND: u64 = 64 << 20;

/// How many digits a reading's name has: every `u64`.
const DIGITS: usize = 20;

/// The prefix of the name a reading's file is kept under beside its own
/// while it is written, where the file system has no unnamed file: the
/// buffer's own, which its opening sweeps.
const BESIDE: &str = ".new-";

/// What a reading's file is given: the mode a new file of the writer's is
/// made with, the umask taken off, as before the one replacement wrote it.
const ATTRIBUTES: Attributes = Attributes::masked(0o666);

/// The readings kept.
#[derive(Debug)]
pub struct Buffer {
    directory: PathBuf,
    /// Each reading's number and its size, in bytes.
    held: BTreeMap<u64, u64>,
    bound: u64,
    /// The number the next reading kept is given: one after the newest
    /// ever kept, so that none is given twice while the buffer is open.
    next: u64,
}

impl Buffer {
    /// The buffer in `directory`, holding `bound` bytes at most, as it was
    /// left: every reading kept there, and nothing half written.
    ///
    /// # Errors
    ///
    /// Where the directory cannot be listed, or a file half written not
    /// taken away.
    pub fn open(directory: &Path, bound: u64) -> Result<Self, std::io::Error> {
        let mut held = BTreeMap::new();
        for entry in std::fs::read_dir(directory)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with(BESIDE) {
                std::fs::remove_file(entry.path())?;
            } else if let Some(number) = numbered(&name) {
                held.insert(number, entry.metadata()?.len());
            }
        }
        let next = held.last_key_value().map_or(0, |(last, _)| last + 1);
        Ok(Self {
            directory: directory.to_path_buf(),
            held,
            bound,
            next,
        })
    }

    /// Whether no reading is kept.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    /// How many readings are kept.
    #[must_use]
    pub fn len(&self) -> usize {
        self.held.len()
    }

    /// How many bytes they take.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.held.values().sum()
    }

    /// The file of the reading `number`.
    fn file(&self, number: u64) -> PathBuf {
        self.directory.join(format!("{number:0DIGITS$}"))
    }

    /// `request` kept after every reading kept: how many readings were
    /// dropped to make room -- the oldest -- or the request itself, where
    /// it alone is larger than the bound, counted as one.
    ///
    /// # Errors
    ///
    /// Where it could not be written, or an old one taken away.
    pub fn kept(&mut self, request: &[u8]) -> Result<u64, std::io::Error> {
        let size = request.len() as u64;
        if size > self.bound {
            return Ok(1);
        }
        let mut dropped = 0;
        // The request fits the bound alone: the oldest dropped until it
        // fits beside the rest.
        while self.bytes() + size > self.bound
            && let Some((&oldest, _)) = self.held.first_key_value()
        {
            self.taken(oldest)?;
            dropped += 1;
        }
        // The number is spent whether or not the reading is kept, so that
        // no later reading is written over what a failed write may have
        // left under it.
        let number = self.next;
        self.next = number + 1;
        let replacement = Replacement::beside_with_prefix(
            &self.file(number),
            ATTRIBUTES,
            Existing::Replaced,
            BESIDE,
        )?;
        replacement.file().write_all(request)?;
        match replacement.commit() {
            Ok(()) => {}
            // In place, its directory not synced: held, and the error said.
            Err(error) if Unflushed::is(&error) => {
                self.held.insert(number, size);
                return Err(error);
            }
            Err(error) => return Err(error),
        }
        self.held.insert(number, size);
        Ok(dropped)
    }

    /// The oldest reading kept taken away unread, as one that cannot be
    /// read is: whether there was one.
    ///
    /// # Errors
    ///
    /// Where its file cannot be removed.
    pub fn forgot_oldest(&mut self) -> Result<bool, std::io::Error> {
        match self.held.first_key_value() {
            Some((&oldest, _)) => self.taken(oldest).map(|()| true),
            None => Ok(false),
        }
    }

    /// The oldest reading kept: its number and the request.
    ///
    /// # Errors
    ///
    /// Where its file cannot be read.
    pub fn oldest(&self) -> Result<Option<(u64, Vec<u8>)>, std::io::Error> {
        self.held
            .first_key_value()
            .map(|(&number, _)| std::fs::read(self.file(number)).map(|bytes| (number, bytes)))
            .transpose()
    }

    /// The reading `number` taken away.
    ///
    /// # Errors
    ///
    /// Where its file cannot be removed.
    pub fn taken(&mut self, number: u64) -> Result<(), std::io::Error> {
        match std::fs::remove_file(self.file(number)) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        self.held.remove(&number);
        Ok(())
    }
}

/// A reading's number, where `name` is one: [`DIGITS`] digits.
fn numbered(name: &str) -> Option<u64> {
    (name.len() == DIGITS && name.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| name.parse().ok())
        .flatten()
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::replacement::{Step, injected};

    use super::{BESIDE, Buffer, numbered};

    /// State transitions of the buffer: readings kept in order, the oldest
    /// first out, each taken away once sent -- and what is kept is there
    /// as it was when the buffer is opened again, a half-written file gone.
    #[test]
    fn readings_are_kept_in_order_and_outlive_the_program() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut buffer = Buffer::open(directory.path(), 100).expect("opened");
        assert!(buffer.is_empty());
        assert_eq!(buffer.oldest().expect("read"), None);
        // Nothing to forget yet.
        assert!(!buffer.forgot_oldest().expect("forgot"));
        for request in [&b"one"[..], b"two", b"three"] {
            assert_eq!(buffer.kept(request).expect("kept"), 0);
        }
        assert_eq!((buffer.len(), buffer.bytes()), (3, 11));
        assert_eq!(buffer.oldest().expect("read"), Some((0, b"one".to_vec())));
        buffer.taken(0).expect("taken");
        std::fs::write(directory.path().join(".new-half"), b"half").expect("left half");
        std::fs::write(directory.path().join("other"), b"not ours").expect("written");
        let mut again = Buffer::open(directory.path(), 100).expect("opened again");
        assert_eq!(again.len(), 2);
        assert_eq!(again.oldest().expect("read"), Some((1, b"two".to_vec())));
        assert!(!directory.path().join(".new-half").exists());
        // Numbered on after the newest kept, never again from nought.
        again.kept(b"four").expect("kept");
        assert!(directory.path().join("00000000000000000003").exists());
        // Taken twice: nothing more to take.
        again.taken(1).expect("taken");
        again.taken(1).expect("taken again");
        assert_eq!(again.oldest().expect("read"), Some((2, b"three".to_vec())));
        // The oldest forgotten: the next is the oldest.
        assert!(again.forgot_oldest().expect("forgot"));
        assert_eq!(again.oldest().expect("read"), Some((3, b"four".to_vec())));
    }

    /// Boundary of the bound: a reading that would pass it drops the
    /// oldest, as many as it takes; one that fits exactly drops none; one
    /// larger than the bound is not kept, counted as dropped.
    #[test]
    fn the_bound_drops_the_oldest_and_counts_them() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut buffer = Buffer::open(directory.path(), 10).expect("opened");
        assert_eq!(buffer.kept(b"aaaa").expect("kept"), 0);
        assert_eq!(buffer.kept(b"bbbbbb").expect("kept"), 0);
        assert_eq!(buffer.bytes(), 10);
        assert_eq!(buffer.kept(b"cccccccc").expect("kept"), 2);
        assert_eq!(buffer.len(), 1);
        assert_eq!(buffer.kept(&[b'd'; 11]).expect("not kept"), 1);
        assert_eq!(
            buffer.oldest().expect("read"),
            Some((2, b"cccccccc".to_vec()))
        );
    }

    /// Error guessing: a reading that could not be written leaves nothing
    /// in a later one's way -- its number spent, and what it wrote beside
    /// the name taken away with the replacement.
    #[test]
    fn a_failed_write_holds_up_no_later_reading() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut buffer = Buffer::open(directory.path(), 100).expect("opened");
        // A directory in the way of the first reading's name.
        std::fs::create_dir(directory.path().join("00000000000000000000")).expect("made");
        assert!(buffer.kept(b"one").is_err());
        assert_eq!(buffer.kept(b"two").expect("kept"), 0);
        assert_eq!(buffer.oldest().expect("read"), Some((1, b"two".to_vec())));
        assert_eq!(buffer.len(), 1);
    }

    /// Where the directory is not there, or a reading cannot be written,
    /// the error is the caller's to say.
    #[test]
    fn a_buffer_that_cannot_be_written_says_so() {
        let directory = tempfile::tempdir().expect("a directory");
        assert!(Buffer::open(&directory.path().join("gone"), 10).is_err());
        let mut buffer = Buffer::open(directory.path(), 10).expect("opened");
        std::fs::create_dir(directory.path().join("00000000000000000000")).expect("in the way");
        assert!(buffer.kept(b"a").is_err());
        assert!(buffer.is_empty());
    }

    /// Verifies: REQ-FILE-1, REQ-FILE-4. Technique: fault injection -- a
    /// crash before each step of a reading's write, both stagings, through
    /// the replacement's `fault-injection`. Oracle: specification -- the
    /// buffer opened again holds the reading before it whole, and the new
    /// one whole or not at all; a file left beside them holds the new one
    /// whole under the buffer's own prefix, and the opening takes it away.
    #[test]
    fn a_power_cut_at_any_step_of_a_write_leaves_no_reading_or_the_whole_one() {
        for unnamed_refused in [false, true] {
            for step in Step::ALL {
                let directory = tempfile::tempdir().expect("a directory");
                let mut buffer = Buffer::open(directory.path(), 100).expect("opened");
                buffer.kept(b"before").expect("kept");
                let staging = unnamed_refused.then(injected::unnamed_files_refused);
                let crash = injected::crash_before(step);
                let first = buffer.kept(b"whole");
                drop((crash, staging));
                let case =
                    format!("a crash before {step:?}, unnamed files refused: {unnamed_refused}");
                for entry in std::fs::read_dir(directory.path()).expect("listed") {
                    let entry = entry.expect("an entry");
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name.starts_with(BESIDE) {
                        assert_eq!(
                            std::fs::read(entry.path()).expect("read"),
                            b"whole",
                            "{case}"
                        );
                    } else {
                        assert!(numbered(&name).is_some(), "{case}: {name}");
                    }
                }
                let mut again = Buffer::open(directory.path(), 100).expect("opened again");
                assert_eq!(
                    again.oldest().expect("read"),
                    Some((0, b"before".to_vec())),
                    "{case}"
                );
                again.taken(0).expect("taken");
                match again.oldest().expect("read") {
                    Some(laid) => assert_eq!(laid, (1, b"whole".to_vec()), "{case}"),
                    None => assert!(first.is_err(), "{case}: a reading kept and not laid"),
                }
                let left = std::fs::read_dir(directory.path())
                    .expect("listed")
                    .filter(|entry| {
                        entry
                            .as_ref()
                            .expect("an entry")
                            .file_name()
                            .to_string_lossy()
                            .starts_with(BESIDE)
                    })
                    .count();
                assert_eq!(left, 0, "{case}");
            }
        }
    }

    /// Partition of names: twenty digits are a reading's; fewer, more, or
    /// anything else are not.
    #[test]
    fn only_twenty_digits_name_a_reading() {
        assert_eq!(numbered("00000000000000000042"), Some(42));
        assert_eq!(numbered("18446744073709551615"), Some(u64::MAX));
        for name in [
            "42",
            "000000000000000000042",
            "0000000000000000004x",
            "99999999999999999999",
        ] {
            assert_eq!(numbered(name), None, "{name}");
        }
    }
}
