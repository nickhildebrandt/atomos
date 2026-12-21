// SPDX-License-Identifier: Apache-2.0

//! The lockout: at most [`LIMIT`] failed attempts in any [`WINDOW`], for
//! the whole machine, every account and every caller together -- the
//! number the storage design gives atomos's own PAM step (§7.6, roadmap
//! M6.27), below the six an hour the TPM forgives, so that typing errors
//! never raise the dictionary-attack counter a person's data and the PIN
//! share once the TPM verifies the password.
//!
//! An attempt is a guess handed to PAM, and it is **counted as a failure
//! before PAM sees it**, as the TPM's own dictionary-attack counter counts
//! an authorization before it checks it: the failure is on the disk --
//! the file and its directory synchronised -- before the answer goes to
//! PAM, and a verdict that is no failed guess takes it back
//! ([`Lockout::refund`]). Power cut, a crash or a verdict that never
//! comes between the two leave the failure counted: no guess is ever
//! free. Four answers handed at once take the four places, and a fifth
//! waits, so that parallel connections buy no extra guesses. A place is
//! never held while a person is still typing, so that a caller that
//! begins and never answers holds none.
//!
//! The failures are kept in the daemon's state directory, one time a line
//! in seconds since the epoch, written whole by a rename: a restart of the
//! daemon or of the machine buys no attempt. A file that cannot be read is
//! taken as the limit reached when it is read -- the lockout fails closed
//! -- and is written anew so, so that the machine is free again a window
//! later rather than locked at every start.

use std::io::Write as _;
use std::path::{Path, PathBuf};

/// The most failed attempts in a [`WINDOW`].
pub const LIMIT: usize = 4;

/// The window the failures are counted in, in seconds: an hour.
pub const WINDOW: u64 = 3600;

/// The failures, those of the attempts under way among them.
#[derive(Debug)]
pub struct Lockout {
    /// The file the failures are kept in.
    path: PathBuf,
    /// When each failure of the window was, in seconds since the epoch.
    failures: Vec<u64>,
}

/// Why the failures could not be kept.
#[derive(Debug, thiserror::Error)]
#[error("the failed attempts could not be written to {}", .path.display())]
pub struct Unkept {
    /// The file.
    path: PathBuf,
    /// What the file system said.
    #[source]
    source: std::io::Error,
}

impl Unkept {
    /// The file the failures could not be written to.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Whether an attempt may begin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// It may: its failure is counted, and on the disk, from the second it
    /// says -- the one [`Lockout::refund`] takes back.
    Taken(u64),
    /// It may not: a place frees in so many seconds.
    Waits(u64),
}

/// How the file read, where it did not.
#[derive(Debug)]
pub enum Unread {
    /// It is the limit reached now, written anew.
    Rewritten,
    /// It is the limit reached now, and could not be written anew.
    Unwritten(Unkept),
}

impl Lockout {
    /// The lockout kept in `path`, as of `now`: the failures the file
    /// holds, or -- where it holds something else -- the limit reached at
    /// `now`, written anew, and the second value saying so, for the
    /// journal.
    #[must_use]
    pub fn open(path: &Path, now: u64) -> (Self, Option<Unread>) {
        let read = match std::fs::read_to_string(path) {
            Ok(text) => text
                .lines()
                .map(str::parse::<u64>)
                .collect::<Result<Vec<_>, _>>()
                .ok(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(Vec::new()),
            Err(_) => None,
        };
        let unreadable = read.is_none();
        let lockout = Self {
            path: path.to_owned(),
            failures: read.unwrap_or_else(|| vec![now; LIMIT]),
        };
        let unread = unreadable.then(|| {
            lockout
                .write()
                .map_or_else(Unread::Unwritten, |()| Unread::Rewritten)
        });
        (lockout, unread)
    }

    /// The failures of the window that ends at `now`; one from the future
    /// -- the clock set back -- counts as now.
    fn counted(&self, now: u64) -> Vec<u64> {
        self.failures
            .iter()
            .map(|&when| when.min(now))
            .filter(|&when| when + WINDOW > now)
            .collect()
    }

    /// The failures brought to `now`: those out of the window dropped, and
    /// one from the future -- the clock set back -- made now, and kept so:
    /// a lockout lasts one window from the clock's change, not until the
    /// clock reaches the failure's time again. Written where it changed;
    /// a file that cannot be written keeps the later times, which lock out
    /// longer after a restart -- the side that fails closed -- and the
    /// next failure taken writes the file again or refuses the attempt.
    fn settle(&mut self, now: u64) {
        let counted = self.counted(now);
        if counted != self.failures {
            self.failures = counted;
            drop(self.write());
        }
    }

    /// Whether an attempt could begin at `now`, without taking a place:
    /// `None` where one is free, or the seconds until the oldest failure
    /// leaves the window.
    #[must_use]
    pub fn waits(&mut self, now: u64) -> Option<u64> {
        self.settle(now);
        if self.failures.len() < LIMIT {
            return None;
        }
        self.failures
            .iter()
            .min()
            .map(|oldest| oldest + WINDOW - now)
    }

    /// An attempt begins at `now`: its failure counted and on the disk
    /// before this returns, or the seconds until a place frees said.
    ///
    /// # Errors
    ///
    /// [`Unkept`], where the failure could not be written: the attempt
    /// may not begin, and nothing is counted.
    pub fn begin(&mut self, now: u64) -> Result<Place, Unkept> {
        if let Some(seconds) = self.waits(now) {
            return Ok(Place::Waits(seconds));
        }
        let mut kept = self.failures.clone();
        kept.push(now);
        let before = std::mem::replace(&mut self.failures, kept);
        match self.write() {
            Ok(()) => Ok(Place::Taken(now)),
            Err(unkept) => {
                self.failures = before;
                Err(unkept)
            }
        }
    }

    /// The attempt whose place was [`Place::Taken`] at `taken` spent no
    /// guess -- it succeeded, or ended for a reason that is not a wrong
    /// answer: its failure is taken back, on the disk before this returns.
    ///
    /// # Errors
    ///
    /// [`Unkept`], where the file could not be written: the failure is
    /// taken back while the daemon runs, and counted again after a
    /// restart -- the side that fails closed.
    pub fn refund(&mut self, taken: u64) -> Result<(), Unkept> {
        if let Some(index) = self.failures.iter().rposition(|&when| when == taken) {
            self.failures.remove(index);
        }
        self.write()
    }

    /// The failures written to the file, whole, by a rename, the file and
    /// then its directory synchronised: the rename itself survives a power
    /// cut only once the directory is.
    fn write(&self) -> Result<(), Unkept> {
        let unkept = |source| Unkept {
            path: self.path.clone(),
            source,
        };
        let mut written = self.path.clone().into_os_string();
        written.push(".new");
        let written = PathBuf::from(written);
        let text: String = self
            .failures
            .iter()
            .map(|when| when.to_string() + "\n")
            .collect();
        let mut file = std::fs::File::create(&written).map_err(unkept)?;
        file.write_all(text.as_bytes()).map_err(unkept)?;
        file.sync_all().map_err(unkept)?;
        std::fs::rename(&written, &self.path).map_err(unkept)?;
        let directory = self.path.parent().unwrap_or(Path::new("/"));
        std::fs::File::open(directory)
            .and_then(|directory| directory.sync_all())
            .map_err(unkept)
    }
}

#[cfg(test)]
mod tests {
    use super::{LIMIT, Lockout, Place, Unread, WINDOW};

    const NOW: u64 = 1_800_000_000;

    fn fresh() -> (tempfile::TempDir, Lockout) {
        let directory = tempfile::tempdir().expect("a directory");
        let (lockout, unread) = Lockout::open(&directory.path().join("failures"), NOW);
        assert!(unread.is_none());
        (directory, lockout)
    }

    fn file(directory: &tempfile::TempDir) -> String {
        std::fs::read_to_string(directory.path().join("failures")).expect("the file")
    }

    #[test]
    fn four_failures_an_hour_and_the_fifth_waits_for_the_first_to_leave() {
        let (directory, mut lockout) = fresh();
        for second in 0..4 {
            assert_eq!(
                lockout.begin(NOW + second).expect("kept"),
                Place::Taken(NOW + second)
            );
        }
        assert_eq!(lockout.waits(NOW + 10), Some(WINDOW - 10));
        assert_eq!(
            lockout.begin(NOW + 10).expect("asked"),
            Place::Waits(WINDOW - 10)
        );
        assert_eq!(
            lockout.begin(NOW + WINDOW - 1).expect("asked"),
            Place::Waits(1)
        );
        assert_eq!(
            lockout.begin(NOW + WINDOW).expect("kept"),
            Place::Taken(NOW + WINDOW)
        );
        // Kept across a restart: the file holds them. The restart's clock
        // is behind the latest, which is made its now.
        let (mut again, unread) = Lockout::open(&directory.path().join("failures"), NOW + 20);
        assert!(unread.is_none());
        assert_eq!(
            again.begin(NOW + 20).expect("asked"),
            Place::Waits(WINDOW - 19)
        );
        assert_eq!(
            file(&directory),
            format!("{}\n{}\n{}\n{}\n", NOW + 1, NOW + 2, NOW + 3, NOW + 20)
        );
    }

    #[test]
    fn a_guess_is_on_the_disk_before_it_is_judged_and_a_crash_keeps_it() {
        let (directory, mut lockout) = fresh();
        assert_eq!(lockout.begin(NOW).expect("kept"), Place::Taken(NOW));
        // Before any verdict, the file already counts it: a power cut or a
        // crash now, and the guess was not free.
        assert_eq!(file(&directory), format!("{NOW}\n"));
        drop(lockout);
        let (again, _) = Lockout::open(&directory.path().join("failures"), NOW + 1);
        assert_eq!(again.counted(NOW + 1), [NOW]);
    }

    #[test]
    fn an_attempt_without_a_guess_spent_is_refunded() {
        let (directory, mut lockout) = fresh();
        for _ in 0..10 {
            assert_eq!(lockout.begin(NOW).expect("kept"), Place::Taken(NOW));
            lockout.refund(NOW).expect("taken back");
        }
        assert_eq!(file(&directory), "");
        // A refund takes back its own failure, and no other.
        assert_eq!(lockout.begin(NOW).expect("kept"), Place::Taken(NOW));
        assert_eq!(lockout.begin(NOW + 5).expect("kept"), Place::Taken(NOW + 5));
        lockout.refund(NOW + 5).expect("taken back");
        assert_eq!(file(&directory), format!("{NOW}\n"));
        // One already gone from the window takes nothing.
        lockout.refund(NOW - WINDOW).expect("written");
        assert_eq!(file(&directory), format!("{NOW}\n"));
    }

    #[test]
    fn attempts_begun_together_take_every_place() {
        let (_directory, mut lockout) = fresh();
        for _ in 0..LIMIT {
            assert_eq!(lockout.begin(NOW).expect("kept"), Place::Taken(NOW));
        }
        // Full of attempts under way: the fifth waits for a refund.
        assert_eq!(lockout.begin(NOW).expect("asked"), Place::Waits(WINDOW));
        lockout.refund(NOW).expect("taken back");
        assert_eq!(lockout.begin(NOW).expect("kept"), Place::Taken(NOW));
    }

    #[test]
    fn a_clock_set_back_counts_its_failures_as_now_for_one_window() {
        let (directory, mut lockout) = fresh();
        for _ in 0..LIMIT {
            assert_eq!(lockout.begin(NOW).expect("kept"), Place::Taken(NOW));
        }
        // A day earlier by the clock: the failures stay in the window, made
        // now, and on the disk so.
        let back = NOW - 24 * WINDOW;
        assert_eq!(lockout.waits(back), Some(WINDOW));
        assert_eq!(file(&directory), format!("{back}\n").repeat(LIMIT));
        // One window later, not a day: a place is free again, and across a
        // restart too.
        let (mut again, _) = Lockout::open(&directory.path().join("failures"), back + WINDOW);
        assert_eq!(again.waits(back + WINDOW - 1), Some(1));
        assert_eq!(
            again.begin(back + WINDOW).expect("kept"),
            Place::Taken(back + WINDOW)
        );
    }

    #[test]
    fn a_file_that_cannot_be_read_locks_out_for_one_window_and_is_written_anew() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("failures");
        std::fs::write(&path, "1\nnot a time\n").expect("the file");
        let (mut lockout, unread) = Lockout::open(&path, NOW);
        assert!(matches!(unread, Some(Unread::Rewritten)));
        assert_eq!(lockout.begin(NOW).expect("asked"), Place::Waits(WINDOW));
        // Written anew as the limit reached then: after a restart a window
        // later, the machine is free again.
        assert_eq!(
            std::fs::read_to_string(&path).expect("the file"),
            format!("{NOW}\n").repeat(LIMIT)
        );
        let (mut later, unread) = Lockout::open(&path, NOW + WINDOW);
        assert!(unread.is_none());
        assert_eq!(
            later.begin(NOW + WINDOW).expect("kept"),
            Place::Taken(NOW + WINDOW)
        );
        // A directory where the file belongs reads as nothing either, and
        // cannot be written anew.
        let (mut lockout, unread) = Lockout::open(directory.path(), NOW);
        let shown = format!("{unread:?}");
        assert!(
            shown.starts_with("Some(Unwritten(Unkept { path: "),
            "{shown}"
        );
        assert_eq!(
            lockout.begin(NOW + 1).expect("asked"),
            Place::Waits(WINDOW - 1)
        );
    }

    #[test]
    fn a_failure_that_cannot_be_written_is_said_and_the_attempt_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let missing = directory.path().join("gone").join("failures");
        let (mut lockout, _) = Lockout::open(&missing, NOW);
        let unkept = lockout.begin(NOW).expect_err("no directory");
        assert_eq!(unkept.path(), missing);
        let said = atomos_journal::said(&unkept);
        assert!(
            said.starts_with("the failed attempts could not be written to "),
            "{said}"
        );
        assert!(said.contains("No such file or directory"), "{said}");
        // Nothing counted: no guess went to PAM.
        assert_eq!(lockout.counted(NOW), Vec::<u64>::new());
        // A refund that cannot be written is said too, and counts while the
        // daemon runs.
        lockout.failures = vec![NOW];
        assert!(lockout.refund(NOW).is_err());
        assert_eq!(lockout.counted(NOW), Vec::<u64>::new());
    }
}
