// SPDX-License-Identifier: Apache-2.0

//! The growing wait after failed attempts, an account at a time, and never
//! a lock that lasts (the owner's decision of 2026-12-22, "login 1"; NIST
//! SP 800-63B-4, 3.2.2).
//!
//! An account's first [`FREE`] failures in a row cost nothing: typing
//! errors. After the fifth, the next attempt waits [`FIRST_WAIT`], and
//! every further failure doubles the wait, up to [`LONGEST_WAIT`], an hour
//! -- so that a person who forgot their password is back an hour later at
//! the latest, and a guesser has at most a guess an hour, twenty-four a
//! day, against a password the policy took. A success ends the run; so do
//! [`QUIET`] seconds without a failure.
//!
//! An attempt is **counted as a failure before it is judged**: on the disk
//! -- the file and its directory synchronised -- before the answer goes to
//! PAM ([`Throttle::begin`]); a success clears the run
//! ([`Throttle::succeeded`]), and a verdict that is no wrong guess takes
//! the failure back ([`Throttle::refund`]). A power cut, a crash or a
//! verdict that never comes in between leave it counted: no guess is ever
//! free. Attempts begun together each take their place, so that parallel
//! connections buy no extra guesses.
//!
//! The failures are kept in one file, a line an account -- its name, its
//! failures in a row, the second of the last -- written whole by a rename,
//! so that a restart of the daemon or of the machine buys no attempt, and
//! whichever way a person came to the machine counted against the same
//! line. A file that cannot be read is taken as every account at the
//! longest wait from the moment it was read -- the throttle fails closed
//! -- and is written anew so, so that the machine is open again an hour
//! later rather than locked at every start.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use atomos_accounts::name::Rule;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

/// The failures in a row that cost no wait.
pub const FREE: u32 = 5;

/// The wait after the first failure beyond [`FREE`], in seconds.
pub const FIRST_WAIT: u64 = 30;

/// The longest wait, in seconds: an hour.
pub const LONGEST_WAIT: u64 = 3600;

/// The seconds without a failure after which an account's run is
/// forgotten: a day.
pub const QUIET: u64 = 86_400;

/// The name the file gives every account at once, where it could not be
/// read: no account's name, which begins with a letter.
const EVERY: &str = "*";

/// The wait after `failures` failures in a row, in seconds.
#[must_use]
pub fn wait(failures: u32) -> u64 {
    match failures.checked_sub(FREE) {
        None => 0,
        Some(beyond) => 1_u64
            .checked_shl(beyond)
            .and_then(|factor| factor.checked_mul(FIRST_WAIT))
            .map_or(LONGEST_WAIT, |seconds| seconds.min(LONGEST_WAIT)),
    }
}

/// An account's run of failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    /// The failures in a row.
    pub failures: u32,
    /// The second of the last, since the epoch.
    pub last: u64,
}

impl Run {
    /// The run as of `now`: forgotten after [`QUIET`] seconds; a last
    /// failure in the future -- the clock set back -- made now.
    fn settled(self, now: u64) -> Option<Self> {
        let last = self.last.min(now);
        (last.saturating_add(QUIET) > now).then_some(Self {
            failures: self.failures,
            last,
        })
    }

    /// The seconds from `now` until the next attempt may begin, where it
    /// may not yet.
    fn waits(self, now: u64) -> Option<u64> {
        let until = self.last.saturating_add(wait(self.failures));
        (until > now).then(|| until - now)
    }
}

/// The failed attempts of every account.
#[derive(Debug)]
pub struct Throttle {
    /// The file they are kept in.
    path: PathBuf,
    /// Each account's run, by its name, [`EVERY`] for all at once.
    runs: Vec<(String, Run)>,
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
    /// It may: its failure is counted, and on the disk.
    Taken,
    /// It may not: the account's next attempt waits so many seconds.
    Waits(u64),
}

/// How the file read, where it did not.
#[derive(Debug)]
pub enum Unread {
    /// Every account waits the longest wait from now, written anew so.
    Rewritten,
    /// Every account waits the longest wait from now, and it could not be
    /// written anew.
    Unwritten(Unkept),
}

/// The runs `text` holds, a line an account: its name -- or `*`, every
/// account at once -- its failures and the second of the last, separated
/// by a space; `None` for any line of another shape, an account named
/// twice among them.
#[must_use]
pub fn read(text: &str) -> Option<Vec<(String, Run)>> {
    let mut runs: Vec<(String, Run)> = Vec::new();
    for line in text.lines() {
        let mut fields = line.split(' ');
        let (Some(name), Some(failures), Some(last), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return None;
        };
        // A person's account, by Debian's rule, as the login daemon lists
        // the persons: no space and no line break, which would end a field.
        let named = name == EVERY || Rule::Person.admits(name);
        if !named || runs.iter().any(|(known, _)| known == name) {
            return None;
        }
        let run = Run {
            failures: failures.parse().ok()?,
            last: last.parse().ok()?,
        };
        runs.push((name.to_owned(), run));
    }
    Some(runs)
}

/// `runs` as the file holds them, which [`read`] reads back.
#[must_use]
pub fn written(runs: &[(String, Run)]) -> String {
    let mut text = String::new();
    for (name, run) in runs {
        text.push_str(name);
        text.push(' ');
        text.push_str(&run.failures.to_string());
        text.push(' ');
        text.push_str(&run.last.to_string());
        text.push('\n');
    }
    text
}

impl Throttle {
    /// The throttle kept in `path`, as of `now`: the runs the file holds,
    /// or -- where it holds something else -- every account at the
    /// longest wait from `now`, written anew, and the second value saying
    /// so, for the journal.
    #[must_use]
    pub fn open(path: &Path, now: u64) -> (Self, Option<Unread>) {
        let read = match std::fs::read_to_string(path) {
            Ok(text) => read(&text),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(Vec::new()),
            Err(_) => None,
        };
        let unreadable = read.is_none();
        let every = Run {
            failures: u32::MAX,
            last: now,
        };
        let throttle = Self {
            path: path.to_owned(),
            runs: read.unwrap_or_else(|| vec![(EVERY.to_owned(), every)]),
        };
        let unread = unreadable.then(|| {
            throttle
                .write()
                .map_or_else(Unread::Unwritten, |()| Unread::Rewritten)
        });
        (throttle, unread)
    }

    /// The runs brought to `now`: those forgotten dropped, and a last
    /// failure from the future made now, and kept so -- a wait lasts from
    /// the clock's change, not until the clock reaches the failure's time
    /// again. Written where it changed; a file that cannot be written
    /// keeps the later times, which wait longer after a restart -- the
    /// side that fails closed.
    fn settle(&mut self, now: u64) {
        let settled: Vec<(String, Run)> = self
            .runs
            .iter()
            .filter_map(|(name, run)| run.settled(now).map(|run| (name.clone(), run)))
            .collect();
        if settled != self.runs {
            self.runs = settled;
            drop(self.write());
        }
    }

    /// The run of `account`, as kept: what [`Self::restore`] puts back.
    #[must_use]
    pub fn run(&self, account: &str) -> Option<Run> {
        self.runs
            .iter()
            .find(|(name, _)| name == account)
            .map(|&(_, run)| run)
    }

    /// The failures in a row kept for `account`, its own run's: 0 where it
    /// has none. The wait every account is held at after a file that could
    /// not be read is no failure of any account's, and is not counted here
    /// ([`Self::waits`] says it). What the login daemon says beside each
    /// attempt, for whoever reads the journal after an attack.
    #[must_use]
    pub fn failures(&self, account: &str) -> u32 {
        self.run(account).map_or(0, |run| run.failures)
    }

    /// Whether an attempt for `account` could begin at `now`, without
    /// taking a place: `None` where it may, or the seconds it waits.
    #[must_use]
    pub fn waits(&mut self, account: &str, now: u64) -> Option<u64> {
        self.settle(now);
        [self.run(account), self.run(EVERY)]
            .into_iter()
            .flatten()
            .filter_map(|run| run.waits(now))
            .max()
    }

    /// An attempt for `account` begins at `now`: its failure counted and
    /// on the disk before this returns, or the seconds the account waits
    /// said.
    ///
    /// # Errors
    ///
    /// [`Unkept`], where the failure could not be written, or `account` is
    /// no name of a person's account (Debian's rule, [`Rule::Person`]) -- a
    /// name the file could not read back, which would make every account
    /// wait after the next start: the attempt may not begin, and nothing is
    /// counted.
    pub fn begin(&mut self, account: &str, now: u64) -> Result<Place, Unkept> {
        if !Rule::Person.admits(account) {
            return Err(Unkept {
                path: self.path.clone(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("{account:?} is no account's name, which the file keeps alone"),
                ),
            });
        }
        if let Some(seconds) = self.waits(account, now) {
            return Ok(Place::Waits(seconds));
        }
        let before = self.runs.clone();
        let failures = self.run(account).map_or(0, |run| run.failures);
        let run = Run {
            failures: failures.saturating_add(1),
            last: now,
        };
        self.runs.retain(|(name, _)| name != account);
        self.runs.push((account.to_owned(), run));
        self.write().inspect_err(|_| self.runs = before)?;
        Ok(Place::Taken)
    }

    /// The attempt for `account` whose place was [`Place::Taken`] spent no
    /// guess -- it ended for a reason that is no wrong answer: its failure
    /// is taken back, on the disk before this returns, and a run left with
    /// none is ended. The second of the last failure stays: a later one
    /// only waits longer.
    ///
    /// # Errors
    ///
    /// [`Unkept`], where the file could not be written: the failure is
    /// taken back while the daemon runs, and counted again after a
    /// restart -- the side that fails closed.
    pub fn refund(&mut self, account: &str) -> Result<(), Unkept> {
        if let Some((_, run)) = self.runs.iter_mut().find(|(name, _)| name == account) {
            run.failures = run.failures.saturating_sub(1);
        }
        // A run of no failure is no run.
        self.runs.retain(|(_, run)| run.failures > 0);
        self.write()
    }

    /// The attempt for `account` whose place was [`Place::Taken`] is given
    /// back whole: its run put back as `run`, as [`Self::run`] said it
    /// before the attempt began, the second of the last failure with it, on
    /// the disk before this returns. For a line whose success spends
    /// nothing and ends nothing -- the login daemon's line of tries at the
    /// TPM, where a right password is given back and only a day without a
    /// failure forgets the run --; [`Self::refund`] is the sign-in's own,
    /// whose success ends the run.
    ///
    /// # Errors
    ///
    /// [`Unkept`], where the file could not be written: the attempt is
    /// given back while the daemon runs, and counted again after a restart
    /// -- the side that fails closed.
    pub fn restore(&mut self, account: &str, run: Option<Run>) -> Result<(), Unkept> {
        self.runs.retain(|(name, _)| name != account);
        if let Some(run) = run {
            self.runs.push((account.to_owned(), run));
        }
        self.write()
    }

    /// The attempt for `account` succeeded: its run ends, on the disk
    /// before this returns.
    ///
    /// # Errors
    ///
    /// [`Unkept`], where the file could not be written: the run is ended
    /// while the daemon runs, and counted again after a restart.
    pub fn succeeded(&mut self, account: &str) -> Result<(), Unkept> {
        self.runs.retain(|(name, _)| name != account);
        self.write()
    }

    /// The runs written to the file, its content replaced whole and on the
    /// disk before this returns ([`atomos_syscall_process::replacement::replace`]).
    fn write(&self) -> Result<(), Unkept> {
        let text = written(&self.runs);
        // Readable by the daemon alone: who failed to log in, and when, is
        // nobody else's to read.
        replace(
            &self.path,
            Attributes::mode(0o600),
            Existing::Replaced,
            |mut file| file.write_all(text.as_bytes()),
        )
        .map_err(|source| Unkept {
            path: self.path.clone(),
            source,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{FIRST_WAIT, FREE, LONGEST_WAIT, Place, QUIET, Throttle, Unread, read, wait};

    const NOW: u64 = 1_800_000_000;

    fn fresh() -> (tempfile::TempDir, Throttle) {
        let directory = tempfile::tempdir().expect("a directory");
        let (throttle, unread) = Throttle::open(&directory.path().join("attempts"), NOW);
        assert!(unread.is_none());
        (directory, throttle)
    }

    /// The file as written, which is the daemon's alone to read.
    fn file(directory: &tempfile::TempDir) -> String {
        use std::os::unix::fs::PermissionsExt as _;
        let path = directory.path().join("attempts");
        let mode = std::fs::metadata(&path)
            .expect("the file")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "{mode:o}");
        std::fs::read_to_string(path).expect("the file")
    }

    #[test]
    fn the_wait_doubles_from_thirty_seconds_after_five_failures_up_to_an_hour() {
        let waits: Vec<u64> = (0..=13).map(wait).collect();
        assert_eq!(
            waits,
            [0, 0, 0, 0, 0, 30, 60, 120, 240, 480, 960, 1920, 3600, 3600]
        );
        assert_eq!(wait(FREE), FIRST_WAIT);
        assert_eq!(wait(u32::MAX), LONGEST_WAIT);
        assert_eq!(wait(FREE + 63), LONGEST_WAIT);
        assert_eq!(wait(FREE + 64), LONGEST_WAIT);
    }

    #[test]
    fn five_failures_are_free_and_the_sixth_attempt_waits_for_its_account_alone() {
        let (directory, mut throttle) = fresh();
        for second in 0..5 {
            assert_eq!(
                throttle.begin("ada", NOW + second).expect("kept"),
                Place::Taken
            );
        }
        assert_eq!(throttle.waits("ada", NOW + 4), Some(FIRST_WAIT));
        assert_eq!(
            throttle.begin("ada", NOW + 10).expect("asked"),
            Place::Waits(FIRST_WAIT - 6)
        );
        // Another account is not held by ada's failures.
        assert_eq!(throttle.waits("grace", NOW + 10), None);
        assert_eq!(
            throttle.begin("grace", NOW + 10).expect("kept"),
            Place::Taken
        );
        // After the wait, one more, and the wait doubles.
        assert_eq!(
            throttle.begin("ada", NOW + 4 + FIRST_WAIT).expect("kept"),
            Place::Taken
        );
        assert_eq!(
            throttle.waits("ada", NOW + 4 + FIRST_WAIT),
            Some(2 * FIRST_WAIT)
        );
        assert_eq!(
            file(&directory),
            format!("grace 1 {}\nada 6 {}\n", NOW + 10, NOW + 4 + FIRST_WAIT)
        );
        // Kept across a restart.
        let (mut again, unread) = Throttle::open(&directory.path().join("attempts"), NOW + 40);
        assert!(unread.is_none());
        assert_eq!(again.waits("ada", NOW + 40), Some(2 * FIRST_WAIT - 6));
    }

    #[test]
    fn a_success_ends_the_run_and_a_quiet_day_forgets_it() {
        let (directory, mut throttle) = fresh();
        for _ in 0..FREE {
            assert_eq!(throttle.begin("ada", NOW).expect("kept"), Place::Taken);
        }
        throttle.succeeded("ada").expect("written");
        assert_eq!(throttle.waits("ada", NOW), None);
        assert_eq!(file(&directory), "");
        for _ in 0..FREE {
            assert_eq!(throttle.begin("ada", NOW).expect("kept"), Place::Taken);
        }
        assert_eq!(throttle.waits("ada", NOW + QUIET - 1), None);
        assert_eq!(file(&directory), format!("ada 5 {NOW}\n"));
        assert_eq!(throttle.waits("ada", NOW + QUIET), None);
        assert_eq!(file(&directory), "");
    }

    #[test]
    fn a_guess_is_on_the_disk_before_it_is_judged_and_a_refund_takes_it_back() {
        let (directory, mut throttle) = fresh();
        assert_eq!(throttle.begin("ada", NOW).expect("kept"), Place::Taken);
        assert_eq!(file(&directory), format!("ada 1 {NOW}\n"));
        assert_eq!(throttle.begin("ada", NOW).expect("kept"), Place::Taken);
        throttle.refund("ada").expect("written");
        assert_eq!(file(&directory), format!("ada 1 {NOW}\n"));
        // A run left with no failure is ended.
        throttle.refund("ada").expect("written");
        assert_eq!(file(&directory), "");
        // A refund for an account with no run changes nothing.
        throttle.refund("grace").expect("written");
        assert_eq!(file(&directory), "");
    }

    /// Equivalence: an account with no run, one with a run, the run taken
    /// back and ended, and every account held after a file that could not
    /// be read -- which counts as no account's failure.
    #[test]
    fn an_account_s_failures_are_its_own_run_s() {
        let (_directory, mut throttle) = fresh();
        assert_eq!(throttle.failures("ada"), 0);
        for _ in 0..3 {
            assert_eq!(throttle.begin("ada", NOW).expect("kept"), Place::Taken);
        }
        assert_eq!(throttle.failures("ada"), 3);
        assert_eq!(throttle.failures("grace"), 0);
        throttle.refund("ada").expect("written");
        assert_eq!(throttle.failures("ada"), 2);
        throttle.succeeded("ada").expect("written");
        assert_eq!(throttle.failures("ada"), 0);
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("attempts");
        std::fs::write(&path, "unreadable\n").expect("the file");
        let (mut held, _) = Throttle::open(&path, NOW);
        assert_eq!(held.waits("ada", NOW), Some(LONGEST_WAIT));
        assert_eq!(held.failures("ada"), 0);
    }

    /// Equivalence: an attempt given back to a run that had none, and to
    /// one that had failures -- the run as it was, its last second among
    /// it, so that the wait after it is the wait before.
    #[test]
    fn an_attempt_given_back_whole_leaves_the_run_as_it_was() {
        let (directory, mut throttle) = fresh();
        let before = throttle.run("ada");
        assert_eq!(before, None);
        assert_eq!(throttle.begin("ada", NOW).expect("kept"), Place::Taken);
        throttle.restore("ada", before).expect("written");
        assert_eq!(throttle.run("ada"), None);
        assert_eq!(file(&directory), "");
        for _ in 0..FREE {
            assert_eq!(throttle.begin("ada", NOW).expect("kept"), Place::Taken);
        }
        let before = throttle.run("ada");
        let later = NOW + FIRST_WAIT;
        assert_eq!(throttle.begin("ada", later).expect("kept"), Place::Taken);
        throttle.restore("ada", before).expect("written");
        assert_eq!(throttle.run("ada"), before);
        assert_eq!(throttle.waits("ada", later), None);
        assert_eq!(file(&directory), format!("ada 5 {NOW}\n"));
        // A file that cannot be written: given back in memory, said.
        let missing = directory.path().join("gone").join("attempts");
        let (mut unwritable, _) = Throttle::open(&missing, NOW);
        assert!(unwritable.restore("ada", before).is_err());
        assert_eq!(unwritable.run("ada"), before);
    }

    #[test]
    fn attempts_begun_together_take_their_places_and_the_next_waits() {
        let (_directory, mut throttle) = fresh();
        for _ in 0..FREE {
            assert_eq!(throttle.begin("ada", NOW).expect("kept"), Place::Taken);
        }
        assert_eq!(
            throttle.begin("ada", NOW).expect("asked"),
            Place::Waits(FIRST_WAIT)
        );
        throttle.refund("ada").expect("written");
        assert_eq!(throttle.begin("ada", NOW).expect("kept"), Place::Taken);
    }

    #[test]
    fn a_clock_set_back_counts_the_failures_as_now() {
        let (directory, mut throttle) = fresh();
        for _ in 0..FREE {
            assert_eq!(throttle.begin("ada", NOW).expect("kept"), Place::Taken);
        }
        let back = NOW - 10 * QUIET;
        assert_eq!(throttle.waits("ada", back), Some(FIRST_WAIT));
        assert_eq!(file(&directory), format!("ada 5 {back}\n"));
    }

    #[test]
    fn a_file_that_cannot_be_read_holds_every_account_for_an_hour() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("attempts");
        std::fs::write(&path, "ada 1\n").expect("the file");
        let (mut throttle, unread) = Throttle::open(&path, NOW);
        assert!(matches!(unread, Some(Unread::Rewritten)));
        assert_eq!(throttle.waits("ada", NOW), Some(LONGEST_WAIT));
        assert_eq!(
            throttle.begin("grace", NOW + 1).expect("asked"),
            Place::Waits(LONGEST_WAIT - 1)
        );
        assert_eq!(
            std::fs::read_to_string(&path).expect("the file"),
            format!("* {} {NOW}\n", u32::MAX)
        );
        // An hour later, open again: after a restart too.
        let (mut later, unread) = Throttle::open(&path, NOW + LONGEST_WAIT);
        assert!(unread.is_none());
        assert_eq!(
            later.begin("ada", NOW + LONGEST_WAIT).expect("kept"),
            Place::Taken
        );
        // A directory where the file belongs cannot be read or written.
        let (mut throttle, unread) = Throttle::open(directory.path(), NOW);
        let shown = format!("{unread:?}");
        assert!(
            shown.starts_with("Some(Unwritten(Unkept { path: "),
            "{shown}"
        );
        assert_eq!(throttle.waits("ada", NOW), Some(LONGEST_WAIT));
    }

    #[test]
    fn a_failure_that_cannot_be_written_is_said_and_nothing_is_counted() {
        let directory = tempfile::tempdir().expect("a directory");
        let missing = directory.path().join("gone").join("attempts");
        let (mut throttle, _) = Throttle::open(&missing, NOW);
        let unkept = throttle.begin("ada", NOW).expect_err("no directory");
        assert_eq!(unkept.path(), missing);
        let said = unkept.to_string();
        assert!(
            said.starts_with("the failed attempts could not be written to "),
            "{said}"
        );
        assert_eq!(throttle.waits("ada", NOW), None);
        assert!(throttle.refund("ada").is_err());
        assert!(throttle.succeeded("ada").is_err());
    }

    #[test]
    fn the_file_is_read_line_by_line_and_refused_whole_for_one_wrong_line() {
        assert_eq!(read(""), Some(Vec::new()));
        assert!(read("ada 2 100\n* 1 5\n").is_some());
        for wrong in [
            "ada 2\n",
            "ada 2 100 x\n",
            "Ada 2 100\n",
            "ada two 100\n",
            "ada 2 -1\n",
            "ada 2 100\nada 3 100\n",
            "ada  2 100\n",
        ] {
            assert_eq!(read(wrong), None, "{wrong:?}");
        }
    }

    #[test]
    fn the_file_keeps_the_names_of_a_person_s_account_by_debian_s_rule() {
        // Debian's rule for a person's account: `nobody` and 32 bytes are
        // one, `_apt` (a system account's) and 33 bytes are none.
        let longest = "a".repeat(32);
        for kept in ["nobody", "a", "anna-lena", "x_1", longest.as_str()] {
            let line = format!("{kept} 2 100\n");
            assert_eq!(
                read(&line).map(|runs| runs.into_iter().map(|(name, _)| name).collect::<Vec<_>>()),
                Some(vec![kept.to_owned()]),
                "{kept}"
            );
        }
        let longer = "a".repeat(33);
        for unkept in [
            "_apt",
            "1a",
            "-a",
            "A",
            "a@b",
            "a.b",
            longer.as_str(),
            "\u{e4}",
        ] {
            assert_eq!(read(&format!("{unkept} 2 100\n")), None, "{unkept}");
        }
    }

    #[test]
    fn no_attempt_begins_for_what_is_no_account_s_name() {
        // A name the file could not read back would make every account
        // wait after the next start: refused, nothing counted or written.
        let (directory, mut throttle) = fresh();
        for unnamed in ["Ada", "ada lovelace", "ada\n*", ""] {
            let refused = throttle.begin(unnamed, NOW).expect_err("refused");
            assert_eq!(refused.path(), directory.path().join("attempts"));
            let cause = std::error::Error::source(&refused)
                .and_then(|cause| cause.downcast_ref::<std::io::Error>())
                .map(std::io::Error::kind);
            assert_eq!(cause, Some(std::io::ErrorKind::InvalidInput), "{refused:?}");
        }
        assert!(!directory.path().join("attempts").exists());
        assert_eq!(throttle.waits("ada", NOW), None);
    }
}
