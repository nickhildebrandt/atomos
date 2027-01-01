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
//!
//! **The ledger** ([`Ledger`]; [`Throttle::open_with_ledger`]): where the
//! attempts are tries at a count that forgives failures by itself -- the
//! login daemon's at the TPM, whose count of failed authorizations heals
//! one in each interval it runs --, the same file keeps, beside the lines,
//! every failure an account put into that count and has not yet seen it
//! forgive, the oldest first, and the count as it was last read. Each
//! attempt is charged to it as it begins and given back with the attempt;
//! only a fall of the count, read at the next attempt
//! ([`Throttle::counted`]), forgives: so many failures, the oldest first.
//! No wall clock, start or success forgives one. A rise the ledger did not
//! charge -- a start after a power cut, another system's tries -- is
//! [`NOBODY`]'s, kept in its place among the others and forgiven in its
//! turn, so that the failures of cuts heal as the count heals and never
//! stand behind an account's.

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

/// The failures accounts put into a count that forgives them by itself --
/// a TPM's of failed authorizations -- and have not yet seen it forgive,
/// kept beside their runs: what [`Throttle::open_with_ledger`] keeps.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ledger {
    /// The count as it was last read, raised by each failure charged since
    /// and lowered by each given back: what the next reading is compared
    /// with.
    pub seen: u32,
    /// The account of each failure not yet forgiven, the oldest first.
    pub owed: Vec<String>,
}

impl Ledger {
    /// The count read as `counter`: a fall from [`Self::seen`] forgives so
    /// many failures, the oldest first; a rise -- failures the ledger did
    /// not charge, its own charges being in `seen` already -- is so many
    /// failures of [`NOBODY`]'s, the newest, forgiven in their turn as any
    /// other. `counter` is then what is seen. Whether anything changed.
    fn counted(&mut self, counter: u32) -> bool {
        if counter == self.seen {
            return false;
        }
        let fallen = usize::try_from(self.seen.saturating_sub(counter)).unwrap_or(usize::MAX);
        let forgiven = fallen.min(self.owed.len());
        self.owed.drain(..forgiven);
        let risen = usize::try_from(counter.saturating_sub(self.seen)).unwrap_or(usize::MAX);
        self.owed
            .extend(std::iter::repeat_n(NOBODY, risen).map(str::to_owned));
        self.seen = counter;
        true
    }

    /// A failure of `account`'s charged, the newest.
    fn charged(&mut self, account: &str) {
        self.owed.push(account.to_owned());
        self.seen = self.seen.saturating_add(1);
    }

    /// The failure of `account`'s charged last given back, the count
    /// having counted nothing of it.
    fn given_back(&mut self, account: &str) {
        if let Some(newest) = self.owed.iter().rposition(|owed| owed == account) {
            self.owed.remove(newest);
        }
        self.seen = self.seen.saturating_sub(1);
        // Never more failures owed than the count holds: where none of
        // `account`'s stood to be given back, the oldest is forgiven.
        let over = self
            .owed
            .len()
            .saturating_sub(usize::try_from(self.seen).unwrap_or(usize::MAX));
        self.owed.drain(..over);
    }
}

/// What the file holds: each account's run and, in a file kept with one,
/// the ledger.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Kept {
    /// Each account's run, by its name, `*` for all at once.
    pub runs: Vec<(String, Run)>,
    /// The ledger, where the file keeps one.
    pub ledger: Option<Ledger>,
}

/// The failed attempts of every account.
#[derive(Debug)]
pub struct Throttle {
    /// The file they are kept in.
    path: PathBuf,
    /// Each account's run, by its name, [`EVERY`] for all at once, and the
    /// ledger, where this throttle keeps one ([`Self::open_with_ledger`]).
    kept: Kept,
}

atomos_error::error! {
    /// Why the failures could not be kept.
    #[error("the failed attempts could not be written to {}", path.display())]
    #[derive(Debug)]
    pub struct Unkept {
        /// The file.
        path: PathBuf,
        /// What the file system said.
        #[source]
        source: std::io::Error,
    }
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

/// The first field of the ledger's line: no account's name, which begins
/// with a letter, nor [`EVERY`].
const LEDGER: &str = "=";

/// Whose the failures on the ledger are that no account was charged -- a
/// start after a power cut, another system's tries --: no account's name,
/// which begins with a letter, nor the file's name for every account,
/// `*`, or the first field of its ledger's line, `=`.
pub const NOBODY: &str = "-";

/// What `text` holds, a line an account -- its name, or `*`, every account
/// at once, its failures and the second of the last, separated by a space
/// -- and at most one line of the ledger: `=`, the count as last seen, and
/// the account of each failure not yet forgiven, or [`NOBODY`], the oldest
/// first, each separated by a space. `None` for any line of another shape,
/// an account named twice among the runs, a second ledger, or one that owes
/// more failures than the count it last saw.
#[must_use]
pub fn read(text: &str) -> Option<Kept> {
    let mut kept = Kept::default();
    for line in text.lines() {
        let mut fields = line.split(' ');
        let name = fields.next()?;
        if name == LEDGER {
            let seen: u32 = fields.next()?.parse().ok()?;
            let owed: Vec<String> = fields.map(str::to_owned).collect();
            // More failures owed than the count holds would never be
            // forgiven, as no count falls below nought: no ledger written
            // holds so many.
            let held = usize::try_from(seen).is_ok_and(|seen| owed.len() <= seen);
            let named = owed
                .iter()
                .all(|owed| owed == NOBODY || Rule::Person.admits(owed));
            if kept.ledger.is_some() || !held || !named {
                return None;
            }
            kept.ledger = Some(Ledger { seen, owed });
            continue;
        }
        let (Some(failures), Some(last), None) = (fields.next(), fields.next(), fields.next())
        else {
            return None;
        };
        // A person's account, by Debian's rule, as the login daemon lists
        // the persons: no space and no line break, which would end a field.
        let named = name == EVERY || Rule::Person.admits(name);
        if !named || kept.runs.iter().any(|(known, _)| known == name) {
            return None;
        }
        let run = Run {
            failures: failures.parse().ok()?,
            last: last.parse().ok()?,
        };
        kept.runs.push((name.to_owned(), run));
    }
    Some(kept)
}

/// `kept` as the file holds it, which [`read`] reads back: the runs, then
/// the ledger.
#[must_use]
pub fn written(kept: &Kept) -> String {
    let mut text = String::new();
    for (name, run) in &kept.runs {
        text.push_str(name);
        text.push(' ');
        text.push_str(&run.failures.to_string());
        text.push(' ');
        text.push_str(&run.last.to_string());
        text.push('\n');
    }
    if let Some(ledger) = &kept.ledger {
        text.push_str(LEDGER);
        text.push(' ');
        text.push_str(&ledger.seen.to_string());
        for owed in &ledger.owed {
            text.push(' ');
            text.push_str(owed);
        }
        text.push('\n');
    }
    text
}

impl Throttle {
    /// The throttle kept in `path`, as of `now`: the runs the file holds,
    /// or -- where it holds something else, a ledger among it -- every
    /// account at the longest wait from `now`, written anew, and the second
    /// value saying so, for the journal.
    #[must_use]
    pub fn open(path: &Path, now: u64) -> (Self, Option<Unread>) {
        Self::opened(path, now, false)
    }

    /// The throttle kept in `path` with its [`Ledger`], as of `now`: as
    /// [`Self::open`], the ledger the file holds, or an empty one where it
    /// holds none -- the count's first reading then forgives nothing. A
    /// file that cannot be read loses its ledger with its runs, and every
    /// account waits the longest wait; what that buys past the count's own
    /// gate is nothing, as the count itself is the one no file holds.
    #[must_use]
    pub fn open_with_ledger(path: &Path, now: u64) -> (Self, Option<Unread>) {
        Self::opened(path, now, true)
    }

    /// The throttle kept in `path`, as of `now`, with a ledger where
    /// `ledgered`: a file of the other kind is one that cannot be read.
    fn opened(path: &Path, now: u64, ledgered: bool) -> (Self, Option<Unread>) {
        let read = match std::fs::read_to_string(path) {
            Ok(text) => read(&text).filter(|kept| ledgered || kept.ledger.is_none()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(Kept::default()),
            Err(_) => None,
        };
        let unreadable = read.is_none();
        let every = Run {
            failures: u32::MAX,
            last: now,
        };
        let kept = read.unwrap_or_else(|| Kept {
            runs: vec![(EVERY.to_owned(), every)],
            ledger: None,
        });
        let throttle = Self {
            path: path.to_owned(),
            kept: Kept {
                runs: kept.runs,
                ledger: ledgered.then(|| kept.ledger.unwrap_or_default()),
            },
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
            .kept
            .runs
            .iter()
            .filter_map(|(name, run)| run.settled(now).map(|run| (name.clone(), run)))
            .collect();
        if settled != self.kept.runs {
            self.kept.runs = settled;
            drop(self.write());
        }
    }

    /// The run of `account`, as kept: what [`Self::restore`] puts back.
    #[must_use]
    pub fn run(&self, account: &str) -> Option<Run> {
        self.kept
            .runs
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

    /// An attempt for `account` begins at `now`: its failure counted -- and
    /// charged to the ledger, where this throttle keeps one -- and on the
    /// disk before this returns, or the seconds the account waits said.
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
        let before = self.kept.clone();
        let failures = self.run(account).map_or(0, |run| run.failures);
        let run = Run {
            failures: failures.saturating_add(1),
            last: now,
        };
        self.kept.runs.retain(|(name, _)| name != account);
        self.kept.runs.push((account.to_owned(), run));
        if let Some(ledger) = &mut self.kept.ledger {
            ledger.charged(account);
        }
        self.write().inspect_err(|_| self.kept = before)?;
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
        if let Some((_, run)) = self.kept.runs.iter_mut().find(|(name, _)| name == account) {
            run.failures = run.failures.saturating_sub(1);
        }
        // A run of no failure is no run.
        self.kept.runs.retain(|(_, run)| run.failures > 0);
        self.write()
    }

    /// The attempt for `account` whose place was [`Place::Taken`] is given
    /// back whole: its run put back as `run`, as [`Self::run`] said it
    /// before the attempt began, the second of the last failure with it,
    /// and its failure taken off the ledger, where this throttle keeps one,
    /// the count having counted nothing of it -- on the disk before this
    /// returns. For a line whose success spends nothing and ends nothing --
    /// the login daemon's line of tries at the TPM, where a right password
    /// is given back and only a day without a failure forgets the run --;
    /// [`Self::refund`] is the sign-in's own, whose success ends the run.
    ///
    /// # Errors
    ///
    /// [`Unkept`], where the file could not be written: the attempt is
    /// given back while the daemon runs, and counted again after a restart
    /// -- the side that fails closed.
    pub fn restore(&mut self, account: &str, run: Option<Run>) -> Result<(), Unkept> {
        self.kept.runs.retain(|(name, _)| name != account);
        if let Some(run) = run {
            self.kept.runs.push((account.to_owned(), run));
        }
        if let Some(ledger) = &mut self.kept.ledger {
            ledger.given_back(account);
        }
        self.write()
    }

    /// The count the ledger is kept against read as `counter`: a fall since
    /// it was last read forgives so many failures, the oldest first; a rise
    /// is so many of [`NOBODY`]'s, the newest. Written where it changed; a
    /// file that cannot be written keeps the reading before and the
    /// failures it forgave, which the next reading after a restart compares
    /// with the count again: the same fall forgives the same, and one a cut
    /// came between forgives less -- the side that fails closed. Nothing
    /// without a ledger.
    pub fn counted(&mut self, counter: u32) {
        if self
            .kept
            .ledger
            .as_mut()
            .is_some_and(|ledger| ledger.counted(counter))
        {
            drop(self.write());
        }
    }

    /// The failures of `account`'s on the ledger, not yet forgiven: 0
    /// without a ledger.
    #[must_use]
    pub fn owed(&self, account: &str) -> u32 {
        self.kept.ledger.as_ref().map_or(0, |ledger| {
            let owed = ledger.owed.iter().filter(|owed| *owed == account).count();
            u32::try_from(owed).unwrap_or(u32::MAX)
        })
    }

    /// How many failures the count must forgive -- the oldest first -- until
    /// one of `account`'s is forgiven: none where it owes none.
    #[must_use]
    pub fn forgiven_after(&self, account: &str) -> Option<u32> {
        let oldest = self
            .kept
            .ledger
            .as_ref()?
            .owed
            .iter()
            .position(|owed| owed == account)?;
        Some(u32::try_from(oldest).map_or(u32::MAX, |oldest| oldest.saturating_add(1)))
    }

    /// The attempt for `account` succeeded: its run ends, on the disk
    /// before this returns.
    ///
    /// # Errors
    ///
    /// [`Unkept`], where the file could not be written: the run is ended
    /// while the daemon runs, and counted again after a restart.
    pub fn succeeded(&mut self, account: &str) -> Result<(), Unkept> {
        self.kept.runs.retain(|(name, _)| name != account);
        self.write()
    }

    /// The runs written to the file, its content replaced whole and on the
    /// disk before this returns ([`atomos_syscall_process::replacement::replace`]).
    fn write(&self) -> Result<(), Unkept> {
        let text = written(&self.kept);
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
    use atomos_syscall_process::replacement::{self, Existing, Name};

    use super::{
        FIRST_WAIT, FREE, Kept, LONGEST_WAIT, Ledger, NOBODY, Place, QUIET, Run, Throttle, Unread,
        read, wait, written,
    };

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

    /// A throttle kept with a ledger in `directory`, as of [`NOW`], the
    /// count first read at `counter`.
    fn ledgered(directory: &tempfile::TempDir, counter: u32) -> Throttle {
        let (mut throttle, unread) =
            Throttle::open_with_ledger(&directory.path().join("attempts"), NOW);
        assert!(unread.is_none());
        throttle.counted(counter);
        throttle
    }

    /// Verifies: REQ-VAULT-356. Technique: state-transition. Oracle: the
    /// brief of personledger, items 1 and 2 (the coordinator, 2026-12-31).
    ///
    /// Each attempt is charged to the ledger as it begins, in the same
    /// write as its run -- the count's reading raised with it --, and
    /// given back with it; a held attempt charges nothing.
    #[test]
    fn a_ledger_is_charged_as_an_attempt_begins_and_given_back_with_it() {
        let directory = tempfile::tempdir().expect("a directory");
        // The count as first read is nobody's: no account was charged it.
        let mut throttle = ledgered(&directory, 3);
        assert_eq!(file(&directory), "= 3 - - -\n");
        for account in ["ada", "grace", "ada"] {
            assert_eq!(throttle.begin(account, NOW).expect("kept"), Place::Taken);
        }
        assert_eq!(
            file(&directory),
            format!("grace 1 {NOW}\nada 2 {NOW}\n= 6 - - - ada grace ada\n")
        );
        assert_eq!((throttle.owed("ada"), throttle.owed("grace")), (2, 1));
        assert_eq!(throttle.owed("linus"), 0);
        // The newest of ada's given back, her run as it was.
        let before = Some(Run {
            failures: 1,
            last: NOW,
        });
        throttle.restore("ada", before).expect("written");
        assert_eq!(
            file(&directory),
            format!("grace 1 {NOW}\nada 1 {NOW}\n= 5 - - - ada grace\n")
        );
        // A held attempt charges nothing.
        for _ in 1..FREE {
            assert_eq!(throttle.begin("ada", NOW).expect("kept"), Place::Taken);
        }
        assert_eq!(throttle.owed("ada"), FREE);
        assert_eq!(
            throttle.begin("ada", NOW).expect("asked"),
            Place::Waits(FIRST_WAIT)
        );
        assert_eq!(throttle.owed("ada"), FREE);
        // Kept across a restart, as the runs are.
        let again = ledgered(&directory, 3 + 1 + FREE);
        assert_eq!((again.owed("ada"), again.owed("grace")), (FREE, 1));
    }

    /// Verifies: REQ-VAULT-356. Technique: state-transition, boundary.
    /// Oracle: the brief of personledger, item 2: a fall of k forgives k,
    /// the oldest first; nothing else forgives. And the review of
    /// personledger, finding 1 (a) as the coordinator ruled it 2026-12-31:
    /// a rise is nobody's, in its place in time, forgiven in its turn.
    #[test]
    fn only_a_fall_of_the_count_forgives_the_oldest_failures_first_a_cut_s_in_its_turn() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut throttle = ledgered(&directory, 0);
        for account in ["ada", "ada", "grace", "ada"] {
            assert_eq!(throttle.begin(account, NOW).expect("kept"), Place::Taken);
        }
        assert_eq!(throttle.forgiven_after("ada"), Some(1));
        assert_eq!(throttle.forgiven_after("grace"), Some(3));
        assert_eq!(throttle.forgiven_after("linus"), None);
        // The same count again forgives nothing; a rise -- a start after a
        // power cut -- is nobody's, the newest, and forgives nothing either.
        throttle.counted(4);
        throttle.counted(6);
        assert_eq!((throttle.owed("ada"), throttle.owed("grace")), (3, 1));
        assert!(file(&directory).ends_with("= 6 ada ada grace ada - -\n"));
        // Time, a day and more, a success, a restart: nothing forgiven.
        assert_eq!(throttle.waits("ada", NOW + 10 * QUIET), None);
        throttle.succeeded("ada").expect("written");
        let mut throttle = ledgered(&directory, 6);
        assert_eq!((throttle.owed("ada"), throttle.owed("grace")), (3, 1));
        // A fall of one forgives ada's oldest; of two, the next two,
        // grace's among them.
        throttle.counted(5);
        assert_eq!(file(&directory), "= 5 ada grace ada - -\n");
        assert_eq!(throttle.forgiven_after("grace"), Some(2));
        throttle.counted(3);
        assert_eq!(file(&directory), "= 3 ada - -\n");
        // The cut's failures are forgiven before a failure of ada's that
        // came after them, never behind it.
        assert_eq!(throttle.begin("ada", NOW).expect("kept"), Place::Taken);
        throttle.counted(2);
        assert_eq!(file(&directory), format!("ada 1 {NOW}\n= 2 - ada\n"));
        assert_eq!(throttle.forgiven_after("ada"), Some(2));
        throttle.counted(1);
        assert_eq!(file(&directory), format!("ada 1 {NOW}\n= 1 ada\n"));
        assert_eq!(throttle.owed("ada"), 1);
        // A fall past what is owed forgives all.
        throttle.counted(0);
        assert_eq!(file(&directory), format!("ada 1 {NOW}\n= 0\n"));
        assert_eq!(throttle.owed("ada"), 0);
    }

    /// Verifies: REQ-VAULT-356. Technique: fault-injection. Oracle: the
    /// throttle's rule, the side that fails closed.
    ///
    /// A failure charged that the count never counted -- the daemon
    /// stopped between the charge and the try, or an answer kept charged
    /// that came before the count -- makes the next reading a fall from
    /// what the charge raised, which forgives the oldest failure on the
    /// ledger, whoever's: here a cut's, nobody's, the charge standing in
    /// its place -- the side that holds longer. A charge that cannot be
    /// written charges nothing; a forgiveness that cannot be written is
    /// forgiven again, from the same fall, after a restart.
    #[test]
    fn a_charge_the_count_never_counted_is_a_fall_at_the_next_reading() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut throttle = ledgered(&directory, 2);
        assert_eq!(throttle.begin("ada", NOW).expect("kept"), Place::Taken);
        let restarted = ledgered(&directory, 2);
        assert_eq!(restarted.owed("ada"), 1);
        assert_eq!(file(&directory), format!("ada 1 {NOW}\n= 2 - ada\n"));
        // Unwritten: nothing charged.
        let missing = directory.path().join("gone").join("attempts");
        let (mut unwritable, _) = Throttle::open_with_ledger(&missing, NOW);
        assert!(unwritable.begin("ada", NOW).is_err());
        assert_eq!(unwritable.owed("ada"), 0);
        // A forgiveness unwritten -- the place gone from under the file --
        // is one in memory alone; from the disk, the same reading forgives
        // the same.
        let place = directory.path().join("place");
        std::fs::create_dir(&place).expect("a place");
        let (mut kept, _) = Throttle::open_with_ledger(&place.join("attempts"), NOW);
        kept.counted(2);
        assert_eq!(kept.begin("ada", NOW).expect("kept"), Place::Taken);
        let aside = directory.path().join("aside");
        let moved = |from: &std::path::Path, to: &std::path::Path| {
            replacement::moved(Name::path(from), Name::path(to), Existing::Refused).expect("moved");
        };
        moved(&place, &aside);
        kept.counted(2);
        assert_eq!(kept.forgiven_after("ada"), Some(2));
        moved(&aside, &place);
        let text = std::fs::read_to_string(place.join("attempts")).expect("kept");
        assert_eq!(text, format!("ada 1 {NOW}\n= 3 - - ada\n"));
        let (mut again, _) = Throttle::open_with_ledger(&place.join("attempts"), NOW);
        again.counted(2);
        assert_eq!(again.forgiven_after("ada"), Some(2));
    }

    /// Verifies: REQ-VAULT-356. Technique: fault-injection, boundary.
    /// Oracle: [`read`]'s rule -- never more failures owed than the count
    /// holds -- and the throttle's, the side that fails closed.
    ///
    /// An attempt given back whose failure a fall forgave already gives
    /// back the count's reading, and the oldest failure still owed with
    /// it: the ledger owes no more than the count holds, and the file is
    /// one the next start reads, rather than one that holds every account
    /// an hour.
    #[test]
    fn an_attempt_given_back_after_its_failure_was_forgiven_leaves_a_file_that_reads() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut throttle = ledgered(&directory, 2);
        for account in ["ada", "grace"] {
            assert_eq!(throttle.begin(account, NOW).expect("kept"), Place::Taken);
        }
        throttle.counted(1);
        assert_eq!(
            file(&directory),
            format!("ada 1 {NOW}\ngrace 1 {NOW}\n= 1 grace\n")
        );
        throttle.restore("ada", None).expect("written");
        assert_eq!(file(&directory), format!("grace 1 {NOW}\n= 0\n"));
        let (mut again, unread) =
            Throttle::open_with_ledger(&directory.path().join("attempts"), NOW);
        assert!(unread.is_none());
        assert_eq!(again.waits("ada", NOW), None);
    }

    /// Verifies: REQ-VAULT-356. Technique: equivalence. Oracle: the
    /// throttle's two kinds of file.
    ///
    /// A throttle opened without a ledger -- the sign-ins' -- keeps none:
    /// its readings change nothing, it owes nothing, and a file that holds
    /// a ledger is one it cannot read: every account waits the longest
    /// wait, the file written anew without it. One opened with a ledger
    /// reads a file of runs alone as an empty ledger, and loses it with a
    /// file it cannot read.
    #[test]
    fn a_ledger_is_kept_by_a_throttle_opened_with_one_alone() {
        let (directory, mut throttle) = fresh();
        assert_eq!(throttle.begin("ada", NOW).expect("kept"), Place::Taken);
        throttle.counted(0);
        assert_eq!(throttle.owed("ada"), 0);
        assert_eq!(throttle.forgiven_after("ada"), None);
        assert_eq!(file(&directory), format!("ada 1 {NOW}\n"));
        let path = directory.path().join("attempts");
        let mut runs_alone = ledgered(&directory, 0);
        assert_eq!(runs_alone.begin("ada", NOW).expect("kept"), Place::Taken);
        assert_eq!(file(&directory), format!("ada 2 {NOW}\n= 1 ada\n"));
        let (mut plain, unread) = Throttle::open(&path, NOW);
        assert!(matches!(unread, Some(Unread::Rewritten)));
        assert_eq!(plain.waits("grace", NOW), Some(LONGEST_WAIT));
        assert_eq!(file(&directory), format!("* {} {NOW}\n", u32::MAX));
        std::fs::write(&path, "= 1 ada\nnot a line\n").expect("written");
        let (lost, unread) = Throttle::open_with_ledger(&path, NOW);
        assert!(matches!(unread, Some(Unread::Rewritten)));
        assert_eq!(lost.owed("ada"), 0);
        assert_eq!(file(&directory), format!("* {} {NOW}\n= 0\n", u32::MAX));
    }

    /// Verifies: REQ-VAULT-356. Technique: round-trip. Oracle: the file's
    /// shape, as [`read`] reads it.
    #[test]
    fn a_ledger_is_written_after_the_runs_and_read_back() {
        let kept = Kept {
            runs: vec![(
                "ada".to_owned(),
                Run {
                    failures: 2,
                    last: 100,
                },
            )],
            ledger: Some(Ledger {
                seen: 7,
                owed: ["grace", NOBODY, "ada", "grace"]
                    .map(str::to_owned)
                    .to_vec(),
            }),
        };
        assert_eq!(written(&kept), "ada 2 100\n= 7 grace - ada grace\n");
        assert_eq!(read(&written(&kept)), Some(kept));
        // Anywhere in the file, once.
        assert!(read("= 0\nada 2 100\n").is_some_and(|kept| kept.ledger.is_some()));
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
        assert_eq!(read(""), Some(Kept::default()));
        assert!(read("ada 2 100\n* 1 5\n").is_some());
        for wrong in [
            "ada 2\n",
            "ada 2 100 x\n",
            "Ada 2 100\n",
            "ada two 100\n",
            "ada 2 -1\n",
            "ada 2 100\nada 3 100\n",
            "ada  2 100\n",
            "\n",
            "=\n",
            "= x\n",
            "= -1\n",
            "= 3 Ada\n",
            "= 3 ada \n",
            "= 3 *\n",
            "= 3 =\n",
            "= 3 --\n",
            "= 3 ada\n= 3 ada\n",
            "= 1 ada grace\n",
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
                read(&line).map(|kept| kept
                    .runs
                    .into_iter()
                    .map(|(name, _)| name)
                    .collect::<Vec<_>>()),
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
