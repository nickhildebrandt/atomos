// SPDX-License-Identifier: Apache-2.0

//! A run's name and its directory's ([`Name`]): made once as the run
//! starts, said before its first job ([`said`]), and found again by what
//! the run said ([`found`]) -- the one place a run's directory is named and
//! read (REQ-CI-6144).

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// A run's name, its directory's: when the run started and the driver
/// that runs it, `<seconds>.<nanoseconds>-<process>` -- the seconds since
/// the epoch, the nanoseconds into that second in nine digits, and the
/// driver's process ID -- the one place a run's name is made and read.
///
/// The runs kept are ordered by the clock alone, to the nanosecond, here
/// and nowhere else ([`pruned`](crate::run::pruned)): a process ID says
/// nothing of when, since the kernel hands them out again from the bottom
/// once they reach `pid_max` (on 2026-12-27 a test that took the newest of
/// two runs of one second by their process IDs read the first, its
/// processes' IDs at 4,151,403 of 4,194,304). The process ID only keeps
/// apart two runs of one instant, whose order is then no one's. A name has
/// no order of its own to find a run by: a run says its directory as it
/// starts ([`said`]), and a reader takes it by that ([`found`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Name {
    /// Seconds since the epoch.
    seconds: u64,
    /// Nanoseconds into that second, below a billion.
    nanoseconds: u32,
    /// The driver's process ID.
    process: u32,
}

impl Name {
    /// A run of this process, starting now; at the epoch where the clock
    /// stands before it.
    #[must_use]
    pub fn now() -> Self {
        let since = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default();
        Self::at(since, std::process::id())
    }

    /// A run of the driver `process`, started `since` the epoch.
    #[must_use]
    pub const fn at(since: Duration, process: u32) -> Self {
        Self {
            seconds: since.as_secs(),
            nanoseconds: since.subsec_nanos(),
            process,
        }
    }

    /// The seconds since the epoch it started at.
    #[must_use]
    pub const fn seconds(self) -> u64 {
        self.seconds
    }

    /// What the runs kept are ordered by: when each started, the process
    /// ID only between two of one instant.
    pub(crate) const fn order(self) -> (u64, u32, u32) {
        (self.seconds, self.nanoseconds, self.process)
    }
}

/// A name of a directory that is no run's: not named as a run names its
/// own.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "a run's directory is named <seconds>.<nanoseconds>-<process>, nine digits of nanoseconds \
     and no leading zero elsewhere: not {0:?}"
)]
pub struct Unnamed(pub String);

/// The start a run's directory is named by, where it is named as a run
/// names its own, byte for byte -- nine digits of nanoseconds, no leading
/// zero elsewhere, no sign: the name made again from what was read is the
/// one check.
impl std::str::FromStr for Name {
    type Err = Unnamed;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        let read = || {
            let (stamp, process) = name.split_once('-')?;
            let (seconds, nanoseconds) = stamp.split_once('.')?;
            let nanoseconds = nanoseconds
                .parse::<u32>()
                .ok()
                .filter(|nanoseconds| *nanoseconds < 1_000_000_000)?;
            let since = Duration::new(seconds.parse().ok()?, nanoseconds);
            let named = Self::at(since, process.parse().ok()?);
            (named.to_string() == name).then_some(named)
        };
        read().ok_or_else(|| Unnamed(name.to_owned()))
    }
}

impl std::fmt::Display for Name {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}.{:09}-{}",
            self.seconds, self.nanoseconds, self.process
        )
    }
}

/// What a run says before its directory, as it starts: a note of its own
/// (`note: `, [`atomos_output::Output::note`]), before any job's line.
pub const SAID: &str = "the run's directory: ";

/// What the run the driver makes once more on a quiet machine says before
/// its directory, in place of [`SAID`]: its verdict is the one that counts
/// ([`crate::times::again_quiet`]).
pub const SAID_AGAIN: &str = "the run's directory, once more on the machine quiet: ";

/// The directory a run of the repository at `root` keeps its runs in: its
/// build directory's `ci/` -- `CARGO_TARGET_DIR`'s where that is set, as
/// cargo's own -- each run's directory beneath it by its name. One place
/// for the run that writes them and the command that reads one again
/// (`cargo xtask test --record`, [`crate::verdict::rerun`]), from whichever
/// of the repository's directories it is asked.
#[must_use]
pub(crate) fn runs(root: &Path) -> PathBuf {
    crate::task::target_directory(root).join("ci")
}

/// The note a run whose directory is `directory` says of it as it starts.
/// The output escapes what would move a terminal's cursor
/// (`atomos_terminal_text::Foreign::escaped`), so that a directory whose
/// path holds a control character, a backslash or bytes that are no UTF-8
/// is said in a form that does not read back as it, which [`found`]
/// refuses.
#[must_use]
pub fn said(directory: &Path) -> String {
    format!("{SAID}{}", directory.display())
}

/// Why a run's directory is not found in its output ([`found`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unfound {
    /// No line of the output is the run's note of its directory.
    #[error("the output says no run's directory: no line begins `note: {SAID}`")]
    Unsaid,
    /// The note says a path that does not read back as the directory's.
    #[error(
        "the run's directory was said as {said:?}, which does not read back as its path: it holds {holds}"
    )]
    Unreadable {
        /// The path as the note says it.
        said: String,
        /// What in it does not read back.
        holds: Unreadable,
    },
}

/// What in a said path does not read back as the path's own: the output's
/// escaping or the path's display stands in for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unreadable {
    /// U+FFFD, the display's stand-in for bytes that are no UTF-8.
    #[error("U+FFFD, which stands for bytes of the path that are no UTF-8")]
    Replacement,
    /// An escape the output writes for a control character: `\t`, `\r`,
    /// `\x` and two digits, `\u{..}`.
    #[error(
        "a control character's escape (\\t, \\r, \\x.., \\u{{..}}), which stands for the character"
    )]
    Escape,
    /// A backslash, which the output doubles where an escape could be read
    /// after it.
    #[error("a backslash, which the output doubles where an escape could be read after it")]
    Backslash,
}

/// The directory of the run whose output is `output`, as it said it
/// ([`said`]): the first line that is that note -- the run says it before
/// any job's line, and a job's own lines, relayed after it, may hold
/// another run's -- or, where the driver ran it once more on a quiet
/// machine, the first line that is the note of that run ([`SAID_AGAIN`]),
/// whose verdict counts. Its output read as a program reads it, not a terminal's,
/// which breaks a long line to its width.
///
/// # Errors
///
/// [`Unfound::Unsaid`]: no line is the note; [`Unfound::Unreadable`]: the
/// path said holds what the output or the path's display stands in for,
/// so that it is not the directory's.
pub fn found(output: &str) -> Result<PathBuf, Unfound> {
    let note = |said: &str| {
        output
            .lines()
            .find_map(|line| line.strip_prefix("note: ")?.strip_prefix(said))
    };
    let said = note(SAID_AGAIN)
        .or_else(|| note(SAID))
        .ok_or(Unfound::Unsaid)?;
    match unreadable(said) {
        Some(holds) => Err(Unfound::Unreadable {
            said: said.to_owned(),
            holds,
        }),
        None => Ok(PathBuf::from(said)),
    }
}

/// What in the path `said` does not read back as the path's own, the
/// first found of U+FFFD, a control character's escape and a backslash;
/// none where it reads back whole.
fn unreadable(said: &str) -> Option<Unreadable> {
    if said.contains('\u{fffd}') {
        return Some(Unreadable::Replacement);
    }
    let mut characters = said.chars();
    let mut backslash = false;
    while let Some(character) = characters.next() {
        if character == '\\' {
            if matches!(characters.next(), Some('t' | 'r' | 'x' | 'u')) {
                return Some(Unreadable::Escape);
            }
            backslash = true;
        }
    }
    backslash.then_some(Unreadable::Backslash)
}
