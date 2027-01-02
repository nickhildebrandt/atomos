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

atomos_error::error! {
    /// A name of a directory that is no run's: not named as a run names its
    /// own.
    #[error(
        "a run's directory is named <seconds>.<nanoseconds>-<process>, nine digits of nanoseconds \
         and no leading zero elsewhere: not {0:?}"
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unnamed(pub String);
}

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

atomos_error::error! {
    /// Why a run's directory is not found in its output ([`found`]).
    #[derive(Debug, Clone, PartialEq, Eq)]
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
}

atomos_error::error! {
    /// What in a said path does not read back as the path's own: the output's
    /// escaping or the path's display stands in for it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    use super::{Name, SAID};

    /// Verifies: REQ-CI-6144. Technique: partition, boundary. Oracle:
    /// specification. A run is named by when it started,
    /// `<seconds>.<nanoseconds>-<process>`, the one name read back as
    /// itself: partition of the names (a run's; each way one is not) and
    /// boundary of each number (the nanoseconds' ends, the process IDs'
    /// ends and past them, `pid_max`'s wrap in the order).
    #[test]
    fn a_run_is_named_by_when_it_started_and_ordered_by_the_clock_alone() {
        let started = Name::at(Duration::new(1_797_800_000, 7), 4_194_303);
        assert_eq!(started.to_string(), "1797800000.000000007-4194303");
        assert_eq!(started.seconds(), 1_797_800_000);
        assert_eq!("1797800000.000000007-4194303".parse(), Ok(started));
        for name in [
            "0.000000000-0",
            "1797800000.999999999-4294967295",
            "18446744073709551615.000000000-1",
        ] {
            let read: Name = name.parse().expect(name);
            assert_eq!(read.to_string(), name);
        }
        // A process ID wrapped within a second is no older for it.
        let wrapped = Name::at(Duration::new(1_797_800_000, 8), 300);
        assert!(started.order() < wrapped.order());
        // At one instant, the process IDs keep the two apart.
        assert!(
            Name::at(Duration::new(1, 0), 1).order() < Name::at(Duration::new(1, 0), 2).order()
        );
        for name in [
            "",
            "1797800000-1",
            "1797800000.1-1",
            "1797800000.0000000001-1",
            "1797800000.1000000000-1",
            "01797800000.000000000-1",
            "1797800000.000000000-01",
            "1797800000.000000000-4294967296",
            "18446744073709551616.000000000-1",
            "+1.000000000-1",
            "1.000000000-+1",
            "1.00000000a-1",
            ".000000000-1",
            "1.000000000-",
            "1.000000000",
            "1.000000000-1-2",
        ] {
            assert_eq!(
                name.parse::<Name>(),
                Err(super::Unnamed(name.to_owned())),
                "{name:?}"
            );
        }
        assert!(
            super::Unnamed("x".to_owned())
                .to_string()
                .contains("<seconds>.<nanoseconds>-<process>")
        );
        // Now is this process's, and reads back as itself.
        let now = Name::now();
        assert_eq!(now.to_string().parse(), Ok(now));
        assert!(
            now.to_string()
                .ends_with(&format!("-{}", std::process::id()))
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-6144. Technique: property. Oracle:
        /// specification -- every start's name reads back as it.
        #[test]
        fn every_start_s_name_reads_back_as_it(
            seconds: u64,
            nanoseconds in 0..1_000_000_000_u32,
            process: u32,
        ) {
            let started = Name::at(Duration::new(seconds, nanoseconds), process);
            proptest::prop_assert_eq!(started.to_string().parse::<Name>(), Ok(started));
        }

        /// Verifies: REQ-CI-6144. Technique: property. Oracle:
        /// specification -- a name is read only where it is a run's, byte
        /// for byte: what was read, named again, is the text.
        #[test]
        fn a_name_read_is_made_again_byte_for_byte(name in "\\PC{0,40}|[0-9]{1,20}\\.[0-9]{9}-[0-9]{1,10}") {
            if let Ok(started) = name.parse::<Name>() {
                proptest::prop_assert_eq!(started.to_string(), name);
            }
        }
    }

    /// Verifies: REQ-CI-6144. Technique: partition. Oracle: specification.
    /// A run's directory is found by the note the run said of it before
    /// any job's line: none said; another note; the run's own; a job's
    /// relayed line after it holding another run's note, and the same
    /// words inside a line that is no note, neither taken; a run made once
    /// more on a quiet machine after it.
    #[test]
    fn a_run_s_directory_is_found_by_what_it_said() {
        use super::{Unfound, found, said};
        assert_eq!(found(""), Err(Unfound::Unsaid));
        assert_eq!(
            found("note: the change's base: abc\n"),
            Err(Unfound::Unsaid)
        );
        let own = Path::new("/w/target/ci/1797800000.000000200-7");
        let relayed = Path::new("/tmp/.tmpAbc/target/ci/1797800000.000000100-4194303");
        assert_eq!(
            found(&format!("Said {{ errors: \"note: {}\" }}\n", said(own))),
            Err(Unfound::Unsaid)
        );
        let output = format!(
            "note: {}\n== effect\nnote: {}\nevery job ran and passed\n",
            said(own),
            said(relayed)
        );
        assert_eq!(found(&output).as_deref(), Ok(own));
        assert_eq!(found(&format!("note: {}", said(own))).as_deref(), Ok(own));
        // A run once more on a quiet machine: its directory, whose verdict
        // counts, over the first's.
        let again = Path::new("/w/target/ci/1797800000.000000300-7");
        let repeated = format!(
            "{output}note: {}{}\nevery job ran and passed\n",
            super::SAID_AGAIN,
            again.display()
        );
        assert_eq!(found(&repeated).as_deref(), Ok(again));
        assert!(
            Unfound::Unsaid
                .to_string()
                .contains("no line begins `note: the run's directory: `")
        );
    }

    /// Verifies: REQ-CI-6144. Technique: partition. Oracle: specification
    /// -- atomos-terminal-text's escaped form, which the output writes a
    /// note in. A said path that does not read back as the directory's is
    /// refused with what it holds: U+FFFD for bytes that are no UTF-8, a
    /// control character's escape, a backslash, single or doubled; and a
    /// backslash before a letter no escape begins with is one too.
    #[test]
    fn a_said_path_that_does_not_read_back_is_refused_with_why() {
        use std::os::unix::ffi::OsStrExt as _;

        use super::{Unfound, Unreadable, found, said};
        let refused = |output: String, text: &str, holds: Unreadable| {
            assert_eq!(
                found(&output),
                Err(Unfound::Unreadable {
                    said: text.to_owned(),
                    holds,
                }),
                "{output}"
            );
        };
        // Bytes that are no UTF-8: the path's display writes U+FFFD.
        let undecoded = Path::new(std::ffi::OsStr::from_bytes(b"/srv/a\xffb"));
        refused(
            format!("note: {}", said(undecoded)),
            "/srv/a\u{fffd}b",
            Unreadable::Replacement,
        );
        // ESC and a tab: the output writes `\x1b` and `\t`.
        for text in ["/srv/a\\x1bb", "/srv/a\\tb", "/srv/a\\u{9b}b", "/srv/a\\rb"] {
            refused(format!("note: {SAID}{text}"), text, Unreadable::Escape);
        }
        // A backslash before `x`, which the output doubles; and one before
        // a letter no escape begins with, which it does not.
        for text in ["/srv/a\\\\x", "/srv/a\\b"] {
            refused(format!("note: {SAID}{text}"), text, Unreadable::Backslash);
        }
        let why = Unfound::Unreadable {
            said: "/srv/a\\b".to_owned(),
            holds: Unreadable::Backslash,
        }
        .to_string();
        assert!(
            why.contains(r#"said as "/srv/a\\b""#) && why.contains("it holds a backslash"),
            "{why}"
        );
        for (holds, words) in [
            (Unreadable::Replacement, "U+FFFD"),
            (
                Unreadable::Escape,
                r"a control character's escape (\t, \r, \x.., \u{..})",
            ),
        ] {
            assert!(holds.to_string().contains(words), "{holds}");
        }
    }
}
