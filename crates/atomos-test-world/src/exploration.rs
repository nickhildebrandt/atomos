// SPDX-License-Identifier: Apache-2.0

//! An exploration's report (roadmap M0.25; `docs/ci.md`, "Exploration"): what a
//! generator's run says of itself to `cargo xtask exploration run`, which
//! started it -- the generator, the seed it began at, how many draws it made,
//! its [`Verdict`], how often it reached each rare state it names, and what it
//! found, as one line.
//!
//! ```text
//! projects<TAB>3891513330<TAB>12<TAB>explored<TAB>every-target=3
//!   a-breach-with-ports=0<TAB>12 draws, none found
//! ```
//!
//! (each `<TAB>` a tab, the line broken here to be read)
//! The generator runs as a test program of its crate, which links what it
//! drives (`atomos_testkit::exploration`); the driver links none of it, and
//! reads the line the program wrote to the file the driver named, then
//! records the run in its own record. Both sides hold the line by this one
//! definition (§5d rule 28). What was said is escaped as a field of the
//! claims file is ([`crate::escape`]), so that a find's text, a validator's
//! answer among it, never breaks the line.

use std::fmt::Write as _;

use crate::{escape, unescape};

/// The variable that names the seed of a run, in decimal: the one a seeded test
/// of the kit draws from (`atomos_testkit::simulation`), and the first draw's
/// of a generator, which `cargo xtask exploration run` hands it.
pub const SEED_VARIABLE: &str = "ATOMOS_SIMULATION_SEED";

/// The variable that names the file a generator's run writes its report to, as
/// `cargo xtask exploration run` names it: none, and it writes none.
pub const REPORT_VARIABLE: &str = "ATOMOS_EXPLORATION_REPORT";

/// The variable that names how long a generator's run draws, in whole
/// seconds: draws are made until it is spent, the first always. None, and
/// the run makes the gate's number of draws.
pub const BUDGET_VARIABLE: &str = "ATOMOS_EXPLORATION_BUDGET";

/// How a run of a generator ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Verdict {
    /// Every draw held to the generator's judge, and the run reached at
    /// least one of the rare states the generator names.
    Explored,
    /// A draw broke the judge: a find, its seed and what replays it said.
    Found,
    /// Every draw held, and the run reached none of the rare states the
    /// generator names: the exploration did not explore, a red as loud as
    /// a find.
    Unexplored,
}

impl Verdict {
    /// Every verdict, in the order a reader is told them.
    pub const ALL: [Self; 3] = [Self::Explored, Self::Found, Self::Unexplored];

    /// The word the line writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Explored => "explored",
            Self::Found => "found",
            Self::Unexplored => "unexplored",
        }
    }

    /// The verdict `word` names.
    #[must_use]
    pub fn of(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|verdict| verdict.word() == word)
    }

    /// Whether the run is red: a find, or an exploration that reached
    /// nothing it was to reach.
    #[must_use]
    pub fn red(self) -> bool {
        !matches!(self, Self::Explored)
    }
}

/// A run's report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The generator's name ([`is_word`]).
    pub generator: String,
    /// The seed its first draw was made from; each next draw's is the one
    /// after it.
    pub seed: u64,
    /// How many draws the run made.
    pub draws: u64,
    /// How it ended.
    pub verdict: Verdict,
    /// Each rare state the generator names ([`is_word`]), in its order, and
    /// how often the run reached it.
    pub reached: Vec<(String, u64)>,
    /// What the run found, or what it did where it found nothing: a text
    /// of any characters.
    pub said: String,
}

/// A report out of the line's form, or one no line can hold.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Fewer or more fields than a line has.
    #[error("a report has six fields, separated by tabs, not {0}")]
    Fields(usize),
    /// A generator's or a state's name out of its form.
    #[error("{0:?} is no name of a generator or a state: lower-case letters, digits and `-`")]
    Name(String),
    /// A count out of its form.
    #[error("{0:?} is no count: decimal digits, at most 2^64 - 1")]
    Count(String),
    /// No verdict's word.
    #[error("{0:?} is no verdict: explored, found or unexplored")]
    Verdict(String),
    /// A state named twice.
    #[error("the state {0} is counted twice")]
    Twice(String),
    /// No state named: every generator names at least one.
    #[error("a report counts at least one rare state")]
    NoState,
}

/// Whether `word` names a generator or a rare state: one or more lower-case
/// ASCII letters, digits and `-`, beginning with a letter -- a file's name,
/// and a word of a shell's command line, never an option.
#[must_use]
pub fn is_word(word: &str) -> bool {
    word.starts_with(|first: char| first.is_ascii_lowercase())
        && word
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

impl Report {
    /// The report as its line, its end included.
    ///
    /// # Errors
    ///
    /// [`Error`] where a name is out of its form, a state is counted twice
    /// or none is: what [`read`] would refuse is never written.
    pub fn line(&self) -> Result<String, Error> {
        if !is_word(&self.generator) {
            return Err(Error::Name(self.generator.clone()));
        }
        checked_states(self.reached.iter().map(|(state, _)| state.as_str()))?;
        let mut line = format!(
            "{}\t{}\t{}\t{}\t",
            self.generator,
            self.seed,
            self.draws,
            self.verdict.word()
        );
        for (index, (state, count)) in self.reached.iter().enumerate() {
            let space = if index == 0 { "" } else { " " };
            let _ = write!(line, "{space}{state}={count}");
        }
        line.push('\t');
        line.push_str(&escape(&self.said));
        line.push('\n');
        Ok(line)
    }
}

/// `states` held to their form: each a name, none twice, at least one.
fn checked_states<'a>(states: impl Iterator<Item = &'a str>) -> Result<(), Error> {
    let mut seen = std::collections::BTreeSet::new();
    for state in states {
        if !is_word(state) {
            return Err(Error::Name(state.to_owned()));
        }
        if !seen.insert(state) {
            return Err(Error::Twice(state.to_owned()));
        }
    }
    if seen.is_empty() {
        return Err(Error::NoState);
    }
    Ok(())
}

/// A count, read.
fn count(text: &str) -> Result<u64, Error> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Error::Count(text.to_owned()));
    }
    text.parse().map_err(|_| Error::Count(text.to_owned()))
}

/// The report `line` holds, its end, a newline, taken off where it has one.
///
/// # Errors
///
/// [`Error`]: the first field out of its form.
pub fn read(line: &str) -> Result<Report, Error> {
    let line = line.strip_suffix('\n').unwrap_or(line);
    let fields: Vec<&str> = line.split('\t').collect();
    let [generator, seed, draws, verdict, reached, said] = fields.as_slice() else {
        return Err(Error::Fields(fields.len()));
    };
    if !is_word(generator) {
        return Err(Error::Name((*generator).to_owned()));
    }
    let reached = reached
        .split(' ')
        .map(|counted| {
            let (state, times) = counted
                .split_once('=')
                .ok_or_else(|| Error::Name(counted.to_owned()))?;
            Ok((state.to_owned(), count(times)?))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    checked_states(reached.iter().map(|(state, _)| state.as_str()))?;
    Ok(Report {
        generator: (*generator).to_owned(),
        seed: count(seed)?,
        draws: count(draws)?,
        verdict: Verdict::of(verdict).ok_or_else(|| Error::Verdict((*verdict).to_owned()))?,
        reached,
        said: unescape(said),
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Error, Report, Verdict, is_word, read};

    /// A report of the generator `projects`, its states and what it said.
    fn report(reached: &[(&str, u64)], said: &str) -> Report {
        Report {
            generator: "projects".to_owned(),
            seed: 3_891_513_330,
            draws: 12,
            verdict: Verdict::Explored,
            reached: reached
                .iter()
                .map(|(state, count)| ((*state).to_owned(), *count))
                .collect(),
            said: said.to_owned(),
        }
    }

    /// Specification (the module's line): each field written where the
    /// module's example shows it, and read back.
    #[test]
    fn a_report_is_the_line_the_module_shows() {
        let written = report(
            &[("every-target", 3), ("a-breach-with-ports", 0)],
            "12 draws, none found",
        );
        let line = "projects\t3891513330\t12\texplored\tevery-target=3 a-breach-with-ports=0\t\
                    12 draws, none found\n";
        assert_eq!(written.line(), Ok(line.to_owned()));
        assert_eq!(read(line), Ok(written));
    }

    /// Partition of the verdicts: each by its word, and only a run that
    /// explored is green.
    #[test]
    fn each_verdict_is_read_by_its_word_and_only_an_exploration_is_green() {
        for verdict in Verdict::ALL {
            assert_eq!(Verdict::of(verdict.word()), Some(verdict));
        }
        assert_eq!(
            Verdict::ALL.map(Verdict::red),
            [false, true, true],
            "explored, found, unexplored"
        );
        assert_eq!(Verdict::of("passed"), None);
    }

    /// Partition of what a line may not hold, each refused before it is
    /// written: a name out of form, a state twice, no state.
    #[test]
    fn a_report_no_line_may_hold_is_refused_never_written() {
        let mut named = report(&[("x", 1)], "");
        named.generator = "Projects".to_owned();
        assert_eq!(named.line(), Err(Error::Name("Projects".to_owned())));
        assert_eq!(
            report(&[("x", 1), ("x", 2)], "").line(),
            Err(Error::Twice("x".to_owned()))
        );
        assert_eq!(report(&[], "").line(), Err(Error::NoState));
        assert_eq!(
            report(&[("a b", 1)], "").line(),
            Err(Error::Name("a b".to_owned()))
        );
    }

    /// Partition of the lines out of form, each refused by its field.
    #[test]
    fn a_line_out_of_form_is_refused_by_its_field() {
        let refused = |line: &str| read(line).expect_err(line);
        assert_eq!(refused("projects\t1\t2\texplored\tx=1"), Error::Fields(5));
        assert_eq!(
            refused("-p\t1\t2\texplored\tx=1\t"),
            Error::Name("-p".to_owned())
        );
        assert_eq!(
            refused("projects\t+1\t2\texplored\tx=1\t"),
            Error::Count("+1".to_owned())
        );
        assert_eq!(
            refused("projects\t18446744073709551616\t2\texplored\tx=1\t"),
            Error::Count("18446744073709551616".to_owned())
        );
        assert_eq!(
            refused("projects\t1\t\texplored\tx=1\t"),
            Error::Count(String::new())
        );
        assert_eq!(
            refused("projects\t1\t2\tpassed\tx=1\t"),
            Error::Verdict("passed".to_owned())
        );
        assert_eq!(
            refused("projects\t1\t2\texplored\tx\t"),
            Error::Name("x".to_owned())
        );
        assert_eq!(
            refused("projects\t1\t2\texplored\tx=1 x=2\t"),
            Error::Twice("x".to_owned())
        );
        assert_eq!(
            refused("projects\t1\t2\texplored\t\t"),
            Error::Name(String::new())
        );
    }

    /// Boundary values of a name: a letter first, then letters, digits and
    /// dashes alone.
    #[test]
    fn a_name_begins_with_a_letter_and_holds_letters_digits_and_dashes() {
        for word in ["a", "two-writers", "vlan-4094"] {
            assert!(is_word(word), "{word}");
        }
        for word in ["", "1st", "-a", "a_b", "a.b", "a/b", "A"] {
            assert!(!is_word(word), "{word}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Property (round trip): every report a line may hold reads as
        /// itself, whatever it said -- tabs and line ends among it.
        #[test]
        fn a_report_s_line_reads_as_itself(
            generator in "[a-z][a-z0-9-]{0,20}",
            seed: u64,
            draws: u64,
            verdict in 0..3usize,
            counts in proptest::collection::btree_map("[a-z][a-z0-9-]{0,12}", any::<u64>(), 1..6),
            said in "(.|\t|\n|\r|\\\\){0,40}",
        ) {
            let report = Report {
                generator,
                seed,
                draws,
                verdict: Verdict::ALL[verdict],
                reached: counts.into_iter().collect(),
                said,
            };
            let line = report.line().expect("a line");
            prop_assert_eq!(line.matches('\n').count(), 1);
            prop_assert_eq!(read(&line), Ok(report));
        }
    }
}
