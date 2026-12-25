// SPDX-License-Identifier: Apache-2.0

//! What people's own test suites report, read: JUnit's XML, CTRF 0.4 and
//! TAP 14, each by what the document is and never by its file's name, each
//! total -- every input read or refused (decision 0277 §5, roadmap
//! M3.153).
//!
//! A person's `command` test may name the report its suite writes --
//! pytest's or Playwright's JUnit XML, a CTRF reporter's JSON, node:test's
//! TAP -- and the test daemon says each case of it as a sub-result of the
//! test. [`read`] tells the format by the document's first meaningful byte
//! ([`Format::of`]) and hands it to [`junit`], [`ctrf`] or [`tap`], each of
//! which may be asked alone.
//!
//! These are a consumer's readers, and so lenient where a suite's tools
//! differ and strict where a misreading would say a case passed that did
//! not: each reads the fields it uses, held to their types, and passes over
//! every other. They are not the oracles of atomos's own reports --
//! `atomos-report-oracles` holds what `atomos test` writes to each
//! specification strictly, and is held apart from what the product reads.
//!
//! Every reader shares the same bounds and the same refusals: a document
//! of more than [`LONGEST`] bytes, one that is not UTF-8, one of nothing but
//! whitespace, and one of more than [`MOST_CASES`] cases are refused, each
//! with its reason ([`Error`]). A byte order mark before the document is
//! passed over. A case's name is the suite's own, as written; two cases of
//! one name are both kept, in the document's order, and the caller tells
//! them apart.
//!
//! ```
//! use atomos_suite_report::{Format, Outcome};
//!
//! let report = atomos_suite_report::read(
//!     b"TAP version 14\n1..2\nok 1 - opens\nnot ok 2 - reads # TODO later\n",
//! )?;
//! assert_eq!(report.format, Format::Tap);
//! assert_eq!(report.cases[0].name, "opens");
//! assert_eq!(report.cases[1].outcome, Outcome::Skipped);
//! assert_eq!(report.cases[1].message, "todo: later");
//! assert_eq!(report.incomplete, None);
//! # Ok::<(), atomos_suite_report::Error>(())
//! ```

#![forbid(unsafe_code)]

pub mod ctrf;
pub mod junit;
pub mod tap;

use std::time::Duration;

/// The most bytes a report may have: 16 MiB, far more than a suite's
/// report of [`MOST_CASES`] cases with their messages takes.
pub const LONGEST: usize = 16 * 1024 * 1024;

/// The most cases a report may hold.
pub const MOST_CASES: usize = 10_000;

/// The byte order mark UTF-8 may begin with, passed over.
const MARK: &[u8] = b"\xef\xbb\xbf";

/// The whitespace before a document's first meaningful byte: XML's and
/// JSON's, and TAP's blank lines.
const WHITESPACE: [char; 4] = [' ', '\t', '\n', '\r'];

/// The most characters of a name or a value a refusal quotes.
const ABRIDGED: usize = 64;

/// The format of a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// JUnit's XML, as Ant, Surefire, pytest, Playwright and the forges
    /// write it.
    Junit,
    /// The Common Test Report Format, 0.4.
    Ctrf,
    /// The Test Anything Protocol, 14, and the 13 and 12 it reads.
    Tap,
}

impl Format {
    /// The word the format is written with: `junit`, `ctrf` or `tap`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Junit => "junit",
            Self::Ctrf => "ctrf",
            Self::Tap => "tap",
        }
    }

    /// The format `document` is, by its first meaningful byte -- the first
    /// after a byte order mark and whitespace: `<` begins XML and so JUnit,
    /// `{` a JSON object and so CTRF, and anything else is read as TAP,
    /// which says what it is by its lines; none where there is no such
    /// byte.
    #[must_use]
    pub fn of(document: &[u8]) -> Option<Self> {
        let unmarked = document.strip_prefix(MARK).unwrap_or(document);
        let first = unmarked
            .iter()
            .find(|byte| !WHITESPACE.contains(&char::from(**byte)))?;
        Some(match first {
            b'<' => Self::Junit,
            b'{' => Self::Ctrf,
            _ => Self::Tap,
        })
    }
}

/// What became of a case: one of three, closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// It held.
    Passed,
    /// It did not hold, or the suite could not say that it did.
    Failed,
    /// It was not run, or its failure was expected (TAP's `TODO`).
    Skipped,
}

impl Outcome {
    /// The word the outcome is written with: `passed`, `failed` or
    /// `skipped`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
        }
    }
}

/// One case of a report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Case {
    /// Its name, as the suite says it.
    pub name: String,
    /// What became of it.
    pub outcome: Outcome,
    /// What the suite says of it -- why it failed or was skipped -- or
    /// nothing.
    pub message: String,
    /// How long it took, where the report says.
    pub duration: Option<Duration>,
}

/// A report read: its format, its cases in the document's order, and why
/// the run it reports is incomplete, where the report says it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The format it is in.
    pub format: Format,
    /// Its cases.
    pub cases: Vec<Case>,
    /// Why the run is incomplete: a TAP run that bailed out, or whose
    /// plan its test points do not meet; none for a run the report says
    /// is whole, and for JUnit and CTRF, which say nothing of it.
    pub incomplete: Option<String>,
}

/// Why a report could not be read: what was refused and where.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Nothing but whitespace.
    #[error("the report is empty")]
    Empty,
    /// More bytes than [`LONGEST`].
    #[error("the report is larger than the {limit} bytes it may be")]
    Large {
        /// The bound.
        limit: usize,
    },
    /// Bytes that are not UTF-8.
    #[error("the report is not UTF-8 from byte {at} on")]
    Encoding {
        /// The first byte that is not.
        at: usize,
    },
    /// More cases than [`MOST_CASES`].
    #[error("the report holds more than the {limit} cases it may")]
    Crowded {
        /// The bound.
        limit: usize,
    },
    /// A JUnit report that is no XML the reader takes.
    #[error("the JUnit report is no XML that is read")]
    Xml(#[source] atomos_xml::Error),
    /// A JUnit report whose root is neither of JUnit's.
    #[error(
        "the JUnit report's root element is `{name}`, and one is `testsuites` or `testsuite`, \
         in no namespace"
    )]
    Root {
        /// The root's local name, abridged.
        name: String,
    },
    /// A JUnit test case without its name.
    #[error("the JUnit report's test case {case} has no name")]
    Unnamed {
        /// The case's place among the report's cases, from 1.
        case: usize,
    },
    /// A JUnit test case whose time is no number of seconds.
    #[error(
        "the JUnit report's test case `{case}` took `{time}`, which is no number of seconds, \
         nought or more"
    )]
    Time {
        /// The case's name, abridged.
        case: String,
        /// The time as written, abridged.
        time: String,
    },
    /// A CTRF report that is no JSON.
    #[error("the CTRF report is no JSON")]
    Json(#[source] atomos_json::Error),
    /// A field of CTRF's the reader takes, missing.
    #[error("the CTRF report has no `{field}`")]
    Missing {
        /// Where it is missing, as a path from the document's root.
        field: String,
    },
    /// A field of CTRF's the reader takes, not what CTRF says it is.
    #[error("the CTRF report's `{field}` is not {expected}")]
    Mistyped {
        /// Where it is, as a path from the document's root.
        field: String,
        /// What CTRF says it is.
        expected: &'static str,
    },
    /// A TAP version line of a version other than 13 or 14.
    #[error("the TAP report says it is `TAP version {found}`, and versions 13 and 14 are read")]
    Version {
        /// The version, abridged.
        found: String,
    },
    /// A TAP plan whose count is beyond counting.
    #[error("line {line} of the TAP report plans more tests than can be counted")]
    Plan {
        /// The line, from 1.
        line: usize,
    },
    /// A second TAP plan.
    #[error("line {line} of the TAP report is a second plan")]
    Plans {
        /// The line, from 1.
        line: usize,
    },
    /// A TAP test point after a plan that came after the points before it.
    #[error("line {line} of the TAP report is a test point after the plan that ended the points")]
    Interrupted {
        /// The line, from 1.
        line: usize,
    },
    /// A TAP test point numbered other than the next.
    #[error("line {line} of the TAP report numbers its test point other than {expected}, the next")]
    Order {
        /// The line, from 1.
        line: usize,
        /// The number that comes next.
        expected: usize,
    },
    /// A TAP YAML block that never ends.
    #[error("the TAP report's YAML block that begins at line {line} never ends")]
    Unended {
        /// The line of its `---`, from 1.
        line: usize,
    },
    /// A line of a TAP YAML block not indented as its block.
    #[error("line {line} of the TAP report is in a YAML block and not indented as the block")]
    Unindented {
        /// The line, from 1.
        line: usize,
    },
    /// A TAP YAML block that is no YAML the reader takes.
    #[error("the TAP report's YAML block that begins at line {line} is not read")]
    Block {
        /// The line of its `---`, from 1.
        line: usize,
        /// What the YAML reader refused.
        #[source]
        source: atomos_yaml::Error,
    },
    /// A TAP YAML block's `duration_ms` that is no duration.
    #[error(
        "the TAP report's YAML block that begins at line {line} says a `duration_ms` that is no \
         duration"
    )]
    Duration {
        /// The line of its `---`, from 1.
        line: usize,
    },
    /// A line of nothing TAP has, under `pragma +strict`.
    #[error("line {line} of the TAP report is no line of TAP's, and `pragma +strict` holds")]
    Strict {
        /// The line, from 1.
        line: usize,
    },
}

/// `document` read, its format told by its first meaningful byte
/// ([`Format::of`]).
///
/// # Errors
///
/// [`Error`]: a document past [`LONGEST`], not UTF-8, empty, of more than
/// [`MOST_CASES`] cases, or refused by its format's reader.
pub fn read(document: &[u8]) -> Result<Report, Error> {
    let text = text(document)?;
    let (format, cases, incomplete) = match Format::of(text.as_bytes()).ok_or(Error::Empty)? {
        Format::Junit => (Format::Junit, junit::cases(text)?, None),
        Format::Ctrf => (Format::Ctrf, ctrf::cases(text)?, None),
        Format::Tap => return tap::read(text),
    };
    Ok(Report {
        format,
        cases,
        incomplete,
    })
}

/// `document` as text: within [`LONGEST`], UTF-8, its byte order mark
/// passed over, and more than whitespace.
fn text(document: &[u8]) -> Result<&str, Error> {
    if document.len() > LONGEST {
        return Err(Error::Large { limit: LONGEST });
    }
    let unmarked = document.strip_prefix(MARK).unwrap_or(document);
    let text = std::str::from_utf8(unmarked).map_err(|error| Error::Encoding {
        at: document.len() - unmarked.len() + error.valid_up_to(),
    })?;
    checked(text)
}

/// `text` within [`LONGEST`], its byte order mark passed over, and more
/// than whitespace.
fn checked(text: &str) -> Result<&str, Error> {
    if text.len() > LONGEST {
        return Err(Error::Large { limit: LONGEST });
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text.trim_start_matches(WHITESPACE).is_empty() {
        return Err(Error::Empty);
    }
    Ok(text)
}

/// `text` abridged to its first characters, as a refusal quotes it.
fn abridged(text: &str) -> String {
    text.chars().take(ABRIDGED).collect()
}

/// `cases` with `case` added, where the report may hold one more.
fn added(cases: &mut Vec<Case>, case: Case) -> Result<(), Error> {
    if cases.len() == MOST_CASES {
        return Err(Error::Crowded { limit: MOST_CASES });
    }
    cases.push(case);
    Ok(())
}

/// The duration of `milliseconds`, where it is one: finite, nought or
/// more, and within what a duration holds.
fn milliseconds(count: f64) -> Option<Duration> {
    (count >= 0.0)
        .then(|| Duration::try_from_secs_f64(count / 1000.0).ok())
        .flatten()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{
        Error, Format, LONGEST, MARK, MOST_CASES, Outcome, abridged, added, checked, milliseconds,
        read, text,
    };
    use crate::Case;

    /// Verifies: decision 0277 §5 (a report's format is what the document
    /// is, never its file's name). Technique: partition. Oracle:
    /// specification (XML begins with `<`, a JSON object with `{`).
    #[test]
    fn the_format_is_told_by_the_first_meaningful_byte() {
        for (document, format) in [
            (&b"<testsuites/>"[..], Some(Format::Junit)),
            (
                b"\xef\xbb\xbf \r\n\t<?xml version=\"1.0\"?>",
                Some(Format::Junit),
            ),
            (b"{\"reportFormat\": \"CTRF\"}", Some(Format::Ctrf)),
            (b"\n\n  {", Some(Format::Ctrf)),
            (b"TAP version 14\n", Some(Format::Tap)),
            (b"1..0\n", Some(Format::Tap)),
            (b"[1, 2]", Some(Format::Tap)),
            (b"\xff", Some(Format::Tap)),
            (b"", None),
            (b" \t\r\n", None),
            (b"\xef\xbb\xbf\n", None),
        ] {
            assert_eq!(Format::of(document), format, "{document:?}");
        }
    }

    /// Verifies: decision 0277 §5 (the formats and outcomes have one word
    /// each). Technique: exhaustive. Oracle: specification (CTRF's
    /// statuses and the report's option).
    #[test]
    fn every_format_and_outcome_has_its_word() {
        assert_eq!(
            [Format::Junit, Format::Ctrf, Format::Tap].map(Format::word),
            ["junit", "ctrf", "tap"]
        );
        assert_eq!(
            [Outcome::Passed, Outcome::Failed, Outcome::Skipped].map(Outcome::word),
            ["passed", "failed", "skipped"]
        );
    }

    /// Verifies: decision 0277 §5 (every reader is total: what is not a
    /// report is refused with its reason). Technique: partition. Oracle:
    /// specification (the crate's bounds).
    #[test]
    fn a_document_too_large_not_text_or_empty_is_refused() {
        assert!(matches!(
            text(&vec![b' '; LONGEST + 1]),
            Err(Error::Large { limit: LONGEST })
        ));
        assert!(matches!(
            text(b"ok 1\n\xc3("),
            Err(Error::Encoding { at: 5 })
        ));
        assert!(matches!(
            text(&[MARK, b"\xff"].concat()),
            Err(Error::Encoding { at: 3 })
        ));
        for empty in [&b""[..], b"\n \t\r", MARK] {
            assert!(matches!(text(empty), Err(Error::Empty)), "{empty:?}");
            assert!(matches!(read(empty), Err(Error::Empty)), "{empty:?}");
        }
        assert!(matches!(checked("\u{feff}"), Err(Error::Empty)));
        // Text handed to a reader past the bound, as TAP's reader may be
        // handed it, is refused as a document is.
        assert!(matches!(
            checked(&"x".repeat(LONGEST + 1)),
            Err(Error::Large { limit: LONGEST })
        ));
        assert_eq!(text(&[MARK, b"ok"].concat()).ok(), Some("ok"));
    }

    /// Verifies: decision 0277 §5 (a report holds at most its bound of
    /// cases). Technique: boundary. Oracle: specification
    /// ([`MOST_CASES`]).
    #[test]
    fn the_cases_end_at_their_bound() {
        let case = Case {
            name: "a".to_owned(),
            outcome: Outcome::Passed,
            message: String::new(),
            duration: None,
        };
        let mut cases = vec![case.clone(); MOST_CASES - 1];
        assert!(added(&mut cases, case.clone()).is_ok());
        assert!(matches!(
            added(&mut cases, case),
            Err(Error::Crowded { limit: MOST_CASES })
        ));
        assert_eq!(cases.len(), MOST_CASES);
    }

    /// Verifies: decision 0277 §5 (a duration is nought or more and
    /// finite). Technique: boundary. Oracle: specification.
    #[test]
    fn a_duration_is_nought_or_more_and_finite() {
        assert_eq!(milliseconds(0.0), Some(Duration::ZERO));
        assert_eq!(milliseconds(1500.0), Some(Duration::from_millis(1500)));
        for none in [-0.001, f64::NAN, f64::INFINITY, f64::MAX] {
            assert_eq!(milliseconds(none), None, "{none}");
        }
    }

    /// Verifies: decision 0277 §5 (a refusal quotes no more than a
    /// name's first characters). Technique: boundary. Oracle:
    /// specification.
    #[test]
    fn a_quoted_name_is_abridged_to_its_first_characters() {
        assert_eq!(abridged("short"), "short");
        assert_eq!(abridged(&"x".repeat(65)).len(), 64);
        assert_eq!(abridged(&"\u{e9}".repeat(100)).chars().count(), 64);
    }
}
