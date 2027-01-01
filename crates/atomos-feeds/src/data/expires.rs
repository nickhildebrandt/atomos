// SPDX-License-Identifier: Apache-2.0

//! How long a list says it stays current: the `Expires` line of its header,
//! as Adblock Plus's filter syntax defines it (`! Expires: 4 days`) and
//! hosts-style lists write it behind `#` -- a count and a unit, hours or
//! days, and a remark in brackets that some publishers add
//! (`! Expires: 4 days (update frequency)`).
//!
//! The header is the comments a list begins with, after the optional
//! `[Adblock Plus 2.0]` line: the first line that is neither ends it, and
//! only [`HEADER`] lines are read, so that a list of a hundred thousand
//! rules is not walked for a line that is never further down. A list that
//! says nothing is asked as its catalogue row says ([`interval`]); one
//! whose `Expires` line does not read is refused nothing for it -- its
//! row's interval holds, and the line is said ([`Error`]).
//!
//! However soon a list says it expires, it is asked no more often than
//! hourly ([`SOONEST`]), and however late, at least weekly ([`LATEST`]).

/// The fewest seconds between two fetches of a list: an hour.
pub const SOONEST: u64 = 3600;

/// The most seconds between two fetches of a list: a week.
pub const LATEST: u64 = 7 * DAY;

/// How many lines of a list's beginning its header is looked for in:
/// EasyList and uBlock Origin's lists say `Expires` within their first
/// ten.
pub const HEADER: usize = 64;

/// The largest count an `Expires` line may say: a thousand days or hours,
/// past which nothing is a list's period of updates.
const LARGEST: u64 = 999;

/// A day, in seconds.
const DAY: u64 = 24 * 3600;

atomos_error::error! {
    /// An `Expires` line that does not read: its words, cut to 80 characters.
    #[error(
        "the list's `Expires` line, {line:?}, is no count of hours or days from 1 to 999 -- \
         `Expires: 4 days`, `Expires: 8 hours`"
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Error {
        /// The line, cut to 80 characters.
        pub line: String,
    }
}

/// How many seconds `text`, a list, says it stays current: none where its
/// header has no `Expires` line.
///
/// # Errors
///
/// [`Error`] where its `Expires` line says something else than a count of
/// hours or days.
pub fn read(text: &str) -> Result<Option<u64>, Error> {
    let mut lines = text.lines().take(HEADER).peekable();
    // Adblock Plus's first line names the syntax: no comment, no rule.
    lines.next_if(|line| line.starts_with('['));
    for line in lines {
        let Some(comment) = line.strip_prefix('!').or_else(|| line.strip_prefix('#')) else {
            if line.trim().is_empty() {
                continue;
            }
            // The first rule: the header has ended.
            break;
        };
        if let Some(said) = comment.trim_start().strip_prefix("Expires:") {
            return period(said).map(Some).ok_or_else(|| Error {
                line: line.chars().take(80).collect(),
            });
        }
    }
    Ok(None)
}

/// The seconds `said` -- what follows `Expires:` -- counts: a count from 1
/// to [`LARGEST`], a unit of hours or days, and a remark in brackets at the
/// most.
fn period(said: &str) -> Option<u64> {
    let said = said.trim();
    let said = match said.split_once('(') {
        Some((before, remark)) => {
            let remark = remark.strip_suffix(')')?;
            if remark.contains(['(', ')']) {
                return None;
            }
            before.trim_end()
        }
        None => said,
    };
    let (count, unit) = said.split_once(' ')?;
    let count: u64 =
        (!count.is_empty() && count.len() <= 3 && count.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| count.parse().ok())
            .flatten()
            .filter(|count| (1..=LARGEST).contains(count))?;
    let unit = match unit.trim() {
        "hour" | "hours" => 3600,
        "day" | "days" => DAY,
        _ => return None,
    };
    Some(count * unit)
}

/// How many seconds after a version of a list was fetched or confirmed it
/// is asked again: what the list `said` ([`read`]), its catalogue row's
/// `every` where it said nothing, held between [`SOONEST`] and [`LATEST`].
#[must_use]
pub fn interval(said: Option<u64>, every: u64) -> u64 {
    said.unwrap_or(every).clamp(SOONEST, LATEST)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{DAY, Error, HEADER, LATEST, SOONEST, interval, read};

    /// Verifies: REQ-PROGDATA-2. Technique: syntax. Oracle: specification.
    /// Adblock Plus's filter syntax (its header comments) and the headers
    /// EasyList and uBlock Origin publish, as fetched on 2026-12-28. Inputs:
    /// equivalence classes. Judged by: the periods the lines state.
    #[test]
    fn a_list_s_header_says_how_long_it_stays_current() {
        let easylist = "[Adblock Plus 2.0]\n! Version: 202612280358\n! Title: EasyList\n! \
                        Last modified: 28 Dec 2026 03:58 UTC\n! Expires: 4 days (update \
                        frequency)\n! Homepage: https://easylist.to/\n||ads.example^\n";
        assert_eq!(read(easylist), Ok(Some(4 * DAY)));
        let quick = "! Title: uBlock filters -- Quick fixes\n! Expires: 8 hours\n\n##.ad\n";
        assert_eq!(read(quick), Ok(Some(8 * 3600)));
        assert_eq!(read("! Expires: 1 day\n"), Ok(Some(DAY)));
        assert_eq!(read("! Expires:1 hour\n"), Ok(Some(3600)));
        let hosts = "# Title: Phishing Army\n# Expires: 6 hours\nexample.test\n";
        assert_eq!(read(hosts), Ok(Some(6 * 3600)));
        assert_eq!(read("! Expires: 999 days\n"), Ok(Some(999 * DAY)));
    }

    /// Verifies: REQ-PROGDATA-2. Technique: boundary. Oracle: specification.
    /// The header ends at the first rule, never at a blank line, and at
    /// [`HEADER`] lines: an `Expires` below either is a rule's text or never
    /// looked for. Inputs: boundary values. Judged by: the module's definition
    /// of the header.
    #[test]
    fn only_the_header_is_read() {
        assert_eq!(read(""), Ok(None));
        assert_eq!(read("[Adblock Plus 2.0]\n||ads.example^\n"), Ok(None));
        assert_eq!(read("||ads.example^\n! Expires: 1 day\n"), Ok(None));
        // A blank line is no rule: the header goes on below it.
        assert_eq!(read("! Title: a\n\n! Expires: 1 day\n"), Ok(Some(DAY)));
        let at = |lines: usize| {
            let mut text = "! comment\n".repeat(lines);
            text.push_str("! Expires: 2 days\n");
            read(&text)
        };
        assert_eq!(at(HEADER - 1), Ok(Some(2 * DAY)));
        assert_eq!(at(HEADER), Ok(None));
    }

    /// Verifies: REQ-PROGDATA-2. Technique: syntax. Oracle: specification.
    /// Every line that is no count of hours or days is refused with its words:
    /// a unit of weeks, no count, a count of none, of a thousand, or signed, a
    /// remark left open or two of them. Inputs: each production broken, over
    /// the grammar's productions. Judged by: the grammar.
    #[test]
    fn an_expires_line_that_does_not_read_is_said() {
        for line in [
            "! Expires: 1 week",
            "! Expires: days",
            "! Expires: 0 days",
            "! Expires: 1000 hours",
            "! Expires: +4 days",
            "! Expires: 4 days (update",
            "! Expires: 4 days (a) (b)",
            "! Expires: 4 days)",
            "! Expires: 4",
            "! Expires: ",
        ] {
            assert_eq!(
                read(&format!("{line}\n")),
                Err(Error {
                    line: line.to_owned()
                }),
                "{line}"
            );
        }
        let long = format!("! Expires: {}", "x".repeat(200));
        let error = read(&long).expect_err("refused");
        assert_eq!(error.line.chars().count(), 80);
        assert!(error.to_string().contains("from 1 to 999"));
    }

    /// Verifies: REQ-PROGDATA-2. Technique: boundary. Oracle: specification.
    /// The interval is the list's own, else its row's, and never under an hour
    /// nor over a week. Inputs: boundary values. Judged by: the brief's rule
    /// (never more often than hourly).
    #[test]
    fn a_list_is_asked_no_more_often_than_hourly_and_at_least_weekly() {
        assert_eq!(interval(Some(8 * 3600), DAY), 8 * 3600);
        assert_eq!(interval(None, DAY), DAY);
        assert_eq!(interval(Some(60), DAY), SOONEST);
        assert_eq!(interval(Some(999 * DAY), DAY), LATEST);
        assert_eq!(interval(None, 0), SOONEST);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-PROGDATA-2. Technique: property. Oracle: invariant.
        /// Whatever a list holds, its header reads to an error, nothing, or a
        /// period within the grammar's bounds -- never a panic. Judged by: the
        /// bounds the grammar states.
        #[test]
        fn any_text_reads_to_a_period_within_the_grammar_s_bounds(text in ".{0,400}") {
            if let Ok(Some(seconds)) = read(&text) {
                prop_assert!((3600..=999 * DAY).contains(&seconds));
            }
        }

        /// Verifies: REQ-PROGDATA-2. Technique: property. Oracle: specification.
        /// Every count and unit the grammar allows reads back as the seconds it
        /// counts, with or without a remark. Judged by: the arithmetic of the
        /// units.
        #[test]
        fn every_count_of_hours_or_days_reads_back(
            count in 1_u64..=999,
            days in any::<bool>(),
            remark in any::<bool>(),
        ) {
            let unit = if days { "days" } else { "hours" };
            let line = format!(
                "! Expires: {count} {unit}{}\n",
                if remark { " (update frequency)" } else { "" }
            );
            prop_assert_eq!(
                read(&line),
                Ok(Some(count * if days { DAY } else { 3600 }))
            );
        }
    }
}
