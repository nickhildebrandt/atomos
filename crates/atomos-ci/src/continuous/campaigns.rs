// SPDX-License-Identifier: Apache-2.0

//! The fuzzing job's record of its campaigns, the results' `fuzzing.tsv`:
//! a line a campaign, appended whole when it ends -- when, the second it
//! ended in ([`Second`], UTC, `YYYY-MM-DDTHH:MM:SSZ`), the revision of the
//! targets it ran, the target, and how it ended: `completed`, AFL ran for
//! the campaign's time, or `failed`, it did not (it never started, or
//! stopped early). What the fuzzing job's last
//! good run was is read from it ([`super::import`]), as a mutation run's
//! is read from its directory's name and its baseline.
//!
//! A tab between two fields, as every list of the CI.

use super::tables::Second;
use super::{is_name, is_revision};

/// How a campaign ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// AFL ran for the campaign's time.
    Completed,
    /// It did not: it never started, or stopped early.
    Failed,
}

impl Ended {
    /// The word the record writes.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Failed => "failed",
        }
    }
}

/// A campaign, as the record keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Campaign {
    /// The second it ended in.
    pub ended_at: Second,
    /// The revision of the targets it ran.
    pub revision: String,
    /// The target.
    pub target: String,
    /// How it ended.
    pub ended: Ended,
}

impl Campaign {
    /// The campaign as a line of the record, its end included.
    #[must_use]
    pub fn line(&self) -> String {
        format!(
            "{}\t{}\t{}\t{}\n",
            self.ended_at,
            self.revision,
            self.target,
            self.ended.word()
        )
    }
}

/// A line out of the record's form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line} of the campaigns' record: {why}")]
pub struct Misread {
    /// The line, from one.
    pub line: usize,
    /// What is wrong with it.
    pub why: &'static str,
}

/// The campaigns the record `text` holds, in its order; an empty line is
/// none.
///
/// # Errors
///
/// The first line out of the form.
pub fn read(text: &str) -> Result<Vec<Campaign>, Misread> {
    let mut campaigns = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let wrong = |why| Misread {
            line: index + 1,
            why,
        };
        let fields: Vec<&str> = line.split('\t').collect();
        let [when, revision, target, ended] = fields.as_slice() else {
            return Err(wrong("not four fields"));
        };
        let ended_at = Second::read(when).ok_or_else(|| {
            wrong("a time not written YYYY-MM-DDTHH:MM:SSZ, a whole second of UTC")
        })?;
        if !is_revision(revision) {
            return Err(wrong("a revision not of seven to forty hexadecimal digits"));
        }
        if !is_name(target) {
            return Err(wrong("a target that is no file's name"));
        }
        let ended = match *ended {
            "completed" => Ended::Completed,
            "failed" => Ended::Failed,
            _ => return Err(wrong("an end neither completed nor failed")),
        };
        campaigns.push(Campaign {
            ended_at,
            revision: (*revision).to_owned(),
            target: (*target).to_owned(),
            ended,
        });
    }
    Ok(campaigns)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Campaign, Ended, Second, read};

    /// Specification (the module's record): each field read.
    #[test]
    fn the_record_reads_into_its_campaigns() {
        let text = "2026-12-22T11:03:59Z\t73472ece\tlex_sql\tcompleted\n\n\
                    2026-12-22T11:33:49Z\t73472ece6\tread_bill_of_materials\tfailed\n";
        let campaigns = read(text).expect("read");
        assert_eq!(campaigns.len(), 2);
        assert_eq!(campaigns[0].target, "lex_sql");
        assert_eq!(campaigns[0].ended, Ended::Completed);
        assert_eq!(campaigns[1].ended, Ended::Failed);
        assert_eq!(campaigns[1].ended_at.to_string(), "2026-12-22T11:33:49Z");
        assert_eq!(
            campaigns[0].line(),
            text.lines().next().expect("a line").to_owned() + "\n"
        );
    }

    /// Partition of the lines out of form, each named by its line.
    #[test]
    fn a_line_out_of_form_is_named_by_its_line_and_why() {
        let why = |text: &str| read(text).expect_err(text).why;
        assert_eq!(why("a\tb"), "not four fields");
        assert_eq!(
            why("2026-12-22 11:03:59\t73472ece\tx\tcompleted"),
            "a time not written YYYY-MM-DDTHH:MM:SSZ, a whole second of UTC"
        );
        assert_eq!(
            why("2026-13-22T11:03:59Z\t73472ece\tx\tcompleted"),
            "a time not written YYYY-MM-DDTHH:MM:SSZ, a whole second of UTC"
        );
        // A fraction of a second, in ISO 8601's basic form as long as the
        // record's own and in the extended one: the record holds whole
        // seconds (the tables' find, roadmap M0.439).
        for fraction in ["2156-12-22T023142,1Z", "2026-12-22T11:03:59.5Z"] {
            assert_eq!(
                why(&format!("{fraction}\t73472ece\tx\tcompleted")),
                "a time not written YYYY-MM-DDTHH:MM:SSZ, a whole second of UTC"
            );
        }
        assert_eq!(
            why("2026-12-22T11:03:59Z\t7347\tx\tcompleted"),
            "a revision not of seven to forty hexadecimal digits"
        );
        assert_eq!(
            why(&format!(
                "2026-12-22T11:03:59Z\t{}\tx\tcompleted",
                "a".repeat(41)
            )),
            "a revision not of seven to forty hexadecimal digits"
        );
        assert_eq!(
            why("2026-12-22T11:03:59Z\t7347zzzz\tx\tcompleted"),
            "a revision not of seven to forty hexadecimal digits"
        );
        assert_eq!(
            why("2026-12-22T11:03:59Z\t73472ece\t\tcompleted"),
            "a target that is no file's name"
        );
        assert_eq!(
            why("2026-12-22T11:03:59Z\t73472ece\t../x\tcompleted"),
            "a target that is no file's name"
        );
        assert_eq!(
            why("2026-12-22T11:03:59Z\t73472ece\tx\tstopped"),
            "an end neither completed nor failed"
        );
        assert_eq!(read("\nx").expect_err("x").line, 2);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Property (round trip): every campaign's line reads as it.
        #[test]
        fn a_campaign_s_line_reads_as_itself(
            seconds in 0i64..4_102_444_800,
            revision in "[0-9a-f]{7,40}",
            target in "[a-z0-9_][a-z0-9_.-]{0,29}",
            completed: bool,
        ) {
            let campaign = Campaign {
                ended_at: Second::containing(
                    jiff::Timestamp::from_second(seconds).expect("in range"),
                ),
                revision,
                target,
                ended: if completed { Ended::Completed } else { Ended::Failed },
            };
            prop_assert_eq!(read(&campaign.line()), Ok(vec![campaign]));
        }
    }
}
