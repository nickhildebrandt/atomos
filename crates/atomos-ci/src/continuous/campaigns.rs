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

/// The record's file in the results directory.
pub const RECORD: &str = "fuzzing.tsv";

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

/// The columns of a line of the record.
const CAMPAIGNS_FORM: atomos_tsv::Form<4> =
    atomos_tsv::Form::new(["when", "revision", "target", "ended"]);

impl Campaign {
    /// The campaign as a line of the record, its end included.
    ///
    /// # Errors
    ///
    /// [`atomos_tsv::Unwritable`]: a revision or a target no line may
    /// hold -- empty, or with a tab or a line's end in it.
    pub fn line(&self) -> Result<String, atomos_tsv::Unwritable> {
        let mut line = CAMPAIGNS_FORM.write([
            &self.ended_at.to_string(),
            &self.revision,
            &self.target,
            self.ended.word(),
        ])?;
        line.push('\n');
        Ok(line)
    }
}

atomos_error::error! {
    /// A line out of the record's form.
    #[error("line {line} of the campaigns' record: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Misread {
        /// The line, from one.
        pub line: usize,
        /// What is wrong with it.
        pub why: String,
    }
}

/// The campaigns the record `text` holds, in its order; a blank line is
/// none.
///
/// # Errors
///
/// The first line out of the form.
pub fn read(text: &str) -> Result<Vec<Campaign>, Misread> {
    let mut campaigns = Vec::new();
    for row in CAMPAIGNS_FORM.rows(text) {
        let row = row.map_err(|refused| Misread {
            line: refused.line,
            why: atomos_error::said(&refused.misfit),
        })?;
        let wrong = |why: &str| Misread {
            line: row.line,
            why: why.to_owned(),
        };
        let [when, revision, target, ended] = &row.values;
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
            Ok(text.lines().next().expect("a line").to_owned() + "\n")
        );
    }

    /// Verifies: REQ-CI-6087. Technique: partition (a target written, one
    /// with a tab, an empty one). Oracle: invariant (a line is written only
    /// where it reads back as its campaign).
    #[test]
    fn a_campaign_no_line_may_hold_is_refused_never_written() {
        let campaign = |target: &str| Campaign {
            ended_at: Second::containing(jiff::Timestamp::UNIX_EPOCH),
            revision: "73472ece".to_owned(),
            target: target.to_owned(),
            ended: Ended::Completed,
        };
        assert_eq!(
            campaign("x").line(),
            Ok("1970-01-01T00:00:00Z\t73472ece\tx\tcompleted\n".to_owned())
        );
        assert_eq!(
            campaign("a\tb").line(),
            Err(atomos_tsv::Unwritable::Separator("target"))
        );
        assert_eq!(
            campaign("").line(),
            Err(atomos_tsv::Unwritable::Empty("target"))
        );
    }

    /// Partition of the lines out of form, each named by its line.
    #[test]
    fn a_line_out_of_form_is_named_by_its_line_and_why() {
        let why = |text: &str| read(text).expect_err(text).why;
        assert_eq!(
            why("a\tb"),
            "has no column `target`: write it, a tab before it"
        );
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
            "has the column `target` empty: every row writes every column"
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
            prop_assert_eq!(read(&campaign.line().expect("a line")), Ok(vec![campaign]));
        }
    }
}
