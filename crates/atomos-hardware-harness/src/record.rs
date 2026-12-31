// SPDX-License-Identifier: Apache-2.0

//! A claim's record: what one claim found on the machine, one JSON object a
//! line on the program's standard output (decision 0263).
//!
//! A record names its claim and the requirements the claim traces to, says
//! its verdict, carries every number it measured -- each an integer in a
//! named unit, so that a trend reads them without a float's rounding -- and
//! the evidence behind the verdict as sentences. `cargo xtask hardware`
//! keeps the records in the machine's trend file; it reads them by its own
//! copy of the format, held to records this program wrote on the test
//! laptop, which the crate keeps in `data/records.jsonl` and which this
//! writer is held to here (§5d rules 4 and 7).

use serde::{Deserialize, Serialize};

/// What a claim concluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Verdict {
    /// The machine did what the claim says.
    Held,
    /// The machine did not: a defect of the machine or of atomos.
    Failed,
    /// What the claim needs is not there -- the machine on mains power for
    /// a battery's drain, no network configured for a Wi-Fi association --
    /// so it was not asked: neither a pass nor a failure.
    Unmet,
    /// The measurement could not be trusted -- the trace lost events, the
    /// clock's error was too large -- so it says nothing of the machine.
    Invalid,
    /// Measured and kept for the trend, with no bound to hold it to yet.
    Recorded,
    /// Measured, and its samples decide its bound neither way at the
    /// confidence it is held to: neither a pass nor a failure, but a run
    /// to be made again, whose evidence `cargo xtask hardware` combines
    /// with this one's (decision 0343).
    Undecided,
}

impl Verdict {
    /// The word the record writes.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Held => "held",
            Self::Failed => "failed",
            Self::Unmet => "unmet",
            Self::Invalid => "invalid",
            Self::Recorded => "recorded",
            Self::Undecided => "undecided",
        }
    }

    /// How a person reads it ([`atomos_output::Outcome`]'s one
    /// vocabulary), in the evidence a record says of another claim: the one
    /// map of the record's words onto it, as the driver's copy has its own.
    #[must_use]
    pub const fn told(self) -> atomos_output::Outcome {
        match self {
            Self::Held => atomos_output::Outcome::Held,
            Self::Failed => atomos_output::Outcome::Failed,
            Self::Unmet => atomos_output::Outcome::NotApplicable,
            Self::Invalid => atomos_output::Outcome::Invalid,
            Self::Recorded => atomos_output::Outcome::Recorded,
            Self::Undecided => atomos_output::Outcome::Undecided,
        }
    }
}

/// The unit a measure is counted in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Unit {
    /// Nanoseconds.
    Nanoseconds,
    /// Microseconds.
    Microseconds,
    /// Milliseconds.
    Milliseconds,
    /// Milliwatts.
    Milliwatts,
    /// Thousandths of a degree Celsius, as the kernel's thermal zones count.
    Millicelsius,
    /// Thousandths of a whole.
    PerMille,
    /// Thousandths of a frame a second, as a frame rate is counted.
    Millihertz,
    /// A count of things or events.
    Count,
    /// Bytes, as a capture's archive is measured.
    Bytes,
}

impl Unit {
    /// The word the record writes.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Nanoseconds => "nanoseconds",
            Self::Microseconds => "microseconds",
            Self::Milliseconds => "milliseconds",
            Self::Milliwatts => "milliwatts",
            Self::Millicelsius => "millicelsius",
            Self::PerMille => "per-mille",
            Self::Millihertz => "millihertz",
            Self::Count => "count",
            Self::Bytes => "bytes",
        }
    }
}

/// One number a claim measured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Measure {
    /// What it is, in kebab case: `resume-p95`, `package-power`.
    pub name: String,
    /// Its value, in `unit`.
    pub value: i64,
    /// What it is counted in.
    pub unit: Unit,
}

impl Measure {
    /// `value` of `name` in `unit`.
    #[must_use]
    pub fn new(name: &str, value: i64, unit: Unit) -> Self {
        Self {
            name: name.to_owned(),
            value,
            unit,
        }
    }
}

/// What one claim found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    /// The claim, by the word the program is asked it by.
    pub claim: String,
    /// The requirements it traces to: rules of the desktop's rulebook
    /// (`R22.55`), the research's items (`SP-16`), roadmap rows (`M22.33`)
    /// and decisions (`0263`).
    pub requirements: Vec<String>,
    /// What it concluded.
    pub verdict: Verdict,
    /// Every number it measured: its headline first -- the bounded number
    /// a trend of the claim is drawn by ([`Record::led_by`]) -- then the
    /// rest in the order it measured them.
    pub measures: Vec<Measure>,
    /// Why it concluded what it did, a sentence each: what was asked, what
    /// the machine answered, and each bound held to.
    pub evidence: Vec<String>,
}

impl Record {
    /// The record with its headline first: the first measure named in
    /// `headlines`, in their order, moved to the front and the rest left in
    /// theirs; as it was where it measured none of them (decision 0263: a
    /// trend is drawn by a record's first measure).
    #[must_use]
    pub fn led_by(mut self, headlines: &[&str]) -> Self {
        let found = headlines.iter().find_map(|headline| {
            self.measures
                .iter()
                .position(|measure| measure.name == *headline)
        });
        if let Some(at) = found {
            let headline = self.measures.remove(at);
            self.measures.insert(0, headline);
        }
        self
    }

    /// The record's JSON line, without its line end.
    #[must_use]
    pub fn line(&self) -> String {
        // A record is strings, integers and words: atomos-json writes every
        // such value, so there is no error to carry.
        atomos_json::to_string(self).unwrap_or_default()
    }
}

/// What the program ends with, given the verdicts it said: 1 where a claim
/// failed, else 75 (`EX_TEMPFAIL`) where one was invalid or undecided --
/// the run is to be made again -- else 0. An unmet claim is said and does
/// not fail the run.
#[must_use]
pub fn status(verdicts: &[Verdict]) -> u8 {
    if verdicts.contains(&Verdict::Failed) {
        1
    } else if verdicts.contains(&Verdict::Invalid) || verdicts.contains(&Verdict::Undecided) {
        75
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::{Measure, Record, Unit, Verdict, status};

    fn record(verdict: Verdict) -> Record {
        Record {
            claim: "suspend".to_owned(),
            requirements: vec!["R22.55".to_owned()],
            verdict,
            measures: vec![Measure::new("resume-p95", 812_000, Unit::Microseconds)],
            evidence: vec!["slept 3 times".to_owned()],
        }
    }

    #[test]
    fn a_record_is_one_json_line_that_reads_back_as_itself() {
        let written = record(Verdict::Held).line();
        assert!(!written.contains('\n'), "{written}");
        let read: Record = atomos_json::from_str(&written).expect("the line reads back");
        assert_eq!(read, record(Verdict::Held));
        assert!(written.contains("\"verdict\":\"held\""), "{written}");
        assert!(written.contains("\"unit\":\"microseconds\""), "{written}");
    }

    #[test]
    fn every_word_is_the_one_the_record_writes() {
        // The person's word beside it, by the one map onto atomos-output's
        // vocabulary (docs/cli/standard.md, "Outcomes"): `unmet` is read as
        // not applicable.
        use atomos_output::Outcome;
        for (verdict, told) in [
            (Verdict::Held, Outcome::Held),
            (Verdict::Failed, Outcome::Failed),
            (Verdict::Unmet, Outcome::NotApplicable),
            (Verdict::Invalid, Outcome::Invalid),
            (Verdict::Recorded, Outcome::Recorded),
            (Verdict::Undecided, Outcome::Undecided),
        ] {
            let written = atomos_json::to_string(&verdict).expect("a word");
            assert_eq!(written, format!("\"{}\"", verdict.word()));
            assert_eq!(verdict.told(), told, "{verdict:?}");
        }
        for unit in [
            Unit::Nanoseconds,
            Unit::Microseconds,
            Unit::Milliseconds,
            Unit::Milliwatts,
            Unit::Millicelsius,
            Unit::PerMille,
            Unit::Millihertz,
            Unit::Count,
            Unit::Bytes,
        ] {
            let written = atomos_json::to_string(&unit).expect("a word");
            assert_eq!(written, format!("\"{}\"", unit.word()));
        }
    }

    #[test]
    fn a_record_is_led_by_the_first_headline_it_measured_and_keeps_the_rest_in_order() {
        let measured = |names: &[&str]| Record {
            measures: names
                .iter()
                .map(|name| Measure::new(name, 1, Unit::Count))
                .collect(),
            ..record(Verdict::Held)
        };
        let names = |record: Record| -> Vec<String> {
            record
                .measures
                .into_iter()
                .map(|measure| measure.name)
                .collect()
        };
        assert_eq!(
            names(
                measured(&["cycles", "resume-p50", "resume-max", "awake"]).led_by(&["resume-max"])
            ),
            ["resume-max", "cycles", "resume-p50", "awake"]
        );
        // The first of the headlines it measured, not the first it holds.
        assert_eq!(
            names(
                measured(&["a", "render-cycles-grown", "render-engine-grown"])
                    .led_by(&["render-engine-grown", "render-cycles-grown"])
            ),
            ["render-engine-grown", "a", "render-cycles-grown"]
        );
        assert_eq!(names(measured(&["a", "b"]).led_by(&["none"])), ["a", "b"]);
        assert_eq!(names(measured(&[]).led_by(&["none"])), Vec::<String>::new());
    }

    #[test]
    fn a_failure_outranks_an_invalid_run_and_an_unmet_claim_fails_nothing() {
        assert_eq!(status(&[]), 0);
        assert_eq!(
            status(&[Verdict::Held, Verdict::Recorded, Verdict::Unmet]),
            0
        );
        assert_eq!(status(&[Verdict::Held, Verdict::Invalid]), 75);
        assert_eq!(status(&[Verdict::Held, Verdict::Undecided]), 75);
        assert_eq!(status(&[Verdict::Undecided, Verdict::Failed]), 1);
        assert_eq!(status(&[Verdict::Invalid, Verdict::Failed]), 1);
    }

    /// `cargo xtask hardware` reads records by its own copy of the format,
    /// held to `data/records.jsonl`:
    /// lines the program wrote on the test laptop, one of each verdict --
    /// but `undecided`'s, written by hand in this writer's form until the
    /// laptop's next run of a latency claim writes one (stage 3). Each
    /// is one this writer writes byte for byte, of a claim the program asks,
    /// so the two copies of the format cannot part unnoticed.
    #[test]
    fn the_controller_s_fixtures_are_lines_this_writer_writes() {
        let written = include_str!("../data/records.jsonl");
        let mut verdicts = Vec::new();
        for line in written.lines() {
            let record: Record = atomos_json::from_str(line).expect("a record");
            assert_eq!(record.line(), line);
            assert!(
                crate::command::Claim::ALL
                    .iter()
                    .any(|claim| claim.word() == record.claim),
                "{}",
                record.claim
            );
            verdicts.push(record.verdict);
        }
        assert_eq!(
            verdicts,
            [
                Verdict::Held,
                Verdict::Failed,
                Verdict::Unmet,
                Verdict::Invalid,
                Verdict::Recorded,
                Verdict::Undecided
            ]
        );
    }

    #[test]
    fn a_field_the_format_does_not_have_is_refused() {
        let written = record(Verdict::Held)
            .line()
            .replacen('{', "{\"extra\":1,", 1);
        assert!(atomos_json::from_str::<Record>(&written).is_err());
    }
}
