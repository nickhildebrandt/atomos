// SPDX-License-Identifier: Apache-2.0

//! What one claim concluded, whoever asked it ([`Conclusion`]): its id, the
//! requirements it traces to, its verdict, every number it measured -- each
//! an integer in a named unit, so that a trend reads them without a float's
//! rounding -- and the evidence behind the verdict as sentences. It is the
//! part of an entry every runner says; the hardware harness says it alone,
//! as one JSON line on its standard output (decision 0263, [`Conclusion::line`]),
//! which `cargo xtask hardware` reads back ([`Conclusion::read`]) and keeps
//! in the machine's trend.

use serde::{Deserialize, Serialize};

use crate::Verdict;

/// The unit a measure is counted in, its word kebab case as the harness's
/// recorded lines write it (`per-mille`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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
    /// Every unit.
    pub const ALL: [Self; 9] = [
        Self::Nanoseconds,
        Self::Microseconds,
        Self::Milliseconds,
        Self::Milliwatts,
        Self::Millicelsius,
        Self::PerMille,
        Self::Millihertz,
        Self::Count,
        Self::Bytes,
    ];

    /// Its word, as the record writes it.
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

/// What one claim concluded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Conclusion {
    /// The claim, by its id, stable from one run to the next: the word the
    /// hardware harness is asked it by, `tests:<name>` for a project's own
    /// test, or a derived claim's.
    pub claim: String,
    /// The requirements it verifies, by their ids: rules of the desktop's
    /// rulebook (`R22.55`), the research's items (`SP-16`), roadmap rows
    /// (`M22.33`), decisions (`0263`) and 0259's `REQ-<AREA>-<n>`.
    pub requirements: Vec<String>,
    /// How it came out.
    pub verdict: Verdict,
    /// Every number it measured: its headline first -- the bounded number
    /// a trend of the claim is drawn by ([`Conclusion::led_by`]) -- then the
    /// rest in the order it measured them.
    pub measures: Vec<Measure>,
    /// Why it came out so, a sentence each: what was asked, what the
    /// machine answered, and each bound held to. Untrusted where a machine
    /// under test said it.
    pub evidence: Vec<String>,
}

impl Conclusion {
    /// The claim `claim`, come out as `verdict` for the reason `reason` --
    /// none where it is empty -- tracing to no requirement and measuring
    /// nothing.
    #[must_use]
    pub fn new(claim: &str, verdict: Verdict, reason: &str) -> Self {
        Self {
            claim: claim.to_owned(),
            requirements: Vec::new(),
            verdict,
            measures: Vec::new(),
            evidence: if reason.is_empty() {
                Vec::new()
            } else {
                vec![reason.to_owned()]
            },
        }
    }

    /// Its evidence as one text, as a report's message says it: the
    /// sentences joined by `; `, empty where there are none.
    #[must_use]
    pub fn reason(&self) -> String {
        self.evidence.join("; ")
    }

    /// Its measures as a person reads them: `resume-p95 812000
    /// microseconds, ...`.
    #[must_use]
    pub fn measured(&self) -> String {
        self.measures
            .iter()
            .map(|measure| format!("{} {} {}", measure.name, measure.value, measure.unit.word()))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// The conclusion with its headline first: the first measure named in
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

    /// Its JSON line, without its line end: the hardware harness's record
    /// (decision 0263), every field written.
    #[must_use]
    pub fn line(&self) -> String {
        // Strings, integers and words: atomos-json writes every such value,
        // so there is no error to carry.
        atomos_json::to_string(self).unwrap_or_default()
    }

    /// The conclusion a JSON line says, refused where a field is missing, a
    /// field the format does not have is there, or a word is none of the
    /// vocabulary's.
    ///
    /// # Errors
    ///
    /// `atomos_json`'s, which says why and where.
    pub fn read(line: &str) -> Result<Self, atomos_json::Error> {
        atomos_json::from_str(line)
    }
}

/// What a program that said `verdicts` ends with (decision 0263): 1 where
/// one lets no run pass ([`Verdict::passes`]) and is neither invalid nor
/// undecided -- failed, held while broken, not judged -- else 75
/// (`EX_TEMPFAIL`) where one was invalid or undecided, to be made again,
/// else 0. A claim unmet, not asked or recorded
/// is said and fails nothing.
#[must_use]
pub fn exit_status(verdicts: &[Verdict]) -> u8 {
    if verdicts
        .iter()
        .any(|verdict| !verdict.passes() && !again(*verdict))
    {
        1
    } else if verdicts.iter().any(|verdict| again(*verdict)) {
        75
    } else {
        0
    }
}

/// Whether `verdict` asks for the run to be made again: invalid, or
/// undecided (decision 0343).
const fn again(verdict: Verdict) -> bool {
    matches!(verdict, Verdict::Invalid | Verdict::Undecided)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Conclusion, Measure, Unit, exit_status};
    use crate::Verdict;

    /// The lines the hardware harness wrote on the test laptop, one of each
    /// of its verdicts (`atomos-hardware-harness/data/records.jsonl`).
    const RECORDED: &str = include_str!("../../atomos-hardware-harness/data/records.jsonl");

    fn conclusion(verdict: Verdict) -> Conclusion {
        Conclusion {
            claim: "suspend".to_owned(),
            requirements: vec!["R22.55".to_owned()],
            verdict,
            measures: vec![Measure::new("resume-p95", 812_000, Unit::Microseconds)],
            evidence: vec!["slept 3 times".to_owned()],
        }
    }

    #[test]
    fn every_line_the_harness_recorded_reads_as_one_conclusion_and_writes_back_as_it_was() {
        // Requirement: decision 0263 and archreview-r19 R19-10 -- the
        // harness's record is the one type's, read by every reader of it.
        // Technique: golden file. Oracle: the lines as the harness wrote
        // them on the test laptop, byte for byte.
        let mut verdicts = Vec::new();
        for line in RECORDED.lines() {
            let read = Conclusion::read(line).expect("a conclusion");
            assert_eq!(read.line(), line);
            verdicts.push(read.verdict);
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
    fn a_line_with_a_field_the_format_lacks_or_a_word_outside_it_is_refused() {
        // Technique: error guessing at the format's edges. Oracle: decision
        // 0263's fields, each required, none other.
        let written = conclusion(Verdict::Held).line();
        assert!(Conclusion::read(&written.replacen('{', "{\"extra\":1,", 1)).is_err());
        assert!(Conclusion::read(&written.replace("\"held\"", "\"passed\"")).is_err());
        assert!(
            Conclusion::read(&written.replace(",\"evidence\":[\"slept 3 times\"]", "")).is_err()
        );
        assert!(Conclusion::read(&written.replace("microseconds", "micros")).is_err());
    }

    #[test]
    fn every_unit_s_word_is_the_one_serde_writes() {
        for unit in Unit::ALL {
            let written = atomos_json::to_string(&unit).expect("a word");
            assert_eq!(written, format!("\"{}\"", unit.word()));
        }
    }

    #[test]
    fn a_conclusion_is_led_by_the_first_headline_it_measured_and_keeps_the_rest_in_order() {
        let measured = |names: &[&str]| Conclusion {
            measures: names
                .iter()
                .map(|name| Measure::new(name, 1, Unit::Count))
                .collect(),
            ..conclusion(Verdict::Held)
        };
        let names = |conclusion: Conclusion| -> Vec<String> {
            conclusion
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
    fn a_conclusion_says_its_reason_and_its_measures_as_a_person_reads_them() {
        let said = Conclusion {
            evidence: vec!["one".to_owned(), "two".to_owned()],
            measures: vec![
                Measure::new("resume-p95", 812_000, Unit::Microseconds),
                Measure::new("share", 5, Unit::PerMille),
            ],
            ..conclusion(Verdict::Held)
        };
        assert_eq!(said.reason(), "one; two");
        assert_eq!(
            said.measured(),
            "resume-p95 812000 microseconds, share 5 per-mille"
        );
        let bare = Conclusion::new("wifi", Verdict::Unmet, "");
        assert_eq!(bare.reason(), "");
        assert!(bare.evidence.is_empty() && bare.requirements.is_empty());
        assert_eq!(
            Conclusion::new("wifi", Verdict::Unmet, "no network").evidence,
            ["no network"]
        );
    }

    #[test]
    fn a_failure_outranks_an_invalid_run_and_nothing_else_fails_it() {
        // Technique: decision table over the verdicts' statuses. Oracle:
        // decision 0263's exit statuses.
        assert_eq!(exit_status(&[]), 0);
        assert_eq!(
            exit_status(&[
                Verdict::Held,
                Verdict::Recorded,
                Verdict::Unmet,
                Verdict::NotAsked,
                Verdict::NotBuilt,
                Verdict::NotBreakable
            ]),
            0
        );
        assert_eq!(exit_status(&[Verdict::Held, Verdict::Invalid]), 75);
        assert_eq!(exit_status(&[Verdict::Held, Verdict::Undecided]), 75);
        assert_eq!(exit_status(&[Verdict::Undecided, Verdict::Failed]), 1);
        assert_eq!(exit_status(&[Verdict::Invalid, Verdict::Failed]), 1);
        assert_eq!(exit_status(&[Verdict::HeldWhileBroken]), 1);
        // Not judged is no pass, and no measurement to make again
        // (REQ-BOOT-211).
        assert_eq!(exit_status(&[Verdict::Held, Verdict::Unjudged]), 1);
        assert_eq!(exit_status(&[Verdict::Invalid, Verdict::Unjudged]), 1);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Requirement: decision 0263 -- a record is one line that reads
        /// back as itself. Technique: property, a round trip over any
        /// conclusion. Oracle: the type.
        #[test]
        fn any_conclusion_is_one_line_that_reads_back_as_itself(
            claim in "(?s).{0,12}",
            requirements in proptest::collection::vec("[A-Z0-9.-]{1,8}", 0..3),
            verdict in proptest::sample::select(Verdict::ALL.to_vec()),
            measures in proptest::collection::vec(
                ("[a-z-]{1,10}", any::<i64>(), proptest::sample::select(Unit::ALL.to_vec())),
                0..3,
            ),
            evidence in proptest::collection::vec("(?s).{0,16}", 0..3),
        ) {
            let written = Conclusion {
                claim,
                requirements,
                verdict,
                measures: measures
                    .into_iter()
                    .map(|(name, value, unit)| Measure { name, value, unit })
                    .collect(),
                evidence,
            };
            let line = written.line();
            prop_assert!(!line.contains('\n'), "{}", line);
            prop_assert_eq!(Conclusion::read(&line).expect("read back"), written);
        }
    }
}
