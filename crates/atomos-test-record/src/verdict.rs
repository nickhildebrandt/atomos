// SPDX-License-Identifier: Apache-2.0

//! The record's one vocabulary: how a claim came out ([`Verdict`]), what
//! every report format calls that ([`Status`]), and why a red is red
//! ([`Class`]).

use serde::{Deserialize, Serialize};

/// How a claim came out, whoever asked it: a closed set, each word one
/// sense, each mapped to every report format's own words explicitly
/// ([`Verdict::status`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// The machine does what the claim says -- in a breaking run, the claim
    /// failed while broken and held again once mended, as it should.
    Held,
    /// It does not: a defect of the machine or of atomos -- in a breaking
    /// run, the breaker is wrong: the claim could not be broken, failed
    /// while broken but not as its fault makes it fail (M3.226), or did not
    /// hold again once mended.
    Failed,
    /// What the claim needs is not there -- a machine on mains power for a
    /// battery's drain, no network configured for a Wi-Fi association -- so
    /// it was not asked: the machine's state, neither a pass nor a failure.
    Unmet,
    /// It was to be asked and nobody asked it -- left out, no daemon
    /// answered, a person's suite skipped it -- and why: a gap of the run,
    /// never counted as held, and failing no run.
    NotAsked,
    /// It is about what is not built yet, and does not hold.
    NotBuilt,
    /// It held while it was broken, which proves nothing (Q-230).
    HeldWhileBroken,
    /// Nothing breaks it, and why.
    NotBreakable,
    /// The measurement could not be trusted -- the trace lost events, the
    /// clock's error was too large -- so it says nothing of the machine,
    /// and is to be made again.
    Invalid,
    /// Measured and kept for the trend, with no bound to hold it to yet.
    Recorded,
    /// It was asked and could not be judged, and why -- an attack not made
    /// after one whose units outlived their kill (decision 0152): it
    /// neither held nor failed, and is never a pass (REQ-BOOT-211).
    Unjudged,
    /// Measured, and its samples decide its bound neither way at the
    /// confidence it is held to: neither a pass nor a failure, but a run to
    /// be made again, whose evidence `cargo xtask machine` combines with
    /// this one's (decision 0343).
    Undecided,
}

impl Verdict {
    /// Every verdict.
    pub const ALL: [Self; 11] = [
        Self::Held,
        Self::Failed,
        Self::Unmet,
        Self::NotAsked,
        Self::NotBuilt,
        Self::HeldWhileBroken,
        Self::NotBreakable,
        Self::Invalid,
        Self::Recorded,
        Self::Unjudged,
        Self::Undecided,
    ];

    /// Its word, as the record writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Held => "held",
            Self::Failed => "failed",
            Self::Unmet => "unmet",
            Self::NotAsked => "not_asked",
            Self::NotBuilt => "not_built",
            Self::HeldWhileBroken => "held_while_broken",
            Self::NotBreakable => "not_breakable",
            Self::Invalid => "invalid",
            Self::Recorded => "recorded",
            Self::Unjudged => "unjudged",
            Self::Undecided => "undecided",
        }
    }

    /// How a person reads it ([`atomos_output::Outcome`]'s one vocabulary,
    /// docs/cli/standard.md, "Outcomes"): the one map of the record's words
    /// onto it, which every reason a report carries says it in -- `not
    /// asked: ...`, `not applicable: ...` -- and every tool that shows a
    /// record's verdict to a person reads.
    #[must_use]
    pub const fn told(self) -> atomos_output::Outcome {
        match self {
            Self::Held => atomos_output::Outcome::Held,
            Self::Failed => atomos_output::Outcome::Failed,
            Self::Unmet => atomos_output::Outcome::NotApplicable,
            Self::NotAsked => atomos_output::Outcome::NotAsked,
            Self::NotBuilt => atomos_output::Outcome::NotBuilt,
            Self::HeldWhileBroken => atomos_output::Outcome::HeldWhileBroken,
            Self::NotBreakable => atomos_output::Outcome::NotBreakable,
            Self::Invalid => atomos_output::Outcome::Invalid,
            Self::Recorded => atomos_output::Outcome::Recorded,
            Self::Unjudged => atomos_output::Outcome::NotJudged,
            Self::Undecided => atomos_output::Outcome::Undecided,
        }
    }

    /// What every report format calls it (decision 0277 §6): `held`
    /// passed; `failed` and `held_while_broken` failed; `unmet`,
    /// `not_asked` and `not_built` skipped, with the reason;
    /// `not_breakable`, `invalid`, `recorded`, `unjudged` and `undecided`
    /// neither.
    #[must_use]
    pub const fn status(self) -> Status {
        match self {
            Self::Held => Status::Passed,
            Self::Failed | Self::HeldWhileBroken => Status::Failed,
            Self::Unmet | Self::NotAsked | Self::NotBuilt => Status::Skipped,
            Self::NotBreakable
            | Self::Invalid
            | Self::Recorded
            | Self::Unjudged
            | Self::Undecided => Status::Other,
        }
    }

    /// Whether a run it is said in may pass: the one answer to that every
    /// tool that decides a run's pass or failure reads, and every report
    /// format's pass word is said by. A claim that failed, held while it
    /// was broken, was not judged, measured nothing to be trusted or was
    /// decided neither way lets no run pass; one unmet, not asked, not built, not breakable or
    /// recorded is said and fails nothing.
    #[must_use]
    pub const fn passes(self) -> bool {
        match self {
            Self::Held
            | Self::Unmet
            | Self::NotAsked
            | Self::NotBuilt
            | Self::NotBreakable
            | Self::Recorded => true,
            Self::Failed
            | Self::HeldWhileBroken
            | Self::Invalid
            | Self::Unjudged
            | Self::Undecided => false,
        }
    }
}

/// What every report format calls a verdict: CTRF's status, and the
/// element or directive JUnit's XML and TAP 14 say it with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Status {
    /// CTRF's `passed`: JUnit's case with neither `failure` nor `skipped`,
    /// TAP's `ok`.
    Passed,
    /// CTRF's `failed`: JUnit's `failure`, TAP's `not ok`.
    Failed,
    /// CTRF's `skipped`: JUnit's `skipped`, TAP's `ok` with the `SKIP`
    /// directive.
    Skipped,
    /// CTRF's `other`: neither passed nor failed -- JUnit's `skipped` and
    /// TAP's `SKIP`, which have no word of their own for it.
    Other,
}

impl Status {
    /// CTRF's word for it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
            Self::Other => "other",
        }
    }
}

/// Why a test that failed is red, as the CI's judging reads it from the
/// evidence of its runs -- never from a person's words. One that could not
/// be run again is so with its reason ([`Unrepeatable`]): no class says
/// unrepeated without why.
///
/// Written as its word ([`Class::word`]), and an unrepeated one as its
/// word beside its reason's: `{"unrepeated":"spent"}`. A bare
/// `unrepeated`, which names no reason, is refused by name, never read as
/// one reason or another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    /// It failed every time it ran.
    Broken,
    /// It failed and it passed, on the same tree under the same
    /// conditions.
    Flaky,
    /// It is flaky, and `ci/quarantine.tsv` holds it in force for this
    /// cause.
    Quarantined,
    /// It could not be run again, for the reason held: it fails its job
    /// as a broken test does, and no quarantine holds it.
    Unrepeated(Unrepeatable),
    /// A program failed and named no test that failed in it, or failed
    /// with its run unfinished.
    Unnamed,
    /// It is broken or flaky, and the base's own build fails it of the same
    /// cause: the base's red, said and counted, the job failed all the same.
    Foreign,
}

impl Class {
    /// Every class, an unrepeated one with each of its reasons.
    pub const ALL: [Self; 11] = [
        Self::Broken,
        Self::Flaky,
        Self::Quarantined,
        Self::Unrepeated(Unrepeatable::Check),
        Self::Unrepeated(Unrepeatable::Property),
        Self::Unrepeated(Unrepeatable::Unrecorded),
        Self::Unrepeated(Unrepeatable::Unlisted),
        Self::Unrepeated(Unrepeatable::Beyond),
        Self::Unrepeated(Unrepeatable::Spent),
        Self::Unnamed,
        Self::Foreign,
    ];

    /// Its word, as the record writes it: an unrepeated one's whatever its
    /// reason, which is written beside it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Broken => "broken",
            Self::Flaky => "flaky",
            Self::Quarantined => "quarantined",
            Self::Unrepeated(_) => "unrepeated",
            Self::Unnamed => "unnamed",
            Self::Foreign => "foreign",
        }
    }
}

/// A class as it is written: a word, or an unrepeated one's word with its
/// reason beside it.
#[derive(Deserialize)]
#[serde(untagged)]
enum Written {
    Word(String),
    Unrepeated { unrepeated: Unrepeatable },
}

impl<'de> Deserialize<'de> for Class {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match Written::deserialize(deserializer)? {
            Written::Unrepeated { unrepeated } => Ok(Self::Unrepeated(unrepeated)),
            Written::Word(word) => Self::ALL
                .into_iter()
                .filter(|class| !matches!(class, Self::Unrepeated(_)))
                .find(|class| class.word() == word)
                .ok_or_else(|| {
                    serde::de::Error::custom(if word == "unrepeated" {
                        "`unrepeated` without the reason it could not be run again names no \
                         reason: not read"
                            .to_owned()
                    } else {
                        format!("{word:?} is no class of a red test")
                    })
                }),
        }
    }
}

/// Why a failed test could not be run again as its stage ran it: data a
/// reader matches, written as its keyword ([`Unrepeatable::word`]). The CI
/// says it in words, with its own bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Unrepeatable {
    /// libtest does not name it: a `harness = false` target's check.
    Check,
    /// It is a property's failure, whose input a run by its name draws
    /// anew.
    Property,
    /// The run kept no start of its program.
    Unrecorded,
    /// Its program lists its tests, and none of its name: a run by its
    /// name would run nothing.
    Unlisted,
    /// It came after the first failures of its job the judging runs again.
    Beyond,
    /// The judging's share of the job's deadline was spent before it ran
    /// again.
    Spent,
}

impl Unrepeatable {
    /// Every reason.
    pub const ALL: [Self; 6] = [
        Self::Check,
        Self::Property,
        Self::Unrecorded,
        Self::Unlisted,
        Self::Beyond,
        Self::Spent,
    ];

    /// Its keyword, as the record writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Check => "check",
            Self::Property => "property",
            Self::Unrecorded => "unrecorded",
            Self::Unlisted => "unlisted",
            Self::Beyond => "beyond",
            Self::Spent => "spent",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Class, Status, Unrepeatable, Verdict};

    #[test]
    fn every_verdict_is_told_as_the_one_outcome_a_person_reads() {
        // Requirement: docs/cli/standard.md, "Outcomes" -- the record's
        // words mapped once onto the one vocabulary a person reads.
        // Technique: exhaustive partition over every verdict. Oracle: the
        // meaning of each word, written out here: the harness's `unmet` is
        // not applicable, the daemon's `unjudged` not judged, every other
        // word the outcome of the same sense.
        use atomos_output::Outcome;
        let told = Verdict::ALL.map(Verdict::told);
        assert_eq!(
            told,
            [
                Outcome::Held,
                Outcome::Failed,
                Outcome::NotApplicable,
                Outcome::NotAsked,
                Outcome::NotBuilt,
                Outcome::HeldWhileBroken,
                Outcome::NotBreakable,
                Outcome::Invalid,
                Outcome::Recorded,
                Outcome::NotJudged,
                Outcome::Undecided,
            ]
        );
        // A verdict that lets no run pass is told as one that fails it, but
        // for a measurement to be made again -- invalid, or decided neither
        // way -- which fails nothing of the machine and passes no run.
        for verdict in Verdict::ALL {
            let again = matches!(verdict, Verdict::Invalid | Verdict::Undecided);
            assert_eq!(
                verdict.told().fails(),
                !verdict.passes() && !again,
                "{verdict:?}"
            );
        }
    }

    #[test]
    fn every_word_is_the_one_serde_writes_and_reads_back() {
        // Requirement: decision 0277 §6 and 0263 -- one closed set of
        // verdicts, each word one sense. Technique: exhaustive partition
        // over every value. Oracle: the word the type says it writes.
        for verdict in Verdict::ALL {
            let written = atomos_json::to_string(&verdict).expect("a word");
            assert_eq!(written, format!("\"{}\"", verdict.word()));
            assert_eq!(
                atomos_json::from_str::<Verdict>(&written).expect("read"),
                verdict
            );
        }
        for class in Class::ALL {
            let written = atomos_json::to_string(&class).expect("a word");
            let expected = match class {
                Class::Unrepeated(why) => format!("{{\"{}\":\"{}\"}}", class.word(), why.word()),
                _ => format!("\"{}\"", class.word()),
            };
            assert_eq!(written, expected);
            assert_eq!(
                atomos_json::from_str::<Class>(&written).expect("read"),
                class
            );
        }
        for why in Unrepeatable::ALL {
            let written = atomos_json::to_string(&why).expect("a word");
            assert_eq!(written, format!("\"{}\"", why.word()));
            assert_eq!(
                atomos_json::from_str::<Unrepeatable>(&written).expect("read"),
                why
            );
        }
        let reasons: std::collections::BTreeSet<&str> =
            Unrepeatable::ALL.iter().map(|why| why.word()).collect();
        assert_eq!(
            reasons.len(),
            Unrepeatable::ALL.len(),
            "one word, one reason"
        );
        let words: std::collections::BTreeSet<&str> =
            Verdict::ALL.iter().map(|verdict| verdict.word()).collect();
        assert_eq!(words.len(), Verdict::ALL.len(), "one word, one verdict");
    }

    #[test]
    fn a_class_written_without_its_reason_is_refused_by_name() {
        // Requirement: a class that could not be run again holds its
        // reason; a class written without one is not read as one reason or
        // another. Technique: error guessing -- the
        // bare word, an unknown word. Oracle: the refusal names what it
        // refused.
        let bare = atomos_json::from_str::<Class>("\"unrepeated\"").expect_err("refused");
        assert!(
            bare.to_string().contains("`unrepeated` without the reason"),
            "{}",
            atomos_error::said(&bare)
        );
        let unknown = atomos_json::from_str::<Class>("\"reddish\"").expect_err("refused");
        assert!(
            unknown.to_string().contains("\"reddish\" is no class"),
            "{}",
            atomos_error::said(&unknown)
        );
        atomos_json::from_str::<Class>("{\"unrepeated\":\"often\"}").expect_err("no reason");
    }

    #[test]
    fn each_verdict_s_status_is_named_explicitly() {
        // Requirement: decision 0277 §6's table, widened by 0263's
        // verdicts. Technique: decision table. Oracle: the table.
        let table = [
            (Verdict::Held, Status::Passed, "passed"),
            (Verdict::Failed, Status::Failed, "failed"),
            (Verdict::Unmet, Status::Skipped, "skipped"),
            (Verdict::NotAsked, Status::Skipped, "skipped"),
            (Verdict::NotBuilt, Status::Skipped, "skipped"),
            (Verdict::HeldWhileBroken, Status::Failed, "failed"),
            (Verdict::NotBreakable, Status::Other, "other"),
            (Verdict::Invalid, Status::Other, "other"),
            (Verdict::Recorded, Status::Other, "other"),
            (Verdict::Unjudged, Status::Other, "other"),
            (Verdict::Undecided, Status::Other, "other"),
        ];
        assert_eq!(table.len(), Verdict::ALL.len());
        for (verdict, status, word) in table {
            assert_eq!(verdict.status(), status, "{verdict:?}");
            assert_eq!(status.word(), word);
        }
    }

    #[test]
    fn each_verdict_says_whether_a_run_may_pass_explicitly() {
        // Requirement: decision 0263's exit statuses and REQ-BOOT-211 -- a
        // claim not judged is never a pass. Technique: decision table over
        // every verdict. Oracle: the table.
        let table = [
            (Verdict::Held, true),
            (Verdict::Failed, false),
            (Verdict::Unmet, true),
            (Verdict::NotAsked, true),
            (Verdict::NotBuilt, true),
            (Verdict::HeldWhileBroken, false),
            (Verdict::NotBreakable, true),
            (Verdict::Invalid, false),
            (Verdict::Recorded, true),
            (Verdict::Unjudged, false),
            (Verdict::Undecided, false),
        ];
        assert_eq!(table.len(), Verdict::ALL.len());
        for (verdict, passes) in table {
            assert_eq!(verdict.passes(), passes, "{verdict:?}");
        }
        // What every format calls failed lets no run pass.
        for verdict in Verdict::ALL {
            if verdict.status() == Status::Failed {
                assert!(!verdict.passes(), "{verdict:?}");
            }
        }
    }
}
