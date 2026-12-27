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
    /// run, the breaker is wrong: the claim could not be broken, or did not
    /// hold again once mended.
    Failed,
    /// What the claim needs is not there -- a machine on mains power for a
    /// battery's drain, no network configured for a Wi-Fi association -- so
    /// it was not asked: the machine's state, neither a pass nor a failure.
    Unmet,
    /// It was to be asked and nobody asked it -- left out, no daemon
    /// answered, a person's suite skipped it -- and why: a gap of the run,
    /// never a pass.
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
    /// be made again, whose evidence `cargo xtask hardware` combines with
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

    /// Its word as a sentence says it: `not asked`.
    #[must_use]
    pub fn said(self) -> String {
        self.word().replace('_', " ")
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
/// evidence of its runs -- never from a person's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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
    /// It could not be run again: no libtest name, no start recorded, or
    /// beyond the judging's bound of runs.
    Unrepeated,
    /// A program failed and named no test that failed in it.
    Unnamed,
    /// It is broken or flaky, and the base's own build fails it of the same
    /// cause: the base's red, said and counted, the job failed all the same.
    Foreign,
}

impl Class {
    /// Every class.
    pub const ALL: [Self; 6] = [
        Self::Broken,
        Self::Flaky,
        Self::Quarantined,
        Self::Unrepeated,
        Self::Unnamed,
        Self::Foreign,
    ];

    /// Its word, as the record writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Broken => "broken",
            Self::Flaky => "flaky",
            Self::Quarantined => "quarantined",
            Self::Unrepeated => "unrepeated",
            Self::Unnamed => "unnamed",
            Self::Foreign => "foreign",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Class, Status, Verdict};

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
            assert_eq!(verdict.said(), verdict.word().replace('_', " "));
        }
        for class in Class::ALL {
            let written = atomos_json::to_string(&class).expect("a word");
            assert_eq!(written, format!("\"{}\"", class.word()));
            assert_eq!(
                atomos_json::from_str::<Class>(&written).expect("read"),
                class
            );
        }
        let words: std::collections::BTreeSet<&str> =
            Verdict::ALL.iter().map(|verdict| verdict.word()).collect();
        assert_eq!(words.len(), Verdict::ALL.len(), "one word, one verdict");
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
