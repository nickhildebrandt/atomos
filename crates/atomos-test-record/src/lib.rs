// SPDX-License-Identifier: Apache-2.0

//! The one record of a claim's verdict, for every runner (decisions 0263
//! and 0277 §6, archreview-r19 R19-10): `atomos test`, the hardware
//! harness and the CI's driver say what a claim came to in these types,
//! and every form it is written in is written here from them.
//!
//! ## Why it is a crate of its own
//!
//! The record was built twice: the hardware harness wrote a claim's
//! verdict, its requirements, its numbers in named units and its evidence
//! as one JSON line, which the CI's driver read by a copy of its own,
//! while `atomos test` built a second record of a run, with CTRF, JUnit,
//! TAP and a stream, inside the `atomos` binary, out of every other
//! runner's reach. It is a leaf -- it depends on nothing of this project
//! but atomos's namespace, and knows nothing of who reports into it: the
//! test daemons' answer words are mapped onto its verdicts on the answer
//! line's side (`atomos_test_world::answer::Verdict::recorded`) -- so that
//! the harness, which a machine under test runs, the driver, which links
//! nothing of the product and no library of the machine, and the command
//! line may all link it.
//!
//! ## The record
//!
//! A [`Conclusion`] is what one claim came to, whoever asked it: its id,
//! the requirements it verifies, its [`Verdict`], the numbers it measured
//! ([`Measure`]) and the evidence behind the verdict as sentences. The
//! hardware harness says one alone, as a JSON line ([`Conclusion::line`]).
//! A run of `atomos test` keeps a [`Record`]: an [`Entry`] for each claim
//! in each phase it was asked in -- a conclusion, and where and how it was
//! asked of a machine under test -- and what stopped a machine's test
//! before it answered ([`Fault`]).
//!
//! ```
//! use atomos_test_record::{Conclusion, Measure, Status, Unit, Verdict, exit_status};
//!
//! let mut resumed = Conclusion::new("suspend:resumes", Verdict::Held, "");
//! resumed.measures.push(Measure::new("resume-p95", 812, Unit::Milliseconds));
//! let line = resumed.line();
//! assert_eq!(Conclusion::read(&line)?, resumed);
//! assert_eq!(resumed.verdict.status(), Status::Passed);
//! assert_eq!(exit_status(&[resumed.verdict, Verdict::Failed]), 1);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! ## The one vocabulary
//!
//! Every runner's words for how a claim came out are the [`Verdict`]'s,
//! each one sense, and each format's own words are mapped from it once
//! ([`Verdict::status`]) -- JUnit and TAP have no word for CTRF's
//! `other`, and say it as skipped:
//!
//! | Verdict | Test daemon's answer | CTRF | JUnit | TAP |
//! | --- | --- | --- | --- | --- |
//! | `held` | `ok` | passed | a case | `ok` |
//! | `failed` | `failed` | failed | `failure` | `not ok` |
//! | `unmet` | -- | skipped | `skipped` | `ok # SKIP` |
//! | `not_asked` | `skipped` | skipped | `skipped` | `ok # SKIP` |
//! | `not_built` | `unbuilt` | skipped | `skipped` | `ok # SKIP` |
//! | `held_while_broken` | -- | failed | `failure` | `not ok` |
//! | `not_breakable` | -- | other | `skipped` | `ok # SKIP` |
//! | `invalid` | -- | other | `skipped` | `ok # SKIP` |
//! | `recorded` | -- | other | `skipped` | `ok # SKIP` |
//!
//! A daemon's `elsewhere` is no verdict: whoever asks the claim answers it
//! (`atomos_test_world::answer::Verdict::recorded`). Why a red is red -- broken, flaky, quarantined,
//! not repeatable, or a program that named no test -- is a [`Class`], read
//! by the CI's judging from the evidence of its runs.
//!
//! ## The forms it is written in
//!
//! [`ctrf`] -- the Common Test Report Format 0.4 -- [`junit`]'s XML,
//! [`tap`] 14 and [`stream`], CTRF Stream's events as they happen, each
//! written whole from a [`Record`]; and the harness's line, from a
//! [`Conclusion`]. Each is held to its specification's oracle in its
//! tests, and a property reads every form back to what the record says.
//!
//! ## The QEMU part
//!
//! A QEMU test of the workspace keeps its evidence whether it passed or
//! failed (roadmap M0.268): what its time went to and what its machines
//! said, in a directory of its own. [`qemu`] is that record's type -- its
//! layout, the names it is found by and what its time is spent on --
//! which atomos-testkit's harness writes and the CI's driver reads.

#![forbid(unsafe_code)]

mod conclusion;
pub mod ctrf;
pub mod junit;
pub mod qemu;
pub mod stream;
pub mod tap;
mod verdict;

use std::path::PathBuf;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

pub use conclusion::{Conclusion, Measure, Unit, exit_status};
pub use verdict::{Class, Status, Verdict};

/// When in a run a claim was asked.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Phase {
    /// The first round, once the machine came up: `first`.
    First,
    /// Asked again after a disturbance, by its `--leave-out` word:
    /// `after:<disturbance>` -- any word, so that a runner that reads a
    /// record makes the phase it says.
    After(String),
    /// Broken, asked, mended and asked again (Q-239): `breaking`.
    Breaking,
}

impl Phase {
    /// Its word, as the record writes it.
    #[must_use]
    pub fn word(&self) -> String {
        match self {
            Self::First => "first".to_owned(),
            Self::After(disturbance) => format!("after:{disturbance}"),
            Self::Breaking => "breaking".to_owned(),
        }
    }

    /// The phase `word` says, as [`Self::word`] writes it; none for a word
    /// that is no phase's.
    #[must_use]
    pub fn of_word(word: &str) -> Option<Self> {
        match word {
            "first" => Some(Self::First),
            "breaking" => Some(Self::Breaking),
            word => word
                .strip_prefix("after:")
                .filter(|disturbance| !disturbance.is_empty())
                .map(|disturbance| Self::After(disturbance.to_owned())),
        }
    }
}

impl Serialize for Phase {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.word())
    }
}

impl<'de> Deserialize<'de> for Phase {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let word = String::deserialize(deserializer)?;
        Self::of_word(&word).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "{word:?} is no phase: first, breaking or after:<disturbance>"
            ))
        })
    }
}

/// Whose a claim is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Whose {
    /// One of the project's own tests (`tests:`, Q-186).
    Project,
    /// One atomos derived from the configuration.
    Atomos,
}

/// Who answered a claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Asker {
    /// The test daemon inside the machine.
    Machine,
    /// The prober, from a network.
    Prober,
    /// The run itself: what crossed the wires, what the build wrote.
    Run,
}

/// Where a claim was declared.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Place {
    /// The file, where the run knows it: the machine's own, or the
    /// project's for what a machine takes from there.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// The field path, as the person wrote it.
    pub field: String,
    /// The line, counted from one; none for a default nobody wrote.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
    /// The column, counted from one in characters, where it is known --
    /// always for the project's own tests.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column: Option<u64>,
}

/// A file kept of a claim's answer, attached to its entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attachment {
    /// What it is.
    pub what: Kept,
    /// Where it is kept.
    pub path: PathBuf,
}

/// What a file kept of a claim's answer is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kept {
    /// What a machine's test daemon said on its own line, a record each
    /// (docs/boot/testd.md, "Said on its line"): the answers as they were
    /// read.
    DaemonLog,
    /// A machine's serial console: the kernel's lines and the journal's,
    /// the daemon's among them as the journal forwards them.
    SerialLog,
    /// Every frame of a card of the machine's, as pcap.
    Capture,
    /// What a provider the run stood in front of saw: why a session did
    /// not come up is the provider's to say.
    ProviderLog,
}

impl Kept {
    /// Every kind of file kept.
    pub const ALL: [Self; 4] = [
        Self::DaemonLog,
        Self::SerialLog,
        Self::Capture,
        Self::ProviderLog,
    ];

    /// Its media type, as an attachment names it.
    #[must_use]
    pub const fn media_type(self) -> &'static str {
        match self {
            Self::DaemonLog | Self::SerialLog | Self::ProviderLog => "text/plain",
            Self::Capture => "application/vnd.tcpdump.pcap",
        }
    }
}

/// One claim in one phase of a run of `atomos test`: what it concluded,
/// and where and how it was asked of a machine under test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// What it concluded: its id, the requirements it verifies, its
    /// verdict, its measures and why.
    #[serde(flatten)]
    pub conclusion: Conclusion,
    /// The machine it is about.
    pub machine: String,
    /// Whose it is.
    pub whose: Whose,
    /// The kind of check, as the claims file says it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Where it was declared.
    pub place: Place,
    /// When in the run it was asked.
    pub phase: Phase,
    /// The value the claim expects, where its kind has one. Untrusted: it is
    /// the configuration's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,
    /// The value found, where its kind has one. Untrusted: it is what the
    /// machine under test said.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub found: Option<String>,
    /// Who answered it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asked_by: Option<Asker>,
    /// The network the prober asked it from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// How long asking it took, in milliseconds, where it was measured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    /// The files kept of its answer: for an entry that failed, whose run
    /// is kept.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<Attachment>,
    /// The command that runs the machine's test again.
    pub rerun: String,
}

impl Entry {
    /// The entry come out as `verdict` for `reason` -- none where it is
    /// empty -- its claim and the rest as they were.
    #[must_use]
    pub fn concluded(mut self, verdict: Verdict, reason: &str) -> Self {
        self.conclusion = Conclusion {
            requirements: self.conclusion.requirements,
            measures: self.conclusion.measures,
            ..Conclusion::new(&self.conclusion.claim, verdict, reason)
        };
        self
    }

    /// Its verdict.
    #[must_use]
    pub const fn verdict(&self) -> Verdict {
        self.conclusion.verdict
    }

    /// Its id across runs and machines: `<machine>/<claim id>` in the first
    /// round, and `@<phase>` after it in any other.
    #[must_use]
    pub fn test_id(&self) -> String {
        match &self.phase {
            Phase::First => format!("{}/{}", self.machine, self.conclusion.claim),
            phase => format!(
                "{}/{}@{}",
                self.machine,
                self.conclusion.claim,
                phase.word()
            ),
        }
    }

    /// Its family: the part of its claim's id before the colon.
    #[must_use]
    pub fn family(&self) -> &str {
        let claim = &self.conclusion.claim;
        claim
            .split_once(':')
            .map_or(claim.as_str(), |(family, _)| family)
    }

    /// Its name as a report shows it: the claim's id, and the phase where it
    /// is not the first round.
    #[must_use]
    pub fn name(&self) -> String {
        match &self.phase {
            Phase::First => self.conclusion.claim.clone(),
            phase => format!("{} ({})", self.conclusion.claim, phase.word()),
        }
    }
}

/// Something that stopped a machine's test before it answered -- a machine
/// that did not start, a build that failed -- rather than a claim's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fault {
    /// The machine.
    pub machine: String,
    /// What stopped it.
    pub message: String,
}

/// The program that made a record, as CTRF's `tool` names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tool {
    /// Its name: `atomos test`.
    pub name: String,
    /// Its version, as it states it.
    pub version: String,
}

/// The record of one run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// The run's id, which every report of it carries.
    pub run: String,
    /// The program that made it.
    pub tool: Tool,
    /// When it began, in milliseconds since the Unix epoch.
    pub started_ms: u64,
    /// When it was last written, in milliseconds since the Unix epoch.
    pub stopped_ms: u64,
    /// Every claim in every phase, in the order they were recorded.
    pub entries: Vec<Entry>,
    /// What stopped a machine's test before it answered.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub faults: Vec<Fault>,
}

impl Record {
    /// A record of `tool`'s begun at `started`, with nothing in it, called
    /// `run`.
    #[must_use]
    pub fn begun(run: &str, tool: Tool, started: u64) -> Self {
        Self {
            run: run.to_owned(),
            tool,
            started_ms: started,
            stopped_ms: started,
            entries: Vec::new(),
            faults: Vec::new(),
        }
    }
}

/// Milliseconds since the Unix epoch at `moment`; 0 before it.
#[must_use]
pub fn milliseconds(moment: SystemTime) -> u64 {
    moment
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

/// `seconds` after the epoch in UTC, as RFC 3339 writes it:
/// `2026-12-22T05:48:06Z`.
#[must_use]
pub fn utc(seconds: u64) -> String {
    let days = seconds / 86_400;
    let rest = seconds % 86_400;
    // Days to a civil date in the proleptic Gregorian calendar (Howard
    // Hinnant's `civil_from_days`), for days from the epoch on.
    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let day_of_era = shifted % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

#[cfg(test)]
pub(crate) mod tests;
