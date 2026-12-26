// SPDX-License-Identifier: Apache-2.0

//! The record of a test run (decision 0277 §6): one entry for each claim in
//! each phase it was asked in, built as the answers arrive, and every report
//! written from it -- CTRF, JUnit, TAP and CTRF Stream's events
//! ([`Recording`]) -- and beside it what the run saw of each machine's
//! surface, the coverage record (decision 0277 §9).
//!
//! An entry says what a person or an agent needs to act on a claim without
//! reading a console: its stable id, the machine, whose it is -- the
//! project's own `tests:` or atomos's derivation -- the kind of check, the
//! place it was declared (file, field, line and column), the phase, the
//! outcome from a closed set ([`Outcome`]), why, the values expected and
//! found where the kind has them, who asked it and from which network, how
//! long asking took, the evidence kept, and the command that runs the
//! machine's test again.
//!
//! The record's type is built to be the `result` of `atomos test` under the
//! global `--json` (roadmap M3.19), which the command-line standard's order
//! puts after its enforcement and its exit codes (Q-501): serialisable,
//! with closed enums whose words are its schema's.

mod ctrf;
mod junit;
mod stream;
mod tap;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use anyhow::{Context as _, Error, bail};
use atomos_config::coverage::record::{self as surface, Connection};
use atomos_syscall_process::replacement::{Attributes, Existing, replace};
use atomos_test_world::answer::{Answer as Line, Speaker, Verdict};
use serde::Serialize;

use super::report::{self, Answer, Broken, BrokenClaim, Claim};
use crate::command_line::arguments::{Report, ReportFormat};

/// How a claim came out in a phase: a closed set, each mapped to every
/// report format's own words explicitly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Outcome {
    /// The machine does what the claim says -- in the breaking phase, the
    /// claim failed while broken and held again once mended, as it should.
    Held,
    /// It does not -- in the breaking phase, the breaker is wrong: the claim
    /// could not be broken, or did not hold again once mended.
    Failed,
    /// Nobody asked it -- left out, or no daemon answered -- and why: never
    /// a pass.
    NotAsked,
    /// It is about what is not built yet, and does not hold.
    NotBuilt,
    /// It held while it was broken, which proves nothing (Q-230).
    HeldWhileBroken,
    /// Nothing breaks it, and why.
    NotBreakable,
}

impl Outcome {
    /// Every outcome.
    #[cfg(test)]
    pub(crate) const ALL: [Self; 6] = [
        Self::Held,
        Self::Failed,
        Self::NotAsked,
        Self::NotBuilt,
        Self::HeldWhileBroken,
        Self::NotBreakable,
    ];

    /// Its word, as the record's schema names it.
    pub(crate) const fn word(self) -> &'static str {
        match self {
            Self::Held => "held",
            Self::Failed => "failed",
            Self::NotAsked => "not_asked",
            Self::NotBuilt => "not_built",
            Self::HeldWhileBroken => "held_while_broken",
            Self::NotBreakable => "not_breakable",
        }
    }

    /// CTRF's status for it (decision 0277 §6): `held` passed; `failed` and
    /// `held_while_broken` failed; `not_asked` and `not_built` skipped, with
    /// the reason; `not_breakable` other.
    pub(crate) const fn status(self) -> &'static str {
        match self {
            Self::Held => "passed",
            Self::Failed | Self::HeldWhileBroken => "failed",
            Self::NotAsked | Self::NotBuilt => "skipped",
            Self::NotBreakable => "other",
        }
    }
}

/// When in a run a claim was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Phase {
    /// The first round, once the machine came up: `first`.
    First,
    /// Asked again after a disturbance, by its `--leave-out` word:
    /// `after:<disturbance>`.
    After(&'static str),
    /// Broken, asked, mended and asked again (Q-239): `breaking`.
    Breaking,
}

impl Phase {
    /// Its word, as the record's schema names it.
    pub(crate) fn word(self) -> String {
        match self {
            Self::First => "first".to_owned(),
            Self::After(disturbance) => format!("after:{disturbance}"),
            Self::Breaking => "breaking".to_owned(),
        }
    }
}

impl Serialize for Phase {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.word())
    }
}

/// Whose a claim is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Whose {
    /// One of the project's own tests (`tests:`, Q-186).
    Project,
    /// One atomos derived from the configuration.
    Atomos,
}

/// Who answered a claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Asker {
    /// The test daemon inside the machine.
    Machine,
    /// The prober, from a network.
    Prober,
    /// The run itself: what crossed the wires, what the build wrote.
    Run,
}

/// Where a claim was declared.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Place {
    /// The file, where the run knows it: the machine's own, or the
    /// project's for what a machine takes from there.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) file: Option<String>,
    /// The field path, as the person wrote it.
    pub(crate) field: String,
    /// The line, counted from one; none for a default nobody wrote.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) line: Option<u64>,
    /// The column, counted from one in characters, where it is known --
    /// always for the project's own tests.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) column: Option<u64>,
}

/// A file kept as evidence of a claim's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Evidence {
    /// What it is.
    pub(crate) what: Kept,
    /// Where it is kept.
    pub(crate) path: PathBuf,
}

/// What a file kept as evidence is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Kept {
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
    /// Its media type, as an attachment names it.
    pub(crate) const fn media_type(self) -> &'static str {
        match self {
            Self::DaemonLog | Self::SerialLog | Self::ProviderLog => "text/plain",
            Self::Capture => "application/vnd.tcpdump.pcap",
        }
    }
}

/// One claim in one phase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Entry {
    /// The claim's id, stable from one run to the next: `tests:<name>`, or
    /// a derived claim's.
    pub(crate) id: String,
    /// The machine it is about.
    pub(crate) machine: String,
    /// Whose it is.
    pub(crate) whose: Whose,
    /// The kind of check, as the claims file says it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) kind: Option<String>,
    /// Where it was declared.
    pub(crate) place: Place,
    /// When in the run it was asked.
    pub(crate) phase: Phase,
    /// How it came out.
    pub(crate) outcome: Outcome,
    /// Why, or what was measured; empty where nothing is said.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(crate) reason: String,
    /// The value the claim expects, where its kind has one. Untrusted: it is
    /// the configuration's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) expected: Option<String>,
    /// The value found, where its kind has one. Untrusted: it is what the
    /// machine under test said.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) found: Option<String>,
    /// Who answered it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) asked_by: Option<Asker>,
    /// The network the prober asked it from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) from: Option<String>,
    /// How long asking it took, in milliseconds, where it was measured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) duration_ms: Option<u64>,
    /// The files kept as evidence: for an entry that failed, whose run is
    /// kept.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) evidence: Vec<Evidence>,
    /// The command that runs the machine's test again.
    pub(crate) rerun: String,
    /// The requirements it verifies, by their ids, where it names any.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) verifies: Vec<String>,
}

impl Entry {
    /// Its id across runs and machines: `<machine>/<claim id>` in the first
    /// round, and `@<phase>` after it in any other.
    pub(crate) fn test_id(&self) -> String {
        match self.phase {
            Phase::First => format!("{}/{}", self.machine, self.id),
            phase => format!("{}/{}@{}", self.machine, self.id, phase.word()),
        }
    }

    /// Its family: the part of its id before the colon.
    pub(crate) fn family(&self) -> &str {
        self.id
            .split_once(':')
            .map_or(self.id.as_str(), |(family, _)| family)
    }

    /// Its name as a report shows it: the claim's id, and the phase where it
    /// is not the first round.
    pub(crate) fn name(&self) -> String {
        match self.phase {
            Phase::First => self.id.clone(),
            phase => format!("{} ({})", self.id, phase.word()),
        }
    }
}

/// Something that stopped a machine's test before it answered -- a machine
/// that did not start, a build that failed -- rather than a claim's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Fault {
    /// The machine.
    pub(crate) machine: String,
    /// What stopped it.
    pub(crate) message: String,
}

/// The record of one run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Record {
    /// The run's id, which every report of it carries.
    pub(crate) run: String,
    /// When it began, in milliseconds since the Unix epoch.
    pub(crate) started_ms: u64,
    /// When it was last written, in milliseconds since the Unix epoch.
    pub(crate) stopped_ms: u64,
    /// Every claim in every phase, in the order they were recorded.
    pub(crate) entries: Vec<Entry>,
    /// What stopped a machine's test before it answered.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) faults: Vec<Fault>,
}

impl Record {
    /// A record begun at `started`, with nothing in it, called `run`.
    pub(crate) fn begun(run: &str, started: u64) -> Self {
        Self {
            run: run.to_owned(),
            started_ms: started,
            stopped_ms: started,
            entries: Vec::new(),
            faults: Vec::new(),
        }
    }
}

/// Milliseconds since the Unix epoch at `moment`.
pub(crate) fn milliseconds(moment: SystemTime) -> u64 {
    moment
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

/// The machine a part of the record is about, and where its run is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Subject {
    /// Its name: a machine of a project's, or the file it was tested as.
    pub(crate) name: String,
    /// The file it is described in, where the run built it from one.
    pub(crate) file: Option<PathBuf>,
    /// The project's file, where it is a machine of a project.
    pub(crate) project: Option<PathBuf>,
    /// The run's directory, where what both machines said is kept.
    pub(crate) run: PathBuf,
    /// The command that runs its test again.
    pub(crate) rerun: String,
}

impl Subject {
    /// The machine `name`, tested from `tested` -- its configuration, or an
    /// image -- in `run`; `project` the project's file where it is a machine
    /// of one, and `file` its own file where it was built from one.
    pub(crate) fn new(
        name: &str,
        (tested, file, project): (&Path, Option<&Path>, Option<&Path>),
        run: &Path,
    ) -> Self {
        let rerun = format!(
            "atomos test {}",
            atomos_config::expectations::quoted(&tested.display().to_string())
        );
        Self {
            name: name.to_owned(),
            file: file.map(Path::to_path_buf),
            project: project.map(Path::to_path_buf),
            // Absolute, as the reports name its files: resolved against
            // nothing a reader's own directory may be.
            run: std::path::absolute(run).unwrap_or_else(|_| run.to_path_buf()),
            rerun,
        }
    }

    /// The place an origin of the claims file says (`docs/boot/testd.md`):
    /// `<field>:<line>`, `<field>:<line>:<column>` or `<field>:-`, the
    /// project file's name before it where the line is that file's.
    pub(crate) fn place(&self, origin: &str) -> Place {
        let project = format!("{}: ", atomos_config::project::FILE);
        let (in_project, origin) = match origin.strip_prefix(&project) {
            Some(rest) => (true, rest),
            None => (false, origin),
        };
        let file = if in_project {
            self.project.as_ref()
        } else {
            self.file.as_ref()
        }
        .map(|file| file.display().to_string());
        let number = |text: &str| -> Option<u64> {
            (!text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
                .then(|| text.parse().ok())
                .flatten()
        };
        let (field, line, column) = match origin.rsplit_once(':') {
            Some((field, "-")) => (field, None, None),
            Some((before, last)) if number(last).is_some() => match before.rsplit_once(':') {
                Some((field, line)) if number(line).is_some() => {
                    (field, number(line), number(last))
                }
                _ => (before, number(last), None),
            },
            _ => (origin, None, None),
        };
        Place {
            file,
            field: field.to_owned(),
            line,
            column,
        }
    }

    /// The files kept of `asker`'s answers in `phase` that are there now:
    /// the daemon's line and the machine's console where a daemon answered,
    /// and every card's frames and every provider's log where the answer is
    /// about what crossed the wires -- the prober's or the run's. None where
    /// nobody answered.
    fn evidence(&self, phase: Phase, asker: Option<Asker>) -> Vec<Evidence> {
        let at = match phase {
            Phase::Breaking => self.run.join("broken"),
            Phase::First | Phase::After(_) => self.run.clone(),
        };
        // The breaking run's both: the prober breaks what it asks while it
        // asks, and the machine says how each came out.
        let machines: &[&str] = match (phase, asker) {
            (Phase::Breaking, _) => &["image", "prober"],
            (_, Some(Asker::Machine)) => &["image"],
            (_, Some(Asker::Prober)) => &["prober"],
            (_, Some(Asker::Run) | None) => &[],
        };
        let mut kept: Vec<Evidence> = machines
            .iter()
            .flat_map(|machine| {
                [
                    (Kept::DaemonLog, format!("{machine}.testd.log")),
                    (Kept::SerialLog, format!("{machine}.serial.log")),
                ]
            })
            .map(|(what, file)| Evidence {
                what,
                path: at.join(file),
            })
            .filter(|kept| kept.path.is_file())
            .collect();
        // Each card's and each provider's, from the first, up to the first
        // a run kept none of.
        if matches!(asker, Some(Asker::Prober | Asker::Run)) {
            for (what, file, extension) in [
                (Kept::Capture, "card", "pcap"),
                (Kept::ProviderLog, "provider", "log"),
            ] {
                let paths = (0_usize..)
                    .map(|index| at.join(format!("{file}{index}.{extension}")))
                    .take_while(|path| path.is_file());
                kept.extend(paths.map(|path| Evidence { what, path }));
            }
        }
        kept
    }

    /// The entry of the claim `id` from `origin`, of `kind`, in `phase`.
    fn entry(&self, (id, origin, kind): (&str, &str, Option<&str>), phase: Phase) -> Entry {
        Entry {
            id: id.to_owned(),
            machine: self.name.clone(),
            whose: if report::operators(id) {
                Whose::Project
            } else {
                Whose::Atomos
            },
            kind: kind.map(str::to_owned),
            place: self.place(origin),
            phase,
            outcome: Outcome::NotAsked,
            reason: String::new(),
            expected: None,
            found: None,
            asked_by: None,
            from: None,
            duration_ms: None,
            evidence: Vec::new(),
            rerun: self.rerun.clone(),
            verifies: Vec::new(),
        }
    }

    /// `entry` as `line` answered it: who said it, from where, the values
    /// and how long it took.
    fn said(entry: Entry, line: &Line) -> Entry {
        Entry {
            asked_by: Some(match line.speaker {
                Speaker::Machine => Asker::Machine,
                Speaker::Prober => Asker::Prober,
            }),
            from: line.from.clone(),
            duration_ms: line.took,
            expected: line.expected.clone(),
            found: line.found.clone(),
            ..entry
        }
    }

    /// The evidence of `entry`, where it failed -- a run is kept only then,
    /// and a file of one taken away would be named for nothing.
    fn evidenced(&self, entry: Entry) -> Entry {
        if entry.outcome.status() != "failed" {
            return entry;
        }
        Entry {
            evidence: self.evidence(entry.phase, entry.asked_by),
            ..entry
        }
    }

    /// The first round's entries: each claim the image carries, as the run
    /// answered it.
    pub(crate) fn first(&self, claims: &[Claim]) -> Vec<Entry> {
        claims
            .iter()
            .map(|claim| {
                let entry = self.entry(
                    (&claim.id, &claim.origin, claim.kind.as_deref()),
                    Phase::First,
                );
                let (outcome, reason) = match &claim.answer {
                    Answer::Held => (Outcome::Held, String::new()),
                    Answer::Failed(why) => (Outcome::Failed, why.clone()),
                    Answer::Unasked(why) => (Outcome::NotAsked, why.clone()),
                    Answer::Unbuilt(why) => (Outcome::NotBuilt, why.clone()),
                };
                let entry = Entry {
                    outcome,
                    reason,
                    ..entry
                };
                let entry = match (&claim.said, &claim.answer) {
                    (Some(line), _) => Self::said(entry, line),
                    // What the run answered itself.
                    (None, Answer::Held | Answer::Failed(_)) => Entry {
                        asked_by: Some(Asker::Run),
                        ..entry
                    },
                    (None, _) => entry,
                };
                self.evidenced(entry)
            })
            .collect()
    }

    /// The entries of the round after the disturbance `word`, which
    /// `disturbed` says of: each claim that held in the first round
    /// (`first`), held again or not -- why and its values from the round's
    /// own lines, `said`. A disturbance asked while it held, a degraded
    /// link's, says two rounds: where a claim failed in either, its
    /// failure is what the phase says of it.
    pub(crate) fn after(
        &self,
        word: &'static str,
        first: &[Entry],
        (lost, said): (&BTreeSet<String>, &str),
    ) -> Vec<Entry> {
        let mut lines: BTreeMap<String, Line> = BTreeMap::new();
        for line in said
            .lines()
            .filter_map(Line::read)
            .filter(|line| line.verdict != Verdict::Elsewhere)
        {
            let failed_before = lines
                .get(&line.id)
                .is_some_and(|known| known.verdict != Verdict::Ok);
            if !failed_before {
                lines.insert(line.id.clone(), line);
            }
        }
        first
            .iter()
            .filter(|entry| {
                entry.outcome == Outcome::Held
                    && matches!(entry.asked_by, Some(Asker::Machine | Asker::Prober))
            })
            .map(|held| {
                let again = Entry {
                    phase: Phase::After(word),
                    evidence: Vec::new(),
                    reason: String::new(),
                    ..held.clone()
                };
                let again = match lines.get(&held.id) {
                    Some(line) => Self::said(again, line),
                    None => again,
                };
                let again = if lost.contains(&held.id) {
                    let reason = match lines.get(&held.id) {
                        Some(line) if line.verdict != Verdict::Ok && !line.reason.is_empty() => {
                            line.reason.clone()
                        }
                        _ => "it did not hold again".to_owned(),
                    };
                    Entry {
                        outcome: Outcome::Failed,
                        reason,
                        ..again
                    }
                } else {
                    Entry {
                        outcome: Outcome::Held,
                        expected: None,
                        found: None,
                        ..again
                    }
                };
                self.evidenced(again)
            })
            .collect()
    }

    /// The breaking run's entries (Q-239): each claim it broke, as it came
    /// out -- the kinds by the claims file, `claims` -- and each it left
    /// unbroken, `unbroken`, as not asked and why.
    pub(crate) fn broken(
        &self,
        broken: &[BrokenClaim],
        unbroken: &BTreeMap<String, String>,
        claims: &str,
    ) -> Vec<Entry> {
        let kinds = kinds(claims);
        let kind = |id: &str| kinds.get(id).map(String::as_str);
        let origins: BTreeMap<&str, &str> = claims
            .lines()
            .filter_map(|line| {
                let mut fields = line.split('\t');
                Some((fields.next()?, fields.nth(1)?))
            })
            .collect();
        let mut entries: Vec<Entry> = broken
            .iter()
            .filter(|claim| !unbroken.contains_key(&claim.id))
            .map(|claim| self.came((&claim.id, &claim.origin, kind(&claim.id)), &claim.broken))
            .collect();
        entries.extend(unbroken.iter().map(|(id, why)| {
            let origin = origins.get(id.as_str()).copied().unwrap_or("-");
            Entry {
                reason: why.clone(),
                ..self.entry((id, origin, kind(id)), Phase::Breaking)
            }
        }));
        entries
    }

    /// The breaking run's entry of one claim, as it came out.
    fn came(&self, claim: (&str, &str, Option<&str>), came: &Broken) -> Entry {
        let (outcome, reason) = match came {
            Broken::Failed(why) => (Outcome::Held, why.clone()),
            Broken::Held(why) => (Outcome::HeldWhileBroken, why.clone()),
            Broken::Unmended(why) => (Outcome::Failed, why.clone()),
            Broken::None(why) => (Outcome::NotBreakable, why.clone()),
        };
        // The breaking run is the machine's own daemon's.
        self.evidenced(Entry {
            outcome,
            reason,
            asked_by: Some(Asker::Machine),
            ..self.entry(claim, Phase::Breaking)
        })
    }

    /// The entry a line of a daemon's makes as it arrives, in `phase`, where
    /// it is an answer or a breaking run's line: of the claims file's kinds,
    /// `kinds`. None for any other line, and for one saying a claim is asked
    /// elsewhere, which whoever asks it answers.
    pub(crate) fn heard(
        &self,
        phase: Phase,
        line: &str,
        kinds: &BTreeMap<String, String>,
    ) -> Option<Entry> {
        // A case of a person's suite is of its suite's kind.
        let kind = |id: &str| {
            kinds
                .get(id)
                .or_else(|| {
                    atomos_test_world::answer::suite_of(id).and_then(|suite| kinds.get(suite))
                })
                .map(String::as_str)
        };
        if phase == Phase::Breaking {
            let claim = report::broken(line)?;
            return Some(self.came((&claim.id, &claim.origin, kind(&claim.id)), &claim.broken));
        }
        let said = Line::read(line)?;
        let (outcome, reason) = match said.verdict {
            Verdict::Ok => (Outcome::Held, said.reason.clone()),
            Verdict::Failed => (Outcome::Failed, said.reason.clone()),
            Verdict::Unbuilt => (Outcome::NotBuilt, said.reason.clone()),
            Verdict::Skipped => (Outcome::NotAsked, report::unasked(&said)),
            Verdict::Elsewhere => return None,
        };
        let entry = Entry {
            outcome,
            reason,
            ..self.entry((&said.id, &said.origin, kind(&said.id)), phase)
        };
        Some(self.evidenced(Self::said(entry, &said)))
    }
}

/// The kind of each claim of a claims file, by its id -- the claim's inside
/// one about what is not built.
pub(crate) fn kinds(claims: &str) -> BTreeMap<String, String> {
    claims
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            let kind = match fields.get(3..)? {
                ["unbuilt", _, inner, ..] => inner,
                [kind, ..] => kind,
                [] => return None,
            };
            Some(((*fields.first()?).to_owned(), (*kind).to_owned()))
        })
        .collect()
}

/// The record of a run as it is made, and the reports asked for, each
/// written from it: the events as they happen, the others whole each time
/// the record grows -- so that a run stopped midway leaves every report as
/// it was when it stopped, and a project's run one record of all its
/// machines.
pub(crate) struct Recording {
    reports: Vec<Report>,
    record: RefCell<Record>,
    /// What the run saw of each machine's surface: the ports that took a
    /// connection while a test of the project's was asked, by the test.
    surface: RefCell<surface::Record>,
    /// What a coverage run recorded of the code of every service it
    /// measured, the project's own files joined over every machine
    /// (decision 0277 §9): what the LCOV and Cobertura reports say.
    code: RefCell<atomos_code_coverage::Coverage>,
    streams: RefCell<Vec<stream::Stream>>,
    /// What the streams said of a claim as it was heard, not yet taken into
    /// the record, by its test's id: the entry its last attempt said, and
    /// that attempt's number.
    pending: RefCell<BTreeMap<String, (Entry, u32)>>,
    /// The tests whose execution the streams ended, by their ids: each
    /// once.
    ended: RefCell<BTreeSet<String>>,
    /// Why the stream could not be written as a line was heard, where it
    /// could not.
    unwritten: RefCell<Option<anyhow::Error>>,
}

/// The recordings this process has begun, each run's id its own however
/// close together two are begun.
static BEGUN: AtomicU64 = AtomicU64::new(0);

/// A run's id: the millisecond it began, the process's id, and which of the
/// process's recordings it is -- its own, as CTRF's `runId` and every event
/// of its stream name it.
fn run_id(started: u64, process: u32) -> String {
    // Ordering: Relaxed -- a sequence that makes ids unique; the read-modify-write alone
    // yields distinct values, and no other data is published through it.
    let which = BEGUN.fetch_add(1, Ordering::Relaxed);
    format!("atomos-test-{started}-{process}-{which}")
}

/// The directory entry a report's `file` is: its directory resolved as the
/// kernel resolves it -- `.`, `..` and links -- and its name, so that two
/// spellings of one file are one; where its directory is not there, the
/// path made absolute, which writing it will refuse.
fn entry_of(file: &Path) -> PathBuf {
    let absolute = std::path::absolute(file).unwrap_or_else(|_| file.to_path_buf());
    let resolved = match (absolute.parent(), absolute.file_name()) {
        (Some(directory), Some(name)) => std::fs::canonicalize(directory)
            .ok()
            .map(|directory| directory.join(name)),
        _ => None,
    };
    resolved.unwrap_or(absolute)
}

impl Recording {
    /// A recording for `reports`, the run begun `now`: each event stream's
    /// file opened and its first event written at once.
    ///
    /// # Errors
    ///
    /// Two reports of one file, each of which would write over the other;
    /// a file of an event stream that cannot be made, or written.
    pub(crate) fn new(reports: &[Report], now: SystemTime) -> Result<Self, Error> {
        let mut files = BTreeSet::new();
        if let Some(twice) = reports
            .iter()
            .find(|report| !files.insert(entry_of(&report.file)))
        {
            bail!(
                "two reports are asked for in {}: each would write over the other",
                twice.file.display()
            );
        }
        let started = milliseconds(now);
        let run = run_id(started, std::process::id());
        let streams = reports
            .iter()
            .filter(|report| report.format == ReportFormat::Events)
            .map(|report| stream::Stream::begun(&report.file, &run, now))
            .collect::<Result<Vec<_>, Error>>()?;
        Ok(Self {
            reports: reports.to_vec(),
            record: RefCell::new(Record::begun(&run, started)),
            surface: RefCell::new(surface::Record::default()),
            code: RefCell::new(atomos_code_coverage::Coverage::default()),
            streams: RefCell::new(streams),
            pending: RefCell::new(BTreeMap::new()),
            ended: RefCell::new(BTreeSet::new()),
            unwritten: RefCell::new(None),
        })
    }

    /// `said` by every event stream.
    fn streamed(
        &self,
        said: impl Fn(&mut stream::Stream) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.streams.borrow_mut().iter_mut().try_for_each(said)
    }

    /// A line a daemon said, as it arrives: its entry said by the event
    /// streams at once, an attempt of its claim's -- a further one where an
    /// earlier line said otherwise. Heard while a machine is watched, where
    /// nothing can be said back: an event stream that cannot be written is
    /// kept, and said by the next [`Recording::add`] or
    /// [`Recording::finished`].
    pub(crate) fn heard(&self, entry: Option<Entry>) {
        let Some(entry) = entry else {
            return;
        };
        let id = entry.test_id();
        if self.ended.borrow().contains(&id) {
            return;
        }
        let attempt = match self.pending.borrow().get(&id) {
            Some((said, _)) if *said == entry => return,
            Some((_, attempt)) => attempt + 1,
            None => 1,
        };
        let now = SystemTime::now();
        let written = self.streamed(|stream| stream.attempt(&entry, attempt, now));
        self.pending.borrow_mut().insert(id, (entry, attempt));
        if let Err(error) = written {
            self.unwritten.borrow_mut().get_or_insert(error);
        }
    }

    /// `entry`, the record's last word on its claim, said by the event
    /// streams: an attempt of its own where the last said otherwise or none
    /// was said, and its execution's end -- once.
    fn concluded(&self, entry: &Entry, now: SystemTime) -> Result<(), Error> {
        let id = entry.test_id();
        if !self.ended.borrow_mut().insert(id.clone()) {
            return Ok(());
        }
        let said = self.pending.borrow_mut().remove(&id);
        let (attempt, said_otherwise) = match said {
            Some((said, attempt)) if said == *entry => (attempt, false),
            Some((_, attempt)) => (attempt + 1, true),
            None => (1, true),
        };
        if said_otherwise {
            self.streamed(|stream| stream.attempt(entry, attempt, now))?;
        }
        self.streamed(|stream| stream.ended(entry, attempt, now))
    }

    /// Why the event stream could not be written while a machine was
    /// watched, where it could not.
    fn unwritten(&self) -> Result<(), Error> {
        match self.unwritten.borrow_mut().take() {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// `entries` taken into the record, each concluded by the event
    /// streams, and every other report written again.
    ///
    /// # Errors
    ///
    /// A report that cannot be written.
    pub(crate) fn add(&self, entries: Vec<Entry>) -> Result<(), Error> {
        self.unwritten()?;
        let now = SystemTime::now();
        for entry in &entries {
            self.concluded(entry, now)?;
        }
        {
            let mut record = self.record.borrow_mut();
            record.entries.extend(entries);
            record.stopped_ms = milliseconds(now);
        }
        self.written()
    }

    /// What was heard of `machine`'s claims -- of every machine's, where
    /// none is named -- and not taken into the record since, taken in as
    /// it was last heard: what a test stopped midway answered.
    fn settled(&self, machine: Option<&str>, now: SystemTime) -> Result<(), Error> {
        let heard: Vec<Entry> = self
            .pending
            .borrow()
            .values()
            .filter(|(entry, _)| machine.is_none_or(|machine| entry.machine == machine))
            .map(|(entry, _)| entry.clone())
            .collect();
        for entry in &heard {
            self.concluded(entry, now)?;
        }
        self.record.borrow_mut().entries.extend(heard);
        Ok(())
    }

    /// What stopped `machine`'s test, taken into the record and said by
    /// the event streams, after what was heard of its claims before it.
    ///
    /// # Errors
    ///
    /// A report that cannot be written.
    pub(crate) fn fault(&self, machine: &str, message: &str) -> Result<(), Error> {
        self.unwritten()?;
        let fault = Fault {
            machine: machine.to_owned(),
            message: message.to_owned(),
        };
        let now = SystemTime::now();
        self.settled(Some(machine), now)?;
        self.streamed(|stream| stream.fault(&fault, now))?;
        {
            let mut record = self.record.borrow_mut();
            record.faults.push(fault);
            record.stopped_ms = milliseconds(now);
        }
        self.written()
    }

    /// Whether nothing of the run was recorded yet: no claim heard or
    /// taken in, and no fault.
    pub(crate) fn untouched(&self) -> bool {
        let record = self.record.borrow();
        record.entries.is_empty() && record.faults.is_empty() && self.pending.borrow().is_empty()
    }

    /// Whether `machine` has a claim that failed, in the record or as it
    /// was last heard: what a failed test of it says why by.
    pub(crate) fn failed(&self, machine: &str) -> bool {
        let failed = |entry: &Entry| entry.machine == machine && entry.outcome.status() == "failed";
        self.record.borrow().entries.iter().any(failed)
            || self
                .pending
                .borrow()
                .values()
                .any(|(entry, _)| failed(entry))
    }

    /// The run ended: what was heard and not taken in since taken in, the
    /// event streams closed, and every other report written a last time.
    ///
    /// # Errors
    ///
    /// A report that cannot be written.
    pub(crate) fn finished(&self) -> Result<(), Error> {
        self.unwritten()?;
        let now = SystemTime::now();
        self.settled(None, now)?;
        self.record.borrow_mut().stopped_ms = milliseconds(now);
        let streams = std::mem::take(&mut *self.streams.borrow_mut());
        for mut stream in streams {
            stream.closed(&self.record.borrow(), now)?;
        }
        self.written()
    }

    /// Whether a coverage record is asked for: what the run saw of each
    /// machine's surface, read from its captures only then.
    pub(crate) fn surveys(&self) -> bool {
        self.reports
            .iter()
            .any(|report| report.format == ReportFormat::Coverage)
    }

    /// `connections` a machine's ports took, taken into the coverage record
    /// beside every earlier machine's, and every report written again.
    ///
    /// # Errors
    ///
    /// A report that cannot be written.
    pub(crate) fn connected(&self, connections: Vec<Connection>) -> Result<(), Error> {
        let held = std::mem::take(&mut *self.surface.borrow_mut());
        *self.surface.borrow_mut() = held.joined(connections);
        self.written()
    }

    /// `services` a coverage run measured on a machine, taken into the
    /// coverage record, and `code`, what they ran of the project's files,
    /// joined to every earlier machine's; every report written again.
    ///
    /// # Errors
    ///
    /// A report that cannot be written.
    pub(crate) fn measured(
        &self,
        services: Vec<surface::Measured>,
        code: &atomos_code_coverage::Coverage,
    ) -> Result<(), Error> {
        let held = std::mem::take(&mut *self.surface.borrow_mut());
        *self.surface.borrow_mut() = held.measured(services);
        let joined = self.code.borrow().join(code);
        *self.code.borrow_mut() = joined;
        self.written()
    }

    /// Every report but the event stream, written whole from the record.
    fn written(&self) -> Result<(), Error> {
        let record = self.record.borrow();
        for report in &self.reports {
            let text = match report.format {
                ReportFormat::Ctrf => ctrf::document(&record),
                ReportFormat::Junit => junit::document(&record),
                ReportFormat::Tap => tap::document(&record),
                ReportFormat::Coverage => self.surface.borrow().json(),
                ReportFormat::Lcov => atomos_code_coverage::lcov::tracefile(&self.code.borrow())
                    .with_context(|| {
                        format!("writing the lcov report to {}", report.file.display())
                    })?,
                ReportFormat::Cobertura => atomos_code_coverage::cobertura::document(
                    &self.code.borrow(),
                    atomos_version::STATED,
                    record.started_ms,
                )
                .with_context(|| {
                    format!("writing the cobertura report to {}", report.file.display())
                })?,
                ReportFormat::Events => continue,
            };
            report_written(&report.file, report.format, &text)?;
        }
        Ok(())
    }

    /// The record as it is now.
    #[cfg(test)]
    pub(crate) fn record(&self) -> Record {
        self.record.borrow().clone()
    }
}

/// What a machine's test records, where a report is asked for: the run's
/// recording, the machine's subject, and the kinds of the claims it
/// carries.
pub(crate) struct Recorder<'a> {
    recording: Option<&'a Recording>,
    pub(crate) subject: Subject,
    kinds: BTreeMap<String, String>,
}

impl<'a> Recorder<'a> {
    /// What the test of `subject`, whose image carries `claims`, records
    /// into `recording`, where a report is asked for.
    pub(crate) fn new(recording: Option<&'a Recording>, subject: Subject, claims: &str) -> Self {
        Self {
            recording,
            subject,
            kinds: kinds(claims),
        }
    }

    /// The listener of the lines said in `phase`, where a report is asked
    /// for.
    pub(crate) fn listening(&self, phase: Phase) -> Option<Listening<'_>> {
        self.recording.map(|recording| Listening {
            recording,
            subject: &self.subject,
            phase,
            kinds: &self.kinds,
        })
    }

    /// Whether the run's coverage record is asked for.
    pub(crate) fn surveys(&self) -> bool {
        self.recording.is_some_and(Recording::surveys)
    }

    /// `connections` the machine's ports took, taken into the coverage
    /// record, where one is asked for.
    ///
    /// # Errors
    ///
    /// A report that cannot be written.
    pub(crate) fn connected(&self, connections: Vec<Connection>) -> Result<(), Error> {
        self.recording
            .map_or(Ok(()), |recording| recording.connected(connections))
    }

    /// `services` a coverage run measured on the machine, and `code`, what
    /// they ran of the project's files, taken into the record, where a
    /// report is asked for.
    ///
    /// # Errors
    ///
    /// A report that cannot be written.
    pub(crate) fn measured(
        &self,
        services: Vec<surface::Measured>,
        code: &atomos_code_coverage::Coverage,
    ) -> Result<(), Error> {
        self.recording
            .map_or(Ok(()), |recording| recording.measured(services, code))
    }

    /// `entries` taken into the record, where a report is asked for.
    ///
    /// # Errors
    ///
    /// A report that cannot be written.
    pub(crate) fn add(&self, entries: Vec<Entry>) -> Result<(), Error> {
        self.recording
            .map_or(Ok(()), |recording| recording.add(entries))
    }

    /// The first round's entries, of `claims` as the run answered them:
    /// taken into the record, and given back for the rounds after it.
    ///
    /// # Errors
    ///
    /// A report that cannot be written.
    pub(crate) fn first(&self, claims: &[Claim]) -> Result<Vec<Entry>, Error> {
        let first = self.subject.first(claims);
        self.add(first.clone())?;
        Ok(first)
    }

    /// The breaking run's entries, as [`Subject::broken`] makes them, taken
    /// into the record; and what each breaker did -- each claim's line, with
    /// what it was answered while broken and once mended
    /// ([`atomos_test_world::broken::kept`]) -- kept in the breaking run's
    /// directory, `broken/breakers.log`, which the run keeps with its
    /// machines' consoles, passed or failed (docs/cli.md "Its machines'
    /// consoles").
    ///
    /// # Errors
    ///
    /// What each breaker did cannot be kept, or a report cannot be written.
    pub(crate) fn broken(
        &self,
        broken: &[BrokenClaim],
        unbroken: &BTreeMap<String, String>,
        claims: &str,
    ) -> Result<(), Error> {
        let lines: String = broken
            .iter()
            .map(|claim| report::broken_line(claim) + "\n")
            .collect();
        let at = self.subject.run.join("broken");
        let kept = at.join(atomos_test_world::broken::BREAKERS);
        std::fs::create_dir_all(&at)
            .and_then(|()| std::fs::write(&kept, atomos_test_world::broken::kept(&lines)))
            .with_context(|| format!("keeping what each breaker did in {}", kept.display()))?;
        self.add(self.subject.broken(broken, unbroken, claims))
    }

    /// The machine's test ended as `tested` says: what stopped it, where no
    /// claim of the record says why -- a machine that did not start, a
    /// breaking boot that ended midway -- taken in as a fault of the
    /// machine's.
    ///
    /// # Errors
    ///
    /// The test's own, and a report that cannot be written.
    pub(crate) fn ended(&self, tested: Result<(), Error>) -> Result<(), Error> {
        match (self.recording, &tested) {
            (Some(recording), Err(error)) if !recording.failed(&self.subject.name) => {
                recording.fault(&self.subject.name, &atomos_error::said(error.as_ref()))?;
            }
            _ => {}
        }
        tested
    }
}

/// A recording's listener for one machine in one phase: each line a daemon
/// says, as it arrives, made an entry and said by the event stream.
#[derive(Clone, Copy)]
pub(crate) struct Listening<'a> {
    pub(crate) recording: &'a Recording,
    pub(crate) subject: &'a Subject,
    pub(crate) phase: Phase,
    pub(crate) kinds: &'a BTreeMap<String, String>,
}

impl Listening<'_> {
    /// `line`, heard.
    pub(crate) fn heard(&self, line: &str) {
        self.recording
            .heard(self.subject.heard(self.phase, line, self.kinds));
    }
}

/// The report `text` of `format` written to `file` whole, or not at all,
/// readable by all as every report: one cut short by a full disk would
/// read as a run of fewer claims ([`replace`]).
///
/// # Errors
///
/// What the file system said, naming the report.
fn report_written(file: &Path, format: ReportFormat, text: &str) -> Result<(), Error> {
    replace(
        file,
        Attributes::mode(0o644),
        Existing::Replaced,
        |mut new| new.write_all(text.as_bytes()),
    )
    .with_context(|| format!("writing the {} report to {}", format.word(), file.display()))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use super::Subject;
    use crate::testing::report::{self, Answer, Claim};

    /// A machine's claims file, as the build writes it: one of each whose,
    /// of each form of origin, and of what each daemon answers.
    const CLAIMS: &str = "\
        tests:forwarding-off\t4\ttests.forwarding-off:14:7\tkernel-setting\tnet.ipv4.ip_forward\t0\n\
        tests:portal\t4\ttests.portal:20:7\tport-open\tprivate\ttcp/443\tprivate\n\
        system:hostname/live\t4\thostname:4\tcommand-contains\tgw\thostname\n\
        dns:reaches/9.9.9.9\t4\tdns.upstream:12\tdns-resolves\ta.root-servers.net\n\
        ssh:reachable/uplink\t4\tssh.reachable_from:20\tport-closed\tuplink\ttcp/22\tuplink\n\
        vault:sealed\t4\tvault.unlock:-\tunbuilt\twhy\tunit-active\tx\n\
        time:servers/0\t4\tatomos.project.yaml: time.servers:3:5\tanswered-afar\tntp\n\
        output:built/uki\t1\ttarget:2\tartefact\tuki\n\
        tests:left\t4\ttests.left:30:7\tpath-is\t/x\tfile\n\
        wires:crossed/lan\t4\tnetworks.lan:9\tframes-crossed\tlan\n";

    /// What the machine's daemon said of them on its line, as
    /// `docs/boot/testd.md` writes its lines.
    const IMAGE: &str = "TESTD failed tests:forwarding-off [tests.forwarding-off:14:7]\t/proc/sys/net/ipv4/ip_forward holds \"1\"\ttook=3\texpected=0\tfound=1\n\
        TESTD ok system:hostname/live [hostname:4]\t\ttook=1\n\
        TESTD failed dns:reaches/9.9.9.9 [dns.upstream:12]\tnothing answered\ttook=2004\texpected=an address\n\
        TESTD elsewhere tests:portal [tests.portal:20:7]\ta port is answered from a network, not from here\n\
        TESTD elsewhere ssh:reachable/uplink [ssh.reachable_from:20]\ta port is answered from a network, not from here\n\
        TESTD unbuilt vault:sealed [vault.unlock:-]\tthe TPM's seal waits for the installer\ttook=0\n\
        TESTD ok time:servers/0 [atomos.project.yaml: time.servers:3:5]\t\ttook=8\n\
        TESTD elsewhere output:built/uki [target:2]\twhat the build produced is beside the build\n\
        TESTD elsewhere wires:crossed/lan [networks.lan:9]\twhat crosses the wires is the run's\n\
        TESTD summary 3 answered, 2 failed, 4 elsewhere, 1 unbuilt\n";

    /// What the prober said, from the network it asked on.
    const PROBER: &str = "TESTD probed ok tests:portal [tests.portal:20:7]\t\tfrom=private\ttook=12\n\
        TESTD probed summary 1 answered\n";

    /// The machine `gw` of a project, tested from its file -- a name a shell
    /// would split -- its run in `run`.
    pub(super) fn subject(run: &Path) -> Subject {
        let file = Path::new("/srv/gw config.yaml");
        Subject::new(
            "gw",
            (
                file,
                Some(file),
                Some(Path::new("/srv/atomos.project.yaml")),
            ),
            run,
        )
    }

    /// Every claim of [`CLAIMS`] answered by the lines of both daemons, one
    /// left out and one the run answered itself.
    pub(super) fn answered() -> Vec<Claim> {
        let left = BTreeMap::from([(
            "tests:left".to_owned(),
            "left out by --leave-out tests:left".to_owned(),
        )]);
        let here = BTreeMap::from([(
            "wires:crossed/lan".to_owned(),
            Answer::Failed("no frame crossed lan".to_owned()),
        )]);
        report::answers(CLAIMS, (IMAGE, PROBER), (&left, &here))
    }

    /// A run's directory, with what a failed run keeps: both daemons' lines
    /// and consoles and two cards' frames, and the breaking run's beside
    /// them -- the breaking prober's daemon's line not kept.
    pub(super) fn kept_run() -> tempfile::TempDir {
        let run = tempfile::Builder::new()
            .prefix("atomos-record-")
            .tempdir()
            .expect("a directory of the test's own");
        std::fs::create_dir(run.path().join("broken")).expect("made");
        for kept in [
            "image.testd.log",
            "image.serial.log",
            "prober.testd.log",
            "prober.serial.log",
            "card0.pcap",
            "card1.pcap",
            "provider0.log",
            "broken/image.testd.log",
            "broken/image.serial.log",
            "broken/prober.serial.log",
        ] {
            std::fs::write(run.path().join(kept), kept).expect("written");
        }
        run
    }

    mod outcomes {
        use std::collections::{BTreeMap, BTreeSet};

        use super::super::{Asker, Entry, Kept, Outcome, Phase, Whose, kinds};
        use super::{CLAIMS, answered, kept_run, subject};
        use crate::testing::report::{self, Broken, BrokenClaim};

        /// The claim `id` from `origin`, come out as `broken`, its answers
        /// not said.
        fn unasked(id: &str, origin: &str, broken: &Broken) -> BrokenClaim {
            BrokenClaim {
                id: id.to_owned(),
                origin: origin.to_owned(),
                broken: broken.clone(),
                asked: None,
                mended: None,
            }
        }

        /// The outcome, who asked, the reason and the values of the entry
        /// `id` among `entries`.
        fn of<'a>(entries: &'a [Entry], id: &str) -> &'a Entry {
            entries
                .iter()
                .find(|entry| entry.id == id)
                .unwrap_or_else(|| panic!("{id} is not recorded: {entries:#?}"))
        }

        /// What each claim of the first round came out as: its id, its
        /// outcome, who asked it, from where, how long it took, why, and
        /// the values expected and found.
        type Row = (
            &'static str,
            Outcome,
            Option<Asker>,
            Option<&'static str>,
            Option<u64>,
            &'static str,
            Option<&'static str>,
            Option<&'static str>,
        );

        /// Every claim of [`super::CLAIMS`] as the first round answers it,
        /// in its order.
        const FIRST_ROUND: [Row; 10] = [
            (
                "tests:forwarding-off",
                Outcome::Failed,
                Some(Asker::Machine),
                None,
                Some(3),
                "/proc/sys/net/ipv4/ip_forward holds \"1\"",
                Some("0"),
                Some("1"),
            ),
            (
                "tests:portal",
                Outcome::Held,
                Some(Asker::Prober),
                Some("private"),
                Some(12),
                "",
                None,
                None,
            ),
            (
                "system:hostname/live",
                Outcome::Held,
                Some(Asker::Machine),
                None,
                Some(1),
                "",
                None,
                None,
            ),
            (
                "dns:reaches/9.9.9.9",
                Outcome::Failed,
                Some(Asker::Machine),
                None,
                Some(2004),
                "nothing answered",
                Some("an address"),
                None,
            ),
            (
                "ssh:reachable/uplink",
                Outcome::NotAsked,
                None,
                None,
                None,
                "a port is answered from a network, not from here, and the prober did not \
             ask it",
                None,
                None,
            ),
            (
                "vault:sealed",
                Outcome::NotBuilt,
                Some(Asker::Machine),
                None,
                Some(0),
                "the TPM's seal waits for the installer",
                None,
                None,
            ),
            (
                "time:servers/0",
                Outcome::Held,
                Some(Asker::Machine),
                None,
                Some(8),
                "",
                None,
                None,
            ),
            (
                "output:built/uki",
                Outcome::Held,
                Some(Asker::Run),
                None,
                None,
                "",
                None,
                None,
            ),
            (
                "tests:left",
                Outcome::NotAsked,
                None,
                None,
                None,
                "left out by --leave-out tests:left",
                None,
                None,
            ),
            (
                "wires:crossed/lan",
                Outcome::Failed,
                Some(Asker::Run),
                None,
                None,
                "no frame crossed lan",
                None,
                None,
            ),
        ];

        #[test]
        fn a_claim_s_kind_is_its_own_or_the_one_inside_what_is_not_built() {
            // Technique: partition -- a kind, an unbuilt claim's, a line too
            // short to name one. Oracle: the claims file's columns
            // (`docs/boot/testd.md`).
            let kinds = kinds(
                "a:b\t4\tx:1\tfile-equals\t/x\t1\n\
                               c:d\t4\tx:2\tunbuilt\twhy\tunit-active\tx\n\
                               e:f\t4\tx:3\n",
            );
            assert_eq!(
                kinds.into_iter().collect::<Vec<_>>(),
                [
                    ("a:b".to_owned(), "file-equals".to_owned()),
                    ("c:d".to_owned(), "unit-active".to_owned())
                ]
            );
        }

        #[test]
        fn every_outcome_of_the_first_round_comes_from_the_daemons_lines() {
            let run = kept_run();
            let subject = subject(run.path());
            let entries = subject.first(&answered());
            let ids: Vec<&str> = entries.iter().map(|entry| entry.id.as_str()).collect();
            assert_eq!(
                ids,
                [
                    "tests:forwarding-off",
                    "tests:portal",
                    "system:hostname/live",
                    "dns:reaches/9.9.9.9",
                    "ssh:reachable/uplink",
                    "vault:sealed",
                    "time:servers/0",
                    "output:built/uki",
                    "tests:left",
                    "wires:crossed/lan",
                ],
                "each claim once, in the claims file's order"
            );
            for (id, outcome, asked_by, from, took, reason, expected, found) in FIRST_ROUND {
                let entry = of(&entries, id);
                assert_eq!(
                    (
                        entry.outcome,
                        entry.asked_by,
                        entry.from.as_deref(),
                        entry.duration_ms,
                        entry.reason.as_str(),
                        entry.expected.as_deref(),
                        entry.found.as_deref(),
                    ),
                    (outcome, asked_by, from, took, reason, expected, found),
                    "{id}"
                );
                assert_eq!(entry.phase, Phase::First, "{id}");
                assert_eq!(entry.machine, "gw", "{id}");
                assert_eq!(
                    entry.whose,
                    if id.starts_with("tests:") {
                        Whose::Project
                    } else {
                        Whose::Atomos
                    },
                    "{id}"
                );
                assert_eq!(entry.rerun, "atomos test '/srv/gw config.yaml'", "{id}");
                assert!(entry.verifies.is_empty(), "{id}: nothing names one yet");
            }
            // Every outcome a first round has, reached.
            let reached: BTreeSet<Outcome> = entries.iter().map(|entry| entry.outcome).collect();
            assert_eq!(
                reached,
                BTreeSet::from([
                    Outcome::Held,
                    Outcome::Failed,
                    Outcome::NotAsked,
                    Outcome::NotBuilt
                ])
            );
            // The kinds the claims file says, the one inside a claim about
            // what is not built among them.
            assert_eq!(
                of(&entries, "vault:sealed").kind.as_deref(),
                Some("unit-active")
            );
            assert_eq!(
                of(&entries, "tests:portal").kind.as_deref(),
                Some("port-open")
            );
            assert_eq!(kinds(CLAIMS).len(), 10);
        }

        #[test]
        fn the_evidence_of_what_failed_is_what_its_asker_kept() {
            let run = kept_run();
            let entries = subject(run.path()).first(&answered());
            // The evidence of what failed, by who answered it: the machine's
            // console, the frames and the providers' logs of what crossed
            // the wires, and nothing for what nobody asked, what is not
            // built, or what held.
            let evidence = |id: &str| -> Vec<(Kept, String)> {
                of(&entries, id)
                    .evidence
                    .iter()
                    .map(|kept| {
                        let path = kept
                            .path
                            .strip_prefix(run.path())
                            .expect("in the run's directory");
                        (kept.what, path.display().to_string())
                    })
                    .collect()
            };
            assert_eq!(
                evidence("tests:forwarding-off"),
                [
                    (Kept::DaemonLog, "image.testd.log".to_owned()),
                    (Kept::SerialLog, "image.serial.log".to_owned())
                ]
            );
            assert_eq!(
                evidence("wires:crossed/lan"),
                [
                    (Kept::Capture, "card0.pcap".to_owned()),
                    (Kept::Capture, "card1.pcap".to_owned()),
                    (Kept::ProviderLog, "provider0.log".to_owned())
                ]
            );
            for nothing in [
                "tests:portal",
                "ssh:reachable/uplink",
                "tests:left",
                "vault:sealed",
            ] {
                assert_eq!(evidence(nothing), [], "{nothing}");
            }
        }

        #[test]
        fn every_outcome_of_the_breaking_run_comes_from_its_lines() {
            let forwarding = "/proc/sys/net/ipv4/ip_forward holds \"1\"";
            let run = kept_run();
            let subject = subject(run.path());
            let came = [
                (
                    "tests:forwarding-off",
                    "tests.forwarding-off:14:7",
                    Broken::Failed(forwarding.to_owned()),
                ),
                (
                    "system:hostname/live",
                    "hostname:4",
                    Broken::Held("the name was given back at once".to_owned()),
                ),
                (
                    "dns:reaches/9.9.9.9",
                    "dns.upstream:12",
                    Broken::Unmended("it did not hold again".to_owned()),
                ),
                (
                    "time:servers/0",
                    "atomos.project.yaml: time.servers:3:5",
                    Broken::None("nothing breaks a server afar".to_owned()),
                ),
            ];
            // As the breaking daemon says them, each read back as the run
            // reads its line.
            let said: String = came
                .iter()
                .map(|(id, origin, came)| report::broken_line(&unasked(id, origin, came)) + "\n")
                .collect();
            let broken: Vec<BrokenClaim> = report::every_broken(&said);
            let unbroken = BTreeMap::from([(
                "tests:portal".to_owned(),
                "it is the prober's to ask".to_owned(),
            )]);
            let entries = subject.broken(&broken, &unbroken, CLAIMS);
            let outcomes: BTreeMap<&str, (Outcome, &str)> = entries
                .iter()
                .map(|entry| (entry.id.as_str(), (entry.outcome, entry.reason.as_str())))
                .collect();
            assert_eq!(
                outcomes,
                BTreeMap::from([
                    ("tests:forwarding-off", (Outcome::Held, forwarding)),
                    (
                        "system:hostname/live",
                        (Outcome::HeldWhileBroken, "the name was given back at once")
                    ),
                    (
                        "dns:reaches/9.9.9.9",
                        (Outcome::Failed, "it did not hold again")
                    ),
                    (
                        "time:servers/0",
                        (Outcome::NotBreakable, "nothing breaks a server afar")
                    ),
                    (
                        "tests:portal",
                        (Outcome::NotAsked, "it is the prober's to ask")
                    ),
                ])
            );
            for entry in &entries {
                assert_eq!(entry.phase, Phase::Breaking, "{}", entry.id);
                assert_eq!(
                    entry.test_id(),
                    format!("gw/{}@breaking", entry.id),
                    "{}",
                    entry.id
                );
                // The breaking run's own consoles, for what failed; nothing
                // for what came out as it should, could not be broken, or
                // nobody broke.
                let kept: Vec<_> = entry.evidence.iter().map(|kept| &kept.path).collect();
                match entry.outcome {
                    Outcome::HeldWhileBroken | Outcome::Failed => assert_eq!(
                        kept,
                        [
                            &run.path().join("broken/image.testd.log"),
                            &run.path().join("broken/image.serial.log"),
                            &run.path().join("broken/prober.serial.log")
                        ],
                        "{}",
                        entry.id
                    ),
                    _ => assert!(kept.is_empty(), "{kept:?}"),
                }
            }
            // A claim's place from the claims file where the breaking run
            // said none, its kind by its id.
            let portal = of(&entries, "tests:portal");
            assert_eq!(
                (
                    portal.place.line,
                    portal.place.column,
                    portal.kind.as_deref()
                ),
                (Some(20), Some(7), Some("port-open"))
            );
            // Every outcome of the record's reached between both runs.
            let first = subject.first(&answered());
            let reached: BTreeSet<Outcome> = first
                .iter()
                .chain(&entries)
                .map(|entry| entry.outcome)
                .collect();
            assert_eq!(reached, BTreeSet::from(Outcome::ALL));
        }

        #[test]
        fn a_claim_left_unbroken_that_the_claims_file_lacks_has_no_place() {
            let run = kept_run();
            let unknown = subject(run.path()).broken(
                &[],
                &BTreeMap::from([("gone:claim".to_owned(), "why".to_owned())]),
                CLAIMS,
            );
            assert_eq!(
                (
                    unknown[0].place.field.as_str(),
                    unknown[0].place.line,
                    unknown[0].outcome,
                    unknown[0].kind.as_deref()
                ),
                ("-", None, Outcome::NotAsked, None)
            );
        }

        /// What an entry of a round after a disturbance came out as: its id,
        /// its outcome, why, how long it took and the value found.
        type Again<'a> = (&'a str, Outcome, &'a str, Option<u64>, Option<&'a str>);

        #[test]
        fn the_round_after_a_disturbance_records_what_held_again_and_what_did_not() {
            let run = kept_run();
            let subject = subject(run.path());
            let first = subject.first(&answered());
            // After the reset: the name held again, the project's time
            // server did not, and the portal's line went missing.
            let said = "TESTD ok system:hostname/live [hostname:4]\t\ttook=2\n\
                TESTD failed time:servers/0 [atomos.project.yaml: time.servers:3:5]\tno answer from ntp\ttook=5000\texpected=an answer\tfound=none\n\
                TESTD elsewhere tests:portal [tests.portal:20:7]\ta port is answered from a network, not from here\n";
            let lost = BTreeSet::from(["time:servers/0".to_owned(), "tests:portal".to_owned()]);
            let after = subject.after("reset", &first, (&lost, said));
            let outcomes: Vec<Again<'_>> = after
                .iter()
                .map(|entry| {
                    (
                        entry.id.as_str(),
                        entry.outcome,
                        entry.reason.as_str(),
                        entry.duration_ms,
                        entry.found.as_deref(),
                    )
                })
                .collect();
            // Only what held in the first round, and was a daemon's to ask.
            assert_eq!(
                outcomes,
                [
                    (
                        "tests:portal",
                        Outcome::Failed,
                        "it did not hold again",
                        Some(12),
                        None
                    ),
                    ("system:hostname/live", Outcome::Held, "", Some(2), None),
                    (
                        "time:servers/0",
                        Outcome::Failed,
                        "no answer from ntp",
                        Some(5000),
                        Some("none")
                    ),
                ]
            );
            for entry in &after {
                assert_eq!(entry.phase, Phase::After("reset"));
                assert_eq!(entry.test_id(), format!("gw/{}@after:reset", entry.id));
                assert_eq!(entry.name(), format!("{} (after:reset)", entry.id));
            }
            let lost_time = of(&after, "time:servers/0");
            assert_eq!(lost_time.expected.as_deref(), Some("an answer"));
            assert_eq!(
                lost_time
                    .evidence
                    .iter()
                    .map(|kept| kept.what)
                    .collect::<Vec<_>>(),
                [Kept::DaemonLog, Kept::SerialLog]
            );
            // The prober's line of the first round is kept as it was, and
            // its evidence is the prober's.
            assert_eq!(
                of(&after, "tests:portal")
                    .evidence
                    .iter()
                    .map(|kept| kept.what)
                    .collect::<Vec<_>>(),
                [
                    Kept::DaemonLog,
                    Kept::SerialLog,
                    Kept::Capture,
                    Kept::Capture,
                    Kept::ProviderLog
                ]
            );
        }

        #[test]
        fn a_claim_that_failed_while_a_degraded_link_held_is_failed_after_it_too() {
            // Technique: partition of a two-round phase -- failed meanwhile
            // and held after, held in both, failed only after. Oracle:
            // decision 0277 §6 (one entry a claim and phase) and the
            // disturbing run's rule: what held has to hold meanwhile and
            // again.
            let run = kept_run();
            let subject = subject(run.path());
            let first = subject.first(&answered());
            let said = "TESTD failed system:hostname/live [hostname:4]\tit timed out\ttook=90\n\
                TESTD ok time:servers/0 [atomos.project.yaml: time.servers:3:5]\t\ttook=5\n\
                TESTD ok system:hostname/live [hostname:4]\t\ttook=2\n\
                TESTD failed time:servers/0 [atomos.project.yaml: time.servers:3:5]\tno answer from ntp\ttook=5000\n";
            let lost = BTreeSet::from([
                "system:hostname/live".to_owned(),
                "time:servers/0".to_owned(),
            ]);
            let after = subject.after("delay", &first, (&lost, said));
            let hostname = of(&after, "system:hostname/live");
            assert_eq!(
                (
                    hostname.outcome,
                    hostname.reason.as_str(),
                    hostname.duration_ms
                ),
                (Outcome::Failed, "it timed out", Some(90))
            );
            let time = of(&after, "time:servers/0");
            assert_eq!(
                (time.outcome, time.reason.as_str()),
                (Outcome::Failed, "no answer from ntp")
            );
            assert!(
                after
                    .iter()
                    .all(|entry| entry.phase == Phase::After("delay"))
            );
        }

        #[test]
        fn a_line_heard_as_it_arrives_is_the_entry_the_round_records() {
            let run = kept_run();
            let subject = subject(run.path());
            let kinds = kinds(super::CLAIMS);
            let first = subject.first(&answered());
            // Each answer line of either daemon's, heard alone, makes the
            // entry the whole round makes of it.
            let mut heard = 0;
            for line in super::IMAGE.lines().chain(super::PROBER.lines()) {
                let Some(entry) = subject.heard(Phase::First, line, &kinds) else {
                    continue;
                };
                heard += 1;
                assert_eq!(&entry, of(&first, &entry.id), "{line}");
            }
            assert_eq!(heard, 6, "every answer but those asked elsewhere");
            // Nothing for what is no answer, or is asked elsewhere.
            for line in [
                "TESTD summary 1 answered",
                "TESTD elsewhere tests:portal [tests.portal:20:7]\tfrom a network",
                "TESTD broken failed tests:portal [tests.portal:20:7]",
                "[ 3.1] Welcome",
            ] {
                assert_eq!(subject.heard(Phase::First, line, &kinds), None, "{line}");
            }
            // The breaking run's lines, heard as it says them.
            let line = report::broken_line(&unasked(
                "system:hostname/live",
                "hostname:4",
                &Broken::Held("given back".to_owned()),
            ));
            let entry = subject
                .heard(Phase::Breaking, &line, &kinds)
                .expect("a breaking line");
            assert_eq!(
                (entry.outcome, entry.kind.as_deref(), entry.phase),
                (
                    Outcome::HeldWhileBroken,
                    Some("command-contains"),
                    Phase::Breaking
                )
            );
            assert_eq!(
                subject.heard(
                    Phase::Breaking,
                    "TESTD ok system:hostname/live [hostname:4]",
                    &kinds
                ),
                None
            );
            // A case of a person's suite, of its suite's kind, as each of
            // its verdicts says it (decision 0277 §5).
            let suite = BTreeMap::from([("tests:suite".to_owned(), report::SUITE.to_owned())]);
            for (line, outcome, reason) in [
                (
                    "TESTD ok tests:suite/a [tests.report:9:7]\t\ttook=12",
                    Outcome::Held,
                    "",
                ),
                (
                    "TESTD failed tests:suite/b [tests.report:9:7]\texpected 200\ttook=93",
                    Outcome::Failed,
                    "expected 200",
                ),
                (
                    "TESTD skipped tests:suite/c [tests.report:9:7]\tnightly only",
                    Outcome::NotAsked,
                    "the suite skipped it: nightly only",
                ),
                (
                    "TESTD skipped tests:suite [tests.report:9:7]\tthe report holds no case",
                    Outcome::NotAsked,
                    "the report holds no case",
                ),
            ] {
                let entry = subject
                    .heard(Phase::First, line, &suite)
                    .expect("a case's line");
                assert_eq!(
                    (entry.outcome, entry.reason.as_str(), entry.kind.as_deref()),
                    (outcome, reason, Some(report::SUITE)),
                    "{line}"
                );
            }
        }

        #[test]
        fn each_outcome_has_its_word_and_every_format_s_status_named_explicitly() {
            // Decision 0277 §6, word for word.
            let table = [
                (Outcome::Held, "held", "passed"),
                (Outcome::Failed, "failed", "failed"),
                (Outcome::NotAsked, "not_asked", "skipped"),
                (Outcome::NotBuilt, "not_built", "skipped"),
                (Outcome::HeldWhileBroken, "held_while_broken", "failed"),
                (Outcome::NotBreakable, "not_breakable", "other"),
            ];
            assert_eq!(table.map(|(outcome, ..)| outcome), Outcome::ALL);
            for (outcome, word, status) in table {
                assert_eq!(outcome.word(), word);
                assert_eq!(outcome.status(), status, "{word}");
                assert_eq!(
                    serde_json::to_value(outcome).expect("serialised"),
                    serde_json::Value::from(word)
                );
            }
            for (phase, word) in [
                (Phase::First, "first"),
                (Phase::After("cables"), "after:cables"),
                (Phase::Breaking, "breaking"),
            ] {
                assert_eq!(phase.word(), word);
                assert_eq!(
                    serde_json::to_value(phase).expect("serialised"),
                    serde_json::Value::from(word)
                );
            }
        }
    }

    mod places {
        use std::path::Path;

        use super::super::{Place, Subject, milliseconds};
        use super::subject;

        #[test]
        fn every_form_of_an_origin_is_a_place_with_its_file() {
            let subject = subject(Path::new("/run/x"));
            let place = |file: Option<&str>, field: &str, line, column| Place {
                file: file.map(str::to_owned),
                field: field.to_owned(),
                line,
                column,
            };
            let machine = Some("/srv/gw config.yaml");
            let project = Some("/srv/atomos.project.yaml");
            for (origin, expected) in [
                // The project's own tests: line and column.
                (
                    "tests.portal:20:7",
                    place(machine, "tests.portal", Some(20), Some(7)),
                ),
                // A derived claim's field: its line.
                ("hostname:4", place(machine, "hostname", Some(4), None)),
                // A default nobody wrote.
                ("vault.unlock:-", place(machine, "vault.unlock", None, None)),
                // What a machine takes from its project's file.
                (
                    "atomos.project.yaml: time.servers:3:5",
                    place(project, "time.servers", Some(3), Some(5)),
                ),
                (
                    "atomos.project.yaml: networks.lan:9",
                    place(project, "networks.lan", Some(9), None),
                ),
                // A field with colons of its own, and what has no line.
                (
                    "networks.lan.hosts.a:b:12",
                    place(machine, "networks.lan.hosts.a:b", Some(12), None),
                ),
                ("odd:x", place(machine, "odd:x", None, None)),
                ("-", place(machine, "-", None, None)),
                ("a::", place(machine, "a::", None, None)),
            ] {
                assert_eq!(subject.place(origin), expected, "{origin}");
            }
            // A machine tested as an image has no file of its own to name.
            let image = Subject::new("gw", (Path::new("gw.qcow2"), None, None), Path::new("run"));
            assert_eq!(image.place("hostname:4").file, None);
            assert_eq!(image.rerun, "atomos test 'gw.qcow2'");
            assert!(image.run.is_absolute(), "{}", image.run.display());
            // Moments before the epoch, which no clock of a run's says.
            assert_eq!(
                milliseconds(std::time::UNIX_EPOCH - std::time::Duration::from_secs(1)),
                0
            );
            assert_eq!(
                milliseconds(std::time::UNIX_EPOCH + std::time::Duration::from_millis(1500)),
                1500
            );
        }
    }

    mod recording {
        use std::path::{Path, PathBuf};
        use std::time::SystemTime;

        use atomos_syscall_process::replacement::STAGING_PREFIX;
        use serde_json::Value;

        use super::super::{
            Listening, Outcome, Phase, Recording, entry_of, kinds, report_written, run_id,
        };
        use super::{CLAIMS, IMAGE, answered, kept_run, subject};
        use crate::command_line::arguments::{Report, ReportFormat};
        use crate::testing::report::{self, Broken, BrokenClaim};

        /// Verifies: REQ-FILE-1, REQ-FILE-3 for a report. Technique:
        /// equivalence partitioning -- a report made, replaced by a shorter
        /// one, and one whose name a directory holds. Oracle: specification
        /// -- each read back whole, readable by all as every report; the
        /// refusal names the report and leaves the directory as it was.
        #[test]
        fn a_report_is_written_whole_or_said_with_its_name() {
            use std::os::unix::fs::PermissionsExt as _;

            let directory = tempfile::Builder::new()
                .prefix("atomos-reported-")
                .tempdir()
                .expect("a directory of the test's own");
            let file = directory.path().join("junit.xml");
            for junit in ["<testsuites>two claims</testsuites>", "<testsuites/>"] {
                report_written(&file, ReportFormat::Junit, junit).expect("reported");
                assert_eq!(std::fs::read_to_string(&file).expect("read"), junit);
                let mode = std::fs::metadata(&file)
                    .expect("there")
                    .permissions()
                    .mode();
                assert_eq!(mode & 0o7777, 0o644);
            }
            let taken = directory.path().join("taken.xml");
            std::fs::create_dir_all(taken.join("inside")).expect("a directory in its place");
            let said = format!(
                "{:#}",
                report_written(&taken, ReportFormat::Junit, "<testsuites/>").expect_err("refused")
            );
            assert!(
                said.starts_with(&format!("writing the junit report to {}", taken.display())),
                "{said}"
            );
            assert!(taken.join("inside").is_dir());
        }

        /// Every report, in `directory`, by its format.
        fn every_report(directory: &Path) -> Vec<Report> {
            ReportFormat::ALL
                .into_iter()
                .map(|format| Report {
                    format,
                    file: directory.join(format!("report.{}", format.word())),
                })
                .collect()
        }

        /// The file of `format` among `reports`.
        fn file(reports: &[Report], format: ReportFormat) -> PathBuf {
            reports
                .iter()
                .find(|report| report.format == format)
                .map(|report| report.file.clone())
                .expect("asked for")
        }

        /// The event stream's records, each line one.
        fn events(reports: &[Report]) -> Vec<Value> {
            std::fs::read_to_string(file(reports, ReportFormat::Events))
                .expect("written")
                .lines()
                .map(|line| serde_json::from_str(line).expect("a record a line"))
                .collect()
        }

        /// The CTRF document's tests' ids and statuses.
        fn ctrf(reports: &[Report]) -> Value {
            let text = std::fs::read_to_string(file(reports, ReportFormat::Ctrf)).expect("written");
            serde_json::from_str(&text).expect("JSON")
        }

        #[test]
        fn a_recording_writes_every_report_from_one_record_as_it_grows() {
            let run = kept_run();
            let subject = subject(run.path());
            let reports = every_report(run.path());
            let recording = Recording::new(&reports, SystemTime::now()).expect("begun");
            // The stream is opened at once; the others wait for an entry.
            let opened = events(&reports);
            assert_eq!(opened.len(), 1);
            assert_eq!(opened[0]["event"], "stream.started");
            assert!(!file(&reports, ReportFormat::Ctrf).exists());
            // A line heard as the machine says it: in the stream at once.
            let kinds = kinds(CLAIMS);
            let listening = Listening {
                recording: &recording,
                subject: &subject,
                phase: Phase::First,
                kinds: &kinds,
            };
            for line in IMAGE.lines().take(2) {
                listening.heard(line);
            }
            let streamed = |events: &[Value], said: &str| -> Vec<String> {
                events
                    .iter()
                    .filter(|event| event["event"] == said)
                    .map(|event| event["testId"].as_str().expect("a test's id").to_owned())
                    .collect()
            };
            assert_eq!(
                streamed(&events(&reports), "attempt.finished"),
                ["gw/tests:forwarding-off", "gw/system:hostname/live"]
            );
            assert_eq!(
                streamed(&events(&reports), "execution.finished"),
                Vec::<String>::new()
            );
            // The round recorded: each entry's execution ended by the stream
            // once, the others written whole.
            let first = subject.first(&answered());
            recording.add(first.clone()).expect("written");
            let said = streamed(&events(&reports), "execution.finished");
            assert_eq!(said.len(), first.len(), "{said:?}");
            let document = ctrf(&reports);
            assert_eq!(
                document["results"]["tests"].as_array().map(Vec::len),
                Some(first.len())
            );
            assert_eq!(document["runId"], events(&reports)[0]["runId"]);
            for format in [ReportFormat::Junit, ReportFormat::Tap] {
                assert!(file(&reports, format).is_file(), "{}", format.word());
            }
            // A failed claim of gw's says why its test failed; a machine
            // with none recorded is a fault's to explain.
            assert!(recording.failed("gw"));
            assert!(!recording.failed("dmz"));
            // A machine that never answered: an error of the run's.
            recording
                .fault("dmz", "it did not start: no console")
                .expect("written");
            let document = ctrf(&reports);
            assert_eq!(
                document["results"]["errors"][0]["message"],
                "dmz: it did not start: no console"
            );
            // The breaking run's entries grow it again.
            let broken = subject.broken(
                &crate::testing::report::every_broken(
                    "TESTD broken held system:hostname/live [hostname:4]\tgiven back\n",
                ),
                &std::collections::BTreeMap::new(),
                CLAIMS,
            );
            recording.add(broken).expect("written");
            assert_eq!(
                recording.record().entries.last().map(|entry| entry.outcome),
                Some(Outcome::HeldWhileBroken)
            );
            recording.finished().expect("closed");
            let every = events(&reports);
            assert_eq!(every.last().expect("records")["event"], "stream.finished");
            assert_eq!(
                every
                    .iter()
                    .filter(|event| event["event"] == "run.error")
                    .count(),
                1
            );
            let record = recording.record();
            assert_eq!(
                ctrf(&reports)["results"]["tests"].as_array().map(Vec::len),
                Some(record.entries.len())
            );
            assert!(record.stopped_ms >= record.started_ms);
            // No file of the replacement's own left beside any.
            let left: Vec<String> = std::fs::read_dir(run.path())
                .expect("listed")
                .map(|entry| {
                    entry
                        .expect("an entry")
                        .file_name()
                        .to_string_lossy()
                        .into_owned()
                })
                .filter(|name| name.starts_with(STAGING_PREFIX))
                .collect();
            assert_eq!(left, Vec::<String>::new());
        }

        #[test]
        fn a_recorder_records_where_a_report_is_asked_and_a_fault_where_no_claim_says_why() {
            // Technique: partition -- no report asked, a test stopped with no
            // claim failed, one whose failed claim says why, one passed.
            // Oracle: decision 0277 §6, one record a run, a fault only where
            // nothing else explains the failure.
            use super::super::Recorder;
            let run = kept_run();
            let unasked = Recorder::new(None, subject(run.path()), CLAIMS);
            assert!(unasked.listening(Phase::First).is_none());
            let first = unasked.first(&answered()).expect("nothing to write");
            assert_eq!(first, subject(run.path()).first(&answered()));
            // What each breaker did kept, both its answers with it.
            let failed = BrokenClaim {
                id: "system:hostname/live".to_owned(),
                origin: "hostname:4".to_owned(),
                broken: Broken::Failed("nothing in /etc/hostname matched \"gw\"".to_owned()),
                asked: Some(
                    "TESTD failed system:hostname/live [hostname:4]\tnothing matched".to_owned(),
                ),
                mended: Some("TESTD ok system:hostname/live [hostname:4]".to_owned()),
            };
            unasked
                .broken(
                    std::slice::from_ref(&failed),
                    &std::collections::BTreeMap::new(),
                    CLAIMS,
                )
                .expect("nothing to write");
            assert_eq!(
                std::fs::read_to_string(run.path().join("broken").join("breakers.log"))
                    .expect("kept"),
                format!("{}\n", report::broken_line(&failed))
            );
            assert!(
                // A run's directory below the file just written.
                Recorder::new(
                    None,
                    subject(&run.path().join("broken").join("breakers.log")),
                    CLAIMS,
                )
                .broken(&[], &std::collections::BTreeMap::new(), CLAIMS)
                .is_err(),
                "a breaking run's directory that cannot be made"
            );
            let said = |ended: anyhow::Result<()>| {
                ended.map_err(|error| atomos_error::said(error.as_ref()))
            };
            assert_eq!(
                said(unasked.ended(Err(anyhow::anyhow!("it did not start")))),
                Err("it did not start".to_owned())
            );
            let reports = every_report(run.path());
            let recording = Recording::new(&reports, SystemTime::now()).expect("begun");
            let asked = Recorder::new(Some(&recording), subject(run.path()), CLAIMS);
            assert!(
                asked
                    .listening(Phase::Breaking)
                    .is_some_and(|listening| listening.phase == Phase::Breaking)
            );
            assert_eq!(
                said(asked.ended(Err(anyhow::anyhow!("it did not start")))),
                Err("it did not start".to_owned())
            );
            assert_eq!(recording.record().faults.len(), 1);
            asked.first(&answered()).expect("written");
            assert!(
                asked
                    .ended(Err(anyhow::anyhow!("2 claims failed")))
                    .is_err()
            );
            assert_eq!(
                recording.record().faults.len(),
                1,
                "a failed claim says why"
            );
            assert_eq!(said(asked.ended(Ok(()))), Ok(()));
        }

        #[test]
        fn two_reports_of_one_file_are_refused_before_either_is_written() {
            let run = kept_run();
            let file = run.path().join("report");
            let twice = [ReportFormat::Ctrf, ReportFormat::Events].map(|format| Report {
                format,
                file: file.clone(),
            });
            let refused = Recording::new(&twice, SystemTime::now())
                .err()
                .expect("refused");
            assert_eq!(
                refused.to_string(),
                format!(
                    "two reports are asked for in {}: each would write over the other",
                    file.display()
                )
            );
            assert!(!file.exists());
        }

        #[test]
        fn two_reports_of_one_file_are_refused_however_its_path_is_written() {
            // Technique: equivalence partitions of a file's spellings --
            // `.`, `..`, a directory reached by a link -- each one file the
            // kernel resolves alike; a CTRF report written over an event
            // stream's file would leave the stream writing into a file
            // nobody can open. Oracle: the kernel's resolution, by
            // canonicalize.
            let run = kept_run();
            let directory = run.path().join("reports");
            std::fs::create_dir_all(directory.join("sub")).expect("made");
            std::os::unix::fs::symlink(&directory, run.path().join("linked")).expect("linked");
            let file = directory.join("out.json");
            for other in [
                directory.join(".").join("out.json"),
                directory.join("sub").join("..").join("out.json"),
                run.path().join("linked").join("out.json"),
            ] {
                let reports = [
                    Report {
                        format: ReportFormat::Ctrf,
                        file: file.clone(),
                    },
                    Report {
                        format: ReportFormat::Events,
                        file: other.clone(),
                    },
                ];
                let refused = Recording::new(&reports, SystemTime::now())
                    .err()
                    .expect("refused");
                assert_eq!(
                    refused.to_string(),
                    format!(
                        "two reports are asked for in {}: each would write over the other",
                        other.display()
                    )
                );
                assert!(!file.exists() && !other.exists(), "{}", other.display());
            }
            // Two files of one directory are two, and so are a file in a
            // directory that is not there and one that is not a name.
            assert_ne!(entry_of(&file), entry_of(&directory.join("out.jsonl")));
            let nowhere = run.path().join("nowhere").join("out.json");
            assert_eq!(entry_of(&nowhere), nowhere);
            assert_eq!(entry_of(Path::new("")), Path::new(""));
        }

        #[test]
        fn a_run_s_id_is_its_own_though_two_begin_in_one_millisecond() {
            // A fast machine begins two recordings within one millisecond:
            // the process's count tells them apart.
            let once = run_id(1, 7);
            let again = run_id(1, 7);
            assert_ne!(once, again);
            assert!(once.starts_with("atomos-test-1-7-"), "{once}");
        }

        #[test]
        fn two_runs_of_one_image_give_the_same_ids_and_runs_of_their_own() {
            let run = kept_run();
            let subject = subject(run.path());
            // Both begun in one millisecond, as a fast machine may begin them.
            let now = SystemTime::now();
            let ids = |answer: &str| {
                let directory = tempfile::Builder::new()
                    .prefix("atomos-record-run-")
                    .tempdir()
                    .expect("a directory of the test's own");
                let reports = every_report(directory.path());
                let recording = Recording::new(&reports, now).expect("begun");
                // The same claims, answered otherwise from one run to the
                // next.
                let image = IMAGE.replace("TESTD ok system", answer);
                let claims = crate::testing::report::answers(
                    CLAIMS,
                    (&image, ""),
                    (
                        &std::collections::BTreeMap::new(),
                        &std::collections::BTreeMap::new(),
                    ),
                );
                recording.add(subject.first(&claims)).expect("written");
                recording.finished().expect("closed");
                let document = ctrf(&reports);
                let ids: std::collections::BTreeSet<String> = document["results"]["tests"]
                    .as_array()
                    .expect("tests")
                    .iter()
                    .map(|test| test["testId"].as_str().expect("an id").to_owned())
                    .collect();
                (ids, document["runId"].clone())
            };
            let (once, run_once) = ids("TESTD ok system");
            let (again, run_again) = ids("TESTD failed system");
            assert_eq!(once, again);
            assert_eq!(once.len(), 10);
            assert_ne!(run_once, run_again, "a run's id is its own");
        }

        #[test]
        fn a_report_that_cannot_be_written_is_said_with_its_file() {
            let run = kept_run();
            let nowhere = run.path().join("missing").join("events.jsonl");
            let refused = Recording::new(
                &[Report {
                    format: ReportFormat::Events,
                    file: nowhere.clone(),
                }],
                SystemTime::now(),
            )
            .err()
            .expect("refused");
            assert_eq!(
                format!("{refused:#}").split(':').next(),
                Some(format!("making the event stream {}", nowhere.display()).as_str())
            );
            // A directory where the CTRF document goes.
            let directory = run.path().join("broken");
            let recording = Recording::new(
                &[Report {
                    format: ReportFormat::Ctrf,
                    file: directory.clone(),
                }],
                SystemTime::now(),
            )
            .expect("begun: nothing written yet");
            let refused = recording.add(Vec::new()).expect_err("refused");
            assert_eq!(
                refused.to_string(),
                format!("writing the ctrf report to {}", directory.display())
            );
            assert!(recording.fault("gw", "x").is_err());
            assert!(recording.finished().is_err());
        }
    }

    /// `record` said by an event stream in `directory`, as a run says it:
    /// opened, each entry and each fault, closed -- the stream's text.
    pub(super) fn streamed(record: &super::Record, directory: &Path) -> String {
        let path = directory.join("events.jsonl");
        let now = std::time::SystemTime::now();
        let mut stream = super::stream::Stream::begun(&path, &record.run, now).expect("begun");
        for entry in &record.entries {
            stream.attempt(entry, 1, now).expect("said");
            stream.ended(entry, 1, now).expect("said");
        }
        for fault in &record.faults {
            stream.fault(fault, now).expect("said");
        }
        stream.closed(record, now).expect("closed");
        std::fs::read_to_string(&path).expect("written")
    }

    /// An entry of any shape: any outcome in any phase, a place with and
    /// without a line, a column and a file, values and reasons of any text
    /// -- every character a format must escape among them -- and evidence.
    /// Its id and file are printable, as a claims file's are.
    fn entries() -> impl proptest::strategy::Strategy<Value = super::Entry> {
        use std::path::PathBuf;

        use proptest::prelude::{Just, Strategy, prop_oneof};
        use proptest::{collection, option, sample};

        use super::{Asker, Entry, Evidence, Kept, Outcome, Phase, Place, Whose};

        let place = (
            option::of("/[!-~\u{e9}]{1,12}"),
            "[a-z][a-z.]{0,8}",
            option::of((1..100_000_u64, option::of(1..400_u64))),
        )
            .prop_map(|(file, field, at)| Place {
                file,
                field,
                line: at.map(|(line, _)| line),
                column: at.and_then(|(_, column)| column),
            });
        let phase = prop_oneof![
            Just(Phase::First),
            Just(Phase::Breaking),
            sample::select(vec!["cables", "reset", "dns"]).prop_map(Phase::After),
        ];
        let text = "(?s).{0,16}";
        (
            (
                "[a-z]{1,5}:[!-~\u{e9}\u{4e2d}]{0,10}",
                "[a-z][a-z0-9-]{0,6}",
                option::of("[a-z-]{1,10}"),
                place,
                phase,
                sample::select(Outcome::ALL.to_vec()),
            ),
            (
                text,
                option::of(text),
                option::of(text),
                option::of(sample::select(vec![
                    Asker::Machine,
                    Asker::Prober,
                    Asker::Run,
                ])),
                option::of("[a-z]{1,8}"),
                option::of(0..10_000_000_u64),
            ),
            collection::vec(
                (
                    sample::select(vec![
                        Kept::DaemonLog,
                        Kept::SerialLog,
                        Kept::Capture,
                        Kept::ProviderLog,
                    ]),
                    "/run/[a-z]{1,6}/[a-z0-9.]{1,10}",
                ),
                0..3,
            ),
        )
            .prop_map(
                |(
                    (id, machine, kind, place, phase, outcome),
                    (reason, expected, found, asked_by, from, duration_ms),
                    evidence,
                )| Entry {
                    whose: if id.starts_with("tests:") {
                        Whose::Project
                    } else {
                        Whose::Atomos
                    },
                    rerun: format!("atomos test '{machine}.yaml'"),
                    id,
                    machine,
                    kind,
                    place,
                    phase,
                    outcome,
                    reason,
                    expected,
                    found,
                    asked_by,
                    from,
                    duration_ms,
                    evidence: evidence
                        .into_iter()
                        .map(|(what, path)| Evidence {
                            what,
                            path: PathBuf::from(path),
                        })
                        .collect(),
                    verifies: Vec::new(),
                },
            )
    }

    /// Records of every shape a run can make, for every format's property:
    /// any outcome in any phase, places with and without a line, a column
    /// and a file, values and reasons of any text -- every character a
    /// format must escape among them -- evidence and faults. Ids and files
    /// are printable, as a claims file's are.
    pub(super) fn records() -> impl proptest::strategy::Strategy<Value = super::Record> {
        use proptest::collection;
        use proptest::prelude::Strategy;

        use super::{Fault, Record};

        let text = "(?s).{0,16}";
        (
            collection::vec(entries(), 0..8),
            collection::vec(("[a-z]{1,6}", text), 0..2),
            0..4_000_000_000_000_u64,
            0..100_000_000_u64,
        )
            .prop_map(|(entries, faults, started, took)| {
                // Each test once, as a run records it.
                let mut seen = std::collections::BTreeSet::new();
                let entries = entries
                    .into_iter()
                    .filter(|entry| seen.insert(entry.test_id()))
                    .collect();
                Record {
                    run: format!("atomos-test-{started}-1"),
                    started_ms: started,
                    stopped_ms: started + took,
                    entries,
                    faults: faults
                        .into_iter()
                        .map(|(machine, message)| Fault { machine, message })
                        .collect(),
                }
            })
    }

    /// A record of the boundary values the property reaches only by
    /// chance: an entry with no file or line, a skipped one with no reason,
    /// a failed one with a value found and none expected -- and a fault
    /// whose message begins with a space. Made in `run`, a kept run's
    /// directory.
    pub(super) fn least(run: &Path) -> super::Record {
        use super::{Entry, Fault, Outcome, Place, Record};

        let first = subject(run).first(&answered());
        let held = first
            .iter()
            .find(|entry| entry.outcome == Outcome::Held)
            .cloned()
            .expect("one held");
        let bare = Entry {
            id: "base:bare".to_owned(),
            place: Place {
                file: None,
                field: "base".to_owned(),
                line: None,
                column: None,
            },
            ..held.clone()
        };
        let skipped = Entry {
            id: "base:skipped".to_owned(),
            outcome: Outcome::NotBuilt,
            reason: String::new(),
            ..held.clone()
        };
        let found = Entry {
            id: "base:found".to_owned(),
            outcome: Outcome::Failed,
            reason: String::new(),
            expected: None,
            found: Some("1".to_owned()),
            ..held
        };
        Record {
            run: "atomos-test-1-1-0".to_owned(),
            started_ms: 1,
            stopped_ms: 2,
            entries: vec![bare, skipped, found],
            faults: vec![Fault {
                machine: "dmz".to_owned(),
                message: " it did not start".to_owned(),
            }],
        }
    }

    mod formats {
        use std::collections::BTreeMap;

        use atomos_suite_report::Outcome as Imported;
        use proptest::prelude::proptest;
        use proptest::test_runner::TestCaseError;
        use serde_json::Value;

        use super::super::{Record, ctrf, junit, tap};
        use super::{records, streamed};

        /// What a format says of one test: its id, its outcome, its place,
        /// and -- where the format carries them -- its column, its reason,
        /// its values and its evidence.
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Default)]
        struct Said {
            test_id: String,
            outcome: String,
            file: Option<String>,
            line: Option<u64>,
            column: Option<u64>,
            reason: Option<String>,
            expected: Option<String>,
            found: Option<String>,
            evidence: Vec<String>,
        }

        /// The record's own, each test by its id.
        fn recorded(record: &Record) -> BTreeMap<String, Said> {
            record
                .entries
                .iter()
                .map(|entry| {
                    let said = Said {
                        test_id: entry.test_id(),
                        outcome: entry.outcome.word().to_owned(),
                        file: entry.place.file.clone(),
                        line: entry.place.line,
                        column: entry.place.column,
                        reason: Some(entry.reason.clone()).filter(|reason| !reason.is_empty()),
                        expected: entry.expected.clone(),
                        found: entry.found.clone(),
                        evidence: entry
                            .evidence
                            .iter()
                            .map(|kept| kept.path.display().to_string())
                            .collect(),
                    };
                    (said.test_id.clone(), said)
                })
                .collect()
        }

        /// A JSON string field of `value`.
        fn text(value: &Value, key: &str) -> Option<String> {
            value.get(key).and_then(Value::as_str).map(str::to_owned)
        }

        /// What the CTRF document says, read as JSON.
        fn from_ctrf(document: &str) -> BTreeMap<String, Said> {
            let document: Value = serde_json::from_str(document).expect("JSON");
            document["results"]["tests"]
                .as_array()
                .expect("tests")
                .iter()
                .map(|test| {
                    let own = &test["extra"]["de.ts13.atomos.test"];
                    let said = Said {
                        test_id: text(test, "testId").expect("an id"),
                        outcome: text(test, "rawStatus").expect("the outcome"),
                        file: text(test, "filePath"),
                        line: test.get("line").and_then(Value::as_u64),
                        column: own["place"].get("column").and_then(Value::as_u64),
                        reason: text(test, "message"),
                        expected: text(own, "expected"),
                        found: text(own, "found"),
                        evidence: test
                            .get("attachments")
                            .and_then(Value::as_array)
                            .map_or_else(Vec::new, |kept| {
                                kept.iter().filter_map(|one| text(one, "path")).collect()
                            }),
                    };
                    (said.test_id.clone(), said)
                })
                .collect()
        }

        /// What the event stream says: each execution's place, its attempt's
        /// outcome and its attachments.
        fn from_events(stream: &str) -> BTreeMap<String, Said> {
            let mut said: BTreeMap<String, Said> = BTreeMap::new();
            for line in stream.lines() {
                let event: Value = serde_json::from_str(line).expect("a record a line");
                let Some(test_id) = text(&event, "testId") else {
                    continue;
                };
                let entry = said.entry(test_id.clone()).or_insert_with(|| Said {
                    test_id,
                    ..Said::default()
                });
                match event["event"].as_str() {
                    Some("attempt.finished") => {
                        entry.outcome = text(&event, "rawStatus").expect("the outcome");
                        entry.reason = text(&event, "message");
                    }
                    Some("attempt.attachment") => entry.evidence.extend(
                        event["attachments"]
                            .as_array()
                            .expect("attachments")
                            .iter()
                            .filter_map(|one| text(one, "path")),
                    ),
                    Some("execution.finished") => {
                        let own = &event["extra"]["de.ts13.atomos.test"];
                        entry.file = text(&event, "filePath");
                        entry.line = event.get("line").and_then(Value::as_u64);
                        entry.column = own["place"].get("column").and_then(Value::as_u64);
                        entry.expected = text(own, "expected");
                        entry.found = text(own, "found");
                    }
                    other => panic!("{other:?} carries a test's id"),
                }
            }
            said
        }

        /// What the TAP document says, read by TAP 14's grammar: each test
        /// point's description, and its YAML block.
        fn from_tap(document: &str) -> Result<BTreeMap<String, Said>, TestCaseError> {
            let read = atomos_report_oracles::tap::read(document)
                .map_err(|why| TestCaseError::fail(format!("{why}\n{document}")))?;
            Ok(read
                .points
                .into_iter()
                .map(|point| {
                    let block = point.block.unwrap_or_default();
                    let said = Said {
                        test_id: point.description,
                        outcome: text(&block, "outcome").unwrap_or_default(),
                        file: text(&block, "file"),
                        line: block.get("line").and_then(Value::as_u64),
                        column: block.get("column").and_then(Value::as_u64),
                        reason: text(&block, "reason"),
                        expected: text(&block, "expected"),
                        found: text(&block, "found"),
                        evidence: Vec::new(),
                    };
                    (said.test_id.clone(), said)
                })
                .collect())
        }

        /// CTRF, TAP and the event stream of `record` read back, each by its
        /// specification's means -- JSON and CTRF's schema, TAP 14's grammar,
        /// CTRF Stream's lifecycle -- saying what the record holds of each
        /// entry, as much as the format carries. JUnit's is read by xmllint,
        /// the reader a CI's tools are built on, in the mechanism stage's
        /// oracle (`junit.rs`): no reader of atomos's own stands in for it.
        fn agreed(record: &Record) -> Result<(), TestCaseError> {
            let recorded = recorded(record);
            let document = ctrf::document(record);
            let read: Value = serde_json::from_str(&document).expect("JSON");
            proptest::prop_assert_eq!(atomos_report_oracles::ctrf::report(&read), Ok(()));
            proptest::prop_assert_eq!(&from_ctrf(&document), &recorded);
            // TAP's block names no evidence: a file is the CI's to keep.
            let without_evidence: BTreeMap<String, Said> = recorded
                .iter()
                .map(|(id, said)| {
                    (
                        id.clone(),
                        Said {
                            evidence: Vec::new(),
                            ..said.clone()
                        },
                    )
                })
                .collect();
            proptest::prop_assert_eq!(&from_tap(&tap::document(record))?, &without_evidence);
            let directory = tempfile::Builder::new()
                .prefix("atomos-record-formats-")
                .tempdir()
                .expect("a directory of the test's own");
            let events = streamed(record, directory.path());
            proptest::prop_assert_eq!(
                atomos_report_oracles::stream::read(&events),
                Ok(atomos_report_oracles::stream::Ended::Complete)
            );
            proptest::prop_assert_eq!(&from_events(&events), &recorded);
            Ok(())
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            #[test]
            fn every_format_says_the_same_ids_outcomes_and_places(record in records()) {
                agreed(&record)?;
            }
        }

        /// What a person's suite's report says of each case once atomos's
        /// own readers read it back (`atomos-suite-report`, decision 0277
        /// §5): its name and outcome, in the order the document holds them,
        /// and whether it says the run was incomplete.
        fn imported(document: &str) -> (Vec<(String, Imported)>, bool) {
            let read = atomos_suite_report::read(document.as_bytes())
                .unwrap_or_else(|refusal| panic!("{}\n{document}", atomos_error::said(&refusal)));
            (
                read.cases
                    .into_iter()
                    .map(|case| (case.name, case.outcome))
                    .collect(),
                read.incomplete.is_some(),
            )
        }

        /// An outcome as a format's status says it, imported: passed, failed,
        /// or -- skipped, or neither (CTRF's `other`) -- skipped.
        fn as_imported(outcome: crate::testing::record::Outcome) -> Imported {
            match outcome.status() {
                "passed" => Imported::Passed,
                "failed" => Imported::Failed,
                _ => Imported::Skipped,
            }
        }

        /// The record written in each format a suite's report may be and
        /// read back by the readers a suite's report is imported with.
        fn round_tripped(record: &Record) -> Result<(), TestCaseError> {
            // CTRF: one test an entry, in the record's order, by its name.
            let (cases, incomplete) = imported(&ctrf::document(record));
            let expected: Vec<(String, Imported)> = record
                .entries
                .iter()
                .map(|entry| (entry.name(), as_imported(entry.outcome)))
                .collect();
            proptest::prop_assert_eq!(&cases, &expected);
            proptest::prop_assert!(!incomplete);
            // TAP: a point an entry, by its test's id; a fault bails out,
            // which leaves the run incomplete.
            let (cases, incomplete) = imported(&tap::document(record));
            let expected: Vec<(String, Imported)> = record
                .entries
                .iter()
                .map(|entry| (entry.test_id(), as_imported(entry.outcome)))
                .collect();
            proptest::prop_assert_eq!(&cases, &expected);
            proptest::prop_assert_eq!(incomplete, !record.faults.is_empty());
            // JUnit: a case an entry, by its class and name, a suite a
            // machine in the machines' order -- and an error case a fault.
            let (mut cases, incomplete) = imported(&junit::document(record));
            let mut expected: Vec<(String, Imported)> = record
                .entries
                .iter()
                .map(|entry| {
                    (
                        format!("{}.{}.{}", entry.machine, entry.family(), entry.name()),
                        as_imported(entry.outcome),
                    )
                })
                .chain(
                    record
                        .faults
                        .iter()
                        .map(|fault| (format!("{0}.{0}", fault.machine), Imported::Failed)),
                )
                .collect();
            cases.sort_by(|one, other| one.0.cmp(&other.0));
            expected.sort_by(|one, other| one.0.cmp(&other.0));
            proptest::prop_assert_eq!(&cases, &expected);
            proptest::prop_assert!(!incomplete);
            Ok(())
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]

            /// Requirement: decision 0277 §5 and §6 -- a suite's report in
            /// JUnit's XML, CTRF or TAP is read by atomos's own readers, and
            /// atomos's record writes the same three. Technique: property
            /// over generated records, a round trip. Oracle: the invariant
            /// that each format's own words for an outcome (CTRF's status,
            /// JUnit's `failure`/`skipped`, TAP's `not ok`/`# SKIP`) are what
            /// is read back, for every entry and fault.
            #[test]
            fn every_report_atomos_writes_reads_back_as_a_suite_s_report(record in records()) {
                round_tripped(&record)?;
            }
        }

        #[test]
        fn every_format_says_the_same_of_entries_with_least_in_them() {
            // Technique: boundary values (`least`), which the
            // property reaches by chance and the coverage run, which skips
            // it, never. Oracle: each format's reading, as the property's.
            let run = super::kept_run();
            let record = super::least(run.path());
            let found = &record.entries[2];
            agreed(&record).expect("agreed");
            // CTRF's assertion failure of a value found alone: its actual
            // value, nothing expected and no message.
            assert_eq!(
                ctrf::assertion_failure(found),
                Some(serde_json::json!({ "actual": "1" }))
            );
            assert!(tap::document(&record).contains("ok 2 - gw/base:skipped # SKIP not built\n"));
            // JUnit's case of a claim with no place has neither file nor
            // line, and a skip with no reason says only the outcome; how
            // the whole reads is xmllint's to say (`junit.rs`).
            let junit = junit::document(&record);
            let bare = junit
                .lines()
                .find(|line| line.contains("name=\"base:bare\""))
                .expect("a case of its own");
            assert!(
                !bare.contains(" file=") && !bare.contains(" line="),
                "{bare}"
            );
            assert!(
                junit.contains("<skipped message=\"not built\"/>"),
                "{junit}"
            );
        }
    }
}
