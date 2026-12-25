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
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use anyhow::{Context as _, Error, bail};
use atomos_config::coverage::record::{self as surface, Connection};
use atomos_hardware::free;
use atomos_syscall_process::processor_ticks::Ticks;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};
use atomos_test_world::answer::{Answer as Line, Said, Speaker, Taken, Verdict};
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
    /// could not be broken, failed while broken but not as its fault makes
    /// it fail (M3.226), or did not hold again once mended.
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

    /// How a person reads it ([`atomos_output::Outcome`]'s one
    /// vocabulary): the one map of the record's words onto it, which the
    /// reasons the reports carry say it in -- `not asked: ...`.
    pub(crate) const fn told(self) -> atomos_output::Outcome {
        match self {
            Self::Held => atomos_output::Outcome::Held,
            Self::Failed => atomos_output::Outcome::Failed,
            Self::NotAsked => atomos_output::Outcome::NotAsked,
            Self::NotBuilt => atomos_output::Outcome::NotBuilt,
            Self::HeldWhileBroken => atomos_output::Outcome::HeldWhileBroken,
            Self::NotBreakable => atomos_output::Outcome::NotBreakable,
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
    /// The column, counted from one in characters; none for a default
    /// nobody wrote.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) column: Option<u64>,
    /// That the claims file said no origin `Origin`'s one reader reads: the
    /// text kept whole as the field, of no file, line or column -- never
    /// taken for a default.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(crate) unread: bool,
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
    /// A machine's serial console: the daemon's lines, the kernel's and the
    /// journal's.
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
            Self::SerialLog | Self::ProviderLog => "text/plain",
            Self::Capture => "application/vnd.tcpdump.pcap",
        }
    }
}

/// What was asked of a claim, or its raw answer, as the record holds it
/// (decision 0277 §6, roadmap M0.268): `{"text": ...}` whole, or
/// `{"length": <bytes>, "sha256": "<hexadecimal>"}` -- the daemon's line's
/// two forms (`atomos_test_world::answer::Said`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Bytes(pub(crate) Said);

impl Bytes {
    /// Its words in a report that has no structure for it: the text, or
    /// `<bytes> sha256:<hexadecimal>`; and whether it is its digest.
    pub(crate) fn written(&self) -> (String, bool) {
        (self.0.written(), matches!(self.0, Said::Digest { .. }))
    }
}

impl Serialize for Bytes {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        match &self.0 {
            Said::Whole(text) => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("text", text)?;
                map.end()
            }
            Said::Digest { length, .. } => {
                let written = self.0.written();
                let hexadecimal = written.rsplit_once(':').map_or("", |(_, hex)| hex);
                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry("length", length)?;
                map.serialize_entry("sha256", hexadecimal)?;
                map.end()
            }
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
    /// What the machine's host took from it meanwhile, as the daemon that
    /// answered said it: of a claim that did not hold, on a virtual machine
    /// (roadmap M0.649). Read beside the run's [`Record::host`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) host_took: Option<HostTook>,
    /// What was asked, as the daemon that answered says it: the claim's
    /// fields, a tab between two (roadmap M0.268).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) asked: Option<Bytes>,
    /// The raw answer a claim that held was drawn from, as the daemon that
    /// answered says it. Untrusted: it is what the machine under test said.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) raw: Option<Bytes>,
    /// When its verdict was given, in milliseconds since the Unix epoch by
    /// the answerer's clock.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) at_ms: Option<u64>,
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

/// What a machine's host took from it while a claim was asked, in
/// milliseconds, as the daemon that answered said it
/// (`atomos_test_world::answer::Taken`): its processors' steal, and the
/// time every one of them stood still, accounted to nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct HostTook {
    /// The steal time of every processor together.
    pub(crate) steal_ms: u64,
    /// The time every processor stood still, steal not among it.
    pub(crate) unaccounted_ms: u64,
}

impl From<Taken> for HostTook {
    fn from(taken: Taken) -> Self {
        Self {
            steal_ms: taken.steal,
            unaccounted_ms: taken.unaccounted,
        }
    }
}

/// The run's host's own load since the run began, as its kernel accounts
/// it (`/proc/stat`, read under its root by `atomos_hardware::free`): beside
/// what each machine's host took from it ([`HostTook`]), what the host that
/// ran them did meanwhile. Its processors' ticks -- hundredths of a second
/// -- in every state, in work (steal among it), and as steal its own host
/// took, where it is a virtual machine itself: the share of them busy,
/// times its processors, is how many were busy on average (roadmap
/// M0.649).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct HostLoad {
    /// Its processors, the lines `cpu<N>`.
    pub(crate) processors: u64,
    /// Every tick of every processor since the run began.
    pub(crate) ticks: u64,
    /// Those in work, steal among them.
    pub(crate) busy_ticks: u64,
    /// Those its own host took as steal.
    pub(crate) steal_ticks: u64,
}

/// What the run's host had accounted at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HostAccounted {
    ticks: Ticks,
    steal: u64,
}

impl HostAccounted {
    /// The host's under `root` now, where its kernel says it: both
    /// figures of one reading of `/proc/stat`.
    fn now(root: &Path) -> Option<Self> {
        let (ticks, accounted) = free::processors_read(root).ok()?;
        Some(Self {
            ticks,
            steal: accounted.steal,
        })
    }

    /// The load from this moment to `then`, a later one of the same host:
    /// none where they are no such two.
    fn load_until(self, then: Self) -> Option<HostLoad> {
        (self.ticks.processors == then.ticks.processors).then_some(())?;
        Some(HostLoad {
            processors: then.ticks.processors,
            ticks: then.ticks.all.checked_sub(self.ticks.all)?,
            busy_ticks: then.ticks.busy.checked_sub(self.ticks.busy)?,
            steal_ticks: then.steal.checked_sub(self.steal)?,
        })
    }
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
    /// The host's own load from the run's start to when it was last
    /// written, where its kernel said it both times.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) host: Option<HostLoad>,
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
            host: None,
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
    /// What the first round asked of each claim, by its id, as its entry
    /// says it: what the breaking run's entry of the claim says was asked.
    /// Filled as the first round's entries are made.
    asked: RefCell<BTreeMap<String, Bytes>>,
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
            asked: RefCell::new(BTreeMap::new()),
        }
    }

    /// The place an origin of the claims file says (`docs/boot/testd.md`),
    /// read as atomos-config's [`Origin`](atomos_config::expectations::Origin)
    /// reads it: its file -- the project's where it says so -- its field,
    /// line and column, the first declaration's where several decide the
    /// claim. A text that is no origin is said whole, as its field, of no
    /// file, line or column, and marked unread.
    pub(crate) fn place(&self, origin: &str) -> Place {
        let read = origin.parse::<atomos_config::expectations::Origin>().ok();
        let in_project = read
            .as_ref()
            .is_some_and(atomos_config::expectations::Origin::in_project);
        let file = if in_project {
            self.project.as_ref()
        } else {
            self.file.as_ref()
        }
        .map(|file| file.display().to_string());
        let at = read
            .as_ref()
            .and_then(atomos_config::expectations::Origin::place);
        Place {
            file: file.filter(|_| read.is_some()),
            field: read
                .as_ref()
                .map_or(origin, atomos_config::expectations::Origin::field)
                .to_owned(),
            line: at.map(|at| at.line),
            column: at.map(|at| at.column),
            unread: read.is_none(),
        }
    }

    /// The files kept of `asker`'s answers in `phase` that are there now:
    /// the daemon's console where a daemon answered, and every card's
    /// frames and every provider's log where the answer is about what
    /// crossed the wires -- the prober's or the run's. None where nobody
    /// answered.
    fn evidence(&self, phase: Phase, asker: Option<Asker>, id: &str) -> Vec<Evidence> {
        // A test of steps' -- and each step's -- in the test's own world,
        // where it was asked, and its last check broken (decision 0277 §3).
        let at = match (self.world_of(id), phase) {
            (Some(world), _) => world,
            (None, Phase::Breaking) => self.run.join("broken"),
            (None, Phase::First | Phase::After(_)) => self.run.clone(),
        };
        // The breaking run's both: the prober breaks what it asks while it
        // asks, and the machine says how each came out.
        let consoles: &[&str] = match (phase, asker) {
            (Phase::Breaking, _) => &["image.serial.log", "prober.serial.log"],
            (_, Some(Asker::Machine)) => &["image.serial.log"],
            (_, Some(Asker::Prober)) => &["prober.serial.log"],
            (_, Some(Asker::Run)) => &[report::RUN_CONSOLE],
            (_, None) => &[],
        };
        let mut kept: Vec<Evidence> = consoles
            .iter()
            .map(|console| at.join(console))
            .filter(|path| path.is_file())
            .map(|path| Evidence {
                what: Kept::SerialLog,
                path,
            })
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
            host_took: None,
            asked: None,
            raw: None,
            at_ms: None,
            evidence: Vec::new(),
            rerun: self.rerun.clone(),
            verifies: Vec::new(),
        }
    }

    /// `entry` as `line` answered it: who said it, from where, the values
    /// and how long it took, and its evidence -- what was asked, the raw
    /// answer and when; its kind where the claims file named none.
    fn said(entry: Entry, line: &Line) -> Entry {
        Entry {
            asked_by: Some(match line.speaker {
                Speaker::Machine => Asker::Machine,
                Speaker::Prober => Asker::Prober,
                Speaker::Run => Asker::Run,
            }),
            from: line.from.clone(),
            duration_ms: line.took,
            host_took: line.taken.map(HostTook::from),
            expected: line.expected.clone(),
            found: line.found.clone(),
            kind: entry.kind.or_else(|| line.kind.clone()),
            asked: line.asked.clone().map(Bytes),
            raw: line.raw.clone().map(Bytes),
            at_ms: line.at,
            ..entry
        }
    }

    /// The world of its own the test of steps `id` names -- the test's, or
    /// one of its steps' -- was taken in, where the run took one.
    fn world_of(&self, id: &str) -> Option<PathBuf> {
        let named = id.strip_prefix(atomos_config::expectations::OPERATORS_TEST)?;
        let name = named.split_once('/').map_or(named, |(test, _)| test);
        let world = self.run.join(super::steps::WORLDS).join(name);
        world.is_dir().then_some(world)
    }

    /// The evidence of `entry`, where it failed -- a run is kept only then,
    /// and a file of one taken away would be named for nothing.
    fn evidenced(&self, entry: Entry) -> Entry {
        if entry.outcome.status() != "failed" {
            return entry;
        }
        Entry {
            evidence: self.evidence(entry.phase, entry.asked_by, &entry.id),
            ..entry
        }
    }

    /// The first round's entries: each claim the image carries, as the run
    /// answered it.
    pub(crate) fn first(&self, claims: &[Claim]) -> Vec<Entry> {
        let first: Vec<Entry> = claims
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
                    // Not judged is no pass: recorded as what did not hold,
                    // and why.
                    Answer::Unjudged(why) => (Outcome::Failed, format!("not judged: {why}")),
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
            .collect();
        self.asked.borrow_mut().extend(
            first
                .iter()
                .filter_map(|entry| Some((entry.id.clone(), entry.asked.clone()?))),
        );
        first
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
                // The first round's evidence is not this round's: what was
                // asked, the raw answer and when are the round's own line's,
                // and none where it said none.
                let again = Entry {
                    phase: Phase::After(word),
                    evidence: Vec::new(),
                    reason: String::new(),
                    asked: None,
                    raw: None,
                    at_ms: None,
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
            .map(|claim| self.came((&claim.id, &claim.origin, kind(&claim.id)), claim))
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

    /// The breaking run's entry of one claim, as it came out, `came`: with
    /// its evidence -- what was asked, as the first round's entry of it says
    /// it, the breaking run's verdict as its raw answer, and when the run
    /// said it.
    fn came(&self, claim: (&str, &str, Option<&str>), came: &BrokenClaim) -> Entry {
        let asked = self.asked.borrow().get(claim.0).cloned();
        let (outcome, word, why) = match &came.broken {
            Broken::Failed(why) => (Outcome::Held, "failed while broken", why),
            Broken::Held(why) => (Outcome::HeldWhileBroken, "held while broken", why),
            Broken::Unproven(why) => (
                Outcome::Failed,
                "failed while broken, but not as its breaker planted",
                why,
            ),
            Broken::Unmended(why) => (Outcome::Failed, "did not hold again once mended", why),
            Broken::Unheld(why) => (
                Outcome::Failed,
                "did not hold before anything was broken",
                why,
            ),
            Broken::Unjudged(why) => (
                Outcome::Failed,
                "was not judged before anything was broken",
                why,
            ),
            Broken::None(why) => (Outcome::NotBreakable, "nothing broke it", why),
        };
        let said = if why.is_empty() {
            word.to_owned()
        } else {
            format!("{word}: {why}")
        };
        // The breaking run is the machine's own daemon's.
        self.evidenced(Entry {
            outcome,
            reason: why.clone(),
            asked_by: Some(Asker::Machine),
            asked,
            raw: Some(Bytes(report::said_value(&said))),
            at_ms: came.at,
            host_took: came.taken.map(HostTook::from),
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
                .or_else(|| report::suite_of(id).and_then(|suite| kinds.get(suite)))
                .map(String::as_str)
        };
        if phase == Phase::Breaking {
            let claim = report::broken(line)?;
            return Some(self.came((&claim.id, &claim.origin, kind(&claim.id)), &claim));
        }
        let said = Line::read(line)?;
        let (outcome, reason) = match said.verdict {
            Verdict::Ok => (Outcome::Held, said.reason.clone()),
            Verdict::Failed => (Outcome::Failed, said.reason.clone()),
            Verdict::Unbuilt => (Outcome::NotBuilt, said.reason.clone()),
            Verdict::Unjudged => (Outcome::Failed, format!("not judged: {}", said.reason)),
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
/// one about what is not built, or one that says the refusal it provokes.
pub(crate) fn kinds(claims: &str) -> BTreeMap<String, String> {
    claims
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            let kind = inner_kind(fields.get(3..)?)?;
            Some(((*fields.first()?).to_owned(), kind.to_owned()))
        })
        .collect()
}

/// The kind of a claim's line from its fields after its id, level and
/// origin: the claim's inside one, through every `unbuilt` and why, every
/// `provoking` and its refusal's three fields, and every `once-started`,
/// its unit and its seconds around it (docs/boot/testd.md) -- a claim may
/// declare several refusals, each around the next. None where there are no
/// fields.
pub(crate) fn inner_kind<'a>(mut fields: &[&'a str]) -> Option<&'a str> {
    loop {
        fields = match fields {
            ["unbuilt", _, inner @ ..]
            | ["provoking", _, _, _, inner @ ..]
            | [atomos_test_world::patience::ONCE_STARTED, _, _, inner @ ..]
                if !inner.is_empty() =>
            {
                inner
            }
            [kind, ..] => return Some(*kind),
            [] => return None,
        };
    }
}

/// The record of a run as it is made, and the reports asked for, each
/// written from it: the events as they happen, the others whole each time
/// the record grows -- so that a run stopped midway leaves every report as
/// it was when it stopped, and a project's run one record of all its
/// machines, each machine's entries together whichever of its machines'
/// tests ran at once (roadmap M0.146): what each says is taken in whole,
/// under one lock, a test at a time.
pub(crate) struct Recording {
    reports: Vec<Report>,
    made: Mutex<Made>,
}

/// What a [`Recording`] has made so far.
struct Made {
    record: Record,
    /// What the run saw of each machine's surface: the ports that took a
    /// connection while a test of the project's was asked, by the test.
    surface: surface::Record,
    /// What a coverage run recorded of the code of every service it
    /// measured, the project's own files joined over every machine
    /// (decision 0277 §9): what the LCOV and Cobertura reports say.
    code: atomos_code_coverage::Coverage,
    streams: Vec<stream::Stream>,
    /// What the streams said of a claim as it was heard, not yet taken into
    /// the record, by its test's id: the entry its last attempt said, and
    /// that attempt's number.
    pending: BTreeMap<String, (Entry, u32)>,
    /// The tests whose execution the streams ended, by their ids: each
    /// once.
    ended: BTreeSet<String>,
    /// Why the stream could not be written as a line was heard, where it
    /// could not.
    unwritten: Option<anyhow::Error>,
    /// What the run's host had accounted as the run began, where its kernel
    /// said it.
    host_began: Option<HostAccounted>,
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
            made: Mutex::new(Made {
                record: Record::begun(&run, started),
                surface: surface::Record::default(),
                code: atomos_code_coverage::Coverage::default(),
                streams,
                pending: BTreeMap::new(),
                ended: BTreeSet::new(),
                unwritten: None,
                host_began: HostAccounted::now(Path::new("/")),
            }),
        })
    }

    /// What it has made so far, held for this caller alone: a test that
    /// panicked while it held it left it as whole as its last step did.
    fn made(&self) -> MutexGuard<'_, Made> {
        self.made.lock().unwrap_or_else(PoisonError::into_inner)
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
        let made = &mut *self.made();
        let id = entry.test_id();
        if made.ended.contains(&id) {
            return;
        }
        let attempt = match made.pending.get(&id) {
            Some((said, _)) if *said == entry => return,
            Some((_, attempt)) => attempt + 1,
            None => 1,
        };
        let now = SystemTime::now();
        let written = made.streamed(|stream| stream.attempt(&entry, attempt, now));
        made.pending.insert(id, (entry, attempt));
        if let Err(error) = written {
            made.unwritten.get_or_insert(error);
        }
    }

    /// `entries` taken into the record, each concluded by the event
    /// streams, and every other report written again.
    ///
    /// # Errors
    ///
    /// A report that cannot be written.
    pub(crate) fn add(&self, entries: Vec<Entry>) -> Result<(), Error> {
        let made = &mut *self.made();
        made.unwritten()?;
        let now = SystemTime::now();
        for entry in &entries {
            made.concluded(entry, now)?;
        }
        made.taken_in(entries);
        made.stamped(now);
        self.written(made)
    }

    /// What stopped `machine`'s test, taken into the record and said by
    /// the event streams, after what was heard of its claims before it.
    ///
    /// # Errors
    ///
    /// A report that cannot be written.
    pub(crate) fn fault(&self, machine: &str, message: &str) -> Result<(), Error> {
        let made = &mut *self.made();
        made.unwritten()?;
        let fault = Fault {
            machine: machine.to_owned(),
            message: message.to_owned(),
        };
        let now = SystemTime::now();
        made.settled(Some(machine), now)?;
        made.streamed(|stream| stream.fault(&fault, now))?;
        made.record.faults.push(fault);
        // Each machine's faults together, as its entries are.
        made.record
            .faults
            .sort_by(|one, other| one.machine.cmp(&other.machine));
        made.stamped(now);
        self.written(made)
    }

    /// Whether nothing of the run was recorded yet: no claim heard or
    /// taken in, and no fault.
    pub(crate) fn untouched(&self) -> bool {
        let made = self.made();
        made.record.entries.is_empty() && made.record.faults.is_empty() && made.pending.is_empty()
    }

    /// Whether `machine` has a claim that failed, in the record or as it
    /// was last heard: what a failed test of it says why by.
    pub(crate) fn failed(&self, machine: &str) -> bool {
        let failed = |entry: &Entry| entry.machine == machine && entry.outcome.status() == "failed";
        let made = self.made();
        made.record.entries.iter().any(failed)
            || made.pending.values().any(|(entry, _)| failed(entry))
    }

    /// The run ended: what was heard and not taken in since taken in, the
    /// event streams closed, and every other report written a last time.
    ///
    /// # Errors
    ///
    /// A report that cannot be written.
    pub(crate) fn finished(&self) -> Result<(), Error> {
        let made = &mut *self.made();
        made.unwritten()?;
        let now = SystemTime::now();
        made.settled(None, now)?;
        made.stamped(now);
        for mut stream in std::mem::take(&mut made.streams) {
            stream.closed(&made.record, now)?;
        }
        self.written(made)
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
        let made = &mut *self.made();
        made.surface = std::mem::take(&mut made.surface).joined(connections);
        self.written(made)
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
        let made = &mut *self.made();
        made.surface = std::mem::take(&mut made.surface).measured(services);
        made.code = made.code.join(code);
        self.written(made)
    }

    /// Every report but the event stream, written whole from what `made`
    /// holds.
    fn written(&self, made: &Made) -> Result<(), Error> {
        for report in &self.reports {
            let text = match report.format {
                ReportFormat::Ctrf => ctrf::document(&made.record),
                ReportFormat::Junit => junit::document(&made.record),
                ReportFormat::Tap => tap::document(&made.record),
                ReportFormat::Coverage => made.surface.json(),
                ReportFormat::Lcov => atomos_code_coverage::lcov::tracefile(&made.code)
                    .with_context(|| {
                        format!("writing the lcov report to {}", report.file.display())
                    })?,
                ReportFormat::Cobertura => atomos_code_coverage::cobertura::document(
                    &made.code,
                    atomos_version::STATED,
                    made.record.started_ms,
                )
                .with_context(|| {
                    format!("writing the cobertura report to {}", report.file.display())
                })?,
                // The event stream is written as each event happens; the
                // findings by the command, from what it said.
                ReportFormat::Events | ReportFormat::Sarif => continue,
            };
            report_written(&report.file, report.format, &text)?;
        }
        Ok(())
    }

    /// The record as it is now.
    #[cfg(test)]
    pub(crate) fn record(&self) -> Record {
        self.made().record.clone()
    }
}

impl Made {
    /// The record stamped as written `now`: when, and the host's own load
    /// since the run began ([`HostLoad`]).
    fn stamped(&mut self, now: SystemTime) {
        self.record.stopped_ms = milliseconds(now);
        self.record.host = self
            .host_began
            .zip(HostAccounted::now(Path::new("/")))
            .and_then(|(began, now)| began.load_until(now));
    }

    /// `said` by every event stream.
    fn streamed(
        &mut self,
        said: impl Fn(&mut stream::Stream) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.streams.iter_mut().try_for_each(said)
    }

    /// `entry`, the record's last word on its claim, said by the event
    /// streams: an attempt of its own where the last said otherwise or none
    /// was said, and its execution's end -- once.
    fn concluded(&mut self, entry: &Entry, now: SystemTime) -> Result<(), Error> {
        let id = entry.test_id();
        if !self.ended.insert(id.clone()) {
            return Ok(());
        }
        let said = self.pending.remove(&id);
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
    fn unwritten(&mut self) -> Result<(), Error> {
        match self.unwritten.take() {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// `entries` taken into the record, after every earlier one of their
    /// machines and before every later machine's: each machine's entries
    /// together, in the order they were taken in, and the machines in the
    /// order of their names -- the same record whichever of their tests
    /// ran at once.
    fn taken_in(&mut self, entries: Vec<Entry>) {
        self.record.entries.extend(entries);
        self.record
            .entries
            .sort_by(|one, other| one.machine.cmp(&other.machine));
    }

    /// What was heard of `machine`'s claims -- of every machine's, where
    /// none is named -- and not taken into the record since, taken in as
    /// it was last heard: what a test stopped midway answered.
    fn settled(&mut self, machine: Option<&str>, now: SystemTime) -> Result<(), Error> {
        let heard: Vec<Entry> = self
            .pending
            .values()
            .filter(|(entry, _)| machine.is_none_or(|machine| entry.machine == machine))
            .map(|(entry, _)| entry.clone())
            .collect();
        for entry in &heard {
            self.concluded(entry, now)?;
        }
        self.taken_in(heard);
        Ok(())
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
    /// into the record.
    ///
    /// # Errors
    ///
    /// A report that cannot be written.
    pub(crate) fn broken(
        &self,
        broken: &[BrokenClaim],
        unbroken: &BTreeMap<String, String>,
        claims: &str,
    ) -> Result<(), Error> {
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
mod tests;
