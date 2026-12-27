// SPDX-License-Identifier: Apache-2.0

//! The record of a test run (decision 0277 §6), as `atomos test` makes it:
//! one entry for each claim in each phase it was asked in -- the one
//! record of a claim's verdict, `atomos-test-record`'s -- built as the
//! answers arrive, and the reports asked for, each written from it in the
//! form the person chose (`--report`): CTRF, JUnit, TAP or CTRF Stream's
//! events ([`Recording`]); and beside it what the run saw of each machine's
//! surface, the reach record (decision 0277 §9).
//!
//! An entry says what a person or an agent needs to act on a claim without
//! reading a console: its stable id, the machine, whose it is -- the
//! project's own `tests:` or atomos's derivation -- the kind of check, the
//! place it was declared (file, field, line and column), the phase, the
//! verdict from the one closed set ([`Verdict`]), why, the values expected
//! and found where the kind has them, who asked it and from which network,
//! how long asking took, the files kept of it, and the command that runs
//! the machine's test again. The record's type, its vocabulary and its
//! forms are the hardware harness's and the CI's driver's too: here is only
//! where a run's answers become entries, and which form is written where.
//!
//! The record's type is built to be the `result` of `atomos test` under the
//! global `--json` (roadmap M3.19), which the command-line standard's order
//! puts after its enforcement and its exit codes (Q-501): serialisable,
//! with closed enums whose words are its schema's.

mod stream;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use anyhow::{Context as _, Error, bail};
use atomos_config::reach::record::{self as surface, Connection};
use atomos_syscall_process::replacement::{Attributes, Existing, replace};
use atomos_test_record::{
    Asker, Attachment, Conclusion, Entry, Fault, Kept, Phase, Place, Record, Status, Tool, Verdict,
    Whose, ctrf, junit, milliseconds, tap,
};
use atomos_test_world::answer::{self, Answer as Line, Speaker};

use super::report::{self, Broken, BrokenClaim, Claim};
use crate::command_line::arguments::{Report, ReportFormat};

/// The program a run's record names as its maker: `atomos test`, at the
/// version it states.
pub(crate) fn tool() -> Tool {
    Tool {
        name: "atomos test".to_owned(),
        version: atomos_version::STATED.to_owned(),
    }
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
    fn attachments(&self, phase: &Phase, asker: Option<Asker>) -> Vec<Attachment> {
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
        let mut kept: Vec<Attachment> = machines
            .iter()
            .flat_map(|machine| {
                [
                    (Kept::DaemonLog, format!("{machine}.testd.log")),
                    (Kept::SerialLog, format!("{machine}.serial.log")),
                ]
            })
            .map(|(what, file)| Attachment {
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
                kept.extend(paths.map(|path| Attachment { what, path }));
            }
        }
        kept
    }

    /// The entry of the claim `id` from `origin`, of `kind`, in `phase`.
    fn entry(&self, (id, origin, kind): (&str, &str, Option<&str>), phase: Phase) -> Entry {
        Entry {
            conclusion: Conclusion::new(id, Verdict::NotAsked, ""),
            machine: self.name.clone(),
            whose: if report::operators(id) {
                Whose::Project
            } else {
                Whose::Atomos
            },
            kind: kind.map(str::to_owned),
            place: self.place(origin),
            phase,
            expected: None,
            found: None,
            asked_by: None,
            from: None,
            duration_ms: None,
            attachments: Vec::new(),
            rerun: self.rerun.clone(),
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

    /// The files kept of `entry`, where it failed -- a run is kept only
    /// then, and a file of one taken away would be named for nothing.
    fn attached(&self, entry: Entry) -> Entry {
        if entry.verdict().status() != Status::Failed {
            return entry;
        }
        Entry {
            attachments: self.attachments(&entry.phase, entry.asked_by),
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
                let entry = entry.concluded(claim.answer.verdict, &claim.answer.reason);
                let entry = match &claim.said {
                    Some(line) => Self::said(entry, line),
                    // What the run answered itself.
                    None if matches!(claim.answer.verdict, Verdict::Held | Verdict::Failed) => {
                        Entry {
                            asked_by: Some(Asker::Run),
                            ..entry
                        }
                    }
                    None => entry,
                };
                self.attached(entry)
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
            .filter(|line| line.verdict != answer::Verdict::Elsewhere)
        {
            let failed_before = lines
                .get(&line.id)
                .is_some_and(|known| known.verdict != answer::Verdict::Ok);
            if !failed_before {
                lines.insert(line.id.clone(), line);
            }
        }
        first
            .iter()
            .filter(|entry| {
                entry.verdict() == Verdict::Held
                    && matches!(entry.asked_by, Some(Asker::Machine | Asker::Prober))
            })
            .map(|held| {
                let claim = &held.conclusion.claim;
                let again = Entry {
                    phase: Phase::After(word.to_owned()),
                    attachments: Vec::new(),
                    ..held.clone()
                }
                .concluded(Verdict::Held, "");
                let again = match lines.get(claim) {
                    Some(line) => Self::said(again, line),
                    None => again,
                };
                let again = if lost.contains(claim) {
                    let reason = match lines.get(claim) {
                        Some(line)
                            if line.verdict != answer::Verdict::Ok && !line.reason.is_empty() =>
                        {
                            line.reason.as_str()
                        }
                        _ => "it did not hold again",
                    };
                    again.concluded(Verdict::Failed, reason)
                } else {
                    Entry {
                        expected: None,
                        found: None,
                        ..again
                    }
                };
                self.attached(again)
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
            self.entry((id, origin, kind(id)), Phase::Breaking)
                .concluded(Verdict::NotAsked, why)
        }));
        entries
    }

    /// The breaking run's entry of one claim, as it came out.
    fn came(&self, claim: (&str, &str, Option<&str>), came: &Broken) -> Entry {
        let (verdict, reason) = match came {
            Broken::Failed(why) => (Verdict::Held, why),
            Broken::Held(why) => (Verdict::HeldWhileBroken, why),
            Broken::Unmended(why) => (Verdict::Failed, why),
            Broken::None(why) => (Verdict::NotBreakable, why),
        };
        // The breaking run is the machine's own daemon's.
        self.attached(Entry {
            asked_by: Some(Asker::Machine),
            ..self
                .entry(claim, Phase::Breaking)
                .concluded(verdict, reason)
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
            return Some(self.came((&claim.id, &claim.origin, kind(&claim.id)), &claim.broken));
        }
        let said = Line::read(line)?;
        let verdict = Verdict::answered(said.verdict)?;
        let reason = match said.verdict {
            answer::Verdict::Skipped => report::unasked(&said),
            _ => said.reason.clone(),
        };
        let entry = self
            .entry((&said.id, &said.origin, kind(&said.id)), phase)
            .concluded(verdict, &reason);
        Some(self.attached(Self::said(entry, &said)))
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
    streams: RefCell<Vec<stream::Events>>,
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
            .map(|report| stream::Events::begun(&report.file, &run, now))
            .collect::<Result<Vec<_>, Error>>()?;
        Ok(Self {
            reports: reports.to_vec(),
            record: RefCell::new(Record::begun(&run, tool(), started)),
            surface: RefCell::new(surface::Record::default()),
            streams: RefCell::new(streams),
            pending: RefCell::new(BTreeMap::new()),
            ended: RefCell::new(BTreeSet::new()),
            unwritten: RefCell::new(None),
        })
    }

    /// `said` by every event stream.
    fn streamed(
        &self,
        said: impl Fn(&mut stream::Events) -> Result<(), Error>,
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
    fn ended_with(&self, entry: &Entry, now: SystemTime) -> Result<(), Error> {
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
            self.ended_with(entry, now)?;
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
            self.ended_with(entry, now)?;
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
        let failed =
            |entry: &Entry| entry.machine == machine && entry.verdict().status() == Status::Failed;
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

    /// Whether a reach record is asked for: what the run saw of each
    /// machine's surface, read from its captures only then.
    pub(crate) fn surveys(&self) -> bool {
        self.reports
            .iter()
            .any(|report| report.format == ReportFormat::Reach)
    }

    /// `connections` a machine's ports took, taken into the reach record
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

    /// Every report but the event stream, written whole from the record.
    fn written(&self) -> Result<(), Error> {
        let record = self.record.borrow();
        for report in &self.reports {
            let text = match report.format {
                ReportFormat::Ctrf => ctrf::document(&record),
                ReportFormat::Junit => junit::document(&record),
                ReportFormat::Tap => tap::document(&record),
                ReportFormat::Reach => self.surface.borrow().json(),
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
    pub(crate) fn listening<'b>(&'b self, phase: &'b Phase) -> Option<Listening<'b>> {
        self.recording.map(|recording| Listening {
            recording,
            subject: &self.subject,
            phase,
            kinds: &self.kinds,
        })
    }

    /// Whether the run's reach record is asked for.
    pub(crate) fn surveys(&self) -> bool {
        self.recording.is_some_and(Recording::surveys)
    }

    /// `connections` the machine's ports took, taken into the reach
    /// record, where one is asked for.
    ///
    /// # Errors
    ///
    /// A report that cannot be written.
    pub(crate) fn connected(&self, connections: Vec<Connection>) -> Result<(), Error> {
        self.recording
            .map_or(Ok(()), |recording| recording.connected(connections))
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
    pub(crate) phase: &'a Phase,
    pub(crate) kinds: &'a BTreeMap<String, String>,
}

impl Listening<'_> {
    /// `line`, heard.
    pub(crate) fn heard(&self, line: &str) {
        self.recording
            .heard(self.subject.heard(self.phase.clone(), line, self.kinds));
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
            Answer::failed("no frame crossed lan".to_owned()),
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

    mod verdicts {
        use std::collections::{BTreeMap, BTreeSet};

        use super::super::{Asker, Entry, Kept, Phase, Verdict, Whose, kinds};
        use super::{CLAIMS, answered, kept_run, subject};
        use crate::testing::report::{self, Broken, BrokenClaim};

        /// The reason an entry of this run says, borrowed from it: a run's
        /// entry carries one sentence of evidence at most.
        fn evidence_of(entry: &Entry) -> &str {
            assert!(entry.conclusion.evidence.len() <= 1, "{entry:?}");
            entry.conclusion.evidence.first().map_or("", String::as_str)
        }

        /// The verdict, who asked, the reason and the values of the entry
        /// `id` among `entries`.
        fn of<'a>(entries: &'a [Entry], id: &str) -> &'a Entry {
            entries
                .iter()
                .find(|entry| entry.conclusion.claim == id)
                .unwrap_or_else(|| panic!("{id} is not recorded: {entries:#?}"))
        }

        /// What each claim of the first round came out as: its id, its
        /// verdict, who asked it, from where, how long it took, why, and
        /// the values expected and found.
        type Row = (
            &'static str,
            Verdict,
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
                Verdict::Failed,
                Some(Asker::Machine),
                None,
                Some(3),
                "/proc/sys/net/ipv4/ip_forward holds \"1\"",
                Some("0"),
                Some("1"),
            ),
            (
                "tests:portal",
                Verdict::Held,
                Some(Asker::Prober),
                Some("private"),
                Some(12),
                "",
                None,
                None,
            ),
            (
                "system:hostname/live",
                Verdict::Held,
                Some(Asker::Machine),
                None,
                Some(1),
                "",
                None,
                None,
            ),
            (
                "dns:reaches/9.9.9.9",
                Verdict::Failed,
                Some(Asker::Machine),
                None,
                Some(2004),
                "nothing answered",
                Some("an address"),
                None,
            ),
            (
                "ssh:reachable/uplink",
                Verdict::NotAsked,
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
                Verdict::NotBuilt,
                Some(Asker::Machine),
                None,
                Some(0),
                "the TPM's seal waits for the installer",
                None,
                None,
            ),
            (
                "time:servers/0",
                Verdict::Held,
                Some(Asker::Machine),
                None,
                Some(8),
                "",
                None,
                None,
            ),
            (
                "output:built/uki",
                Verdict::Held,
                Some(Asker::Run),
                None,
                None,
                "",
                None,
                None,
            ),
            (
                "tests:left",
                Verdict::NotAsked,
                None,
                None,
                None,
                "left out by --leave-out tests:left",
                None,
                None,
            ),
            (
                "wires:crossed/lan",
                Verdict::Failed,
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
        fn every_verdict_of_the_first_round_comes_from_the_daemons_lines() {
            let run = kept_run();
            let subject = subject(run.path());
            let entries = subject.first(&answered());
            let ids: Vec<&str> = entries
                .iter()
                .map(|entry| entry.conclusion.claim.as_str())
                .collect();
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
            for (id, verdict, asked_by, from, took, reason, expected, found) in FIRST_ROUND {
                let entry = of(&entries, id);
                assert_eq!(
                    (
                        entry.verdict(),
                        entry.asked_by,
                        entry.from.as_deref(),
                        entry.duration_ms,
                        evidence_of(entry),
                        entry.expected.as_deref(),
                        entry.found.as_deref(),
                    ),
                    (verdict, asked_by, from, took, reason, expected, found),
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
                assert!(
                    entry.conclusion.requirements.is_empty(),
                    "{id}: nothing names one yet"
                );
            }
            // Every verdict a first round has, reached.
            let reached: BTreeSet<Verdict> = entries.iter().map(Entry::verdict).collect();
            assert_eq!(
                reached,
                BTreeSet::from([
                    Verdict::Held,
                    Verdict::Failed,
                    Verdict::NotAsked,
                    Verdict::NotBuilt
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
                    .attachments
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

        /// Each of the breaking run's `entries` is of its phase, by its id,
        /// and attaches the breaking run's own consoles where it failed;
        /// nothing where it came out as it should, could not be broken, or
        /// nobody broke it.
        fn breaking_ids_and_attachments(entries: &[Entry], run: &std::path::Path) {
            for entry in entries {
                assert_eq!(entry.phase, Phase::Breaking, "{}", entry.conclusion.claim);
                assert_eq!(
                    entry.test_id(),
                    format!("gw/{}@breaking", entry.conclusion.claim),
                    "{}",
                    entry.conclusion.claim
                );
                let kept: Vec<_> = entry.attachments.iter().map(|kept| &kept.path).collect();
                match entry.verdict() {
                    Verdict::HeldWhileBroken | Verdict::Failed => assert_eq!(
                        kept,
                        [
                            &run.join("broken/image.testd.log"),
                            &run.join("broken/image.serial.log"),
                            &run.join("broken/prober.serial.log")
                        ],
                        "{}",
                        entry.conclusion.claim
                    ),
                    _ => assert_eq!(kept, Vec::<&std::path::PathBuf>::new()),
                }
            }
        }

        #[test]
        fn every_verdict_of_the_breaking_run_comes_from_its_lines() {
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
                .map(|(id, origin, broken)| report::broken_line(id, origin, broken) + "\n")
                .collect();
            let broken: Vec<BrokenClaim> = report::every_broken(&said);
            let unbroken = BTreeMap::from([(
                "tests:portal".to_owned(),
                "it is the prober's to ask".to_owned(),
            )]);
            let entries = subject.broken(&broken, &unbroken, CLAIMS);
            let verdicts: BTreeMap<&str, (Verdict, &str)> = entries
                .iter()
                .map(|entry| {
                    (
                        entry.conclusion.claim.as_str(),
                        (entry.verdict(), evidence_of(entry)),
                    )
                })
                .collect();
            assert_eq!(
                verdicts,
                BTreeMap::from([
                    ("tests:forwarding-off", (Verdict::Held, forwarding)),
                    (
                        "system:hostname/live",
                        (Verdict::HeldWhileBroken, "the name was given back at once")
                    ),
                    (
                        "dns:reaches/9.9.9.9",
                        (Verdict::Failed, "it did not hold again")
                    ),
                    (
                        "time:servers/0",
                        (Verdict::NotBreakable, "nothing breaks a server afar")
                    ),
                    (
                        "tests:portal",
                        (Verdict::NotAsked, "it is the prober's to ask")
                    ),
                ])
            );
            breaking_ids_and_attachments(&entries, run.path());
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
            // Every verdict of the record's reached between both runs.
            let first = subject.first(&answered());
            let reached: BTreeSet<Verdict> =
                first.iter().chain(&entries).map(Entry::verdict).collect();
            assert_eq!(
                reached,
                BTreeSet::from([
                    Verdict::Held,
                    Verdict::Failed,
                    Verdict::NotAsked,
                    Verdict::NotBuilt,
                    Verdict::HeldWhileBroken,
                    Verdict::NotBreakable
                ])
            );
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
                    unknown[0].verdict(),
                    unknown[0].kind.as_deref()
                ),
                ("-", None, Verdict::NotAsked, None)
            );
        }

        /// What an entry of a round after a disturbance came out as: its id,
        /// its verdict, why, how long it took and the value found.
        type Again<'a> = (&'a str, Verdict, &'a str, Option<u64>, Option<&'a str>);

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
            let verdicts: Vec<Again<'_>> = after
                .iter()
                .map(|entry| {
                    (
                        entry.conclusion.claim.as_str(),
                        entry.verdict(),
                        evidence_of(entry),
                        entry.duration_ms,
                        entry.found.as_deref(),
                    )
                })
                .collect();
            // Only what held in the first round, and was a daemon's to ask.
            assert_eq!(
                verdicts,
                [
                    (
                        "tests:portal",
                        Verdict::Failed,
                        "it did not hold again",
                        Some(12),
                        None
                    ),
                    ("system:hostname/live", Verdict::Held, "", Some(2), None),
                    (
                        "time:servers/0",
                        Verdict::Failed,
                        "no answer from ntp",
                        Some(5000),
                        Some("none")
                    ),
                ]
            );
            for entry in &after {
                assert_eq!(entry.phase, Phase::After("reset".to_owned()));
                assert_eq!(
                    entry.test_id(),
                    format!("gw/{}@after:reset", entry.conclusion.claim)
                );
                assert_eq!(
                    entry.name(),
                    format!("{} (after:reset)", entry.conclusion.claim)
                );
            }
            let lost_time = of(&after, "time:servers/0");
            assert_eq!(lost_time.expected.as_deref(), Some("an answer"));
            assert_eq!(
                lost_time
                    .attachments
                    .iter()
                    .map(|kept| kept.what)
                    .collect::<Vec<_>>(),
                [Kept::DaemonLog, Kept::SerialLog]
            );
            // The prober's line of the first round is kept as it was, and
            // its evidence is the prober's.
            assert_eq!(
                of(&after, "tests:portal")
                    .attachments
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
                    hostname.verdict(),
                    evidence_of(hostname),
                    hostname.duration_ms
                ),
                (Verdict::Failed, "it timed out", Some(90))
            );
            let time = of(&after, "time:servers/0");
            assert_eq!(
                (time.verdict(), evidence_of(time)),
                (Verdict::Failed, "no answer from ntp")
            );
            assert!(
                after
                    .iter()
                    .all(|entry| entry.phase == Phase::After("delay".to_owned()))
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
                assert_eq!(&entry, of(&first, &entry.conclusion.claim), "{line}");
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
            let line = report::broken_line(
                "system:hostname/live",
                "hostname:4",
                &Broken::Held("given back".to_owned()),
            );
            let entry = subject
                .heard(Phase::Breaking, &line, &kinds)
                .expect("a breaking line");
            assert_eq!(
                (entry.verdict(), entry.kind.as_deref(), entry.phase.clone()),
                (
                    Verdict::HeldWhileBroken,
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
            for (line, verdict, reason) in [
                (
                    "TESTD ok tests:suite/a [tests.report:9:7]\t\ttook=12",
                    Verdict::Held,
                    "",
                ),
                (
                    "TESTD failed tests:suite/b [tests.report:9:7]\texpected 200\ttook=93",
                    Verdict::Failed,
                    "expected 200",
                ),
                (
                    "TESTD skipped tests:suite/c [tests.report:9:7]\tnightly only",
                    Verdict::NotAsked,
                    "the suite skipped it: nightly only",
                ),
                (
                    "TESTD skipped tests:suite [tests.report:9:7]\tthe report holds no case",
                    Verdict::NotAsked,
                    "the report holds no case",
                ),
            ] {
                let entry = subject
                    .heard(Phase::First, line, &suite)
                    .expect("a case's line");
                assert_eq!(
                    (entry.verdict(), evidence_of(&entry), entry.kind.as_deref()),
                    (verdict, reason, Some(report::SUITE)),
                    "{line}"
                );
            }
        }
    }

    mod places {
        use std::path::Path;

        use super::super::{Place, Subject};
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
        }
    }

    mod recording {
        use std::path::{Path, PathBuf};
        use std::time::SystemTime;

        use atomos_syscall_process::replacement::STAGING_PREFIX;
        use serde_json::Value;

        use super::super::{
            Entry, Listening, Phase, Recording, Verdict, entry_of, kinds, report_written, run_id,
        };
        use super::{CLAIMS, IMAGE, answered, kept_run, subject};
        use crate::command_line::arguments::{Report, ReportFormat};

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
                phase: &Phase::First,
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
                recording.record().entries.last().map(Entry::verdict),
                Some(Verdict::HeldWhileBroken)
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
            assert!(unasked.listening(&Phase::First).is_none());
            let first = unasked.first(&answered()).expect("nothing to write");
            assert_eq!(first, subject(run.path()).first(&answered()));
            unasked
                .broken(&[], &std::collections::BTreeMap::new(), CLAIMS)
                .expect("nothing to write");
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
                    .listening(&Phase::Breaking)
                    .is_some_and(|listening| *listening.phase == Phase::Breaking)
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
}
