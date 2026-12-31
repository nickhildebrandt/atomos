// SPDX-License-Identifier: Apache-2.0

//! The exploration's generator `writers` (roadmap M0.25; `docs/ci.md`,
//! "Exploration"): two writers at once, and more -- a number of processes
//! drawn, each running a drawn sequence of `atomos vault set` of a name no
//! other sets and reads of the vault's names, through the real program,
//! all at once on one project's vault, their history recorded
//! ([`atomos_testkit::history`]: each operation's invocation and its
//! completion, by the monotonic clock under one lock) and held to two
//! checks (assurance-r15): every set acknowledged is in every read that
//! began after it, and no two acknowledged sets report the same count of
//! entries. With the vault's lock taken away those two named a lost write
//! first, where the final read named it only after a minute and a check of
//! the dependency graph never.
//!
//! A read is the vault's names as `vault list` reads them, without its
//! passphrase: the file read once and its names taken by the vault's own
//! reader. Under the vault's lock no set fails and every read reads: a set
//! that ends other than well, or a vault a read cannot read -- a torn
//! write -- is a find of its own, said with what was said, and its process
//! stops there. The first operation of the first two processes is a set,
//! so that every history holds two writers at once.
//!
//! A history's seed draws its shape again -- its processes and their
//! operations -- not its interleaving, which is the machine's; the
//! history itself is in what a find says.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Mutex;

use atomos_testkit::exploration::{Find, Generator, Rare, Reached};
use atomos_testkit::history::set::{Anomaly, Op};
use atomos_testkit::history::{History, Operation, Recorder, Step};
use atomos_testkit::simulation::Draws;

#[expect(
    dead_code,
    reason = "the administrator, the vault's project and the summary's rows alone"
)]
mod common;

/// How many histories the gate draws.
const GATE_DRAWS: u64 = 1;

/// The most processes a history draws, and the fewest.
const PROCESSES: std::ops::RangeInclusive<u32> = 2..=6;

/// The most operations a process draws, and the fewest.
const OPERATIONS: std::ops::RangeInclusive<u32> = 2..=10;

/// The rare states the generator must reach: the interleavings a history
/// of few processes reaches only sometimes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Interleaving {
    /// Two sets under way at once, from their programs' start to their
    /// end.
    SetsAtOnce,
    /// A read under way while a set is.
    ReadDuringASet,
    /// A read begun after a set was acknowledged: what the real-time check
    /// holds.
    ReadAfterAnAcknowledgedSet,
    /// Five processes or more each with a set acknowledged.
    FiveWritersOrMore,
}

impl Rare for Interleaving {
    const ALL: &'static [Self] = &[
        Self::SetsAtOnce,
        Self::ReadDuringASet,
        Self::ReadAfterAnAcknowledgedSet,
        Self::FiveWritersOrMore,
    ];

    fn word(self) -> &'static str {
        match self {
            Self::SetsAtOnce => "sets-at-once",
            Self::ReadDuringASet => "a-read-during-a-set",
            Self::ReadAfterAnAcknowledgedSet => "a-read-after-an-acknowledged-set",
            Self::FiveWritersOrMore => "five-writers-or-more",
        }
    }
}

/// The generator: how many histories it has made, each in a project of
/// its own.
struct Writers {
    made: Cell<u64>,
}

/// A history drawn: each process's operations in order, `true` a set.
struct WritersDrawn {
    processes: Vec<Vec<bool>>,
}

/// What a history's processes did: the history, and what each operation
/// that ended other than well said.
struct WritersRan {
    history: History<Op>,
    failed: Vec<String>,
}

impl Generator for Writers {
    const NAME: &'static str = "writers";
    type Rare = Interleaving;
    type Draw = WritersDrawn;
    type Ran = Result<WritersRan, String>;

    fn draw(&self, draws: &mut Draws) -> WritersDrawn {
        let count = draws.within(PROCESSES);
        WritersDrawn {
            processes: (0..count)
                .map(|process| {
                    (0..draws.within(OPERATIONS))
                        .map(|index| (index == 0 && process < 2) || draws.below(2) == 0)
                        .collect()
                })
                .collect(),
        }
    }

    fn run(
        &self,
        drawn: &WritersDrawn,
        reached: &Reached<Interleaving>,
    ) -> Result<WritersRan, String> {
        let made = self.made.get();
        self.made.set(made + 1);
        let at = common::vault::project_of_gw(&format!("writers-{made}"));
        common::asks(&at, &common::administrator_key(&at), "ada", common::PHRASE);
        let (ok, said) = common::stored(
            &at,
            &["vault", "set", "gw.atomos.yaml", "pppoe-isp"],
            (common::PHRASE, "hunter2"),
        );
        if !ok {
            return Err(format!("the project's vault could not be filled: {said}"));
        }
        let (recorder, failed) = (Recorder::default(), Mutex::new(Vec::new()));
        std::thread::scope(|scope| {
            for (process, operations) in drawn.processes.iter().enumerate() {
                let (recorder, failed, at) = (&recorder, &failed, &*at);
                scope.spawn(move || operations_run(at, process, operations, recorder, failed));
            }
        });
        let history = recorder.history();
        interleavings_counted(&history, reached);
        let failed = failed
            .into_inner()
            .map_err(|_| "a process fell".to_owned())?;
        Ok(WritersRan { history, failed })
    }

    fn judge(&self, drawn: &WritersDrawn, ran: &Result<WritersRan, String>) -> Result<(), Find> {
        let ran = ran.as_ref().map_err(|said| Find { said: said.clone() })?;
        let processes = drawn.processes.len();
        if !ran.failed.is_empty() {
            return Err(Find {
                said: format!(
                    "{processes} writers at once under the vault's lock, and: {}\nthe history:\n{}",
                    ran.failed.join("; "),
                    history_text(&ran.history)
                ),
            });
        }
        let found =
            atomos_testkit::history::set::anomalies(&ran.history).map_err(|unformed| Find {
                said: atomos_error::said(&unformed),
            })?;
        if found.is_empty() {
            return Ok(());
        }
        let named: Vec<String> = found.iter().map(anomaly_text).collect();
        Err(Find {
            said: format!(
                "{processes} writers' history broke the vault's guarantees: {}\nthe history:\n{}",
                named.join("; "),
                history_text(&ran.history)
            ),
        })
    }
}

/// A history, an event a line, as a person reads it.
fn history_text(history: &History<Op>) -> String {
    let lines: Vec<String> = history
        .events
        .iter()
        .map(|event| {
            format!(
                "{:?} process {} {:?} {:?}",
                event.time, event.process, event.step, event.operation
            )
        })
        .collect();
    lines.join("\n")
}

/// An anomaly, as a person reads it.
fn anomaly_text(anomaly: &Anomaly) -> String {
    match anomaly {
        Anomaly::AddedTwice { name } => format!("{name} set twice, outside the checks' domain"),
        Anomaly::Lost {
            name,
            acknowledged,
            read,
            reader,
        } => format!(
            "{name}, acknowledged at {acknowledged:?}, missing from process {reader}'s read begun at \
             {read:?}"
        ),
        Anomaly::SameCount { count, names } => format!(
            "{} and {} both acknowledged with {count} entries",
            names[0], names[1]
        ),
    }
}

/// The operations of `process` run in turn on the vault in `at`, each
/// recorded: a set of a name of its own, or a read of every name. An
/// operation that ends other than well is said in `failed` and ends the
/// process.
fn operations_run(
    at: &Path,
    process: usize,
    operations: &[bool],
    recorder: &Recorder<Op>,
    failed: &Mutex<Vec<String>>,
) {
    let fails = |said: String| {
        if let Ok(mut failed) = failed.lock() {
            failed.push(said);
        }
    };
    for (index, set) in operations.iter().enumerate() {
        if !*set {
            recorder.record(process, Step::Invoked, Op::Read { names: None });
            match names_kept(at) {
                Ok(names) => recorder.record(process, Step::Ok, Op::Read { names: Some(names) }),
                Err(why) => {
                    recorder.record(process, Step::Failed, Op::Read { names: None });
                    fails(format!(
                        "process {process}'s read {index} read no vault: {why}"
                    ));
                    return;
                }
            }
            continue;
        }
        let name = format!("p{process}-o{index}");
        recorder.record(
            process,
            Step::Invoked,
            Op::Add {
                name: name.clone(),
                count: None,
            },
        );
        let (ok, said) = common::stored(
            at,
            &["vault", "set", "gw.atomos.yaml", &name],
            (common::PHRASE, "a secret of the history"),
        );
        let count = ok
            .then(|| common::summary::report_line(&said, "Entries").parse().ok())
            .flatten();
        if !ok {
            recorder.record(
                process,
                Step::Unknown,
                Op::Add {
                    name: name.clone(),
                    count,
                },
            );
            fails(format!(
                "process {process}'s set of {name} ended other than well: {said}"
            ));
            return;
        }
        recorder.record(process, Step::Ok, Op::Add { name, count });
    }
}

/// The names of the vault beside the project in `at`, read by the vault's
/// own reader as `vault list` reads them, or why they could not be.
fn names_kept(at: &Path) -> Result<BTreeSet<String>, String> {
    let written = std::fs::read_to_string(at.join("atomos.project.vault"))
        .map_err(|error| atomos_error::said(&error))?;
    let sealed =
        atomos_vault::project::read(&written).map_err(|error| atomos_error::said(&error))?;
    Ok(sealed.names().map(str::to_owned).collect())
}

/// An operation's time under way, in the history's order of events: from
/// its invocation to its completion, or on to the history's end.
struct Span {
    set: bool,
    began: usize,
    ended: Option<usize>,
}

impl Span {
    /// Whether the two were under way at once.
    fn overlaps(&self, other: &Span) -> bool {
        self.ended.is_none_or(|ended| other.began < ended)
            && other.ended.is_none_or(|ended| self.began < ended)
    }
}

/// The rare states `history` reached, counted in `reached`.
fn interleavings_counted(history: &History<Op>, reached: &Reached<Interleaving>) {
    let Ok(operations) = history.operations() else {
        return;
    };
    let acknowledged = |operation: &&Operation<'_, Op>| {
        matches!(operation.invoked.operation, Op::Add { .. })
            && operation
                .completed
                .is_some_and(|completed| completed.step == Step::Ok)
    };
    let writers: BTreeSet<usize> = operations
        .iter()
        .filter(acknowledged)
        .map(|operation| operation.invoked.process)
        .collect();
    reached.sometimes(Interleaving::FiveWritersOrMore, writers.len() >= 5);
    let first_acknowledged = operations
        .iter()
        .filter(acknowledged)
        .filter_map(|operation| operation.completed.map(|completed| completed.index))
        .min();
    reached.sometimes(
        Interleaving::ReadAfterAnAcknowledgedSet,
        operations.iter().any(|operation| {
            matches!(operation.invoked.operation, Op::Read { .. })
                && first_acknowledged.is_some_and(|first| operation.invoked.index > first)
        }),
    );
    let spans: Vec<Span> = operations
        .iter()
        .map(|operation| Span {
            set: matches!(operation.invoked.operation, Op::Add { .. }),
            began: operation.invoked.index,
            ended: operation.completed.map(|completed| completed.index),
        })
        .collect();
    let mut sets_at_once = false;
    let mut read_during = false;
    for (index, first) in spans.iter().enumerate() {
        for second in &spans[index + 1..] {
            if first.overlaps(second) {
                sets_at_once |= first.set && second.set;
                read_during |= first.set != second.set;
            }
        }
    }
    reached.sometimes(Interleaving::SetsAtOnce, sets_at_once);
    reached.sometimes(Interleaving::ReadDuringASet, read_during);
}

/// Technique: random testing over drawn interleavings, the run's seed said
/// and run again alone by it. Oracle: the history's real-time and count
/// checks.
#[test]
fn writers_at_once_keep_every_acknowledged_set_and_its_count() {
    let writers = Writers { made: Cell::new(0) };
    if let Err(red) = atomos_testkit::exploration::run(&writers, GATE_DRAWS) {
        panic!("{}", atomos_error::said(&red));
    }
}
