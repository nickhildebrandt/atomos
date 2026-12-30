// SPDX-License-Identifier: Apache-2.0

//! The record of a run: every fault, every observation handed over, every
//! decision, every effect as the world took it, and every change of the
//! world -- in the order they happened, written one line each.
//!
//! The text is the run's identity: the same scenario gives the same bytes,
//! and a failing seed is its own reproducer. A line is `<moment> <what>`,
//! the moment in whole seconds of the simulated clock; the format is
//! described on the simulation's page (`docs/build/migration-simulation.md`).

use std::fmt::{self, Write as _};

use atomos_migrate::contract::{
    self, Admissions, Decision, Effect, Group, GroupState, Incarnation, Lease, Moment, Progress,
    Service, System, Unit, UnitState,
};

/// What the adversary did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// A unit crashed.
    Crash(Unit),
    /// An observation was held back as long as the contract allows.
    Delay,
    /// An observation arrived after one read later than it.
    Reorder,
    /// An observation arrived a second time.
    Duplicate,
    /// A unit's step failed: its isolation hangs, or its trial falls back.
    Fail(Unit),
    /// A group's migration failed: its run fails, or hangs.
    FailRun(Group, usize),
    /// The driver was cut off from the world until a moment.
    Partition(Moment),
    /// The reconciler was taken down between two effects.
    Kill(Incarnation),
    /// The reconciler, cut off, was taken for dead and another started;
    /// it lives on, deciding from what it last observed.
    Split(Incarnation),
}

impl Fault {
    /// Its kind.
    #[must_use]
    pub fn kind(self) -> FaultKind {
        match self {
            Self::Crash(_) => FaultKind::Crash,
            Self::Delay => FaultKind::Delay,
            Self::Reorder => FaultKind::Reorder,
            Self::Duplicate => FaultKind::Duplicate,
            Self::Fail(_) | Self::FailRun(..) => FaultKind::Fail,
            Self::Partition(_) => FaultKind::Partition,
            Self::Kill(_) => FaultKind::Kill,
            Self::Split(_) => FaultKind::Split,
        }
    }
}

impl fmt::Display for Fault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crash(unit) => write!(formatter, "crash {unit}"),
            Self::Delay => formatter.write_str("delay"),
            Self::Reorder => formatter.write_str("reorder"),
            Self::Duplicate => formatter.write_str("duplicate"),
            Self::Fail(unit) => write!(formatter, "fail {unit}"),
            Self::FailRun(group, migration) => write!(formatter, "fail {group} m{migration}"),
            Self::Partition(until) => write!(formatter, "partition until {until}"),
            Self::Kill(incarnation) => write!(formatter, "kill {incarnation}"),
            Self::Split(incarnation) => write!(formatter, "split {incarnation}"),
        }
    }
}

/// The kinds of fault the adversary has (roadmap M16.12: crashes nodes,
/// delays observations -- late, out of order, twice --, fails steps,
/// partitions the driver and kills the executor between two actions; and
/// a driver cut off and taken for dead while it lives on, §2.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FaultKind {
    /// A unit crashed.
    Crash,
    /// An observation held back.
    Delay,
    /// Observations out of order.
    Reorder,
    /// An observation twice.
    Duplicate,
    /// A step failed.
    Fail,
    /// The driver cut off.
    Partition,
    /// The reconciler taken down.
    Kill,
    /// A second reconciler started while the first lives on.
    Split,
}

impl FaultKind {
    /// Every kind.
    pub const ALL: [Self; 8] = [
        Self::Crash,
        Self::Delay,
        Self::Reorder,
        Self::Duplicate,
        Self::Fail,
        Self::Partition,
        Self::Kill,
        Self::Split,
    ];
}

/// Why the world refused an effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Its fence or its precondition, judged as every store judges an
    /// effect ([`write`](atomos_migrate::contract::write)).
    Judged(contract::Refusal),
    /// The unit does not answer.
    Unreachable,
    /// A unit that is not isolated was to hop.
    NotIsolated,
}

impl From<contract::Refusal> for Refusal {
    fn from(refusal: contract::Refusal) -> Self {
        Self::Judged(refusal)
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Judged(refusal) => refusal.fmt(formatter),
            Self::Unreachable => formatter.write_str("unreachable"),
            Self::NotIsolated => formatter.write_str("not-isolated"),
        }
    }
}

/// How a run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// The reconciler said the plan was carried out.
    Complete,
    /// The rollout halted.
    Halted,
    /// The horizon came first.
    Horizon,
}

impl fmt::Display for Ending {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Complete => "complete",
            Self::Halted => "halted",
            Self::Horizon => "horizon",
        })
    }
}

/// One event of a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The run's scenario, its first line: what reproduces it.
    Scenario {
        /// The seed.
        seed: u64,
        /// The tape its chance reads first.
        tape: Vec<u8>,
    },
    /// An incarnation of the reconciler started.
    Started(Incarnation),
    /// The adversary did something.
    Fault(Fault),
    /// An observation, read at `read`, was handed to the incarnation.
    Observed {
        /// The incarnation.
        incarnation: Incarnation,
        /// When the world was read.
        read: Moment,
    },
    /// The incarnation decided, from the observation read at `basis`.
    Decided {
        /// The incarnation.
        incarnation: Incarnation,
        /// When the world it decided from was read.
        basis: Moment,
        /// What it decided.
        decision: Decision,
    },
    /// The lease was granted.
    Granted(Lease),
    /// The world took an effect the incarnation decided from the
    /// observation read at `basis`, or refused it.
    Applied {
        /// The incarnation that sent it.
        incarnation: Incarnation,
        /// When the world it was decided from was read.
        basis: Moment,
        /// The effect.
        effect: Effect,
        /// Why it was refused, where it was.
        refused: Option<Refusal>,
    },
    /// A unit changed: its new state.
    Unit(UnitState),
    /// A group changed: its new state.
    Group(GroupState),
    /// The table of admissions changed: its new state.
    Admissions(Admissions),
    /// The run ended.
    Ended(Ending),
}

/// A run's record.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Trace {
    /// Its events, each with its moment, in order.
    events: Vec<(Moment, Event)>,
}

impl Trace {
    /// Nothing yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The same, and `event` at `at`.
    pub fn record(&mut self, at: Moment, event: Event) {
        self.events.push((at, event));
    }

    /// Every event, with its moment, in order.
    #[must_use]
    pub fn events(&self) -> &[(Moment, Event)] {
        &self.events
    }

    /// The faults' kinds, each once, in order.
    #[must_use]
    pub fn fault_kinds(&self) -> Vec<FaultKind> {
        let mut kinds: Vec<FaultKind> = self
            .events
            .iter()
            .filter_map(|(_, event)| match event {
                Event::Fault(fault) => Some(fault.kind()),
                _ => None,
            })
            .collect();
        kinds.sort_unstable();
        kinds.dedup();
        kinds
    }
}

impl fmt::Display for Trace {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (at, event) in &self.events {
            writeln!(formatter, "{at} {}", line(event))?;
        }
        Ok(())
    }
}

/// An event's line, without its moment.
fn line(event: &Event) -> String {
    match event {
        Event::Scenario { seed, tape } => format!("seed {seed} tape {}", tape_text(tape)),
        Event::Started(incarnation) => format!("start {incarnation}"),
        Event::Fault(fault) => format!("fault {fault}"),
        Event::Observed { incarnation, read } => format!("observe {incarnation} read {read}"),
        Event::Decided {
            incarnation,
            basis,
            decision,
        } => format!("decide {incarnation} from {basis} {}", decided(decision)),
        Event::Granted(lease) => format!("grant {} {}", lease.holder, lease.generation),
        Event::Applied {
            incarnation,
            basis,
            effect,
            refused,
        } => {
            let outcome =
                refused.map_or_else(|| "applied".to_owned(), |why| format!("refused {why}"));
            format!(
                "{outcome} {incarnation} from {basis} {} {}",
                effect.fence, effect.action
            )
        }
        Event::Unit(state) => unit(state),
        Event::Group(state) => {
            let mut text = format!(
                "group {} {} effective {}",
                state.group, state.version, state.effective
            );
            for mark in &state.marks {
                let progress = match mark.progress {
                    Progress::Running => "running",
                    Progress::Failed => "failed",
                    Progress::Done => "done",
                };
                let _ = write!(text, " m{} {progress} since {}", mark.migration, mark.since);
            }
            text
        }
        Event::Admissions(admissions) => {
            let mut text = format!("admissions {}", admissions.version);
            for admission in &admissions.held {
                let _ = write!(
                    text,
                    " {} since {} until {}",
                    admission.unit, admission.since, admission.until
                );
            }
            text
        }
        Event::Ended(ending) => format!("end {ending}"),
    }
}

/// A tape in hexadecimal, or `-` where it is empty.
fn tape_text(tape: &[u8]) -> String {
    if tape.is_empty() {
        "-".to_owned()
    } else {
        atomos_hexadecimal::encode(tape)
    }
}

/// A decision's words.
fn decided(decision: &Decision) -> String {
    match decision {
        Decision::Acquire(wait) => format!("acquire; wait {wait}"),
        Decision::Act { effects, waits } => {
            let mut text = String::from("act");
            for effect in effects {
                let _ = write!(text, "; {} {}", effect.fence, effect.action);
            }
            for wait in waits {
                let _ = write!(text, "; wait {wait}");
            }
            text
        }
        Decision::Complete => "complete".to_owned(),
        Decision::Halt(halt) => format!("halt {halt}"),
    }
}

/// A unit's state in words.
fn unit(state: &UnitState) -> String {
    let service = match state.service {
        Service::Serving => "serving",
        Service::Isolating => "isolating",
        Service::Isolated => "isolated",
        Service::Rejoining => "rejoining",
        Service::Down => "down",
    };
    let system = match state.system {
        System::Blessed => "blessed".to_owned(),
        System::Writing { to } => format!("writing {to}"),
        System::OnTrial { to } => format!("trial {to}"),
        System::FellBack { from } => format!("fell-back {from}"),
    };
    format!(
        "unit {} {} {service} since {} {system} since {} runs {} blessed {}",
        state.unit,
        state.version,
        state.service_since,
        state.system_since,
        state.running,
        state.blessed
    )
}

#[cfg(test)]
mod tests {
    use atomos_migrate::contract::{self, Group, Incarnation, Moment, Unit};

    use super::{Ending, Event, Fault, FaultKind, Refusal, Trace};

    /// Verifies: REQ-MIGRATIONS-33. Technique: partition. Oracle: specification.
    #[test]
    fn each_line_says_its_moment_and_what_happened_in_its_words() {
        let mut trace = Trace::new();
        let at = Moment::from_seconds(7);
        for fault in [
            Fault::Crash(Unit(1)),
            Fault::Delay,
            Fault::Reorder,
            Fault::Duplicate,
            Fault::Fail(Unit(1)),
            Fault::FailRun(Group(0), 2),
            Fault::Partition(Moment::from_seconds(9)),
            Fault::Kill(Incarnation(3)),
            Fault::Split(Incarnation(4)),
        ] {
            trace.record(at, Event::Fault(fault));
        }
        trace.record(at, Event::Started(Incarnation(4)));
        trace.record(at, Event::Ended(Ending::Horizon));
        assert_eq!(
            trace.to_string(),
            "7 fault crash u1\n7 fault delay\n7 fault reorder\n7 fault duplicate\n7 fault fail u1\n\
             7 fault fail g0 m2\n7 fault partition until 9\n7 fault kill i3\n7 fault split i4\n\
             7 start i4\n7 end horizon\n"
        );
        // The first line reproduces the run: its seed, and its tape where
        // it has one.
        let mut seeded = Trace::new();
        for tape in [Vec::new(), vec![0x0a, 0xff]] {
            seeded.record(Moment::START, Event::Scenario { seed: 42, tape });
        }
        assert_eq!(
            seeded.to_string(),
            "0 seed 42 tape -\n0 seed 42 tape 0aff\n"
        );
        assert_eq!(trace.fault_kinds(), FaultKind::ALL);
        assert_eq!(
            [
                Refusal::Judged(contract::Refusal::OtherPlan),
                Refusal::Judged(contract::Refusal::StaleLease),
                Refusal::Judged(contract::Refusal::Precondition),
                Refusal::Unreachable,
                Refusal::NotIsolated,
            ]
            .map(|refusal| refusal.to_string()),
            [
                "other-plan",
                "stale-lease",
                "precondition",
                "unreachable",
                "not-isolated"
            ]
        );
        assert_eq!(
            [Ending::Complete, Ending::Halted, Ending::Horizon].map(|ending| ending.to_string()),
            ["complete", "halted", "horizon"]
        );
    }
}
