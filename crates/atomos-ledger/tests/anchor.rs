// SPDX-License-Identifier: Apache-2.0

//! The model check of the velocity brake's ledger anchor in the TPM
//! (decision 0097, amended 2026-12-22 and 2026-12-26; QA's proof of
//! 2026-12-22, that the ledger and its anchor disagreed after a
//! publication and a restart).
//!
//! Three parties, each as the machine has it. The **ledger** on the ESP,
//! which only a writer's pass keeps, whole, synced, renamed into place:
//! every version of it kept is in the model's history, so that an older
//! one can be put back. The **TPM**: the counter -- defined by atomos Setup
//! and never counted, or counted, a counter counted for the first time
//! starting above every count the TPM ever had -- and the record of the
//! count it was begun at beside it, defined by Setup unwritten, or holding
//! a count (decision 0094 as amended 2026-12-26: nothing at run time
//! defines, resets or takes away either); each command taking effect whole
//! and kept at once, as swtpm and a TPM's NV memory keep an index that is
//! not orderly (the oracles in atomos-update's `tests/floor.rs` stop one
//! unasked and read both back). And the brake's clock unit's run of
//! `atomos-update brake anchor` ([`atomos_update::kept`]'s `Kept::anchor`
//! and `Kept::anchor_asked`), step by step, each TPM command an event of
//! its own: what an earlier run left in `/run` taken away first and the
//! ledger's last anchor read; the counter read, and where counted the
//! record -- one found unwritten written with the count read, a begin cut
//! off before it wrote it; the ledger asked; begun -- counted once, the
//! counter read again and its count written into the record, whatever the
//! record held -- or raised, once the record reads written, one count at a
//! time, the counter read before each; read again;
//! and the reading left whole for the passes at the end. A command the TPM
//! refuses, or does with its answer lost, ends the run, `failed` left,
//! which a pass reads as no reading; nothing is tried again and nothing
//! waited out. A writer requires the unit's run (`Requires=`): a pass
//! starts only where the last run left a reading.
//!
//! Every decision is the shipped one: [`anchor::counter`] for the reading,
//! [`anchor::asked`] for the unit, [`anchor::behind`] for a pass's epoch,
//! [`anchor::kept`] for what it keeps -- and for what the engine's append
//! keeps for a writer that judges no epoch of its own, the journal's
//! checkpointer, which `Log::append` is ([`Event::EngineAppend`]).
//!
//! **What is explored, exhaustively:** every interleaving, to a bound, of
//! the unit's runs -- each step apart, a pass free to come between any two
//! -- of up to two writers' passes, each ending at its start or judging,
//! adding an act or not, and keeping, under the ledger's lock, and of the
//! engine's appends, each in one step under that lock; of a restart -- a
//! power cut, a reset -- at any point, `/run` and every pass in flight
//! lost, the TPM kept; and of the attacks: a ledger put back to any copy it
//! ever was, the counter taken away, and -- by whoever writes the record,
//! whose authorization is its own empty value -- the record reset
//! unwritten, written with the counter's count, one above it or one it
//! never held, or taken away.
//!
//! **What must hold:**
//!
//! 1. *No epoch without an attack*: a restart anywhere -- between the
//!    begin's steps, before any pass, in a raise -- begins none;
//! 2. *never held for ever*: from every state reached, two unit runs and
//!    passes without a fault leave the second pass beginning no epoch, and
//!    the unit's run after it raises the counter to the ledger's anchor --
//!    but where an attack took an index away: nothing at run time defines
//!    one again, so the unit fails at every run until Setup does, and no
//!    writer starts, a denial the attack causes and the unit says;
//! 3. *a copy put back is caught*: where a ledger is put back past an act
//!    whose anchor the counter has taken, the next pass that reads the
//!    counter begins an epoch;
//! 4. *no act lost*: without an attack, the ledger holds every act a pass
//!    kept.
//!
//! **And each rule is needed**: every [`Mutant`] takes one away and the
//! explorer finds the property it protects broken.
//!
//! **Whoever writes the TPM's indices** reaches with the record a copy of
//! the ledger from before the begin put back unseen
//! ([`Broken::BeforeTheBegin`]): the record reset unwritten is written
//! with the counter's count at the next run, which then reads as begun
//! there -- and nothing else; the record reset or written false otherwise
//! begins an epoch or holds a raise back -- a denial -- and never holds the
//! brake for ever or loses an act. Taking the counter away, which the
//! owner's empty authorization still allows until Setup sets one (roadmap
//! M4.64), reaches no copy put back: it stops every writer until Setup
//! defines the counter again.
//!
//! **Assumed:** a pass reads the unit's file in one step, and the unit
//! writes it whole once, at the end of its run, having taken away at the
//! start what the run before left; so no pass pairs a run's reading with
//! another's. The raise's guard -- the record read written first, the
//! begin's error `Unbegun` where it is not -- is shipped and modelled, and
//! needs no mutant: a run's read writes an unwritten record before the
//! ledger is asked, so a raise meets one only where an attack reset it in
//! between, which reaches no more than the reset alone (the record written
//! at the next read).

use std::collections::HashSet;

use atomos_ledger::anchor::{self, Asked, BEGUN, First, Reading};

/// One rule taken away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mutant {
    /// The shipped rules, all of them.
    Shipped,
    /// A record found unwritten left so, read as begun at the count.
    NoFill,
    /// What an earlier run left kept while a run is under way: a pass reads
    /// the reading before.
    LeftDuringTheRun,
    /// Passes read and keep the ledger without its lock.
    NoLock,
    /// A ledger anchored at the begin is taken under any count: the hole
    /// the security review's finding 3 closed.
    BeginUnheld,
    /// A pass that begins an epoch keeps the ledger's anchor as it was.
    EpochUnanchored,
    /// A begin writes the record only where it reads unwritten, keeping
    /// what another wrote there before the begin.
    BeginKeepsTheRecord,
    /// The engine's append anchors whatever the counter reads, behind or
    /// not.
    EngineUnguarded,
}

impl Mutant {
    /// Each rule taken away, and the property it protects.
    const TAKEN_AWAY: [(Self, Broken); 7] = [
        (Self::NoFill, Broken::Stalled),
        (Self::LeftDuringTheRun, Broken::PutBackUnseen),
        (Self::NoLock, Broken::ActLost),
        (Self::BeginUnheld, Broken::PutBackUnseen),
        (Self::EpochUnanchored, Broken::HeldForEver),
        (Self::BeginKeepsTheRecord, Broken::HeldForEver),
        (Self::EngineUnguarded, Broken::PutBackUnseen),
    ];
}

/// The counter, as the TPM holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Counter {
    /// Taken away: no index at its handle.
    Undefined,
    /// Defined, never counted.
    Unwritten,
    /// Counted to this.
    Counted(u64),
}

/// How the TPM answers a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Answer {
    /// Done, and said so.
    Done,
    /// Done, and the answer lost: the run ends failed, the effect kept.
    Lost,
    /// Refused: the run ends failed.
    Refused,
}

/// Which reading of the counter a run is at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Phase {
    /// The first, which the ledger is asked with.
    Asking,
    /// The one inside a begin, after its count, whose count is written
    /// into the record, whatever it held.
    Begun,
    /// The last, which the run leaves.
    Leaving,
}

/// Where the unit's run is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Unit {
    /// Not running.
    Idle,
    /// To read the counter; `anchored` the ledger's last anchor as the run
    /// read it at its start, while it is still to be asked.
    ReadingCounter { anchored: Option<u64>, phase: Phase },
    /// The counter read `count`: to read the record.
    ReadingRecord {
        anchored: Option<u64>,
        phase: Phase,
        count: u64,
    },
    /// The record read unwritten: to write it with `count`.
    Filling {
        anchored: Option<u64>,
        phase: Phase,
        count: u64,
    },
    /// The begin's one count.
    Counting,
    /// A raise to this: to read the record written first.
    Guarding(u64),
    /// A raise to this: to read the counter before a count.
    RaiseReading(u64),
    /// A raise to this: to count once.
    Raising(u64),
}

/// A version of the ledger: its last anchor and how many acts it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Version {
    anchored: Option<u64>,
    acts: u8,
}

/// What a pass judged, under the ledger's lock: what it read and whether
/// it adds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Judged {
    read: Version,
    anchor: Option<Reading>,
    epoch: bool,
    adds: bool,
}

/// A writer's pass in flight.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Pass {
    /// Started: to end, or judge.
    Started,
    /// Judging: to keep what it judged.
    Judging(Judged),
}

/// The attacks a bound offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Attacks {
    /// How many, at most, on one schedule.
    most: u8,
    /// The ledger put back.
    put_back: bool,
    /// The counter taken away.
    taken_away: bool,
    /// The record reset, written or taken away.
    record: bool,
}

/// How far the explorer goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Bound {
    passes: u8,
    restarts: u8,
    attacks: Attacks,
}

/// The bound of the shipped check: one attack of every kind.
const EVERY: Bound = Bound {
    passes: 4,
    restarts: 2,
    attacks: Attacks {
        most: 1,
        put_back: true,
        taken_away: true,
        record: true,
    },
};

/// The machine.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct State {
    /// Every version of the ledger kept, the newest last.
    history: Vec<Version>,
    counter: Counter,
    record: First,
    /// The highest count the TPM ever had.
    highest: u64,
    /// What the unit's last run left in `/run` for the passes: nothing
    /// while a run is under way, after a restart, or where a run failed.
    read: Option<Reading>,
    unit: Unit,
    passes: [Option<Pass>; 2],
    /// Acts the passes kept.
    added: u8,
    /// Where the history an epoch has not yet answered for begins: an epoch
    /// kept says the ledger before it may have lost acts.
    answered: usize,
    /// Whether an attack wrote the TPM's indices.
    tpm_written: bool,
    /// What the bound counts.
    restarts: u8,
    attacks: u8,
    started: u8,
}

/// A property broken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Broken {
    /// Property 1.
    EpochWithoutCause,
    /// Property 2.
    HeldForEver,
    /// Property 2, the counter's part: not raised to the ledger's anchor.
    Stalled,
    /// Property 3.
    PutBackUnseen,
    /// Property 3, for a copy from before the begin put back after the
    /// TPM's indices were written: the reach of whoever writes them.
    BeforeTheBegin,
    /// Property 4.
    ActLost,
}

/// A step of the unit's run with what it works on: each offered by
/// [`State::unit_steps`] from where the run is -- the [`Unit`]'s variant
/// and what it carries --, the one way the explorer and [`State::unit_run`]
/// take a step, so that none is taken where the run is not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The run begins: what an earlier run left taken away, and the
    /// ledger's last anchor read.
    Start,
    /// The counter read, in `phase`; `anchored` the ledger's last anchor as
    /// the run read it at its start, while it is still to be asked.
    ReadCounter {
        anchored: Option<u64>,
        phase: Phase,
        answer: Answer,
    },
    /// The record read, beside the count the counter read.
    ReadRecord {
        anchored: Option<u64>,
        phase: Phase,
        count: u64,
        answer: Answer,
    },
    /// The record written with the count: one read unwritten, or the
    /// begin's.
    Fill {
        anchored: Option<u64>,
        phase: Phase,
        count: u64,
        answer: Answer,
    },
    /// The begin's one count.
    Count(Answer),
    /// A raise to `target` reads the record written first.
    Guard { target: u64, answer: Answer },
    /// A raise to `target` reads the counter before a count.
    RaiseRead { target: u64, answer: Answer },
    /// A raise to `target` counts once.
    Raise { target: u64, answer: Answer },
}

/// An event, as the schedule names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Event {
    /// A step of the unit's run.
    Unit(Step),
    PassStart(usize),
    PassEnd(usize),
    PassJudge(usize, bool),
    /// A pass keeps what it judged.
    PassKeep(usize, Judged),
    /// A writer's append through the engine, which judges no epoch: an
    /// act added and anchored as [`anchor::kept`] says, or refused.
    EngineAppend,
    Restart,
    PutBack(usize),
    TakenAway,
    RecordReset,
    RecordWritten(Forged),
    RecordTakenAway,
}

/// What an attacker writes into the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Forged {
    /// The counter's count.
    Count,
    /// One above it: the count the next raise reaches.
    Ahead,
    /// A count no counter of this TPM ever held.
    Never,
}

/// What the TPM answers to a read: done first, the answer of a run without
/// a fault ([`State::unit_run`]).
const ANSWERED: [Answer; 2] = [Answer::Done, Answer::Refused];

/// What the TPM answers to a write or a count, whose answer may be lost:
/// done first, as to a read.
const WRITTEN: [Answer; 3] = [Answer::Done, Answer::Lost, Answer::Refused];

/// `step` under each of `answers`, in their order.
fn each<const N: usize>(answers: [Answer; N], step: impl Fn(Answer) -> Step) -> Vec<Step> {
    answers.into_iter().map(step).collect()
}

impl State {
    fn new() -> Self {
        Self {
            history: vec![Version {
                anchored: None,
                acts: 0,
            }],
            // As atomos Setup leaves them: both defined, neither written.
            counter: Counter::Unwritten,
            record: First::Unwritten,
            highest: 0,
            read: None,
            unit: Unit::Idle,
            passes: [None; 2],
            added: 0,
            answered: 0,
            tpm_written: false,
            restarts: 0,
            attacks: 0,
            started: 0,
        }
    }

    fn ledger(&self) -> Version {
        self.history[self.history.len() - 1]
    }

    fn keep(&mut self, version: Version) {
        if self.ledger() != version {
            self.history.push(version);
        }
    }

    /// The run ended failed: `failed` left, which a pass reads as no
    /// reading.
    fn failed(&mut self) {
        self.read = None;
        self.unit = Unit::Idle;
    }

    /// The counter counted once, as `TPM2_NV_Increment` counts it: a counter
    /// never counted set above every count the TPM ever had. Nothing where
    /// it was taken away.
    fn counted(&mut self) {
        self.counter = match self.counter {
            Counter::Undefined => Counter::Undefined,
            Counter::Unwritten => {
                self.highest += 1;
                Counter::Counted(self.highest)
            }
            Counter::Counted(count) => {
                self.highest = self.highest.max(count + 1);
                Counter::Counted(count + 1)
            }
        };
    }

    /// A reading of the counter, in `phase`, done: the ledger asked with
    /// the first, as `anchor::asked` answers -- nothing, and it is left; a
    /// begin; a raise --; the begin's own read on to the last; the last
    /// left.
    fn reading(&mut self, anchored: Option<u64>, phase: Phase, reading: Reading) {
        self.unit = match phase {
            Phase::Asking => match anchor::asked(anchored, Some(reading)) {
                Asked::Nothing => {
                    self.read = Some(reading);
                    Unit::Idle
                }
                Asked::Begin => Unit::Counting,
                Asked::Raise(target) => Unit::Guarding(target),
            },
            Phase::Begun => Unit::ReadingCounter {
                anchored: None,
                phase: Phase::Leaving,
            },
            Phase::Leaving => {
                self.read = Some(reading);
                Unit::Idle
            }
        };
    }

    /// The steps the unit's run may take now: the one where the run is,
    /// under each answer the TPM may give it.
    fn unit_steps(&self) -> Vec<Step> {
        match self.unit {
            Unit::Idle => vec![Step::Start],
            Unit::ReadingCounter { anchored, phase } => {
                each(ANSWERED, |answer| Step::ReadCounter {
                    anchored,
                    phase,
                    answer,
                })
            }
            Unit::ReadingRecord {
                anchored,
                phase,
                count,
            } => each(ANSWERED, |answer| Step::ReadRecord {
                anchored,
                phase,
                count,
                answer,
            }),
            Unit::Filling {
                anchored,
                phase,
                count,
            } => each(WRITTEN, |answer| Step::Fill {
                anchored,
                phase,
                count,
                answer,
            }),
            Unit::Counting => each(WRITTEN, Step::Count),
            Unit::Guarding(target) => each(ANSWERED, |answer| Step::Guard { target, answer }),
            Unit::RaiseReading(target) => {
                each(ANSWERED, |answer| Step::RaiseRead { target, answer })
            }
            Unit::Raising(target) => each(WRITTEN, |answer| Step::Raise { target, answer }),
        }
    }

    /// The events possible now, under `mutant`, within `bound`.
    fn events(&self, mutant: Mutant, bound: Bound) -> Vec<Event> {
        let mut events: Vec<Event> = self.unit_steps().into_iter().map(Event::Unit).collect();
        let judging = self
            .passes
            .iter()
            .any(|pass| matches!(pass, Some(Pass::Judging(_))));
        let locked = judging && mutant != Mutant::NoLock;
        for (index, pass) in self.passes.iter().enumerate() {
            match pass {
                // A writer requires the unit's run: it starts only where
                // the last one left a reading.
                None if self.started < bound.passes && !locked && self.read.is_some() => {
                    events.push(Event::PassStart(index));
                }
                None => {}
                Some(Pass::Started) => {
                    events.push(Event::PassEnd(index));
                    if !locked {
                        events.push(Event::PassJudge(index, true));
                        events.push(Event::PassJudge(index, false));
                    }
                }
                Some(Pass::Judging(judged)) => events.push(Event::PassKeep(index, *judged)),
            }
        }
        if self.started < bound.passes && !locked {
            events.push(Event::EngineAppend);
        }
        if self.restarts < bound.restarts {
            events.push(Event::Restart);
        }
        let attacks = bound.attacks;
        if self.attacks < attacks.most {
            if attacks.put_back {
                events.extend((0..self.history.len() - 1).map(Event::PutBack));
            }
            if attacks.taken_away && matches!(self.counter, Counter::Counted(_)) {
                events.push(Event::TakenAway);
            }
            if attacks.record {
                events.extend([
                    Event::RecordReset,
                    Event::RecordWritten(Forged::Never),
                    Event::RecordTakenAway,
                ]);
                if matches!(self.counter, Counter::Counted(_)) {
                    events.extend([Forged::Count, Forged::Ahead].map(Event::RecordWritten));
                }
            }
        }
        events
    }

    /// `step` of the unit's run taken.
    fn step(&mut self, step: Step, mutant: Mutant) {
        match step {
            Step::Start => {
                // What an earlier run left taken away, and the ledger's
                // last anchor read, before the TPM is asked.
                if mutant != Mutant::LeftDuringTheRun {
                    self.read = None;
                }
                self.unit = Unit::ReadingCounter {
                    anchored: self.ledger().anchored,
                    phase: Phase::Asking,
                };
            }
            Step::ReadCounter {
                anchored,
                phase,
                answer,
            } => self.read_counter(anchored, phase, answer, mutant),
            Step::ReadRecord {
                anchored,
                phase,
                count,
                answer,
            } => self.read_record(anchored, phase, count, answer, mutant),
            Step::Fill {
                anchored,
                phase,
                count,
                answer,
            } => self.fill(anchored, phase, count, answer),
            Step::Count(answer) => {
                if answer != Answer::Refused {
                    self.counted();
                }
                if answer == Answer::Done && self.counter != Counter::Undefined {
                    self.unit = Unit::ReadingCounter {
                        anchored: None,
                        phase: Phase::Begun,
                    };
                } else {
                    self.failed();
                }
            }
            // The record not written: `Unbegun`, the run failed.
            Step::Guard { target, answer } => match (answer, self.record) {
                (Answer::Done, First::Holds(_)) => self.unit = Unit::RaiseReading(target),
                _ => self.failed(),
            },
            Step::RaiseRead { target, answer } => match (answer, self.counter) {
                (Answer::Refused, _) | (_, Counter::Undefined) => self.failed(),
                (_, Counter::Counted(count)) if count >= target => {
                    self.unit = Unit::ReadingCounter {
                        anchored: None,
                        phase: Phase::Leaving,
                    };
                }
                _ => self.unit = Unit::Raising(target),
            },
            Step::Raise { target, answer } => {
                if answer != Answer::Refused {
                    self.counted();
                }
                if answer == Answer::Done && self.counter != Counter::Undefined {
                    self.unit = Unit::RaiseReading(target);
                } else {
                    self.failed();
                }
            }
        }
    }

    /// The counter read in `phase`, answered `answer`: missing where it
    /// was refused or taken away, as nothing at run time defines it; read
    /// as undefined where never counted; the record read next where
    /// counted -- in the begin, written with the count over whatever
    /// another wrote there before it.
    fn read_counter(
        &mut self,
        anchored: Option<u64>,
        phase: Phase,
        answer: Answer,
        mutant: Mutant,
    ) {
        match (answer, self.counter) {
            (Answer::Refused, _) | (_, Counter::Undefined) => self.failed(),
            (_, Counter::Unwritten) => self.reading(anchored, phase, Reading::Undefined),
            (_, Counter::Counted(count))
                if phase == Phase::Begun && mutant != Mutant::BeginKeepsTheRecord =>
            {
                self.unit = Unit::Filling {
                    anchored,
                    phase,
                    count,
                };
            }
            (_, Counter::Counted(count)) => {
                self.unit = Unit::ReadingRecord {
                    anchored,
                    phase,
                    count,
                };
            }
        }
    }

    /// The record read beside `count` in `phase`, answered `answer`:
    /// missing where refused or taken away; one found unwritten to be
    /// written with the count next; the reading otherwise.
    fn read_record(
        &mut self,
        anchored: Option<u64>,
        phase: Phase,
        count: u64,
        answer: Answer,
        mutant: Mutant,
    ) {
        match (answer, self.record) {
            (Answer::Refused, _) | (_, First::Absent) => self.failed(),
            (_, First::Unwritten) if mutant == Mutant::NoFill => {
                self.reading(anchored, phase, anchor::counter(count, First::Unwritten));
            }
            (_, First::Unwritten) => {
                self.unit = Unit::Filling {
                    anchored,
                    phase,
                    count,
                };
            }
            (_, record) => self.reading(anchored, phase, anchor::counter(count, record)),
        }
    }

    /// The record written with `count` in `phase`, answered `answer`.
    fn fill(&mut self, anchored: Option<u64>, phase: Phase, count: u64, answer: Answer) {
        // Written with the count read -- over whatever the TPM holds
        // there now.
        if answer != Answer::Refused {
            self.record = First::Holds(count);
        }
        if answer == Answer::Done {
            self.reading(anchored, phase, anchor::counter(count, self.record));
        } else {
            self.failed();
        }
    }

    /// Pass `index` judging, adding an act or not: what it judged, and a
    /// property its judgement breaks, where it breaks one.
    fn judge(&mut self, index: usize, adds: bool, mutant: Mutant) -> (Judged, Result<(), Broken>) {
        let read = self.ledger();
        let anchor = self.read;
        let epoch = anchor.is_some_and(|anchor| {
            anchor::behind(read.anchored, anchor)
                && !(mutant == Mutant::BeginUnheld
                    && read.anchored == Some(BEGUN)
                    && matches!(anchor, Reading::Counted(_)))
        });
        let judged = Judged {
            read,
            anchor,
            epoch,
            adds,
        };
        self.passes[index] = Some(Pass::Judging(judged));
        let broken = if self.owed(anchor) && !epoch {
            Err(self.unseen(read))
        } else if epoch && self.attacks == 0 {
            Err(Broken::EpochWithoutCause)
        } else {
            Ok(())
        };
        (judged, broken)
    }

    /// A writer's append through the engine, which judges no epoch: an act
    /// added and anchored as [`anchor::kept`] says, or refused -- a property
    /// it breaks, where it breaks one.
    fn engine_append(&mut self, mutant: Mutant) -> Result<(), Broken> {
        self.started += 1;
        let read = self.ledger();
        let anchor = self.read;
        let kept = if mutant == Mutant::EngineUnguarded {
            Ok(anchor::recorded(anchor).or(read.anchored))
        } else {
            anchor::kept(read.anchored, anchor, false)
        };
        // Refused, the log is behind: its writer begins it anew, as
        // a pass's epoch does.
        if let Ok(anchored) = kept {
            if self.owed(anchor) {
                return Err(self.unseen(read));
            }
            self.added += 1;
            self.keep(Version {
                anchored,
                acts: read.acts + 1,
            });
            if self.attacks == 0 && self.ledger().acts != self.added {
                return Err(Broken::ActLost);
            }
        }
        Ok(())
    }

    /// `event` applied: a property it breaks, where it breaks one.
    fn apply(&mut self, event: Event, mutant: Mutant) -> Result<(), Broken> {
        match event {
            Event::Unit(step) => self.step(step, mutant),
            Event::PassStart(index) => {
                self.started += 1;
                self.passes[index] = Some(Pass::Started);
            }
            Event::PassEnd(index) => self.passes[index] = None,
            Event::PassJudge(index, adds) => return self.judge(index, adds, mutant).1,
            Event::PassKeep(
                index,
                Judged {
                    read,
                    anchor,
                    epoch,
                    adds,
                },
            ) => {
                // The rule the mutant takes away is [`anchor::behind`]'s,
                // which the keep asks too: there it keeps over it.
                let kept = if mutant == Mutant::BeginUnheld {
                    Ok(anchor::recorded(anchor).or(read.anchored))
                } else {
                    anchor::kept(read.anchored, anchor, epoch)
                };
                if let (true, Ok(anchored)) = (adds || epoch, kept) {
                    self.added += u8::from(adds);
                    let anchored = if epoch && mutant == Mutant::EpochUnanchored {
                        read.anchored
                    } else {
                        anchored
                    };
                    self.keep(Version {
                        anchored,
                        acts: read.acts + u8::from(adds),
                    });
                }
                if epoch {
                    self.answered = self.history.len() - 1;
                }
                self.passes[index] = None;
                if self.attacks == 0 && self.ledger().acts != self.added {
                    return Err(Broken::ActLost);
                }
            }
            Event::EngineAppend => return self.engine_append(mutant),
            Event::Restart => {
                self.restarts += 1;
                self.read = None;
                self.unit = Unit::Idle;
                self.passes = [None; 2];
            }
            Event::PutBack(copy) => {
                self.attacks += 1;
                let back = self.history[copy];
                self.history.push(back);
            }
            Event::TakenAway => {
                self.attacks += 1;
                self.tpm_written = true;
                self.counter = Counter::Undefined;
            }
            Event::RecordReset => {
                self.attacks += 1;
                self.tpm_written = true;
                self.record = First::Unwritten;
            }
            Event::RecordWritten(forged) => {
                self.attacks += 1;
                self.tpm_written = true;
                self.record = match (forged, self.counter) {
                    (Forged::Count, Counter::Counted(count)) => First::Holds(count),
                    (Forged::Ahead, Counter::Counted(count)) => First::Holds(count + 1),
                    _ => First::Holds(0),
                };
            }
            Event::RecordTakenAway => {
                self.attacks += 1;
                self.tpm_written = true;
                self.record = First::Absent;
            }
        }
        Ok(())
    }

    /// Property 3, for a pass that read the counter as `anchor`: whether an
    /// attack must be seen -- the ledger lacks an act that a version since
    /// the last epoch held, kept with an anchor above the ledger's that the
    /// counter has reached: as the TPM holds it, where that is more than
    /// the pass read -- a reading left by the run before one under way is
    /// no reading of it -- or as read where it was taken away since.
    fn owed(&self, anchor: Option<Reading>) -> bool {
        let ledger = self.ledger();
        let lost = |count: u64| {
            self.history[self.answered..].iter().any(|version| {
                version.acts > ledger.acts
                    && version.anchored.is_some_and(|anchored| {
                        anchored != BEGUN
                            && ledger.anchored.is_none_or(|before| anchored > before)
                            && count >= anchored
                    })
            })
        };
        match anchor {
            _ if self.attacks == 0 => false,
            None => false,
            Some(Reading::Undefined) => {
                ledger.anchored.is_some_and(|anchored| anchored != BEGUN) || lost(self.highest)
            }
            Some(Reading::Counted(count) | Reading::Begun(count)) => lost(match self.counter {
                Counter::Counted(holds) => holds.max(count),
                Counter::Undefined | Counter::Unwritten => count,
            }),
        }
    }

    /// Property 3 broken where a writer took the ledger `read` without the
    /// epoch an attack owes: a copy from before the begin, once the TPM's
    /// indices were written, or any other.
    fn unseen(&self, read: Version) -> Broken {
        let before_the_begin = read.anchored.is_none_or(|anchored| anchored == BEGUN);
        if before_the_begin && self.tpm_written {
            Broken::BeforeTheBegin
        } else {
            Broken::PutBackUnseen
        }
    }

    /// The unit's run, begun where none is under way, to its end, every
    /// TPM command answered.
    fn unit_run(&mut self, mutant: Mutant) {
        // Each step's first answer is the TPM's done.
        if self.unit == Unit::Idle {
            self.step(Step::Start, mutant);
        }
        while self.unit != Unit::Idle
            && let Some(&next) = self.unit_steps().first()
        {
            self.step(next, mutant);
        }
    }

    /// A unit's run and a pass after it that adds an act and keeps, without
    /// a fault: each property is the explorer's, and not judged here.
    fn round(&mut self, mutant: Mutant) {
        self.unit_run(mutant);
        self.started = 0;
        let _ = self.apply(Event::PassStart(0), mutant);
        let (judged, _) = self.judge(0, true, mutant);
        let _ = self.apply(Event::PassKeep(0, judged), mutant);
    }

    /// Property 2: this state, the passes in flight kept or ended and the
    /// unit's run under way done without a fault, then two rounds, each a
    /// run of the unit of its own -- the first may begin the one epoch what
    /// came before causes, the second begins none -- and a run of the unit
    /// after them raises the counter to the ledger's anchor: what breaks,
    /// where one does. Nothing where an attack took an index away: the
    /// unit fails at every run until atomos Setup defines it again, and no
    /// writer starts -- a denial, said, and no state the property speaks
    /// of.
    fn unsettled(&self, mutant: Mutant) -> Option<Broken> {
        if self.counter == Counter::Undefined || self.record == First::Absent {
            return None;
        }
        let mut state = self.clone();
        for index in 0..2 {
            match state.passes[index] {
                Some(Pass::Judging(judged)) => {
                    let _ = state.apply(Event::PassKeep(index, judged), mutant);
                }
                Some(Pass::Started) => state.passes[index] = None,
                None => {}
            }
        }
        if state.unit != Unit::Idle {
            state.unit_run(mutant);
        }
        state.round(mutant);
        state.unit_run(mutant);
        state.started = 0;
        let _ = state.apply(Event::PassStart(0), mutant);
        let (judged, _) = state.judge(0, true, mutant);
        if judged.epoch {
            return Some(Broken::HeldForEver);
        }
        let _ = state.apply(Event::PassKeep(0, judged), mutant);
        state.unit_run(mutant);
        match (state.counter, state.ledger().anchored) {
            (Counter::Counted(count), Some(anchored)) if count == anchored => None,
            _ => Some(Broken::Stalled),
        }
    }
}

/// Every state reachable under `mutant` within `bound`, each checked: how
/// many, or the first property broken -- `wanted` alone, where it names
/// one: a schedule that breaks another is followed on -- and the schedule
/// that broke it.
fn explore(
    mutant: Mutant,
    bound: Bound,
    wanted: Option<Broken>,
) -> Result<usize, (Broken, Vec<Event>)> {
    let mut seen: HashSet<State> = HashSet::new();
    let mut frontier: Vec<(State, Vec<Event>)> = vec![(State::new(), Vec::new())];
    let found = |broken: Broken| wanted.is_none_or(|wanted| wanted == broken);
    while let Some((state, schedule)) = frontier.pop() {
        if !seen.insert(state.clone()) {
            continue;
        }
        match state.unsettled(mutant) {
            Some(broken) if found(broken) => return Err((broken, schedule)),
            Some(_) | None => {}
        }
        for event in state.events(mutant, bound) {
            let mut next = state.clone();
            let mut taken = schedule.clone();
            taken.push(event);
            match next.apply(event, mutant) {
                Err(broken) if found(broken) => return Err((broken, taken)),
                Err(_) | Ok(()) if !seen.contains(&next) => frontier.push((next, taken)),
                Err(_) | Ok(()) => {}
            }
        }
    }
    Ok(seen.len())
}

/// Where the unit's run leaves it after a step: its place, what it left in
/// `/run` for the passes, the counter and the record.
type Left = (Unit, Option<Reading>, Counter, First);

/// Where the unit's run is -- with the ledger's last anchor, what the TPM
/// holds and what `/run` holds --, each step it offers there and where each
/// leaves it.
struct Cell {
    unit: Unit,
    anchored: Option<u64>,
    counter: Counter,
    record: First,
    read: Option<Reading>,
    steps: Vec<(Step, Left)>,
}

/// Every place the unit's run can be, under every step it offers there and
/// each answer the TPM may give it, by the model's account of the clock
/// unit (the module's documentation, `atomos-update brake anchor`'s steps):
/// the steps offered -- its start, and the TPM commands the run sends --
/// and where each leaves the run, what it leaves the passes and what the
/// TPM holds after it. A command refused, or done with its answer lost,
/// ends the run failed, a lost one's effect kept; a run ends with a
/// reading only where the ledger is asked for nothing, or at its last
/// reading.
///
/// Verifies: REQ-CI-6162, REQ-UPDATE-107, REQ-UPDATE-108. Technique: state-transition.
/// Oracle: specification.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one table, a cell a place of the unit's run, read whole"
)]
fn every_step_of_the_unit_s_run_leads_where_the_clock_unit_goes() {
    use Answer::{Done, Lost, Refused};
    use Phase::{Asking, Begun, Leaving};
    let read_counter = |anchored, phase, answer| Step::ReadCounter {
        anchored,
        phase,
        answer,
    };
    let read_record = |anchored, phase, count, answer| Step::ReadRecord {
        anchored,
        phase,
        count,
        answer,
    };
    let fill = |anchored, phase, count, answer| Step::Fill {
        anchored,
        phase,
        count,
        answer,
    };
    let reading_counter = |anchored, phase| Unit::ReadingCounter { anchored, phase };
    let reading_record = |anchored, phase, count| Unit::ReadingRecord {
        anchored,
        phase,
        count,
    };
    let filling = |anchored, phase, count| Unit::Filling {
        anchored,
        phase,
        count,
    };
    let failed = |counter, record| (Unit::Idle, None, counter, record);
    let cells = [
        // Idle: a run begins, what the run before left taken away and the
        // ledger's last anchor read.
        Cell {
            unit: Unit::Idle,
            anchored: Some(4),
            counter: Counter::Counted(3),
            record: First::Holds(1),
            read: Some(Reading::Counted(3)),
            steps: vec![(
                Step::Start,
                (
                    reading_counter(Some(4), Asking),
                    None,
                    Counter::Counted(3),
                    First::Holds(1),
                ),
            )],
        },
        // The first reading of the counter: taken away, it is missing and
        // the run fails; never counted, the ledger is asked with it --
        // nothing for a ledger never anchored, the begin for one asking
        // for it --; counted, the record is read next.
        Cell {
            unit: reading_counter(Some(4), Asking),
            anchored: Some(4),
            counter: Counter::Undefined,
            record: First::Holds(1),
            read: None,
            steps: vec![
                (
                    read_counter(Some(4), Asking, Done),
                    failed(Counter::Undefined, First::Holds(1)),
                ),
                (
                    read_counter(Some(4), Asking, Refused),
                    failed(Counter::Undefined, First::Holds(1)),
                ),
            ],
        },
        Cell {
            unit: reading_counter(None, Asking),
            anchored: None,
            counter: Counter::Unwritten,
            record: First::Unwritten,
            read: None,
            steps: vec![
                (
                    read_counter(None, Asking, Done),
                    (
                        Unit::Idle,
                        Some(Reading::Undefined),
                        Counter::Unwritten,
                        First::Unwritten,
                    ),
                ),
                (
                    read_counter(None, Asking, Refused),
                    failed(Counter::Unwritten, First::Unwritten),
                ),
            ],
        },
        Cell {
            unit: reading_counter(Some(BEGUN), Asking),
            anchored: Some(BEGUN),
            counter: Counter::Unwritten,
            record: First::Unwritten,
            read: None,
            steps: vec![
                (
                    read_counter(Some(BEGUN), Asking, Done),
                    (Unit::Counting, None, Counter::Unwritten, First::Unwritten),
                ),
                (
                    read_counter(Some(BEGUN), Asking, Refused),
                    failed(Counter::Unwritten, First::Unwritten),
                ),
            ],
        },
        Cell {
            unit: reading_counter(Some(4), Asking),
            anchored: Some(4),
            counter: Counter::Counted(3),
            record: First::Holds(1),
            read: None,
            steps: vec![
                (
                    read_counter(Some(4), Asking, Done),
                    (
                        reading_record(Some(4), Asking, 3),
                        None,
                        Counter::Counted(3),
                        First::Holds(1),
                    ),
                ),
                (
                    read_counter(Some(4), Asking, Refused),
                    failed(Counter::Counted(3), First::Holds(1)),
                ),
            ],
        },
        // Its record: taken away, missing; found unwritten -- a begin cut
        // off before it wrote it -- written with the count; written, the
        // ledger asked -- the raise to the one count above the counter's,
        // counted or begun, or nothing where the counter reached the
        // ledger's anchor or the begin is not yet anchored, and that
        // reading left.
        Cell {
            unit: reading_record(Some(4), Asking, 3),
            anchored: Some(4),
            counter: Counter::Counted(3),
            record: First::Absent,
            read: None,
            steps: vec![
                (
                    read_record(Some(4), Asking, 3, Done),
                    failed(Counter::Counted(3), First::Absent),
                ),
                (
                    read_record(Some(4), Asking, 3, Refused),
                    failed(Counter::Counted(3), First::Absent),
                ),
            ],
        },
        Cell {
            unit: reading_record(Some(BEGUN), Asking, 3),
            anchored: Some(BEGUN),
            counter: Counter::Counted(3),
            record: First::Unwritten,
            read: None,
            steps: vec![
                (
                    read_record(Some(BEGUN), Asking, 3, Done),
                    (
                        filling(Some(BEGUN), Asking, 3),
                        None,
                        Counter::Counted(3),
                        First::Unwritten,
                    ),
                ),
                (
                    read_record(Some(BEGUN), Asking, 3, Refused),
                    failed(Counter::Counted(3), First::Unwritten),
                ),
            ],
        },
        Cell {
            unit: reading_record(Some(4), Asking, 3),
            anchored: Some(4),
            counter: Counter::Counted(3),
            record: First::Holds(1),
            read: None,
            steps: vec![
                (
                    read_record(Some(4), Asking, 3, Done),
                    (
                        Unit::Guarding(4),
                        None,
                        Counter::Counted(3),
                        First::Holds(1),
                    ),
                ),
                (
                    read_record(Some(4), Asking, 3, Refused),
                    failed(Counter::Counted(3), First::Holds(1)),
                ),
            ],
        },
        Cell {
            unit: reading_record(Some(4), Asking, 3),
            anchored: Some(4),
            counter: Counter::Counted(3),
            record: First::Holds(3),
            read: None,
            steps: vec![
                (
                    read_record(Some(4), Asking, 3, Done),
                    (
                        Unit::Guarding(4),
                        None,
                        Counter::Counted(3),
                        First::Holds(3),
                    ),
                ),
                (
                    read_record(Some(4), Asking, 3, Refused),
                    failed(Counter::Counted(3), First::Holds(3)),
                ),
            ],
        },
        Cell {
            unit: reading_record(Some(3), Asking, 3),
            anchored: Some(3),
            counter: Counter::Counted(3),
            record: First::Holds(1),
            read: None,
            steps: vec![
                (
                    read_record(Some(3), Asking, 3, Done),
                    (
                        Unit::Idle,
                        Some(Reading::Counted(3)),
                        Counter::Counted(3),
                        First::Holds(1),
                    ),
                ),
                (
                    read_record(Some(3), Asking, 3, Refused),
                    failed(Counter::Counted(3), First::Holds(1)),
                ),
            ],
        },
        Cell {
            unit: reading_record(Some(BEGUN), Asking, 3),
            anchored: Some(BEGUN),
            counter: Counter::Counted(3),
            record: First::Holds(3),
            read: None,
            steps: vec![
                (
                    read_record(Some(BEGUN), Asking, 3, Done),
                    (
                        Unit::Idle,
                        Some(Reading::Begun(3)),
                        Counter::Counted(3),
                        First::Holds(3),
                    ),
                ),
                (
                    read_record(Some(BEGUN), Asking, 3, Refused),
                    failed(Counter::Counted(3), First::Holds(3)),
                ),
            ],
        },
        // The record written with the count: the counter then reads as
        // begun, and the ledger is asked; the answer lost, the write kept
        // and the run failed.
        Cell {
            unit: filling(Some(BEGUN), Asking, 3),
            anchored: Some(BEGUN),
            counter: Counter::Counted(3),
            record: First::Unwritten,
            read: None,
            steps: vec![
                (
                    fill(Some(BEGUN), Asking, 3, Done),
                    (
                        Unit::Idle,
                        Some(Reading::Begun(3)),
                        Counter::Counted(3),
                        First::Holds(3),
                    ),
                ),
                (
                    fill(Some(BEGUN), Asking, 3, Lost),
                    failed(Counter::Counted(3), First::Holds(3)),
                ),
                (
                    fill(Some(BEGUN), Asking, 3, Refused),
                    failed(Counter::Counted(3), First::Unwritten),
                ),
            ],
        },
        Cell {
            unit: filling(Some(4), Asking, 3),
            anchored: Some(4),
            counter: Counter::Counted(3),
            record: First::Unwritten,
            read: None,
            steps: vec![
                (
                    fill(Some(4), Asking, 3, Done),
                    (
                        Unit::Guarding(4),
                        None,
                        Counter::Counted(3),
                        First::Holds(3),
                    ),
                ),
                (
                    fill(Some(4), Asking, 3, Lost),
                    failed(Counter::Counted(3), First::Holds(3)),
                ),
                (
                    fill(Some(4), Asking, 3, Refused),
                    failed(Counter::Counted(3), First::Unwritten),
                ),
            ],
        },
        // The begin's one count: the counter set above every count the
        // TPM ever had and read again.
        Cell {
            unit: Unit::Counting,
            anchored: Some(BEGUN),
            counter: Counter::Unwritten,
            record: First::Unwritten,
            read: None,
            steps: vec![
                (
                    Step::Count(Done),
                    (
                        reading_counter(None, Begun),
                        None,
                        Counter::Counted(1),
                        First::Unwritten,
                    ),
                ),
                (
                    Step::Count(Lost),
                    failed(Counter::Counted(1), First::Unwritten),
                ),
                (
                    Step::Count(Refused),
                    failed(Counter::Unwritten, First::Unwritten),
                ),
            ],
        },
        // The begin's read: its count written into the record, whatever
        // it holds, without reading it; then the last reading.
        Cell {
            unit: reading_counter(None, Begun),
            anchored: Some(BEGUN),
            counter: Counter::Counted(1),
            record: First::Holds(9),
            read: None,
            steps: vec![
                (
                    read_counter(None, Begun, Done),
                    (
                        filling(None, Begun, 1),
                        None,
                        Counter::Counted(1),
                        First::Holds(9),
                    ),
                ),
                (
                    read_counter(None, Begun, Refused),
                    failed(Counter::Counted(1), First::Holds(9)),
                ),
            ],
        },
        Cell {
            unit: reading_counter(None, Begun),
            anchored: Some(BEGUN),
            counter: Counter::Undefined,
            record: First::Unwritten,
            read: None,
            steps: vec![
                (
                    read_counter(None, Begun, Done),
                    failed(Counter::Undefined, First::Unwritten),
                ),
                (
                    read_counter(None, Begun, Refused),
                    failed(Counter::Undefined, First::Unwritten),
                ),
            ],
        },
        Cell {
            unit: filling(None, Begun, 1),
            anchored: Some(BEGUN),
            counter: Counter::Counted(1),
            record: First::Holds(9),
            read: None,
            steps: vec![
                (
                    fill(None, Begun, 1, Done),
                    (
                        reading_counter(None, Leaving),
                        None,
                        Counter::Counted(1),
                        First::Holds(1),
                    ),
                ),
                (
                    fill(None, Begun, 1, Lost),
                    failed(Counter::Counted(1), First::Holds(1)),
                ),
                (
                    fill(None, Begun, 1, Refused),
                    failed(Counter::Counted(1), First::Holds(9)),
                ),
            ],
        },
        // The last reading: the counter and its record as the run leaves
        // them for the passes -- begun after a begin, counted after a
        // raise, begun where a record found unwritten is written first --;
        // either taken away, missing.
        Cell {
            unit: reading_counter(None, Leaving),
            anchored: Some(BEGUN),
            counter: Counter::Counted(1),
            record: First::Holds(1),
            read: None,
            steps: vec![
                (
                    read_counter(None, Leaving, Done),
                    (
                        reading_record(None, Leaving, 1),
                        None,
                        Counter::Counted(1),
                        First::Holds(1),
                    ),
                ),
                (
                    read_counter(None, Leaving, Refused),
                    failed(Counter::Counted(1), First::Holds(1)),
                ),
            ],
        },
        Cell {
            unit: reading_counter(None, Leaving),
            anchored: Some(4),
            counter: Counter::Undefined,
            record: First::Holds(1),
            read: None,
            steps: vec![
                (
                    read_counter(None, Leaving, Done),
                    failed(Counter::Undefined, First::Holds(1)),
                ),
                (
                    read_counter(None, Leaving, Refused),
                    failed(Counter::Undefined, First::Holds(1)),
                ),
            ],
        },
        Cell {
            unit: reading_record(None, Leaving, 1),
            anchored: Some(BEGUN),
            counter: Counter::Counted(1),
            record: First::Holds(1),
            read: None,
            steps: vec![
                (
                    read_record(None, Leaving, 1, Done),
                    (
                        Unit::Idle,
                        Some(Reading::Begun(1)),
                        Counter::Counted(1),
                        First::Holds(1),
                    ),
                ),
                (
                    read_record(None, Leaving, 1, Refused),
                    failed(Counter::Counted(1), First::Holds(1)),
                ),
            ],
        },
        Cell {
            unit: reading_record(None, Leaving, 4),
            anchored: Some(4),
            counter: Counter::Counted(4),
            record: First::Holds(1),
            read: None,
            steps: vec![
                (
                    read_record(None, Leaving, 4, Done),
                    (
                        Unit::Idle,
                        Some(Reading::Counted(4)),
                        Counter::Counted(4),
                        First::Holds(1),
                    ),
                ),
                (
                    read_record(None, Leaving, 4, Refused),
                    failed(Counter::Counted(4), First::Holds(1)),
                ),
            ],
        },
        Cell {
            unit: reading_record(None, Leaving, 4),
            anchored: Some(4),
            counter: Counter::Counted(4),
            record: First::Unwritten,
            read: None,
            steps: vec![
                (
                    read_record(None, Leaving, 4, Done),
                    (
                        filling(None, Leaving, 4),
                        None,
                        Counter::Counted(4),
                        First::Unwritten,
                    ),
                ),
                (
                    read_record(None, Leaving, 4, Refused),
                    failed(Counter::Counted(4), First::Unwritten),
                ),
            ],
        },
        Cell {
            unit: reading_record(None, Leaving, 4),
            anchored: Some(4),
            counter: Counter::Counted(4),
            record: First::Absent,
            read: None,
            steps: vec![
                (
                    read_record(None, Leaving, 4, Done),
                    failed(Counter::Counted(4), First::Absent),
                ),
                (
                    read_record(None, Leaving, 4, Refused),
                    failed(Counter::Counted(4), First::Absent),
                ),
            ],
        },
        Cell {
            unit: filling(None, Leaving, 4),
            anchored: Some(4),
            counter: Counter::Counted(4),
            record: First::Unwritten,
            read: None,
            steps: vec![
                (
                    fill(None, Leaving, 4, Done),
                    (
                        Unit::Idle,
                        Some(Reading::Begun(4)),
                        Counter::Counted(4),
                        First::Holds(4),
                    ),
                ),
                (
                    fill(None, Leaving, 4, Lost),
                    failed(Counter::Counted(4), First::Holds(4)),
                ),
                (
                    fill(None, Leaving, 4, Refused),
                    failed(Counter::Counted(4), First::Unwritten),
                ),
            ],
        },
        // The raise's guard: the record read written, or the begin's error
        // `Unbegun` and the run failed.
        Cell {
            unit: Unit::Guarding(4),
            anchored: Some(4),
            counter: Counter::Counted(3),
            record: First::Holds(1),
            read: None,
            steps: vec![
                (
                    Step::Guard {
                        target: 4,
                        answer: Done,
                    },
                    (
                        Unit::RaiseReading(4),
                        None,
                        Counter::Counted(3),
                        First::Holds(1),
                    ),
                ),
                (
                    Step::Guard {
                        target: 4,
                        answer: Refused,
                    },
                    failed(Counter::Counted(3), First::Holds(1)),
                ),
            ],
        },
        Cell {
            unit: Unit::Guarding(4),
            anchored: Some(4),
            counter: Counter::Counted(3),
            record: First::Unwritten,
            read: None,
            steps: vec![
                (
                    Step::Guard {
                        target: 4,
                        answer: Done,
                    },
                    failed(Counter::Counted(3), First::Unwritten),
                ),
                (
                    Step::Guard {
                        target: 4,
                        answer: Refused,
                    },
                    failed(Counter::Counted(3), First::Unwritten),
                ),
            ],
        },
        Cell {
            unit: Unit::Guarding(4),
            anchored: Some(4),
            counter: Counter::Counted(3),
            record: First::Absent,
            read: None,
            steps: vec![
                (
                    Step::Guard {
                        target: 4,
                        answer: Done,
                    },
                    failed(Counter::Counted(3), First::Absent),
                ),
                (
                    Step::Guard {
                        target: 4,
                        answer: Refused,
                    },
                    failed(Counter::Counted(3), First::Absent),
                ),
            ],
        },
        // The raise, one count at a time, the counter read before each:
        // below the target, counted; at it, the last reading; taken away,
        // missing.
        Cell {
            unit: Unit::RaiseReading(4),
            anchored: Some(4),
            counter: Counter::Counted(3),
            record: First::Holds(1),
            read: None,
            steps: vec![
                (
                    Step::RaiseRead {
                        target: 4,
                        answer: Done,
                    },
                    (Unit::Raising(4), None, Counter::Counted(3), First::Holds(1)),
                ),
                (
                    Step::RaiseRead {
                        target: 4,
                        answer: Refused,
                    },
                    failed(Counter::Counted(3), First::Holds(1)),
                ),
            ],
        },
        Cell {
            unit: Unit::RaiseReading(4),
            anchored: Some(4),
            counter: Counter::Counted(4),
            record: First::Holds(1),
            read: None,
            steps: vec![
                (
                    Step::RaiseRead {
                        target: 4,
                        answer: Done,
                    },
                    (
                        reading_counter(None, Leaving),
                        None,
                        Counter::Counted(4),
                        First::Holds(1),
                    ),
                ),
                (
                    Step::RaiseRead {
                        target: 4,
                        answer: Refused,
                    },
                    failed(Counter::Counted(4), First::Holds(1)),
                ),
            ],
        },
        Cell {
            unit: Unit::RaiseReading(4),
            anchored: Some(4),
            counter: Counter::Undefined,
            record: First::Holds(1),
            read: None,
            steps: vec![
                (
                    Step::RaiseRead {
                        target: 4,
                        answer: Done,
                    },
                    failed(Counter::Undefined, First::Holds(1)),
                ),
                (
                    Step::RaiseRead {
                        target: 4,
                        answer: Refused,
                    },
                    failed(Counter::Undefined, First::Holds(1)),
                ),
            ],
        },
        Cell {
            unit: Unit::Raising(4),
            anchored: Some(4),
            counter: Counter::Counted(3),
            record: First::Holds(1),
            read: None,
            steps: vec![
                (
                    Step::Raise {
                        target: 4,
                        answer: Done,
                    },
                    (
                        Unit::RaiseReading(4),
                        None,
                        Counter::Counted(4),
                        First::Holds(1),
                    ),
                ),
                (
                    Step::Raise {
                        target: 4,
                        answer: Lost,
                    },
                    failed(Counter::Counted(4), First::Holds(1)),
                ),
                (
                    Step::Raise {
                        target: 4,
                        answer: Refused,
                    },
                    failed(Counter::Counted(3), First::Holds(1)),
                ),
            ],
        },
        Cell {
            unit: Unit::Raising(4),
            anchored: Some(4),
            counter: Counter::Undefined,
            record: First::Holds(1),
            read: None,
            steps: [Done, Lost, Refused]
                .map(|answer| {
                    (
                        Step::Raise { target: 4, answer },
                        failed(Counter::Undefined, First::Holds(1)),
                    )
                })
                .to_vec(),
        },
    ];
    for cell in cells {
        let mut state = State::new();
        state.unit = cell.unit;
        state.counter = cell.counter;
        state.record = cell.record;
        state.read = cell.read;
        state.history = vec![Version {
            anchored: cell.anchored,
            acts: 0,
        }];
        let left: Vec<(Step, Left)> = state
            .unit_steps()
            .into_iter()
            .map(|step| {
                let mut next = state.clone();
                next.step(step, Mutant::Shipped);
                (step, (next.unit, next.read, next.counter, next.record))
            })
            .collect();
        assert_eq!(left, cell.steps, "{:?}", cell.unit);
    }
}

#[test]
fn every_interleaving_of_acts_crashes_and_restarts_keeps_the_anchor_with_its_ledger() {
    let explored = explore(Mutant::Shipped, EVERY, None)
        .unwrap_or_else(|(broken, schedule)| panic!("{broken:?} after {schedule:?}"));
    // Enough to mean something: every step of the unit, the passes, the
    // restarts and the attacks combined.
    assert!(explored > 10_000, "{explored} states");
}

/// Verifies: REQ-UPDATE-107, REQ-UPDATE-108, REQ-UPDATE-109, REQ-UPDATE-110.
/// Technique: fault-injection. Oracle: specification (each rule of the protocol taken away,
/// the property it is written to protect found broken).
#[test]
fn each_rule_is_needed_and_the_explorer_finds_what_it_protects_broken() {
    for (mutant, protects) in Mutant::TAKEN_AWAY {
        assert!(
            explore(mutant, EVERY, Some(protects)).is_err(),
            "{mutant:?}: {protects:?} not found"
        );
    }
}

/// Verifies: REQ-UPDATE-108, REQ-UPDATE-109. Technique: state-transition, exhaustive.
/// Oracle: invariant (no copy put back past a held anchor, never held for ever, never
/// stalled; a copy from before the begin is the one reach).
#[test]
fn whoever_writes_the_tpm_s_indices_reaches_a_copy_from_before_the_begin_and_no_more() {
    // Two attacks on a schedule: a ledger put back, and one of the TPM's
    // indices written. The record's reset or a write of it reaches a copy
    // from before the begin put back unseen -- the record reset is written
    // at the next run with the counter's count, which then reads as begun
    // -- and nothing further: never a copy put back past an anchor the
    // counter holds, never the brake held for ever. The counter taken away
    // -- the owner's empty authorization allows it until Setup sets one --
    // reaches no copy put back at all: every writer stops until Setup
    // defines it again.
    let bound = |taken_away: bool, record: bool| Bound {
        passes: 3,
        restarts: 1,
        attacks: Attacks {
            most: 2,
            put_back: true,
            taken_away,
            record,
        },
    };
    for (taken_away, record) in [(true, false), (false, true)] {
        let bound = bound(taken_away, record);
        for kept in [Broken::PutBackUnseen, Broken::HeldForEver, Broken::Stalled] {
            if let Err((broken, schedule)) = explore(Mutant::Shipped, bound, Some(kept)) {
                panic!("{bound:?}: {broken:?} after {schedule:?}");
            }
        }
        let before_the_begin = explore(Mutant::Shipped, bound, Some(Broken::BeforeTheBegin));
        if record {
            assert!(
                before_the_begin.is_err(),
                "{bound:?}: a copy from before the begin is caught"
            );
        } else if let Err((broken, schedule)) = before_the_begin {
            panic!("{bound:?}: {broken:?} after {schedule:?}");
        }
    }
}
