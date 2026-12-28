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

/// A writer's pass in flight.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Pass {
    /// Started: to end, or judge.
    Started,
    /// Judging, under the ledger's lock: what it read and whether it adds.
    Judging {
        read: Version,
        anchor: Option<Reading>,
        epoch: bool,
        adds: bool,
    },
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

/// An event, as the schedule names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Event {
    UnitStart,
    UnitReadCounter(Answer),
    UnitReadRecord(Answer),
    UnitFill(Answer),
    UnitCount(Answer),
    UnitGuard(Answer),
    UnitRaiseRead(Answer),
    UnitRaise(Answer),
    PassStart(usize),
    PassEnd(usize),
    PassJudge(usize, bool),
    PassKeep(usize),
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

/// What the TPM answers to a read.
const ANSWERED: [Answer; 2] = [Answer::Done, Answer::Refused];

/// What the TPM answers to a write or a count, whose answer may be lost.
const WRITTEN: [Answer; 3] = [Answer::Done, Answer::Lost, Answer::Refused];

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

    /// The events possible now, under `mutant`, within `bound`.
    fn events(&self, mutant: Mutant, bound: Bound) -> Vec<Event> {
        let mut events = match self.unit {
            Unit::Idle => vec![Event::UnitStart],
            Unit::ReadingCounter { .. } => ANSWERED.map(Event::UnitReadCounter).to_vec(),
            Unit::ReadingRecord { .. } => ANSWERED.map(Event::UnitReadRecord).to_vec(),
            Unit::Filling { .. } => WRITTEN.map(Event::UnitFill).to_vec(),
            Unit::Counting => WRITTEN.map(Event::UnitCount).to_vec(),
            Unit::Guarding(_) => ANSWERED.map(Event::UnitGuard).to_vec(),
            Unit::RaiseReading(_) => ANSWERED.map(Event::UnitRaiseRead).to_vec(),
            Unit::Raising(_) => WRITTEN.map(Event::UnitRaise).to_vec(),
        };
        let judging = self
            .passes
            .iter()
            .any(|pass| matches!(pass, Some(Pass::Judging { .. })));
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
                Some(Pass::Judging { .. }) => events.push(Event::PassKeep(index)),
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

    /// `event` applied: a property it breaks, where it breaks one.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm an event, read together as the model's rules"
    )]
    fn apply(&mut self, event: Event, mutant: Mutant) -> Result<(), Broken> {
        match event {
            Event::UnitStart => {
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
            Event::UnitReadCounter(answer) => {
                let Unit::ReadingCounter { anchored, phase } = self.unit else {
                    unreachable!("the counter is read only where the run reads it")
                };
                match (answer, self.counter) {
                    // Refused, or taken away: missing, as nothing at run
                    // time defines it.
                    (Answer::Refused, _) | (_, Counter::Undefined) => self.failed(),
                    (_, Counter::Unwritten) => self.reading(anchored, phase, Reading::Undefined),
                    // The begin's: its count written into the record over
                    // whatever another wrote there before it.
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
            Event::UnitReadRecord(answer) => {
                let Unit::ReadingRecord {
                    anchored,
                    phase,
                    count,
                } = self.unit
                else {
                    unreachable!("the record is read only after the counter")
                };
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
            Event::UnitFill(answer) => {
                let Unit::Filling {
                    anchored,
                    phase,
                    count,
                } = self.unit
                else {
                    unreachable!("a fill is offered only after the record read unwritten")
                };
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
            Event::UnitCount(answer) => {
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
            Event::UnitGuard(answer) => {
                let Unit::Guarding(target) = self.unit else {
                    unreachable!("a raise's guard is read only where the run raises")
                };
                // The record not written: `Unbegun`, the run failed.
                match (answer, self.record) {
                    (Answer::Done, First::Holds(_)) => self.unit = Unit::RaiseReading(target),
                    _ => self.failed(),
                }
            }
            Event::UnitRaiseRead(answer) => {
                let Unit::RaiseReading(target) = self.unit else {
                    unreachable!("a raise's read is offered only while the run raises")
                };
                match (answer, self.counter) {
                    (Answer::Refused, _) | (_, Counter::Undefined) => self.failed(),
                    (_, Counter::Counted(count)) if count >= target => {
                        self.unit = Unit::ReadingCounter {
                            anchored: None,
                            phase: Phase::Leaving,
                        };
                    }
                    _ => self.unit = Unit::Raising(target),
                }
            }
            Event::UnitRaise(answer) => {
                let Unit::Raising(target) = self.unit else {
                    unreachable!("a count is offered only while the run raises")
                };
                if answer != Answer::Refused {
                    self.counted();
                }
                if answer == Answer::Done && self.counter != Counter::Undefined {
                    self.unit = Unit::RaiseReading(target);
                } else {
                    self.failed();
                }
            }
            Event::PassStart(index) => {
                self.started += 1;
                self.passes[index] = Some(Pass::Started);
            }
            Event::PassEnd(index) => self.passes[index] = None,
            Event::PassJudge(index, adds) => {
                let read = self.ledger();
                let anchor = self.read;
                let epoch = anchor.is_some_and(|anchor| {
                    anchor::behind(read.anchored, anchor)
                        && !(mutant == Mutant::BeginUnheld
                            && read.anchored == Some(BEGUN)
                            && matches!(anchor, Reading::Counted(_)))
                });
                self.passes[index] = Some(Pass::Judging {
                    read,
                    anchor,
                    epoch,
                    adds,
                });
                if self.owed(anchor) && !epoch {
                    return Err(self.unseen(read));
                }
                if epoch && self.attacks == 0 {
                    return Err(Broken::EpochWithoutCause);
                }
            }
            Event::PassKeep(index) => {
                let Some(Pass::Judging {
                    read,
                    anchor,
                    epoch,
                    adds,
                }) = self.passes[index]
                else {
                    unreachable!("a keep is offered only to a pass that judged")
                };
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
            Event::EngineAppend => {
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
            }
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
        if self.unit == Unit::Idle {
            let _ = self.apply(Event::UnitStart, mutant);
        }
        while self.unit != Unit::Idle {
            let next = match self.unit {
                Unit::Idle => unreachable!("the loop ends where the run is idle"),
                Unit::ReadingCounter { .. } => Event::UnitReadCounter(Answer::Done),
                Unit::ReadingRecord { .. } => Event::UnitReadRecord(Answer::Done),
                Unit::Filling { .. } => Event::UnitFill(Answer::Done),
                Unit::Counting => Event::UnitCount(Answer::Done),
                Unit::Guarding(_) => Event::UnitGuard(Answer::Done),
                Unit::RaiseReading(_) => Event::UnitRaiseRead(Answer::Done),
                Unit::Raising(_) => Event::UnitRaise(Answer::Done),
            };
            let _ = self.apply(next, mutant);
        }
    }

    /// A unit's run and a pass after it that adds an act and keeps, without
    /// a fault: each property is the explorer's, and not judged here.
    fn round(&mut self, mutant: Mutant) {
        self.unit_run(mutant);
        self.started = 0;
        for event in [
            Event::PassStart(0),
            Event::PassJudge(0, true),
            Event::PassKeep(0),
        ] {
            let _ = self.apply(event, mutant);
        }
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
                Some(Pass::Judging { .. }) => {
                    let _ = state.apply(Event::PassKeep(index), mutant);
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
        let _ = state.apply(Event::PassJudge(0, true), mutant);
        if matches!(state.passes[0], Some(Pass::Judging { epoch: true, .. })) {
            return Some(Broken::HeldForEver);
        }
        let _ = state.apply(Event::PassKeep(0), mutant);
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

/// Verifies: REQ-UPDATE-107, REQ-UPDATE-108, REQ-UPDATE-109, REQ-UPDATE-110.
/// Technique: state-transition, exhaustive. Oracle: invariant (the module's four properties,
/// held in every state reached within the bound).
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
