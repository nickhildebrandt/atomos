// SPDX-License-Identifier: Apache-2.0

//! The model check of the velocity brake's ledger anchor in the TPM
//! (decision 0097, amended 2026-12-22; QA's proof of 2026-12-22, that the
//! ledger and its anchor disagreed after a publication and a restart).
//!
//! Three parties, each as the machine has it. The **ledger** on the ESP,
//! which only a writer's pass keeps, whole, synced, renamed into place:
//! every version of it kept is in the model's history, so that an older
//! one can be put back. The **TPM**: the counter -- undefined, defined and
//! never counted, or counted, a counter defined and counted for the first
//! time starting above every count the TPM ever had -- and the record of
//! the count it was begun at beside it (atomos-image's `floor::first`) --
//! absent, unwritten, or holding a count -- each command taking effect
//! whole and kept at once, as swtpm and a TPM's NV memory keep an index
//! that is not orderly (the oracle in `tests/floor.rs` stops one unasked
//! and reads both back). And what the brake's clock unit leaves in
//! `/run` for the passes, as `atomos_image::floor`'s commands leave it,
//! step by step: the counter's files first, the record's after them, each
//! read whole only once its last file is there -- each step an event of
//! its own, the TPM answering it or refusing it until the patience is
//! spent, and a raise's answer lost besides.
//!
//! Every decision is the shipped one: [`anchor::counter`] for what the
//! files say, [`anchor::asked`] for the unit, [`anchor::behind`] for a
//! pass's epoch, [`anchor::kept`] for what it keeps -- and for what the
//! engine's append keeps for a writer that judges no epoch of its own, the
//! journal's checkpointer, which `Log::append` is ([`Event::EngineAppend`]).
//!
//! **What is explored, exhaustively:** every interleaving, to a bound, of
//! the unit's runs -- each step apart, a pass free to come between any two
//! -- of up to two writers' passes, each ending at its start or judging,
//! adding an act or not, and keeping, under the ledger's lock, and of the
//! engine's appends, each in one step under that lock; of a restart
//! -- a power cut, a reset -- at any point, `/run` and every pass in
//! flight lost, the TPM kept; and of the attacks: a ledger put back to any
//! copy it ever was, the counter taken away, and -- by whoever writes the
//! TPM's indices, as the counter is counted -- the record reset unwritten,
//! written with the counter's count, one above it or one it never held,
//! or taken away.
//!
//! **What must hold:**
//!
//! 1. *No epoch without an attack*: a restart anywhere -- between the
//!    begin's steps, before any pass, in a raise -- begins none;
//! 2. *never held for ever*: from every state reached, two unit runs and
//!    passes without a fault leave the second pass beginning no epoch, and
//!    the unit's run after it raises the counter to the ledger's anchor;
//! 3. *a copy put back is caught*: where a ledger is put back past an act
//!    whose anchor the counter has taken -- or the counter taken away under
//!    a ledger anchored -- the next pass that reads the counter begins an
//!    epoch;
//! 4. *no act lost*: without an attack, the ledger holds every act a pass
//!    kept.
//!
//! **And each rule is needed**: every [`Mutant`] takes one away and the
//! explorer finds the property it protects broken.
//!
//! **Whoever writes the TPM's indices** -- the record's authorization is
//! its own empty value, the counter's too, and the owner's is empty --
//! reaches with the record what taking the counter away reached already:
//! a copy of the ledger from before the begin put back unseen
//! ([`Broken::BeforeTheBegin`]), and nothing else; alone, the record reset
//! or written false begins an epoch or holds a raise back -- a denial -- and
//! never holds the brake for ever or loses an act.
//!
//! **Assumed:** a command whose answer was lost is tried again by the
//! commands as one refused for a moment; for every step but the raise --
//! which reads back what it counted -- and the record's write -- whose
//! tries may all be refused after it took effect -- that ends where the
//! answered command ends, and is not explored apart. A pass reads the
//! unit's files in one step: each run takes every file away before it
//! writes any, writes the counter's before the record's, and changes the
//! record only in a begin, so no read across a run's writes pairs a count
//! with a record it was not read beside.

use std::collections::HashSet;

use atomos_ledger::anchor::{self, Asked, BEGUN, First, Reading};

/// One rule taken away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mutant {
    /// The shipped rules, all of them.
    Shipped,
    /// The record kept in memory, lost at a restart -- the mark in `/run`
    /// before the record.
    RecordInMemory,
    /// An unwritten record read as no begin.
    UnwrittenCounted,
    /// A begin that counts without resetting the record first.
    NoReset,
    /// A record found unwritten left so.
    NoFill,
    /// A raise that does not wait for the record read written.
    UnguardedRaise,
    /// The counter's files read whole before the record's are there: no
    /// mark of a record found absent.
    AbsentUnmarked,
    /// Passes read and keep the ledger without its lock.
    NoLock,
    /// A ledger anchored at the begin is taken under any count: the hole
    /// the security review's finding 3 closed.
    BeginUnheld,
    /// A pass that begins an epoch keeps the ledger's anchor as it was.
    EpochUnanchored,
    /// The engine's append anchors whatever the counter reads, behind or
    /// not.
    EngineUnguarded,
}

impl Mutant {
    /// Each rule taken away, and the property it protects.
    const TAKEN_AWAY: [(Self, Broken); 10] = [
        (Self::RecordInMemory, Broken::EpochWithoutCause),
        (Self::UnwrittenCounted, Broken::EpochWithoutCause),
        (Self::NoReset, Broken::EpochWithoutCause),
        (Self::NoFill, Broken::Stalled),
        (Self::UnguardedRaise, Broken::PutBackUnseen),
        (Self::AbsentUnmarked, Broken::EpochWithoutCause),
        (Self::NoLock, Broken::ActLost),
        (Self::BeginUnheld, Broken::PutBackUnseen),
        (Self::EpochUnanchored, Broken::HeldForEver),
        (Self::EngineUnguarded, Broken::PutBackUnseen),
    ];
}

/// The counter, as the TPM holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Counter {
    /// No index at its handle.
    Undefined,
    /// Defined, never counted.
    Unwritten,
    /// Counted to this.
    Counted(u64),
}

/// What the unit left in `/run` for the passes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Read {
    /// Nothing that reads whole: cleared by a run under way, or the TPM
    /// refused.
    Unknown,
    /// None the TPM holds counted.
    Undefined,
    /// The count, and the record once read.
    Count(u64, Option<First>),
}

/// How the TPM answers a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Answer {
    /// Done, and said so.
    Done,
    /// Done, and the answer lost: the commands try again, and read.
    Lost,
    /// Refused until the patience is spent.
    Refused,
}

/// Where the unit's run is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Unit {
    /// Not running.
    Idle,
    /// Its peek took away what an earlier run left: to read the counter.
    Peeking,
    /// The peek read the counter, counted to `count`: to read the record.
    PeekingRecord { count: u64 },
    /// It read, and is to ask the program.
    Peeked,
    /// The read that begins or raises, `raise` the count asked for:
    /// defining, resetting, counting, or reading the counter, as the TPM's
    /// state calls for; `reset` how far the record's reset went in this
    /// try.
    Looping { raise: Option<u64>, reset: Reset },
    /// The counter read, counted to `count`: to read the record.
    ReadingRecord { raise: Option<u64>, count: u64 },
    /// The record read unwritten beside `count`: to write it with the count.
    Filling { raise: Option<u64>, count: u64 },
    /// To raise the counter to this, once the record was read written.
    Raising(u64),
}

impl Unit {
    /// Where a step of the read that begins or raises leaves the unit: the
    /// loop round again at `reset`, or the run ended where the TPM refused.
    const fn looped(answer: Answer, raise: Option<u64>, reset: Reset) -> Self {
        match answer {
            Answer::Refused => Self::Idle,
            Answer::Done | Answer::Lost => Self::Looping { raise, reset },
        }
    }
}

/// How far a begin's reset of the record went.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Reset {
    /// Not begun.
    No,
    /// The record taken away, to be defined again.
    Undefined,
    /// Defined unwritten: the counter may be counted.
    Done,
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
    read: Read,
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
/// and what it carries --, so that a step is never taken where the run is
/// not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The run begins: its peek takes away what an earlier run left.
    Start,
    /// The peek reads the counter.
    Peek(Answer),
    /// The peek reads the record, beside the count it read.
    PeekRecord { count: u64, answer: Answer },
    /// The program is asked.
    Ask,
    /// The read that begins or raises defines the counter.
    Define { raise: Option<u64>, answer: Answer },
    /// It takes the record away, to define it again.
    ResetUndefine { raise: Option<u64>, answer: Answer },
    /// It defines the record unwritten.
    ResetDefine { raise: Option<u64>, answer: Answer },
    /// It counts the counter.
    Count { raise: Option<u64>, answer: Answer },
    /// It reads the counter, counted to `count`.
    Read {
        raise: Option<u64>,
        count: u64,
        answer: Answer,
    },
    /// It reads the record, beside the count it read.
    ReadRecord {
        raise: Option<u64>,
        count: u64,
        answer: Answer,
    },
    /// It writes the record, read unwritten, with the count.
    Fill {
        raise: Option<u64>,
        count: u64,
        answer: Answer,
    },
    /// It raises the counter toward `target`.
    Raise { target: u64, answer: Answer },
}

/// An event, as the schedule names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Event {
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

/// What the TPM answers to a step that cannot lose its answer apart.
const ANSWERED: [Answer; 2] = [Answer::Done, Answer::Refused];

/// What the TPM answers to a step whose answer may be lost apart.
const EVERY_ANSWER: [Answer; 3] = [Answer::Done, Answer::Lost, Answer::Refused];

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
            counter: Counter::Undefined,
            record: First::Absent,
            highest: 0,
            read: Read::Unknown,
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

    /// The counter as a pass and the program read it
    /// (atomos-update's `Machine`, the brake's [`anchor::Anchor`]).
    fn anchor(&self, mutant: Mutant) -> Option<Reading> {
        match self.read {
            Read::Unknown => None,
            Read::Undefined => Some(Reading::Undefined),
            // The counter's files there, the record's not yet: unknown --
            // or, the mutant, no record.
            Read::Count(count, None) => {
                (mutant == Mutant::AbsentUnmarked).then_some(Reading::Counted(count))
            }
            Read::Count(count, Some(First::Unwritten)) if mutant == Mutant::UnwrittenCounted => {
                Some(Reading::Counted(count))
            }
            Read::Count(count, Some(record)) => Some(anchor::counter(count, record)),
        }
    }

    /// The steps the unit's run may take now: each where the run is, under
    /// each answer the TPM may give -- in the read that begins or raises,
    /// the step the TPM's state calls for.
    fn unit_steps(&self, mutant: Mutant) -> Vec<Step> {
        match self.unit {
            Unit::Idle => vec![Step::Start],
            Unit::Peeking => each(ANSWERED, Step::Peek),
            Unit::PeekingRecord { count } => {
                each(ANSWERED, |answer| Step::PeekRecord { count, answer })
            }
            Unit::Peeked => vec![Step::Ask],
            Unit::Looping { raise, reset } => match self.counter {
                Counter::Undefined => each(ANSWERED, |answer| Step::Define { raise, answer }),
                Counter::Unwritten if mutant == Mutant::NoReset => {
                    each(ANSWERED, |answer| Step::Count { raise, answer })
                }
                Counter::Unwritten => match (reset, self.record) {
                    (Reset::No, First::Absent) | (Reset::Undefined, _) => {
                        each(ANSWERED, |answer| Step::ResetDefine { raise, answer })
                    }
                    (Reset::No, _) => {
                        each(ANSWERED, |answer| Step::ResetUndefine { raise, answer })
                    }
                    (Reset::Done, _) => each(ANSWERED, |answer| Step::Count { raise, answer }),
                },
                Counter::Counted(count) => each(ANSWERED, |answer| Step::Read {
                    raise,
                    count,
                    answer,
                }),
            },
            Unit::ReadingRecord { raise, count } => each(ANSWERED, |answer| Step::ReadRecord {
                raise,
                count,
                answer,
            }),
            Unit::Filling { raise, count } => each(EVERY_ANSWER, |answer| Step::Fill {
                raise,
                count,
                answer,
            }),
            Unit::Raising(target) => each(EVERY_ANSWER, |answer| Step::Raise { target, answer }),
        }
    }

    /// The events possible now, under `mutant`, within `bound`.
    fn events(&self, mutant: Mutant, bound: Bound) -> Vec<Event> {
        let mut events: Vec<Event> = self
            .unit_steps(mutant)
            .into_iter()
            .map(Event::Unit)
            .collect();
        let judging = self
            .passes
            .iter()
            .any(|pass| matches!(pass, Some(Pass::Judging(_))));
        let locked = judging && mutant != Mutant::NoLock;
        for (index, pass) in self.passes.iter().enumerate() {
            match pass {
                None if self.started < bound.passes && !locked => {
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

    /// The read of a begin or a raise ended -- the record read as it is
    /// now, or the TPM refused a step: the raise, where one is asked for and
    /// the record was read written or found absent; idle otherwise.
    fn after_the_record(&mut self, raise: Option<u64>, mutant: Mutant) {
        let read_written = matches!(
            self.read,
            Read::Count(_, Some(First::Holds(_) | First::Absent))
        );
        self.unit = match raise {
            Some(target) if read_written || mutant == Mutant::UnguardedRaise => {
                Unit::Raising(target)
            }
            _ => Unit::Idle,
        };
    }

    /// `step` of the unit's run taken.
    fn step(&mut self, step: Step, mutant: Mutant) {
        match step {
            Step::Start => {
                // The peek takes away what an earlier run left.
                self.read = Read::Unknown;
                self.unit = Unit::Peeking;
            }
            Step::Peek(answer) => match (answer, self.counter) {
                (Answer::Refused, _) => {
                    self.read = Read::Unknown;
                    self.unit = Unit::Peeked;
                }
                (_, Counter::Undefined | Counter::Unwritten) => {
                    self.read = Read::Undefined;
                    self.unit = Unit::Peeked;
                }
                (_, Counter::Counted(count)) => {
                    self.read = Read::Count(count, None);
                    self.unit = Unit::PeekingRecord { count };
                }
            },
            Step::PeekRecord { count, answer } => {
                self.read = if answer == Answer::Refused {
                    Read::Unknown
                } else {
                    Read::Count(count, Some(self.record))
                };
                self.unit = Unit::Peeked;
            }
            Step::Ask => self.ask(mutant),
            Step::Define { raise, answer } => {
                // The loop goes round: the next try resets the record.
                self.unit = Unit::looped(answer, raise, Reset::No);
                if answer != Answer::Refused {
                    self.counter = Counter::Unwritten;
                }
            }
            Step::ResetUndefine { raise, answer } => {
                self.unit = Unit::looped(answer, raise, Reset::Undefined);
                if answer != Answer::Refused {
                    self.record = First::Absent;
                }
            }
            Step::ResetDefine { raise, answer } => {
                self.unit = Unit::looped(answer, raise, Reset::Done);
                if answer != Answer::Refused {
                    self.record = First::Unwritten;
                }
            }
            Step::Count { raise, answer } => {
                // The loop goes round: the next try reads the counter.
                self.unit = Unit::looped(answer, raise, Reset::No);
                if answer != Answer::Refused {
                    self.highest += 1;
                    self.counter = Counter::Counted(self.highest);
                }
            }
            Step::Read {
                raise,
                count,
                answer,
            } => {
                if answer == Answer::Refused {
                    self.read = Read::Unknown;
                    self.after_the_record(raise, mutant);
                } else {
                    self.read = Read::Count(count, None);
                    self.unit = Unit::ReadingRecord { raise, count };
                }
            }
            Step::ReadRecord {
                raise,
                count,
                answer,
            } => {
                if answer == Answer::Refused {
                    self.read = Read::Unknown;
                    self.after_the_record(raise, mutant);
                } else {
                    self.read = Read::Count(count, Some(self.record));
                    if self.record == First::Unwritten && mutant != Mutant::NoFill {
                        self.unit = Unit::Filling { raise, count };
                    } else {
                        self.after_the_record(raise, mutant);
                    }
                }
            }
            Step::Fill {
                raise,
                count,
                answer,
            } => self.filled(raise, count, answer, mutant),
            Step::Raise { target, answer } => self.raised(target, answer),
        }
    }

    /// The raise toward `target` answered `answer`: what it leaves -- the
    /// count it read last, the one before where the answer was lost and
    /// the TPM answered no more, or where it refused to count -- beside
    /// what the read left of the record: nothing whole where it left
    /// nothing.
    fn raised(&mut self, target: u64, answer: Answer) {
        let left = match (self.counter, answer) {
            (Counter::Counted(count), Answer::Done | Answer::Lost) if count < target => {
                self.highest = self.highest.max(count + 1);
                self.counter = Counter::Counted(count + 1);
                Some(if answer == Answer::Done {
                    count + 1
                } else {
                    count
                })
            }
            (Counter::Counted(count), _) => Some(count),
            _ => None,
        };
        self.read = match (left, self.read) {
            (Some(count), Read::Count(_, record)) => Read::Count(count, record),
            _ => Read::Unknown,
        };
        self.unit = Unit::Idle;
    }

    /// Pass `index` judging, adding an act or not: what it judged, and a
    /// property its judgement breaks, where it breaks one.
    fn judge(&mut self, index: usize, adds: bool, mutant: Mutant) -> (Judged, Result<(), Broken>) {
        let read = self.ledger();
        let anchor = self.anchor(mutant);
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

    /// The program asked what the run does: nothing, or the read that
    /// begins or raises, what was left taken away first.
    fn ask(&mut self, mutant: Mutant) {
        self.unit = match anchor::asked(self.ledger().anchored, self.anchor(mutant)) {
            Asked::Nothing => Unit::Idle,
            // The read that begins or raises: what was left taken
            // away first.
            Asked::Begin => {
                self.read = Read::Unknown;
                Unit::Looping {
                    raise: None,
                    reset: Reset::No,
                }
            }
            Asked::Raise(target) => {
                self.read = Read::Unknown;
                Unit::Looping {
                    raise: Some(target),
                    reset: Reset::No,
                }
            }
        };
    }

    /// The record, read unwritten beside `count`, written with it.
    fn filled(&mut self, raise: Option<u64>, count: u64, answer: Answer, mutant: Mutant) {
        // Written with the count read -- over whatever the TPM holds
        // there now -- and read again; or written, and every try
        // after the lost answer refused; or refused.
        if answer != Answer::Refused {
            self.record = First::Holds(count);
        }
        self.read = if answer == Answer::Done {
            Read::Count(count, Some(self.record))
        } else {
            Read::Unknown
        };
        self.after_the_record(raise, mutant);
    }

    /// A writer's append through the engine, which judges no epoch: an act
    /// added and anchored as [`anchor::kept`] says, or refused -- a property
    /// it breaks, where it breaks one.
    fn engine_append(&mut self, mutant: Mutant) -> Result<(), Broken> {
        self.started += 1;
        let read = self.ledger();
        let anchor = self.anchor(mutant);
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
                self.read = Read::Unknown;
                self.unit = Unit::Idle;
                self.passes = [None; 2];
                if mutant == Mutant::RecordInMemory {
                    self.record = First::Absent;
                }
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
    /// counter had reached -- as read, or before it was taken away -- or the
    /// counter is gone under a ledger anchored past the begin.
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
            Some(Reading::Counted(count) | Reading::Begun(count)) => lost(count),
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
            && let Some(&next) = self.unit_steps(mutant).first()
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
    /// where one does.
    fn unsettled(&self, mutant: Mutant) -> Option<Broken> {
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

/// Where the unit's run is -- with what the TPM holds and what the run
/// left in `/run` --, the steps it offers there and where each leaves it.
struct Cell {
    unit: Unit,
    counter: Counter,
    record: First,
    anchored: Option<u64>,
    read: Read,
    steps: Vec<Step>,
    after: Vec<Unit>,
}

/// Every place the unit's run can be, under every step it offers there and
/// each answer the TPM may give it, by the model's account of the clock
/// unit (the module's documentation and `atomos_image::floor`'s commands):
/// the steps offered -- the TPM commands the run sends -- and the place each
/// leaves the run at. A step refused ends the run; a lost answer is tried
/// again as a refusal but where the write took effect.
///
/// Verifies: REQ-CI-6162, REQ-UPDATE-107, REQ-UPDATE-108. Technique:
/// state-transition. Oracle: specification.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one table, a cell a place of the unit's run, read whole"
)]
fn every_step_of_the_unit_s_run_leads_where_the_clock_unit_goes() {
    use Answer::{Done, Lost, Refused};
    let looping = |raise: Option<u64>, reset: Reset| Unit::Looping { raise, reset };
    let cells = [
        // Idle: a run begins with its peek.
        Cell {
            unit: Unit::Idle,
            counter: Counter::Undefined,
            record: First::Absent,
            anchored: None,
            read: Read::Unknown,
            steps: vec![Step::Start],
            after: vec![Unit::Peeking],
        },
        // The peek: no counter -- or one refused -- asks the program at
        // once; a counter counted reads its record first.
        Cell {
            unit: Unit::Peeking,
            counter: Counter::Undefined,
            record: First::Absent,
            anchored: None,
            read: Read::Unknown,
            steps: vec![Step::Peek(Done), Step::Peek(Refused)],
            after: vec![Unit::Peeked, Unit::Peeked],
        },
        Cell {
            unit: Unit::Peeking,
            counter: Counter::Counted(3),
            record: First::Holds(1),
            anchored: None,
            read: Read::Unknown,
            steps: vec![Step::Peek(Done), Step::Peek(Refused)],
            after: vec![Unit::PeekingRecord { count: 3 }, Unit::Peeked],
        },
        Cell {
            unit: Unit::PeekingRecord { count: 3 },
            counter: Counter::Counted(3),
            record: First::Holds(1),
            anchored: None,
            read: Read::Count(3, None),
            steps: vec![
                Step::PeekRecord {
                    count: 3,
                    answer: Done,
                },
                Step::PeekRecord {
                    count: 3,
                    answer: Refused,
                },
            ],
            after: vec![Unit::Peeked, Unit::Peeked],
        },
        // The program asked: nothing for a ledger never anchored, the
        // begin for one anchored at it under no counter, the raise for
        // one anchored one above the counter.
        Cell {
            unit: Unit::Peeked,
            counter: Counter::Undefined,
            record: First::Absent,
            anchored: None,
            read: Read::Undefined,
            steps: vec![Step::Ask],
            after: vec![Unit::Idle],
        },
        Cell {
            unit: Unit::Peeked,
            counter: Counter::Undefined,
            record: First::Absent,
            anchored: Some(BEGUN),
            read: Read::Undefined,
            steps: vec![Step::Ask],
            after: vec![looping(None, Reset::No)],
        },
        Cell {
            unit: Unit::Peeked,
            counter: Counter::Counted(3),
            record: First::Holds(1),
            anchored: Some(4),
            read: Read::Count(3, Some(First::Holds(1))),
            steps: vec![Step::Ask],
            after: vec![looping(Some(4), Reset::No)],
        },
        // The read that begins or raises: the step the TPM's state calls
        // for, round again until the counter reads.
        Cell {
            unit: looping(None, Reset::No),
            counter: Counter::Undefined,
            record: First::Absent,
            anchored: Some(BEGUN),
            read: Read::Unknown,
            steps: vec![
                Step::Define {
                    raise: None,
                    answer: Done,
                },
                Step::Define {
                    raise: None,
                    answer: Refused,
                },
            ],
            after: vec![looping(None, Reset::No), Unit::Idle],
        },
        Cell {
            unit: looping(None, Reset::No),
            counter: Counter::Unwritten,
            record: First::Holds(1),
            anchored: Some(BEGUN),
            read: Read::Unknown,
            steps: vec![
                Step::ResetUndefine {
                    raise: None,
                    answer: Done,
                },
                Step::ResetUndefine {
                    raise: None,
                    answer: Refused,
                },
            ],
            after: vec![looping(None, Reset::Undefined), Unit::Idle],
        },
        Cell {
            unit: looping(None, Reset::No),
            counter: Counter::Unwritten,
            record: First::Absent,
            anchored: Some(BEGUN),
            read: Read::Unknown,
            steps: vec![
                Step::ResetDefine {
                    raise: None,
                    answer: Done,
                },
                Step::ResetDefine {
                    raise: None,
                    answer: Refused,
                },
            ],
            after: vec![looping(None, Reset::Done), Unit::Idle],
        },
        Cell {
            unit: looping(None, Reset::Undefined),
            counter: Counter::Unwritten,
            record: First::Absent,
            anchored: Some(BEGUN),
            read: Read::Unknown,
            steps: vec![
                Step::ResetDefine {
                    raise: None,
                    answer: Done,
                },
                Step::ResetDefine {
                    raise: None,
                    answer: Refused,
                },
            ],
            after: vec![looping(None, Reset::Done), Unit::Idle],
        },
        Cell {
            unit: looping(None, Reset::Done),
            counter: Counter::Unwritten,
            record: First::Unwritten,
            anchored: Some(BEGUN),
            read: Read::Unknown,
            steps: vec![
                Step::Count {
                    raise: None,
                    answer: Done,
                },
                Step::Count {
                    raise: None,
                    answer: Refused,
                },
            ],
            after: vec![looping(None, Reset::No), Unit::Idle],
        },
        Cell {
            unit: looping(Some(4), Reset::No),
            counter: Counter::Counted(3),
            record: First::Holds(1),
            anchored: Some(4),
            read: Read::Unknown,
            steps: vec![
                Step::Read {
                    raise: Some(4),
                    count: 3,
                    answer: Done,
                },
                Step::Read {
                    raise: Some(4),
                    count: 3,
                    answer: Refused,
                },
            ],
            after: vec![
                Unit::ReadingRecord {
                    raise: Some(4),
                    count: 3,
                },
                Unit::Idle,
            ],
        },
        // The record read: written, the raise follows; unwritten, it is
        // written first.
        Cell {
            unit: Unit::ReadingRecord {
                raise: Some(4),
                count: 3,
            },
            counter: Counter::Counted(3),
            record: First::Holds(1),
            anchored: Some(4),
            read: Read::Count(3, None),
            steps: vec![
                Step::ReadRecord {
                    raise: Some(4),
                    count: 3,
                    answer: Done,
                },
                Step::ReadRecord {
                    raise: Some(4),
                    count: 3,
                    answer: Refused,
                },
            ],
            after: vec![Unit::Raising(4), Unit::Idle],
        },
        Cell {
            unit: Unit::ReadingRecord {
                raise: Some(4),
                count: 3,
            },
            counter: Counter::Counted(3),
            record: First::Unwritten,
            anchored: Some(4),
            read: Read::Count(3, None),
            steps: vec![
                Step::ReadRecord {
                    raise: Some(4),
                    count: 3,
                    answer: Done,
                },
                Step::ReadRecord {
                    raise: Some(4),
                    count: 3,
                    answer: Refused,
                },
            ],
            after: vec![
                Unit::Filling {
                    raise: Some(4),
                    count: 3,
                },
                Unit::Idle,
            ],
        },
        // The record written: read again, the raise follows; its answer
        // lost or refused, the run ends without the raise.
        Cell {
            unit: Unit::Filling {
                raise: Some(4),
                count: 3,
            },
            counter: Counter::Counted(3),
            record: First::Unwritten,
            anchored: Some(4),
            read: Read::Count(3, Some(First::Unwritten)),
            steps: [Done, Lost, Refused]
                .map(|answer| Step::Fill {
                    raise: Some(4),
                    count: 3,
                    answer,
                })
                .to_vec(),
            after: vec![Unit::Raising(4), Unit::Idle, Unit::Idle],
        },
        // The raise: the run ends whatever the TPM answers.
        Cell {
            unit: Unit::Raising(4),
            counter: Counter::Counted(3),
            record: First::Holds(3),
            anchored: Some(4),
            read: Read::Count(3, Some(First::Holds(3))),
            steps: [Done, Lost, Refused]
                .map(|answer| Step::Raise { target: 4, answer })
                .to_vec(),
            after: vec![Unit::Idle, Unit::Idle, Unit::Idle],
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
        let steps = state.unit_steps(Mutant::Shipped);
        let after: Vec<Unit> = steps
            .iter()
            .map(|step| {
                let mut next = state.clone();
                next.step(*step, Mutant::Shipped);
                next.unit
            })
            .collect();
        assert_eq!(
            (&steps, &after),
            (&cell.steps, &cell.after),
            "{:?}",
            cell.unit
        );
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

#[test]
fn each_rule_is_needed_and_the_explorer_finds_what_it_protects_broken() {
    for (mutant, protects) in Mutant::TAKEN_AWAY {
        assert!(
            explore(mutant, EVERY, Some(protects)).is_err(),
            "{mutant:?}: {protects:?} not found"
        );
    }
}

#[test]
fn whoever_writes_the_tpm_s_indices_reaches_with_the_record_no_more_than_without_it() {
    // Two attacks on a schedule: a ledger put back, and one of the TPM's
    // indices written. A copy from before the begin is put back unseen
    // where the counter is taken away -- decision 0097's threat model, as
    // the owner's empty authorization leaves it -- and the record's reset
    // or a write of it reaches that, and nothing further: never a copy put
    // back past an anchor the counter holds, never the brake held for ever.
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
        assert!(
            explore(Mutant::Shipped, bound, Some(Broken::BeforeTheBegin)).is_err(),
            "{bound:?}: a copy from before the begin is caught"
        );
    }
}
