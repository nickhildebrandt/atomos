// SPDX-License-Identifier: Apache-2.0

//! The planned move of a volume set: every volume of one workload taken
//! from its home, the **source**, to another machine, the **target**,
//! without loss (decision 0127 rule 8, as amended 2026-12-30; the owner's
//! D-20261226-1644: "stop, last snapshot copied, start elsewhere, nothing
//! lost"). A maintenance, a planned shutdown and an administrator's command
//! move a workload so (D-20261226-1658); nothing moves by itself after an
//! unplanned failure (D-20261227-2253).
//!
//! [`Move`] decides and does nothing: the program that carries a move out
//! -- its executor -- records the move in the volume's record, asks it for
//! the next [`Order`], carries the order out on the machine it names, and
//! hands it the machine's [`Answer`]; a move that [`Move::heard`] an answer
//! that completes its step is recorded, by compare-and-swap, before the
//! next order is given. The steps, in their order ([`Stage`]):
//!
//! 1. *checked* -- the source and the target answer, and the target has
//!    room for the data and the workload; nothing has changed yet;
//! 2. *seeded* -- the target pulls while the workload runs, until what is
//!    left is one short increment; a volume the target holds no copy of is
//!    sent whole here, so that a move needs no standing copy;
//! 3. *stopped* -- the workload's placement is taken away first, so that it
//!    starts on no machine, then it is stopped and the source reports the
//!    volumes unstaged;
//! 4. *sealed* -- the source takes the final snapshot of each volume and
//!    sets its datasets read-only (quiescing, rule 6);
//! 5. *pulled* -- the target reports each final snapshot, by GUID, as its
//!    newest;
//! 6. *released* -- the source writes on its own datasets that it is the
//!    volumes' home no more ([`Standing::Released`]), durably;
//! 7. *taken* -- the target writes each volume's next generation, writable,
//!    and that it is the home, then takes the volume's first snapshot in
//!    that generation, so that its list states it before the record names
//!    it and a copy pulls from it at once ([`Target::decide`]);
//! 8. *placed* -- the workload may start on the target, and starts.
//!
//! **The order is the invariant.** The source is released before the target
//! is taken, so at every moment -- a power cut between any two steps, or
//! between two volumes of one step, included -- at most one machine's
//! datasets say [`Standing::Home`], and only the home the record names is
//! staged ([`Read::stages`]).
//!
//! **Failure.** Up to and including *pulled* the move goes back
//! ([`Move::abandon`]): the source is made writable and the home again, at
//! its old generation, and the workload starts where it was -- or, before
//! the stop is ordered, while nothing but the target changed, the move is
//! over at once, returned. After *released* it goes back only once the
//! target answers that it has not taken the volumes -- an answer that
//! binds: the target renounces the move's final snapshots on its datasets
//! before it answers ([`Standing::Renounced`]), and takes none of them
//! afterwards, so that a take an earlier executor sent and that arrives
//! late makes no second home. Where the target does not answer, the workload stays stopped and
//! the move says so, naming the step and the machine it waits for
//! ([`Move::standstill`]); it never guesses. From *taken* on it goes only
//! forward.
//!
//! **Whoever carries it out may die at any point**: another reads the
//! record and goes on from the recorded step, and every order carried out
//! twice is the same as carried out once -- a source sealed already, its
//! datasets read-only, reports the same final snapshots, a target that took
//! the volumes answers that it took them. Two executors at once are kept
//! apart by the record's compare-and-swap: one whose write fails reads the
//! record again.
//!
//! **Every order is fenced by the record's version.** An executor gives each
//! order with the version of the record it read it from; a machine carries
//! out no order of an older version than one it carried out already -- the
//! version it keeps beside the volumes. So an order an executor frozen long
//! ago gives late changes nothing that moved on without it: a source the
//! move went back to is sealed, released or stopped by no late order, for
//! every way back from a stop reinstates the source, by an order of a later
//! version, before it places the workload there again -- as the model
//! check's mutant that carries out every order however late shows. No
//! second check of the record where the placement is written is needed:
//! the model check finds nothing broken without one. The version is the
//! counter of the set's one record -- one object, so that one
//! compare-and-swap moves every volume of the set -- which every step of
//! every move of the set raises: a later move's orders are never older than
//! an earlier one's, and a machine keeps one [`Fence`] for the set.

use std::collections::BTreeMap;

use crate::generation::Generation;
use crate::home::Home;

/// The dataset property a machine records its standing in, for each volume
/// of the set ([`Standing`]).
pub const PROPERTY: &str = "atomos:home";

/// A step of the move forward, in its order: each is recorded once the
/// machines answered that it was done.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stage {
    /// The move is recorded; nothing is done.
    Asked,
    /// Both machines answered, and the target has room.
    Checked,
    /// The target holds all but one short increment.
    Seeded,
    /// The placement is taken away and the workload stopped.
    Stopped,
    /// The source is read-only, its final snapshots taken.
    Sealed,
    /// The target holds every final snapshot as its newest.
    Pulled,
    /// The source is the volumes' home no more.
    Released,
    /// The target is the volumes' home, one generation on.
    Taken,
    /// The workload runs on the target: the move is done.
    Placed,
}

/// How far the way back has come.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Return {
    /// The move goes back: nothing more of it goes forward.
    Begun,
    /// The source is writable and the volumes' home again.
    Reinstated,
    /// The workload runs on the source again: the move is over.
    Returned,
}

/// The step a move's record holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Step {
    /// Forward, the stage reached.
    Forward(Stage),
    /// Back, from the stage the move had reached when it turned.
    Back {
        /// The stage it turned at.
        from: Stage,
        /// How far the way back has come.
        reached: Return,
    },
}

/// A volume's generation at the source, and the one the target takes it
/// in: the next home's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Generations {
    /// At the source, which keeps it where the move goes back.
    pub source: Generation,
    /// At the target, once it took the volume: one more home.
    pub target: Generation,
}

/// A planned move of one volume set, as the volume's record holds it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Move {
    source: String,
    target: String,
    volumes: BTreeMap<String, Generations>,
    finals: BTreeMap<String, u64>,
    step: Step,
}

atomos_error::error! {
    /// Why a move cannot be asked.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unasked {
        /// The target's name was empty.
        #[error("a move names its target by a machine's name, never by an empty one")]
        Unnamed,
        /// The source and the target were one machine.
        #[error("a move takes a volume set from its home to another machine, not to {0} itself")]
        Itself(String),
        /// The set held no volume.
        #[error("a move takes a volume set of one volume at least")]
        Empty,
        /// The volumes' records named more than one home.
        #[error(
            "a move takes a set whose records name one home: the record of {volume} names {home}, not {first}"
        )]
        Homes {
            /// The volume whose record named another home.
            volume: String,
            /// The home it named.
            home: String,
            /// The home the set's first volume named.
            first: String,
        },
        /// A volume's name was empty, or named twice.
        #[error("each volume of a move is named once, by a name")]
        Volume,
        /// A volume had as many homes as a site counts.
        #[error("{volume} had as many homes as a site counts, and takes no further one")]
        Exhausted {
            /// The volume.
            volume: String,
        },
    }
}

/// What the executor does now: one machine to ask, and what.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Order<'a> {
    /// Ask both machines whether they answer and the target has room.
    Check {
        /// The source.
        source: &'a str,
        /// The target.
        target: &'a str,
    },
    /// Have the target pull from the source while the workload runs, until
    /// one short increment is left.
    Seed {
        /// The target, which pulls.
        target: &'a str,
        /// The source, pulled from.
        source: &'a str,
    },
    /// Take the placement away, stop the workload, and have the source
    /// report its volumes unstaged.
    Stop {
        /// The source.
        source: &'a str,
    },
    /// Have the source take each volume's final snapshot, then set its
    /// datasets read-only, and report the finals: a volume whose datasets
    /// are read-only already was sealed in this move -- a move that goes
    /// back makes them writable again -- and reports its newest snapshot;
    /// every other takes a new one, so that no two moves share a final
    /// snapshot.
    Seal {
        /// The source.
        source: &'a str,
    },
    /// Have the target pull until it holds each final snapshot.
    Pull {
        /// The target, which pulls.
        target: &'a str,
        /// The source, pulled from.
        source: &'a str,
        /// Each volume's final snapshot, by GUID.
        finals: &'a BTreeMap<String, u64>,
    },
    /// Have the source write that it is the volumes' home no more.
    Release {
        /// The source.
        source: &'a str,
    },
    /// Have the target take the volumes, by [`Target::decide`].
    Take(Taking<'a>),
    /// Give the target the placement, and start the workload there.
    Place {
        /// The target.
        target: &'a str,
    },
    /// Have the target renounce the move, by [`Target::decide`].
    Renounce(Taking<'a>),
    /// Have the source make its datasets writable and itself their home
    /// again, at their generation.
    Reinstate {
        /// The source.
        source: &'a str,
    },
    /// Give the source the placement again, and start the workload there.
    PlaceBack {
        /// The source.
        source: &'a str,
    },
    /// Nothing: the move is over, placed or returned.
    Nothing,
}

/// What a take or a renouncement is about: the target, each volume's final
/// snapshot and the generation the target takes it in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Taking<'a> {
    /// The target.
    pub target: &'a str,
    /// Each volume's final snapshot, by GUID.
    pub finals: &'a BTreeMap<String, u64>,
    /// Each volume's generation at the source and at the target.
    pub generations: &'a BTreeMap<String, Generations>,
}

/// What a machine answered an order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Both answered [`Order::Check`]; whether the target has room.
    Checked {
        /// Whether the target has room for the data and the workload.
        room: bool,
    },
    /// The target holds all but one short increment.
    Seeded,
    /// The workload is stopped and the source's volumes unstaged.
    Unstaged,
    /// The source is read-only; each volume's final snapshot, by GUID.
    Sealed {
        /// Each volume's final snapshot.
        finals: BTreeMap<String, u64>,
    },
    /// The target's newest snapshot of each volume, by GUID.
    Holds {
        /// Each volume's newest on the target.
        newest: BTreeMap<String, u64>,
    },
    /// The source wrote that it is the volumes' home no more.
    Released,
    /// The target is the volumes' home.
    Taken,
    /// The target renounced the move: it takes none of its final snapshots.
    Renounced,
    /// The workload runs on the target.
    Placed,
    /// The source is writable and the volumes' home again.
    Reinstated,
    /// The workload runs on the source again.
    PlacedBack,
}

/// What [`Move::abandon`] answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Abandon<'a> {
    /// The move goes back: record this, then follow its orders.
    Record(Move),
    /// The target must answer first whether it took the volumes: send it
    /// this renouncement, and hand its answer to [`Move::heard`].
    Ask(Order<'a>),
    /// Taken already, or over: the move goes only forward, or nowhere.
    Refused,
}

/// Where a move that cannot go on stands: the step its record holds, the
/// machine its order waits for -- none where it is over -- and where the
/// workload may run meanwhile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Standstill<'a> {
    /// The step recorded.
    pub step: Step,
    /// The machine the order waits for.
    pub waits_for: Option<&'a str>,
    /// The one machine the workload may run on meanwhile; none where it is
    /// stopped.
    pub workload: Option<&'a str>,
}

impl Move {
    /// The move of `volumes` -- each with the home its record names -- to
    /// `target`, asked and recorded, nothing done: the source is the one
    /// home every record of the set names, each volume at its generation
    /// there.
    ///
    /// # Errors
    ///
    /// [`Unasked`] where the target is unnamed or the home itself, the set
    /// is empty, names a volume twice or by no name, or its records name
    /// more than one home, or a volume takes no further home.
    pub fn asked<'a>(
        target: &str,
        volumes: impl IntoIterator<Item = (&'a str, &'a Home)>,
    ) -> Result<Move, Unasked> {
        if target.is_empty() {
            return Err(Unasked::Unnamed);
        }
        let mut source: Option<&str> = None;
        let mut set = BTreeMap::new();
        for (volume, home) in volumes {
            let named = *source.get_or_insert(home.machine());
            if !home.names(named) {
                return Err(Unasked::Homes {
                    volume: volume.to_owned(),
                    home: home.machine().to_owned(),
                    first: named.to_owned(),
                });
            }
            let generations = Generations {
                source: home.generation(),
                target: home
                    .generation()
                    .next_home()
                    .ok_or_else(|| Unasked::Exhausted {
                        volume: volume.to_owned(),
                    })?,
            };
            if volume.is_empty() || set.insert(volume.to_owned(), generations).is_some() {
                return Err(Unasked::Volume);
            }
        }
        let Some(source) = source else {
            return Err(Unasked::Empty);
        };
        if source == target {
            return Err(Unasked::Itself(source.to_owned()));
        }
        Ok(Move {
            source: source.to_owned(),
            target: target.to_owned(),
            volumes: set,
            finals: BTreeMap::new(),
            step: Step::Forward(Stage::Asked),
        })
    }

    /// The source: the volumes' home when the move was asked.
    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }

    /// The target.
    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Each volume of the set, with its generation at the source and the
    /// one the target takes it in.
    #[must_use]
    pub fn volumes(&self) -> &BTreeMap<String, Generations> {
        &self.volumes
    }

    /// Each volume's final snapshot, by GUID, once the source was sealed;
    /// none before.
    #[must_use]
    pub fn finals(&self) -> &BTreeMap<String, u64> {
        &self.finals
    }

    /// The step recorded.
    #[must_use]
    pub fn step(&self) -> Step {
        self.step
    }

    /// Whether the move is over: placed on the target, or returned.
    #[must_use]
    pub fn over(&self) -> bool {
        matches!(
            self.step,
            Step::Forward(Stage::Placed)
                | Step::Back {
                    reached: Return::Returned,
                    ..
                }
        )
    }

    /// The home the volume's record names at the recorded step, with the
    /// generation of each volume there: the source until the move is
    /// taken, the target one generation on from then.
    #[must_use]
    pub fn home(&self) -> (&str, BTreeMap<&str, Generation>) {
        let taken = matches!(self.step, Step::Forward(Stage::Taken | Stage::Placed));
        let machine = if taken { &self.target } else { &self.source };
        let generations = self
            .volumes
            .iter()
            .map(|(volume, generations)| {
                let generation = if taken {
                    generations.target
                } else {
                    generations.source
                };
                (volume.as_str(), generation)
            })
            .collect();
        (machine, generations)
    }

    /// What the executor does at the recorded step: the same order however
    /// often it is asked, so that an executor that died is followed by
    /// another giving it again.
    #[must_use]
    pub fn order(&self) -> Order<'_> {
        let source = self.source.as_str();
        let target = self.target.as_str();
        match self.step {
            Step::Forward(Stage::Asked) => Order::Check { source, target },
            Step::Forward(Stage::Checked) => Order::Seed { target, source },
            Step::Forward(Stage::Seeded) => Order::Stop { source },
            Step::Forward(Stage::Stopped) => Order::Seal { source },
            Step::Forward(Stage::Sealed) => Order::Pull {
                target,
                source,
                finals: &self.finals,
            },
            Step::Forward(Stage::Pulled) => Order::Release { source },
            Step::Forward(Stage::Released) => Order::Take(self.taking()),
            Step::Forward(Stage::Taken) => Order::Place { target },
            Step::Back {
                reached: Return::Begun,
                ..
            } => Order::Reinstate { source },
            Step::Back {
                reached: Return::Reinstated,
                ..
            } => Order::PlaceBack { source },
            Step::Forward(Stage::Placed)
            | Step::Back {
                reached: Return::Returned,
                ..
            } => Order::Nothing,
        }
    }

    /// What a take or a renouncement of this move is about.
    fn taking(&self) -> Taking<'_> {
        Taking {
            target: &self.target,
            finals: &self.finals,
            generations: &self.volumes,
        }
    }

    /// The move once `answer` was heard at the recorded step: the move to
    /// record, where the answer completes its step; none where it completes
    /// nothing -- an answer to another step's order, one that came late, a
    /// target not yet holding every final snapshot, a list of volumes that
    /// is not the set's -- and the same order is given again.
    #[must_use]
    pub fn heard(&self, answer: &Answer) -> Option<Move> {
        let step = match (self.step, answer) {
            (Step::Forward(Stage::Asked), Answer::Checked { room: true }) => {
                Step::Forward(Stage::Checked)
            }
            (Step::Forward(Stage::Asked), Answer::Checked { room: false }) => Step::Back {
                from: Stage::Asked,
                reached: Return::Returned,
            },
            (Step::Forward(Stage::Checked), Answer::Seeded) => Step::Forward(Stage::Seeded),
            (Step::Forward(Stage::Seeded), Answer::Unstaged) => Step::Forward(Stage::Stopped),
            (Step::Forward(Stage::Stopped), Answer::Sealed { finals }) => {
                return self.sealed(finals);
            }
            (Step::Forward(Stage::Sealed), Answer::Holds { newest }) if *newest == self.finals => {
                Step::Forward(Stage::Pulled)
            }
            (Step::Forward(Stage::Pulled), Answer::Released) => Step::Forward(Stage::Released),
            (Step::Forward(Stage::Released), Answer::Taken) => Step::Forward(Stage::Taken),
            (Step::Forward(Stage::Released), Answer::Renounced) => Step::Back {
                from: Stage::Released,
                reached: Return::Begun,
            },
            (Step::Forward(Stage::Taken), Answer::Placed) => Step::Forward(Stage::Placed),
            (
                Step::Back {
                    from,
                    reached: Return::Begun,
                },
                Answer::Reinstated,
            ) => Step::Back {
                from,
                reached: Return::Reinstated,
            },
            (
                Step::Back {
                    from,
                    reached: Return::Reinstated,
                },
                Answer::PlacedBack,
            ) => Step::Back {
                from,
                reached: Return::Returned,
            },
            _ => return None,
        };
        Some(self.at(step))
    }

    /// The move sealed with `finals`, where they name each volume of the
    /// set once, by a GUID ZFS can give.
    fn sealed(&self, finals: &BTreeMap<String, u64>) -> Option<Move> {
        let whole = finals.len() == self.volumes.len()
            && finals
                .iter()
                .all(|(volume, &guid)| guid != 0 && self.volumes.contains_key(volume));
        whole.then(|| Move {
            finals: finals.clone(),
            ..self.at(Step::Forward(Stage::Sealed))
        })
    }

    /// The move at `step`.
    fn at(&self, step: Step) -> Move {
        Move {
            step,
            ..self.clone()
        }
    }

    /// The move turned back, where its executor gives it up -- a step
    /// refused, its bound passed, a person's cancel: before the stop is
    /// ordered, the move returned at once, for nothing but the target
    /// changed; from there up to and including *pulled*, the way back to
    /// record; at *released*, the renouncement to ask the target first; from
    /// *taken* on, refused.
    #[must_use]
    pub fn abandon(&self) -> Abandon<'_> {
        match self.step {
            Step::Forward(Stage::Released) => Abandon::Ask(Order::Renounce(self.taking())),
            Step::Forward(Stage::Taken | Stage::Placed) | Step::Back { .. } => Abandon::Refused,
            Step::Forward(from @ (Stage::Asked | Stage::Checked)) => {
                Abandon::Record(self.at(Step::Back {
                    from,
                    reached: Return::Returned,
                }))
            }
            Step::Forward(from) => Abandon::Record(self.at(Step::Back {
                from,
                reached: Return::Begun,
            })),
        }
    }

    /// Where the move stands, for an executor that cannot go on: the step,
    /// the machine its order waits for, and the one machine the workload
    /// may run on meanwhile -- the source until its placement may have been
    /// taken away and again once the move turned back, the target once it
    /// took the volumes, and none between.
    #[must_use]
    pub fn standstill(&self) -> Standstill<'_> {
        let waits_for = match self.order() {
            Order::Check { target, .. }
            | Order::Seed { target, .. }
            | Order::Pull { target, .. }
            | Order::Place { target } => Some(target),
            Order::Take(taking) | Order::Renounce(taking) => Some(taking.target),
            Order::Stop { source }
            | Order::Seal { source }
            | Order::Release { source }
            | Order::Reinstate { source }
            | Order::PlaceBack { source } => Some(source),
            Order::Nothing => None,
        };
        let workload = match self.step {
            Step::Forward(Stage::Stopped | Stage::Sealed | Stage::Pulled | Stage::Released) => None,
            Step::Forward(Stage::Taken | Stage::Placed) => Some(self.target.as_str()),
            Step::Forward(Stage::Asked | Stage::Checked | Stage::Seeded) | Step::Back { .. } => {
                Some(self.source.as_str())
            }
        };
        Standstill {
            step: self.step,
            waits_for,
            workload,
        }
    }
}

/// The newest version of the volume's record a machine carried out an order
/// of, which it keeps beside the volumes: an order of an older version is
/// one an executor gives late, and changes nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Fence(u64);

impl Fence {
    /// Whether an order given at the record's `version` is carried out:
    /// where it is no older than every order carried out before it, and
    /// then the fence is raised to it.
    pub fn admits(&mut self, version: u64) -> bool {
        if version < self.0 {
            return false;
        }
        self.0 = version;
        true
    }

    /// The newest version carried out.
    #[must_use]
    pub fn version(self) -> u64 {
        self.0
    }
}

/// What one volume's datasets on a machine say of its home, in
/// [`PROPERTY`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Standing {
    /// The machine is the volume's home: the one whose datasets are
    /// writable and whose volume is staged.
    Home,
    /// A copy, received read-only.
    Copy,
    /// A former home that released the volume in a planned move.
    Released,
    /// A target that renounced a move: it takes the final snapshot of GUID
    /// `last` as the volume's home never. Each move's seal takes a final
    /// snapshot of its own ([`Order::Seal`]), so a renouncement binds its
    /// move and no later one.
    Renounced {
        /// The renounced move's final snapshot.
        last: u64,
    },
}

/// One volume's datasets on a machine, as its agent reads them -- before it
/// stages the volume, and on the target before it answers a take or a
/// renouncement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Read {
    /// What they say of the home.
    pub standing: Standing,
    /// Their generation, the user property `atomos:generation`.
    pub generation: Generation,
    /// Their newest snapshot's GUID; none where they hold none.
    pub newest: Option<u64>,
}

impl Read {
    /// Whether `machine`, its datasets reading so, stages the volume: where
    /// they say it is the home, and the volume's record names it the home
    /// at their generation. A machine that was declared out of service and
    /// comes back, its datasets still saying home at an older generation, or
    /// a target whose take is not yet recorded, stages nothing.
    #[must_use]
    pub fn stages(&self, machine: &str, record: &Home) -> bool {
        self.standing == Standing::Home
            && record.names(machine)
            && record.generation() == self.generation
    }
}

/// What the target writes on one volume's datasets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Write {
    /// Writable, at `generation`, and the volume's home, in one write of
    /// the properties.
    Take {
        /// The generation it takes the volume in.
        generation: Generation,
    },
    /// The volume's first snapshot in the generation it was taken in: the
    /// list of a home states its generation by its newest snapshot alone
    /// ([`crate::copies::held_generation`]), and a copy or the hub pulls
    /// only from a home whose list is at the record's generation
    /// ([`crate::copies::plan`]). Taken before the target answers, so that
    /// no record names a home its copies would refuse, however long the
    /// workload writes nothing.
    Snapshot,
    /// The move of final snapshot `last` renounced.
    Renounce {
        /// The renounced move's final snapshot.
        last: u64,
    },
}

/// The target's part of a move: what it writes and answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// What to write, volume by volume, in the set's order, each durably
    /// before the next.
    pub writes: Vec<(String, Write)>,
    /// What to answer once every write is made; none where the target
    /// cannot take what it was asked to -- a volume whose newest snapshot
    /// is not the move's final one, which a move records as pulled only
    /// once it is.
    pub answer: Option<Answer>,
}

/// One volume of a take or a renouncement, with what the target read of
/// it.
struct Asked<'a> {
    last: u64,
    generation: Generation,
    read: Option<&'a Read>,
}

impl Asked<'_> {
    /// Whether the target began to take it in this move: its properties
    /// written.
    fn taken(&self) -> bool {
        self.read.is_some_and(|read| {
            read.standing == Standing::Home && read.generation == self.generation
        })
    }

    /// Whether its take is whole: its first snapshot in the new generation
    /// taken after the final one.
    fn snapshotted(&self) -> bool {
        self.taken() && !self.pulled()
    }

    /// Whether the target renounced this move of it already.
    fn renounced(&self) -> bool {
        self.read
            .is_some_and(|read| read.standing == Standing::Renounced { last: self.last })
    }

    /// Whether the target holds its final snapshot as its newest.
    fn pulled(&self) -> bool {
        self.read.is_some_and(|read| read.newest == Some(self.last))
    }
}

impl Target {
    /// What the target does on `order` -- a take or a renouncement -- its
    /// datasets of each volume reading as `read`. The set goes one way as
    /// a whole, whatever a power cut left half done: where any volume was
    /// taken in this move, the rest is taken and the answer is
    /// [`Answer::Taken`]; where any was renounced, the rest is renounced
    /// and the answer is [`Answer::Renounced`]; otherwise the order is
    /// carried out. A take therefore never follows a renouncement, and a
    /// renouncement never a take: the target's answer binds the move. A
    /// take of a volume whose newest snapshot is not the move's final one
    /// writes nothing and answers nothing. A volume is taken in two writes
    /// -- its properties, then its first snapshot ([`Write::Snapshot`]) --
    /// and one whose take a power cut divided gets the snapshot alone.
    #[must_use]
    pub fn decide(order: &Order<'_>, read: &BTreeMap<String, Read>) -> Target {
        let (taking, take) = match order {
            Order::Take(taking) => (taking, true),
            Order::Renounce(taking) => (taking, false),
            _ => return Target::idle(),
        };
        let asked: Vec<(&String, Asked<'_>)> = taking
            .generations
            .iter()
            .map(|(volume, generations)| {
                let asked = Asked {
                    last: taking.finals.get(volume).copied().unwrap_or(0),
                    generation: generations.target,
                    read: read.get(volume),
                };
                (volume, asked)
            })
            .collect();
        let goes = if asked.iter().any(|(_, volume)| volume.taken()) {
            true
        } else if asked.iter().any(|(_, volume)| volume.renounced()) {
            false
        } else {
            take
        };
        if goes
            && !asked
                .iter()
                .all(|(_, volume)| volume.taken() || volume.pulled())
        {
            return Target::idle();
        }
        let writes = asked
            .iter()
            .flat_map(|(name, volume)| {
                let writes = if goes && volume.taken() && !volume.snapshotted() {
                    vec![Write::Snapshot]
                } else if goes && !volume.taken() {
                    vec![
                        Write::Take {
                            generation: volume.generation,
                        },
                        Write::Snapshot,
                    ]
                } else if !goes && !volume.renounced() {
                    vec![Write::Renounce { last: volume.last }]
                } else {
                    Vec::new()
                };
                writes.into_iter().map(|write| ((*name).clone(), write))
            })
            .collect();
        Target {
            writes,
            answer: Some(if goes {
                Answer::Taken
            } else {
                Answer::Renounced
            }),
        }
    }

    /// Nothing written and nothing answered.
    fn idle() -> Target {
        Target {
            writes: Vec::new(),
            answer: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use proptest::prelude::{prop_assert, prop_assert_eq, prop_assert_ne, proptest};

    use super::{
        Abandon, Answer, Fence, Move, Order, Read, Return, Stage, Standing, Step, Taking, Target,
        Unasked, Write,
    };
    use crate::generation::{self, Generation, MOST_IN_SITE};
    use crate::home::Home;

    /// Generation `in_site` at the first site.
    fn generation(in_site: u32) -> Generation {
        generation::read(&format!("0.{in_site}")).expect("a generation")
    }

    /// The home `machine` at generation `in_site`.
    fn home(machine: &str, in_site: u32) -> Home {
        Home::read(machine, generation(in_site)).expect("a home")
    }

    /// The move of `data` at 0.3 and `logs` at 0.5 from their home `a` to
    /// `b`.
    fn asked() -> Move {
        let (data, logs) = (home("a", 3), home("a", 5));
        Move::asked("b", [("data", &data), ("logs", &logs)]).expect("a move")
    }

    /// The final snapshots `a` reports when sealed.
    fn finals() -> BTreeMap<String, u64> {
        BTreeMap::from([("data".to_owned(), 31), ("logs".to_owned(), 51)])
    }

    /// Every answer a machine gives, the finals and newest those of
    /// [`finals`].
    fn answers() -> Vec<Answer> {
        vec![
            Answer::Checked { room: true },
            Answer::Checked { room: false },
            Answer::Seeded,
            Answer::Unstaged,
            Answer::Sealed { finals: finals() },
            Answer::Holds { newest: finals() },
            Answer::Released,
            Answer::Taken,
            Answer::Renounced,
            Answer::Placed,
            Answer::Reinstated,
            Answer::PlacedBack,
        ]
    }

    /// The move once each of `answers` was heard in turn, each recorded.
    fn after(answers: &[Answer]) -> Move {
        answers.iter().fold(asked(), |at, answer| {
            at.heard(answer).expect("an answer completing its step")
        })
    }

    /// The answers that take a move forward, in their order.
    fn forward() -> Vec<Answer> {
        vec![
            Answer::Checked { room: true },
            Answer::Seeded,
            Answer::Unstaged,
            Answer::Sealed { finals: finals() },
            Answer::Holds { newest: finals() },
            Answer::Released,
            Answer::Taken,
            Answer::Placed,
        ]
    }

    /// The move at each step it may be recorded at: every stage forward,
    /// and every stage of the way back from each stage it turns at.
    fn every_step() -> Vec<Move> {
        let ahead = forward();
        let mut moves: Vec<Move> = (0..=ahead.len())
            .map(|done| after(&ahead[..done]))
            .collect();
        for done in 0..=5 {
            let back =
                recorded(after(&ahead[..done]).abandon()).expect("a move before release goes back");
            if back.over() {
                moves.push(back);
                continue;
            }
            let reinstated = back.heard(&Answer::Reinstated).expect("reinstated");
            let returned = reinstated.heard(&Answer::PlacedBack).expect("returned");
            moves.extend([back, reinstated, returned]);
        }
        moves
    }

    /// The move `abandon` answers to record; none where it asks the target
    /// first or refuses.
    fn recorded(abandon: Abandon<'_>) -> Option<Move> {
        match abandon {
            Abandon::Record(back) => Some(back),
            Abandon::Ask(_) | Abandon::Refused => None,
        }
    }

    /// The renouncement `abandon` asks the target for; none where it
    /// records a way back or refuses.
    fn renouncement(abandon: Abandon<'_>) -> Option<Order<'_>> {
        match abandon {
            Abandon::Ask(order) => Some(order),
            Abandon::Record(_) | Abandon::Refused => None,
        }
    }

    /// The stage a move going forward stands at; none on its way back.
    fn forward_stage(step: Step) -> Option<Stage> {
        match step {
            Step::Forward(stage) => Some(stage),
            Step::Back { .. } => None,
        }
    }

    /// Verifies: REQ-REPLICATION-5. Technique: partition. Oracle:
    /// specification -- a move takes a named set of volumes from the one
    /// home their records name to another named machine, each volume able
    /// to take one more home.
    #[test]
    fn a_move_is_asked_of_a_named_set_between_two_machines() {
        let moved = asked();
        assert_eq!((moved.source(), moved.target()), ("a", "b"));
        assert_eq!(moved.step(), Step::Forward(Stage::Asked));
        assert!(moved.finals().is_empty());
        assert_eq!(
            moved
                .volumes()
                .iter()
                .map(|(volume, generations)| (
                    volume.as_str(),
                    generations.source,
                    generations.target
                ))
                .collect::<Vec<_>>(),
            [
                ("data", generation(3), generation(4)),
                ("logs", generation(5), generation(6))
            ]
        );
        let (first, second, elsewhere) = (home("a", 1), home("a", 2), home("c", 1));
        let one = [("data", &first)];
        assert_eq!(Move::asked("", one), Err(Unasked::Unnamed));
        assert_eq!(Move::asked("a", one), Err(Unasked::Itself("a".to_owned())));
        assert_eq!(Move::asked("b", []), Err(Unasked::Empty));
        assert_eq!(Move::asked("b", [("", &first)]), Err(Unasked::Volume));
        assert_eq!(
            Move::asked("b", [("data", &first), ("data", &second)]),
            Err(Unasked::Volume)
        );
        let homes = Unasked::Homes {
            volume: "logs".to_owned(),
            home: "c".to_owned(),
            first: "a".to_owned(),
        };
        assert_eq!(
            Move::asked("b", [("data", &first), ("logs", &elsewhere)]),
            Err(homes.clone())
        );
        let most = home("a", MOST_IN_SITE);
        assert_eq!(
            Move::asked("b", [("data", &most)]),
            Err(Unasked::Exhausted {
                volume: "data".to_owned()
            })
        );
        for (refused, said) in [
            (
                Unasked::Unnamed,
                "a move names its target by a machine's name, never by an empty one",
            ),
            (
                homes,
                "a move takes a set whose records name one home: the record of logs names c, not a",
            ),
            (
                Unasked::Itself("a".to_owned()),
                "a move takes a volume set from its home to another machine, not to a itself",
            ),
            (
                Unasked::Empty,
                "a move takes a volume set of one volume at least",
            ),
            (
                Unasked::Volume,
                "each volume of a move is named once, by a name",
            ),
            (
                Unasked::Exhausted {
                    volume: "data".to_owned(),
                },
                "data had as many homes as a site counts, and takes no further one",
            ),
        ] {
            assert_eq!(refused.to_string(), said);
        }
    }

    /// Verifies: REQ-REPLICATION-1, REQ-REPLICATION-4, REQ-REPLICATION-24.
    /// Technique: state transition, every recorded step against every
    /// answer. Oracle: specification -- decision 0127 rule 8 as amended
    /// 2026-12-30: each step's own answer alone records the next, in the
    /// order of the steps.
    #[test]
    fn each_step_is_recorded_on_its_own_answer_alone() {
        let ahead = forward();
        for moved in every_step() {
            for answer in answers() {
                let expected = match (moved.step(), &answer) {
                    (Step::Forward(Stage::Asked), Answer::Checked { room: false }) => {
                        Some(Step::Back {
                            from: Stage::Asked,
                            reached: Return::Returned,
                        })
                    }
                    (Step::Forward(Stage::Released), Answer::Renounced) => Some(Step::Back {
                        from: Stage::Released,
                        reached: Return::Begun,
                    }),
                    (Step::Forward(stage), answer) => {
                        let index = stage as usize;
                        (ahead.get(index) == Some(answer)).then(|| after(&ahead[..=index]).step())
                    }
                    (
                        Step::Back {
                            from,
                            reached: Return::Begun,
                        },
                        Answer::Reinstated,
                    ) => Some(Step::Back {
                        from,
                        reached: Return::Reinstated,
                    }),
                    (
                        Step::Back {
                            from,
                            reached: Return::Reinstated,
                        },
                        Answer::PlacedBack,
                    ) => Some(Step::Back {
                        from,
                        reached: Return::Returned,
                    }),
                    (Step::Back { .. }, _) => None,
                };
                assert_eq!(
                    moved.heard(&answer).map(|heard| heard.step()),
                    expected,
                    "{:?} on {answer:?}",
                    moved.step()
                );
            }
        }
        // The forward stages follow each other in the order of the answers.
        let stages: Vec<Step> = (1..=ahead.len())
            .map(|done| after(&ahead[..done]).step())
            .collect();
        assert_eq!(
            stages,
            [
                Stage::Checked,
                Stage::Seeded,
                Stage::Stopped,
                Stage::Sealed,
                Stage::Pulled,
                Stage::Released,
                Stage::Taken,
                Stage::Placed
            ]
            .map(Step::Forward)
        );
    }

    /// Verifies: REQ-REPLICATION-4. Technique: partition. Oracle:
    /// specification -- the final snapshots name the set's volumes once
    /// each, by a GUID, and *pulled* is recorded only once the target holds
    /// exactly them.
    #[test]
    fn a_move_is_pulled_only_once_the_target_holds_every_final_snapshot() {
        let stopped = after(&forward()[..3]);
        for finals in [
            BTreeMap::from([("data".to_owned(), 31)]),
            BTreeMap::from([("data".to_owned(), 31), ("logs".to_owned(), 0)]),
            BTreeMap::from([("data".to_owned(), 31), ("other".to_owned(), 51)]),
            BTreeMap::from([
                ("data".to_owned(), 31),
                ("logs".to_owned(), 51),
                ("other".to_owned(), 7),
            ]),
        ] {
            assert_eq!(
                stopped.heard(&Answer::Sealed {
                    finals: finals.clone()
                }),
                None,
                "{finals:?}"
            );
        }
        let sealed = stopped
            .heard(&Answer::Sealed { finals: finals() })
            .expect("sealed");
        assert_eq!(sealed.finals(), &finals());
        let behind = BTreeMap::from([("data".to_owned(), 31), ("logs".to_owned(), 50)]);
        assert_eq!(sealed.heard(&Answer::Holds { newest: behind }), None);
        assert_eq!(
            sealed.order(),
            Order::Pull {
                target: "b",
                source: "a",
                finals: &finals()
            }
        );
    }

    /// Verifies: REQ-REPLICATION-1, REQ-REPLICATION-24. Technique: state
    /// transition. Oracle: specification -- the order of each step, the
    /// same however often asked, and the machine each addresses.
    #[test]
    fn each_step_gives_its_own_order_to_its_own_machine() {
        let ahead = forward();
        let orders: Vec<String> = (0..=ahead.len())
            .map(|done| {
                let moved = after(&ahead[..done]);
                let first = moved.order();
                assert_eq!(first, moved.order());
                format!("{:?}", moved.order())
                    .split([' ', '(', '{'])
                    .next()
                    .expect("a name")
                    .to_owned()
            })
            .collect();
        assert_eq!(
            orders,
            [
                "Check", "Seed", "Stop", "Seal", "Pull", "Release", "Take", "Place", "Nothing"
            ]
        );
        let waits: Vec<Option<String>> = (0..=ahead.len())
            .map(|done| {
                after(&ahead[..done])
                    .standstill()
                    .waits_for
                    .map(str::to_owned)
            })
            .collect();
        let expected = [
            Some("b"),
            Some("b"),
            Some("a"),
            Some("a"),
            Some("b"),
            Some("a"),
            Some("b"),
            Some("b"),
            None,
        ]
        .map(|machine: Option<&str>| machine.map(str::to_owned));
        assert_eq!(waits, expected);
        let released = after(&ahead[..6]);
        let generations = released.volumes().clone();
        assert_eq!(
            released.order(),
            Order::Take(Taking {
                target: "b",
                finals: &finals(),
                generations: &generations
            })
        );
    }

    /// Verifies: REQ-REPLICATION-1, REQ-REPLICATION-24. Technique: state
    /// transition. Oracle: specification -- before the stop is ordered the
    /// move is returned at once; from there up to and including *pulled*
    /// it goes back; at *released* the target is asked first; from *taken*
    /// on it goes only forward; the way back reinstates the source and
    /// places the workload there again.
    #[test]
    fn a_move_goes_back_until_it_is_released_and_after_only_on_the_target_s_word() {
        let ahead = forward();
        for done in 0..=1 {
            let moved = after(&ahead[..done]);
            let from = forward_stage(moved.step()).expect("forward");
            let back = recorded(moved.abandon()).expect("going back");
            assert_eq!(
                back.step(),
                Step::Back {
                    from,
                    reached: Return::Returned
                }
            );
            assert!(back.over());
            assert_eq!(back.order(), Order::Nothing);
            assert_eq!(back.abandon(), Abandon::Refused);
            assert_eq!(back.standstill().workload, Some("a"));
        }
        for done in 2..=5 {
            let moved = after(&ahead[..done]);
            let from = forward_stage(moved.step()).expect("forward");
            let back = recorded(moved.abandon()).expect("going back");
            assert_eq!(
                back.step(),
                Step::Back {
                    from,
                    reached: Return::Begun
                }
            );
            assert_eq!(back.order(), Order::Reinstate { source: "a" });
            let reinstated = back.heard(&Answer::Reinstated).expect("reinstated");
            assert_eq!(reinstated.order(), Order::PlaceBack { source: "a" });
            let returned = reinstated.heard(&Answer::PlacedBack).expect("returned");
            assert!(returned.over());
            assert_eq!(returned.order(), Order::Nothing);
            assert_eq!(returned.abandon(), Abandon::Refused);
            assert_eq!(back.abandon(), Abandon::Refused);
            // A way back records nothing more, asks nothing, and is no
            // stage forward.
            assert_eq!(recorded(back.abandon()), None);
            assert_eq!(renouncement(back.abandon()), None);
            assert_eq!(forward_stage(back.step()), None);
        }
        let released = after(&ahead[..6]);
        let generations = released.volumes().clone();
        assert_eq!(
            released.abandon(),
            Abandon::Ask(Order::Renounce(Taking {
                target: "b",
                finals: &finals(),
                generations: &generations
            }))
        );
        // The target that took the volumes answers so, and the move goes on.
        assert_eq!(
            released.heard(&Answer::Taken).map(|taken| taken.step()),
            Some(Step::Forward(Stage::Taken))
        );
        for done in 7..=8 {
            assert_eq!(after(&ahead[..done]).abandon(), Abandon::Refused);
        }
        assert!(after(&ahead).over());
        assert!(!released.over());
    }

    /// Verifies: REQ-REPLICATION-1, REQ-REPLICATION-5, REQ-REPLICATION-24.
    /// Technique: state transition. Oracle: specification -- the record
    /// names the source as home, at its generations, until the move is
    /// taken, and the target one generation on from then; the workload may
    /// run on one machine at most, and on none from its stop to the take.
    #[test]
    fn the_record_names_one_home_and_the_workload_one_machine_at_every_step() {
        for moved in every_step() {
            let (home, generations) = moved.home();
            let taken = matches!(moved.step(), Step::Forward(Stage::Taken | Stage::Placed));
            assert_eq!(home, if taken { "b" } else { "a" }, "{:?}", moved.step());
            let expected = if taken {
                [("data", generation(4)), ("logs", generation(6))]
            } else {
                [("data", generation(3)), ("logs", generation(5))]
            };
            assert_eq!(generations, BTreeMap::from(expected));
            let workload = moved.standstill().workload;
            let expected = match moved.step() {
                Step::Forward(Stage::Stopped | Stage::Sealed | Stage::Pulled | Stage::Released) => {
                    None
                }
                Step::Forward(Stage::Taken | Stage::Placed) => Some("b"),
                _ => Some("a"),
            };
            assert_eq!(workload, expected, "{:?}", moved.step());
            assert_eq!(moved.standstill().step, moved.step());
        }
    }

    /// One volume's datasets on the target: `standing` at `in_site`, its
    /// newest snapshot `newest`.
    fn read(standing: Standing, in_site: u32, newest: u64) -> Read {
        Read {
            standing,
            generation: generation(in_site),
            newest: Some(newest),
        }
    }

    /// The target's datasets as a take or a renouncement reads them.
    fn reads(data: Read, logs: Read) -> BTreeMap<String, Read> {
        BTreeMap::from([("data".to_owned(), data), ("logs".to_owned(), logs)])
    }

    /// Verifies: REQ-REPLICATION-1, REQ-REPLICATION-4, REQ-REPLICATION-5.
    /// Technique: decision table. Oracle: specification -- a take and a
    /// renouncement of one set go one way as a whole: taken where any
    /// volume was taken, renounced where any was renounced, otherwise as
    /// asked, and a take only of the final snapshots.
    #[test]
    fn the_target_takes_or_renounces_the_set_as_a_whole() {
        let released = after(&forward()[..6]);
        let take = released.order();
        let renounce = renouncement(released.abandon()).expect("asked");
        let pulled = reads(read(Standing::Copy, 3, 31), read(Standing::Copy, 5, 51));
        let taking = [
            (
                "data".to_owned(),
                Write::Take {
                    generation: generation(4),
                },
            ),
            ("data".to_owned(), Write::Snapshot),
            (
                "logs".to_owned(),
                Write::Take {
                    generation: generation(6),
                },
            ),
            ("logs".to_owned(), Write::Snapshot),
        ];
        let renouncing = [
            ("data".to_owned(), Write::Renounce { last: 31 }),
            ("logs".to_owned(), Write::Renounce { last: 51 }),
        ];
        let half_taken = reads(read(Standing::Home, 4, 32), read(Standing::Copy, 5, 51));
        // A power cut between the first volume's properties and its
        // snapshot.
        let unsnapshotted = reads(read(Standing::Home, 4, 31), read(Standing::Copy, 5, 51));
        let snapshot_first = [
            ("data".to_owned(), Write::Snapshot),
            taking[2].clone(),
            taking[3].clone(),
        ];
        let half_renounced = reads(
            read(Standing::Renounced { last: 31 }, 3, 31),
            read(Standing::Copy, 5, 51),
        );
        let other_move = reads(
            read(Standing::Renounced { last: 30 }, 3, 31),
            read(Standing::Copy, 5, 51),
        );
        let behind = reads(read(Standing::Copy, 3, 30), read(Standing::Copy, 5, 51));
        let whole_taken = reads(read(Standing::Home, 4, 32), read(Standing::Home, 6, 52));
        let whole_unsnapshotted = reads(read(Standing::Home, 4, 32), read(Standing::Home, 6, 51));
        for (order, read, writes, answer) in [
            (&take, &pulled, &taking[..], Some(Answer::Taken)),
            (&renounce, &pulled, &renouncing[..], Some(Answer::Renounced)),
            (&take, &half_taken, &taking[2..], Some(Answer::Taken)),
            (&renounce, &half_taken, &taking[2..], Some(Answer::Taken)),
            (
                &take,
                &unsnapshotted,
                &snapshot_first[..],
                Some(Answer::Taken),
            ),
            (
                &renounce,
                &unsnapshotted,
                &snapshot_first[..],
                Some(Answer::Taken),
            ),
            (
                &take,
                &whole_unsnapshotted,
                &taking[3..],
                Some(Answer::Taken),
            ),
            (
                &take,
                &half_renounced,
                &renouncing[1..],
                Some(Answer::Renounced),
            ),
            (
                &renounce,
                &half_renounced,
                &renouncing[1..],
                Some(Answer::Renounced),
            ),
            (&take, &other_move, &taking[..], Some(Answer::Taken)),
            (&take, &behind, &[][..], None),
            (&renounce, &behind, &renouncing[..], Some(Answer::Renounced)),
            (&take, &whole_taken, &[][..], Some(Answer::Taken)),
            (&renounce, &whole_taken, &[][..], Some(Answer::Taken)),
            (&Order::Release { source: "a" }, &pulled, &[][..], None),
        ] {
            let decided = Target::decide(order, read);
            assert_eq!(decided.writes, writes, "{order:?} on {read:?}");
            assert_eq!(decided.answer, answer, "{order:?} on {read:?}");
        }
        // A volume the target holds nothing of is no final snapshot pulled.
        let mut missing = pulled.clone();
        missing.remove("logs");
        assert_eq!(Target::decide(&take, &missing).answer, None);
    }

    /// Verifies: REQ-REPLICATION-1. Technique: boundary. Oracle:
    /// specification -- a machine carries out no order of an older
    /// version of the record than one it carried out, and every order of
    /// that version or a later one.
    #[test]
    fn a_machine_carries_out_no_order_older_than_one_it_carried_out() {
        let mut fence = Fence::default();
        assert_eq!(fence.version(), 0);
        assert!(fence.admits(0));
        assert!(fence.admits(5));
        assert!(fence.admits(5));
        assert_eq!(fence.version(), 5);
        assert!(!fence.admits(4));
        assert_eq!(fence.version(), 5);
        assert!(fence.admits(u64::MAX));
        assert!(!fence.admits(0));
    }

    /// Verifies: REQ-REPLICATION-1. Technique: partition. Oracle:
    /// specification -- only the home the record names, at the record's
    /// generation, stages the volume: not a machine whose datasets say
    /// otherwise, not one the record does not name, not one at another
    /// generation.
    #[test]
    fn only_the_home_the_record_names_stages_the_volume() {
        let record = home("a", 3);
        assert!(read(Standing::Home, 3, 31).stages("a", &record));
        for standing in [
            Standing::Copy,
            Standing::Released,
            Standing::Renounced { last: 1 },
        ] {
            assert!(!read(standing, 3, 31).stages("a", &record), "{standing:?}");
        }
        // A home declared out of service that comes back, or a target
        // whose take the record does not yet hold.
        assert!(!read(Standing::Home, 3, 31).stages("b", &record));
        for in_site in [2, 4] {
            assert!(
                !read(Standing::Home, in_site, 31).stages("a", &record),
                "{in_site}"
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Whatever answers come, in whatever order and however often, the
        /// move only ever records the next step of its own order: forward
        /// one stage at a time, or back once, never forward again after
        /// turning; an answer heard twice changes nothing the second time;
        /// and a move that went back names the source its home at its old
        /// generations. Verifies: REQ-REPLICATION-1, REQ-REPLICATION-5,
        /// REQ-REPLICATION-24. Technique: property. Oracle: invariant.
        #[test]
        fn any_answers_move_a_move_one_step_at_a_time_and_back_at_most_once(
            picks in proptest::collection::vec((0usize..12, 0usize..4), 0..40),
        ) {
            let all = answers();
            let mut moved = asked();
            for (pick, abandon) in picks {
                let before = moved.clone();
                if abandon == 0
                    && let Abandon::Record(back) = moved.abandon()
                {
                    let stage = forward_stage(moved.step()).expect("only a move going forward turns back");
                    let reached = if stage <= Stage::Checked { Return::Returned } else { Return::Begun };
                    prop_assert_eq!(back.step(), Step::Back { from: stage, reached });
                    moved = back;
                }
                let answer = &all[pick];
                if let Some(next) = moved.heard(answer) {
                    prop_assert_eq!(next.heard(answer), None);
                    match (moved.step(), next.step()) {
                        (Step::Forward(from), Step::Forward(to)) => prop_assert_eq!(to as usize, from as usize + 1),
                        (Step::Forward(from), Step::Back { from: turned, reached }) => {
                            let expected = if from == Stage::Asked { Return::Returned } else { Return::Begun };
                            prop_assert_eq!((from, reached), (turned, expected));
                        }
                        (Step::Back { from, reached }, Step::Back { from: still, reached: next }) => {
                            prop_assert_eq!(from, still);
                            prop_assert!(next > reached);
                        }
                        (Step::Back { .. }, Step::Forward(_)) => prop_assert!(false, "forward after turning back"),
                    }
                    moved = next;
                }
                prop_assert_eq!((moved.source(), moved.target()), (before.source(), before.target()));
            }
            if let Step::Back { .. } = moved.step() {
                let (home, generations) = moved.home();
                prop_assert_eq!(home, "a");
                prop_assert_eq!(generations, BTreeMap::from([("data", generation(3)), ("logs", generation(5))]));
            }
        }

        /// However a power cut divides a take's and a renouncement's
        /// writes, and in whatever order the two orders arrive, the set
        /// ends taken whole or renounced whole, never both: what the target
        /// answered first is what it holds to, and a take it answered has
        /// its first snapshot on every volume. Verifies:
        /// REQ-REPLICATION-1. Technique: property, fault-injection. Oracle:
        /// invariant.
        #[test]
        fn the_target_s_first_answer_binds_the_set_through_every_cut(
            orders in proptest::collection::vec((proptest::bool::ANY, 0usize..5), 1..6),
        ) {
            let released = after(&forward()[..6]);
            let take = released.order();
            let renounce = renouncement(released.abandon()).expect("asked");
            let mut datasets = reads(read(Standing::Copy, 3, 31), read(Standing::Copy, 5, 51));
            let mut first: Option<Answer> = None;
            for (taking, cut) in orders {
                let order = if taking { &take } else { &renounce };
                let decided = Target::decide(order, &datasets);
                for (volume, write) in decided.writes.iter().take(cut.min(decided.writes.len())) {
                    let dataset = datasets.get_mut(volume).expect("a volume of the set");
                    match write {
                        Write::Take { generation } => {
                            dataset.generation = *generation;
                            dataset.standing = Standing::Home;
                        }
                        Write::Snapshot => dataset.newest = dataset.newest.map(|newest| newest + 100),
                        Write::Renounce { last } => dataset.standing = Standing::Renounced { last: *last },
                    }
                }
                if cut >= decided.writes.len()
                    && let Some(answer) = decided.answer
                {
                    prop_assert!(first.as_ref().is_none_or(|first| *first == answer));
                    // A take answered is whole: every volume the home, each
                    // with a snapshot of its own after the final one.
                    if answer == Answer::Taken {
                        for (volume, final_one) in released.finals() {
                            let dataset = &datasets[volume];
                            prop_assert_eq!(dataset.standing, Standing::Home);
                            prop_assert_ne!(dataset.newest, Some(*final_one));
                        }
                    }
                    first.get_or_insert(answer);
                }
                let homes = datasets.values().filter(|read| read.standing == Standing::Home).count();
                let renounced = datasets
                    .values()
                    .filter(|read| matches!(read.standing, Standing::Renounced { .. }))
                    .count();
                prop_assert!(homes == 0 || renounced == 0, "{datasets:?}");
            }
        }
    }
}
