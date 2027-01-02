// SPDX-License-Identifier: Apache-2.0

//! A plan carried out (Q-385; decision 0359; CONTRIBUTING §11e, the owner's
//! principle of 2026-12-23 04:23): a state machine that hands its driver
//! the plan's own next step and nothing else, and halts at any deviation
//! from the plan, which it names and never repairs.
//!
//! The driver -- `atomos publish` without a Management Server (decision
//! 0098), the executor of `atomos-migrate` with one (M16.7) -- asks
//! [`Rollout::step`] what to do: see the next wave's machines, push the
//! wave, wait, or nothing, as the rollout is halted or done. It says what
//! happened: what a machine reported ([`Rollout::observed`]), that it
//! pushed the wave ([`Rollout::pushed`]) and what time it is
//! ([`Rollout::elapsed`]). A wave is pushed only once each of its machines
//! was seen running the version planned for it, so that the claims failing
//! on each before the version are known -- or a person acknowledged that
//! it was not.
//!
//! **What halts** is one set, the same in every profile:
//!
//! - a machine the wave pushed to whose boot assessment fell back from the
//!   version, as it records it (M9.1, M9.19);
//! - a claim failing on a machine that runs the version, where it held on
//!   it before or holds on a machine of its image and model not yet
//!   updated -- and not where every such machine fails it too, a fault of
//!   them all;
//! - a machine not seen before its wave within the plan's arrival;
//! - a machine that did not arrive: not running the version, proven and
//!   marked good, within the arrival after its wave was pushed -- or after
//!   the moment it said it restarts into it, where it waits for its people
//!   (M9.63);
//! - a machine that says it restarts into the version only after the
//!   version's deadline;
//! - a machine that runs a version the plan does not name for it now.
//!
//! **What it never does.** There is no operation to push a machine again,
//! to roll one back or to pass one over: [`Step::Push`] is the plan's next
//! wave, each once and in order, and only while nothing deviates. Rollback
//! is a forward publication (Q-383), a new version and a new plan. A
//! halted rollout goes on only by a person's act: [`Rollout::resume`] with
//! every deviation acknowledged, by name, or a new plan.
//!
//! **Its course is data.** Every input that changed it -- a report, a push,
//! the time, a person's act -- is an entry of its [`Record`], which its
//! driver keeps ([`Record::text`]). A driver started again takes the course
//! up with [`Rollout::continued`], from the plan and the record: the same
//! state, the waves pushed known as pushed, and nothing handed out again.

use std::collections::{BTreeMap, BTreeSet};

use crate::fleet::Member;
use crate::plan::WavePlan;
use crate::record::{Entry, Record, claim_text};

/// What deviated.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// Its boot assessment fell back from the version the wave pushed to
    /// it; it runs `runs`.
    FellBack {
        /// The version it runs, fallen back to.
        runs: String,
    },
    /// A claim fails once the version arrived that held without it.
    ClaimFails {
        /// The claim.
        claim: String,
    },
    /// It was not seen before its wave, running the version planned for
    /// it, within the plan's arrival.
    Unseen,
    /// It did not run the version, proven and marked good, within the
    /// plan's arrival after its wave was pushed.
    MissedArrival,
    /// It says it restarts into the version only after the version's
    /// deadline.
    LateRestart {
        /// When it says it restarts, in seconds since the epoch.
        restarts_by: u64,
    },
    /// It runs a version the plan does not name for it now.
    UnplannedVersion {
        /// The version it runs.
        runs: String,
    },
}

impl Kind {
    /// Every kind's spelling, in this order: a plan's line of what halts
    /// it, the same in every plan.
    pub const WORDS: [&'static str; 6] = [
        "fell-back",
        "claim-fails",
        "unseen",
        "missed-arrival",
        "late-restart",
        "unplanned-version",
    ];

    /// Its spelling.
    #[must_use]
    pub fn word(&self) -> &'static str {
        match self {
            Self::FellBack { .. } => Self::WORDS[0],
            Self::ClaimFails { .. } => Self::WORDS[1],
            Self::Unseen => Self::WORDS[2],
            Self::MissedArrival => Self::WORDS[3],
            Self::LateRestart { .. } => Self::WORDS[4],
            Self::UnplannedVersion { .. } => Self::WORDS[5],
        }
    }
}

/// A machine's actual state apart from the plan (CONTRIBUTING §11e: a
/// deviation), as the rollout found it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Deviation {
    /// The machine.
    pub machine: String,
    /// What deviated.
    pub kind: Kind,
    /// When it was found, in seconds since the epoch.
    pub since: u64,
}

impl std::fmt::Display for Deviation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let machine = &self.machine;
        match &self.kind {
            Kind::FellBack { runs } => write!(
                formatter,
                "{machine} fell back to {runs}: the version pushed to it did not complete a start"
            ),
            Kind::ClaimFails { claim } => write!(
                formatter,
                "{machine} fails the claim {claim}, which held on it before the version or holds \
                 on its image and model not yet updated"
            ),
            Kind::Unseen => write!(
                formatter,
                "{machine} was not seen before its wave: its claims before the version are unknown"
            ),
            Kind::MissedArrival => write!(
                formatter,
                "{machine} did not arrive: it was not seen in time running the version pushed to \
                 it, proven and marked good"
            ),
            Kind::LateRestart { restarts_by } => write!(
                formatter,
                "{machine} says it restarts into the version at {restarts_by}, past the version's \
                 deadline"
            ),
            Kind::UnplannedVersion { runs } => write!(
                formatter,
                "{machine} runs {runs}, which the plan does not name for it now"
            ),
        }
    }
}

/// What a machine reported, as the driver read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Observation {
    /// It was not reached: starting again, or away.
    Unreached,
    /// It runs a version.
    Runs {
        /// The version.
        version: String,
        /// Whether it is proven and marked good.
        settled: bool,
        /// The claims that fail on it.
        failing: BTreeSet<String>,
        /// The version its boot assessment last fell back from, as it
        /// records it (M9.19), if any.
        fell_back_from: Option<String>,
    },
    /// It wrote a version into its free slot, and restarts into it once its
    /// people let it, by its deadline (M9.63).
    Written {
        /// The version written.
        version: String,
        /// When it restarts at the latest, in seconds since the epoch.
        restarts_by: u64,
    },
}

/// What the driver is to do now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step<'a> {
    /// See these machines of the wave numbered `wave` (from one) running
    /// the version planned for them, and say what each reported, by
    /// `until`: the wave is pushed once each was seen.
    Observe {
        /// The wave's number, from one.
        wave: usize,
        /// Its machines not seen yet.
        machines: Vec<&'a Member>,
        /// When they are missing, in seconds since the epoch.
        until: u64,
    },
    /// Push the plan's version to these machines, the wave numbered
    /// `wave`, then say so ([`Rollout::pushed`]).
    Push {
        /// The wave's number, from one.
        wave: usize,
        /// Its machines.
        machines: &'a [Member],
    },
    /// Observe the machines, and say what time it is, until `until`.
    Await {
        /// The wave's number, from one.
        wave: usize,
        /// When the arrival or the window ends, in seconds since the epoch.
        until: u64,
    },
    /// Nothing: the rollout is halted at these deviations until a person
    /// acknowledges them.
    Halted(&'a [Deviation]),
    /// Nothing: every wave was pushed and observed.
    Done,
}

/// Where the rollout is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The current wave is to be pushed, its machines seen since this
    /// moment.
    Ready(u64),
    /// The current wave was pushed at this moment; its machines arrive.
    Arriving(u64),
    /// The current wave's machines arrived; observed until this moment.
    Observing(u64),
    /// Every wave was pushed and observed.
    Done,
}

/// How far a machine is in its wave.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Course {
    /// Its wave was not pushed.
    #[default]
    Waiting,
    /// Its wave was pushed; it did not arrive yet.
    Pushed,
    /// It ran the version, proven and marked good, since its wave was
    /// pushed.
    Arrived,
}

/// What the rollout knows of a machine.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Seen {
    /// How far it is in its wave.
    course: Course,
    /// A person acknowledged that it was not seen, before its wave was
    /// pushed, or that it will not arrive, after: it is waited for no more
    /// until then.
    excused: bool,
    /// When it said it restarts into the version at the latest.
    restarts_by: Option<u64>,
    /// The claims that failed on it when last seen running the version
    /// planned for it before its wave was pushed, where it was seen.
    before: Option<BTreeSet<String>>,
}

atomos_error::error! {
    /// Why the rollout refuses what its driver said.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A push said where the step is none.
        #[error("the rollout's step is no push: nothing but its next wave is pushed, and only once")]
        NoPush,
        /// A machine the plan does not name.
        #[error("{0} is no machine of the plan")]
        Unnamed(String),
        /// A resumption that does not acknowledge every deviation the rollout
        /// is halted at, and those alone.
        #[error(
            "the rollout is halted at {halted}, and goes on only once each of them is acknowledged, \
             by its machine and what deviated"
        )]
        Unacknowledged {
            /// The deviations, said.
            halted: String,
        },
        /// A report its record could not hold.
        #[error(
            "{0:?} cannot be kept in the rollout's record: a version is a build's moment, a claim a \
             name without space or comma"
        )]
        Unwritable(String),
        /// A record of another plan.
        #[error("the record is of another plan than the one it is taken up with")]
        Foreign,
        /// A record whose entry, numbered from one, does not apply where it
        /// stands, or changes nothing.
        #[error(
            "entry {0} of the record does not apply to the course before it: it is no record of it"
        )]
        Replayed(usize),
    }
}

/// What a rollout is at a moment, to be told apart from what it was.
type State = (
    usize,
    Phase,
    BTreeMap<String, Seen>,
    Vec<Deviation>,
    Vec<Deviation>,
);

/// A plan carried out.
#[derive(Debug, Clone)]
pub struct Rollout {
    /// The plan.
    plan: WavePlan,
    /// The version's deadline, signed in its manifest: no machine restarts
    /// into it later.
    deadline: u64,
    /// Every input that changed its course.
    record: Record,
    /// The current wave's index.
    wave: usize,
    /// Where it is.
    phase: Phase,
    /// What it knows of each machine it was told of.
    seen: BTreeMap<String, Seen>,
    /// The deviations it is halted at.
    deviations: Vec<Deviation>,
    /// The deviations a person acknowledged, found again without halting.
    acknowledged: Vec<Deviation>,
}

impl Rollout {
    /// `plan`, begun at `at`, before anything of it was pushed, the
    /// version's deadline `deadline` (M9.63), in seconds since the epoch.
    #[must_use]
    pub fn new(plan: WavePlan, at: u64, deadline: u64) -> Self {
        let record = Record {
            plan: plan.digest(),
            begun: at,
            deadline,
            entries: Vec::new(),
        };
        Self {
            plan,
            deadline,
            record,
            wave: 0,
            // A plan has a wave at least: [`crate::plan::plan`] and
            // [`crate::text::read`] make none without.
            phase: Phase::Ready(at),
            seen: BTreeMap::new(),
            deviations: Vec::new(),
            acknowledged: Vec::new(),
        }
    }

    /// The course `record` keeps of `plan`, taken up again: each entry
    /// applied in turn, as when it was made.
    ///
    /// # Errors
    ///
    /// [`Error::Foreign`] for a record of another plan, [`Error::Replayed`]
    /// for one whose entry does not apply, or changes nothing, where it
    /// stands.
    pub fn continued(plan: WavePlan, record: &Record) -> Result<Self, Error> {
        if record.plan != plan.digest() {
            return Err(Error::Foreign);
        }
        let mut rollout = Self::new(plan, record.begun, record.deadline);
        for (index, entry) in record.entries.iter().enumerate() {
            let applied = match entry {
                Entry::Observed {
                    machine,
                    observation,
                    at,
                } => rollout.observed(machine, observation, *at),
                Entry::Pushed { at } => rollout.pushed(*at),
                Entry::Elapsed { now } => {
                    rollout.elapsed(*now);
                    Ok(())
                }
                Entry::Resumed { acknowledged, at } => rollout.resume(acknowledged, *at),
            };
            if applied.is_err() || rollout.record.entries.len() != index + 1 {
                return Err(Error::Replayed(index + 1));
            }
        }
        Ok(rollout)
    }

    /// Its plan.
    #[must_use]
    pub fn plan(&self) -> &WavePlan {
        &self.plan
    }

    /// Its course, as data: what its driver keeps to take it up again.
    #[must_use]
    pub fn record(&self) -> &Record {
        &self.record
    }

    /// What it is now.
    fn state(&self) -> State {
        (
            self.wave,
            self.phase,
            self.seen.clone(),
            self.deviations.clone(),
            self.acknowledged.clone(),
        )
    }

    /// `entry` kept, where the course is not `before` any more.
    fn kept(&mut self, before: &State, entry: Entry) {
        if self.state() != *before {
            self.record.entries.push(entry);
        }
    }

    /// The deviations a person acknowledged.
    #[must_use]
    pub fn acknowledged(&self) -> &[Deviation] {
        &self.acknowledged
    }

    /// The machines of the current wave still awaited -- not seen before
    /// its push, or not arrived after it -- each with when it is missing.
    fn awaited(&self) -> Vec<(&Member, u64)> {
        let (pushed, since) = match self.phase {
            Phase::Ready(since) => (false, since),
            Phase::Arriving(pushed) => (true, pushed),
            Phase::Observing(_) | Phase::Done => return Vec::new(),
        };
        let arrival = self.plan.arrival();
        self.plan.waves()[self.wave]
            .machines
            .iter()
            .filter_map(|member| {
                let seen = self.seen.get(&member.machine);
                // Before the push, a machine is awaited until it was seen;
                // after it, until it arrived -- where it restarts later, as
                // its people let it, from then on.
                let awaited = match seen {
                    Some(seen) if seen.excused => false,
                    Some(seen) if pushed => seen.course != Course::Arrived,
                    Some(seen) => seen.before.is_none(),
                    None => true,
                };
                let due = seen
                    .and_then(|seen| seen.restarts_by)
                    .map_or(since, |restarts_by| restarts_by.max(since));
                awaited.then(|| (member, due.saturating_add(arrival)))
            })
            .collect()
    }

    /// What the driver is to do now.
    #[must_use]
    pub fn step(&self) -> Step<'_> {
        if !self.deviations.is_empty() {
            return Step::Halted(&self.deviations);
        }
        let wave = self.wave + 1;
        let awaited = self.awaited();
        let until = awaited.iter().map(|(_, due)| *due).max().unwrap_or(0);
        match self.phase {
            Phase::Ready(_) if awaited.is_empty() => Step::Push {
                wave,
                machines: &self.plan.waves()[self.wave].machines,
            },
            Phase::Ready(_) => Step::Observe {
                wave,
                machines: awaited.into_iter().map(|(member, _)| member).collect(),
                until,
            },
            Phase::Arriving(_) => Step::Await { wave, until },
            Phase::Observing(until) => Step::Await { wave, until },
            Phase::Done => Step::Done,
        }
    }

    /// That the driver pushed the wave [`Step::Push`] named, at `at`: each
    /// of its machines is awaited from now on, one a person excused as not
    /// seen before it too.
    ///
    /// # Errors
    ///
    /// [`Error::NoPush`] where the step is no push.
    pub fn pushed(&mut self, at: u64) -> Result<(), Error> {
        let before = self.state();
        let Step::Push { machines, .. } = self.step() else {
            return Err(Error::NoPush);
        };
        let names: Vec<String> = machines
            .iter()
            .map(|member| member.machine.clone())
            .collect();
        for machine in names {
            let seen = self.seen.entry(machine).or_default();
            seen.course = Course::Pushed;
            seen.excused = false;
        }
        self.phase = Phase::Arriving(at);
        self.kept(&before, Entry::Pushed { at });
        Ok(())
    }

    /// That `machine` reported `observation` at `at`: judged against the
    /// plan, every deviation it shows halting the rollout.
    ///
    /// # Errors
    ///
    /// [`Error::Unnamed`] for a machine the plan does not name,
    /// [`Error::Unwritable`] for a version or claim its record cannot hold.
    pub fn observed(
        &mut self,
        machine: &str,
        observation: &Observation,
        at: u64,
    ) -> Result<(), Error> {
        let versions: Vec<&String> = match observation {
            Observation::Unreached => Vec::new(),
            Observation::Runs {
                version,
                fell_back_from,
                ..
            } => std::iter::once(version).chain(fell_back_from).collect(),
            Observation::Written { version, .. } => vec![version],
        };
        for version in versions {
            if !atomos_update_interface::is_version(version) {
                return Err(Error::Unwritable(version.clone()));
            }
        }
        if let Observation::Runs { failing, .. } = observation
            && let Some(claim) = failing.iter().find(|claim| !claim_text(claim))
        {
            return Err(Error::Unwritable(claim.clone()));
        }
        let before = self.state();
        self.judge(machine, observation, at)?;
        self.kept(
            &before,
            Entry::Observed {
                machine: machine.to_owned(),
                observation: observation.clone(),
                at,
            },
        );
        Ok(())
    }

    /// `observation` of `machine` at `at`, judged.
    fn judge(&mut self, machine: &str, observation: &Observation, at: u64) -> Result<(), Error> {
        let (member, _) = self
            .plan
            .member(machine)
            .ok_or_else(|| Error::Unnamed(machine.to_owned()))?;
        let member = member.clone();
        let target = self.plan.version().to_owned();
        let already = self.plan.already().contains(&member);
        let seen = self.seen.entry(machine.to_owned()).or_default();
        let course = seen.course;
        // The versions the plan names for it now: before its wave the one
        // it runs, after it either until it arrived, then the plan's.
        let named = |version: &str| match course {
            Course::Waiting if already => version == target,
            Course::Waiting => version == member.runs,
            Course::Pushed => version == target || version == member.runs,
            Course::Arrived => version == target,
        };
        let mut found = Vec::new();
        let mut arrived = None;
        match observation {
            Observation::Unreached => {}
            Observation::Written {
                version,
                restarts_by,
            } => {
                if course == Course::Pushed && *version == target {
                    seen.restarts_by = Some(*restarts_by);
                    if *restarts_by > self.deadline {
                        found.push(Kind::LateRestart {
                            restarts_by: *restarts_by,
                        });
                    }
                } else {
                    found.push(Kind::UnplannedVersion {
                        runs: version.clone(),
                    });
                }
            }
            Observation::Runs {
                version,
                settled,
                failing,
                fell_back_from,
            } => {
                if course != Course::Waiting && fell_back_from.as_deref() == Some(target.as_str()) {
                    found.push(Kind::FellBack {
                        runs: version.clone(),
                    });
                }
                if !named(version) {
                    found.push(Kind::UnplannedVersion {
                        runs: version.clone(),
                    });
                } else if course == Course::Waiting {
                    seen.before = Some(failing.clone());
                } else if *version == target && *settled {
                    seen.course = Course::Arrived;
                    arrived = Some((failing, seen.before.clone()));
                }
            }
        }
        if let Some((failing, before)) = arrived {
            for claim in failing {
                if self.claim_departs(&member, claim, before.as_ref()) {
                    found.push(Kind::ClaimFails {
                        claim: claim.clone(),
                    });
                }
            }
        }
        for kind in found {
            self.deviated(machine, kind, at);
        }
        self.arrive(at);
        Ok(())
    }

    /// Whether `claim`, failing on `member` once it runs the version, is a
    /// deviation: it did not fail on it before -- `before`, where it was
    /// seen -- and something shows it holds without the version: it held
    /// on it before, or holds on a machine of its image and model not yet
    /// updated, from the version it ran. Where every such machine seen
    /// fails it too, the fault is all of theirs, and none of the wave's.
    fn claim_departs(
        &self,
        member: &Member,
        claim: &str,
        before: Option<&BTreeSet<String>>,
    ) -> bool {
        let held_before = before.map(|failing| !failing.contains(claim));
        if held_before == Some(false) {
            return false;
        }
        let cohort: Vec<bool> = self
            .plan
            .waves()
            .iter()
            .flat_map(|wave| &wave.machines)
            .chain(self.plan.left().iter().map(|left| &left.member))
            .filter(|other| {
                other.pair() == member.pair()
                    && other.runs == member.runs
                    && other.machine != member.machine
            })
            .filter_map(|other| self.seen.get(&other.machine))
            .filter(|seen| seen.course == Course::Waiting)
            .filter_map(|seen| seen.before.as_ref())
            .map(|failing| !failing.contains(claim))
            .collect();
        if !cohort.is_empty() && cohort.iter().all(|holds| !holds) {
            return false;
        }
        held_before == Some(true) || cohort.iter().any(|holds| *holds)
    }

    /// `kind` of `machine`, found at `at`: the rollout halted at it, where
    /// it is not halted at it already and no person acknowledged it.
    fn deviated(&mut self, machine: &str, kind: Kind, at: u64) {
        let known = |deviation: &Deviation| deviation.machine == machine && deviation.kind == kind;
        if self.deviations.iter().any(known) || self.acknowledged.iter().any(known) {
            return;
        }
        self.deviations.push(Deviation {
            machine: machine.to_owned(),
            kind,
            since: at,
        });
    }

    /// The current wave's window begun at `at`, where it was pushed and
    /// none of its machines is awaited any more.
    fn arrive(&mut self, at: u64) {
        if matches!(self.phase, Phase::Arriving(_)) && self.awaited().is_empty() {
            let window = self.plan.waves()[self.wave].window;
            self.phase = Phase::Observing(at.saturating_add(window));
        }
    }

    /// That it is `now`: a machine awaited past its moment halts the
    /// rollout -- unseen before the push, not arrived after it; a window
    /// that ended, with nothing deviating, gives way to the next wave.
    pub fn elapsed(&mut self, now: u64) {
        let before = self.state();
        self.passed(now);
        self.kept(&before, Entry::Elapsed { now });
    }

    /// That it is `now`, judged.
    fn passed(&mut self, now: u64) {
        let kind = match self.phase {
            Phase::Ready(_) => Kind::Unseen,
            Phase::Arriving(_) => Kind::MissedArrival,
            Phase::Observing(until) if now >= until && self.deviations.is_empty() => {
                self.wave += 1;
                self.phase = if self.wave == self.plan.waves().len() {
                    Phase::Done
                } else {
                    Phase::Ready(now)
                };
                return;
            }
            Phase::Observing(_) | Phase::Done => return,
        };
        let missing: Vec<String> = self
            .awaited()
            .into_iter()
            .filter(|(_, due)| now >= *due)
            .map(|(member, _)| member.machine.clone())
            .collect();
        for machine in missing {
            self.deviated(&machine, kind.clone(), now);
        }
    }

    /// A person's act at `at`: the rollout goes on, as each deviation it is
    /// halted at is acknowledged in `acknowledged` -- by its machine and
    /// what deviated, each, and nothing else. A machine acknowledged as
    /// unseen is waited for no more until its wave is pushed; one
    /// acknowledged as not arrived, or as fallen back, no more in its wave.
    /// The current wave is observed for a whole window from this act on, or
    /// its machines are seen from it, where it was not pushed. Nothing is
    /// pushed again, rolled back or passed over.
    ///
    /// # Errors
    ///
    /// [`Error::Unacknowledged`] where `acknowledged` does not name
    /// exactly the deviations the rollout is halted at.
    pub fn resume(&mut self, acknowledged: &[Deviation], at: u64) -> Result<(), Error> {
        let named = |deviations: &[Deviation]| -> BTreeSet<(String, Kind)> {
            deviations
                .iter()
                .map(|deviation| (deviation.machine.clone(), deviation.kind.clone()))
                .collect()
        };
        if self.deviations.is_empty() || named(acknowledged) != named(&self.deviations) {
            let halted = self
                .deviations
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ");
            return Err(Error::Unacknowledged {
                halted: if halted.is_empty() {
                    "nothing".to_owned()
                } else {
                    halted
                },
            });
        }
        let before = self.state();
        let taken = std::mem::take(&mut self.deviations);
        for deviation in taken.clone() {
            if matches!(
                deviation.kind,
                Kind::Unseen | Kind::MissedArrival | Kind::FellBack { .. }
            ) {
                self.seen
                    .entry(deviation.machine.clone())
                    .or_default()
                    .excused = true;
            }
            self.acknowledged.push(deviation);
        }
        match self.phase {
            Phase::Ready(_) => self.phase = Phase::Ready(at),
            Phase::Arriving(_) => self.arrive(at),
            Phase::Observing(_) => {
                let window = self.plan.waves()[self.wave].window;
                self.phase = Phase::Observing(at.saturating_add(window));
            }
            Phase::Done => {}
        }
        self.kept(
            &before,
            Entry::Resumed {
                acknowledged: taken,
                at,
            },
        );
        Ok(())
    }
}
