// SPDX-License-Identifier: Apache-2.0

//! The per-unit state machine of a rollout (roadmap M16.7;
//! atomos-migrations §2.7).
//!
//! A unit goes along one line -- planned, prepared, admitted, isolating,
//! isolated, migrating, verifying, rejoining, observed, done -- and leaves
//! it by one of three exits: released before it migrated, nothing changed;
//! fallen back by its own boot assessment before bless (Q-383, decision
//! 0078); held once it migrated, fixed forward. [`Machine::after`] is the one function that
//! moves a unit, and a [`Machine`] is made by nothing else: the stage of a
//! unit is always the end of a path the function admits, so that no unit
//! is ever in a stage the diagram does not reach. There is no "revert" of a
//! blessed unit: from rejoining on, no event leads back, to a release or to
//! a fallback.

use std::fmt;

use crate::contract::Consequence;

/// Where a unit stands in its rollout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stage {
    /// In the plan, nothing done yet.
    Planned,
    /// Ready while it serves: what can happen before it leaves service has
    /// happened (§2.6, "prepare, then isolate").
    Prepared,
    /// Admitted to leave service against every budget it counts in.
    Admitted,
    /// Leaving service: its roles' isolations run.
    Isolating,
    /// Out of service, every role's isolation verified.
    Isolated,
    /// Its next generation written and started: the image hop under way.
    Migrating,
    /// Its next generation on trial, judged by its own boot assessment.
    Verifying,
    /// Its next generation blessed, the unit on its way back into service.
    Rejoining,
    /// Back in service on its next generation, its groups not yet
    /// finalised: observed through their window (§2.8).
    Observed,
    /// Back in service, every group of it finalised.
    Done,
    /// Given back before it migrated: nothing changed, and it rejoins as it
    /// was.
    Released,
    /// Fallen back by its own boot assessment before bless: it runs its
    /// previous generation again, and rejoins on it.
    FallenBack,
    /// Held out of service once it migrated, its budget consumed, to be
    /// fixed forward by a new version.
    Held,
}

impl Stage {
    /// The word the stage is written as.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Prepared => "prepared",
            Self::Admitted => "admitted",
            Self::Isolating => "isolating",
            Self::Isolated => "isolated",
            Self::Migrating => "migrating",
            Self::Verifying => "verifying",
            Self::Rejoining => "rejoining",
            Self::Observed => "observed",
            Self::Done => "done",
            Self::Released => "released",
            Self::FallenBack => "fallen-back",
            Self::Held => "held",
        }
    }
}

impl fmt::Display for Stage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// What moves a unit: a fact the world shows of it, or the wait of its
/// stage ended unmet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Event {
    /// Its preparation done while it serves.
    Prepared,
    /// Its admission granted.
    Admitted,
    /// Its isolation begun.
    Isolating,
    /// Every role's isolation verified.
    Isolated,
    /// The hop begun: its next generation written into its free slot.
    Hopping,
    /// Its next generation started, on trial.
    OnTrial,
    /// Its next generation blessed by its own boot assessment.
    Blessed,
    /// Back in service, its admission given back.
    Rejoined,
    /// Every group it is a member of finalised (§2.8).
    Finalised,
    /// Its trial failed, and it fell back by its own boot assessment
    /// (Q-383, decision 0078).
    FellBack,
    /// The wait of its stage ended unmet, with that wait's consequence.
    Expired(Consequence),
}

impl fmt::Display for Event {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Prepared => formatter.write_str("prepared"),
            Self::Admitted => formatter.write_str("admitted"),
            Self::Isolating => formatter.write_str("isolating"),
            Self::Isolated => formatter.write_str("isolated"),
            Self::Hopping => formatter.write_str("hopping"),
            Self::OnTrial => formatter.write_str("on-trial"),
            Self::Blessed => formatter.write_str("blessed"),
            Self::Rejoined => formatter.write_str("rejoined"),
            Self::Finalised => formatter.write_str("finalised"),
            Self::FellBack => formatter.write_str("fell-back"),
            Self::Expired(consequence) => write!(formatter, "expired then {consequence}"),
        }
    }
}

atomos_error::error! {
    /// An event the machine does not admit in a stage: what was asked, where.
    #[error("a unit {stage} does not move on {event}")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Inadmissible {
        /// The stage the unit stood in.
        pub stage: Stage,
        /// The event it was asked to move on.
        pub event: Event,
    }
}

/// A unit's place in its rollout: made by [`Machine::planned`] and moved by
/// [`Machine::after`] alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Machine {
    stage: Stage,
}

impl Machine {
    /// A unit in the plan, nothing done yet.
    #[must_use]
    pub fn planned() -> Self {
        Self {
            stage: Stage::Planned,
        }
    }

    /// The stage it stands in.
    #[must_use]
    pub fn stage(self) -> Stage {
        self.stage
    }

    /// The unit moved by `event`, where the diagram of §2.7 admits it.
    ///
    /// # Errors
    ///
    /// [`Inadmissible`] where it does not: a step out of order, a release
    /// once the unit migrated, a hold before it did, a fallback outside its
    /// hop and trial, any event after the unit's rollout ended.
    pub fn after(self, event: Event) -> Result<Self, Inadmissible> {
        use Stage::{
            Admitted, Done, FallenBack, Held, Isolated, Isolating, Migrating, Observed, Planned,
            Prepared, Rejoining, Released, Verifying,
        };
        let stage = match (self.stage, event) {
            (Planned, Event::Prepared) => Prepared,
            (Prepared, Event::Admitted) => Admitted,
            (Admitted, Event::Isolating) => Isolating,
            (Isolating, Event::Isolated) => Isolated,
            (Isolated, Event::Hopping) => Migrating,
            (Migrating, Event::OnTrial) => Verifying,
            (Verifying, Event::Blessed) => Rejoining,
            (Rejoining, Event::Rejoined) => Observed,
            (Observed, Event::Finalised) => Done,
            // Before it migrated, nothing changed: given back as it was.
            (Admitted | Isolating | Isolated, Event::Expired(Consequence::Release)) => Released,
            // The device's own assessment, before bless alone.
            (Migrating | Verifying, Event::FellBack) => FallenBack,
            // Past its wait once it migrated: it stays out, fixed forward.
            (Migrating | Verifying | Rejoining, Event::Expired(Consequence::Hold)) => Held,
            (stage, event) => return Err(Inadmissible { stage, event }),
        };
        Ok(Self { stage })
    }

    /// The unit moved by every event of `events` in turn.
    ///
    /// # Errors
    ///
    /// The first [`Inadmissible`] event, where one is.
    pub fn along(events: impl IntoIterator<Item = Event>) -> Result<Self, Inadmissible> {
        events.into_iter().try_fold(Self::planned(), Self::after)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{Just, Strategy, prop_assert, prop_oneof, proptest};

    use super::{Event, Inadmissible, Machine, Stage};
    use crate::contract::Consequence;

    /// Every stage, in the order of the diagram.
    const STAGES: [Stage; 13] = [
        Stage::Planned,
        Stage::Prepared,
        Stage::Admitted,
        Stage::Isolating,
        Stage::Isolated,
        Stage::Migrating,
        Stage::Verifying,
        Stage::Rejoining,
        Stage::Observed,
        Stage::Done,
        Stage::Released,
        Stage::FallenBack,
        Stage::Held,
    ];

    /// Every event.
    const EVENTS: [Event; 13] = [
        Event::Prepared,
        Event::Admitted,
        Event::Isolating,
        Event::Isolated,
        Event::Hopping,
        Event::OnTrial,
        Event::Blessed,
        Event::Rejoined,
        Event::Finalised,
        Event::FellBack,
        Event::Expired(Consequence::Release),
        Event::Expired(Consequence::Hold),
        Event::Expired(Consequence::Proceed),
    ];

    /// The line of the diagram: each stage's event to the next.
    const LINE: [Event; 9] = [
        Event::Prepared,
        Event::Admitted,
        Event::Isolating,
        Event::Isolated,
        Event::Hopping,
        Event::OnTrial,
        Event::Blessed,
        Event::Rejoined,
        Event::Finalised,
    ];

    /// The machine standing in `stage`, reached by the diagram's own path.
    fn at(stage: Stage) -> Machine {
        let reached = match stage {
            Stage::Released => Machine::along(
                LINE[..2]
                    .iter()
                    .copied()
                    .chain([Event::Expired(Consequence::Release)]),
            ),
            Stage::FallenBack => Machine::along(LINE[..5].iter().copied().chain([Event::FellBack])),
            Stage::Held => Machine::along(
                LINE[..5]
                    .iter()
                    .copied()
                    .chain([Event::Expired(Consequence::Hold)]),
            ),
            line => {
                let place = STAGES.iter().position(|&stage| stage == line);
                Machine::along(LINE.iter().copied().take(place.unwrap_or(0)))
            }
        };
        let said = reached.map_err(|refused| atomos_error::said(&refused));
        assert_eq!(said.as_ref().map(|machine| machine.stage()), Ok(stage));
        reached.unwrap_or(Machine::planned())
    }

    /// The oracle: §2.7's diagram and its three exits, written as the
    /// table of every admitted (stage, event) pair and the stage it leads
    /// to.
    fn diagram(stage: Stage, event: Event) -> Option<Stage> {
        let line = |from: Stage, on: Event, to: Stage| (stage == from && event == on).then_some(to);
        let release = Event::Expired(Consequence::Release);
        let hold = Event::Expired(Consequence::Hold);
        line(Stage::Planned, Event::Prepared, Stage::Prepared)
            .or(line(Stage::Prepared, Event::Admitted, Stage::Admitted))
            .or(line(Stage::Admitted, Event::Isolating, Stage::Isolating))
            .or(line(Stage::Isolating, Event::Isolated, Stage::Isolated))
            .or(line(Stage::Isolated, Event::Hopping, Stage::Migrating))
            .or(line(Stage::Migrating, Event::OnTrial, Stage::Verifying))
            .or(line(Stage::Verifying, Event::Blessed, Stage::Rejoining))
            .or(line(Stage::Rejoining, Event::Rejoined, Stage::Observed))
            .or(line(Stage::Observed, Event::Finalised, Stage::Done))
            .or(line(Stage::Admitted, release, Stage::Released))
            .or(line(Stage::Isolating, release, Stage::Released))
            .or(line(Stage::Isolated, release, Stage::Released))
            .or(line(Stage::Migrating, Event::FellBack, Stage::FallenBack))
            .or(line(Stage::Verifying, Event::FellBack, Stage::FallenBack))
            .or(line(Stage::Migrating, hold, Stage::Held))
            .or(line(Stage::Verifying, hold, Stage::Held))
            .or(line(Stage::Rejoining, hold, Stage::Held))
    }

    /// Verifies: REQ-MIGRATIONS-73. Technique: state-transition. Oracle: specification.
    ///
    /// Every pair of a stage and an event, 169 of them: the 17 the diagram
    /// draws move the unit where it says, every other is refused naming
    /// both -- so that a guard taken away admits a pair the diagram does
    /// not draw, and a guard added refuses one it does.
    #[test]
    fn every_stage_moves_on_the_events_the_diagram_draws_and_on_no_other() {
        let mut admitted = 0;
        for stage in STAGES {
            for event in EVENTS {
                let moved = at(stage).after(event);
                match diagram(stage, event) {
                    Some(to) => {
                        admitted += 1;
                        assert_eq!(moved.map(Machine::stage), Ok(to), "{stage} on {event}");
                    }
                    None => assert_eq!(moved, Err(Inadmissible { stage, event })),
                }
            }
        }
        assert_eq!(admitted, 17);
    }

    /// Verifies: REQ-MIGRATIONS-73. Technique: state-transition. Oracle: specification.
    ///
    /// Every pair of consecutive transitions the diagram draws, from every
    /// stage a unit reaches: each pair leads where the diagram's two
    /// steps lead, and a path is the same whether it is taken one event at
    /// a time or along its events at once.
    #[test]
    fn every_pair_of_consecutive_transitions_leads_where_the_diagram_does() {
        let mut pairs = 0;
        for stage in STAGES {
            for first in EVENTS {
                let Some(between) = diagram(stage, first) else {
                    continue;
                };
                for second in EVENTS {
                    let Some(to) = diagram(between, second) else {
                        continue;
                    };
                    pairs += 1;
                    let stepped = at(stage).after(first).and_then(|unit| unit.after(second));
                    assert_eq!(
                        stepped.map(Machine::stage),
                        Ok(to),
                        "{stage}, {first}, {second}"
                    );
                }
            }
        }
        // The line's eight pairs, three pairs into a release, two into a
        // fallback, three into a hold.
        assert_eq!(pairs, 16);
        let path = LINE
            .iter()
            .copied()
            .chain([Event::Expired(Consequence::Hold)]);
        assert_eq!(
            Machine::along(path),
            Err(Inadmissible {
                stage: Stage::Done,
                event: Event::Expired(Consequence::Hold)
            })
        );
    }

    /// Verifies: REQ-MIGRATIONS-33. Technique: partition. Oracle: specification.
    #[test]
    fn each_stage_and_event_is_written_by_its_word() {
        let stages: Vec<String> = STAGES.iter().map(ToString::to_string).collect();
        assert_eq!(
            stages,
            [
                "planned",
                "prepared",
                "admitted",
                "isolating",
                "isolated",
                "migrating",
                "verifying",
                "rejoining",
                "observed",
                "done",
                "released",
                "fallen-back",
                "held",
            ]
        );
        let events: Vec<String> = EVENTS.iter().map(ToString::to_string).collect();
        assert_eq!(
            events,
            [
                "prepared",
                "admitted",
                "isolating",
                "isolated",
                "hopping",
                "on-trial",
                "blessed",
                "rejoined",
                "finalised",
                "fell-back",
                "expired then release",
                "expired then hold",
                "expired then proceed",
            ]
        );
        assert_eq!(
            Inadmissible {
                stage: Stage::Rejoining,
                event: Event::FellBack
            }
            .to_string(),
            "a unit rejoining does not move on fell-back"
        );
    }

    /// Whether `stage` ends a unit's rollout: done, or one of the three
    /// exits.
    fn ended(stage: Stage) -> bool {
        matches!(
            stage,
            Stage::Done | Stage::Released | Stage::FallenBack | Stage::Held
        )
    }

    /// Whether a unit in `stage` has blessed its next generation.
    fn blessed(stage: Stage) -> bool {
        matches!(stage, Stage::Rejoining | Stage::Observed | Stage::Done)
    }

    /// Whether a unit in `stage` has migrated: from migrating on, and its
    /// exits but the release.
    fn migrated(stage: Stage) -> bool {
        stage >= Stage::Migrating && stage != Stage::Released
    }

    /// Any event, the next event along the line drawn as often as all the
    /// others together, so that a walk reaches every stage.
    fn event() -> impl Strategy<Value = Event> {
        prop_oneof![
            Just(Event::Prepared),
            Just(Event::Admitted),
            Just(Event::Isolating),
            Just(Event::Isolated),
            Just(Event::Hopping),
            Just(Event::OnTrial),
            Just(Event::Blessed),
            Just(Event::Rejoined),
            Just(Event::Finalised),
            Just(Event::FellBack),
            Just(Event::Expired(Consequence::Release)),
            Just(Event::Expired(Consequence::Hold)),
            Just(Event::Expired(Consequence::Proceed)),
        ]
    }

    /// Every stage a unit passes through on `events`, from `start`, a
    /// line event drawn as `None` taking it one step along the line, the
    /// refused events leaving it where it stood.
    fn walk(start: Stage, events: &[Option<Event>]) -> Vec<Stage> {
        let mut machine = at(start);
        let mut stages = vec![machine.stage()];
        for &event in events {
            let next = LINE
                .iter()
                .copied()
                .find(|&line| machine.after(line).is_ok());
            if let Some(event) = event.or(next) {
                machine = machine.after(event).unwrap_or(machine);
            }
            stages.push(machine.stage());
        }
        stages
    }

    /// Any stage to start from.
    fn stage() -> impl Strategy<Value = Stage> {
        proptest::sample::select(STAGES.to_vec())
    }

    /// Events to walk on: as many steps along the line as other events.
    fn events() -> impl Strategy<Value = Vec<Option<Event>>> {
        proptest::collection::vec(proptest::option::of(event()), 0..32)
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-MIGRATIONS-73. Technique: property. Oracle: invariant.
        ///
        /// The invariant: §2.7, "there is no revert of a blessed unit".
        ///
        /// On any sequence of events from any stage, a unit once blessed
        /// stays blessed or is held, and never reaches a release, a fallback
        /// or a stage before rejoining.
        #[test]
        fn no_sequence_of_events_moves_a_blessed_unit_back(start in stage(), events in events()) {
            let stages = walk(start, &events);
            if let Some(first) = stages.iter().position(|&stage| blessed(stage)) {
                for &stage in &stages[first..] {
                    prop_assert!(blessed(stage) || stage == Stage::Held, "{stages:?}");
                }
            }
        }

        /// Verifies: REQ-MIGRATIONS-73. Technique: property. Oracle: invariant.
        ///
        /// The invariant: §2.7, "Released: before Migrating" and "Held:
        /// after bless, or a step without a revert".
        ///
        /// On any sequence of events from any stage, a unit that reached
        /// migrating is never released after it, one that is held had
        /// migrated, and the stages it passes through only go forward along
        /// the diagram, an ended unit staying where it ended.
        #[test]
        fn released_never_follows_migrating_and_no_stage_goes_back(
            start in stage(),
            events in events(),
        ) {
            let stages = walk(start, &events);
            if let Some(first) = stages.iter().position(|&stage| migrated(stage)) {
                prop_assert!(!stages[first..].contains(&Stage::Released), "{stages:?}");
            }
            for pair in stages.windows(2) {
                prop_assert!(pair[1] >= pair[0] || ended(pair[1]), "{stages:?}");
                prop_assert!(!ended(pair[0]) || pair[1] == pair[0], "{stages:?}");
                prop_assert!(
                    pair[1] != Stage::Held || pair[0] == Stage::Held || migrated(pair[0]),
                    "{stages:?}"
                );
            }
        }
    }
}
