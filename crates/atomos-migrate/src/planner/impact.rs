// SPDX-License-Identifier: Apache-2.0

//! What a plan does to each service's availability: invisible, a pause with
//! its bound, or an outage with its estimate, each a range with what it
//! rests on (atomos-migrations §2.5 point 6, §2.9; dependency-model §3.2).
//!
//! A service is a consistency group or an application the target changes.
//! A group's class over its plan is the worst of:
//!
//! - its members' windows: invisible while the group still serves with
//!   those out ([`Redundancy::serves_with`]); a pause where it does not --
//!   a single instance, a group that can spare none (§2.6) -- bounded by
//!   the member's window, the trial included, and for a member another
//!   group's exclusive pass moves, from that pass's stop to its start; an
//!   outage where the administrators accepted one and the schedule took it
//!   below what it needs;
//! - an exclusive pass: every member stopped, an outage from the stop to
//!   the start, its members' windows in it that one outage;
//! - its declared migrations: each the class its module declares, with
//!   the range of its cost model.
//!
//! An application's class is its replacement's (Q-603). Of two impacts of
//! one class, the longer bound is the service's; each outage is counted,
//! those of a group that overlap as one, so that a re-plan that adds one
//! is seen ([`crate::planner::replan`]).

use std::collections::{BTreeMap, BTreeSet};

use atomos_modulekit::migration::declaration::{Impact as Declared, ImpactClass};

use crate::contract::{Group, Moment};
use crate::planner::Observed;
use crate::planner::budget::Redundancy;
use crate::planner::cost::Estimate;
use crate::planner::path::MigrationName;
use crate::planner::plan::{Act, Plan, Reason, Subject};
use crate::planner::schedule::{Span, Timetable, outage};

/// A service a plan can disrupt.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Service {
    /// A consistency group: the service its members hold.
    Group(Group),
    /// An application, by its name in the project.
    Application(String),
}

/// What a plan does to one service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Impact {
    /// Its class: invisible, a pause or an outage.
    pub class: ImpactClass,
    /// How long the pause or the outage lasts, the longest of its class;
    /// none where it is invisible.
    pub estimate: Option<Estimate>,
    /// How many outages it has.
    pub outages: u32,
}

impl Impact {
    /// No request fails.
    pub const INVISIBLE: Self = Self {
        class: ImpactClass::Invisible,
        estimate: None,
        outages: 0,
    };

    /// A disruption of `class` for `estimate`.
    fn of(class: ImpactClass, estimate: Estimate) -> Self {
        Self {
            class,
            estimate: (class != ImpactClass::Invisible).then_some(estimate),
            outages: u32::from(class == ImpactClass::Outage),
        }
    }

    /// The worse of the two, the outages of both counted: of one class,
    /// the longer bound.
    fn and(self, other: Self) -> Self {
        let outages = self.outages.saturating_add(other.outages);
        let kept = match self.class.cmp(&other.class) {
            std::cmp::Ordering::Less => other,
            std::cmp::Ordering::Greater => self,
            std::cmp::Ordering::Equal => {
                if other.estimate.map(Estimate::most) > self.estimate.map(Estimate::most) {
                    other
                } else {
                    self
                }
            }
        };
        Self { outages, ..kept }
    }
}

/// What a plan does to every service it touches, by service.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Impacts {
    services: BTreeMap<Service, Impact>,
}

impl Impacts {
    /// What it does to `service`: invisible where it touches it not.
    #[must_use]
    pub fn of(&self, service: &Service) -> Impact {
        self.services
            .get(service)
            .copied()
            .unwrap_or(Impact::INVISIBLE)
    }

    /// Every service it touches, with what it does to it, in order.
    pub fn iter(&self) -> impl Iterator<Item = (&Service, &Impact)> {
        self.services.iter()
    }

    /// `impact` added to `service`'s.
    fn add(&mut self, service: Service, impact: Impact) {
        let entry = self.services.entry(service).or_insert(Impact::INVISIBLE);
        *entry = entry.and(impact);
    }
}

impl FromIterator<(Service, Impact)> for Impacts {
    /// The impacts of each service, those of one service taken together:
    /// the worse class, its longer bound, every outage counted.
    fn from_iter<I: IntoIterator<Item = (Service, Impact)>>(iter: I) -> Self {
        let mut impacts = Self::default();
        for (service, impact) in iter {
            impacts.add(service, impact);
        }
        impacts
    }
}

/// What `plan`, laid as `timetable`, does to each service of `observed`
/// and each application it changes; the migrations' classes and ranges as
/// `declared` declares them.
#[must_use]
pub fn impacts(
    plan: &Plan,
    timetable: &Timetable,
    observed: &Observed,
    declared: crate::planner::Declared<'_>,
) -> Impacts {
    let mut impacts = Impacts::default();
    let spans = timetable.spans();
    // Each exclusive pass: its stop, its group, the end of its start, and
    // how long it keeps its members out.
    let estimates = timetable.estimates();
    let passes: Vec<(usize, Group, Moment, Estimate)> = plan
        .instances()
        .iter()
        .enumerate()
        .filter_map(|(stop, instance)| {
            let (Act::Stop, Subject::Group(group)) = (&instance.act, &instance.subject) else {
                return None;
            };
            let start = plan
                .instances()
                .iter()
                .position(|other| {
                    other.act == Act::Start
                        && other.stage == instance.stage
                        && other.subject == instance.subject
                })
                .unwrap_or(stop);
            let hops = plan
                .edges()
                .iter()
                .filter(|&&(_, earlier, why)| earlier == stop && why == Reason::Stopped)
                .map(|&(hop, ..)| estimates[hop]);
            let span = Span {
                start: spans[stop].start,
                end: spans[start].end,
            };
            let kept_out = outage(estimates[stop], estimates[start], hops, span);
            Some((stop, *group, span.end, kept_out))
        })
        .collect();
    let redundancy = Redundancy::of(&observed.groups, &BTreeSet::new());
    let accepted = plan.accepted();
    for group in &observed.groups {
        impacts.add(Service::Group(group.group), Impact::INVISIBLE);
    }
    // Each member's window: a pause where the group no longer serves with
    // the members out then, an outage where its outage was accepted; and
    // each exclusive pass, every member stopped: an outage from the stop
    // to the start. A member's window inside a pass of its own group is
    // that pass's outage; outages that overlap are one disruption.
    let mut down: BTreeMap<Group, Vec<Window>> = BTreeMap::new();
    for margin in timetable.margins() {
        let own_pass = passes.iter().any(|&(stop, group, until, _)| {
            group == margin.group
                && spans[stop].start <= margin.span.start
                && margin.span.end <= until
        });
        if !own_pass && !redundancy.serves_with(margin.group, margin.out) {
            let class = if accepted.contains(&margin.group) {
                ImpactClass::Outage
            } else {
                ImpactClass::Pause
            };
            down.entry(margin.group).or_default().push((
                margin.span.start,
                margin.span.end,
                class,
                margin.window,
            ));
        }
    }
    for &(stop, group, until, kept_out) in &passes {
        down.entry(group).or_default().push((
            spans[stop].start,
            until,
            ImpactClass::Outage,
            kept_out,
        ));
    }
    for (group, windows) in down {
        for impact in disruptions(windows) {
            impacts.add(Service::Group(group), impact);
        }
    }
    let migrations = declared_impacts(declared);
    for (place, instance) in plan.instances().iter().enumerate() {
        let estimate = timetable.estimates()[place];
        match (&instance.act, &instance.subject) {
            (
                Act::Expand(migration)
                | Act::Contract(migration)
                | Act::Convert(migration)
                | Act::Background(migration),
                Subject::Group(group),
            ) => {
                if let Some(&(class, range)) = migrations.get(migration) {
                    impacts.add(Service::Group(*group), Impact::of(class, range));
                }
            }
            (Act::Replace { .. }, Subject::Application(name)) => {
                let class = instance.impact.unwrap_or(ImpactClass::Pause);
                impacts.add(
                    Service::Application(name.clone()),
                    Impact::of(class, estimate),
                );
            }
            _ => {}
        }
    }
    impacts
}

/// A time a group is disrupted: from when to when, of its class, for how
/// long.
type Window = (Moment, Moment, ImpactClass, Estimate);

/// The impacts of one group's `windows`: each of its class and estimate,
/// an outage that overlaps an earlier outage the same disruption, counted
/// once (REQ-MIGRATIONS-66).
fn disruptions(mut windows: Vec<Window>) -> Vec<Impact> {
    windows.sort();
    let mut reach: Option<Moment> = None;
    windows
        .into_iter()
        .map(|(start, end, class, estimate)| {
            let mut impact = Impact::of(class, estimate);
            if class == ImpactClass::Outage {
                if reach.is_some_and(|reach| start < reach) {
                    impact.outages = 0;
                }
                reach = Some(reach.map_or(end, |reach| reach.max(end)));
            }
            impact
        })
        .collect()
}

/// Each declared migration's class and the range its module declares for
/// it: none for an invisible one.
fn declared_impacts(
    declared: crate::planner::Declared<'_>,
) -> BTreeMap<MigrationName, (ImpactClass, Estimate)> {
    declared
        .components()
        .into_values()
        .flat_map(atomos_modulekit::migration::Component::migrations)
        .filter_map(|migration| {
            let declaration = migration.declaration();
            let (class, model) = match declaration.impact {
                Declared::Invisible { .. } => return None,
                Declared::Pause(model) => (ImpactClass::Pause, model),
                Declared::Outage(model) => (ImpactClass::Outage, model),
            };
            let name = MigrationName {
                component: migration.component(),
                from: declaration.from,
                to: declaration.to,
                name: declaration.name,
            };
            Some((name, (class, Estimate::of(model))))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::migration::declaration::ImpactClass;

    use super::{Impact, disruptions};
    use crate::contract::Moment;
    use crate::planner::cost::Estimate;

    /// Verifies: REQ-MIGRATIONS-66. Technique: partition. Oracle: specification.
    #[test]
    fn of_two_impacts_the_worse_class_and_of_one_class_the_longer_bound_each_outage_counted() {
        let pause = |most| Impact::of(ImpactClass::Pause, Estimate::declared(most));
        let outage = Impact::of(ImpactClass::Outage, Estimate::declared(10));
        assert_eq!(pause(10).and(pause(20)), pause(20));
        assert_eq!(pause(20).and(pause(10)), pause(20));
        assert_eq!(pause(20).and(outage), outage);
        assert_eq!(outage.and(pause(20)), outage);
        assert_eq!(Impact::INVISIBLE.and(pause(10)), pause(10));
        assert_eq!(
            outage.and(outage),
            Impact {
                outages: 2,
                ..outage
            }
        );
        assert_eq!(
            Impact::of(ImpactClass::Invisible, Estimate::declared(10)),
            Impact::INVISIBLE
        );
    }

    /// Verifies: REQ-MIGRATIONS-66. Technique: boundary. Oracle: specification.
    #[test]
    fn outages_that_overlap_are_one_disruption_and_pauses_none() {
        // An accepted member's window 0..500 and its group's own pass
        // 100..800 overlap: one outage. A pass beginning where the last
        // ended, 800..900, is another; a pause between counts none and
        // joins nothing.
        let at = Moment::from_seconds;
        let window =
            |from, until, class| (at(from), at(until), class, Estimate::declared(until - from));
        let counted = |windows| {
            disruptions(windows)
                .iter()
                .map(|impact| impact.outages)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            counted(vec![
                window(100, 800, ImpactClass::Outage),
                window(0, 500, ImpactClass::Outage),
                window(850, 950, ImpactClass::Pause),
                window(800, 900, ImpactClass::Outage),
            ]),
            [1, 0, 1, 0]
        );
        // A pause first does not join the outage after it.
        assert_eq!(
            counted(vec![
                window(0, 500, ImpactClass::Pause),
                window(100, 800, ImpactClass::Outage),
            ]),
            [0, 1]
        );
    }
}
