// SPDX-License-Identifier: Apache-2.0

//! The stops a cohort of units takes on its way to the target: paths over
//! the published releases (atomos-migrations §2.5 "How the path is found",
//! points 1 and 2, and "Version skips").
//!
//! Q-506 chained a machine's versions by one generation. Here a step from
//! one release to another is admitted where it is admitted for every
//! component each unit carries:
//!
//! - by the component's step rules
//!   ([`Compatibility::refused`](atomos_modulekit::migration::rules::Compatibility::refused)):
//!   forward,
//!   never onto a denied generation, through every published generation of
//!   a one-step component, from its floor;
//! - over its declared edges: a step crosses no declared migration of the
//!   component without taking it -- it takes the migration's own edge, or
//!   lies wholly outside every edge. There is no squash: a component skips
//!   two migrations only where a module declares the direct edge.
//!
//! A group of two members or more moves within its component's mixed
//! window, or its pass is one exclusive collective pass, an outage. The
//! path chosen has the fewest such passes, then the fewest passes; the one
//! with the fewest passes is shown beside it where it is another. A unit
//! in no such group has no window and skips as far as the rules let it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use atomos_modulekit::migration::Component;
use atomos_modulekit::migration::names::{Generation, Name};
use atomos_modulekit::migration::rules::Refused;
use atomos_modulekit::migration::vector::Vector;

use crate::contract::{Group, Unit};
use crate::planner::Release;

/// The migration of a component across one declared edge, by what names
/// it within a build: its component, its edge and its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MigrationName {
    /// The component it migrates.
    pub component: Name,
    /// The generation it starts at.
    pub from: Generation,
    /// The generation it ends at.
    pub to: Generation,
    /// Its name.
    pub name: Name,
}

impl fmt::Display for MigrationName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}/{}->{}/{}",
            self.component, self.from, self.to, self.name
        )
    }
}

/// Why a step of a component from one generation to another is no edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Missing {
    /// Its step rules refuse it: backwards, onto a denied generation (with
    /// its advisory), over a generation of a one-step component, or from
    /// below a floor.
    Rule(Refused),
    /// It crosses a declared migration without taking it: the module
    /// declares no direct edge.
    Crosses(MigrationName),
}

impl fmt::Display for Missing {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rule(refused) => write!(formatter, "{refused}"),
            Self::Crosses(migration) => write!(
                formatter,
                "it crosses the migration {migration} without taking it, and no direct edge is \
                 declared"
            ),
        }
    }
}

/// A step no path takes: the component, the edge it lacks and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Edge {
    /// The component.
    pub component: Name,
    /// The generation the step starts at.
    pub from: Generation,
    /// The generation it ends at.
    pub to: Generation,
    /// Why it is no edge.
    pub missing: Missing,
}

impl fmt::Display for Edge {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} has no edge from {} to {}: {}",
            self.component, self.from, self.to, self.missing
        )
    }
}

/// A component as the planner reads its declarations: its step rules, its
/// migrations, and the generations published of it.
#[derive(Debug, Clone)]
pub(crate) struct Rules<'a> {
    /// The declaration.
    pub(crate) component: &'a Component,
    /// Every generation known of it, oldest first: each the target's
    /// releases carry, each a unit runs and each a group has made
    /// effective.
    pub(crate) published: Vec<Generation>,
}

impl Rules<'_> {
    /// Why `from` to `to` is no edge of the component, or nothing where it
    /// is one: a step that stays; one its step rules admit that a declared
    /// migration takes, or that crosses none.
    pub(crate) fn missing(&self, from: Generation, to: Generation) -> Option<Missing> {
        if from == to {
            return None;
        }
        if let Some(refused) = self
            .component
            .compatibility()
            .refused(from, to, &self.published)
        {
            return Some(Missing::Rule(refused));
        }
        let mut edges = self.component.migrations().iter().map(|migration| {
            let declared = migration.declaration();
            MigrationName {
                component: migration.component(),
                from: declared.from,
                to: declared.to,
                name: declared.name,
            }
        });
        if edges.clone().any(|edge| (edge.from, edge.to) == (from, to)) {
            return None;
        }
        edges
            .find(|edge| {
                let within = from <= edge.from && edge.to <= to;
                let splits =
                    (edge.from < from && from < edge.to) || (edge.from < to && to < edge.to);
                within || splits
            })
            .map(Missing::Crosses)
    }

    /// How many generations apart `one` and `other` are among those
    /// published: what a mixed window counts.
    pub(crate) fn distance(&self, one: Generation, other: Generation) -> u32 {
        let place = |generation| self.published.partition_point(|known| *known < generation);
        u32::try_from(place(one).abs_diff(place(other))).unwrap_or(u32::MAX)
    }

    /// Whether members `distance` generations apart may run side by side
    /// while a group rolls.
    pub(crate) fn rolls(&self, distance: u32) -> bool {
        self.component.compatibility().mixed.admits(distance)
    }
}

/// What a unit runs: its version and the generations it carries.
#[derive(Debug, Clone)]
pub(crate) struct Running {
    /// Its version.
    pub(crate) version: String,
    /// Its generation vector.
    pub(crate) vector: Vector,
}

/// A cohort's members and groups, as the path search reads them.
#[derive(Debug, Clone)]
pub(crate) struct Cohort {
    /// Its units, each with what it runs.
    pub(crate) units: BTreeMap<Unit, Running>,
    /// Its groups of two members or more, each with the component whose
    /// state it holds and its members.
    pub(crate) groups: BTreeMap<Group, (Name, Vec<Unit>)>,
}

/// The path a cohort takes: the releases it stops at, in order, the last
/// the target, and the groups each pass of it moves exclusively.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Path {
    /// The places of the releases it stops at, among the target's.
    pub stops: Vec<usize>,
    /// For each stop, the groups whose pass to it stops every member.
    pub exclusive: Vec<BTreeSet<Group>>,
}

impl Path {
    /// How many groups are moved by an exclusive pass on it.
    #[must_use]
    pub fn outages(&self) -> usize {
        self.exclusive.iter().map(BTreeSet::len).sum()
    }
}

/// A cohort's path, and the other one shown beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Paths {
    /// The path planned: the fewest exclusive passes, then the fewest
    /// passes.
    pub(crate) planned: Path,
    /// The path of the fewest passes, where it is another: its exclusive
    /// passes are what it costs.
    pub(crate) shorter: Option<Path>,
}

/// The paths of `cohort` over the target's `releases` (oldest first, the
/// last the target), each component read by `rules`.
///
/// # Errors
///
/// The [`Edge`] no path takes: from the furthest release reached before
/// the target -- or from where the units run -- to the target, the first
/// that fails by component and unit; where that is a one-step component's
/// jump, the edge from the furthest release reached to the next.
pub(crate) fn find(
    cohort: &Cohort,
    releases: &[Release],
    rules: &BTreeMap<Name, Rules<'_>>,
) -> Result<Paths, Box<Edge>> {
    let empty = Path {
        stops: Vec::new(),
        exclusive: Vec::new(),
    };
    // For each release, the cheapest paths to it -- by (outages, passes)
    // and by (passes, outages) -- or the edge that the furthest release
    // reached before it lacks to it.
    let mut reached: Vec<Result<(Path, Path), Box<Edge>>> = Vec::with_capacity(releases.len());
    for (to, release) in releases.iter().enumerate() {
        let extended = |base: &Path, exclusive: &BTreeSet<Group>| {
            let mut path = base.clone();
            path.stops.push(to);
            path.exclusive.push(exclusive.clone());
            path
        };
        let mut outcome = step(cohort, None, release, rules)
            .map(|exclusive| (extended(&empty, &exclusive), extended(&empty, &exclusive)));
        for (from, before) in reached.iter().enumerate() {
            let Ok((by_outages, by_passes)) = before else {
                continue;
            };
            match step(cohort, Some(&releases[from]), release, rules) {
                Ok(exclusive) => {
                    let (one, other) = (
                        extended(by_outages, &exclusive),
                        extended(by_passes, &exclusive),
                    );
                    outcome = Ok(match outcome {
                        Ok((known, shortest)) => (
                            std::cmp::min_by(known, one, |a, b| outage_key(a).cmp(&outage_key(b))),
                            std::cmp::min_by(shortest, other, |a, b| pass_key(a).cmp(&pass_key(b))),
                        ),
                        Err(_) => (one, other),
                    });
                }
                Err(edge) => {
                    if outcome.is_err() {
                        outcome = Err(edge);
                    }
                }
            }
        }
        reached.push(outcome);
    }
    match reached.pop() {
        Some(Ok((planned, shorter))) => Ok(Paths {
            shorter: (shorter != planned).then_some(shorter),
            planned,
        }),
        // A one-step component that cannot jump over a generation is
        // stopped by what keeps it from that generation: the step from the
        // furthest release reached to the next, a denied generation's
        // advisory with it.
        Some(Err(edge)) if matches!(edge.missing, Missing::Rule(Refused::Skips(_))) => {
            let blocked = reached
                .iter()
                .rposition(Result::is_ok)
                .map_or(0, |last| last + 1);
            Err(reached
                .into_iter()
                .nth(blocked)
                .and_then(|outcome| outcome.map_or_else(Some, |_| None))
                .unwrap_or(edge))
        }
        Some(Err(edge)) => Err(edge),
        None => Ok(Paths {
            planned: empty,
            shorter: None,
        }),
    }
}

/// What the planned path is judged by: fewest exclusive passes, then
/// fewest passes, then the earlier releases.
fn outage_key(path: &Path) -> (usize, usize, &[usize]) {
    (path.outages(), path.stops.len(), &path.stops)
}

/// What the shorter path is judged by: fewest passes, then fewest
/// exclusive passes, then the earlier releases.
fn pass_key(path: &Path) -> (usize, usize, &[usize]) {
    (path.stops.len(), path.outages(), &path.stops)
}

/// Where `running` stands before a pass from `from` -- where it runs, for
/// none -- to `to`, and whether the pass moves it.
fn standing<'r>(
    running: &'r Running,
    from: Option<&'r Release>,
    to: &Release,
) -> (&'r Vector, bool) {
    let before = from
        .filter(|from| running.version < from.version)
        .map_or(&running.vector, |from| &from.carries);
    (before, running.version < to.version)
}

/// The groups a pass of `cohort` from `from` -- where each unit runs, for
/// none -- to `to` moves exclusively, or the first edge it lacks. A unit
/// not older than `to` is not moved by the pass, as the plan lays its hops,
/// and one not older than `from` stands where it runs.
fn step(
    cohort: &Cohort,
    from: Option<&Release>,
    to: &Release,
    rules: &BTreeMap<Name, Rules<'_>>,
) -> Result<BTreeSet<Group>, Box<Edge>> {
    let standing = |running| standing(running, from, to);
    // Every unit the pass moves, every component it carries, by name and
    // unit: the first edge missing.
    let mut failures: Vec<(Name, Unit, Edge)> = Vec::new();
    for (&unit, running) in cohort
        .units
        .iter()
        .filter(|(_, running)| standing(running).1)
    {
        let (before, _) = standing(running);
        for (component, after) in to.carries.iter() {
            let Some(was) = before
                .get(component)
                .or_else(|| running.vector.get(component))
            else {
                continue;
            };
            let Some(rules) = rules.get(&component) else {
                continue;
            };
            if let Some(missing) = rules.missing(was, after) {
                failures.push((
                    component,
                    unit,
                    Edge {
                        component,
                        from: was,
                        to: after,
                        missing,
                    },
                ));
            }
        }
    }
    if let Some((_, _, edge)) = failures.into_iter().min() {
        return Err(Box::new(edge));
    }
    let mut exclusive = BTreeSet::new();
    for (&group, (component, members)) in &cohort.groups {
        let (Some(rules), Some(after)) = (rules.get(component), to.carries.get(*component)) else {
            continue;
        };
        // The generations the group's members run side by side during the
        // pass: where each stands, and the pass's own where it moves one.
        let states: Vec<(Generation, bool)> = members
            .iter()
            .filter_map(|unit| {
                let running = cohort.units.get(unit)?;
                let (before, moves) = standing(running);
                let was = before
                    .get(*component)
                    .or_else(|| running.vector.get(*component))?;
                Some((was, moves))
            })
            .collect();
        let moved = states.iter().any(|&(_, moves)| moves);
        let present: Vec<Generation> = states
            .iter()
            .map(|&(was, _)| was)
            .chain(moved.then_some(after))
            .collect();
        let apart = present
            .iter()
            .flat_map(|one| present.iter().map(|other| rules.distance(*one, *other)))
            .max()
            .unwrap_or(0);
        if !rules.rolls(apart) {
            exclusive.insert(group);
        }
    }
    Ok(exclusive)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{Cohort, Path, Paths, find};

    /// Verifies: REQ-MIGRATIONS-57. Technique: boundary. Oracle: specification.
    #[test]
    fn a_ladder_of_no_release_is_a_path_of_no_stop() {
        // Boundary: no release at all, below the one a target has.
        let cohort = Cohort {
            units: BTreeMap::new(),
            groups: BTreeMap::new(),
        };
        let none = Path {
            stops: Vec::new(),
            exclusive: Vec::new(),
        };
        assert_eq!(
            find(&cohort, &[], &BTreeMap::new()),
            Ok(Paths {
                planned: none,
                shorter: None
            })
        );
    }
}
