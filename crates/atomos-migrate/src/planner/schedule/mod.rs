// SPDX-License-Identifier: Apache-2.0

//! When each instance of a plan runs: the budget first, met by starting
//! early enough (Q-607; atomos-migrations §2.6; dependency-model §3.5).
//!
//! **Back from the deadline.** Where a version has a deadline, the plan is
//! laid from its end: each unit's isolated window -- the trial included --
//! is to end by the deadline less a reserve and less the unit's repair
//! time, so that a hop that fails still has room to be put right; the list
//! (roadmap M3.109's, `atomos_graph::Scheduler`) lays the latest first,
//! backwards (ALAP), the shortest first among what may go, the rule that
//! serves a deadline (dependency-model §3.5: within 11-25 % better than
//! CP-SAT on the lab's 2,500 units, identical on every run). The slack is
//! how long before the plan's first start it is now: none negative, and
//! the deadline is met.
//!
//! **The budget first.** A unit leaves service only where every group of
//! its admits it ([`Redundancy::admits`]) and its site's cap holds; a
//! deadline never moves a step past either. A window holds the whole
//! isolated duration, the trial included; a version that fixes a finding
//! exploited in the wild overrides the windows, never a budget (§2.6).
//!
//! **A real shortage** is a negative slack: the plan would have had to
//! begin before now. It is named by the deadline and every budget, site
//! cap and window that holds it back ([`Shortage`]): of every constraint
//! that refused an instance while the plan was laid, each in turn is
//! lifted, and stays lifted where the shortage remains -- what is left is
//! one cause, each of which alone would end the shortage were it lifted;
//! with it lifted, the rest is filtered again, round by round, until the
//! causes found end the shortage together. The groups among them are the
//! blocking groups the alarm names. The plan then shows the shortest it
//! can do from now, the critical path first, every budget still kept; the
//! alarm itself, and the hold, are the executor's (roadmap M16.7). The
//! administrators may accept an outage of a group
//! ([`Target::accepted`](crate::planner::Target::accepted)), which the plan
//! carries and its signature covers -- roadmap M9.16's -- and which lifts
//! its budget to its whole membership.
//!
//! **Without a deadline** the plan is laid from now, the longest way to the
//! end first: the shortest total -- CP-SAT's optimum on the lab's 20-unit
//! instance, and within 0.62 % of the bound on its 2,500-unit one.
//!
//! Beside every plan stand its lower bound -- the critical path, and each
//! budget's and site's work over what it lets out at once -- and the gap to
//! it, never negative; for every unit's window whether each of its groups
//! still tolerates one more failure (§2.6); the machines that need a person
//! at every start; and those whose staged manifest expires before their
//! window, to be pushed again first (decision 0078).

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use atomos_graph::{Direction, Graph, Node, Order, Relation, Resources};

use crate::contract::{Group, Moment, Unit};
use crate::planner::Observed;
use crate::planner::budget::Redundancy;
use crate::planner::cost::{Costs, Estimate};
use crate::planner::plan::{Act, Plan, Reason, Subject};

/// A time a unit may leave service in: from its start until its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Window {
    /// Its start.
    pub from: Moment,
    /// Its end.
    pub until: Moment,
}

/// What a rollout is held to, beside its plan and its costs: the moment it
/// is planned at, the deadline and the reserve, each unit's maintenance
/// windows, and what the administrators decided. Until roadmap M9.63
/// writes deadlines and windows in the configuration, the caller hands
/// them in.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Conditions {
    /// The moment it is planned at: nothing starts before it.
    pub now: Moment,
    /// The version's deadline, where it has one.
    pub deadline: Option<Moment>,
    /// How long before the deadline the last window ends at the latest.
    pub reserve: u64,
    /// Each unit's maintenance windows: a unit not named may leave at any
    /// time.
    pub windows: BTreeMap<Unit, Vec<Window>>,
    /// Whether the version fixes a finding exploited in the wild: it
    /// overrides every window, never a budget (§2.6).
    pub exploited: bool,
    /// The machines that need a person at every start (a PIN): their
    /// isolation starts only when someone is there.
    pub attended: BTreeSet<Unit>,
    /// When each unit's staged manifest expires (decision 0078).
    pub staged: BTreeMap<Unit, Moment>,
    /// How many of a site's machines may be out at once, where a site is
    /// capped.
    pub caps: BTreeMap<String, NonZeroU32>,
}

/// What holds a plan back.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Constraint {
    /// The version's deadline, its reserve and each unit's repair time.
    Deadline,
    /// A group's budget.
    Budget(Group),
    /// A site's cap.
    Cap(String),
    /// A unit's maintenance windows.
    Window(Unit),
}

impl std::fmt::Display for Constraint {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Deadline => formatter.write_str("the deadline"),
            Self::Budget(group) => write!(formatter, "the budget of {group}"),
            Self::Cap(site) => write!(formatter, "the cap of the site {site}"),
            Self::Window(unit) => write!(formatter, "the windows of {unit}"),
        }
    }
}

/// A real shortage: the deadline cannot be met within the budgets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shortage {
    /// How many seconds before now the plan laid back from the deadline
    /// would have had to begin; none where no window before the deadline
    /// holds a unit's isolation at all.
    pub overrun: Option<u64>,
    /// The deadline, and every budget, cap and window that conflicts with
    /// it: lifted together they end the shortage. They are found round by
    /// round, a fewest set each: lifting any one of a round's, with the
    /// rounds before it lifted, would end the shortage that remains -- so
    /// that two independent causes are both named.
    pub conflict: Vec<Constraint>,
    /// The groups whose budget is in the conflict: what the alarm names.
    pub blocking: Vec<Group>,
}

/// Whether the plan meets its deadline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// It does, with this many seconds to spare before its first start.
    Met {
        /// The seconds.
        slack: u64,
    },
    /// No deadline: the shortest total.
    Shortest,
    /// It does not: the shortage, and the plan shows the shortest it can
    /// do from now.
    Short(Shortage),
}

/// When an instance runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Span {
    /// When it starts.
    pub start: Moment,
    /// When it ends, by its range's most.
    pub end: Moment,
}

/// Whether a group still tolerates one more failure while a unit of it is
/// out of service: "during node b's window, etcd tolerates no further
/// server failure; window about 18 min, the trial included" (§2.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Margin {
    /// The unit out.
    pub unit: Unit,
    /// A group of its.
    pub group: Group,
    /// How many of the group's members are out at most in the window.
    pub out: u32,
    /// Whether the group survives one more failure meanwhile.
    pub tolerates_another: bool,
    /// How long this window keeps the unit out: its own window, the trial
    /// included; moved inside an exclusive pass, from the pass's stop to
    /// its start. A unit two passes stop has a window in each, and is out
    /// until the later ends.
    pub window: Estimate,
    /// When this window keeps the unit out: its hop, or the exclusive pass
    /// that moves it, from its stop to its start.
    pub span: Span,
}

/// The plan in time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timetable {
    /// Each instance's span, by its place in the plan.
    spans: Vec<Span>,
    /// What each instance takes, by its place.
    estimates: Vec<Estimate>,
    /// Whether the deadline is met.
    verdict: Verdict,
    /// The lower bound of the schedule laid, in seconds.
    bound: u64,
    /// How far the schedule laid is above it, in seconds.
    gap: u64,
    /// Each window's margin, by unit and group.
    margins: Vec<Margin>,
    /// The machines that need a person, each with its window's start.
    attended: Vec<(Unit, Moment)>,
    /// The units whose staged manifest expires before their window.
    repush: Vec<Unit>,
}

impl Timetable {
    /// Each instance's span, by its place in the plan.
    #[must_use]
    pub fn spans(&self) -> &[Span] {
        &self.spans
    }

    /// What each instance takes, by its place in the plan.
    #[must_use]
    pub fn estimates(&self) -> &[Estimate] {
        &self.estimates
    }

    /// Whether the deadline is met.
    #[must_use]
    pub fn verdict(&self) -> &Verdict {
        &self.verdict
    }

    /// The lower bound of the schedule laid, in seconds: the critical path
    /// or a budget's or site's work over what it lets out, the larger.
    #[must_use]
    pub fn bound(&self) -> u64 {
        self.bound
    }

    /// How many seconds the schedule laid is above its bound.
    #[must_use]
    pub fn gap(&self) -> u64 {
        self.gap
    }

    /// Each window's margin, by unit and group.
    #[must_use]
    pub fn margins(&self) -> &[Margin] {
        &self.margins
    }

    /// The machines that need a person at their start, each with its
    /// window's start.
    #[must_use]
    pub fn attended(&self) -> &[(Unit, Moment)] {
        &self.attended
    }

    /// The units whose staged manifest expires before their window: pushed
    /// again, freshly signed, before they are switched to.
    #[must_use]
    pub fn repush(&self) -> &[Unit] {
        &self.repush
    }
}

/// Why no timetable exists at all, whatever the deadline.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unplannable {
    /// A unit's windows from now on hold no window as long as its
    /// isolation.
    #[error("no maintenance window of {unit} from now on holds its isolated window of {seconds} s")]
    Window {
        /// The unit.
        unit: Unit,
        /// Its isolated window's most, in seconds.
        seconds: u64,
    },
    /// What waits is refused with nothing else running: units that the
    /// budgets or caps never let out together -- an exclusive pass at a
    /// site capped below its members, or members of a second group that
    /// cannot spare them all.
    #[error(
        "{} can never leave together: {} refuse{} them with nothing else out",
        words(units),
        words(refused),
        if refused.len() == 1 { "s" } else { "" }
    )]
    Refused {
        /// The units waiting.
        units: Vec<Unit>,
        /// What refuses them.
        refused: Vec<Constraint>,
    },
}

/// `items`, said one after the other.
fn words<T: std::fmt::Display>(items: &[T]) -> String {
    items
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// A time a set of units is held out of service: from the start of the
/// instance that takes them out to the end of the one that brings them
/// back -- one hop, or an exclusive pass's stop to its start.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Hold {
    /// The instance that takes them out, by its place.
    open: usize,
    /// The instance that brings them back.
    close: usize,
    /// The units.
    units: Vec<Unit>,
    /// The group an exclusive pass takes out whole, its outage the plan's
    /// own: its budget does not hold this hold back while no other member
    /// of it is out.
    waives: Option<Group>,
}

/// The plan as the list reads it.
struct Laid<'p> {
    /// The plan's edges: each instance, by its place, after the one it
    /// waits for, and why.
    edges: &'p [(usize, usize, Reason)],
    /// Each instance's most, in seconds.
    durations: Vec<u64>,
    /// Each instance's units, where it takes them out, brings them back or
    /// holds them out: what its windows are those of.
    units: Vec<BTreeSet<Unit>>,
    /// The holds.
    holds: Vec<Hold>,
    /// Each unit's site.
    sites: BTreeMap<Unit, String>,
}

/// The plan `plan` of the fleet `observed` in time, its instances taking
/// what `costs` say, held to `conditions`: laid back from the deadline
/// where there is one, from now where there is none or it is short.
///
/// # Errors
///
/// [`Unplannable`]: a unit none of whose windows from now on is as long as
/// its isolated window, unless an exploited finding overrides them; or
/// units the budgets or caps never let out together.
pub fn schedule(
    plan: &Plan,
    observed: &Observed,
    costs: &Costs,
    conditions: &Conditions,
) -> Result<Timetable, Unplannable> {
    let laid = Laid::new(plan, observed, costs);
    // The outages the administrators accepted are the plan's, signed with
    // it.
    let redundancy = Redundancy::of(&observed.groups, &plan.accepted());
    let rules = Rules {
        redundancy: &redundancy,
        caps: &conditions.caps,
        relaxed: BTreeSet::new(),
    };
    let (spans, verdict, bound, makespan) = if let Some(deadline) = conditions.deadline {
        back_from(&laid, &rules, conditions, costs, deadline)?
    } else {
        let (spans, bound, makespan) = laid.forward(&rules, conditions)?;
        (spans, Verdict::Shortest, bound, makespan)
    };
    let estimates: Vec<Estimate> = plan
        .instances()
        .iter()
        .map(|instance| costs.of(instance))
        .collect();
    let margins = laid.margins(&spans, &redundancy, costs, &estimates);
    let hop_start = |unit: Unit| {
        laid.holds
            .iter()
            .filter(|hold| hold.units.contains(&unit))
            .map(|hold| spans[hold.open].start)
            .min()
    };
    let attended = conditions
        .attended
        .iter()
        .filter_map(|&unit| Some((unit, hop_start(unit)?)))
        .collect();
    let repush = conditions
        .staged
        .iter()
        .filter(|&(&unit, &expires)| hop_start(unit).is_some_and(|start| start >= expires))
        .map(|(&unit, _)| unit)
        .collect();
    Ok(Timetable {
        spans,
        estimates,
        verdict,
        bound,
        gap: makespan.saturating_sub(bound),
        margins,
        attended,
        repush,
    })
}

/// The plan laid back from `deadline`; short, the shortest from now beside
/// the shortage.
fn back_from(
    laid: &Laid<'_>,
    rules: &Rules<'_>,
    conditions: &Conditions,
    costs: &Costs,
    deadline: Moment,
) -> Result<(Vec<Span>, Verdict, u64, u64), Unplannable> {
    let end = deadline.seconds().saturating_sub(conditions.reserve);
    let releases = laid.releases(costs);
    let now = conditions.now.seconds();
    let run = laid.backward(rules, conditions, end, &releases);
    // Laid back from the deadline, the plan's first start is its
    // makespan before the deadline's end: no earlier than now, it is met.
    if let Ok((spans, bound, makespan, _)) = &run
        && let Some(slack) = end.checked_sub(now.saturating_add(*makespan))
    {
        return Ok((
            laid.after_the_last(spans.clone(), end),
            Verdict::Met { slack },
            *bound,
            *makespan,
        ));
    }
    let shortage = laid.shortage(rules, conditions, end, &releases, run.as_ref().ok());
    let (spans, bound, makespan) = laid.forward(rules, conditions)?;
    Ok((spans, Verdict::Short(shortage), bound, makespan))
}

/// What admits a unit: the budgets and caps, less those lifted to find a
/// conflict.
struct Rules<'r> {
    redundancy: &'r Redundancy,
    caps: &'r BTreeMap<String, NonZeroU32>,
    relaxed: BTreeSet<Constraint>,
}

impl Rules<'_> {
    /// Whether `hold`'s units may leave beside `out`, by the budgets and
    /// the caps not lifted: else the constraint that refuses them. An
    /// exclusive pass is spared the budget of the group it waives for the
    /// members it stops itself, and for those alone: while another member
    /// of that group is out, the budget holds it back as any other.
    fn admits(
        &self,
        out: &BTreeSet<Unit>,
        hold: &Hold,
        sites: &BTreeMap<Unit, String>,
    ) -> Result<(), Constraint> {
        let units = &hold.units;
        let spared = |group: Group| {
            hold.waives == Some(group)
                && !out.iter().any(|unit| {
                    !units.contains(unit) && self.redundancy.groups_of(*unit).any(|g| g == group)
                })
        };
        if let Some(refused) = self
            .redundancy
            .refusals(out, units)
            .filter(|refused| !spared(refused.group))
            .map(|refused| Constraint::Budget(refused.group))
            .find(|constraint| !self.relaxed.contains(constraint))
        {
            return Err(refused);
        }
        for unit in units {
            let site = sites.get(unit);
            let Some((site, cap)) = site.and_then(|site| Some((site, self.caps.get(site)?))) else {
                continue;
            };
            let constraint = Constraint::Cap(site.clone());
            if self.relaxed.contains(&constraint) {
                continue;
            }
            let at_site = out
                .iter()
                .chain(units)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .filter(|other| sites.get(other) == Some(site))
                .count();
            if u32::try_from(at_site).unwrap_or(u32::MAX) > cap.get() {
                return Err(constraint);
            }
        }
        Ok(())
    }
}

/// The units a run holds out of service at a moment, each with how many of
/// its holds keep it out: a member of two groups whose exclusive passes
/// overlap is stopped by both, and is back in service only when the last
/// of them brings it back (REQ-MIGRATIONS-64: what a budget counts is the
/// members out, whichever holds keep them out).
#[derive(Debug, Default)]
struct Out {
    /// Each unit out, and how many holds keep it out: never none.
    holding: BTreeMap<Unit, usize>,
    /// The units out: the keys of `holding`, as the budgets and caps read
    /// them.
    units: BTreeSet<Unit>,
}

impl Out {
    /// `units` taken out by one more hold.
    fn take(&mut self, units: &[Unit]) {
        for &unit in units {
            *self.holding.entry(unit).or_default() += 1;
            self.units.insert(unit);
        }
    }

    /// `units` brought back by one of the holds that took them out: each
    /// back in service where no other hold keeps it out.
    fn bring_back(&mut self, units: &[Unit]) {
        for unit in units {
            match self.holding.get_mut(unit) {
                // Another hold keeps it out still.
                Some(holds) if *holds > 1 => *holds -= 1,
                _ => {
                    self.holding.remove(unit);
                    self.units.remove(unit);
                }
            }
        }
    }
}

/// A run of the list: each instance's start and end in the run's own time
/// (from its origin, forwards or backwards), every constraint that refused
/// an instance, and the makespan.
struct Run {
    spans: Vec<(u64, u64)>,
    refused: BTreeSet<Constraint>,
    makespan: u64,
}

impl<'p> Laid<'p> {
    fn new(plan: &'p Plan, observed: &Observed, costs: &Costs) -> Self {
        let instances = plan.instances();
        let durations = instances.iter().map(|i| costs.of(i).most()).collect();
        let mut units: Vec<BTreeSet<Unit>> = vec![BTreeSet::new(); instances.len()];
        let mut holds = Vec::new();
        // An exclusive pass: its stop holds its moved members out until its
        // start; each hop in it holds nothing of its own. A hop two passes
        // stop -- of a member of both groups -- runs while both hold their
        // members out: its windows are those of every unit either holds.
        let mut inside: BTreeSet<usize> = BTreeSet::new();
        for (stop, instance) in instances.iter().enumerate() {
            let (Act::Stop, Subject::Group(group)) = (&instance.act, &instance.subject) else {
                continue;
            };
            let hops: Vec<usize> = plan
                .edges()
                .iter()
                .filter(|&&(_, earlier, why)| earlier == stop && why == Reason::Stopped)
                .map(|&(later, ..)| later)
                .collect();
            let start = instances.iter().position(|other| {
                other.act == Act::Start
                    && other.stage == instance.stage
                    && other.subject == Subject::Group(*group)
            });
            let held: Vec<Unit> = hops
                .iter()
                .filter_map(|&hop| instances[hop].subject.unit())
                .collect();
            for &place in hops.iter().chain(&start).chain([&stop]) {
                units[place].extend(held.iter().copied());
            }
            inside.extend(&hops);
            holds.push(Hold {
                open: stop,
                close: start.unwrap_or(stop),
                units: held,
                waives: Some(*group),
            });
        }
        for (place, instance) in instances.iter().enumerate() {
            if let (Act::Hop { .. }, Subject::Unit(unit)) = (&instance.act, &instance.subject)
                && !inside.contains(&place)
            {
                units[place] = BTreeSet::from([*unit]);
                holds.push(Hold {
                    open: place,
                    close: place,
                    units: vec![*unit],
                    waives: None,
                });
            }
        }
        holds.sort_by_key(|hold| (hold.open, hold.close));
        let sites = observed
            .machines
            .iter()
            .map(|machine| (machine.unit, machine.place.site.clone()))
            .collect();
        Self {
            edges: plan.edges(),
            durations,
            units,
            holds,
            sites,
        }
    }

    /// The plan's graph over the instances `places`: an instance waits for
    /// those its edges put before it.
    fn graph(&self, places: &BTreeSet<usize>) -> Graph<usize, Reason> {
        Graph::of_edges(
            places.iter().copied(),
            self.edges
                .iter()
                .filter(|(later, earlier, _)| places.contains(later) && places.contains(earlier))
                .map(|&(later, earlier, why)| (later, Relation::OrderedAfter, earlier, why)),
        )
    }

    /// The instances the deadline binds: each that holds units out, and
    /// every one that comes before one that does.
    fn bound_to_the_deadline(&self) -> BTreeSet<usize> {
        let mut bound: BTreeSet<usize> = self
            .holds
            .iter()
            .flat_map(|hold| [hold.open, hold.close])
            .collect();
        let mut stack: Vec<usize> = bound.iter().copied().collect();
        while let Some(later) = stack.pop() {
            for &(from, earlier, _) in self.edges {
                if from == later && bound.insert(earlier) {
                    stack.push(earlier);
                }
            }
        }
        bound
    }

    /// Each instance's release laid back from the deadline: the repair
    /// time of the units its hold brings back -- a failed hop still has
    /// that long to be put right before the deadline.
    fn releases(&self, costs: &Costs) -> Vec<u64> {
        let mut releases = vec![0; self.durations.len()];
        for hold in &self.holds {
            releases[hold.close] = hold
                .units
                .iter()
                .map(|&unit| costs.repair(unit).most())
                .max()
                .unwrap_or(0);
        }
        releases
    }

    /// The deadline-bound part laid back from `end`, the shortest first:
    /// each instance's span in the clock's time, its bound and makespan,
    /// and what refused.
    fn backward(
        &self,
        rules: &Rules<'_>,
        conditions: &Conditions,
        end: u64,
        releases: &[u64],
    ) -> Result<(Vec<Span>, u64, u64, BTreeSet<Constraint>), Unplannable> {
        let places = self.bound_to_the_deadline();
        let graph = self.graph(&places);
        let windows = turned(conditions, |window| {
            // Turned round: a window's end is the run's start.
            let from = end.saturating_sub(window.until.seconds());
            let until = end.checked_sub(window.from.seconds())?;
            Some((from, until))
        });
        let run = self.run(
            &graph,
            Direction::Dependents,
            |node| (self.durations[graph[node]], graph[node]),
            rules,
            &windows,
            releases,
        )?;
        let bound = self.bound(&graph, Direction::Dependents, releases, rules);
        let mut spans = vec![Span::default(); self.durations.len()];
        for &place in &places {
            let (start, finish) = run.spans[place];
            spans[place] = Span {
                start: Moment::from_seconds(end.saturating_sub(finish)),
                end: Moment::from_seconds(end.saturating_sub(start)),
            };
        }
        Ok((spans, bound, run.makespan, run.refused))
    }

    /// The whole plan laid from now, the longest way to the end first.
    fn forward(
        &self,
        rules: &Rules<'_>,
        conditions: &Conditions,
    ) -> Result<(Vec<Span>, u64, u64), Unplannable> {
        let places: BTreeSet<usize> = (0..self.durations.len()).collect();
        let graph = self.graph(&places);
        let now = conditions.now.seconds();
        let windows = turned(conditions, |window| {
            let until = window.until.seconds().checked_sub(now)?;
            Some((window.from.seconds().saturating_sub(now), until))
        });
        let levels = graph
            .bottom_levels(Relation::orders, Direction::Dependencies, |node| {
                self.durations[graph[node]]
            })
            .unwrap_or_default();
        let releases = vec![0; self.durations.len()];
        let run = self.run(
            &graph,
            Direction::Dependencies,
            |node| (std::cmp::Reverse(levels[node.index()]), graph[node]),
            rules,
            &windows,
            &releases,
        )?;
        let bound = self.bound(&graph, Direction::Dependencies, &releases, rules);
        let spans = run
            .spans
            .iter()
            .map(|&(start, end)| Span {
                start: Moment::from_seconds(now.saturating_add(start)),
                end: Moment::from_seconds(now.saturating_add(end)),
            })
            .collect();
        Ok((spans, bound, run.makespan))
    }

    /// The spans of a plan laid back from its deadline, `end` less its
    /// reserve, with what comes after the last unit back --
    /// finalisations, contracts, conversions past the last hop -- laid
    /// from where what it waits for ends, and what waits for nothing from
    /// the plan's first start.
    fn after_the_last(&self, mut spans: Vec<Span>, end: u64) -> Vec<Span> {
        let bound = self.bound_to_the_deadline();
        let places: BTreeSet<usize> = (0..self.durations.len()).collect();
        let graph = self.graph(&places);
        let first = bound
            .iter()
            .map(|&place| spans[place].start)
            .min()
            .unwrap_or(Moment::from_seconds(end));
        // The plan was refused at its making where its orders go round:
        // its order is there.
        let order = graph.order(Relation::orders);
        for place in order.iter().flat_map(Order::iter).map(|node| graph[node]) {
            if bound.contains(&place) {
                continue;
            }
            let start = self
                .edges
                .iter()
                .filter(|&&(later, ..)| later == place)
                .map(|&(_, earlier, _)| spans[earlier].end)
                .max()
                .unwrap_or(first);
            spans[place] = Span {
                start,
                end: Moment::from_seconds(start.seconds().saturating_add(self.durations[place])),
            };
        }
        spans
    }

    /// The list run over `graph` in `direction` by `priority`: an instance
    /// starts once what it waits for has ended, its release has passed,
    /// its units' windows hold it whole and the rules admit what it takes
    /// out -- the first such in the list first.
    fn run<K: Ord + Clone>(
        &self,
        graph: &Graph<usize, Reason>,
        direction: Direction,
        priority: impl Fn(Node) -> K,
        rules: &Rules<'_>,
        windows: &BTreeMap<Unit, Vec<(u64, u64)>>,
        releases: &[u64],
    ) -> Result<Run, Unplannable> {
        let mut list = graph.scheduler(
            Relation::orders,
            direction,
            &priority,
            Resources::unlimited(),
        );
        // Which instance of a hold takes its units out, and which brings
        // them back, in the run's direction.
        let (opens, closes): (BTreeMap<usize, usize>, BTreeMap<usize, usize>) = {
            let ends = |hold: &Hold| match direction {
                Direction::Dependencies => (hold.open, hold.close),
                Direction::Dependents => (hold.close, hold.open),
            };
            (
                self.holds
                    .iter()
                    .enumerate()
                    .map(|(at, hold)| (ends(hold).0, at))
                    .collect(),
                self.holds
                    .iter()
                    .enumerate()
                    .map(|(at, hold)| (ends(hold).1, at))
                    .collect(),
            )
        };
        let mut spans = vec![(0, 0); self.durations.len()];
        let mut out = Out::default();
        let mut running: BTreeMap<(u64, usize), atomos_graph::Running> = BTreeMap::new();
        let mut refused: BTreeSet<Constraint> = BTreeSet::new();
        let mut now: u64 = 0;
        loop {
            // What refuses an instance at this moment.
            let mut held_back: BTreeSet<Constraint> = BTreeSet::new();
            loop {
                let mut admitted = |node: Node| {
                    let place = graph[node];
                    let duration = self.durations[place];
                    if self.fits(place, now, duration, releases, windows) != Ok(now) {
                        return false;
                    }
                    let Some(&hold) = opens.get(&place) else {
                        return true;
                    };
                    match rules.admits(&out.units, &self.holds[hold], &self.sites) {
                        Ok(()) => true,
                        Err(constraint) => {
                            held_back.insert(constraint.clone());
                            refused.insert(constraint);
                            false
                        }
                    }
                };
                let Some(running_node) = list.start_where(&mut admitted) else {
                    break;
                };
                let place = graph[running_node.node()];
                if let Some(&hold) = opens.get(&place) {
                    out.take(&self.holds[hold].units);
                }
                let end = now.saturating_add(self.durations[place]);
                spans[place] = (now, end);
                running.insert((end, place), running_node);
            }
            // The next moment anything can change: a running instance ends,
            // or a waiting one's release passes or its window opens.
            let waiting = list.ready().map(|node| graph[node]).collect::<Vec<_>>();
            let next = self.next_change(
                &waiting,
                now,
                running.first_key_value().map(|(&(end, _), _)| end),
                releases,
                windows,
                &mut refused,
            )?;
            let Some(next) = next else {
                if waiting.is_empty() {
                    break;
                }
                return Err(self.stalled(&waiting, &opens, held_back));
            };
            now = next;
            while let Some(entry) = running.first_entry() {
                let &(end, place) = entry.key();
                if end > now {
                    break;
                }
                list.finish(entry.remove());
                if let Some(&hold) = closes.get(&place) {
                    out.bring_back(&self.holds[hold].units);
                }
            }
        }
        let makespan = spans.iter().map(|&(_, end)| end).max().unwrap_or(0);
        Ok(Run {
            spans,
            refused,
            makespan,
        })
    }

    /// Why a run stands still: each of `waiting` waits for nothing but the
    /// rules, `held_back` refusing it, and nothing runs that could end --
    /// no later moment admits it either.
    fn stalled(
        &self,
        waiting: &[usize],
        opens: &BTreeMap<usize, usize>,
        held_back: BTreeSet<Constraint>,
    ) -> Unplannable {
        let units: BTreeSet<Unit> = waiting
            .iter()
            .filter_map(|place| opens.get(place))
            .flat_map(|&hold| self.holds[hold].units.iter().copied())
            .collect();
        Unplannable::Refused {
            units: units.into_iter().collect(),
            refused: held_back.into_iter().collect(),
        }
    }

    /// The next moment after `now` anything can change for a run: the
    /// first end of what runs, `ending`, or the moment one of the `waiting`
    /// instances' release passes or its windows hold it -- none where
    /// nothing runs and nothing waits; each window that held an instance
    /// back added to `refused`.
    ///
    /// # Errors
    ///
    /// [`Unplannable`]: a waiting instance no window of a unit of which
    /// ever holds again.
    fn next_change(
        &self,
        waiting: &[usize],
        now: u64,
        ending: Option<u64>,
        releases: &[u64],
        windows: &BTreeMap<Unit, Vec<(u64, u64)>>,
        refused: &mut BTreeSet<Constraint>,
    ) -> Result<Option<u64>, Unplannable> {
        let mut next = ending;
        for &place in waiting {
            let at = self
                .fits(place, now, self.durations[place], releases, windows)
                .map_err(|unit| Unplannable::Window {
                    unit,
                    seconds: self.durations[place],
                })?;
            if at > now {
                next = Some(next.map_or(at, |next| next.min(at)));
            }
            if at > now.max(releases[place]) {
                // Held back by its windows.
                refused.extend(
                    self.units[place]
                        .iter()
                        .filter(|unit| windows.contains_key(unit))
                        .map(|&unit| Constraint::Window(unit)),
                );
            }
        }
        Ok(next)
    }

    /// The earliest moment from `now` on at which the instance at `place`,
    /// taking `duration`, may start: past its release and wholly within a
    /// window of each of its units -- else the unit no window of which from
    /// then on holds it, nor ever will, as time only goes on.
    fn fits(
        &self,
        place: usize,
        now: u64,
        duration: u64,
        releases: &[u64],
        windows: &BTreeMap<Unit, Vec<(u64, u64)>>,
    ) -> Result<u64, Unit> {
        let mut at = now.max(releases[place]);
        // Each unit's earliest window that holds it from `at` on; moved
        // on until every unit's does.
        loop {
            let mut moved = false;
            for unit in &self.units[place] {
                let Some(windows) = windows.get(unit) else {
                    continue;
                };
                let fitting = windows
                    .iter()
                    .map(|&(from, until)| (from.max(at), until))
                    .find(|&(from, until)| from.saturating_add(duration) <= until)
                    .ok_or(*unit)?;
                if fitting.0 > at {
                    at = fitting.0;
                    moved = true;
                }
            }
            if !moved {
                return Ok(at);
            }
        }
    }

    /// The lower bound of a run: the critical path with its releases, and
    /// each budget's and capped site's work over what it lets out at once.
    fn bound(
        &self,
        graph: &Graph<usize, Reason>,
        direction: Direction,
        releases: &[u64],
        rules: &Rules<'_>,
    ) -> u64 {
        let levels = graph
            .bottom_levels(Relation::orders, direction, |node| {
                self.durations[graph[node]]
            })
            .unwrap_or_default();
        let critical = graph
            .nodes()
            .map(|node| releases[graph[node]].saturating_add(levels[node.index()]))
            .max()
            .unwrap_or(0);
        let placed: BTreeSet<usize> = graph.nodes().map(|node| graph[node]).collect();
        // The work each budget and each capped site carries, and how many
        // of it at once.
        let mut budgets: BTreeMap<Group, u64> = BTreeMap::new();
        let mut capped: BTreeMap<&str, (u32, u64)> = BTreeMap::new();
        for hold in &self.holds {
            if !placed.contains(&hold.open) || hold.open != hold.close {
                continue;
            }
            let duration = self.durations[hold.open];
            for unit in &hold.units {
                for group in rules.redundancy.groups_of(*unit) {
                    *budgets.entry(group).or_default() += duration;
                }
                let site = self.sites.get(unit);
                if let Some((site, cap)) = site.and_then(|site| Some((site, rules.caps.get(site)?)))
                {
                    capped.entry(site.as_str()).or_insert((cap.get(), 0)).1 += duration;
                }
            }
        }
        let energy = budgets
            .into_iter()
            .filter_map(|(group, work)| Some((rules.redundancy.budget(group)?, work)))
            .chain(capped.into_values())
            .map(|(at_once, work)| work.div_ceil(u64::from(at_once.max(1))))
            .max()
            .unwrap_or(0);
        critical.max(energy)
    }

    /// The conflict behind a shortage: of every constraint that refused
    /// an instance -- every window, where none before the deadline held a
    /// unit at all -- each lifted in turn, and kept lifted where the plan
    /// laid back from `end` is still short; what is left is one cause, a
    /// fewest set. With it lifted, the rest is filtered again, until the
    /// causes found end the shortage together: every cause is named, not
    /// only the last that ends it. A list schedule can grow longer where a
    /// constraint is lifted (Graham's anomalies), so a set is fewest by
    /// the runs made, not over every schedule.
    fn shortage(
        &self,
        rules: &Rules<'_>,
        conditions: &Conditions,
        end: u64,
        releases: &[u64],
        run: Option<&(Vec<Span>, u64, u64, BTreeSet<Constraint>)>,
    ) -> Shortage {
        let now = conditions.now.seconds();
        let overrun =
            run.map(|&(_, _, makespan, _)| now.saturating_add(makespan).saturating_sub(end));
        let candidates: Vec<Constraint> = run.map_or_else(
            || {
                conditions
                    .windows
                    .keys()
                    .map(|&unit| Constraint::Window(unit))
                    .collect()
            },
            |(.., refused)| refused.iter().cloned().collect(),
        );
        // Round by round, a fewest set of what remains: each candidate
        // lifted in turn beside the sets found before, and kept lifted
        // where the plan is still short; what is left of the round is a
        // set, lifted for the rounds after it -- until the sets found,
        // lifted together, end the shortage, or nothing more would.
        let mut conflict = vec![Constraint::Deadline];
        let mut found: BTreeSet<Constraint> = BTreeSet::new();
        let mut remaining = candidates;
        loop {
            let mut relaxed = found.clone();
            let mut round = Vec::new();
            for candidate in &remaining {
                relaxed.insert(candidate.clone());
                if !self.short_without(rules, conditions, end, releases, &relaxed) {
                    relaxed.remove(candidate);
                    round.push(candidate.clone());
                }
            }
            if round.is_empty() {
                break;
            }
            found.extend(round.iter().cloned());
            remaining.retain(|candidate| !found.contains(candidate));
            conflict.extend(round);
            if !self.short_without(rules, conditions, end, releases, &found) {
                break;
            }
        }
        conflict[1..].sort();
        let blocking = conflict
            .iter()
            .filter_map(|constraint| match constraint {
                Constraint::Budget(group) => Some(*group),
                _ => None,
            })
            .collect();
        Shortage {
            overrun,
            conflict,
            blocking,
        }
    }

    /// Whether the plan laid back from `end` is still short with
    /// `relaxed` lifted -- a window lifted as no windows of its unit.
    fn short_without(
        &self,
        rules: &Rules<'_>,
        conditions: &Conditions,
        end: u64,
        releases: &[u64],
        relaxed: &BTreeSet<Constraint>,
    ) -> bool {
        let trial = Rules {
            redundancy: rules.redundancy,
            caps: rules.caps,
            relaxed: relaxed.clone(),
        };
        let mut without = conditions.clone();
        without
            .windows
            .retain(|unit, _| !relaxed.contains(&Constraint::Window(*unit)));
        let now = conditions.now.seconds();
        self.backward(&trial, &without, end, releases)
            .map_or(true, |(_, _, makespan, _)| {
                now.saturating_add(makespan) > end
            })
    }

    /// For every unit's window -- a hop of its own, or an exclusive pass's
    /// from its stop to its start -- and each group of the unit, how many
    /// of the group's members are out at most meanwhile and whether it
    /// still tolerates one more failure (REQ-MIGRATIONS-65). `estimates`
    /// are the instances', by their places.
    fn margins(
        &self,
        spans: &[Span],
        redundancy: &Redundancy,
        costs: &Costs,
        estimates: &[Estimate],
    ) -> Vec<Margin> {
        let mut margins = Vec::new();
        for hold in &self.holds {
            let window = (spans[hold.open].start, spans[hold.close].end);
            let span = Span {
                start: window.0,
                end: window.1,
            };
            for &unit in &hold.units {
                let isolated = held_for(hold, unit, span, costs, estimates);
                for group in redundancy.groups_of(unit) {
                    // Each hold of the group's members: when, and which of
                    // them it holds.
                    let held: Vec<(Moment, Moment, Vec<Unit>)> = self
                        .holds
                        .iter()
                        .map(|other| {
                            let members: Vec<Unit> = other
                                .units
                                .iter()
                                .copied()
                                .filter(|&member| redundancy.groups_of(member).any(|g| g == group))
                                .collect();
                            (spans[other.open].start, spans[other.close].end, members)
                        })
                        .filter(|(.., members)| !members.is_empty())
                        .collect();
                    // The most out at once is reached where one of them
                    // starts within the window, or at its start; a member
                    // two holds keep out is out once.
                    let out: usize = std::iter::once(window.0)
                        .chain(
                            held.iter()
                                .map(|&(start, ..)| start)
                                .filter(|&start| window.0 < start && start < window.1),
                        )
                        .map(|at| {
                            held.iter()
                                .filter(|&&(start, end, _)| start <= at && at < end)
                                .flat_map(|(.., members)| members)
                                .collect::<BTreeSet<_>>()
                                .len()
                        })
                        .max()
                        .unwrap_or(1);
                    let out = u32::try_from(out).unwrap_or(u32::MAX);
                    margins.push(Margin {
                        unit,
                        group,
                        out,
                        tolerates_another: redundancy.tolerates_another(group, out),
                        window: isolated,
                        span,
                    });
                }
            }
        }
        margins.sort();
        margins
    }
}

/// How long `unit` is out of service by `hold`, laid as `span`: a hop of
/// its own, the unit's window as `costs` say, which its span holds whole;
/// inside an exclusive pass, the pass's [`outage`], its members' hops
/// taking their windows.
fn held_for(
    hold: &Hold,
    unit: Unit,
    span: Span,
    costs: &Costs,
    estimates: &[Estimate],
) -> Estimate {
    if hold.waives.is_none() {
        return costs.window(unit);
    }
    outage(
        estimates[hold.open],
        estimates[hold.close],
        hold.units.iter().map(|&member| costs.window(member)),
        span,
    )
}

/// How long an exclusive pass laid as `span` keeps its members out, from
/// its stop to its start: at least its stop's least, then the longest
/// least of its `hops` -- its start waits for every one -- then its
/// `start`'s; at most the span laid by every instance's most; resting on
/// the weakest of them, the latest in [`Source`](crate::planner::cost::Source)'s
/// order of preference. The one range of a pass the margins of its members
/// and the impact of its group both state.
#[must_use]
pub fn outage(
    stop: Estimate,
    start: Estimate,
    hops: impl IntoIterator<Item = Estimate>,
    span: Span,
) -> Estimate {
    let (longest, source) = hops.into_iter().fold(
        (0, stop.source().max(start.source())),
        |(longest, source), hop| (longest.max(hop.least()), source.max(hop.source())),
    );
    let least = stop
        .least()
        .saturating_add(longest)
        .saturating_add(start.least());
    let laid = span.end.seconds().saturating_sub(span.start.seconds());
    // Laid after the stop, every hop and the start one after the other by
    // their most, the span is never shorter than their least: the range
    // holds whatever span it is handed.
    Estimate::new(least.min(laid), laid, source).unwrap_or(stop)
}

/// Each unit's windows in a run's own time, by `turn`; none where
/// an exploited finding overrides them. A window turned into nothing
/// is left out.
fn turned(
    conditions: &Conditions,
    turn: impl Fn(&Window) -> Option<(u64, u64)>,
) -> BTreeMap<Unit, Vec<(u64, u64)>> {
    if conditions.exploited {
        return BTreeMap::new();
    }
    conditions
        .windows
        .iter()
        .map(|(&unit, windows)| {
            let mut turned: Vec<(u64, u64)> = windows
                .iter()
                .filter_map(&turn)
                .filter(|(from, until)| from < until)
                .collect();
            turned.sort_unstable();
            (unit, turned)
        })
        .collect()
}

#[cfg(test)]
mod tests;
