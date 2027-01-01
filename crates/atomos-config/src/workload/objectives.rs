// SPDX-License-Identifier: Apache-2.0

//! Continuity objectives (roadmap M5.23, block A; decision 0084; research
//! `continuity-model.md` §2): what a workload states of its importance in
//! the standards' terms, and what every workload and entry needs once what
//! depends on it is counted.
//!
//! A workload states its maximum tolerable period of disruption
//! (`tolerable_downtime`, ISO 22301's MTPD), its recovery time and point
//! objectives (`recovery_time`, `recovery_point`, ISO 22300's RTO and RPO),
//! its minimum business continuity objective (`minimum_access`,
//! `minimum_capacity`, the MBCO) and the protection need of its data
//! (`confidentiality`, `integrity`, BSI 200-2 §8.2.1). Each is a fact only
//! the organisation knows, and each is of one of three kinds where it is
//! not written:
//!
//! - **None stated** -- the three objectives of time: nothing is judged
//!   against what is not there (decision 0084: "a project that states
//!   nothing gets the RTA and RPA printed and no objective checked"). The
//!   recovery time is derived from the tolerable downtime where that is
//!   written ([`DETECTION`]).
//! - **Assumed conservatively** (rules.md, D5) -- the minimum level:
//!   `write` and `100%`, recovery as full service.
//! - **The baseline** -- the protection needs: `normal`, the category
//!   BSI 200-2's standard protection is built for, not a guess.
//!
//! Availability's protection need is derived from the tolerable downtime
//! by the bounds atomos fixes after the example of BSI 200-2 §8.2.1's
//! categories ([`availability`]), never written.
//!
//! **The maximum principle** (BSI 200-2 §8.2.2): a resource carries the
//! strictest need of everything that depends on it. A workload depends on
//! the workloads it `uses` and on the entries it keeps its data in -- its
//! database's cluster, its key-value stores, its buckets, the volumes it
//! mounts -- and on whatever they depend on. Each resource's effective need
//! is the strictest of its own and of every resource that depends on it,
//! directly or through others, printed with the line it follows from
//! ([`strictest`]). That is a consequence, not an override: nothing is read
//! from another file, and a value written is never changed; a written need
//! weaker than one the resource inherits from a line is refused at its
//! line, naming both ([`held`]), and one stricter stands. An assumed need
//! refuses nothing: the refusal is held against what is stated alone.
//!
//! What a module ships, it is to state in the values it constructs (Q-442:
//! "modules prefill it for what they ship"): the plane's Identity, vault
//! and atomos CA at `very_high`; a module never states an organisation's
//! downtime. A workload the plane declares is read as the project's are.
//! Not yet built: no module constructs one, and a project's workload does
//! not yet depend on the plane's services -- Identity for a login, the
//! database cluster, DNS, the network -- so its needs do not reach them;
//! those edges come with block siteobjectives (roadmap M5.23, block B), and
//! until then a plane's resource is said to be not derived, never judged
//! to need nothing. What the project can achieve against these -- the
//! recovery time and point achievable, what a workload survives -- is
//! block B's (roadmap M5.23); what is recommended or warned of, M5.24's.
//!
//! The dependencies are a graph of the one model (decision 0159), built
//! with [`atomos_graph::Builder`] and read by its closure and its chain:
//! a workload [`Relation::Uses`] the workloads it calls, and
//! [`Relation::Requires`] the entries it keeps its data in, hard.

use std::num::NonZeroU64;

use atomos_graph::{Builder, Direction, Graph, Relation, Strength};

use super::shown::Said;
use super::{Platform, Trust};
use crate::error::{Anchor, Error, Location};
use crate::project::Project;
use crate::schema::at;
use crate::schema::units::{Duration, Share};
use crate::schema::weekly_time::WEEK;
use crate::schema::workloads::{Access, ProtectionNeed, Workload};

/// How long a lost machine's workloads wait at most before its site's
/// cluster replaces them, in milliseconds: Kubernetes' node-monitor grace
/// period, 50 s, after which a node that has not reported is marked not
/// ready, and the period of the controller's look, 5 s --
/// kube-controller-manager's defaults, which atomos's k3s (v1.37.4,
/// decision 0148) keeps -- and the 30 s a replaceable workload tolerates a
/// machine not ready or unreachable ([`super::disruption::NODE_LOSS_TOLERATION`],
/// the owner's decision of 2026-12-20, roadmap M5.12; M11.20's "about 85 s
/// after the loss"). The recovery
/// time derived from a tolerable downtime is that downtime less this: the
/// recovery begins only once the loss is acted on (BSI 200-4; research
/// `continuity-model.md` §1). A person's response, where the recovery
/// needs one, is block B's to take off as well.
pub const DETECTION: NonZeroU64 =
    match NonZeroU64::new(50_000 + 5_000 + super::disruption::NODE_LOSS_TOLERATION * 1_000) {
        Some(milliseconds) => milliseconds,
        None => panic!("a lost machine goes unnoticed for some time"),
    };

/// The longest tolerable downtime whose availability need is very high,
/// exclusive: less than one hour (atomos's bound, after BSI 200-2 §8.2.1's
/// example).
const VERY_HIGH_BELOW: u64 = 3_600_000;

/// The longest tolerable downtime whose availability need is high: up to
/// 24 hours (atomos's bound, after BSI 200-2 §8.2.1's example); beyond it,
/// normal.
const HIGH_UP_TO: u64 = 24 * 3_600_000;

/// A minute, in milliseconds.
const MINUTE: NonZeroU64 = match NonZeroU64::new(60_000) {
    Some(milliseconds) => milliseconds,
    None => panic!("a minute is some milliseconds"),
};

/// A need some of whose values ask more than others.
pub trait Need: Clone {
    /// Whether `self` asks more than `other`.
    fn stricter_than(&self, other: &Self) -> bool;

    /// As the file writes it.
    fn text(&self) -> String;
}

impl Need for Duration {
    /// A shorter time asks more.
    fn stricter_than(&self, other: &Self) -> bool {
        self.milliseconds() < other.milliseconds()
    }

    fn text(&self) -> String {
        self.to_string()
    }
}

impl Need for Access {
    /// Writes ask more than reads.
    fn stricter_than(&self, other: &Self) -> bool {
        self > other
    }

    fn text(&self) -> String {
        self.word().to_owned()
    }
}

impl Need for Share {
    /// A larger share asks more.
    fn stricter_than(&self, other: &Self) -> bool {
        self.percent() > other.percent()
    }

    fn text(&self) -> String {
        self.to_string()
    }
}

impl Need for ProtectionNeed {
    /// A higher category asks more.
    fn stricter_than(&self, other: &Self) -> bool {
        self > other
    }

    fn text(&self) -> String {
        self.word().to_owned()
    }
}

/// What a need rests on, where it is the resource's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Basis {
    /// Written, at that line; a module's, at none.
    Written(Location),
    /// The recovery time derived from the tolerable downtime written at
    /// that line, less [`DETECTION`].
    Derived(Location),
    /// Not written, and assumed conservatively (rules.md, D5).
    Assumed,
    /// Not written: `normal`, BSI 200-2's baseline.
    Baseline,
}

impl Basis {
    /// Whether it rests on a line: what a weaker written need is refused
    /// against. An assumption or the baseline refuses nothing.
    #[must_use]
    pub fn is_stated(self) -> bool {
        matches!(self, Self::Written(_) | Self::Derived(_))
    }

    /// The line it rests on, where it rests on one.
    #[must_use]
    pub fn line(self) -> Option<Location> {
        match self {
            Self::Written(at) | Self::Derived(at) => Some(at).filter(|at| at.line > 0),
            Self::Assumed | Self::Baseline => None,
        }
    }
}

/// One need of one resource, and where it comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held<T> {
    /// What is needed.
    pub value: T,
    /// What it rests on at its origin.
    pub basis: Basis,
    /// The resource whose own need it is, by its place among the
    /// resources: the resource itself, or one that depends on it.
    pub origin: usize,
    /// The resources between the origin and this one, the origin's side
    /// first: none where the origin depends on it directly, or is it.
    pub through: Vec<usize>,
}

impl<T> Held<T> {
    /// `value`, the own need of the resource at `origin`, resting on
    /// `basis`.
    #[must_use]
    pub fn own(value: T, basis: Basis, origin: usize) -> Self {
        Self {
            value,
            basis,
            origin,
            through: Vec::new(),
        }
    }
}

/// One dependency, by the resources' places: `(user, relation, used)`.
pub type Dependency = (usize, Relation, usize);

/// Whether a need is carried over `relation`: a use of another workload,
/// and a hard requirement of the entries a workload keeps its data in.
fn carries(relation: Relation) -> bool {
    matches!(
        relation,
        Relation::Uses | Relation::Requires(Strength::Hard)
    )
}

/// One need of every resource, effective by BSI 200-2's maximum principle:
/// for each, the strictest of its `own` and of the own need of every
/// resource that depends on it, directly or through others, over the
/// graph of `depends` ([`atomos_graph::Graph::closure`] towards the
/// dependents), with the resources between taken from the shortest chain
/// ([`atomos_graph::Graph::chain`]). Where two are equally strict, the
/// resource's own stands, else the one first by place. A cycle is walked
/// once. A dependency that names a place `own` does not have is no graph
/// ([`atomos_graph::Error::Unknown`]), and then nothing is carried.
#[must_use]
pub fn strictest<T: Need>(own: &[Option<Held<T>>], depends: &[Dependency]) -> Vec<Option<Held<T>>> {
    let mut builder: Builder<usize> = Builder::new();
    for place in 0..own.len() {
        builder.node(place);
    }
    for &(user, relation, used) in depends {
        builder.edge(user, relation, used, "");
    }
    builder
        .build()
        .map_or_else(|_| own.to_vec(), |graph| carried(own, &graph))
}

/// What [`strictest`] carries over `graph`, whose nodes are the places of
/// `own`.
fn carried<T: Need>(own: &[Option<Held<T>>], graph: &Graph<usize>) -> Vec<Option<Held<T>>> {
    graph
        .nodes()
        .map(|node| {
            let mut effective = own[graph[node]].clone();
            for depending in graph.closure(&[node], Direction::Dependents, carries) {
                let Some(need) = &own[graph[depending]] else {
                    continue;
                };
                if effective
                    .as_ref()
                    .is_none_or(|held| need.value.stricter_than(&held.value))
                {
                    // The chain from what depends down to this one: each
                    // step's start but the first lies between.
                    let through = graph
                        .chain(depending, node, Direction::Dependencies, carries)
                        .map_or_else(Vec::new, |steps| {
                            steps.iter().skip(1).map(|step| *step.from).collect()
                        });
                    effective = Some(Held {
                        value: need.value.clone(),
                        basis: need.basis,
                        origin: need.origin,
                        through,
                    });
                }
            }
            effective
        })
        .collect()
}

/// Availability's protection need for a tolerable downtime, by the bounds
/// atomos fixes after the example BSI 200-2 §8.2.1 gives of its categories,
/// which an organisation adapts (D-20261229-2222): more than 24 hours
/// tolerated, `normal`; from one hour to 24, `high`; less than one hour,
/// `very_high`.
#[must_use]
pub fn availability(tolerable_downtime: &Duration) -> ProtectionNeed {
    match tolerable_downtime.milliseconds() {
        shorter if shorter < VERY_HIGH_BELOW => ProtectionNeed::VeryHigh,
        within if within <= HIGH_UP_TO => ProtectionNeed::High,
        _ => ProtectionNeed::Normal,
    }
}

/// The recovery time a workload's tolerable downtime leaves: that downtime
/// less [`DETECTION`], or none where nothing is left.
#[must_use]
pub fn recovery_time_of(tolerable_downtime: &Duration) -> Option<Duration> {
    NonZeroU64::new(
        tolerable_downtime
            .milliseconds()
            .saturating_sub(DETECTION.get()),
    )
    .map(Duration::of_milliseconds)
}

/// What every need is said of: a workload, or an entry a workload keeps
/// its data in.
#[derive(Debug, Clone)]
pub struct Resource<'a> {
    /// What it is and its name, as `validate` names it: `workload shop`,
    /// `bucket shop-media`.
    pub subject: String,
    /// The workload, where it is one: what it states itself. An entry
    /// states nothing; it carries what depends on it.
    pub workload: Option<&'a Workload>,
    /// Where it is written: the project's file, or the module's name.
    pub file: &'a str,
    /// Whose it is: the project's, or the plane's -- whose services a
    /// project's workloads carry nothing to yet (roadmap M5.23, block B).
    pub trust: Trust,
}

/// The needs of one resource, each effective.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Needs {
    /// Its tolerable downtime, where it or what depends on it states one.
    pub tolerable_downtime: Option<Held<Duration>>,
    /// Its recovery time objective, where it or what depends on it states
    /// or derives one.
    pub recovery_time: Option<Held<Duration>>,
    /// Its recovery point objective, where it or what depends on it states
    /// one.
    pub recovery_point: Option<Held<Duration>>,
    /// What its minimum level asks back first, where it is a workload or
    /// something depends on it.
    pub minimum_access: Option<Held<Access>>,
    /// The share of its capacity its minimum level asks back first, as
    /// `minimum_access`.
    pub minimum_capacity: Option<Held<Share>>,
    /// Its data's confidentiality.
    pub confidentiality: Held<ProtectionNeed>,
    /// Its data's integrity.
    pub integrity: Held<ProtectionNeed>,
}

impl Needs {
    /// Its availability's protection need, derived from its tolerable
    /// downtime ([`availability`]), where it has one.
    #[must_use]
    pub fn availability(&self) -> Option<ProtectionNeed> {
        self.tolerable_downtime
            .as_ref()
            .map(|held| availability(&held.value))
    }
}

/// The needs of every workload and entry of a platform.
#[derive(Debug, Clone)]
pub struct Objectives<'a> {
    /// The resources: the workloads, then the database clusters, the
    /// key-value stores, the buckets and the volumes, each in its order.
    pub resources: Vec<Resource<'a>>,
    /// Which resource depends on which, and how, by their places.
    pub depends: Vec<Dependency>,
    /// Each resource's needs, by its place.
    pub needs: Vec<Needs>,
}

impl<'a> Objectives<'a> {
    /// What `platform`'s workloads state, and what each of its resources
    /// needs by the maximum principle.
    #[must_use]
    pub fn of(platform: &Platform<'a>) -> Self {
        let (resources, depends) = graph(platform);
        let tolerable_downtime = effective(&resources, &depends, |place, workload| {
            written(place, workload.tolerable_downtime.as_ref())
        });
        let recovery_point = effective(&resources, &depends, |place, workload| {
            written(place, workload.recovery_point.as_ref())
        });
        let recovery_time = effective(&resources, &depends, |place, workload| {
            written(place, workload.recovery_time.as_ref()).or_else(|| {
                let tolerable = workload.tolerable_downtime.as_ref()?;
                recovery_time_of(&tolerable.value)
                    .map(|derived| Held::own(derived, Basis::Derived(at(tolerable)), place))
            })
        });
        let minimum_access = effective(&resources, &depends, |place, workload| {
            written(place, workload.minimum_access.as_ref()).or(Some(Held::own(
                Access::Write,
                Basis::Assumed,
                place,
            )))
        });
        let minimum_capacity = effective(&resources, &depends, |place, workload| {
            written(place, workload.minimum_capacity.as_ref()).or(Some(Held::own(
                Share::WHOLE,
                Basis::Assumed,
                place,
            )))
        });
        let baseline = |held: Vec<Option<Held<ProtectionNeed>>>| -> Vec<Held<ProtectionNeed>> {
            held.into_iter()
                .enumerate()
                .map(|(place, held)| {
                    held.unwrap_or_else(|| {
                        Held::own(ProtectionNeed::Normal, Basis::Baseline, place)
                    })
                })
                .collect()
        };
        let confidentiality = baseline(effective(&resources, &depends, |place, workload| {
            written(place, workload.confidentiality.as_ref())
        }));
        let integrity = baseline(effective(&resources, &depends, |place, workload| {
            written(place, workload.integrity.as_ref())
        }));
        let needs = (0..resources.len())
            .map(|place| Needs {
                tolerable_downtime: tolerable_downtime[place].clone(),
                recovery_time: within(
                    tolerable_downtime[place].as_ref(),
                    recovery_time[place].as_ref(),
                ),
                recovery_point: recovery_point[place].clone(),
                minimum_access: minimum_access[place].clone(),
                minimum_capacity: minimum_capacity[place].clone(),
                confidentiality: confidentiality[place].clone(),
                integrity: integrity[place].clone(),
            })
            .collect();
        Self {
            resources,
            depends,
            needs,
        }
    }

    /// The minimum level each resource inherits from a line alone, as
    /// [`Needs::minimum_access`] and [`Needs::minimum_capacity`] without
    /// the assumptions: what a written minimum level is held against
    /// ([`held`]). An assumed need refuses nothing, and so must not stand
    /// in front of a stated one it is no stricter than.
    #[must_use]
    pub fn stated_minimum(&self) -> StatedMinimum {
        StatedMinimum {
            access: effective(&self.resources, &self.depends, |place, workload| {
                written(place, workload.minimum_access.as_ref())
            }),
            capacity: effective(&self.resources, &self.depends, |place, workload| {
                written(place, workload.minimum_capacity.as_ref())
            }),
        }
    }
}

/// The minimum level every resource inherits from a line alone, by its
/// place ([`Objectives::stated_minimum`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatedMinimum {
    /// What it asks back first, where a line states it.
    pub access: Vec<Option<Held<Access>>>,
    /// The share of its capacity, where a line states it.
    pub capacity: Vec<Option<Held<Share>>>,
}

/// The effective recovery time `recovery_time` of a resource whose
/// effective tolerable downtime is `tolerable`: none where it is not less
/// -- a recovery that ends no sooner than the harm becomes unacceptable is
/// no recovery of it (D-20261230-1927-8). That is so only where the
/// strictest tolerable downtime is no longer than [`DETECTION`] and leaves
/// none to derive; a written one is refused before ([`held`]).
fn within(
    tolerable: Option<&Held<Duration>>,
    recovery_time: Option<&Held<Duration>>,
) -> Option<Held<Duration>> {
    match (tolerable, recovery_time) {
        (Some(tolerable), Some(recovery)) if !recovery.value.stricter_than(&tolerable.value) => {
            None
        }
        _ => recovery_time.cloned(),
    }
}

/// One need of every resource of `resources`, effective over `depends`:
/// each workload's own as `own` reads it from its lines, an entry's none.
fn effective<T: Need>(
    resources: &[Resource<'_>],
    depends: &[Dependency],
    own: impl Fn(usize, &Workload) -> Option<Held<T>>,
) -> Vec<Option<Held<T>>> {
    let own: Vec<Option<Held<T>>> = resources
        .iter()
        .enumerate()
        .map(|(place, resource)| resource.workload.and_then(|workload| own(place, workload)))
        .collect();
    strictest(&own, depends)
}

/// The need `field` writes, the own need of the resource at `place`.
fn written<T: Clone>(place: usize, field: Option<&atomos_yaml::Spanned<T>>) -> Option<Held<T>> {
    field.map(|written| Held::own(written.value.clone(), Basis::Written(at(written)), place))
}

/// `platform`'s resources, and which depends on which by their places:
/// a workload on the workloads it uses and on the entries it keeps its
/// data in, each of its own trust -- a reference across trust is refused
/// before this is asked ([`super::reference::resolved`]).
fn graph<'a>(platform: &Platform<'a>) -> (Vec<Resource<'a>>, Vec<Dependency>) {
    let workloads = platform.workloads.iter().map(|running| {
        let workload = running.declaration.declared;
        Resource {
            subject: format!("workload {}", workload.name.value),
            workload: Some(workload),
            file: running.declaration.file,
            trust: running.declaration.trust,
        }
    });
    let entries = platform
        .database_clusters
        .iter()
        .map(|entry| {
            (
                "database cluster",
                &entry.declared.name,
                entry.trust,
                entry.file,
            )
        })
        .chain(platform.key_value_stores.iter().map(|entry| {
            (
                "key-value store",
                &entry.declared.name,
                entry.trust,
                entry.file,
            )
        }))
        .chain(
            platform
                .buckets
                .iter()
                .map(|entry| ("bucket", &entry.declared.name, entry.trust, entry.file)),
        )
        .chain(
            platform
                .volumes
                .iter()
                .map(|entry| ("volume", &entry.declared.name, entry.trust, entry.file)),
        )
        .map(|(kind, name, trust, file)| Resource {
            subject: format!("{kind} {}", name.value),
            workload: None,
            file,
            trust,
        });
    let resources: Vec<Resource<'a>> = workloads.chain(entries).collect();
    let depends = dependencies(platform, &resources);
    (resources, depends)
}

/// Which of `resources` each of `platform`'s workloads depends on, by
/// their places: hard, its database's cluster, its key-value stores, its
/// buckets and the volumes it mounts; by use, the workloads it uses.
fn dependencies(platform: &Platform<'_>, resources: &[Resource<'_>]) -> Vec<Dependency> {
    let place = |kind: &str, name: &str, trust: Trust| {
        let subject = format!("{kind} {name}");
        resources
            .iter()
            .position(|resource| resource.trust == trust && resource.subject == subject)
    };
    let hard = Relation::Requires(Strength::Hard);
    let mut depends = Vec::new();
    for (user, running) in platform.workloads.iter().enumerate() {
        let workload = running.declaration.declared;
        let trust = running.declaration.trust;
        let cluster = workload.database.as_ref().and_then(|database| {
            platform
                .database(&database.value)
                .map(|(cluster, _)| cluster.declared.name.value.as_str())
        });
        let required = cluster
            .and_then(|name| place("database cluster", name, trust))
            .into_iter()
            .chain(
                workload
                    .key_value_stores
                    .iter()
                    .filter_map(|name| place("key-value store", &name.value, trust)),
            )
            .chain(
                workload
                    .buckets
                    .iter()
                    .filter_map(|name| place("bucket", &name.value, trust)),
            )
            .chain(
                workload
                    .volumes()
                    .filter_map(|name| place("volume", &name.value, trust)),
            );
        depends.extend(required.map(|used| (user, hard, used)));
        let called = workload
            .uses
            .iter()
            .filter_map(|used| place("workload", &used.workload.value, trust));
        depends.extend(called.map(|used| (user, Relation::Uses, used)));
    }
    depends
}

/// Every written need of `platform`'s workloads that is weaker than one
/// the workload inherits from a line: refused at its line, naming the line
/// it inherits from. A need assumed or the baseline refuses nothing, and
/// hides nothing: each written need is held against the strictest stated
/// one it inherits ([`Objectives::stated_minimum`]).
///
/// # Errors
///
/// [`Error::Contradiction`] for the first such need.
pub fn held(platform: &Platform<'_>) -> Result<(), Error> {
    let objectives = Objectives::of(platform);
    let minimum = objectives.stated_minimum();
    for (place, resource) in objectives.resources.iter().enumerate() {
        let Some(workload) = resource.workload else {
            continue;
        };
        let needs = &objectives.needs[place];
        let at = Weaker {
            objectives: &objectives,
            place,
        };
        at.refused(
            "workloads.tolerable_downtime",
            workload.tolerable_downtime.as_ref(),
            needs.tolerable_downtime.as_ref(),
        )?;
        at.refused(
            "workloads.recovery_time",
            workload.recovery_time.as_ref(),
            needs.recovery_time.as_ref(),
        )?;
        // A recovery time not less than the tolerable downtime of what
        // depends on it: the catalogue's contradiction, carried by the
        // maximum principle, whatever recovery time that downtime derives
        // (D-20261230-1927-8: equal is refused too).
        at.refused_against(
            ("workloads.recovery_time", "workloads.tolerable_downtime"),
            Owed::Below,
            workload.recovery_time.as_ref(),
            needs.tolerable_downtime.as_ref(),
        )?;
        at.refused(
            "workloads.recovery_point",
            workload.recovery_point.as_ref(),
            needs.recovery_point.as_ref(),
        )?;
        at.refused(
            "workloads.minimum_access",
            workload.minimum_access.as_ref(),
            minimum.access[place].as_ref(),
        )?;
        at.refused(
            "workloads.minimum_capacity",
            workload.minimum_capacity.as_ref(),
            minimum.capacity[place].as_ref(),
        )?;
        at.refused(
            "workloads.confidentiality",
            workload.confidentiality.as_ref(),
            Some(&needs.confidentiality),
        )?;
        at.refused(
            "workloads.integrity",
            workload.integrity.as_ref(),
            Some(&needs.integrity),
        )?;
    }
    Ok(())
}

/// What a written need owes one inherited from a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Owed {
    /// At least as strict: a need of the same field, by the maximum
    /// principle.
    AtLeast,
    /// Strictly below: a recovery time against a tolerable downtime, which
    /// it is to end before (D-20261230-1927-8).
    Below,
}

/// One resource's needs, held against what it inherits.
struct Weaker<'o, 'a> {
    /// Every resource's needs.
    objectives: &'o Objectives<'a>,
    /// The resource's place.
    place: usize,
}

impl Weaker<'_, '_> {
    /// The need `written` at `field` refused where `effective`, inherited
    /// from a line, asks more.
    fn refused<T: Need>(
        &self,
        field: &str,
        written: Option<&atomos_yaml::Spanned<T>>,
        effective: Option<&Held<T>>,
    ) -> Result<(), Error> {
        self.refused_against((field, field), Owed::AtLeast, written, effective)
    }

    /// The need `written` at the first of `fields` refused where it does
    /// not hold what it `owed` to `effective`, a need of the second
    /// inherited from a line.
    fn refused_against<T: Need>(
        &self,
        (field, against): (&str, &str),
        owed: Owed,
        written: Option<&atomos_yaml::Spanned<T>>,
        effective: Option<&Held<T>>,
    ) -> Result<(), Error> {
        let (Some(written), Some(effective)) = (written, effective) else {
            return Ok(());
        };
        let holds = match owed {
            Owed::AtLeast => !effective.value.stricter_than(&written.value),
            Owed::Below => written.value.stricter_than(&effective.value),
        };
        if effective.origin == self.place || !effective.basis.is_stated() || holds {
            return Ok(());
        }
        let resource = &self.objectives.resources[self.place];
        let origin = &self.objectives.resources[effective.origin];
        let word = field.rsplit('.').next().unwrap_or(field);
        let needed = if against == field {
            effective.value.text()
        } else {
            format!(
                "{} {}",
                against.rsplit('.').next().unwrap_or(against),
                effective.value.text()
            )
        };
        let (origin_field, origin_note) = match effective.basis {
            Basis::Derived(_) => (
                "workloads.tolerable_downtime",
                format!(
                    "{}'s tolerable downtime, which leaves {} to recover in",
                    origin.subject,
                    effective.value.text()
                ),
            ),
            _ => (against, format!("what {} needs", origin.subject)),
        };
        let (relation, remedy) = match owed {
            Owed::AtLeast => (
                "weaker than",
                format!(
                    "write {word} {} or stricter, or take the line out and let it be inherited: \
                     a resource carries the strictest need of what depends on it (BSI 200-2's \
                     maximum principle, decision 0084)",
                    effective.value.text()
                ),
            ),
            Owed::Below => (
                "not less than",
                format!(
                    "write {word} less than {}: a recovery that ends no sooner than the \
                     disruption becomes unacceptable to what depends on it is a plan to fail \
                     (BSI 200-4, ISO 22300, decision 0084)",
                    effective.value.text()
                ),
            ),
        };
        Err(crate::error::Contradiction {
            path: resource.file.to_owned(),
            problem: format!(
                "{} writes {word} {}, {relation} the {needed} {} needs, which depends on it{}",
                resource.subject,
                written.value.text(),
                origin.subject,
                self.through(&effective.through)
            ),
            primary: Anchor {
                file: None,
                location: at(written),
                field: field.to_owned(),
                note: format!("its own need, {relation} what depends on it needs"),
            },
            related: effective
                .basis
                .line()
                .map(|location| Anchor {
                    file: None,
                    location,
                    field: origin_field.to_owned(),
                    note: origin_note,
                })
                .into_iter()
                .collect(),
            remedy,
        }
        .at())
    }

    /// The resources a need passes on its way, as a clause.
    fn through(&self, places: &[usize]) -> String {
        through(self.objectives, places)
    }
}

/// The resources at `places`, as the clause ` through a, b`; nothing where
/// there are none.
fn through(objectives: &Objectives<'_>, places: &[usize]) -> String {
    if places.is_empty() {
        return String::new();
    }
    let names: Vec<&str> = places
        .iter()
        .map(|place| objectives.resources[*place].subject.as_str())
        .collect();
    format!(" through {}", names.join(", "))
}

/// What `validate` prints of `platform`'s needs: for every workload and
/// entry, each objective and protection need, each with the line it
/// follows from, or said to rest on none.
#[must_use]
pub fn said(platform: &Platform<'_>) -> Vec<Said> {
    let objectives = Objectives::of(platform);
    let mut said = Vec::new();
    for (place, resource) in objectives.resources.iter().enumerate() {
        let needs = &objectives.needs[place];
        let mut push = |aspect: &str, (text, from): (String, Option<Location>)| {
            said.push(Said {
                subject: resource.subject.clone(),
                aspect: aspect.to_owned(),
                said: text,
                from,
            });
        };
        let plane = resource.trust == Trust::Plane;
        let none = || {
            if plane {
                return not_yet();
            }
            (
                "none: neither written nor inherited, and nothing is judged against it \
                 (decision 0084)"
                    .to_owned(),
                None,
            )
        };
        let say = Saying {
            objectives: &objectives,
            place,
        };
        push(
            "tolerable_downtime",
            needs
                .tolerable_downtime
                .as_ref()
                .map_or_else(none, |held| say.held(held)),
        );
        push(
            "recovery_time",
            needs.recovery_time.as_ref().map_or_else(
                || {
                    needs
                        .tolerable_downtime
                        .as_ref()
                        .map_or_else(none, |tolerable| say.too_short(tolerable))
                },
                |held| say.held(held),
            ),
        );
        push(
            "recovery_point",
            needs
                .recovery_point
                .as_ref()
                .map_or_else(none, |held| say.held(held)),
        );
        push(
            "availability",
            if plane && needs.tolerable_downtime.is_none() {
                not_yet()
            } else {
                say.availability(needs)
            },
        );
        let nothing_depends = || {
            if plane {
                return not_yet();
            }
            ("none: nothing depends on it".to_owned(), None)
        };
        push(
            "minimum_access",
            needs
                .minimum_access
                .as_ref()
                .map_or_else(nothing_depends, |held| say.held(held)),
        );
        push(
            "minimum_capacity",
            needs
                .minimum_capacity
                .as_ref()
                .map_or_else(nothing_depends, |held| say.held(held)),
        );
        push("confidentiality", say.held(&needs.confidentiality));
        push("integrity", say.held(&needs.integrity));
    }
    said
}

/// What is said of a need of the plane's that nothing states: not that it
/// is none, as the project's workloads carry nothing to the plane's
/// services yet -- a login's Identity, its database cluster, DNS, the
/// network -- which block siteobjectives builds (roadmap M5.23, block B).
fn not_yet() -> (String, Option<Location>) {
    (
        "not derived yet: a project's workloads carry nothing to the plane's services before \
         roadmap M5.23's block B, so what they need of it is unknown, not none"
            .to_owned(),
        None,
    )
}

/// [`DETECTION`] as a duration is written.
fn detection() -> Duration {
    Duration::of_milliseconds(DETECTION)
}

/// What one resource's needs are said as.
struct Saying<'o, 'a> {
    /// Every resource's needs.
    objectives: &'o Objectives<'a>,
    /// The resource's place.
    place: usize,
}

impl Saying<'_, '_> {
    /// `held` as the print says it, and the line it follows from.
    fn held<T: Need>(&self, held: &Held<T>) -> (String, Option<Location>) {
        let value = held.value.text();
        let from = held.basis.line();
        if held.origin == self.place {
            let text = match held.basis {
                Basis::Written(_) => format!("{value}, written"),
                Basis::Derived(_) => format!(
                    "{value}: the tolerable downtime less the {} a lost machine's workloads wait \
                     at most before the cluster replaces them",
                    detection()
                ),
                Basis::Assumed => {
                    format!(
                        "absent, assumed {value}: recovery means its full service (rules.md, D5)"
                    )
                }
                Basis::Baseline if self.objectives.resources[self.place].trust == Trust::Plane => {
                    format!(
                        "absent: {value}, the baseline BSI 200-2's standard protection is built \
                         for; what a project's workloads need of it is not derived yet (roadmap \
                         M5.23, block B)"
                    )
                }
                Basis::Baseline => format!(
                    "absent: {value}, the baseline BSI 200-2's standard protection is built for"
                ),
            };
            return (text, from);
        }
        let origin = &self.objectives.resources[held.origin].subject;
        let clause = match held.basis {
            Basis::Written(_) | Basis::Baseline => String::new(),
            Basis::Derived(_) => format!(
                "; its tolerable downtime less the {} a lost machine's workloads wait at most \
                 before the cluster replaces them",
                detection()
            ),
            Basis::Assumed => "; there absent and assumed (rules.md, D5)".to_owned(),
        };
        (
            format!(
                "{value}, from {origin}, which depends on it{}{clause} (BSI 200-2's maximum \
                 principle)",
                through(self.objectives, &held.through)
            ),
            from,
        )
    }

    /// That no recovery time is derived from `tolerable`, the effective
    /// tolerable downtime, as it is no longer than [`DETECTION`]; and the
    /// line it follows from.
    fn too_short(&self, tolerable: &Held<Duration>) -> (String, Option<Location>) {
        let (inherited, remedy) = if tolerable.origin == self.place {
            (String::new(), "write it".to_owned())
        } else {
            let origin = &self.objectives.resources[tolerable.origin].subject;
            (
                format!(", from {origin},"),
                format!("write one on {origin}"),
            )
        };
        (
            format!(
                "none: the tolerable downtime {}{inherited} is no longer than the {} a lost \
                 machine's workloads wait at most before the cluster replaces them, and leaves \
                 nothing to derive it from; {remedy}",
                tolerable.value,
                detection()
            ),
            tolerable.basis.line(),
        )
    }

    /// The availability need `needs` derive, and the line it follows from.
    fn availability(&self, needs: &Needs) -> (String, Option<Location>) {
        let Some(tolerable) = &needs.tolerable_downtime else {
            return (
                "none: no tolerable downtime to derive it from by the bounds atomos fixes after \
                 BSI 200-2's example"
                    .to_owned(),
                None,
            );
        };
        let need = availability(&tolerable.value);
        let range = match need {
            ProtectionNeed::VeryHigh => "less than one hour",
            ProtectionNeed::High => "from one hour to 24",
            ProtectionNeed::Normal => "more than 24 hours",
        };
        let inherited = if tolerable.origin == self.place {
            String::new()
        } else {
            format!(
                ", inherited from {}",
                self.objectives.resources[tolerable.origin].subject
            )
        };
        (
            format!(
                "{}: a tolerable downtime of {}{inherited}, {range} (atomos's bounds, after \
                 BSI 200-2 §8.2.1's example)",
                need.word(),
                tolerable.value
            ),
            tolerable.basis.line(),
        )
    }
}

/// What `validate` prints of `project`'s sites' working hours: each
/// site's `hours`, or that they are assumed to be the whole week.
#[must_use]
pub fn hours(project: &Project) -> Vec<Said> {
    project
        .sites
        .iter()
        .map(|site| {
            let (said, from) = match &site.hours {
                Some(hours) => (
                    format!(
                        "{}: {} of the {}h of a week",
                        hours.value,
                        Duration::of_milliseconds(
                            NonZeroU64::from(hours.value.minutes()).saturating_mul(MINUTE)
                        ),
                        WEEK / 60
                    ),
                    Some(at(hours)),
                ),
                None => (
                    "absent, assumed always: every hour of the week is one its people may work \
                     in, which counts every outage whole (rules.md, D5)"
                        .to_owned(),
                    None,
                ),
            };
            Said {
                subject: format!("site {}", site.name.value),
                aspect: "hours".to_owned(),
                said,
                from,
            }
        })
        .collect()
}
