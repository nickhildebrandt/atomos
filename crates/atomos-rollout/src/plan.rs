// SPDX-License-Identifier: Apache-2.0

//! The wave plan (Q-385, M9.20, M9.64; decision 0359): one pure function
//! from the version, the fleet and the profile to the waves, each with its
//! machines and its observation window -- the same inputs always giving the
//! same plan, byte for byte in its text ([`WavePlan::text`]).
//!
//! The waves, in order:
//!
//! 1. **The canary**: machines online and in use that hold every pair of
//!    image and hardware model the plan reaches and every role
//!    (fleet-management-complete §4.2.3) -- the pairs and roles only
//!    machines of clusters stand for covered first, by an exact search
//!    within each cluster's limit, the rest by a greedy cover, which keeps
//!    the set small.
//! 2. **The sites, in the project's order**: each site's other machines,
//!    in as many waves as its clusters need, so that no wave takes more of
//!    a cluster than leaves its majority running -- of a pair, its other
//!    member.
//! 3. **The Management Plane's machines**, last, one to a wave, in the
//!    order of their sites (M9.60): each its own canary, as no wave holds
//!    another of them.
//!
//! A machine that runs the version already is the plan's too, and taken by
//! no wave. A machine is **left for a later plan**, named with why, where
//! it runs a newer version, which no plan takes back (Q-383); where it is
//! absent; where no canary covers its pair or one of its roles -- no
//! machine in use stands for it, as the canary is "never an offline
//! client" (Q-385), or none can within its cluster's limit; and where its
//! cluster cannot spare one of its machines online. The version reaches
//! none of them by this plan, and every machine it reaches but the plane's
//! is covered by the canary.

use std::collections::{BTreeMap, BTreeSet};

use crate::fleet::{Change, Fleet, Member, Model, Presence, Version};
use crate::profile::{ARRIVAL, Profile};

/// What a wave is.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stage {
    /// The first: a machine in use for every pair of image and model, and
    /// every role.
    Canary,
    /// A site's machines, by its name.
    Site(String),
    /// One machine of the Management Plane.
    Plane,
}

/// A wave: the machines it pushes the version to together, and how long
/// they are observed once they arrived before the next wave is pushed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wave {
    /// What it is.
    pub stage: Stage,
    /// Its observation window, in seconds.
    pub window: u64,
    /// Its machines, by name.
    pub machines: Vec<Member>,
}

/// Why a machine is left for a later plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Left {
    /// It runs a newer version than the plan's: no plan takes a machine
    /// back (Q-383).
    Newer,
    /// It is absent.
    Absent,
    /// No canary covers its pair of image and model, or one of its roles:
    /// no machine in use stands for it, or none can within the limits of
    /// their clusters.
    Uncovered,
    /// Its cluster has too few machines online to spare one while its
    /// majority keeps running.
    Quorum,
}

impl Left {
    /// Every reason, in the order a plan's text names them.
    pub const ALL: [Self; 4] = [Self::Newer, Self::Absent, Self::Uncovered, Self::Quorum];

    /// Its spelling in a plan's text.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Newer => "newer",
            Self::Absent => "absent",
            Self::Uncovered => "uncovered",
            Self::Quorum => "quorum",
        }
    }
}

/// A machine left for a later plan, and why.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LeftOut {
    /// Why.
    pub why: Left,
    /// The machine.
    pub member: Member,
}

/// A plan: the version, how it is carried out, and every machine it names.
/// Made by [`plan`], or read from its text by [`crate::text::read`], which
/// holds it to its grammar: what it plans is what was signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WavePlan {
    /// The version.
    pub(crate) version: String,
    /// What it changes.
    pub(crate) change: Change,
    /// The profile it was planned by.
    pub(crate) profile: Profile,
    /// How long a machine is given to arrive after its wave was pushed.
    pub(crate) arrival: u64,
    /// The waves, in order.
    pub(crate) waves: Vec<Wave>,
    /// The machines that run the version already.
    pub(crate) already: Vec<Member>,
    /// The machines left for a later plan, in the order of their reasons.
    pub(crate) left: Vec<LeftOut>,
}

impl WavePlan {
    /// The version it carries out.
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// What the version changes.
    #[must_use]
    pub fn change(&self) -> Change {
        self.change
    }

    /// The profile it was planned by.
    #[must_use]
    pub fn profile(&self) -> Profile {
        self.profile
    }

    /// How long a machine is given to arrive after its wave was pushed, in
    /// seconds.
    #[must_use]
    pub fn arrival(&self) -> u64 {
        self.arrival
    }

    /// The waves, in order.
    #[must_use]
    pub fn waves(&self) -> &[Wave] {
        &self.waves
    }

    /// The machines that run the version already.
    #[must_use]
    pub fn already(&self) -> &[Member] {
        &self.already
    }

    /// The machines left for a later plan, each with why.
    #[must_use]
    pub fn left(&self) -> &[LeftOut] {
        &self.left
    }

    /// The machine named `machine`, and the wave that pushes to it, if one
    /// does.
    #[must_use]
    pub fn member(&self, machine: &str) -> Option<(&Member, Option<usize>)> {
        self.waves
            .iter()
            .enumerate()
            .find_map(|(index, wave)| {
                wave.machines
                    .iter()
                    .find(|member| member.machine == machine)
                    .map(|member| (member, Some(index)))
            })
            .or_else(|| {
                self.already
                    .iter()
                    .chain(self.left.iter().map(|left| &left.member))
                    .find(|member| member.machine == machine)
                    .map(|member| (member, None))
            })
    }

    /// The plan's SHA-256, of its text: what a signature over it, and the
    /// version's manifest, name it by.
    #[must_use]
    pub fn digest(&self) -> [u8; atomos_cryptography::digest::SHA256] {
        atomos_cryptography::digest::content(self.text().as_bytes())
    }
}

atomos_error::error! {
    /// Why no plan is made.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The version's name is not a build's moment.
        #[error("{0:?} is no version: a version is its build's moment, `20261225t0600z`")]
        Version(String),
        /// A name that is not one a project gives.
        #[error("{0:?} is no name a project gives: lowercase letters, digits and dashes")]
        Name(String),
        /// A model's vendor or product that cannot be written on a line.
        #[error("{0:?} is no model's name: text on one line, not empty, without space at its ends")]
        Model(String),
        /// A machine named twice.
        #[error("{0} is named twice")]
        Twice(String),
        /// A machine at a site the project does not name.
        #[error("{machine} is at {site}, which is none of the project's sites")]
        Site {
            /// The machine.
            machine: String,
            /// Its site.
            site: String,
        },
        /// A machine that runs a version that is no build's moment.
        #[error("{machine} runs {runs:?}, which is no version")]
        Runs {
            /// The machine.
            machine: String,
            /// What it says it runs.
            runs: String,
        },
        /// Nothing to push: every machine runs the version, or is left for a
        /// later plan.
        #[error(
            "no plan is made, as no wave would push {0}: every machine runs it, or is left for a \
             later plan -- on a newer one, absent, its pair or role covered by no canary, or its \
             cluster unable to spare one"
        )]
        Nothing(String),
    }
}

/// How many machines of each cluster one wave may take.
struct Clusters {
    /// For each cluster, the most one wave takes.
    most: BTreeMap<String, usize>,
}

impl Clusters {
    /// The clusters of `fleet`, each limited so that its majority keeps
    /// running -- of a pair or a single member, all but one -- counting
    /// only its machines online.
    fn of(fleet: &Fleet) -> Self {
        let mut sizes: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
        for member in &fleet.members {
            if let Some(cluster) = &member.cluster {
                let (size, present) = sizes.entry(cluster).or_default();
                *size += 1;
                if member.presence != Presence::Absent {
                    *present += 1;
                }
            }
        }
        let most = sizes
            .into_iter()
            .map(|(cluster, (size, present))| {
                let quorum = if size <= 2 { size - 1 } else { size / 2 + 1 };
                (cluster.to_owned(), present.saturating_sub(quorum))
            })
            .collect();
        Self { most }
    }

    /// The most one wave takes of `member`'s cluster, if it has one.
    fn most(&self, member: &Member) -> Option<usize> {
        member
            .cluster
            .as_ref()
            .map(|cluster| self.most.get(cluster).copied().unwrap_or(0))
    }

    /// Whether `member` may join a wave that holds `taken` of each cluster.
    fn admits(&self, member: &Member, taken: &BTreeMap<String, usize>) -> bool {
        self.most(member).is_none_or(|most| {
            let cluster = member.cluster.as_deref().unwrap_or_default();
            taken.get(cluster).copied().unwrap_or(0) < most
        })
    }
}

/// `member` counted into `taken`, or taken out of it.
fn count(member: &Member, taken: &mut BTreeMap<String, usize>, by: isize) {
    if let Some(cluster) = &member.cluster {
        let entry = taken.entry(cluster.clone()).or_default();
        *entry = entry.saturating_add_signed(by);
    }
}

/// What a canary covers: a pair of image and model, or a role.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Covered {
    /// A pair of image and model.
    Pair(String, Model),
    /// A role.
    Role(String),
}

/// What `member` covers.
fn covers(member: &Member) -> BTreeSet<Covered> {
    let mut covered: BTreeSet<Covered> = member
        .roles
        .iter()
        .map(|role| Covered::Role(role.clone()))
        .collect();
    covered.insert(Covered::Pair(member.image.clone(), member.model.clone()));
    covered
}

/// Whether `name` is one a project gives, as the updater reads one.
fn named(name: &str) -> Result<(), Error> {
    if atomos_dns::name::is_name(name, atomos_dns::name::LONGEST_LABEL) {
        Ok(())
    } else {
        Err(Error::Name(name.to_owned()))
    }
}

/// Whether `text` can be a model's vendor or product in a plan's text: on
/// one line, not empty, without space at its ends.
#[must_use]
pub(crate) fn model_text(text: &str) -> bool {
    !text.is_empty() && text.trim() == text && !text.chars().any(char::is_control)
}

/// That every name, version and model of the inputs is one a plan's text
/// can hold and read back, every machine named once and at a site of the
/// project.
fn checked(version: &Version, fleet: &Fleet) -> Result<(), Error> {
    if !atomos_update_interface::is_version(&version.name) {
        return Err(Error::Version(version.name.clone()));
    }
    let mut sites = BTreeSet::new();
    for site in &fleet.sites {
        named(site)?;
        if !sites.insert(site.as_str()) {
            return Err(Error::Twice(site.clone()));
        }
    }
    let mut machines = BTreeSet::new();
    for member in &fleet.members {
        named(&member.machine)?;
        if !machines.insert(member.machine.as_str()) {
            return Err(Error::Twice(member.machine.clone()));
        }
        if !atomos_update_interface::is_version(&member.runs) {
            return Err(Error::Runs {
                machine: member.machine.clone(),
                runs: member.runs.clone(),
            });
        }
        named(&member.image)?;
        if !sites.contains(member.site.as_str()) {
            return Err(Error::Site {
                machine: member.machine.clone(),
                site: member.site.clone(),
            });
        }
        member.cluster.as_deref().map_or(Ok(()), named)?;
        member.roles.iter().try_for_each(|role| named(role))?;
        for text in [&member.model.vendor, &member.model.product] {
            if !model_text(text) {
                return Err(Error::Model(text.clone()));
            }
        }
    }
    Ok(())
}

/// Whether `candidates` -- each in use, in order of names -- hold a set,
/// within each cluster's limit, that covers every one of `uncovered`: found
/// by trying, for the pair or role the fewest candidates stand for, each of
/// them in turn, the one covering most first. What it chose is in `chosen`
/// and counted in `taken`.
fn exact(
    uncovered: &BTreeSet<Covered>,
    candidates: &[&Member],
    clusters: &Clusters,
    chosen: &mut Vec<Member>,
    taken: &mut BTreeMap<String, usize>,
) -> bool {
    let standing = |covered: &Covered| -> Vec<&Member> {
        candidates
            .iter()
            .copied()
            .filter(|member| !chosen.contains(member) && clusters.admits(member, taken))
            .filter(|member| covers(member).contains(covered))
            .collect()
    };
    let Some(hardest) = uncovered
        .iter()
        .min_by_key(|covered| standing(covered).len())
    else {
        return true;
    };
    let mut tried = standing(hardest);
    tried.sort_by_key(|member| {
        (
            std::cmp::Reverse(covers(member).intersection(uncovered).count()),
            member.machine.clone(),
        )
    });
    for member in tried {
        let rest: BTreeSet<Covered> = uncovered.difference(&covers(member)).cloned().collect();
        count(member, taken, 1);
        chosen.push(member.clone());
        if exact(&rest, candidates, clusters, chosen, taken) {
            return true;
        }
        chosen.pop();
        count(member, taken, -1);
    }
    false
}

/// The canary of `ordinary`, whose every pair and role a machine in use
/// stands for: first an exact search covers what only machines of
/// clusters stand for, within each cluster's limit; then a greedy cover
/// the rest, one machine at a time, each the one covering most of what is
/// still uncovered -- of equals, one outside a cluster first, then the first
/// by name. Where no canary covers all that only machines of clusters
/// stand for, what none covers alongside the rest, taken in order.
fn canary(ordinary: &[Member], clusters: &Clusters) -> Result<Vec<Member>, BTreeSet<Covered>> {
    let candidates: Vec<&Member> = ordinary
        .iter()
        .filter(|member| member.presence == Presence::InUse)
        .collect();
    let mut uncovered: BTreeSet<Covered> = ordinary.iter().flat_map(covers).collect();
    let free: BTreeSet<Covered> = candidates
        .iter()
        .filter(|member| member.cluster.is_none())
        .flat_map(|member| covers(member))
        .collect();
    let bound: BTreeSet<Covered> = uncovered.difference(&free).cloned().collect();
    let mut chosen = Vec::new();
    let mut taken = BTreeMap::new();
    if !exact(&bound, &candidates, clusters, &mut chosen, &mut taken) {
        // Not empty: were each coverable beside those before it, all were.
        let mut coverable = BTreeSet::new();
        let mut crowded = BTreeSet::new();
        for covered in bound {
            let mut tried = coverable.clone();
            tried.insert(covered.clone());
            if exact(
                &tried,
                &candidates,
                clusters,
                &mut Vec::new(),
                &mut BTreeMap::new(),
            ) {
                coverable = tried;
            } else {
                crowded.insert(covered);
            }
        }
        return Err(crowded);
    }
    for member in &chosen {
        for covered in covers(member) {
            uncovered.remove(&covered);
        }
    }
    // What is left a machine outside every cluster stands for, so that a
    // machine admitted always covers something while anything is left.
    while let Some(member) = candidates
        .iter()
        .filter(|member| !chosen.contains(member) && clusters.admits(member, &taken))
        .map(|member| {
            let gain = covers(member).intersection(&uncovered).count();
            (
                gain,
                member.cluster.is_none(),
                std::cmp::Reverse(&member.machine),
                *member,
            )
        })
        .filter(|(gain, ..)| *gain > 0)
        .max_by(|one, other| (one.0, one.1, &one.2).cmp(&(other.0, other.1, &other.2)))
        .map(|(.., member)| member.clone())
    {
        for covered in covers(&member) {
            uncovered.remove(&covered);
        }
        count(&member, &mut taken, 1);
        chosen.push(member);
    }
    chosen.sort();
    Ok(chosen)
}

/// `members` -- of one site, in order of names -- in as few waves as each
/// cluster's limit allows: each wave takes every machine its clusters
/// admit, in order, and the next wave the rest.
fn spread(members: Vec<Member>, clusters: &Clusters) -> Vec<Vec<Member>> {
    let mut waves = Vec::new();
    let mut rest = members;
    while !rest.is_empty() {
        let mut taken = BTreeMap::new();
        let mut wave = Vec::new();
        let mut later = Vec::new();
        for member in rest {
            if clusters.admits(&member, &taken) {
                count(&member, &mut taken, 1);
                wave.push(member);
            } else {
                later.push(member);
            }
        }
        waves.push(wave);
        rest = later;
    }
    waves
}

/// `ordinary`'s machines whose pair or a role no machine in use stands for,
/// taken out of it: as none of them is in use, every pair and role of what
/// is left still has a machine in use.
fn uncovered(ordinary: &mut Vec<Member>) -> Vec<Member> {
    let standing: BTreeSet<Covered> = ordinary
        .iter()
        .filter(|member| member.presence == Presence::InUse)
        .flat_map(covers)
        .collect();
    let (covered, uncovered): (Vec<Member>, Vec<Member>) = std::mem::take(ordinary)
        .into_iter()
        .partition(|member| covers(member).is_subset(&standing));
    *ordinary = covered;
    uncovered
}

/// The machines a plan of `version` reaches, apart: those that run it
/// already, the plane's, the rest -- each but the plane's covered by the
/// canary returned -- and those left for a later plan, with why, in order.
struct Sorted {
    /// The machines that run the version already.
    already: Vec<Member>,
    /// The Management Plane's machines the plan reaches.
    plane: Vec<Member>,
    /// The other machines the plan reaches.
    ordinary: Vec<Member>,
    /// The canary, of `ordinary`.
    canary: Vec<Member>,
    /// The machines left for a later plan.
    left: Vec<LeftOut>,
}

/// `fleet`'s machines, sorted for a plan of `version`.
fn sorted(version: &Version, fleet: &Fleet, clusters: &Clusters) -> Sorted {
    let mut members = fleet.members.clone();
    members.sort();
    let (already, members): (Vec<Member>, Vec<Member>) = members
        .into_iter()
        .partition(|member| member.runs == version.name);
    let mut left = Vec::new();
    let mut leave = |why: Left, members: Vec<Member>| {
        left.extend(members.into_iter().map(|member| LeftOut { why, member }));
    };
    // A version is written so that it sorts as it reads (Q-325).
    let (newer, members): (Vec<Member>, Vec<Member>) = members
        .into_iter()
        .partition(|member| member.runs > version.name);
    leave(Left::Newer, newer);
    let (absent, reached): (Vec<Member>, Vec<Member>) = members
        .into_iter()
        .partition(|member| member.presence == Presence::Absent);
    leave(Left::Absent, absent);
    let (quorum, reached): (Vec<Member>, Vec<Member>) = reached
        .into_iter()
        .partition(|member| clusters.most(member) == Some(0));
    leave(Left::Quorum, quorum);
    let (plane, mut ordinary): (Vec<Member>, Vec<Member>) =
        reached.into_iter().partition(|member| member.plane);
    // Left uncovered until a canary covers all that is left: each round
    // leaves at least one machine, of what none covers.
    let canary = loop {
        leave(Left::Uncovered, uncovered(&mut ordinary));
        match canary(&ordinary, clusters) {
            Ok(canary) => break canary,
            Err(crowded) => {
                let (out, kept): (Vec<Member>, Vec<Member>) = ordinary
                    .into_iter()
                    .partition(|member| !covers(member).is_disjoint(&crowded));
                leave(Left::Uncovered, out);
                ordinary = kept;
            }
        }
    };
    left.sort();
    Sorted {
        already,
        plane,
        ordinary,
        canary,
        left,
    }
}

/// The plan that carries `version` out to `fleet` by `profile`.
///
/// # Errors
///
/// [`Error`]: a name, a version or a model a plan cannot hold, a machine
/// named twice or at a site the project does not name, or no wave to push.
pub fn plan(version: &Version, fleet: &Fleet, profile: Profile) -> Result<WavePlan, Error> {
    checked(version, fleet)?;
    let clusters = Clusters::of(fleet);
    let Sorted {
        already,
        mut plane,
        ordinary,
        canary,
        left,
    } = sorted(version, fleet, &clusters);
    let mut stages: Vec<(Stage, Vec<Member>)> = Vec::new();
    if !canary.is_empty() {
        stages.push((Stage::Canary, canary.clone()));
    }
    let mut rest: Vec<Member> = ordinary
        .into_iter()
        .filter(|member| !canary.contains(member))
        .collect();
    let site_order = |member: &Member| fleet.sites.iter().position(|site| *site == member.site);
    plane.sort_by_key(|member| (site_order(member), member.machine.clone()));
    for site in &fleet.sites {
        let (here, elsewhere): (Vec<Member>, Vec<Member>) =
            rest.into_iter().partition(|member| &member.site == site);
        rest = elsewhere;
        for machines in spread(here, &clusters) {
            stages.push((Stage::Site(site.clone()), machines));
        }
    }
    for member in plane {
        stages.push((Stage::Plane, vec![member]));
    }
    if stages.is_empty() {
        return Err(Error::Nothing(version.name.clone()));
    }
    let waves = stages
        .into_iter()
        .map(|(stage, machines)| {
            let firmware = machines
                .iter()
                .any(|member| version.firmware.contains(&member.model));
            Wave {
                stage,
                window: profile.window(version.change, firmware),
                machines,
            }
        })
        .collect();
    Ok(WavePlan {
        version: version.name.clone(),
        change: version.change,
        profile,
        arrival: ARRIVAL,
        waves,
        already,
        left,
    })
}
