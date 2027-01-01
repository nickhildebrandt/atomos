// SPDX-License-Identifier: Apache-2.0

//! The judgement over claimants (decision 0276 points 2, 3, 6 and 9;
//! roadmap M3.167): one function, independent of the order its claims are
//! handed in, that finds where two holders' claims meet and says what
//! follows -- a contradiction, a displacement, an unknown or a dormant
//! conflict -- once for each root cause, in both directions: what a
//! person adds against what atomos holds, and what atomos holds against
//! what a person adds (CD-F8).
//!
//! Its input is a claim as one holder makes it ([`Claimed`]): the claim of
//! decision 0275's vocabulary ([`Claim`]), whose holder it is, whether the
//! holder is atomos or the person ([`Party`]), how live it is
//! ([`Liveness`]), the value it sets where two equal values share, its
//! place in a written precedence, and whether it is derived or only
//! bounded ([`Evidence`]). The holder is the caller's type: a module
//! instance's [`crate::Provenance`] for a machine's declarations
//! ([`claims_of`]), a field of a file for the configuration's own reader.
//!
//! **Where two claims meet** (point 2, each namespace's written rule):
//!
//! | Claims | Meet when |
//! |---|---|
//! | two exclusive claims | one includes the other ([`Object::includes`]: containment of a subtree, a file's keys, a parameter's glob), or two sockets overlap by the kernel's rule ([`crate::SocketKey::overlaps`]) -- but never where the namespace accumulates: a group's memberships, a kernel module's options |
//! | two contributions | to one aggregate whose owner composes one value an object -- the accounts, the kernel's command line, the credentials -- at one object; every other aggregate composes what it is given |
//! | an exclusive claim and a contribution | never: a contribution gives its object to the aggregate's owner, whose own claim on the aggregate is what an exclusive claim meets |
//!
//! **What follows where two holders' claims meet**, the first row that
//! applies (points 3, 6 and 9):
//!
//! | Case | Outcome |
//! |---|---|
//! | both set one value | shared: nothing |
//! | both dormant | nothing |
//! | one dormant | a dormant conflict, a note (CD-F2) |
//! | one only bounded, on an object of the locked core | a contradiction: no unknown there is acknowledged |
//! | one only bounded | unknown, held until acknowledged |
//! | a written precedence orders them | the lower is displaced -- unless it is atomos's on an object of the locked core, which is then a contradiction |
//! | the person's claim takes atomos's object over | atomos's is displaced, unless the object is of the locked core |
//! | otherwise | a contradiction: the start order would pick which works |
//!
//! A precedence orders two claims where one takes effect at every boot
//! over what the tree holds ([`Liveness::AtBoot`] over
//! [`Liveness::Present`]: a mount over the files beneath it), or where both
//! take effect at one stage and they are two subtrees applied at every
//! boot, one below the other -- the deeper mount is mounted over the one
//! it lies in --, or either one is a kernel parameter's explicit key and
//! the other a glob including it -- the explicit key wins, as
//! `sysctl.d(5)` says -- or each carries a rank of one written order
//! (`sysctl.d(5)`'s file names); claims of running or activatable programs
//! have none, since the start order is no written one.
//!
//! Where both holders are atomos's own, a finding is atomos's defect, not
//! the person's to resolve: it offers no way out
//! ([`Finding::is_atomos_s_defect`]); atomos's build is to have none.
//!
//! The findings are grouped by root cause: one [`Finding`] for each
//! outcome between two holders, listing every pair of objects at which
//! they meet and the ways out decision 0276 point 8 offers. No finding is
//! an error of this crate's own: the caller says each in 0154's kinds.

use std::collections::{BTreeMap, BTreeSet};

use atomos_objects::{Aggregate, Aspect, Core, Lock, NormalPath, Object, SysctlKey};

use crate::declaration::{Catalogue, Provenance, Resource};
use crate::footprint::Claim;
use crate::node::ResourceKind;

/// Whose a claim is (decision 0276's two directions).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Party {
    /// What the person adds: their declarations, files, services and
    /// mounts.
    Person,
    /// What atomos does of its own accord.
    Atomos,
}

impl Party {
    /// Its word, as a record and a finding write it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Person => "person",
            Self::Atomos => "atomos",
        }
    }
}

/// How live a claim is (decision 0276 point 3), from the least to the
/// most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Liveness {
    /// Nothing runs or activates what claims it.
    Dormant,
    /// It is in the tree as built.
    Present,
    /// It is applied at every boot: a kernel parameter, a tmpfiles rule, a
    /// kernel module's presence, a mount.
    AtBoot,
    /// A request can start what claims it: a bus activation, a socket.
    Activatable,
    /// A module, a service or a workload runs what claims it.
    Running,
}

impl Liveness {
    /// Its word, as a record writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Dormant => "dormant",
            Self::Present => "present",
            Self::AtBoot => "at-boot",
            Self::Activatable => "activatable",
            Self::Running => "running",
        }
    }

    /// Its stage of a written precedence: what is applied at every boot
    /// takes effect over what the tree holds; a program's start has no
    /// written order.
    const fn stage(self) -> Option<u8> {
        match self {
            Self::Present => Some(0),
            Self::AtBoot => Some(1),
            Self::Dormant | Self::Activatable | Self::Running => None,
        }
    }
}

/// How a claim is known (decision 0276 points 4 and 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Evidence {
    /// Derived: from a declaration, a reader of the program's
    /// configuration, or a measured default.
    Derived,
    /// Only bounded: what the holder may take -- the rights its unit
    /// grants, the tree an opaque command may write -- where what it does
    /// take cannot be derived.
    Bounded,
}

/// A claim as one holder makes it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Claimed<H> {
    /// Who makes it: the root cause a finding names.
    pub holder: H,
    /// Whose it is.
    pub party: Party,
    /// The claim.
    pub claim: Claim,
    /// How live it is.
    pub liveness: Liveness,
    /// The value it sets, where two equal values share the object; none
    /// where the value is not known or the object has none (a socket, a
    /// control), so that no two such claims share.
    pub value: Option<String>,
    /// Its rank in its stage's written order -- `sysctl.d(5)`'s file name
    /// -- where it has one; a higher rank takes effect over a lower.
    pub rank: Option<String>,
    /// Whether the person's claim takes the object over from atomos by an
    /// acknowledged displacement (decision 0276 point 8; Q-099's
    /// `replaces_atomos`). Atomos's claims never take one over.
    pub takes_over: bool,
    /// How it is known.
    pub evidence: Evidence,
}

impl<H> Claimed<H> {
    /// The claim `holder` of `party` makes, live as `liveness`, derived,
    /// with no value, no rank, taking nothing over.
    pub const fn new(holder: H, party: Party, claim: Claim, liveness: Liveness) -> Self {
        Self {
            holder,
            party,
            claim,
            liveness,
            value: None,
            rank: None,
            takes_over: false,
            evidence: Evidence::Derived,
        }
    }

    /// The same claim, setting `value`.
    #[must_use]
    pub fn valued(self, value: impl Into<String>) -> Self {
        Self {
            value: Some(value.into()),
            ..self
        }
    }

    /// The same claim, ranked `rank` in its stage's written order.
    #[must_use]
    pub fn ranked(self, rank: impl Into<String>) -> Self {
        Self {
            rank: Some(rank.into()),
            ..self
        }
    }

    /// The same claim, taking atomos's object over where it is the
    /// person's.
    #[must_use]
    pub fn taking_over(self) -> Self {
        Self {
            takes_over: true,
            ..self
        }
    }

    /// The same claim, known only by its bound.
    #[must_use]
    pub fn bounded(self) -> Self {
        Self {
            evidence: Evidence::Bounded,
            ..self
        }
    }
}

/// What follows where two holders' claims meet (decision 0276 point 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Outcome {
    /// Both claims live and exclusive, no written order between them: one
    /// of the two cannot work, and the start order picks which. An error.
    Contradiction,
    /// One claim takes effect over the other by a written precedence, or
    /// atomos's component stands down for the person's: the subject's
    /// claim is displaced. Held until acknowledged.
    Displacement,
    /// What one holder takes is bounded, not derived. Held until
    /// acknowledged, never passed as safe.
    Unknown,
    /// One holder's claim would take what the other's holds, but nothing
    /// runs or activates it. A note.
    DormantConflict,
}

impl Outcome {
    /// Its word, as a record writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Contradiction => "contradiction",
            Self::Displacement => "displacement",
            Self::Unknown => "unknown",
            Self::DormantConflict => "dormant-conflict",
        }
    }
}

/// A way out of a finding (decision 0276 point 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Resolution {
    /// Give the addition up.
    GiveUp,
    /// Configure or bind it so that it claims nothing the other holds.
    Rebind,
    /// Let atomos's component stand down, or take its object over, by an
    /// acknowledged displacement: never on the locked core.
    StandDown,
    /// Share the object by setting the value the other sets.
    Share,
    /// Acknowledge what is held: a displacement of atomos's component, or
    /// an unknown.
    Acknowledge,
}

impl Resolution {
    /// Its word, as a record writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::GiveUp => "give-up",
            Self::Rebind => "rebind",
            Self::StandDown => "stand-down",
            Self::Share => "share",
            Self::Acknowledge => "acknowledge",
        }
    }
}

/// One root cause: an outcome between two holders, with every pair of
/// objects at which their claims meet.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Finding<H> {
    /// The outcome.
    pub outcome: Outcome,
    /// The holder the outcome befalls: the displaced one of a
    /// displacement, the bounded one of an unknown, the dormant one of a
    /// dormant conflict; of a contradiction, the person's where one holder
    /// is the person's, and otherwise the lesser.
    pub subject: H,
    /// Whose party the subject is.
    pub subject_party: Party,
    /// The other holder.
    pub other: H,
    /// Whose party the other is.
    pub other_party: Party,
    /// Each pair of objects at which they meet: the subject's, then the
    /// other's.
    pub objects: BTreeSet<(Object, Object)>,
    /// Whether one of those objects is of the locked core.
    pub locked: bool,
    /// The ways out: none of a dormant conflict, and none where both
    /// holders are atomos's own ([`Finding::is_atomos_s_defect`]).
    pub resolutions: BTreeSet<Resolution>,
}

impl<H> Finding<H> {
    /// Whether both holders are atomos's own: a defect of atomos, which no
    /// addition of the person's caused and none of theirs can resolve, so
    /// that it offers the person no way out (the coordinator's ruling on
    /// the review of block conflictalgebra, finding 7).
    #[must_use]
    pub fn is_atomos_s_defect(&self) -> bool {
        self.subject_party == Party::Atomos && self.other_party == Party::Atomos
    }
}

/// Every finding among `claims`, the locked core `core` marking what no
/// declaration displaces: one for each outcome between two holders, in
/// their order, whatever the order of `claims`.
#[must_use]
pub fn judge<H: Ord + Clone>(claims: &[Claimed<H>], core: &Core) -> Vec<Finding<H>> {
    let mut grouped: BTreeMap<Key<H>, Group> = BTreeMap::new();
    for (first, second) in candidates(claims) {
        if !meet(&first.claim, &second.claim) {
            continue;
        }
        let locked = [first, second]
            .iter()
            .any(|claimed| core.lock(claimed.claim.object()) == Lock::Locked);
        let Some((outcome, subject_first)) = verdict(first, second, locked) else {
            continue;
        };
        let (subject, other) = if subject_first {
            (first, second)
        } else {
            (second, first)
        };
        let group = grouped
            .entry(Key {
                outcome,
                subject: (subject.holder.clone(), subject.party),
                other: (other.holder.clone(), other.party),
            })
            .or_default();
        group.locked |= locked;
        group.shareable &= shareable(subject.claim.object()) && shareable(other.claim.object());
        group
            .objects
            .insert((subject.claim.object().clone(), other.claim.object().clone()));
    }
    grouped
        .into_iter()
        .map(|(key, group)| {
            let resolutions = resolutions(&key, &group);
            Finding {
                outcome: key.outcome,
                subject: key.subject.0,
                subject_party: key.subject.1,
                other: key.other.0,
                other_party: key.other.1,
                objects: group.objects,
                locked: group.locked,
                resolutions,
            }
        })
        .collect()
}

/// The claims of a machine's declarations ([`Catalogue`]), each held by
/// its provenance, its party what `party` says of that provenance, its
/// value what it sets -- a kernel parameter's value, of every other kind
/// the declaration's canonical text, so that two equal declarations, or a
/// glob and a key set alike, share their objects -- and its liveness its
/// kind's: applied at every boot for
/// a kernel parameter, a kernel module's presence, a tmpfiles rule and the
/// kernel's command line, present in the tree for every other kind.
#[must_use]
pub fn claims_of(
    catalogue: &Catalogue,
    party: impl Fn(&Provenance) -> Party,
) -> Vec<Claimed<Provenance>> {
    catalogue
        .declared()
        .iter()
        .flat_map(|declared| {
            let liveness = match declared.resource.kind() {
                ResourceKind::Sysctl
                | ResourceKind::KernelModule
                | ResourceKind::Tmpfiles
                | ResourceKind::Cmdline => Liveness::AtBoot,
                _ => Liveness::Present,
            };
            let text = match &declared.resource {
                Resource::Sysctl(sysctl) => sysctl.value.text().to_owned(),
                resource => resource.canonical(),
            };
            let of = party(&declared.provenance);
            declared
                .resource
                .footprint()
                .claims
                .into_iter()
                .map(move |claim| {
                    Claimed::new(declared.provenance.clone(), of, claim, liveness)
                        .valued(text.clone())
                })
        })
        .collect()
}

/// The root cause a finding is one of.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Key<H> {
    outcome: Outcome,
    subject: (H, Party),
    other: (H, Party),
}

/// What a root cause gathers.
#[derive(Debug)]
struct Group {
    objects: BTreeSet<(Object, Object)>,
    locked: bool,
    shareable: bool,
}

impl Default for Group {
    fn default() -> Self {
        Self {
            objects: BTreeSet::new(),
            locked: false,
            shareable: true,
        }
    }
}

/// Whether a namespace's claims of one object accumulate rather than
/// exclude: a group's members, a kernel module's options (decision 0276
/// point 2; the primitivesplan review's finding D4).
const fn accumulates(object: &Object) -> bool {
    matches!(
        object,
        Object::Member { .. }
            | Object::KernelModule {
                aspect: Aspect::Options,
                ..
            }
    )
}

/// Whether an aggregate's owner composes one value an object, so that two
/// different contributions at one object contradict: an account given two
/// identifiers, a parameter of the command line two values.
const fn one_value(aggregate: &Aggregate) -> bool {
    matches!(
        aggregate,
        Aggregate::Accounts | Aggregate::Cmdline | Aggregate::Credentials
    )
}

/// Whether two objects are claimed together: one includes the other, or
/// two sockets cannot both be bound.
fn intersect(object: &Object, other: &Object) -> bool {
    match (object, other) {
        (Object::Listen(socket), Object::Listen(another)) => socket.overlaps(another),
        _ => object.includes(other) || other.includes(object),
    }
}

/// Whether two claims meet under their namespaces' rules (the module's
/// first table).
fn meet(claim: &Claim, other: &Claim) -> bool {
    match (claim, other) {
        (Claim::Exclusive(object), Claim::Exclusive(another)) => {
            !accumulates(object) && !accumulates(another) && intersect(object, another)
        }
        (
            Claim::Contributes { to, at },
            Claim::Contributes {
                to: other_to,
                at: other_at,
            },
        ) => to == other_to && one_value(to) && !accumulates(at) && intersect(at, other_at),
        _ => false,
    }
}

/// Whether an object's namespace has values two holders can share.
const fn shareable(object: &Object) -> bool {
    !matches!(
        object,
        Object::Listen(_) | Object::Dbus(_) | Object::Control(_) | Object::Aggregate(_)
    )
}

/// Which of two claims takes effect over the other by a written
/// precedence: `Some(true)` the first, `Some(false)` the second, none
/// where no written order holds between them. Of a kernel parameter's
/// explicit key and a glob that includes it, the explicit key, whatever
/// the files' order (`sysctl.d(5)`; systemd-sysctl skips a glob's key
/// that is set explicitly); of two globs, the files' order. Of two
/// subtrees applied at every boot -- two mounts -- one below the other, the
/// deeper, which is mounted after the one it lies in and over it (systemd
/// orders mounts by their paths, systemd.mount(5)), each where it is -- a
/// link of the root the directory it leads to.
fn precedence<H>(first: &Claimed<H>, second: &Claimed<H>) -> Option<bool> {
    let (stage, other_stage) = (first.liveness.stage()?, second.liveness.stage()?);
    if stage != other_stage {
        return Some(stage > other_stage);
    }
    if let (Object::Subtree(path), Object::Subtree(other)) =
        (first.claim.object(), second.claim.object())
        && first.liveness == Liveness::AtBoot
        && path.led_to() != other.led_to()
    {
        // Where each is mounted: a link of the root is the directory it
        // leads to, so `/bin` lies below `/usr`, and `/lib64` and
        // `/usr/lib64` are one place.
        return Some(path.led_to().within(&other.led_to()));
    }
    if let (Object::Sysctl(key), Object::Sysctl(other)) =
        (first.claim.object(), second.claim.object())
    {
        let explicit = |key: &SysctlKey| !key.text().contains('*');
        if explicit(key) != explicit(other) {
            return Some(explicit(key));
        }
    }
    match (&first.rank, &second.rank) {
        (Some(rank), Some(other)) if rank != other => Some(rank > other),
        _ => None,
    }
}

/// What follows where `first` and `second` meet, `locked` whether either
/// object is of the locked core, and whether the outcome befalls `first`
/// (the module's second table); none where nothing does.
fn verdict<H: Ord>(
    first: &Claimed<H>,
    second: &Claimed<H>,
    locked: bool,
) -> Option<(Outcome, bool)> {
    if first.holder == second.holder {
        return None;
    }
    if first.value.is_some() && first.value == second.value {
        return None;
    }
    // Of a contradiction, the person's where one is, else the lesser.
    let person_first = match (first.party, second.party) {
        (Party::Person, Party::Atomos) => true,
        (Party::Atomos, Party::Person) => false,
        _ => first.holder <= second.holder,
    };
    match (
        first.liveness == Liveness::Dormant,
        second.liveness == Liveness::Dormant,
    ) {
        (true, true) => return None,
        (true, false) => return Some((Outcome::DormantConflict, true)),
        (false, true) => return Some((Outcome::DormantConflict, false)),
        (false, false) => {}
    }
    match (first.evidence, second.evidence) {
        // On the locked core no unknown is acknowledged: atomos would sign
        // what it cannot vouch for (decision 0276 point 9).
        (Evidence::Bounded, _) | (_, Evidence::Bounded) if locked => {
            return Some((Outcome::Contradiction, person_first));
        }
        (Evidence::Bounded, Evidence::Derived) => return Some((Outcome::Unknown, true)),
        (Evidence::Derived, Evidence::Bounded) => return Some((Outcome::Unknown, false)),
        (Evidence::Bounded, Evidence::Bounded) => return Some((Outcome::Unknown, person_first)),
        (Evidence::Derived, Evidence::Derived) => {}
    }
    let displaced = |first_displaced: bool| {
        let loser = if first_displaced { first } else { second };
        if locked && loser.party == Party::Atomos {
            (Outcome::Contradiction, person_first)
        } else {
            (Outcome::Displacement, first_displaced)
        }
    };
    if let Some(first_wins) = precedence(first, second) {
        return Some(displaced(!first_wins));
    }
    let takes_over = |claimed: &Claimed<H>, from: &Claimed<H>| {
        claimed.party == Party::Person && claimed.takes_over && from.party == Party::Atomos
    };
    if takes_over(first, second) {
        return Some(displaced(false));
    }
    if takes_over(second, first) {
        return Some(displaced(true));
    }
    Some((Outcome::Contradiction, person_first))
}

/// The ways out of a root cause (decision 0276 point 8): none between two
/// of atomos's own holders, whose clash is atomos's defect.
fn resolutions<H>(key: &Key<H>, group: &Group) -> BTreeSet<Resolution> {
    let (subject, other) = (key.subject.1, key.other.1);
    let mut ways = BTreeSet::new();
    if (subject, other) == (Party::Atomos, Party::Atomos) {
        return ways;
    }
    let between = subject != other;
    match key.outcome {
        Outcome::Contradiction => {
            ways.extend([Resolution::GiveUp, Resolution::Rebind]);
            if between && !group.locked {
                ways.insert(Resolution::StandDown);
            }
            if group.shareable {
                ways.insert(Resolution::Share);
            }
        }
        Outcome::Displacement if subject == Party::Atomos => {
            ways.extend([Resolution::Acknowledge, Resolution::GiveUp]);
        }
        Outcome::Displacement => {
            ways.extend([Resolution::GiveUp, Resolution::Rebind]);
        }
        Outcome::Unknown => {
            ways.extend([Resolution::Acknowledge, Resolution::GiveUp]);
        }
        Outcome::DormantConflict => {}
    }
    ways
}

/// A claim with its place among the claims judged.
type Placed<'a, H> = (usize, &'a Claimed<H>);

/// Every pair of claims that may meet, each once, the earlier first:
/// within one object, within one file's path and keys, a subtree with what
/// lies below it, and within the namespaces whose objects meet unequal
/// ones (kernel parameters by glob, sockets by overlap) -- never every
/// pair of the image's claims.
fn candidates<'a, H>(
    claims: &'a [Claimed<H>],
) -> impl Iterator<Item = (&'a Claimed<H>, &'a Claimed<H>)> {
    let mut by_path: BTreeMap<&str, Vec<Placed<'a, H>>> = BTreeMap::new();
    let mut subtrees: Vec<(Placed<'a, H>, &NormalPath)> = Vec::new();
    let mut by_object: BTreeMap<&Object, Vec<Placed<'a, H>>> = BTreeMap::new();
    // Kernel parameters, which meet by glob, and sockets, which meet by
    // the kernel's overlap: each namespace's claims taken two by two.
    let (mut parameters, mut sockets) = (Vec::new(), Vec::new());
    for placed in claims.iter().enumerate() {
        match placed.1.claim.object() {
            Object::Path(path) | Object::Key { path, .. } => {
                by_path.entry(path.text()).or_default().push(placed);
            }
            Object::Subtree(path) => {
                by_path.entry(path.text()).or_default().push(placed);
                subtrees.push((placed, path));
            }
            Object::Sysctl(_) => parameters.push(placed),
            Object::Listen(_) => sockets.push(placed),
            object => by_object.entry(object).or_default().push(placed),
        }
    }
    let mut pairs = BTreeMap::new();
    let mut pair = |one: Placed<'a, H>, another: Placed<'a, H>| {
        let (earlier, later) = if one.0 < another.0 {
            (one, another)
        } else {
            (another, one)
        };
        pairs.insert((earlier.0, later.0), (earlier.1, later.1));
    };
    for placed in by_path
        .values()
        .chain(by_object.values())
        .chain([&parameters, &sockets])
    {
        for (at, &one) in placed.iter().enumerate() {
            for &another in placed.iter().skip(at + 1) {
                pair(one, another);
            }
        }
    }
    for (one, prefix) in subtrees {
        // Below a link of the root a path is held below the directory it
        // leads to (NormalPath::within), so both prefixes are looked
        // through.
        let led = prefix.link().map(atomos_objects::RootLink::directory);
        for start in std::iter::once(prefix.text()).chain(led.as_deref()) {
            for (_, placed) in by_path
                .range(start..)
                .take_while(|(text, _)| text.starts_with(start))
            {
                for &another in placed {
                    if another.0 != one.0 {
                        pair(one, another);
                    }
                }
            }
        }
        // A subtree at a link reaches as far as the directory it leads to
        // (Object::includes): a subtree claimed at an ancestor of that
        // directory -- `/usr` for `/bin` -- holds it too, though neither
        // range above reaches it. No link lies at an ancestor of the
        // directory it leads to (ROOT_LINKS), so none of them is `one`.
        let mut below = led.as_deref();
        while let Some((holder, _)) = below.and_then(|at| at.rsplit_once('/')) {
            let holder = if holder.is_empty() { "/" } else { holder };
            for &another in by_path.get(holder).into_iter().flatten() {
                pair(one, another);
            }
            below = (holder != "/").then_some(holder);
        }
    }
    pairs.into_values()
}
