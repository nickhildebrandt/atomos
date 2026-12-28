// SPDX-License-Identifier: Apache-2.0

//! A cache kept in bounds: what no root reaches goes, and under a cap what
//! has gone longest unused goes after it.
//!
//! The rule is **reachability, not free space** (the owner, 2026-12-15): what
//! an image, a project or a record still uses stays, because keeping it is
//! why there is a cache; what none of them uses any more -- a package that
//! left every image, a version superseded, a step whose inputs changed --
//! goes, whatever kind of entry it is.
//!
//! ## Two caps, each of its own
//!
//! Both optional ([`Policy`]):
//!
//! - **The build machine's**, its operator's, bounds the whole cache: past
//!   it what nothing reaches goes first, then what has gone longest unused
//!   of what is reached, whoever's it is.
//! - **A project's** bounds what that project's roots alone reach, and is met
//!   by taking only that: what another project's root, or a root of no
//!   project, reaches too is never taken for it. A project that sets a small
//!   cap pays for it with its own entries, never with another's.
//!
//! ```text
//!   roots/                    leases/
//!   gw.manifest.json ──┐      a running build ──┐
//!   ap.manifest.json ──┤                         │ holds what it used
//!   scan (named)     ──┤ reach                   │ since it began
//!                      ▼                         ▼
//!   steps/ blobs/ recipes/ scan/ packages/pool/ tests/
//!   ├── reached, or held          kept
//!   ├── unreached, used lately    kept (the grace), unless the cap needs it
//!   └── unreached                 taken
//!   over the cap: unreached first, then reached, longest unused first;
//!   never what a running build holds or its root reaches
//! ```
//!
//! ## When
//!
//! At the end of every build, and at its start where a cap is set: never by
//! a timer, so that a cache nobody builds with is left as it is, and a build
//! service that builds all day is collected all day. One collection at a
//! time: one that finds another running leaves the cache to it.
//!
//! ## What is never taken
//!
//! - **What a running build holds**: whatever was used since the oldest
//!   lease still held was taken ([`crate::lease`]), less a minute for a
//!   clock that stepped back; and whatever the root of a running build's
//!   anchor reaches, which is what it will most likely ask for next. The
//!   leases are read again before anything is taken, and each entry is
//!   looked at again right before it is: one used since the collection
//!   began -- by a build whose lease came after the leases were read -- is
//!   left.
//! - **Anything that is not an entry**: a store's entry is a file named in
//!   hexadecimal in a folder of two hexadecimal characters, beginning with
//!   the store's own header, and a file of a directory of files ends as its
//!   place says and does not start with a dot. A place reached through a
//!   link is another cache's, and is neither walked nor collected -- the
//!   prober's cache links the downloads of the cache it is in.
//! - **Anything outside the cache's places.**
//! - **What a retained place holds** ([`Place::retained`]): kept whatever
//!   reaches it, outside every cap -- which takes nothing of it and counts
//!   none of it -- and taken only when the cache is emptied deliberately
//!   (Q-307). The recipes' pinned sources are kept so, so that
//!   a build never needs a project's server again for one it has.
//! - **A file arriving that its writer holds.** A file being fetched into a
//!   place is written beside it under names its lock guards
//!   ([`crate::arriving`]); what its writers left a day ago is taken away
//!   only by a collection that holds that lock itself, so a lock a build
//!   holds, and what it writes under it, are never taken.
//!
//! An entry is one file, and taking it away is one `unlink(2)`, which the
//! system does whole or not at all: a collection killed at any moment
//! leaves every entry either there, whole, or gone, and a reader that had it
//! open reads it to its end. There is no tree to take apart, and so nothing
//! to rename aside first.
//!
//! ## What an entry weighs
//!
//! The blocks the filesystem gave it, not its length: a step's result of a
//! few bytes takes a whole block. An entry linked twice is weighed once,
//! under the name of it that stays longest -- kept, then kept for the
//! grace, then taken -- and taking one of its names frees nothing until the
//! last is taken; where one is taken and another is left, the one left
//! weighs the file from then on.
//!
//! **Read once a file, when the collection lists it**, and carried: the
//! caps are judged by that reading, and what a collection says it kept and
//! what it says it freed are that reading, so that the two add up to what
//! it found, even where the file system says another number a moment
//! later. XFS, while it turns a fresh file's delayed allocation into
//! blocks, counts both for an instant: a file of one block read as two
//! ([measurement 0334]). A file that a name outside the cache's entries
//! holds as well is the exception: taking its entries frees nothing of it.
//! Taking an entry looks at its file again right before, and leaves it
//! where its name has come to hold another file.
//!
//! [measurement 0334]: ../../../docs/measurements/0334-xfs-counts-a-file-s-blocks-twice-while-it-allocates-them.md

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::lease::{self, Held};
use crate::roots::{Anchor, Holding, Root, Roots};
use crate::usage::Reference;

/// How long an entry nothing reaches is kept after it was last used: an
/// hour. Long enough that a build that failed is tried again with what it
/// made, and that a program that keeps entries without a lease -- none of
/// atomos's own -- is not robbed of them; short enough that what a build
/// left behind goes the same afternoon. A cap takes from it before it takes
/// anything reached.
pub const GRACE: Duration = Duration::from_hours(1);

/// How much earlier than a lease's time a use still counts as the lease's:
/// a clock that stepped back, and a filesystem whose times are coarse.
const SLACK: Duration = Duration::from_mins(1);

/// One place of a cache: a directory below its root, and how its entries
/// are laid out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    /// The directory, as a path below the cache's root: `steps`,
    /// `packages/pool`. A reference names it so.
    pub name: &'static str,
    /// How its entries are laid out.
    pub layout: Layout,
    /// Whether its entries are kept whatever reaches them, outside every
    /// cap: taken only when the cache is emptied deliberately
    /// ([`Keeping::Held`]).
    pub retained: bool,
}

/// How a place lays out its entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    /// A [`crate::Store`]'s: each in a folder of the first two characters
    /// of its key, named by the rest.
    Store,
    /// Files of their own, directly in it, ending in `ending`.
    Files {
        /// What every one ends with: `.deb`.
        ending: &'static str,
    },
}

/// What a collection keeps, besides what is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keeping {
    /// What a live root reaches, and what was used within the grace.
    Reached,
    /// Nothing but what is held: the cache emptied deliberately (Q-307),
    /// but for what running builds hold.
    Held,
}

/// A project's cap: what the roots of the project whose file is `project`
/// alone reach may hold at most `bytes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bound {
    /// The project's file, as its roots name it.
    pub project: PathBuf,
    /// How much.
    pub bytes: u64,
}

/// How a collection goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// What it keeps.
    pub keeping: Keeping,
    /// How much the whole cache may hold: the build machine's cap.
    pub cap: Option<u64>,
    /// How much one project's roots may alone reach: its own cap.
    pub project: Option<Bound>,
    /// How long an unreached entry is kept after its last use.
    pub grace: Duration,
}

impl Policy {
    /// What a build collects by: what is reached and the grace, under the
    /// build machine's `cap` where there is one.
    #[must_use]
    pub fn reached(cap: Option<u64>) -> Self {
        Self {
            keeping: Keeping::Reached,
            cap,
            project: None,
            grace: GRACE,
        }
    }

    /// The same, and what the roots of the project `bound` names alone
    /// reach held to it, where there is one.
    #[must_use]
    pub fn bounding(self, bound: Option<Bound>) -> Self {
        Self {
            project: bound,
            ..self
        }
    }

    /// The cache emptied, but for what running builds hold.
    #[must_use]
    pub fn emptied() -> Self {
        Self {
            keeping: Keeping::Held,
            cap: None,
            project: None,
            grace: Duration::ZERO,
        }
    }
}

/// How many entries, and how many bytes of the disk they take.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Amount {
    /// How many.
    pub entries: u64,
    /// How many bytes.
    pub bytes: u64,
}

impl Amount {
    fn add(&mut self, bytes: u64) {
        self.entries += 1;
        self.bytes += bytes;
    }

    /// Two amounts as one.
    #[must_use]
    pub fn and(self, other: Self) -> Self {
        Self {
            entries: self.entries + other.entries,
            bytes: self.bytes + other.bytes,
        }
    }
}

/// What a collection did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Collected {
    /// Taken because no root reaches them.
    pub unreached: Amount,
    /// Taken, besides, to bring what the project's roots alone reach under
    /// its cap.
    pub over_project: Amount,
    /// Taken, besides, to bring the whole cache under the build machine's
    /// cap.
    pub over_cap: Amount,
    /// What is left of what a cap bounds: every place but the retained.
    pub kept: Amount,
    /// What the retained places hold ([`Place::retained`]): outside every
    /// cap, which takes nothing of it and is not held to it.
    pub retained: Amount,
    /// What is left that the project's roots alone reach, where a project's
    /// cap was given.
    pub project: Option<Amount>,
    /// Roots taken away: their anchor gone or changed, or their file not
    /// one atomos wrote.
    pub roots: u64,
    /// The build machine's cap it was held to, where there was one.
    pub cap: Option<u64>,
    /// The project's cap it was held to, where there was one.
    pub project_cap: Option<u64>,
}

impl Collected {
    /// This collection and a `later` one as one: what both took, and what
    /// the later one left.
    #[must_use]
    pub fn then(self, later: Self) -> Self {
        Self {
            unreached: self.unreached.and(later.unreached),
            over_project: self.over_project.and(later.over_project),
            over_cap: self.over_cap.and(later.over_cap),
            roots: self.roots + later.roots,
            ..later
        }
    }
}

/// Where a cache stands, place by place: what [`Domain::survey`] answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Survey {
    /// Each place, by its name, and what is in it.
    pub places: Vec<(&'static str, Standing)>,
    /// Each root.
    pub roots: Vec<RootStanding>,
    /// How many roots' files do not read.
    pub unreadable: usize,
    /// How many builds hold a lease.
    pub running: usize,
}

/// One root, as a survey finds it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RootStanding {
    /// What it is anchored at.
    pub anchor: Anchor,
    /// Whether it is still anchored.
    pub live: bool,
    /// The file of the project whose it is, where it is one's.
    pub project: Option<PathBuf>,
    /// How many entries it reaches.
    pub references: usize,
    /// What it alone reaches, of what is there: what would go with it.
    pub exclusive: Amount,
}

/// What a place holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Standing {
    /// What a live root reaches, or a running build holds.
    pub kept: Amount,
    /// What nothing reaches, but was used within the grace.
    pub recent: Amount,
    /// What the next collection takes.
    pub unreached: Amount,
}

/// A cache, as a collection sees it: its root and its places.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Domain {
    root: PathBuf,
    places: Vec<Place>,
}

/// Who reaches an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reach {
    /// One root alone: by its index among the roots found, and the index of
    /// its project among the owners.
    One { root: usize, owner: usize },
    /// Roots of one owner, more than one of them.
    Owner(usize),
    /// Roots of more than one owner.
    Shared,
}

impl Reach {
    /// The same, and reached by another root, of `owner`, too: a root
    /// reaches an entry once.
    fn and(self, owner: usize) -> Self {
        match self {
            Self::One { owner: of, .. } | Self::Owner(of) if of == owner => Self::Owner(owner),
            _ => Self::Shared,
        }
    }

    /// The owner that alone reaches it, if one does.
    fn owner(self) -> Option<usize> {
        match self {
            Self::One { owner, .. } | Self::Owner(owner) => Some(owner),
            Self::Shared => None,
        }
    }
}

/// One entry, as a collection finds it.
#[derive(Debug)]
struct Found {
    /// Which of the domain's places it is in.
    place: usize,
    reference: Reference,
    path: PathBuf,
    /// Its file, by device and inode, as listed.
    file: (u64, u64),
    /// The bytes of the blocks its file takes, read once a file, as listed:
    /// what taking the file's last name frees.
    allocated: u64,
    /// What it weighs: [`Self::allocated`] where its file is weighed under
    /// it, else nothing.
    bytes: u64,
    used: SystemTime,
    /// Who reaches it, where a live root does.
    reach: Option<Reach>,
    /// Held by a running build, or reached by the root of one's anchor.
    held: bool,
    /// Used within the grace.
    recent: bool,
}

impl Found {
    fn reached(&self) -> bool {
        self.reach.is_some()
    }

    /// What a collection without a cap does with it.
    fn disposition(&self) -> Disposition {
        if self.reached() || self.held {
            Disposition::Kept
        } else if self.recent {
            Disposition::Recent
        } else {
            Disposition::Unreached
        }
    }
}

/// What a collection without a cap does with an entry, in the order of how
/// long it stays: a file linked under several names is weighed under the
/// one that stays longest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Disposition {
    /// Reached or held: kept.
    Kept,
    /// Unreached, but used within the grace: kept until the grace ends.
    Recent,
    /// Unreached: taken.
    Unreached,
}

/// What a domain holds, sorted out.
#[derive(Debug)]
struct Sorted {
    found: Vec<Found>,
    /// The roots' files that are dead or do not read.
    dead: Vec<PathBuf>,
    /// The projects of the roots found, by the index a [`Reach`] names.
    owners: Vec<Option<PathBuf>>,
    survey: Survey,
}

/// The roots of a domain, read ([`Domain::rooted`]).
#[derive(Debug, Default)]
struct Rooted {
    /// Who reaches each entry a live root reaches.
    reached: BTreeMap<Reference, Reach>,
    /// What the roots of running builds' anchors reach.
    needed: BTreeSet<Reference>,
    /// The projects of the live roots, by the index a [`Reach`] names.
    owners: Vec<Option<PathBuf>>,
    /// The roots' files that are dead or do not read.
    dead: Vec<PathBuf>,
    /// Each root, as a survey says it.
    standings: Vec<RootStanding>,
    /// How many roots' files do not read.
    unreadable: usize,
}

/// What running builds hold: since when, what the roots of their anchors
/// reach, and what every root of the projects their commands build does.
#[derive(Debug, Default)]
struct Holds {
    since: Option<SystemTime>,
    anchors: BTreeSet<Anchor>,
    projects: BTreeSet<String>,
}

impl Holds {
    fn of(held: &[Held]) -> Self {
        Self {
            since: held
                .iter()
                .map(|held| held.since)
                .min()
                .map(|since| since.checked_sub(SLACK).unwrap_or(SystemTime::UNIX_EPOCH)),
            anchors: held.iter().filter_map(|held| held.anchor.clone()).collect(),
            projects: held
                .iter()
                .filter_map(|held| held.project.clone())
                .collect(),
        }
    }

    fn holds(&self, used: SystemTime) -> bool {
        self.since.is_some_and(|since| used >= since)
    }

    /// Whether a running build wants `root`, `live` or not: one of the
    /// anchor it builds, which it is likely to ask for again -- unless the
    /// anchor has a live root beside it, the record the build just put in
    /// place, which supersedes it. A record deleted before its build
    /// began, or not yet written anew, is wanted whole. And any root of a
    /// project a running command builds, wherever its record was: what an
    /// earlier checkout of the project reached is what the command's
    /// machines are about to ask for (measurement 0204).
    fn wants(&self, root: &Root, live: bool, live_anchors: &BTreeSet<Anchor>) -> bool {
        let anchored =
            self.anchors.contains(&root.anchor) && (live || !live_anchors.contains(&root.anchor));
        let of_the_project = root
            .project
            .as_ref()
            .is_some_and(|project| self.projects.contains(&project.name));
        anchored || of_the_project
    }
}

/// The anchors of the `roots` that are live.
fn live_anchors<'a>(roots: impl IntoIterator<Item = (&'a Root, bool)>) -> BTreeSet<Anchor> {
    roots
        .into_iter()
        .filter(|(_, live)| *live)
        .map(|(root, _)| root.anchor.clone())
        .collect()
}

impl Domain {
    /// The cache at `root`, its entries in `places`.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>, places: &[Place]) -> Self {
        Self {
            root: root.into(),
            places: places.to_vec(),
        }
    }

    /// Its places.
    #[must_use]
    pub fn places(&self) -> &[Place] {
        &self.places
    }

    /// Where it stands, and what a collection by `policy` would take: what
    /// is found stale tidied as a collection tidies it.
    #[must_use]
    pub fn survey(&self, policy: &Policy) -> Survey {
        self.sorted(policy, SystemTime::now(), Act::Take).survey
    }

    /// Collect it by `policy`; nothing where another collection of it is
    /// running, which is left to collect it.
    ///
    /// Quiet, and deliberately so: what cannot be looked at or taken away
    /// is left as it is. A cache that could not be collected is a cache
    /// larger than it need be, which is worth no build failing over.
    #[must_use]
    pub fn collect(&self, policy: &Policy) -> Option<Collected> {
        let roots = Roots::of(&self.root);
        std::fs::create_dir_all(roots.directory()).ok()?;
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(roots.directory().join(COLLECTING))
            .ok()?;
        let _collecting = atomos_syscall_process::locked::Locked::try_exclusive(lock).ok()?;
        Some(self.gone_through(policy, &roots, Act::Take))
    }

    /// What [`Domain::collect`] by `policy` would take now, every entry and
    /// root it would take worked out as it works them out, and nothing
    /// taken: an entry it would take is weighed as gone, and a file freed
    /// once every name of it would be (CLI-060's rehearsal, `atomos cache
    /// prune --dry-run`). What a build begun meanwhile holds by the time a
    /// collection runs is held then.
    #[must_use]
    pub fn rehearsed(&self, policy: &Policy) -> Collected {
        self.gone_through(policy, &Roots::of(&self.root), Act::Rehearse)
    }

    /// A collection by `policy` of the roots `roots`, which takes what it
    /// finds where `act` says so -- and otherwise says what it would.
    fn gone_through(&self, policy: &Policy, roots: &Roots, act: Act) -> Collected {
        let now = SystemTime::now();
        let Sorted {
            mut found,
            dead,
            owners,
            ..
        } = self.sorted(policy, now, act);
        let mut collected = Collected {
            cap: policy.cap,
            project_cap: policy.project.as_ref().map(|bound| bound.bytes),
            ..Collected::default()
        };
        // The leases read again: a build that began since is robbed of
        // nothing it used since it did, nor of what its anchor's root
        // reaches. And under the lock roots are registered under, each dead
        // root looked at again: one registered again since, or whose build
        // began since, stays.
        let holding = Holds::of(&lease::held(&self.root, now, act == Act::Take));
        let read: Vec<(Root, bool)> = roots
            .all()
            .into_iter()
            .filter_map(|found| found.root.ok())
            .map(|root| {
                let live = root.live();
                (root, live)
            })
            .collect();
        let live_anchors = live_anchors(read.iter().map(|(root, live)| (root, *live)));
        let still_dead = |root: &Root| !root.live() && !holding.wants(root, false, &live_anchors);
        collected.roots = match act {
            Act::Take => {
                let taken = roots.taken_away(&dead, still_dead);
                self.abandoned(now);
                taken
            }
            Act::Rehearse => roots.dead_still(&dead, still_dead),
        };
        let needed: BTreeSet<Reference> = read
            .into_iter()
            .filter(|(root, live)| holding.wants(root, *live, &live_anchors))
            .flat_map(|(root, _)| root.references)
            .collect();
        for found in &mut found {
            found.held |= holding.holds(found.used) || needed.contains(&found.reference);
        }
        let mut taking = Taking {
            domain: self,
            since: now.checked_sub(SLACK).unwrap_or(SystemTime::UNIX_EPOCH),
            act,
            rehearsed: BTreeMap::new(),
        };

        in_taking_order(&mut found);
        let mut left = vec![true; found.len()];
        for index in 0..found.len() {
            let entry = &found[index];
            if !entry.reached()
                && !entry.held
                && !entry.recent
                && let Some(removed) = taking.taken(&mut found, &mut left, index)
            {
                collected.unreached.add(removed.freed);
            }
        }
        let project = policy.project.as_ref().and_then(|bound| {
            owners
                .iter()
                .position(|owner| owner.as_deref() == Some(bound.project.as_path()))
                .map(|owner| (owner, bound.bytes))
        });
        // A retained place is outside every cap: a cap takes nothing of it,
        // and what it holds counts toward none.
        let bounded = |found: &Found| !self.places[found.place].retained;
        if let Some((owner, bound)) = project {
            let theirs =
                |found: &Found| bounded(found) && found.reach.and_then(Reach::owner) == Some(owner);
            collected.over_project =
                taking.under(&mut found, &mut left, bound, |found| theirs(found));
            collected.project = Some(weighed(&found, &left, theirs));
        } else if policy.project.is_some() {
            collected.project = Some(Amount::default());
        }
        if let Some(cap) = policy.cap {
            collected.over_cap = taking.under(&mut found, &mut left, cap, bounded);
        }
        collected.kept = weighed(&found, &left, bounded);
        collected.retained = weighed(&found, &left, |found| !bounded(found));
        collected
    }

    /// Every entry of every place, sorted out by what reaches it, what holds
    /// it and when it was last used -- what is found stale tidied as it is
    /// read, unless `act` rehearses: a root seen again written with what it
    /// is now, a lease nobody holds taken away.
    fn sorted(&self, policy: &Policy, now: SystemTime, act: Act) -> Sorted {
        let held = lease::held(&self.root, now, act == Act::Take);
        let holding = Holds::of(&held);
        let mut roots = self.rooted(policy, &holding, act);
        let mut survey = Survey {
            places: self
                .places
                .iter()
                .map(|place| (place.name, Standing::default()))
                .collect(),
            roots: roots.standings,
            unreadable: roots.unreadable,
            running: held.len(),
        };
        let recent_since = now
            .checked_sub(policy.grace)
            .unwrap_or(SystemTime::UNIX_EPOCH);
        let listed: Vec<(usize, String, PathBuf, std::fs::Metadata)> = self
            .places
            .iter()
            .enumerate()
            .flat_map(|(index, place)| {
                self.entries(place)
                    .into_iter()
                    .map(move |(name, path, metadata)| (index, name, path, metadata))
            })
            .collect();
        let mut found = Vec::with_capacity(listed.len());
        let mut readings = Vec::with_capacity(listed.len());
        for (index, name, path, metadata) in listed {
            let place = &self.places[index];
            let used = crate::used(&metadata);
            let reference = Reference::new(place.name, &name);
            found.push(Found {
                place: index,
                path,
                file: (metadata.dev(), metadata.ino()),
                allocated: 0,
                bytes: 0,
                used,
                reach: roots.reached.remove(&reference),
                held: holding.holds(used)
                    || roots.needed.contains(&reference)
                    || (place.retained && policy.keeping == Keeping::Reached),
                recent: used >= recent_since,
                reference,
            });
            readings.push(crate::allocated(&metadata));
        }
        // Each file weighed once, under the name of it that stays longest,
        // by that name's reading: what all its names free with the last.
        let weighing = weighed_under(
            &found
                .iter()
                .map(|entry| {
                    (
                        (
                            entry.disposition(),
                            entry.place,
                            entry.reference.name.as_str(),
                        ),
                        entry.file,
                    )
                })
                .collect::<Vec<_>>(),
        );
        let allocated: BTreeMap<(u64, u64), u64> = found
            .iter()
            .zip(&readings)
            .zip(&weighing)
            .filter(|(_, weighs)| **weighs)
            .map(|((entry, reading), _)| (entry.file, *reading))
            .collect();
        for (entry, weighs) in found.iter_mut().zip(weighing) {
            // Every file has the one name `weighing` weighs it under.
            entry.allocated = allocated.get(&entry.file).copied().unwrap_or_default();
            entry.bytes = if weighs { entry.allocated } else { 0 };
            if let Some(Reach::One { root, .. }) = entry.reach {
                survey.roots[root].exclusive.add(entry.bytes);
            }
            let standing = &mut survey.places[entry.place].1;
            match entry.disposition() {
                Disposition::Kept => standing.kept.add(entry.bytes),
                Disposition::Recent => standing.recent.add(entry.bytes),
                Disposition::Unreached => standing.unreached.add(entry.bytes),
            }
        }
        Sorted {
            found,
            dead: roots.dead,
            owners: roots.owners,
            survey,
        }
    }

    /// Every root, read: what the live ones reach and who, what the roots
    /// of running builds' anchors reach, and which are dead -- a root whose
    /// record changed as the system sees it and holds the same bytes
    /// written again with what it says now, unless `act` rehearses.
    fn rooted(&self, policy: &Policy, holding: &Holds, act: Act) -> Rooted {
        let roots = Roots::of(&self.root);
        let mut rooted = Rooted::default();
        let mut read = Vec::new();
        for found in roots.all() {
            let Ok(root) = found.root else {
                rooted.unreadable += 1;
                rooted.dead.push(found.path);
                continue;
            };
            let holding_now = root.holding();
            if let (Holding::Again(seen), Act::Take) = (holding_now, act) {
                roots.seen_again(&found.path, &root, seen);
            }
            read.push((found.path, root, holding_now != Holding::Not));
        }
        let live_anchors = live_anchors(read.iter().map(|(_, root, live)| (root, *live)));
        for (path, root, live) in read {
            let wanted = holding.wants(&root, live, &live_anchors);
            if wanted {
                rooted.needed.extend(root.references.iter().cloned());
            }
            let index = rooted.standings.len();
            // A project's cap bounds what the roots of its file reach.
            let file = root.project.as_ref().map(|project| project.file.clone());
            rooted.standings.push(RootStanding {
                anchor: root.anchor.clone(),
                live,
                project: file.clone(),
                references: root.references.len(),
                exclusive: Amount::default(),
            });
            if live && policy.keeping == Keeping::Reached {
                let owner = rooted
                    .owners
                    .iter()
                    .position(|owner| *owner == file)
                    .unwrap_or_else(|| {
                        rooted.owners.push(file);
                        rooted.owners.len() - 1
                    });
                for reference in root.references {
                    rooted
                        .reached
                        .entry(reference)
                        .and_modify(|reach| *reach = reach.and(owner))
                        .or_insert(Reach::One { root: index, owner });
                }
            } else if !live && !wanted {
                rooted.dead.push(path);
            }
        }
        rooted
    }

    /// The entries of `place`, each by its name, where it is and what the
    /// system says of it: nothing where the place is not a directory of its
    /// own below the root, every step of the way.
    fn entries(&self, place: &Place) -> Vec<(String, PathBuf, std::fs::Metadata)> {
        let Some(directory) = self.directory(place) else {
            return Vec::new();
        };
        let mut entries = Vec::new();
        match place.layout {
            Layout::Store => {
                for (folder, metadata) in crate::children(&directory) {
                    let Some(head) = hexadecimal(&folder).filter(|head| head.len() == 2) else {
                        continue;
                    };
                    if !metadata.is_dir() {
                        continue;
                    }
                    for (path, metadata) in crate::children(&folder) {
                        if let Some(rest) = hexadecimal(&path)
                            && metadata.is_file()
                        {
                            entries.push((format!("{head}{rest}"), path, metadata));
                        }
                    }
                }
            }
            Layout::Files { ending } => {
                for (path, metadata) in crate::children(&directory) {
                    let name = path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .filter(|name| name.ends_with(ending) && crate::usage::a_name(name));
                    if let Some(name) = name
                        && metadata.is_file()
                    {
                        entries.push((name.to_owned(), path, metadata));
                    }
                }
            }
        }
        entries
    }

    /// Where `place` is, if it is a directory of its own below the root:
    /// none of the way through a link.
    fn directory(&self, place: &Place) -> Option<PathBuf> {
        let mut directory = self.root.clone();
        for word in place.name.split('/') {
            directory.push(word);
            if !crate::a_folder(&directory) {
                return None;
            }
        }
        Some(directory)
    }

    /// Take away what writes left half-done long ago, a day old: a
    /// store's staging folder's own files, an entry's name of its own in
    /// its key's folder and a root's file being written aside, by their
    /// age; and the arriving files of a place of files and
    /// of a staging folder -- each `.<stem>.<rest>` -- only holding their
    /// stem's lock ([`crate::arriving`]).
    fn abandoned(&self, now: SystemTime) {
        let old = |path: &Path, metadata: &std::fs::Metadata| {
            if metadata.is_file() && crate::abandoned_by(metadata, now) {
                let _ = std::fs::remove_file(path);
            }
        };
        let dotted = |path: &Path| {
            path.file_name()
                .is_some_and(|name| name.as_encoded_bytes().starts_with(b"."))
        };
        for place in &self.places {
            let Some(directory) = self.directory(place) else {
                continue;
            };
            let folder = match place.layout {
                Layout::Store => directory.join(crate::STAGING),
                Layout::Files { .. } => directory.clone(),
            };
            if !crate::a_folder(&folder) {
                continue;
            }
            crate::arriving::abandoned(&folder, now);
            if place.layout == Layout::Store {
                for (path, metadata) in crate::children(&folder) {
                    if !dotted(&path) {
                        old(&path, &metadata);
                    }
                }
                // Every entry is written under a name of its own in its
                // key's folder and renamed to its key there (crate::Store):
                // what a writer killed before the rename left. Only those
                // names are looked at, never the store's every entry.
                let a_shard = |name: &std::ffi::OsStr| {
                    name.len() == 2 && name.as_encoded_bytes().iter().all(u8::is_ascii_hexdigit)
                };
                let writing = |name: &std::ffi::OsStr| {
                    name.as_encoded_bytes()
                        .starts_with(crate::WRITING.as_bytes())
                };
                let shards = crate::children_named(&directory, a_shard)
                    .filter(|(_, metadata)| metadata.is_dir());
                for (shard, _) in shards {
                    for (path, metadata) in crate::children_named(&shard, writing) {
                        old(&path, &metadata);
                    }
                }
            }
        }
        let roots = Roots::of(&self.root).directory().to_owned();
        for (path, metadata) in crate::children(&roots) {
            if dotted(&path) {
                old(&path, &metadata);
            }
        }
    }
}

/// How a collection takes entries away: from `domain`, none used `since`.
struct Taking<'a> {
    domain: &'a Domain,
    since: SystemTime,
    /// Whether it takes what it finds, or says what it would.
    act: Act,
    /// In a rehearsal, how many names of each file -- by its device and
    /// inode -- it would have taken so far: the names its file has on the
    /// disk still, which a collection would have taken away.
    rehearsed: BTreeMap<(u64, u64), u64>,
}

/// What a collection does with what it would take ([`Domain::collect`],
/// [`Domain::rehearsed`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Act {
    /// Take it away.
    Take,
    /// Leave it, and say what taking it would free.
    Rehearse,
}

impl Taking<'_> {
    /// Take the entry `found[index]` away, if its name still holds the file
    /// it was listed as, an entry of its place, not used since the
    /// collection began -- looked at again right before, by a build that
    /// began after the leases were read -- and mark it no longer `left`.
    /// What that freed is its file's blocks as weighed when listed, or
    /// nothing where another name holds them; and where another name of
    /// its file is left in the cache, that name weighs the file from then
    /// on.
    fn taken(&mut self, found: &mut [Found], left: &mut [bool], index: usize) -> Option<Removed> {
        let entry = &found[index];
        let now = std::fs::symlink_metadata(&entry.path).ok()?;
        if !now.is_file() || (now.dev(), now.ino()) != entry.file || crate::used(&now) >= self.since
        {
            return None;
        }
        let an_entry = match self.domain.places[entry.place].layout {
            Layout::Store => crate::an_entry(&entry.path),
            Layout::Files { .. } => true,
        };
        if !an_entry {
            return None;
        }
        // The names its file has, this one with them, before it goes.
        let names = match self.act {
            Act::Take => {
                if std::fs::remove_file(&entry.path).is_err() {
                    return None;
                }
                now.nlink()
            }
            Act::Rehearse => {
                let gone = self.rehearsed.entry(entry.file).or_default();
                let names = now.nlink().saturating_sub(*gone);
                *gone += 1;
                names
            }
        };
        left[index] = false;
        if names == 1 {
            return Some(Removed {
                freed: entry.allocated,
                successor: None,
            });
        }
        let (file, bytes) = (entry.file, entry.bytes);
        let successor = (0..found.len()).find(|&other| left[other] && found[other].file == file);
        if let Some(other) = successor {
            found[other].bytes += bytes;
        }
        Some(Removed {
            freed: 0,
            successor,
        })
    }

    /// What is left of `found` and `among` held under `bound`: taken, what
    /// has gone longest unused first, never what is held -- what that took.
    fn under(
        &mut self,
        found: &mut [Found],
        left: &mut [bool],
        bound: u64,
        among: impl Fn(&Found) -> bool,
    ) -> Amount {
        let mut weight = weighed(found, left, &among).bytes;
        let mut taken = Amount::default();
        for index in 0..found.len() {
            if weight <= bound {
                break;
            }
            let entry = &found[index];
            if !left[index] || entry.held || !among(entry) {
                continue;
            }
            let bytes = entry.bytes;
            if let Some(removed) = self.taken(found, left, index) {
                taken.add(removed.freed);
                // Its weight is gone from what is bounded, but where a name
                // of its file that is bounded too weighs it now.
                let inherited = removed.successor.is_some_and(|other| among(&found[other]));
                if !inherited {
                    weight = weight.saturating_sub(bytes);
                }
            }
        }
        taken
    }
}

/// What taking a name away did ([`Taking::taken`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Removed {
    /// The bytes the disk got back: its file's, where it was the last name.
    freed: u64,
    /// The name of its file left in the cache that weighs the file now,
    /// by its index among what was found.
    successor: Option<usize>,
}

/// A name of a file as [`weighed_under`] orders it: what a collection does
/// with it, its place and its name.
type Named<'a> = (Disposition, usize, &'a str);

/// Whether each of `entries` -- each by its [`Named`] and its file's device
/// and inode -- is the one its file's blocks are weighed under: the first
/// of the file's names, the one that stays longest, then by place and by
/// name, whatever order they were listed in (CONTRIBUTING.md §5d rule 41).
/// An entry linked twice is weighed once.
fn weighed_under(entries: &[(Named<'_>, (u64, u64))]) -> Vec<bool> {
    let mut first: BTreeMap<(u64, u64), Named<'_>> = BTreeMap::new();
    for &(named, file) in entries {
        let least = first.entry(file).or_insert(named);
        if named < *least {
            *least = named;
        }
    }
    entries
        .iter()
        .map(|&(named, file)| first.get(&file) == Some(&named))
        .collect()
}

/// `found` in the order a cap takes in: unreached before reached, longest
/// unused first, and entries last used at the same moment by their place,
/// then by their names -- the same whatever order they were listed in
/// (CONTRIBUTING.md §5d rule 41).
fn in_taking_order(found: &mut [Found]) {
    found.sort_by(|one, other| {
        (one.reached(), one.used, one.place, &one.reference.name).cmp(&(
            other.reached(),
            other.used,
            other.place,
            &other.reference.name,
        ))
    });
}

/// What is `left` of `found` that is `among` weighs.
fn weighed(found: &[Found], left: &[bool], among: impl Fn(&Found) -> bool) -> Amount {
    let mut amount = Amount::default();
    for (found, left) in found.iter().zip(left) {
        if *left && among(found) {
            amount.add(found.bytes);
        }
    }
    amount
}

/// The lock a collection holds, beside the roots: one at a time.
const COLLECTING: &str = "collecting";

/// The name of `path`, where it is hexadecimal, lower or upper case.
fn hexadecimal(path: &Path) -> Option<&str> {
    path.file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

#[cfg(test)]
mod tests {
    //! What a collection decides from a listing: the same in every order the
    //! file system may list it in; and what taking an entry frees: the
    //! reading it was weighed by when listed.

    use std::collections::BTreeMap;
    use std::os::unix::fs::MetadataExt as _;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, SystemTime};

    use proptest::prelude::{Just, Strategy as _, prop_assert, prop_assert_eq, proptest};

    use super::{
        Act, Disposition, Domain, Found, GRACE, Layout, Named, Place, Reach, Removed, SLACK,
        Taking, in_taking_order, weighed_under,
    };
    use crate::usage::Reference;

    /// A place of `.deb` files, as the cache's pool is.
    const POOL: Place = Place {
        name: "pool",
        layout: Layout::Files { ending: ".deb" },
        retained: false,
    };

    /// A cache of the one place [`POOL`], in a directory of the test's own.
    fn pool() -> (tempfile::TempDir, Domain) {
        let directory = tempfile::Builder::new()
            .prefix("atomos-cache-collection-")
            .tempdir()
            .expect("a directory of the test's own");
        std::fs::create_dir(directory.path().join(POOL.name)).expect("the place");
        let domain = Domain::new(directory.path(), &[POOL]);
        (directory, domain)
    }

    /// A file of `POOL` named `name`, of `length` bytes, last used past the
    /// grace.
    fn laid(directory: &Path, name: &str, length: usize) -> PathBuf {
        let path = directory.join(POOL.name).join(name);
        std::fs::write(&path, vec![b'f'; length]).expect("written");
        std::fs::File::options()
            .write(true)
            .open(&path)
            .and_then(|file| file.set_modified(SystemTime::now() - GRACE - GRACE))
            .expect("aged");
        path
    }

    /// The file at `path`, named `name`, as a collection lists it, weighed
    /// at `allocated`.
    fn listed(path: &Path, name: &str, allocated: u64) -> Found {
        let metadata = std::fs::symlink_metadata(path).expect("there");
        Found {
            place: 0,
            reference: Reference::new(POOL.name, name),
            path: path.to_owned(),
            file: (metadata.dev(), metadata.ino()),
            allocated,
            bytes: allocated,
            used: crate::used(&metadata),
            reach: None,
            held: false,
            recent: false,
        }
    }

    /// Taking as a collection beginning now does.
    fn taking(domain: &Domain) -> Taking<'_> {
        Taking {
            domain,
            since: SystemTime::now() - SLACK,
            act: Act::Take,
            rehearsed: BTreeMap::new(),
        }
    }

    #[test]
    fn taking_an_entry_frees_what_it_weighed_when_it_was_listed() {
        // Listed at a weight other than its file's now -- as XFS says two
        // blocks of a file of one for an instant while it allocates it: the
        // collection says it freed what it judged its cap by.
        let (directory, domain) = pool();
        let path = laid(directory.path(), "a.deb", 100);
        let mut found = [listed(&path, "a.deb", 3 * 4096)];
        let mut left = [true];
        assert_eq!(
            taking(&domain).taken(&mut found, &mut left, 0),
            Some(Removed {
                freed: 3 * 4096,
                successor: None
            })
        );
        assert!(!path.exists(), "taken");
        assert_eq!(left, [false], "no longer left");
    }

    #[test]
    fn a_file_put_in_an_entry_s_place_since_it_was_listed_is_not_taken() {
        let (directory, domain) = pool();
        let path = laid(directory.path(), "a.deb", 100);
        let mut found = [listed(&path, "a.deb", 4096)];
        // Another file in its place, of the same age: not the one weighed.
        let other = laid(directory.path(), "b.deb", 100);
        atomos_syscall_process::replacement::moved(
            atomos_syscall_process::replacement::Name::path(&other),
            atomos_syscall_process::replacement::Name::path(&path),
            atomos_syscall_process::replacement::Existing::Replaced,
        )
        .expect("put in its place");
        let replacing = std::fs::metadata(&path).expect("there");
        let mut left = [true];
        assert_eq!(taking(&domain).taken(&mut found, &mut left, 0), None);
        assert_eq!(left, [true], "still left");
        assert_eq!(
            std::fs::metadata(&path).expect("still there").ino(),
            replacing.ino(),
            "the file put in its place is left"
        );
    }

    /// The entries of a listing: each its place, its name, its file and, for
    /// the order a cap takes in, whether it is reached and when it was last
    /// used -- a few moments, so that many were used at the same one.
    type Listing = Vec<(usize, String, u64, bool, u64)>;

    /// A listing as a strategy, and the same listing in some other order.
    fn listings() -> impl proptest::strategy::Strategy<Value = (Listing, Listing)> {
        proptest::collection::btree_map(
            (0_usize..3, "[a-f0-9]{1,3}"),
            (0_u64..4, proptest::bool::ANY, 0_u64..3),
            0..16,
        )
        .prop_flat_map(|entries| {
            let entries: Listing = entries
                .into_iter()
                .map(|((place, name), (file, reached, used))| (place, name, file, reached, used))
                .collect();
            (Just(entries.clone()), Just(entries).prop_shuffle())
        })
    }

    /// What a collection found of `listing`, in its order.
    fn found(listing: &Listing) -> Vec<Found> {
        listing
            .iter()
            .map(|(place, name, _, reached, used)| Found {
                place: *place,
                reference: Reference::new(["files", "steps", "staging"][*place], name),
                path: PathBuf::from(name),
                file: (0, 0),
                allocated: 0,
                bytes: 0,
                used: SystemTime::UNIX_EPOCH + Duration::from_secs(*used),
                reach: reached.then_some(Reach::Shared),
                held: false,
                recent: false,
            })
            .collect()
    }

    #[test]
    fn a_file_s_blocks_are_weighed_under_the_name_that_stays_longest_then_by_place_and_name() {
        use super::Disposition::{Kept, Recent, Unreached};
        // Listed as no order of names would: a file's later name first, a
        // place after the one its other name is in, and a name that goes
        // before one that stays.
        let weighs = weighed_under(&[
            ((Kept, 1, "b"), (0, 1)),
            ((Kept, 1, "a"), (0, 1)),
            ((Kept, 2, "a"), (0, 2)),
            ((Kept, 0, "z"), (0, 2)),
            ((Kept, 0, "c"), (0, 3)),
            ((Unreached, 0, "a"), (0, 4)),
            ((Recent, 1, "a"), (0, 4)),
            ((Kept, 2, "z"), (0, 4)),
        ]);
        assert_eq!(weighs, [false, true, false, true, true, false, false, true]);
        assert_eq!(weighed_under(&[]), Vec::<bool>::new());
    }

    #[test]
    fn a_cap_takes_unreached_first_then_the_longest_unused_then_by_place_and_name() {
        let listing: Listing = vec![
            (1, "b".to_owned(), 0, true, 0),
            (1, "a".to_owned(), 1, true, 0),
            (0, "z".to_owned(), 2, true, 0),
            (2, "a".to_owned(), 3, false, 1),
            (0, "y".to_owned(), 4, true, 1),
        ];
        let mut found = found(&listing);
        in_taking_order(&mut found);
        assert_eq!(
            found
                .iter()
                .map(|found| (found.place, found.reference.name.as_str()))
                .collect::<Vec<_>>(),
            [(2, "a"), (0, "z"), (1, "a"), (1, "b"), (0, "y")]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_file_s_blocks_are_weighed_under_the_same_name_in_every_order((listing, shuffled) in listings()) {
            // Each of the three: a name reached is kept, one used at the
            // first moment is within the grace, any other goes.
            let disposition = |reached: bool, used: u64| match (reached, used) {
                (true, _) => Disposition::Kept,
                (false, 0) => Disposition::Recent,
                (false, _) => Disposition::Unreached,
            };
            let weighed = |listing: &Listing| -> Vec<(usize, String)> {
                let entries: Vec<(Named<'_>, (u64, u64))> = listing
                    .iter()
                    .map(|(place, name, file, reached, used)| {
                        ((disposition(*reached, *used), *place, name.as_str()), (0, *file))
                    })
                    .collect();
                let mut weighed: Vec<(usize, String)> = weighed_under(&entries)
                    .into_iter()
                    .zip(listing)
                    .filter(|(weighs, _)| *weighs)
                    .map(|(_, (place, name, ..))| (*place, name.clone()))
                    .collect();
                weighed.sort();
                weighed
            };
            // One name of each file -- the first of the listing ordered by
            // what stays longest, then by place and by name.
            let mut ordered: Vec<_> = listing
                .iter()
                .map(|(place, name, file, reached, used)| ((disposition(*reached, *used), *place, name.clone()), *file))
                .collect();
            ordered.sort();
            let mut files = std::collections::BTreeSet::new();
            let mut first: Vec<(usize, String)> = ordered
                .into_iter()
                .filter(|(_, file)| files.insert(*file))
                .map(|((_, place, name), _)| (place, name))
                .collect();
            first.sort();
            prop_assert_eq!(weighed(&shuffled), first.clone());
            prop_assert_eq!(weighed(&listing), first);
        }

        #[test]
        fn a_cap_takes_in_the_same_order_in_every_order_listed((listing, shuffled) in listings()) {
            let taken = |listing: &Listing| -> Vec<(bool, SystemTime, usize, String)> {
                let mut found = found(listing);
                in_taking_order(&mut found);
                found
                    .iter()
                    .map(|found| (found.reached(), found.used, found.place, found.reference.name.clone()))
                    .collect()
            };
            let in_order = taken(&listing);
            prop_assert_eq!(&taken(&shuffled), &in_order);
            // Unreached before reached, longest unused first, then by place
            // and by name: every pair in order.
            prop_assert!(in_order.is_sorted());
        }
    }
}
