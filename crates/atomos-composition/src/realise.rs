// SPDX-License-Identifier: Apache-2.0

//! Realisation: each kind of resource made into the entries of an image's
//! tree by a pure function of its parameters and what it reads (decision
//! 0275 points 1 and 7), and every read held to the resource's footprint
//! (the primitivesplan study §2.4).
//!
//! A kind is realised one resource at a time, or a set at a time: every
//! resource of the kind one [`Instance`] declares, together -- for a kind
//! whose resources one instance's file holds, which no resource can write
//! alone (decision 0275, amended 2026-12-28: the kernel's parameters and
//! modules first, then the rows M3.139 to M3.144 whose files an instance's
//! lines make). Which of the two is the one entry of its kind in the
//! registry ([`crate::realisers`]), and it is asked through it.
//!
//! A realiser reaches the composition through one door, its [`View`]:
//! every read a realiser can make is a method there, and each method is
//! one [`Read`] of the vocabulary, recorded as it. `Realisers::realise`
//! ([`crate::realisers`]) is the one entry a realisation is asked through
//! -- the engine's executor's (roadmap M15.79) -- and it hands the
//! realiser a [`Recording`] of the view and
//! refuses a realisation that read anything its resource's footprint does
//! not cover ([`Footprint::covers`]): not a check a test makes of some
//! realisers, but what every realisation passes through, because a read
//! outside the footprint is a read outside the key, and a result kept under
//! a key that misses what it read is served to a build it is wrong for
//! (decision 0275 point 7; the study's first run found three such
//! realisations of 150).
//!
//! This module does no input or output, as the crate does none: a realiser
//! returns a [`Patch`], and the engine lays it. **Every kind's realiser
//! lives in this crate** (decision 0275, amended 2026-12-26; its build rows
//! M3.138 to M3.144), beside this interface and the oracle that holds it,
//! so that the view is a realiser's one way to read: a crate that does
//! input or output could not promise that.
//!
//! **What a realiser reaches is its epoch** (decision 0275 point 7,
//! REQ-BUILD-728). A kind's realiser is the function `realise` of the
//! crate's top-level module `realiser_<kind>` -- `realiser_sysctl`,
//! `realiser_drop_in` -- written against this module's types alone. Where a
//! kind's realiser refuses a form of its kind when the plan is made, that
//! module's `makes` says so. Its epoch is made of the code that module
//! reaches (`atomos-epoch`, whose unit is a crate's top-level module): a
//! comment in the unit realiser moves the unit realiser's epoch and no
//! other. So this module names no realiser, and the trait a registry
//! dispatches through, `Realiser`, is [`crate::realisers`]'s, which no
//! realiser reaches: an `impl` of a trait of this module would make this
//! module reach every realiser back, and every realiser every other. The
//! crate's build script refuses a realiser that reaches another kind's.
//! `atomos-modulekit`, `atomos-modules` and the engine depend on this
//! crate, and it on none of them; what a base module decides (§5a) stays in
//! the base module.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use atomos_objects::{Aggregate, Line, Name, NormalPath, Object, ProjectPath, TreePath};
use atomos_unit_file::written::Part;

use crate::declaration::Resource;
use crate::footprint::{Footprint, Read, Resolved};
use crate::node::ResourceKind;
use crate::resource::{Mode, Owner};

/// What one entry of a patch is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    /// A file, with its bytes.
    File(Vec<u8>),
    /// A directory.
    Directory,
    /// A symbolic link, with its target as written into the link.
    Link(TreePath),
    /// A unit's file, typed: its sections in the order they are written,
    /// each directive's value systemd's own text. A realiser says a unit
    /// so and renders nothing: the unit module of `atomos-modules` alone
    /// renders a unit's text and writes it, as the base module that owns
    /// the kind lays what is realised of it (M3.340; roadmap M3.325).
    Unit(Vec<Part>),
}

/// One entry of a patch: what is at a path, its mode and its owner by
/// number, as the accounts' owner resolved it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// What it is.
    pub body: Body,
    /// Its mode.
    pub mode: Mode,
    /// Its owner's user identifier.
    pub uid: u32,
    /// Its owner's group identifier.
    pub gid: u32,
}

/// What a realisation adds to the tree: one entry a path, in the paths'
/// order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Patch(BTreeMap<NormalPath, Entry>);

impl Patch {
    /// The patch of nothing.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The patch with `entry` at `path`.
    ///
    /// # Errors
    ///
    /// [`Refusal::Twice`] where the patch has an entry at `path` already:
    /// one path, one entry (§11c).
    pub fn with(mut self, path: NormalPath, entry: Entry) -> Result<Self, Refusal> {
        if self.0.contains_key(&path) {
            return Err(Refusal::Twice(path));
        }
        self.0.insert(path, entry);
        Ok(self)
    }

    /// Its entries, in the paths' order.
    #[must_use]
    pub fn entries(&self) -> &BTreeMap<NormalPath, Entry> {
        &self.0
    }

    /// This patch and `other`'s entries.
    ///
    /// # Errors
    ///
    /// [`Refusal::Twice`] where both have an entry at one path.
    pub(crate) fn joined(self, other: Self) -> Result<Self, Refusal> {
        other
            .0
            .into_iter()
            .try_fold(self, |patch, (path, entry)| patch.with(path, entry))
    }
}

/// An account's identifiers, as the accounts' owner gave them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identifiers {
    /// Its user identifier.
    pub uid: u32,
    /// Its own group's identifier.
    pub gid: u32,
}

/// What a realiser may read of the composition it realises in: each method
/// one kind of [`Read`] a computed realisation makes, which the
/// [`Recording`] records as it, so that no read passes unrecorded. A
/// download's pin is read as its digest ([`View::pin`]) or as the bytes
/// that digest names ([`View::download`]): one read, [`Read::Pin`], either
/// way, since the digest decides the bytes. The whole tree ([`Read::Tree`]) and a recipe
/// output's closure ([`Read::Closure`]) are read by program steps alone,
/// in their sandbox, never by a realiser here.
pub trait View {
    /// An account's identifiers ([`Read::Object`] of `account:<name>`), or
    /// none where the composition has no such account.
    fn account(&mut self, name: &Name) -> Option<Identifiers>;

    /// A group's identifier ([`Read::Object`] of `group:<name>`).
    fn group(&mut self, name: &Name) -> Option<u32>;

    /// The SHA-256 of what is at `path` in the tree ([`Read::Path`]), or
    /// none where nothing is.
    fn path(&mut self, path: &NormalPath) -> Option<[u8; 32]>;

    /// What is at `path` in the tree, whole -- a file with its bytes, its
    /// mode and its owner by number -- or none where nothing is
    /// ([`Read::Path`] again: what is there decides its digest): what a
    /// composer adds to, the accounts' to the databases the base and its
    /// packages hold.
    fn entry(&mut self, path: &NormalPath) -> Option<Entry>;

    /// The names in the directory at `path` ([`Read::Listing`]), in their
    /// order, or none where it is no directory.
    fn listing(&mut self, path: &NormalPath) -> Option<Vec<String>>;

    /// Whether nothing is at `path` ([`Read::Absence`]).
    fn absent(&mut self, path: &NormalPath) -> bool;

    /// A file of the project ([`Read::Project`]).
    fn project(&mut self, path: &ProjectPath) -> Option<Vec<u8>>;

    /// Every contribution to an aggregate ([`Read::Contributions`]), in the
    /// catalogue's order: what its owner composes -- every resource whose
    /// footprint contributes to it but the aggregate's owner itself, whose
    /// footprint contributes what it makes of its own (the base's fixed
    /// accounts, as claims of their own) and which its composer reads from
    /// its parameters; a view that hands the owner too is held to that by
    /// the composer, which passes it over.
    fn contributions(&mut self, aggregate: &Aggregate) -> Vec<Resource>;

    /// The SHA-256 the lock pins a download's bytes to ([`Read::Pin`]).
    fn pin(&mut self, download: &Name) -> Option<[u8; 32]>;

    /// The bytes the lock pins a download to ([`Read::Pin`] again: what
    /// the pin's digest names, held to it on every read), or none where the
    /// lock pins none or the bytes the build has are not the pinned ones.
    /// The same read as [`View::pin`], since the digest decides the bytes.
    fn download(&mut self, download: &Name) -> Option<Vec<u8>>;

    /// The build's `SOURCE_DATE_EPOCH` ([`Read::SourceDate`]).
    fn source_date(&mut self) -> u64;
}

/// The view of a composition with nothing in it: no account, group, file,
/// project file or pin, no contribution, and the epoch's start for the
/// build's date. What a realisation that reads nothing is asked through
/// where there is no composition yet to read -- a module's step, before the
/// engine's executor realises what modules declare (roadmap M15.79): it
/// makes the same patch through any view, and a read of a realisation asked
/// through this one is held to its footprint as any other is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Nothing;

impl View for Nothing {
    fn account(&mut self, _: &Name) -> Option<Identifiers> {
        None
    }

    fn group(&mut self, _: &Name) -> Option<u32> {
        None
    }

    fn path(&mut self, _: &NormalPath) -> Option<[u8; 32]> {
        None
    }

    fn entry(&mut self, _: &NormalPath) -> Option<Entry> {
        None
    }

    fn listing(&mut self, _: &NormalPath) -> Option<Vec<String>> {
        None
    }

    fn absent(&mut self, _: &NormalPath) -> bool {
        true
    }

    fn project(&mut self, _: &ProjectPath) -> Option<Vec<u8>> {
        None
    }

    fn contributions(&mut self, _: &Aggregate) -> Vec<Resource> {
        Vec::new()
    }

    fn pin(&mut self, _: &Name) -> Option<[u8; 32]> {
        None
    }

    fn download(&mut self, _: &Name) -> Option<Vec<u8>> {
        None
    }

    fn source_date(&mut self) -> u64 {
        0
    }
}

/// A view that records every read made through it, as the [`Read`] it is:
/// the honesty oracle every realisation runs through
/// ([`crate::realisers::Realisers::realise`]).
pub struct Recording<'view> {
    /// The view read through.
    inner: &'view mut dyn View,
    /// What was read, each once.
    reads: BTreeSet<Read>,
    /// The accounts and groups the contributions read are at.
    resolved: Resolved,
}

impl fmt::Debug for Recording<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The view is the composition's; what the recording adds is what
        // was read.
        formatter
            .debug_struct("Recording")
            .field("reads", &self.reads)
            .finish_non_exhaustive()
    }
}

impl<'view> Recording<'view> {
    /// A recording of reads through `inner`, none yet.
    pub fn new(inner: &'view mut dyn View) -> Self {
        Self {
            inner,
            reads: BTreeSet::new(),
            resolved: Resolved::new(),
        }
    }

    /// What was read, each once.
    #[must_use]
    pub fn reads(&self) -> &BTreeSet<Read> {
        &self.reads
    }

    /// What was read that `footprint` does not cover, with the accounts
    /// and groups the contributions read are at, in order: nothing, for an
    /// honest realisation.
    #[must_use]
    pub fn undeclared(&self, footprint: &Footprint) -> Vec<Read> {
        self.undeclared_by_all(std::slice::from_ref(footprint))
    }

    /// What was read that none of `footprints` covers, in order: a read of
    /// a set's realisation is declared where one of its resources declares
    /// it.
    #[must_use]
    pub fn undeclared_by_all(&self, footprints: &[Footprint]) -> Vec<Read> {
        self.reads
            .iter()
            .filter(|read| {
                !footprints
                    .iter()
                    .any(|footprint| footprint.covers(read, &self.resolved))
            })
            .cloned()
            .collect()
    }
}

impl View for Recording<'_> {
    fn account(&mut self, name: &Name) -> Option<Identifiers> {
        self.reads
            .insert(Read::Object(Object::Account(name.clone())));
        self.inner.account(name)
    }

    fn group(&mut self, name: &Name) -> Option<u32> {
        self.reads.insert(Read::Object(Object::Group(name.clone())));
        self.inner.group(name)
    }

    fn path(&mut self, path: &NormalPath) -> Option<[u8; 32]> {
        self.reads.insert(Read::Path(path.clone()));
        self.inner.path(path)
    }

    fn entry(&mut self, path: &NormalPath) -> Option<Entry> {
        self.reads.insert(Read::Path(path.clone()));
        self.inner.entry(path)
    }

    fn listing(&mut self, path: &NormalPath) -> Option<Vec<String>> {
        self.reads.insert(Read::Listing(path.clone()));
        self.inner.listing(path)
    }

    fn absent(&mut self, path: &NormalPath) -> bool {
        self.reads.insert(Read::Absence(path.clone()));
        self.inner.absent(path)
    }

    fn project(&mut self, path: &ProjectPath) -> Option<Vec<u8>> {
        self.reads.insert(Read::Project(path.clone()));
        self.inner.project(path)
    }

    fn contributions(&mut self, aggregate: &Aggregate) -> Vec<Resource> {
        self.reads.insert(Read::Contributions(aggregate.clone()));
        let contributions = self.inner.contributions(aggregate);
        self.resolved.add(aggregate, &contributions);
        contributions
    }

    fn pin(&mut self, download: &Name) -> Option<[u8; 32]> {
        self.reads.insert(Read::Pin(download.clone()));
        self.inner.pin(download)
    }

    fn download(&mut self, download: &Name) -> Option<Vec<u8>> {
        self.reads.insert(Read::Pin(download.clone()));
        self.inner.download(download)
    }

    fn source_date(&mut self) -> u64 {
        self.reads.insert(Read::SourceDate);
        self.inner.source_date()
    }
}

/// Why a resource was not realised.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// No realiser makes resources of this kind.
    #[error("no realiser makes a resource of the kind {}", .0.word())]
    Unrealised(ResourceKind),
    /// The realisation read what its resource's footprint does not
    /// declare: a read outside the resource's key (decision 0275 point 7).
    #[error(
        "the realiser of the kind {} read what its resource's footprint does not declare: {}",
        kind.word(),
        said(reads)
    )]
    Undeclared {
        /// The kind.
        kind: ResourceKind,
        /// The reads the footprint does not cover, in order.
        reads: Vec<Read>,
    },
    /// The realisation put two entries at one path.
    #[error("the realisation puts two entries at {0}")]
    Twice(NormalPath),
    /// A resource of a kind realised a set at a time, asked for alone:
    /// what it adds is a line of its instance's file, which the rest of the
    /// instance's resources of the kind make with it.
    #[error(
        "a resource of the kind {} is realised with every other its instance declares, never \
         alone",
        .0.word()
    )]
    Alone(ResourceKind),
    /// A set asked to be realised as one kind holds a resource of another.
    #[error(
        "a resource of the kind {} is no resource of the kind {}, the set's",
        found.word(),
        kind.word()
    )]
    Mixed {
        /// The set's kind.
        kind: ResourceKind,
        /// The kind of the resource of another, said in place of the
        /// resource, whose parameters may hold a secret (C-SECRET-1).
        found: ResourceKind,
    },
    /// What the realisation read cannot make the resource: an owner the
    /// composition has no account for, say.
    #[error("{0}")]
    Unmet(String),
    /// The kind's realiser makes no resource of this form
    /// (`crate::realisers::Realiser::makes`).
    #[error("the realiser of the kind {} makes no {form}", kind.word())]
    Form {
        /// The kind.
        kind: ResourceKind,
        /// The form, in words.
        form: &'static str,
    },
}

/// The identifiers of `owner`, read through `view`: `root`'s are 0 by
/// definition and read nothing; any other account's and group's are the
/// accounts' owner's, each a read of that one object (decision 0275 point
/// 2), so that a realisation reads exactly what the footprint derives
/// ([`crate::Resource::footprint`]).
///
/// # Errors
///
/// [`Refusal::Unmet`] for an account or a group the composition does not
/// have, naming it and `path`.
pub(crate) fn owned(
    owner: &Owner,
    path: &NormalPath,
    view: &mut dyn View,
) -> Result<(u32, u32), Refusal> {
    let uid = if owner.user.text() == "root" {
        0
    } else {
        view.account(&owner.user)
            .ok_or_else(|| {
                Refusal::Unmet(format!(
                    "{path} is owned by the account {}, which the composition does not have",
                    owner.user
                ))
            })?
            .uid
    };
    let gid = if owner.group.text() == "root" {
        0
    } else {
        view.group(&owner.group).ok_or_else(|| {
            Refusal::Unmet(format!(
                "{path} belongs to the group {}, which the composition does not have",
                owner.group
            ))
        })?
    };
    Ok((uid, gid))
}

/// Reads as a refusal says them: each as its term, apart by commas.
fn said(reads: &[Read]) -> String {
    reads
        .iter()
        .map(crate::term::text)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The instance a set of resources is declared by, as their realisation
/// names and explains what it writes for them.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instance {
    /// Its name: what the files it has are named after.
    pub name: Name,
    /// Why it declares what it does, said where a file can say it.
    pub reason: Line,
}
