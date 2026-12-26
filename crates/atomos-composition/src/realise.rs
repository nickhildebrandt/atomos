// SPDX-License-Identifier: Apache-2.0

//! Realisation: each kind of resource made into the entries of an image's
//! tree by a pure function of its parameters and what it reads (decision
//! 0275 points 1 and 7), and every read held to the resource's footprint
//! (the primitivesplan study §2.4).
//!
//! A realiser reaches the composition through one door, its [`View`]:
//! every read a realiser can make is one method there, and each method is
//! one [`Read`] of the vocabulary. [`Realisers::realise`] is the one entry
//! a realisation is asked through -- the engine's executor's (roadmap
//! M15.79) -- and it hands the realiser a [`Recording`] of the view and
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
//! input or output could not promise that. `atomos-modulekit`,
//! `atomos-modules` and the engine depend on this crate, and it on none of
//! them; what a base module decides (§5a) stays in the base module.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::declaration::Resource;
use crate::footprint::{Footprint, Read};
use crate::name::{Name, ProjectPath};
use crate::node::ResourceKind;
use crate::object::{Aggregate, Object};
use crate::path::{NormalPath, TreePath};
use crate::resource::Mode;

/// What one entry of a patch is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    /// A file, with its bytes.
    File(Vec<u8>),
    /// A directory.
    Directory,
    /// A symbolic link, with its target as written into the link.
    Link(TreePath),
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
}

/// An account's identifiers, as the accounts' owner gave them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identifiers {
    /// Its user identifier.
    pub uid: u32,
    /// Its own group's identifier.
    pub gid: u32,
}

/// What a realiser may read of the composition it realises in: one method
/// for each kind of [`Read`] a computed realisation makes, so that no read
/// has a second door. The whole tree ([`Read::Tree`]) and a recipe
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

    /// The names in the directory at `path` ([`Read::Listing`]), in their
    /// order, or none where it is no directory.
    fn listing(&mut self, path: &NormalPath) -> Option<Vec<String>>;

    /// Whether nothing is at `path` ([`Read::Absence`]).
    fn absent(&mut self, path: &NormalPath) -> bool;

    /// A file of the project ([`Read::Project`]).
    fn project(&mut self, path: &ProjectPath) -> Option<Vec<u8>>;

    /// Every contribution to an aggregate ([`Read::Contributions`]), in the
    /// catalogue's order: what its owner composes.
    fn contributions(&mut self, aggregate: &Aggregate) -> Vec<Resource>;

    /// The SHA-256 the lock pins a download's bytes to ([`Read::Pin`]).
    fn pin(&mut self, download: &Name) -> Option<[u8; 32]>;

    /// The build's `SOURCE_DATE_EPOCH` ([`Read::SourceDate`]).
    fn source_date(&mut self) -> u64;
}

/// A view that records every read made through it, as the [`Read`] it is:
/// the honesty oracle every realisation runs through ([`Realisers::realise`]).
pub struct Recording<'view> {
    /// The view read through.
    inner: &'view mut dyn View,
    /// What was read, each once.
    reads: BTreeSet<Read>,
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
        }
    }

    /// What was read, each once.
    #[must_use]
    pub fn reads(&self) -> &BTreeSet<Read> {
        &self.reads
    }

    /// What was read that `footprint` does not cover, in order: nothing,
    /// for an honest realisation.
    #[must_use]
    pub fn undeclared(&self, footprint: &Footprint) -> Vec<Read> {
        self.reads
            .iter()
            .filter(|read| !footprint.covers(read))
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
        self.inner.contributions(aggregate)
    }

    fn pin(&mut self, download: &Name) -> Option<[u8; 32]> {
        self.reads.insert(Read::Pin(download.clone()));
        self.inner.pin(download)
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
    /// What the realisation read cannot make the resource: an owner the
    /// composition has no account for, say.
    #[error("{0}")]
    Unmet(String),
}

/// Reads as a refusal says them: each as its term, apart by commas.
fn said(reads: &[Read]) -> String {
    reads
        .iter()
        .map(|read| crate::term::Termed::term(read).text())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The realisation of one kind of resource: a pure function of the
/// resource and what it reads through its view.
pub trait Realiser: Sync {
    /// The kind it realises.
    fn kind(&self) -> ResourceKind;

    /// The entries `resource`, one of [`Realiser::kind`], adds to the tree,
    /// reading the composition through `view` alone.
    ///
    /// # Errors
    ///
    /// [`Refusal`], where what it reads cannot make the resource.
    fn realise(&self, resource: &Resource, view: &mut dyn View) -> Result<Patch, Refusal>;
}

/// The realisers of a build: one a kind.
pub struct Realisers {
    /// Each realiser, by its kind.
    by_kind: BTreeMap<ResourceKind, Box<dyn Realiser>>,
}

impl fmt::Debug for Realisers {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Realisers")
            .field("kinds", &self.by_kind.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// A second realiser of a kind one realises already.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("two realisers make the kind {}: one kind, one realiser", .0.word())]
pub struct TwoRealisers(pub ResourceKind);

/// A realisation: its patch, and what it read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Realised {
    /// What it adds to the tree.
    pub patch: Patch,
    /// What it read, each covered by its resource's footprint: the reads
    /// whose content enters its key.
    pub reads: BTreeSet<Read>,
}

impl Realisers {
    /// The realisers `realisers`, one a kind.
    ///
    /// # Errors
    ///
    /// [`TwoRealisers`] where two realise one kind.
    pub fn new(realisers: Vec<Box<dyn Realiser>>) -> Result<Self, TwoRealisers> {
        let mut by_kind = BTreeMap::new();
        for realiser in realisers {
            let kind = realiser.kind();
            if by_kind.insert(kind, realiser).is_some() {
                return Err(TwoRealisers(kind));
            }
        }
        Ok(Self { by_kind })
    }

    /// The kinds realised, in order.
    pub fn kinds(&self) -> impl Iterator<Item = ResourceKind> + '_ {
        self.by_kind.keys().copied()
    }

    /// Realise `resource` through `view`: its kind's realiser, every read
    /// recorded and held to the resource's derived footprint.
    ///
    /// # Errors
    ///
    /// [`Refusal::Unrealised`] for a kind no realiser makes,
    /// [`Refusal::Undeclared`] for a realisation that read what the
    /// footprint does not cover, whatever it made, and the realiser's own
    /// refusal.
    pub fn realise(&self, resource: &Resource, view: &mut dyn View) -> Result<Realised, Refusal> {
        let kind = resource.kind();
        let realiser = self.by_kind.get(&kind).ok_or(Refusal::Unrealised(kind))?;
        let mut recording = Recording::new(view);
        let made = realiser.realise(resource, &mut recording);
        let undeclared = recording.undeclared(&resource.footprint());
        if !undeclared.is_empty() {
            return Err(Refusal::Undeclared {
                kind,
                reads: undeclared,
            });
        }
        Ok(Realised {
            patch: made?,
            reads: recording.reads,
        })
    }
}
