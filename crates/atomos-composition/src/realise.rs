// SPDX-License-Identifier: Apache-2.0

//! Realisation: each kind of resource made into the entries of an image's
//! tree by a pure function of its parameters and what it reads (decision
//! 0275 points 1 and 7), and every read held to the resource's footprint
//! (the primitivesplan study §2.4).
//!
//! A kind is realised one resource at a time ([`Realiser`]), or a set at a
//! time ([`SetRealiser`]): every resource of the kind one [`Instance`]
//! declares, together -- for a kind whose resources one instance's file
//! holds, which no resource can write alone (decision 0275, amended
//! 2026-12-28: the kernel's parameters and modules first, then the rows
//! M3.139 to M3.144 whose files an instance's lines make). Either is
//! registered by its kind in [`Realisers`], one realiser a kind, and asked
//! through it.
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
use crate::kernel_files::KernelFiles;
use crate::name::{Line, Name, ProjectPath};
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

    /// This patch and `other`'s entries.
    ///
    /// # Errors
    ///
    /// [`Refusal::Twice`] where both have an entry at one path.
    fn joined(self, other: Self) -> Result<Self, Refusal> {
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

    fn source_date(&mut self) -> u64 {
        0
    }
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
    #[error("{resource} is no resource of the kind {}, the set's", kind.word())]
    Mixed {
        /// The set's kind.
        kind: ResourceKind,
        /// The resource of another, as its canonical text.
        resource: String,
    },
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

/// The instance a set of resources is declared by, as their realisation
/// names and explains what it writes for them.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instance {
    /// Its name: what the files it has are named after.
    pub name: Name,
    /// Why it declares what it does, said where a file can say it.
    pub reason: Line,
}

/// The realisation of a kind a set at a time: a pure function of every
/// resource of the kind one instance declares, the instance, and what it
/// reads through its view -- for a kind whose resources are the lines of
/// an instance's file (decision 0275, amended 2026-12-28).
pub trait SetRealiser: Sync {
    /// The kind it realises.
    fn kind(&self) -> ResourceKind;

    /// The entries `resources`, each of [`SetRealiser::kind`] and all
    /// `instance`'s, add to the tree together, reading the composition
    /// through `view` alone; nothing for no resource.
    ///
    /// # Errors
    ///
    /// [`Refusal`], where the resources cannot be made together.
    fn realise(
        &self,
        instance: &Instance,
        resources: &[Resource],
        view: &mut dyn View,
    ) -> Result<Patch, Refusal>;
}

/// A kind's realiser, as it is registered.
enum Registered {
    /// One resource at a time.
    One(Box<dyn Realiser>),
    /// An instance's resources at a time.
    Set(Box<dyn SetRealiser>),
}

/// The realisers of a build: one a kind.
pub struct Realisers {
    /// Each realiser, by its kind.
    by_kind: BTreeMap<ResourceKind, Registered>,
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
        realisers
            .into_iter()
            .try_fold(Self::none(), |realisers, realiser| {
                realisers.registered(realiser.kind(), Registered::One(realiser))
            })
    }

    /// No realiser.
    fn none() -> Self {
        Self {
            by_kind: BTreeMap::new(),
        }
    }

    /// These realisers and `realiser`, a set at a time.
    ///
    /// # Errors
    ///
    /// [`TwoRealisers`] where one of these realises its kind already.
    pub fn with_set(self, realiser: Box<dyn SetRealiser>) -> Result<Self, TwoRealisers> {
        self.registered(realiser.kind(), Registered::Set(realiser))
    }

    /// These realisers and `realiser`, of `kind`.
    fn registered(
        mut self,
        kind: ResourceKind,
        realiser: Registered,
    ) -> Result<Self, TwoRealisers> {
        if self.by_kind.insert(kind, realiser).is_some() {
            return Err(TwoRealisers(kind));
        }
        Ok(self)
    }

    /// Every realiser this crate has, each registered by its kind, of a
    /// kind of its own: the kernel's parameters' and modules'
    /// ([`KernelFiles`]). Each build row
    /// of decision 0275 (M3.138 to M3.144) adds its kinds' here.
    #[must_use]
    pub fn built() -> Self {
        Self {
            by_kind: KernelFiles::EVERY
                .into_iter()
                .map(|files| (files.kind(), Registered::Set(Box::new(files))))
                .collect(),
        }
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
    /// [`Refusal::Alone`] for a kind realised a set at a time
    /// ([`Realisers::realise_set`]), [`Refusal::Undeclared`] for a
    /// realisation that read what the footprint does not cover, whatever it
    /// made, and the realiser's own refusal.
    pub fn realise(&self, resource: &Resource, view: &mut dyn View) -> Result<Realised, Refusal> {
        let kind = resource.kind();
        let realiser = match self.by_kind.get(&kind) {
            None => return Err(Refusal::Unrealised(kind)),
            Some(Registered::Set(_)) => return Err(Refusal::Alone(kind)),
            Some(Registered::One(realiser)) => realiser,
        };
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

    /// Realise every resource of `kind` `instance` declares, `resources`,
    /// through `view`: a set realiser's realisation of them together, or
    /// each realised alone ([`Realisers::realise`]) and their patches
    /// joined; every read recorded and held to the resources' footprints
    /// -- a read is declared where one of them declares it. This is the
    /// one entry every kind is asked through by instance (decision 0275,
    /// amended 2026-12-28).
    ///
    /// # Errors
    ///
    /// [`Refusal::Mixed`] for a resource of another kind,
    /// [`Refusal::Unrealised`] for a kind no realiser makes,
    /// [`Refusal::Undeclared`] for a realisation that read what no
    /// footprint of the set covers, whatever it made, [`Refusal::Twice`]
    /// for two resources realised alone at one path, and the realiser's
    /// own refusal.
    pub fn realise_set(
        &self,
        instance: &Instance,
        kind: ResourceKind,
        resources: &[Resource],
        view: &mut dyn View,
    ) -> Result<Realised, Refusal> {
        if let Some(other) = resources.iter().find(|resource| resource.kind() != kind) {
            return Err(Refusal::Mixed {
                kind,
                resource: other.canonical(),
            });
        }
        let realiser = match self.by_kind.get(&kind) {
            None => return Err(Refusal::Unrealised(kind)),
            Some(Registered::One(_)) => {
                return resources.iter().try_fold(
                    Realised {
                        patch: Patch::new(),
                        reads: BTreeSet::new(),
                    },
                    |mut realised, resource| {
                        let alone = self.realise(resource, view)?;
                        realised.reads.extend(alone.reads);
                        realised.patch = realised.patch.joined(alone.patch)?;
                        Ok(realised)
                    },
                );
            }
            Some(Registered::Set(realiser)) => realiser,
        };
        let mut recording = Recording::new(view);
        let made = realiser.realise(instance, resources, &mut recording);
        let footprints: Vec<Footprint> = resources.iter().map(Resource::footprint).collect();
        let undeclared: Vec<Read> = recording
            .reads
            .iter()
            .filter(|read| !footprints.iter().any(|footprint| footprint.covers(read)))
            .cloned()
            .collect();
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
