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
//! input or output could not promise that. [`Realisers::built`] gathers
//! them, each kind's the function `realise` of its module
//! `realiser_<kind>`, which reaches no other kind's. `atomos-modulekit`,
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

    /// The bytes the lock pins a download to ([`Read::Pin`] again: what
    /// the pin's digest names, held to it on every read), or none where the
    /// lock pins none or the bytes the build has are not the pinned ones.
    /// The same read as [`View::pin`], since the digest decides the bytes.
    fn download(&mut self, download: &Name) -> Option<Vec<u8>>;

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
    /// What the realisation read cannot make the resource: an owner the
    /// composition has no account for, say.
    #[error("{0}")]
    Unmet(String),
    /// The kind's realiser makes no resource of this form: a file whose
    /// content is a template, say, which that form's own realiser makes
    /// (roadmap M3.139).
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
/// have.
pub(crate) fn owned(
    owner: &crate::resource::Owner,
    view: &mut dyn View,
) -> Result<(u32, u32), Refusal> {
    let uid = if owner.user.text() == "root" {
        0
    } else {
        view.account(&owner.user)
            .ok_or_else(|| Refusal::Unmet(format!("no account {} owns it", owner.user.text())))?
            .uid
    };
    let gid = if owner.group.text() == "root" {
        0
    } else {
        view.group(&owner.group)
            .ok_or_else(|| Refusal::Unmet(format!("no group {} owns it", owner.group.text())))?
    };
    Ok((uid, gid))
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

    /// Whether it makes `resource`, one of [`Realiser::kind`], in the form
    /// it has: asked when the plan is made, before anything is realised,
    /// so that a resource of a form no realiser makes is refused then. A
    /// realiser makes every form of its kind unless it says otherwise.
    ///
    /// # Errors
    ///
    /// [`Refusal::Form`] for a form it does not make.
    fn makes(&self, resource: &Resource) -> Result<(), Refusal> {
        let _ = resource;
        Ok(())
    }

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

/// A realiser of this crate, registered for its kind: one match from the
/// resource to the function `realise` of its kind's module
/// `realiser_<kind>`, which reaches no other kind's (each its own epoch,
/// decision 0275 point 7).
struct Built(ResourceKind);

impl Realiser for Built {
    fn kind(&self) -> ResourceKind {
        self.0
    }

    fn makes(&self, resource: &Resource) -> Result<(), Refusal> {
        match resource {
            Resource::File(file) => crate::realiser_file::makes(file),
            _ => Ok(()),
        }
    }

    fn realise(&self, resource: &Resource, view: &mut dyn View) -> Result<Patch, Refusal> {
        match resource {
            Resource::File(file) => crate::realiser_file::realise(file, view),
            Resource::Directory(directory) => crate::realiser_directory::realise(directory, view),
            Resource::Download(download) => crate::realiser_download::realise(download, view),
            other => Err(Refusal::Unrealised(other.kind())),
        }
    }
}

impl Realisers {
    /// The realisers this crate holds, one a kind it realises: the file
    /// (lines and a download's bytes), the directory and the download
    /// (roadmap M3.139 and M3.144, their first parts). The engine's
    /// executor realises through these (roadmap M15.79).
    #[must_use]
    pub fn built() -> Self {
        Self {
            by_kind: [
                ResourceKind::File,
                ResourceKind::Directory,
                ResourceKind::Download,
            ]
            .into_iter()
            .map(|kind| Box::new(Built(kind)) as Box<dyn Realiser>)
            .map(|realiser| (realiser.kind(), realiser))
            .collect(),
        }
    }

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

    /// Why `resource` would not be realised, before anything is: no
    /// realiser makes its kind, or its kind's realiser makes no resource of
    /// its form ([`Realiser::makes`]). None for a resource a realiser makes.
    #[must_use]
    pub fn unmade(&self, resource: &Resource) -> Option<Refusal> {
        let kind = resource.kind();
        match self.by_kind.get(&kind) {
            None => Some(Refusal::Unrealised(kind)),
            Some(realiser) => realiser.makes(resource).err(),
        }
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

#[cfg(test)]
mod tests {
    use super::{Built, Identifiers, Realiser, Refusal, View};
    use crate::declaration::Resource;
    use crate::name::{Line, Name, ProjectPath, SysctlKey};
    use crate::node::ResourceKind;
    use crate::object::Aggregate;
    use crate::path::NormalPath;
    use crate::resource::Sysctl;

    /// A view that is never asked: a realiser handed a kind it does not
    /// make refuses before it reads.
    struct Unasked;

    impl View for Unasked {
        fn account(&mut self, _: &Name) -> Option<Identifiers> {
            panic!("asked")
        }

        fn group(&mut self, _: &Name) -> Option<u32> {
            panic!("asked")
        }

        fn path(&mut self, _: &NormalPath) -> Option<[u8; 32]> {
            panic!("asked")
        }

        fn listing(&mut self, _: &NormalPath) -> Option<Vec<String>> {
            panic!("asked")
        }

        fn absent(&mut self, _: &NormalPath) -> bool {
            panic!("asked")
        }

        fn project(&mut self, _: &ProjectPath) -> Option<Vec<u8>> {
            panic!("asked")
        }

        fn contributions(&mut self, _: &Aggregate) -> Vec<Resource> {
            panic!("asked")
        }

        fn pin(&mut self, _: &Name) -> Option<[u8; 32]> {
            panic!("asked")
        }

        fn download(&mut self, _: &Name) -> Option<Vec<u8>> {
            panic!("asked")
        }

        fn source_date(&mut self) -> u64 {
            panic!("asked")
        }
    }

    /// Verifies: REQ-RESOURCE-39. Technique: boundary -- the crate's
    /// realiser handed a kind none of its modules makes. Oracle: the
    /// `Realiser` contract and `Refusal::Unrealised` (a kind no realiser
    /// makes): it is refused as unrealised, reading nothing, should it be
    /// asked past `Realisers`, which hands it its own kinds alone.
    #[test]
    fn the_crate_s_realiser_handed_a_kind_it_does_not_make_refuses_it_reading_nothing() {
        let sysctl = Resource::Sysctl(Sysctl {
            key: SysctlKey::read("net.ipv4.ip_forward")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            value: Line::read("1").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        });
        assert_eq!(
            Built(ResourceKind::File).realise(&sysctl, &mut Unasked),
            Err(Refusal::Unrealised(ResourceKind::Sysctl))
        );
    }
}
