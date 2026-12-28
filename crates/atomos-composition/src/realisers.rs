// SPDX-License-Identifier: Apache-2.0

//! The realisers of a build, one a kind, and each kind's realiser's epoch
//! (decision 0275 point 7, REQ-BUILD-728): the registry a realisation is
//! asked through, written in a module no realiser reaches.
//!
//! A kind's realiser is the function `realise` of the crate's top-level
//! module `realiser_<kind>` -- with that module's `makes`, where it refuses
//! a form of its kind when the plan is made -- against [`crate::realise`]'s
//! types alone ([`crate::realise`] says why). This module holds what
//! dispatches to them -- [`Realiser`], [`Realisers`] -- and the table of
//! their epochs, which the crate's build script works out of each such
//! module's reach with `atomos-epoch` and SHA-256 (decision 0007): a
//! realiser that reaches another kind's realiser stops the build, naming
//! both, so that a change to one kind's realiser moves one epoch -- the
//! content key of every resource of that kind ([`crate::key`]), and of no
//! other.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::declaration::Resource;
use crate::footprint::Read;
use crate::node::ResourceKind;
use crate::realise::{Patch, Recording, Refusal, View};

/// The generated table of every realiser's epoch.
mod generated {
    include!(concat!(env!("OUT_DIR"), "/realisers.rs"));
}

/// The epoch of the realiser of `kind`: the SHA-256 of everything its
/// module reaches -- its own code, this crate's modules it uses, the
/// crates beneath, the toolchain and the package version -- with the
/// kind's word taken in last. None for a kind no realiser makes yet.
#[must_use]
pub fn epoch(kind: ResourceKind) -> Option<[u8; 32]> {
    epoch_in(generated::EPOCHS, kind)
}

/// The epoch `table` holds for the realiser of `kind`, by its word.
fn epoch_in(table: &[(&str, [u8; 32])], kind: ResourceKind) -> Option<[u8; 32]> {
    table
        .iter()
        .find(|(word, _)| *word == kind.word())
        .map(|(_, epoch)| *epoch)
}

/// The kinds' words whose realisers the build script found, in their
/// order: each a realiser module's `realiser_<kind>`.
#[must_use]
pub fn realised() -> Vec<&'static str> {
    generated::EPOCHS.iter().map(|(word, _)| *word).collect()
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
    fn makes(&self, _resource: &Resource) -> Result<(), Refusal> {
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

/// A realiser of this crate, registered for its kind: one match from a
/// resource of that kind to the functions of its module `realiser_<kind>`,
/// which reaches no other kind's (each its own epoch, decision 0275 point
/// 7). It lives here, in the module no realiser reaches, for that reason.
struct Built(ResourceKind);

/// A resource of a kind this crate realises, as its kind's parameters.
enum Of<'a> {
    /// A file.
    File(&'a crate::resource::File),
    /// A directory.
    Directory(&'a crate::resource::Directory),
    /// A download.
    Download(&'a crate::resource::Download),
}

impl Built {
    /// `resource`'s parameters, where it is of this realiser's kind.
    ///
    /// # Errors
    ///
    /// [`Refusal::Unrealised`] for a resource of another kind, or of a kind
    /// no module of this crate realises: each realiser makes its own kind
    /// alone.
    fn of_its_kind<'a>(&self, resource: &'a Resource) -> Result<Of<'a>, Refusal> {
        match resource {
            Resource::File(file) if self.0 == ResourceKind::File => Ok(Of::File(file)),
            Resource::Directory(directory) if self.0 == ResourceKind::Directory => {
                Ok(Of::Directory(directory))
            }
            Resource::Download(download) if self.0 == ResourceKind::Download => {
                Ok(Of::Download(download))
            }
            other => Err(Refusal::Unrealised(other.kind())),
        }
    }
}

impl Realiser for Built {
    fn kind(&self) -> ResourceKind {
        self.0
    }

    fn makes(&self, resource: &Resource) -> Result<(), Refusal> {
        match self.of_its_kind(resource)? {
            Of::File(file) => crate::realiser_file::makes(file),
            Of::Directory(_) | Of::Download(_) => Ok(()),
        }
    }

    fn realise(&self, resource: &Resource, view: &mut dyn View) -> Result<Patch, Refusal> {
        match self.of_its_kind(resource)? {
            Of::File(file) => crate::realiser_file::realise(file, view),
            Of::Directory(directory) => crate::realiser_directory::realise(directory, view),
            Of::Download(download) => crate::realiser_download::realise(download, view),
        }
    }
}

impl Realisers {
    /// The realisers this crate holds, one a kind: the file (lines and a
    /// download's bytes), the directory and the download (roadmap M3.139
    /// and M3.144, their first parts), each the kind of a module
    /// `realiser_<kind>` whose epoch the build script worked out
    /// ([`realised`]; a test holds the two lists to each other). The
    /// engine's executor realises through these (roadmap M15.79).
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
            reads: recording.reads().clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use atomos_objects::{Line, Name, NormalPath, SysctlKey};

    use super::{Built, Realiser, Realisers, epoch_in, realised};
    use crate::declaration::Resource;
    use crate::node::ResourceKind;
    use crate::realise::Refusal;
    use crate::resource::{Directory, Mode, Owner, Sysctl};

    /// A directory, root's.
    fn directory() -> Resource {
        Resource::Directory(Directory {
            path: NormalPath::read("/srv/www")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            mode: Mode::new(0o755).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            owner: Owner {
                user: Name::read("root")
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                group: Name::read("root")
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            },
            exclusive: false,
        })
    }

    /// Verifies: REQ-RESOURCE-39. Technique: boundary -- the crate's
    /// realiser of one kind handed a resource of another, of a kind none of
    /// its modules makes and of one another of them makes. Oracle: the
    /// `Realiser` contract and `Refusal::Unrealised` (a kind no realiser
    /// makes): each realiser makes its own kind alone, should it be asked
    /// past `Realisers`, which hands it its own kind alone -- and says so
    /// when the plan asks, before anything is read.
    #[test]
    fn the_crate_s_realiser_makes_its_own_kind_alone() {
        let sysctl = Resource::Sysctl(Sysctl {
            key: SysctlKey::read("net.ipv4.ip_forward")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            value: Line::read("1").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        });
        assert_eq!(
            Built(ResourceKind::File).makes(&sysctl),
            Err(Refusal::Unrealised(ResourceKind::Sysctl))
        );
        assert_eq!(
            Built(ResourceKind::File).makes(&directory()),
            Err(Refusal::Unrealised(ResourceKind::Directory)),
            "a kind another of the crate's realisers makes"
        );
        assert_eq!(
            Built(ResourceKind::Sysctl).makes(&sysctl),
            Err(Refusal::Unrealised(ResourceKind::Sysctl)),
            "a kind none of the crate's modules makes"
        );
        assert_eq!(
            Built(ResourceKind::Directory).makes(&directory()),
            Ok(()),
            "a kind whose realiser makes every form"
        );
        assert_eq!(Built(ResourceKind::Sysctl).kind(), ResourceKind::Sysctl);
    }

    /// Verifies: REQ-BUILD-728, REQ-RESOURCE-39. Technique: equivalence --
    /// the registry the crate builds against the realisers' modules its
    /// build script found. Oracle: decision 0275 point 7 (one kind, one
    /// realiser, the function `realise` of its module `realiser_<kind>`,
    /// whose reach is its epoch): every kind the crate realises has its
    /// module and so its epoch, and every module its entry.
    #[test]
    fn the_crate_realises_exactly_the_kinds_whose_realiser_modules_it_has() {
        let mut registered: Vec<&str> =
            Realisers::built().kinds().map(ResourceKind::word).collect();
        registered.sort_unstable();
        let mut found = realised();
        found.sort_unstable();
        assert_eq!(registered, found);
        assert_eq!(found, ["directory", "download", "file"]);
    }

    /// Verifies: REQ-BUILD-728. Technique: partition -- a kind the table
    /// holds and one it does not. Oracle: decision 0275 point 7 (a
    /// resource's key is its realiser's epoch, found by its kind's word; a
    /// kind no realiser makes has none).
    #[test]
    fn a_kind_s_epoch_is_the_one_its_word_names_in_the_table() {
        let table = [("unit", [1; 32]), ("sysctl", [2; 32])];
        assert_eq!(epoch_in(&table, ResourceKind::Unit), Some([1; 32]));
        assert_eq!(epoch_in(&table, ResourceKind::Command), None);
    }
}
