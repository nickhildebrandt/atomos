// SPDX-License-Identifier: Apache-2.0

//! The realisers of a build, one a kind, and each kind's realiser's epoch
//! (decision 0275 point 7, REQ-BUILD-728): the registry a realisation is
//! asked through, written in a module no realiser reaches.
//!
//! A kind's realiser is the function `realise` of the crate's top-level
//! module `realiser_<kind>` -- with that module's `makes`, where it refuses
//! a form of its kind when the plan is made -- against [`crate::realise`]'s
//! types alone ([`crate::realise`] says why). This module holds what
//! dispatches to them -- [`Realiser`], [`SetRealiser`], [`Registered`],
//! [`Realisers`] -- and the table of their epochs, which the crate's build
//! script works out of each such module's reach with `atomos-epoch` and
//! SHA-256 (decision 0007): a realiser that reaches another kind's realiser
//! stops the build, naming both, so that a change to one kind's realiser
//! moves one epoch -- the content key of every resource of that kind
//! ([`crate::key`]), and of no other.
//!
//! **A kind has one entry** ([`Registered`]), and the entry says how the
//! kind is realised (decision 0275, amended 2026-12-28): one resource at a
//! time ([`Realiser`]), or as a set -- every resource of the kind one
//! [`Instance`] declares, together ([`SetRealiser`]) -- for a kind whose
//! resources are the lines of an instance's file, which no resource can
//! write alone: the kernel's parameters and modules first. A set is keyed
//! by [`crate::key::set`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::declaration::Resource;
use crate::footprint::{Footprint, Read};
use crate::node::ResourceKind;
use crate::realise::{Instance, Patch, Recording, Refusal, View};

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

/// The realisation of one kind a set at a time: a pure function of every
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

/// A kind's one entry in the registry: its realiser, in the form the kind
/// is realised in.
pub enum Registered {
    /// One resource at a time.
    One(Box<dyn Realiser>),
    /// Every resource of the kind an instance declares, together.
    Set(Box<dyn SetRealiser>),
}

impl fmt::Debug for Registered {
    /// Its form and its kind: a realiser has nothing else to show.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let form = match self {
            Self::One(_) => "One",
            Self::Set(_) => "Set",
        };
        formatter.debug_tuple(form).field(&self.kind()).finish()
    }
}

impl Registered {
    /// The kind its realiser makes.
    fn kind(&self) -> ResourceKind {
        match self {
            Self::One(realiser) => realiser.kind(),
            Self::Set(realiser) => realiser.kind(),
        }
    }
}

/// A realiser of this crate realised a set at a time, registered for its
/// kind: one match from its kind to the function of its module
/// `realiser_<kind>`, which reaches no other kind's (each its own epoch,
/// decision 0275 point 7). It lives here, in the module no realiser
/// reaches, for that reason.
#[derive(Debug, Clone, Copy)]
enum BuiltSet {
    /// The kernel's parameters, `realiser_sysctl`.
    Sysctl,
    /// The kernel's modules, `realiser_kmod`.
    KernelModule,
}

impl SetRealiser for BuiltSet {
    fn kind(&self) -> ResourceKind {
        match self {
            Self::Sysctl => ResourceKind::Sysctl,
            Self::KernelModule => ResourceKind::KernelModule,
        }
    }

    /// It reads nothing.
    fn realise(
        &self,
        instance: &Instance,
        resources: &[Resource],
        _: &mut dyn View,
    ) -> Result<Patch, Refusal> {
        match self {
            Self::Sysctl => crate::realiser_sysctl::realise(instance, resources),
            Self::KernelModule => crate::realiser_kmod::realise(instance, resources),
        }
    }
}

/// The realisers of a build: one entry a kind.
pub struct Realisers {
    /// Each kind's entry.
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
    /// A unit.
    Unit(&'a crate::resource::Unit),
    /// A drop-in.
    DropIn(&'a crate::resource::DropIn),
    /// An enablement.
    Enablement(&'a crate::resource::Enablement),
    /// An account.
    Account(&'a crate::resource::Account),
    /// A group.
    Group(&'a crate::resource::Group),
    /// An aggregate's owner.
    Owns(&'a crate::resource::Owns),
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
            Resource::Unit(unit) if self.0 == ResourceKind::Unit => Ok(Of::Unit(unit)),
            Resource::DropIn(drop_in) if self.0 == ResourceKind::DropIn => Ok(Of::DropIn(drop_in)),
            Resource::Enablement(enablement) if self.0 == ResourceKind::Enablement => {
                Ok(Of::Enablement(enablement))
            }
            Resource::Account(account) if self.0 == ResourceKind::Account => {
                Ok(Of::Account(account))
            }
            Resource::Group(group) if self.0 == ResourceKind::Group => Ok(Of::Group(group)),
            Resource::Owns(owns) if self.0 == ResourceKind::Owns => Ok(Of::Owns(owns)),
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
            Of::Directory(_)
            | Of::Download(_)
            | Of::Unit(_)
            | Of::DropIn(_)
            | Of::Enablement(_)
            | Of::Account(_)
            | Of::Group(_)
            | Of::Owns(_) => Ok(()),
        }
    }

    fn realise(&self, resource: &Resource, view: &mut dyn View) -> Result<Patch, Refusal> {
        match self.of_its_kind(resource)? {
            Of::File(file) => crate::realiser_file::realise(file, view),
            Of::Directory(directory) => crate::realiser_directory::realise(directory, view),
            Of::Download(download) => crate::realiser_download::realise(download, view),
            Of::Unit(unit) => crate::realiser_unit::realise(unit, view),
            Of::DropIn(drop_in) => crate::realiser_drop_in::realise(drop_in, view),
            Of::Enablement(enablement) => crate::realiser_enablement::realise(enablement, view),
            Of::Account(account) => crate::realiser_account::realise(account, view),
            Of::Group(group) => Ok(crate::realiser_group::realise(group)),
            Of::Owns(owns) => crate::realiser_owns::realise(owns, view),
        }
    }
}

impl Realisers {
    /// The realisers `entries`, one a kind.
    ///
    /// # Errors
    ///
    /// [`TwoRealisers`] where two realise one kind, whatever their forms.
    pub fn new(entries: Vec<Registered>) -> Result<Self, TwoRealisers> {
        let mut by_kind = BTreeMap::new();
        for entry in entries {
            let kind = entry.kind();
            if by_kind.insert(kind, entry).is_some() {
                return Err(TwoRealisers(kind));
            }
        }
        Ok(Self { by_kind })
    }

    /// The realisers this crate holds, one a kind: the file (lines and a
    /// download's bytes), the directory and the download (roadmap M3.139
    /// and M3.144, their first parts), the unit, the drop-in and the
    /// enablement (roadmap M3.142), the account, the group and an
    /// aggregate's owner -- the accounts' composer (roadmap M3.140) --,
    /// each a resource at a time, and the kernel's parameters' and
    /// modules', each a set at a time (roadmap M3.138) -- each the kind of a module `realiser_<kind>` whose epoch
    /// the build script worked out ([`realised`]; a test holds the two
    /// lists to each other). The engine's executor realises through these
    /// a resource at a time (roadmap M15.79); a module's step realises the
    /// kernel's sets through them.
    #[must_use]
    pub fn built() -> Self {
        let one = [
            ResourceKind::File,
            ResourceKind::Directory,
            ResourceKind::Download,
            ResourceKind::Unit,
            ResourceKind::DropIn,
            ResourceKind::Enablement,
            ResourceKind::Account,
            ResourceKind::Group,
            ResourceKind::Owns,
        ]
        .into_iter()
        .map(|kind| Registered::One(Box::new(Built(kind))));
        let set = [BuiltSet::Sysctl, BuiltSet::KernelModule]
            .into_iter()
            .map(|realiser| Registered::Set(Box::new(realiser)));
        Self {
            by_kind: one.chain(set).map(|entry| (entry.kind(), entry)).collect(),
        }
    }

    /// The kinds realised, in order.
    pub fn kinds(&self) -> impl Iterator<Item = ResourceKind> + '_ {
        self.by_kind.keys().copied()
    }

    /// Why [`Realisers::realise`] would not realise `resource`, before
    /// anything is: no realiser makes its kind, its kind is realised a set
    /// at a time ([`Refusal::Alone`]), or its kind's realiser makes no
    /// resource of its form ([`Realiser::makes`]). None for a resource a
    /// realiser makes alone.
    #[must_use]
    pub fn unmade(&self, resource: &Resource) -> Option<Refusal> {
        let kind = resource.kind();
        match self.by_kind.get(&kind) {
            None => Some(Refusal::Unrealised(kind)),
            Some(Registered::Set(_)) => Some(Refusal::Alone(kind)),
            Some(Registered::One(realiser)) => realiser.makes(resource).err(),
        }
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
            reads: recording.reads().clone(),
        })
    }

    /// Realise every resource of `kind` `instance` declares, `resources`,
    /// through `view`: a set's realiser's realisation of them together, or
    /// each realised alone ([`Realisers::realise`]) and their patches
    /// joined; every read recorded and held to the resources' footprints
    /// -- a read is declared where one of them declares it. This is the
    /// one way every kind is asked by instance, whatever its entry's form
    /// (decision 0275, amended 2026-12-28).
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
        let undeclared = recording.undeclared_by_all(&footprints);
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
    use atomos_objects::{Line, Name, NormalPath, SysctlKey, UnitName};

    use super::{Built, BuiltSet, Realiser, Realisers, Registered, epoch_in, realised};
    use crate::declaration::Resource;
    use crate::node::ResourceKind;
    use crate::realise::{Nothing, Refusal};
    use crate::resource::{BootCritical, Directory, Group, Identifier, Mode, Owner, Sysctl};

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
            "a kind the crate realises a set at a time, never a resource at a time"
        );
        assert_eq!(
            Realisers::built().unmade(&sysctl),
            Some(Refusal::Alone(ResourceKind::Sysctl)),
            "the registry says so before the plan hands it to a realiser alone"
        );
        assert_eq!(
            Built(ResourceKind::Directory).makes(&directory()),
            Ok(()),
            "a kind whose realiser makes every form"
        );
        assert_eq!(Built(ResourceKind::Sysctl).kind(), ResourceKind::Sysctl);
    }

    /// Verifies: REQ-BUILD-728, REQ-RESOURCE-39, REQ-RESOURCE-53,
    /// REQ-RESOURCE-63. Technique: equivalence -- the registry the crate
    /// builds against the realisers' modules its build script found.
    /// Oracle: decision 0275 point 7 (one kind, one realiser, the function
    /// `realise` of its module `realiser_<kind>`, whose reach is its epoch):
    /// every kind the crate realises has its module and so its epoch, and
    /// every module its entry, neither list without the other.
    #[test]
    fn the_crate_realises_exactly_the_kinds_whose_realiser_modules_it_has() {
        let mut registered: Vec<&str> =
            Realisers::built().kinds().map(ResourceKind::word).collect();
        registered.sort_unstable();
        let mut found = realised();
        found.sort_unstable();
        assert_eq!(registered, found);
        assert_eq!(
            found,
            [
                "account",
                "directory",
                "download",
                "drop-in",
                "enablement",
                "file",
                "group",
                "kmod",
                "owns",
                "sysctl",
                "unit"
            ]
        );
        assert_eq!(
            format!("{:?}", Registered::Set(Box::new(BuiltSet::Sysctl))),
            "Set(Sysctl)"
        );
    }

    /// Verifies: REQ-RESOURCE-53. Technique: partition -- a resource of
    /// another kind than the realiser's, and one of a kind the crate's
    /// realisers do not make. Oracle: decision 0275 point 7 (one kind, one
    /// realiser): a realiser makes its own kind alone.
    #[test]
    fn a_realiser_of_the_crate_makes_its_own_kind_alone() -> Result<(), atomos_objects::Invalid> {
        let group = Resource::Group(Group {
            name: Name::read("staff")?,
            gid: Identifier::Fixed(50),
        });
        let critical = Resource::BootCritical(BootCritical {
            unit: UnitName::read("sshd.service")?,
        });
        assert_eq!(
            Built(ResourceKind::Unit).realise(&group, &mut Nothing),
            Err(Refusal::Unrealised(ResourceKind::Group))
        );
        assert_eq!(
            Built(ResourceKind::BootCritical).realise(&critical, &mut Nothing),
            Err(Refusal::Unrealised(ResourceKind::BootCritical))
        );
        assert_eq!(
            Built(ResourceKind::Enablement).kind(),
            ResourceKind::Enablement
        );
        Ok(())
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
