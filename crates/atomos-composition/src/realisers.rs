// SPDX-License-Identifier: Apache-2.0

//! The realisers of a build, one a kind, and each kind's realiser's epoch
//! (decision 0275 point 7, REQ-BUILD-728): the registry a realisation is
//! asked through, written in a module no realiser reaches.
//!
//! A kind's realiser is the function `realise` of the crate's top-level
//! module `realiser_<kind>`, against [`crate::realise`]'s types alone
//! ([`crate::realise`] says why). This module holds what dispatches to
//! them -- [`Realiser`], [`Realisers`] -- and the table of their epochs,
//! which the crate's build script works out of each such module's reach
//! with `atomos-epoch` and SHA-256 (decision 0007): a realiser that reaches
//! another kind's realiser stops the build, naming both, so that a change
//! to one kind's realiser moves one epoch -- the content key of every
//! resource of that kind ([`crate::key`]), and of no other.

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
/// resource of that kind to the function `realise` of its module
/// `realiser_<kind>`, which reaches no other kind's (each its own epoch,
/// decision 0275 point 7). It lives here, in the module no realiser
/// reaches, for that reason.
struct Built(ResourceKind);

impl Built {
    /// `resource`, where it is of this realiser's kind.
    ///
    /// # Errors
    ///
    /// [`Refusal::Unrealised`] for a resource of another kind, which this
    /// realiser does not make.
    fn of_its_kind<'a>(&self, resource: &'a Resource) -> Result<&'a Resource, Refusal> {
        let kind = resource.kind();
        if kind == self.0 {
            Ok(resource)
        } else {
            Err(Refusal::Unrealised(kind))
        }
    }
}

impl Realiser for Built {
    fn kind(&self) -> ResourceKind {
        self.0
    }

    fn realise(&self, resource: &Resource, view: &mut dyn View) -> Result<Patch, Refusal> {
        match self.of_its_kind(resource)? {
            Resource::Unit(unit) => crate::realiser_unit::realise(unit, view),
            Resource::DropIn(drop_in) => crate::realiser_drop_in::realise(drop_in, view),
            Resource::Enablement(enablement) => {
                crate::realiser_enablement::realise(enablement, view)
            }
            other => Err(Refusal::Unrealised(other.kind())),
        }
    }
}

impl Realisers {
    /// The realisers this crate holds, one a kind: the unit, the drop-in
    /// and the enablement (roadmap M3.142), each the kind of a module
    /// `realiser_<kind>` whose epoch the build script worked out
    /// ([`realised`]; a test holds the two lists to each other).
    #[must_use]
    pub fn built() -> Self {
        Self {
            by_kind: [
                ResourceKind::Unit,
                ResourceKind::DropIn,
                ResourceKind::Enablement,
            ]
            .into_iter()
            .map(|kind| (kind, Box::new(Built(kind)) as Box<dyn Realiser>))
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
    use std::collections::BTreeSet;

    use atomos_objects::{Aggregate, Name, NormalPath, ProjectPath};

    use super::{Built, Realiser, Realisers, epoch_in, realised};
    use crate::declaration::Resource;
    use crate::node::ResourceKind;
    use crate::realise::{Identifiers, Refusal, View};
    use crate::resource::{Group, Identifier};

    /// A composition of nothing: a realisation of another kind than its
    /// realiser's reads none of it.
    struct Nothing;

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

    /// Verifies: REQ-BUILD-728, REQ-RESOURCE-53. Technique: exhaustive
    /// over the crate's realisers. Oracle: decision 0275 point 7 (each
    /// kind's realiser is its module `realiser_<kind>`, whose epoch the
    /// build script works out): the kinds the crate registers are the
    /// kinds whose modules have an epoch, neither list without the other.
    #[test]
    fn the_crate_s_realisers_are_the_kinds_whose_modules_have_an_epoch() {
        let registered: BTreeSet<&str> =
            Realisers::built().kinds().map(ResourceKind::word).collect();
        let epochs: BTreeSet<&str> = realised().into_iter().collect();
        assert_eq!(registered, epochs);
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
        assert_eq!(
            Built(ResourceKind::Unit).realise(&group, &mut Nothing),
            Err(Refusal::Unrealised(ResourceKind::Group))
        );
        assert_eq!(
            Built(ResourceKind::Group).realise(&group, &mut Nothing),
            Err(Refusal::Unrealised(ResourceKind::Group))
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
