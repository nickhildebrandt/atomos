// SPDX-License-Identifier: Apache-2.0

//! What the extractor gives the package module ([decision 0055]).
//!
//! **The extractor** is atomos's own half of installing a Debian package:
//! it works out which packages, fetches them, holds each to the SHA-256 the
//! verified index names, keeps them in the content-addressed cache and puts
//! them in the order dpkg needs. dpkg is the other half: it installs every
//! one of them, maintainer scripts and triggers included, in the build
//! sandbox. Between the two, the extractor lays one thing itself: the files
//! of the essential packages, so that a tree with nothing in it has the
//! shell and the dpkg that install them for real -- as debootstrap and
//! mmdebstrap lay theirs ([`Packages::extract`]).
//!
//! The engine has the indexes and the cache, and a module may reach neither
//! (§5): so this is the interface and the engine has the implementation, as
//! for [`crate::sandbox`] and [`crate::facility`].
//!
//! [decision 0055]: ../../../docs/decisions/0055-packages-extracted-and-installed-by-dpkg.md

use crate::rootfs::Rootfs;
use crate::sandbox::{Refusal, Wanted};

/// One package the extractor chose, as the verified indexes name it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chosen {
    /// Its name.
    pub name: String,
    /// Its version, as Debian writes it.
    pub version: String,
    /// The architecture it is built for, or `all`.
    pub architecture: String,
    /// Its file: where the archive has it, the name it is handed to dpkg
    /// under, and its size -- what [`crate::sandbox::Sandbox::fetch`] takes.
    pub file: Wanted,
}

/// The packages of a root filesystem, in the order dpkg installs them
/// (debootstrap's and mmdebstrap's).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Root {
    /// Every package `Essential: yes` names and what it needs, within the
    /// set: laid first as files, then installed by one `dpkg --install`
    /// that takes no dependency for granted, since the files of the rest of
    /// them are there already.
    pub essential: Vec<Chosen>,
    /// The rest of `Priority: required` and what it needs, each batch one
    /// `dpkg --install` after the one before it ([`Packages::resolve`]).
    pub rest: Vec<Vec<Chosen>>,
}

/// Which of Debian's packages a root starts from, before any is named:
/// mmdebstrap's variants of the same names, as Debian's own fields choose
/// them -- `Essential: yes` and `Priority: required` -- and nothing of apt's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Variant {
    /// Every package `Essential: yes` names, and what it needs: the least
    /// dpkg installs a package into, and what a build environment starts
    /// from, its tools named on top.
    Essential,
    /// [`Variant::Essential`], and every package `Priority: required` names
    /// and what it needs: debootstrap's `minbase`, what Debian's container
    /// images hold, and what every image starts from.
    Required,
}

impl Variant {
    /// Its name, as mmdebstrap's `--variant` takes it, and as a message and
    /// a key say it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Essential => "essential",
            Self::Required => "required",
        }
    }

    /// Whether a package of `essential` and `priority`, as its index names
    /// them, is one the variant starts from.
    #[must_use]
    pub fn starts_from(self, essential: bool, priority: &str) -> bool {
        essential || (self == Self::Required && priority == "required")
    }
}

impl Root {
    /// Every package of it, the essential first.
    pub fn all(&self) -> impl Iterator<Item = &Chosen> {
        self.essential.iter().chain(self.rest.iter().flatten())
    }
}

/// What the engine gives the package module: which packages, and in which
/// order ([decision 0055]).
///
/// [decision 0055]: ../../../docs/decisions/0055-packages-extracted-and-installed-by-dpkg.md
pub trait Packages: Sync {
    /// The packages of a root filesystem of `variant`: Debian's packages
    /// it starts from, as the lock list's state of the archive names them,
    /// and what they need.
    ///
    /// # Errors
    ///
    /// [`Refusal`], naming a relationship nothing in the indexes satisfies.
    fn root(&self, variant: Variant) -> Result<Root, Refusal>;

    /// What installing `names` into `held` installs: each package not
    /// there yet, or there at an older version than the indexes name, with
    /// what it needs that `held` does not satisfy -- in batches, each one
    /// `dpkg --install`, a batch's `Pre-Depends` configured by the batches
    /// before it and its `Depends` within it or before it.
    ///
    /// # Errors
    ///
    /// [`Refusal`], naming a package no index names or a relationship
    /// nothing satisfies.
    fn resolve(&self, held: &Rootfs, names: &[String]) -> Result<Vec<Vec<Chosen>>, Refusal>;

    /// Lay the files `packages` hold into `image` as their `data.tar` has
    /// them, the paths through the links they ship, and answer every path
    /// laid: what dpkg starts from in a tree that has nothing yet. Each
    /// package is read from where [`crate::sandbox::Sandbox::fetch`] handed
    /// it over, held to its SHA-256 again.
    ///
    /// # Errors
    ///
    /// [`Refusal`], naming a package that was not handed over, does not read,
    /// or holds what no tree can.
    fn extract(&self, image: &mut Rootfs, packages: &[Chosen]) -> Result<Vec<String>, Refusal>;
}

/// A package atomos built itself and a module installed, as the build's
/// record names it: by the SHA-256 of its `.deb` and the source it was built
/// from, where a package of the archive's is named by the index's SHA-256 and
/// its address there (Q-084). Noted through
/// [`Rootfs::note_built`](crate::rootfs::Rootfs::note_built), beside the
/// tree and never in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Built {
    /// Its name, as its control file gives it.
    pub name: String,
    /// Its version, as its control file gives it, the epoch included.
    pub version: String,
    /// The architecture it is built for, as its control file gives it.
    pub architecture: String,
    /// The SHA-256 of its `.deb`, in lowercase hexadecimal.
    pub sha256: String,
    /// The address of the source it was built from, which the module that
    /// built it pins by its digest.
    pub source: String,
}

/// A directory made where no package laid one, as a package's archive is laid
/// into the image: one a member's path passes through, below a symbolic link
/// -- laid by that package or by one before it -- whose target names nothing
/// there yet. Made as a write makes the directories on its way, with the mode
/// of a directory nobody described, and noted through
/// [`Rootfs::note_implied`](crate::rootfs::Rootfs::note_implied), beside the
/// tree and never in it, for the build to say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Implied {
    /// The package whose member's path passes through it.
    pub package: String,
    /// That member's path, as the archive names it, without its `./`.
    pub member: String,
    /// Where the link that names nothing is, as the image keys it.
    pub link: String,
    /// What the link names, as it is written.
    pub target: String,
    /// Where the directory was made, as the image keys it.
    pub directory: String,
}

#[cfg(test)]
mod tests {
    use super::Variant;

    /// Partition of a package by its two fields: essential or not, and each
    /// priority Debian writes, the boundary being `required` against the
    /// next one down, `important`.
    #[test]
    fn a_variant_starts_from_what_its_fields_name_and_nothing_below_them() {
        for priority in ["required", "important", "standard", "optional", "extra", ""] {
            assert!(Variant::Essential.starts_from(true, priority), "{priority}");
            assert!(Variant::Required.starts_from(true, priority), "{priority}");
            assert!(
                !Variant::Essential.starts_from(false, priority),
                "{priority}"
            );
            assert_eq!(
                Variant::Required.starts_from(false, priority),
                priority == "required",
                "{priority}"
            );
        }
    }

    #[test]
    fn a_variant_is_named_as_mmdebstrap_names_it() {
        assert_eq!(Variant::Essential.word(), "essential");
        assert_eq!(Variant::Required.word(), "required");
    }
}
