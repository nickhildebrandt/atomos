// SPDX-License-Identifier: Apache-2.0

//! A kernel's build ([`super::Build::Kernel`]): the fragments of its
//! configuration, which the line carries, read as one at least and each
//! named once, and the directories of the modules only the tests load.

use serde::Deserialize;

use super::{ReleasePath, Switch, Unbuildable, Written};
use crate::value::{Sha256, Word};

/// The kernel's build: the fragments of its configuration, which the line
/// carries, and the switches set after them.
///
/// A kernel is configured for the hardware people plug in -- thousands of
/// drivers as modules -- which no list of switches written by hand covers
/// (Q-064: a device that silently does nothing is not acceptable). So a
/// kernel recipe names the fragments of its configuration, the line's own
/// data in Kconfig's form, each a set of departures from the release's
/// defaults under groups that say why (`make savedefconfig`'s lines), read
/// from the line's data when the kernel is built
/// (`atomos_base_line::fragments`) and pinned by their SHA-256; and its
/// switches are the departures it states one by one, with their
/// citations: each written after the fragments, which Kconfig reads last
/// and so takes (`scripts/kconfig/confdata.c:538@v7.3.10`, "override:
/// reassigning to symbol"), the kernel's own `make olddefconfig` filling
/// in every symbol neither names by its default, and the result held to
/// every switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kernel {
    pub(super) fragments: Vec<Fragment>,
    pub(super) test_modules: Vec<ReleasePath>,
    pub(super) switches: Vec<Switch>,
}

impl Kernel {
    /// The fragments of its configuration, in the order they are laid.
    #[must_use]
    pub fn fragments(&self) -> &[Fragment] {
        &self.fragments
    }

    /// The directories of its module tree, below `kernel/`, whose modules
    /// only the tests load (roadmap M24.16): built in the one tree, then
    /// moved out of the tree an image lays, before its indexes are made
    /// ([`crate::plan::TEST_MODULES`]).
    #[must_use]
    pub fn test_modules(&self) -> &[ReleasePath] {
        &self.test_modules
    }
}

/// A fragment of a kernel's configuration the line carries: its file
/// beside the recipes, pinned by its SHA-256 -- in a plan, handed to the
/// runner as it was read.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fragment {
    /// Its file in the line's configurations.
    pub file: Word,
    /// That file's SHA-256: what the build trusts it by.
    pub sha256: Sha256,
}

/// A kernel's build as its recipe writes it: what the system module reads
/// a build's `kernel:` table into, and turns into a [`Kernel`], its
/// switches read apart as every kind's are.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawKernel {
    pub(super) fragments: Fragments,
    #[serde(default)]
    pub(super) test_modules: Vec<ReleasePath>,
    #[serde(default)]
    pub(super) switches: Vec<Written>,
}

/// A kernel's fragments, in the order they are written: one at least, each
/// file named once, so that a plan says what it writes and no line of a
/// fragment is stated twice by the fragment again.
#[derive(Deserialize)]
#[serde(try_from = "Vec<Fragment>")]
pub(super) struct Fragments(pub(super) Vec<Fragment>);

impl TryFrom<Vec<Fragment>> for Fragments {
    type Error = Unbuildable;

    fn try_from(fragments: Vec<Fragment>) -> Result<Self, Unbuildable> {
        let again = (fragments.iter().enumerate()).any(|(at, fragment)| {
            (fragments.iter().take(at)).any(|before| before.file == fragment.file)
        });
        if fragments.is_empty() || again {
            Err(Unbuildable::Fragments)
        } else {
            Ok(Self(fragments))
        }
    }
}
