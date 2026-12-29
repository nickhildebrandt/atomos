// SPDX-License-Identifier: Apache-2.0

//! The build's record of how an image's base was laid ([`Laid`]), from
//! which the accounts and groups the base fixes are read -- never from the
//! image's content (decision 0264's rule C-COMPOSITION-11, decision 0300
//! amending 0026).
//!
//! Written by what lays the base, through
//! [`Rootfs::note_base`](crate::rootfs::Rootfs::note_base), beside the tree
//! and never in it, as a package atomos built is noted: the `apt` module's
//! root step notes [`Laid::Debian`] as it lays the root from Debian's
//! packages ([`crate::packages::Installation::root`]); a lay of the line's
//! recipes notes [`Laid::Recipes`], with what their declarations fix. The
//! engine takes it from the step that noted it, whether the step ran or
//! came from the cache, and keeps it with the build.

use std::collections::BTreeMap;

use atomos_objects::{RecipeName, RecipeVersion};

/// How an image's base was laid: the build's record of it, written by what
/// lays it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Laid {
    /// From Debian's packages, by dpkg: the `apt` module's root step
    /// (decision 0055, until M24.29). Its fixed accounts and groups are
    /// base-passwd's, at the ids decision 0026's first table gives them,
    /// and each package's by decision 0026's second.
    Debian,
    /// From the base line's recipes, as data (decision 0300): its fixed
    /// accounts and groups are those its recipes' sysusers.d(5) files
    /// declare.
    Recipes(RecipeBase),
}

/// A base laid from the line's recipes, as the build's record holds it:
/// the recipes it was laid from, and every account and group their
/// sysusers.d(5) files fix, by name -- a user's own group the one its `u`
/// line makes where no `g` line declares it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RecipeBase {
    /// Each recipe laid, by its name, with its version.
    pub recipes: BTreeMap<RecipeName, RecipeVersion>,
    /// The accounts, by name.
    pub accounts: BTreeMap<String, Fixed>,
    /// The groups, by name.
    pub groups: BTreeMap<String, Fixed>,
}

/// One account or group a base laid from recipes fixes: its id, and the
/// recipe and file whose declaration makes it -- the first, in the order
/// `systemd-sysusers` reads them, where two declare it alike.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fixed {
    /// Its user or group id.
    pub id: u32,
    /// The recipe whose output declares it, by its name.
    pub recipe: RecipeName,
    /// That recipe's version.
    pub version: RecipeVersion,
    /// The sysusers.d(5) file that declares it, from the image's root.
    pub file: String,
}
