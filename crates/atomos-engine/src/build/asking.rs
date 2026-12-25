// SPDX-License-Identifier: Apache-2.0

//! What asks for a package an image is refused: the packages that need it
//! and the step that installs it, said by each guard over what an image
//! installs -- the project's consent ([`super::consent`]) and the one sound
//! stack ([`super::sound`]).

use atomos_modulekit::module::ModuleId;
use atomos_modulekit::packages::Chosen;

use crate::index::{Catalogue, Entry};
use crate::manifest::Package;

/// What asks for `name` among `among`, each a package and its index entry:
/// those whose `Pre-Depends` or `Depends` name it, by the names the index
/// writes -- and `step`, where one installs it.
pub(super) fn asked<'a>(
    name: &str,
    among: impl Iterator<Item = (&'a str, &'a Entry)>,
    step: Option<ModuleId>,
) -> String {
    let needing: Vec<&str> = among
        .filter(|(_, entry)| {
            entry
                .pre_depends
                .iter()
                .chain(&entry.depends)
                .flat_map(|relation| &relation.alternatives)
                .any(|alternative| alternative.name == name)
        })
        .map(|(needing, _)| needing)
        .collect();
    let mut said = Vec::new();
    if !needing.is_empty() {
        said.push(format!("needed by {}", needing.join(", ")));
    }
    if let Some(step) = step {
        said.push(format!("installed by the {step} step"));
    }
    if said.is_empty() {
        "asked for by its own name".to_owned()
    } else {
        said.join(", ")
    }
}

/// Each package of `planned` -- what the plan's steps would install, as
/// the resolver chooses it -- with the index entry that names it, where
/// the build's indexes name one: what [`asked`] reads among, ahead of the
/// steps.
pub(super) fn planned_entries<'a>(
    catalogue: &'a Catalogue,
    planned: &'a [(Chosen, usize)],
) -> Vec<(&'a str, &'a Entry)> {
    planned
        .iter()
        .filter_map(|(one, _)| {
            catalogue
                .entry(&one.name, &one.version, &one.architecture)
                .map(|entry| (one.name.as_str(), entry))
        })
        .collect()
}

/// Each package of `packages` -- what the finished tree holds -- that an
/// archive's index named, with that entry: what [`asked`] reads among, of
/// the finished tree. A package atomos built is its own, and has none of an
/// archive's relationships, even where an index names its name and version.
pub(super) fn held_entries<'a>(
    catalogue: &'a Catalogue,
    packages: &'a [Package],
) -> Vec<(&'a str, &'a Entry)> {
    packages
        .iter()
        .filter(|package| package.built_from.is_none())
        .filter_map(|package| {
            catalogue
                .entry(&package.name, &package.version, &package.architecture)
                .map(|entry| (package.name.as_str(), entry))
        })
        .collect()
}
