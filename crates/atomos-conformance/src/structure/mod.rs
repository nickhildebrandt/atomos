// SPDX-License-Identifier: Apache-2.0

//! The repository's written structure (CONTRIBUTING §5d, "The tree" and "A
//! crate's folder"; rule 29; roadmap M3.79): where a crate is, what its
//! folder is named and holds, what a build of it may reach, which file a
//! module of `atomos-modules` is, where its unit tests are and how many
//! integration-test programs it has.
//!
//! Every rule here is keyed on the place a member declares
//! ([`domains::Declared`]), never on where its folder lies today, so that it
//! says the same of the flat tree before the move into the domain folders
//! (roadmap M3.82) and of the tree after it. A rule that only the moved
//! tree, or a later slice of the standard, can meet is written now, with its
//! breakers and passers, and waits in [`PENDING`](crate::PENDING) for the
//! commit of the row that makes the tree meet it; that commit moves it into
//! [`RULES`](crate::RULES). A breach the tree still holds of a rule that
//! runs is a [`Debt`](crate::Debt) of the rule's own, with the row that
//! mends it and its day.

pub(crate) mod direction;
pub(crate) mod folder;
pub(crate) mod lints;
pub(crate) mod modules;
pub(crate) mod names;
pub(crate) mod suite;
pub(crate) mod tree;
pub(crate) mod unit;

use std::collections::BTreeMap;

use crate::domains::{self, Declared};
use crate::{Debt, Finding, Tree};

/// Where the crates are.
pub(crate) const CRATES: &str = "crates/";

/// A member as the structure's rules read it: what it declares, its
/// manifest, and its files.
pub(crate) struct Crate<'t> {
    /// Its package, directory and declared place.
    pub(crate) declared: Declared,
    /// Its manifest, read as Cargo reads it.
    pub(crate) manifest: toml::Table,
    /// Its files, each by its path from the crate's folder, with its bytes.
    pub(crate) files: Vec<(&'t str, &'t [u8])>,
}

impl<'t> Crate<'t> {
    /// Its folder, from the repository's root.
    pub(crate) fn directory(&self) -> &str {
        &self.declared.directory
    }

    /// The path from the repository's root of `within`, a path from its
    /// folder.
    pub(crate) fn path(&self, within: &str) -> String {
        format!("{}/{within}", self.declared.directory)
    }

    /// The entries directly in its folder, each once, in order: a file's
    /// name, or a folder's.
    pub(crate) fn entries(&self) -> Vec<&str> {
        let mut entries: Vec<&str> = self
            .files
            .iter()
            .map(|(within, _)| within.split('/').next().unwrap_or(within))
            .collect();
        entries.sort_unstable();
        entries.dedup();
        entries
    }

    /// Whether it holds the file `within`.
    pub(crate) fn holds(&self, within: &str) -> bool {
        self.files.iter().any(|(path, _)| *path == within)
    }

    /// The bytes of its file `within`, where it holds one.
    pub(crate) fn bytes(&self, within: &str) -> Option<&'t [u8]> {
        self.files
            .iter()
            .find_map(|(path, bytes)| (*path == within).then_some(*bytes))
    }
}

/// Every member of the workspace `tree` holds whose place could be read,
/// in the order of their packages' names, each with the files under its
/// folder. A member whose place cannot be read is the finding of §5d.2
/// domain's rule alone, and none of these rules' (one finding per cause).
pub(crate) fn crates(tree: &Tree) -> Vec<Crate<'_>> {
    let (placed, _) = domains::members_placed(tree);
    let mut crates: Vec<Crate<'_>> = placed
        .into_iter()
        .map(|(declared, manifest)| Crate {
            declared,
            manifest,
            files: Vec::new(),
        })
        .collect();
    let at: BTreeMap<String, usize> = crates
        .iter()
        .enumerate()
        .map(|(index, member)| {
            (
                member.declared.directory.trim_end_matches('/').to_owned(),
                index,
            )
        })
        .collect();
    for (path, bytes) in tree.under(&[CRATES]) {
        // A crate's folder holds no other crate (§5d, "The tree"), so the
        // shortest folder of a member the path is under is its crate's.
        let owner = path
            .match_indices('/')
            .find_map(|(slash, _)| at.get(&path[..slash]).map(|index| (slash, *index)));
        if let Some((slash, index)) = owner {
            crates[index].files.push((&path[slash + 1..], bytes));
        }
    }
    crates
}

/// The findings of `breaches`, each with its subject, without those a debt
/// of `debts` admits: the debt whose subject is the finding's.
pub(crate) fn owed(breaches: Vec<(String, Finding)>, debts: &[Debt]) -> Vec<Finding> {
    breaches
        .into_iter()
        .filter(|(subject, _)| !debts.iter().any(|debt| debt.subject == subject))
        .map(|(_, finding)| finding)
        .collect()
}

/// Each of `findings` with its path as its subject.
pub(crate) fn by_path(findings: Vec<Finding>) -> Vec<(String, Finding)> {
    findings
        .into_iter()
        .map(|finding| (finding.path.clone(), finding))
        .collect()
}

/// Every debt of the rules that run whose subject no breach of `tree`
/// names: a debt the tree no longer owes, whose row is to be taken out
/// (a list of debts only shrinks).
#[must_use]
pub fn settled(tree: &Tree) -> Vec<&'static Debt> {
    let owing = [
        (folder::DEBTS, folder::breaches(tree)),
        (modules::DEBTS, modules::breaches(tree)),
        (direction::DEBTS, direction::breaches(tree)),
    ];
    owing
        .iter()
        .flat_map(|(debts, breaches)| {
            debts
                .iter()
                .filter(|debt| !breaches.iter().any(|(subject, _)| subject == debt.subject))
        })
        .collect()
}

#[cfg(test)]
mod tests;
