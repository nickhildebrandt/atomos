// SPDX-License-Identifier: Apache-2.0

//! Every kind of reference and of entry, registered once, and the contract
//! each is held to (research `platform-services.md` §3.2, PS.1): a reference
//! kind states all six derivations, an entry kind all four, each a value
//! with a form a person reads or a reason why it does not apply. A kind that
//! leaves one unsaid is incomplete, and [`stated`] and [`entry_stated`]
//! refuse it.
//!
//! The traits have no defaults, so a kind that omits a derivation does not
//! compile; the contract refuses one that answers it with nothing -- an
//! empty value, or a reason that gives none.

use std::fmt;

use super::derivation::Answer;
use super::entry::Entry;
use super::reference::{Reference, Scope};

/// A kind of reference: what a workload's field names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReferenceKind {
    /// `database`.
    Database,
    /// `key_value_stores`.
    KeyValueStore,
    /// `buckets`.
    Bucket,
    /// `mounts`.
    Volume,
    /// `uses`.
    Workload,
}

impl ReferenceKind {
    /// Every kind, each once.
    pub const ALL: [Self; 5] = [
        Self::Database,
        Self::KeyValueStore,
        Self::Bucket,
        Self::Volume,
        Self::Workload,
    ];

    /// What it refers to, as a message names it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Database => "database",
            Self::KeyValueStore => "key-value store",
            Self::Bucket => "bucket",
            Self::Volume => "volume",
            Self::Workload => "workload",
        }
    }
}

/// A kind of stateful entry: a block of the project file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntryKind {
    /// `database_clusters`.
    DatabaseCluster,
    /// `key_value_stores`.
    KeyValueStore,
    /// `buckets`.
    Bucket,
    /// `volumes`.
    Volume,
}

impl EntryKind {
    /// Every kind, each once.
    pub const ALL: [Self; 4] = [
        Self::DatabaseCluster,
        Self::KeyValueStore,
        Self::Bucket,
        Self::Volume,
    ];

    /// What it is, as a message names it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::DatabaseCluster => "database cluster",
            Self::KeyValueStore => "key-value store",
            Self::Bucket => "bucket",
            Self::Volume => "volume",
        }
    }
}

atomos_error::error! {
    /// A derivation a kind left unsaid.
    #[error("the {kind} kind's {derivation} says nothing: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unstated {
        /// The kind.
        pub kind: &'static str,
        /// The derivation.
        pub derivation: &'static str,
        /// What is missing.
        pub why: &'static str,
    }
}

/// The fewest words a reason for an absence takes: a reason says why.
pub const REASON_WORDS: usize = 4;

/// What `answer` leaves unsaid, if anything: a value whose printed form is
/// empty, or a reason of fewer than [`REASON_WORDS`] words.
fn unsaid<T: fmt::Display>(answer: &Answer<T>) -> Option<&'static str> {
    match answer {
        Answer::Derived(value) if value.to_string().trim().is_empty() => {
            Some("a value with no printed form, which `validate` could not say")
        }
        Answer::NotApplicable(reason) if reason.0.split_whitespace().count() < REASON_WORDS => {
            Some("an absence without its reason, which cannot be told from an omission")
        }
        Answer::Derived(_) | Answer::NotApplicable(_) => None,
    }
}

/// Hold `reference` to the contract: each of the six derivations stated.
///
/// # Errors
///
/// [`Unstated`], naming the first derivation that says nothing.
pub fn stated(reference: &dyn Reference, scope: Scope<'_>) -> Result<(), Unstated> {
    let kind = reference.kind().word();
    let checks: [(&'static str, Option<&'static str>); 6] = [
        ("instance", unsaid(&reference.instance(scope))),
        ("credential", unsaid(&reference.credential(scope))),
        ("reach", unsaid(&reference.reach(scope))),
        ("projection", unsaid(&reference.projection(scope))),
        ("observation", unsaid(&reference.observation(scope))),
        ("protection", unsaid(&reference.protection(scope))),
    ];
    first_unsaid(kind, checks)
}

/// Hold `entry` to the contract: each of the four derivations stated.
///
/// # Errors
///
/// [`Unstated`], naming the first derivation that says nothing.
pub fn entry_stated(entry: &dyn Entry, scope: Scope<'_>) -> Result<(), Unstated> {
    let kind = entry.kind().word();
    let checks: [(&'static str, Option<&'static str>); 4] = [
        ("placement", unsaid(&entry.placement(scope))),
        ("protection", unsaid(&entry.protection(scope))),
        ("observation", unsaid(&entry.observation(scope))),
        ("upgrade", unsaid(&entry.upgrade(scope))),
    ];
    first_unsaid(kind, checks)
}

/// The first of `checks` that leaves its derivation unsaid, as [`Unstated`].
fn first_unsaid<const N: usize>(
    kind: &'static str,
    checks: [(&'static str, Option<&'static str>); N],
) -> Result<(), Unstated> {
    match checks
        .into_iter()
        .find_map(|(derivation, why)| why.map(|why| (derivation, why)))
    {
        Some((derivation, why)) => Err(Unstated {
            kind,
            derivation,
            why,
        }),
        None => Ok(()),
    }
}
