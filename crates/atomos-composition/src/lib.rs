// SPDX-License-Identifier: Apache-2.0

//! The composition model's vocabulary and record (decision 0264, as
//! decision 0275 point 5 amends it -- 0275 proposed, not yet on develop;
//! roadmap M15.60, with M3.136's resource vocabulary to come in this
//! crate).
//!
//! What goes into an image was decided by some fifty hand-written lists;
//! the composition model decides it from one graph per build, each artefact
//! the closure of its roots. This crate is that graph's vocabulary and the
//! record it is kept in -- the words every deriver, check, bill of
//! materials and explanation share -- and nothing else: no file is read
//! here, no package resolved: a caller hands in the texts it reads.
//!
//! - [`Node`]: artefacts, roots of intent ([`Intent`]), components -- a
//!   Debian package, a package atomos builds, a module's resource, a build
//!   product, a crate --, interfaces a need names and providers meet,
//!   owned objects one resource decides, and files.
//! - [`Namespace`] and [`Role`]: the one table that says, for each
//!   namespace of keys, whether its keys are interfaces, owned objects or
//!   both.
//! - [`Reason`] and [`Derivation`]: why each edge is drawn, with its
//!   evidence, and the grammar of which derivation may draw which edge.
//! - [`Composition`] and [`Builder`]: the graph on `atomos-graph` (decision
//!   0159) with its nodes' attributes -- a file's kind and writer, a
//!   resource's provenance, a digest -- sound by construction (one owner
//!   for every file, one claimant for every object), in one canonical text
//!   ([`Composition::canonical`], [`Composition::read`]) with its digest.
//! - [`Accounts`]: the accounts and groups Debian makes, from decision
//!   0026's tables, as the derivation `accounts`.
//! - [`KernelModules`]: a kernel's modules, from the one reader of them, as
//!   the derivations `kernel-dependency`, `softdep`, `weakdep` and
//!   `firmware` (roadmap M15.71).
//! - [`Composition::met`]: the interfaces a composition's components meet,
//!   the query an artefact is held to what the graph derives by.

#![forbid(unsafe_code)]

mod accounts;
mod kernel;
mod met;
mod namespace;
mod node;
mod number;
mod path;
mod reason;
mod record;

pub use accounts::{Accounts, NoAccounts};
pub use kernel::KernelModules;
pub use namespace::{Namespace, NoNamespace, Role};
pub use node::{
    Artefact, Component, Crate, Family, Feature, File, Intent, Interface, NoNode, Node, Object,
    Package, Protocol, Resource, ResourceKind, Slot, Tree,
};
pub use path::{TreePath, Unspelled};
pub use reason::{Derivation, Field, NoReason, Priority, Reason};
pub use record::{Attributes, Builder, Composition, Error, FileKind, Malformed};
