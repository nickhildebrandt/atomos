// SPDX-License-Identifier: Apache-2.0

//! The composition model's vocabulary and record (decision 0264, as
//! decision 0275 point 5 amends it; roadmap M15.60) and the resource
//! vocabulary modules declare in (decision 0275 points 1, 2, 4, 5 and 10;
//! roadmap M3.136).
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
//! - [`module@undeclared`]: the loads of the base's libraries no metadata
//!   declares, each with its cause, as the derivation `undeclared`
//!   (roadmap M15.63).
//! - [`Resource`] and [`module@resource`]: the closed set of what a module
//!   declares, each kind's parameters validated ([`Name`], [`UnitName`],
//!   [`NormalPath`], [`SocketKey`] and the rest; never a bare string), its
//!   [`Footprint`] -- the [`Object`]s it claims, what it [`Read`]s, the
//!   interfaces it needs -- its [`Place`] and [`Grants`] derived, never
//!   written; the locked [`Core`] marked.
//! - [`Need`] and [`Resolution`]: what a module's work uses, as typed
//!   needs on interfaces, and what in a composition meets each
//!   ([`Composition::resolve`]; roadmap M15.65).
//! - [`Catalogue`]: a machine's declarations with their [`Provenance`] in
//!   one canonical text and its SHA-256; [`Effect`]: what publication does
//!   outside the image.
//! - [`SocketKey::overlaps`]: whether two sockets can both be bound, by the
//!   kernel's own rule and held to it (roadmap M3.163).
//! - [`Composition::met`]: the interfaces a composition's components meet,
//!   the query an artefact is held to what the graph derives by.
//! - [`module@realise`]: the realisers' interface -- each kind's
//!   realisation a pure function of its resource and what it reads through
//!   one [`realise::View`], every read recorded and held to the resource's
//!   footprint ([`realisers::Realisers::realise`], roadmap M3.137) -- and
//!   [`realisers`], the registry, with each kind's realiser's epoch made of
//!   the code its module reaches alone (REQ-BUILD-728).
//! - [`key`]: the content key of a resource's realisation (decision 0275
//!   point 7, roadmap M15.78): its realiser's epoch, its canonical
//!   parameters and the content of exactly what its footprint reads; and a
//!   command's, with its program's epochs and the tree's digest before it.

#![forbid(unsafe_code)]

mod accounts;
mod declaration;
mod effect;
mod footprint;
mod kernel;
pub mod key;
mod met;
mod name;
mod namespace;
mod node;
mod number;
mod object;
mod path;
pub mod realise;
pub mod realisers;
mod reason;
mod record;
mod record_term;
mod resolution;
pub mod resource;
mod socket;
mod term;
pub mod undeclared;

pub use accounts::{Accounts, NoAccounts};
pub use declaration::{Catalogue, Declared, Frame, NoCatalogue, Provenance, Resource};
pub use effect::{Authentication, Effect, Method, Request, Status};
pub use footprint::{Claim, Footprint, Grants, Need, Place, Read, Resolved};
pub use kernel::{KernelModules, Undrawn};
pub use name::{
    BusName, DeviceName, DirectiveName, HttpsUrl, Invalid, Line, ModuleName, Name, PackageName,
    ParameterName, ProjectPath, SectionName, SysctlKey, UnitName, UnitType, Variable, Word,
};
pub use namespace::{Namespace, NoNamespace, Role};
pub use node::{
    Artefact, Component, Crate, Family, Feature, File, Intent, Interface, NoNode, Node, Package,
    PluginRole, ResourceIdentity, ResourceKind, Slot, Tree,
};
pub use object::{Aggregate, Aspect, Bus, Core, DbusName, DropInTarget, Lock, Object};
pub use path::{NormalPath, TreePath, Unspelled};
pub use reason::{Derivation, Field, NoReason, Priority, Reason};
pub use record::{Attributes, Builder, Composition, Error, FileKind, Malformed};
pub use resolution::Resolution;
pub use socket::{
    AbstractName, Endpoint, InetSocket, NetworkNamespace, Port, Sharing, SocketKey, SocketPath,
    Transport, UnixType,
};
