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
//! - The one table that says, for each namespace of keys, whether its keys
//!   are interfaces, owned objects or both, and the owned objects and the
//!   words they are spelled in: `atomos-objects`, a leaf of their own,
//!   which a booted machine's inventory says its sockets in too (roadmap
//!   M3.170).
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
//!   declares, each kind's parameters validated (`atomos-objects`'s
//!   names, paths, socket keys and the rest; never a bare string), its
//!   [`Footprint`] -- the owned objects it claims, what it [`Read`]s, the
//!   interfaces it needs -- its [`Place`] and [`Grants`] derived, never
//!   written; the locked core marked ([`atomos_objects::Core`]).
//! - [`Need`] and [`Provision`]: what a module's work uses, as typed
//!   needs on interfaces, and what in a composition meets each
//!   ([`Composition::resolve`]; roadmap M15.65).
//! - [`Catalogue`]: a machine's declarations with their [`Provenance`] in
//!   one canonical text and its SHA-256; [`Effect`]: what publication does
//!   outside the image. Each value's canonical term is written and read
//!   through serde's data model, the workspace's one interface of
//!   serialisation (decision 0007): every type derives its place in it,
//!   and the term is this crate's serialiser and deserialiser, refusing a
//!   text that spells no value with a [`NoTerm`] that names the part.
//! - [`Composition::met`]: the interfaces a composition's components meet,
//!   the query an artefact is held to what the graph derives by.
//! - [`module@realise`]: the realisers' interface -- each kind's
//!   realisation a pure function of its resource, or of an instance's set
//!   of its kind, and what it reads through one [`realise::View`], every
//!   read recorded and held to the resources' footprints
//!   ([`realisers::Realisers::realise`] and
//!   [`realisers::Realisers::realise_set`], roadmap M3.137 and M3.138) --
//!   and [`realisers`], the registry, one entry a kind that says whether
//!   the kind is realised a resource or an instance's set at a time, with
//!   each kind's realiser's epoch made of the code its module reaches alone
//!   (REQ-BUILD-728); and the realisers the crate holds, each in its module
//!   `realiser_<kind>`: the kernel's parameters and modules, an instance's
//!   set into its file of `sysctl.d`, `modules-load.d` or `modprobe.d`
//!   each, its lines in the order of their keys
//!   ([`atomos_objects::KernelDirectory`], roadmap M3.138); the file of
//!   lines or of a download's bytes, the directory and the download
//!   (`realisers::Realisers::built`, roadmap M3.139 and M3.144); a unit,
//!   said typed for the unit module to render and lay, and an enablement
//!   (roadmap M3.142 and M3.325; a drop-in's realiser waits for M3.325's
//!   second part); the
//!   accounts' aggregate's owner, its composer adding every contribution
//!   to the four account databases the tree holds, an account's home and
//!   a group (roadmap M3.140, M3.207).
//! - [`accounts_owner`]: the accounts' aggregate's owner and the
//!   identifiers the project's lock list keeps, which it carries (roadmap
//!   M3.140, M3.207).
//! - [`identifiers`]: the identifiers the accounts' owner gives, each
//!   kept once given where the project's lock list keeps it, Q-125's
//!   derivation from the name the first choice of a new one.
//! - [`key`]: the content key of a resource's realisation (decision 0275
//!   point 7, roadmap M15.78): its realiser's epoch, its canonical
//!   parameters and the content of exactly what its footprint reads; a
//!   set's, over its kind, its kind's epoch, its instance and its members'
//!   keys sorted; and a command's, with its program's epochs and the
//!   tree's digest before it.
//! - [`judge`]: the judgement over claimants (decision 0276; roadmap
//!   M3.167) -- where two holders' claims meet, what follows
//!   ([`Outcome`]: a contradiction, a displacement, an unknown, a dormant
//!   conflict), once for each root cause, in both directions.
//! - [`surfaces`]: the directories the kernel is set by at boot --
//!   `sysctl.d`, `modules-load.d`, `modprobe.d` -- read as their own
//!   readers read them: the files each applies and in which order, what
//!   each line says, and the claims of what takes effect (decision 0276
//!   points 2 and 3; roadmap M3.164).

#![forbid(unsafe_code)]

mod accounts;
pub mod accounts_owner;
mod declaration;
mod effect;
mod footprint;
mod formats;
pub mod identifiers;
mod judgement;
mod kernel;
mod kernel_files;
pub mod key;
mod met;
mod node;
pub mod realise;
mod realiser_account;
mod realiser_directory;
mod realiser_download;
mod realiser_enablement;
mod realiser_file;
mod realiser_group;
mod realiser_kmod;
mod realiser_link;
mod realiser_owns;
mod realiser_sysctl;
mod realiser_unit;
pub mod realisers;
mod reason;
mod record;
mod resolution;
pub mod resource;
pub mod surfaces;
mod term;
mod tree_places;
pub mod undeclared;

pub use accounts::{Accounts, NoAccounts};
pub use declaration::{Catalogue, Declared, Frame, NoCatalogue, Provenance, Resource};
pub use effect::{Authentication, Effect, Method, Request, Status};
pub use footprint::{Claim, Footprint, Grants, Need, Place, Read, Resolved};
pub use formats::key_value_quoted;
pub use judgement::{
    Claimed, Evidence, Finding, Liveness, Outcome, Party, Resolution, claims_of, judge,
};
pub use kernel::{KernelModules, Undrawn};
pub use kernel_files::header;
pub use node::{
    Artefact, Component, Crate, Family, Feature, File, Intent, Interface, NoNode, Node, Package,
    PluginRole, Recipe, ResourceIdentity, ResourceKind, Slot, Tree,
};
pub use reason::{Derivation, Field, NoReason, Reason};
pub use record::{Attributes, Builder, Composition, Error, FileKind, Malformed};
pub use resolution::Provision;
pub use term::NoTerm;
