// SPDX-License-Identifier: Apache-2.0

//! atomos's own polkit, its decisions without a bus ([decision 0297]
//! point 4): what `atomos-authority` answers a caller of
//! `org.freedesktop.PolicyKit1.Authority`, written from the interface's
//! description, polkit(8) and its DTD -- nothing is translated from
//! polkit's sources.
//!
//! - [`action`]: an action's identifier, its implicit authorisations and
//!   texts;
//! - [`bus`]: the authority's name on the system bus and the bus's
//!   policy of it, which the program and the build share;
//! - [`policy`]: a package's actions' file, read at build;
//! - [`table`]: the image's actions, the administrators' accounts and the rules,
//!   compiled at build into the one table the authority reads at its start
//!   -- no XML is parsed at run time;
//! - [`script`]: a package's rules file, read at build and translated
//!   where it is one of the declarative forms, refused otherwise;
//! - [`rights`]: the actions that grant root, which only the project's
//!   administrators holding `full` on the machine become (the owner,
//!   2026-12-23 08:18), and the rules decided elsewhere;
//! - [`subject`]: a subject and its details as a caller hands them over
//!   the bus, read bounded into what the kernel is then asked;
//! - [`decide`]: who may check for whom, the decision -- every failure a
//!   refusal -- and its verdict once presence is known;
//! - [`temporary`]: the authorisations kept a while after a challenge, a
//!   mechanism's alone and the subject's process's alone.
//!
//! The subject's identity is the caller's own type: atomos-peer's
//! (decision 0216), read once from the kernel and the same object shown and
//! granted. Presence, the verdict and the access record are
//! `atomos-access`'s, which every asker shares.
//!
//! [decision 0297]: ../../../docs/decisions/0297-one-protected-dialog-for-every-secret-and-approval.md

#![forbid(unsafe_code)]

pub mod action;
pub mod bus;
pub mod decide;
pub mod policy;
pub mod rights;
pub mod script;
pub mod subject;
pub mod table;
pub mod temporary;
