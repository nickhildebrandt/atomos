// SPDX-License-Identifier: Apache-2.0

//! The project ledger (Q-491, research `project-store.md` §6.3, roadmap
//! M9.39, [decision 0349](../../../docs/decisions/0349-the-project-ledger.md)):
//! the project's acts -- proposals, approvals and publications, the
//! administrators, the recovery key, the vault, the device directory,
//! incidents, erasure -- as entries of a log of the one engine
//! (`atomos-ledger`, decision 0307), each a statement of the one form
//! (`atomos-statement`), and each verified where it stands.
//!
//! - [`kind`]: the closed catalogue of kinds, each with its namespace, who
//!   signs it and the four-eyes rule of its class.
//! - [`entry`]: an entry's envelope -- its day, the checkpoint its actor
//!   saw -- and the bodies of the kinds typed here.
//! - [`rights`]: the administrators and the recovery key at a position,
//!   the fold of the entries before it.
//! - [`verify`]: verification at a position, a pure function of the
//!   ledger.
//! - [`replica`]: the ledger in a directory beside the project's file, and
//!   the refusals of a rollback and a fork.

#![forbid(unsafe_code)]

pub mod entry;
pub mod kind;
pub mod replica;
pub mod rights;
pub mod verify;
