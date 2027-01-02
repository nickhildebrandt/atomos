// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/env/impl/mod.rs`; its items documented and
//! `is_electric_var` kept to the parent module.
//!
//! The machinery behind [`crate::env`]'s stacks: the scopes and their lock
//! ([`environment`]) and the variables the Shell computes or keeps itself
//! ([`var`]), apart from the types every module names.

pub(super) mod environment;
pub(super) mod var;

pub(super) use var::is_electric_var;
pub use var::is_read_only;
