// SPDX-License-Identifier: GPL-3.0-or-later

//! What the atomos Desktop's shell and its providers share (decision
//! 0262), written once for both (CONTRIBUTING §5d rule 28), as neither
//! program's library may be the other's dependency:
//!
//! - [`interface`]: the two interfaces of atomos's own -- live items and
//!   date-menu entries, one shape -- their names, their introspection and
//!   their one call;
//! - [`items`]: a provider's items as `GVariant`s and back, and a search
//!   result's descriptions read;
//! - [`serving`]: a provider's list served on its connection, said whole
//!   after every change.
//!
//! What an item means, and how it is bounded, is the shell's engine's
//! ([`atomos_shell_model::provided`]).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod interface;
pub mod items;
pub mod serving;
