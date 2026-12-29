// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! What the desktop shell, its providers and the apps that offer
//! or show actions on files share (decisions 0262 and 0329), written once
//! for all of them (CONTRIBUTING §5d rule 28), as no program's library may
//! be another's dependency:
//!
//! - [`declaration`]: what an installed desktop entry declares by
//!   `Implements=`, read once for the shell and Files;
//! - [`file_actions`]: the actions apps offer on files, read, offered in a
//!   menu and run, for Files and the viewers (decision 0329);
//! - [`interface`]: the two interfaces of atomos's own -- live items and
//!   date-menu entries, one shape -- their names, their introspection and
//!   their one call;
//! - [`items`]: a provider's items as `GVariant`s and back, and a search
//!   result's descriptions read;
//! - [`search`]: the search's interface, `org.gnome.Shell.SearchProvider2`,
//!   as a provider serves it: its calls read and its answers written in
//!   the one shape the shell reads;
//! - [`serving`]: a provider's list served on its connection, said whole
//!   after every change.
//!
//! What an item means, and how it is bounded, is the shell's engine's
//! ([`atomos_shell_model::provided`]).

#![forbid(unsafe_code)]

pub mod declaration;
pub mod file_actions;
pub mod interface;
pub mod items;
pub mod search;
pub mod serving;
