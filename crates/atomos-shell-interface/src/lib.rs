// SPDX-License-Identifier: GPL-3.0-or-later

//! What the desktop shell, its providers and the apps that offer
//! or show actions on files share (decisions 0262 and 0329), written once
//! for all of them (CONTRIBUTING §5d rule 28), as no program's library may
//! be another's dependency:
//!
//! - [`apps`]: the apps the shell lists and finds as the person types,
//!   from the one table of the applications installed, no file read;
//! - [`application`]: the call that runs an app's action,
//!   `org.freedesktop.Application.ActivateAction`, with the person's
//!   activation token;
//! - [`declaration`]: what an installed desktop entry declares by
//!   `Implements=`, read once for the shell and Files from the table of
//!   the applications installed;
//! - [`file_actions`]: the actions apps offer on files, read, offered in a
//!   menu and handed over, for Files and the viewers (decision 0329);
//! - [`interface`]: the two interfaces of atomos's own -- live items and
//!   date-menu entries, one shape -- their names, their one description
//!   (introspection included) and their one call;
//! - [`items`]: a provider's items as D-Bus values and back, and a search
//!   result's descriptions read;
//! - [`search`]: the search's interface, `org.gnome.Shell.SearchProvider2`,
//!   as a provider serves it: its calls read and its answers written in
//!   the one shape the shell reads;
//! - [`serving`]: a provider's list served on its connection, said whole
//!   after every change.
//!
//! The shell's own name on the bus and its end-session dialog's contract
//! are `atomos-namespace`'s (`atomos_namespace::shell`), which the services
//! that ask or answer it link without this crate.
//!
//! Every interface is described once ([`atomos_dbus::description`]) and
//! spoken by atomos-dbus (decisions 0150 and 0393): the calls, answers and
//! signals are its messages and values, served on atomos's event loop;
//! no GLib, no `GVariant`.
//!
//! What an item means, and how it is bounded, is the shell's engine's
//! ([`atomos_shell_model::provided`]).

#![forbid(unsafe_code)]

pub mod application;
pub mod apps;
pub mod declaration;
pub mod file_actions;
pub mod interface;
pub mod items;
pub mod search;
pub mod serving;
