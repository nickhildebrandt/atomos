// SPDX-License-Identifier: Apache-2.0

//! The one reader of the Desktop Entry Specification's files and the one
//! tokenizer of their command lines, for every program of atomos's that
//! links no GLib (decision 0342, §5d rule 28).
//!
//! Three layers, a module each:
//!
//! - [`keyfile`]: the key file the freedesktop.org specifications write --
//!   a desktop entry, a `mimeapps.list`, a `mimeinfo.cache` -- read as GLib's
//!   `GKeyFile` reads it, its lines kept in their order and written back as
//!   they read;
//! - [`entry`]: a desktop entry held to the Desktop Entry Specification
//!   1.5: its first group, its keys' form, each value's type, the keys it
//!   must have, its actions;
//! - [`exec`]: the `Exec` key's command line, read by the specification's
//!   quoting and field codes, expanded for a launch into whole arguments,
//!   prefixed and written back -- never a shell;
//! - `installed` (the feature of that name): the applications installed,
//!   one table of the entries under the data directories, each desktop
//!   file ID's by the specification's precedence, followed on atomos's
//!   event loop -- what GIO's `g_app_info_get_all` was, for every program
//!   of atomos's (decisions 0342 and 0393).
//!
//! What atomos's own code reads of an entry's text -- a template, a claim,
//! an image's tree, an app installed -- it reads here.
//!
//! The crate reads text and nothing else, but for the table of the
//! applications installed, which reads their directories and files: no
//! program is started.
//!
//! ```
//! use atomos_desktop_entry::entry::{self, Kind};
//!
//! let entry = entry::read(
//!     "[Desktop Entry]\nType=Application\nName=Text Editor\nExec=atomos-text-editor %U\n",
//! )?;
//! assert_eq!(entry.kind(), Kind::Application);
//! assert_eq!(entry.string("Name", None).as_deref(), Some("Text Editor"));
//! assert_eq!(
//!     entry.exec().map(|command| command.program()),
//!     Some("atomos-text-editor")
//! );
//! # Ok::<(), atomos_desktop_entry::entry::Error>(())
//! ```

#![forbid(unsafe_code)]

pub mod entry;
pub mod exec;
#[cfg(feature = "installed")]
pub mod installed;
pub mod keyfile;
