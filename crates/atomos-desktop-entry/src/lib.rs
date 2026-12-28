// SPDX-License-Identifier: Apache-2.0

//! The one reader of the Desktop Entry Specification's files and the one
//! tokenizer of their command lines, for every program of atomos's that
//! links no GLib (decision 0342, §5d rule 28).
//!
//! Three layers, a module each:
//!
//! - [`keyfile`]: the key file the freedesktop.org specifications write --
//!   a desktop entry, a `mimeapps.list`, a `mimeinfo.cache` -- read as GLib's
//!   `GKeyFile` reads it, or a bus's service file as `dbus-daemon` reads it
//!   (`keyfile::Dialect`), its lines kept in their order and written back as
//!   they read, escaped as GNU gettext or GLib writes a value;
//! - [`entry`]: a desktop entry held to the Desktop Entry Specification
//!   1.5: its first group, its keys' form, each value's type, the keys it
//!   must have, its actions;
//! - [`exec`]: the `Exec` key's command line, read by the specification's
//!   quoting and field codes, expanded for a launch into whole arguments,
//!   prefixed and written back -- never a shell.
//!
//! A program that links GLib does not read these files itself: GIO reads
//! them for it (`GDesktopAppInfo`, `GAppInfo`'s defaults and
//! associations), and the answer GIO gives is the one its own launch and
//! `mimeapps.list` keep (decision 0342). What atomos's own code reads of
//! an entry's text -- a template, a claim, an image's tree -- it reads
//! here, GLib or not.
//!
//! The crate reads text and nothing else: no file is opened and no program
//! started.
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
pub mod keyfile;
