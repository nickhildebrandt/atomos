// SPDX-License-Identifier: Apache-2.0

//! A person's directories, read once for every program (§5d rule 28): the
//! base directories of the [XDG Base Directory Specification 0.8] and the
//! user directories of [xdg-user-dirs].
//!
//! **The base directories** ([`Directories`]) are what the process's
//! environment variables name: `XDG_CONFIG_HOME`, `XDG_DATA_HOME`,
//! `XDG_STATE_HOME` and `XDG_CACHE_HOME` ([`Base`]), each where it names
//! an absolute path, else `.config`, `.local/share`, `.local/state` and
//! `.cache` beneath `HOME`; `XDG_RUNTIME_DIR`, which has no default; and
//! the search lists `XDG_DATA_DIRS` and `XDG_CONFIG_DIRS`, their absolute
//! entries in their order, else `/usr/local/share:/usr/share` and
//! `/etc/xdg`. The specification: "All paths set in these environment
//! variables must be absolute. If an implementation encounters a relative
//! path in any of these variables it should consider the path invalid and
//! ignore it." An empty variable is taken as one absent from the
//! environment, as the specification takes it, so that a place is never
//! found relative to the directory a program happens to run in.
//! [`Directories::atomos`] is atomos's own directory beneath a base
//! directory, `atomos`, named there alone: beneath the cache, the store
//! the command line and the workspace's tasks share.
//!
//! `HOME` is the home where it names an absolute path, and only then: no
//! account database is asked in its place. systemd sets it for every unit
//! of a person's manager and every session, so a program that finds none
//! runs outside a person's session, where the database would name a
//! service's home -- `/`, `/nonexistent` -- or none, and a place found
//! there would be the wrong one. What has no place is refused by name
//! ([`Error`]), and the caller says what the refusal leaves it without.
//!
//! **The user directories** ([`user`]) are what
//! `$XDG_CONFIG_HOME/user-dirs.dirs` names, the file xdg-user-dirs-update
//! writes when an account is made: a line `XDG_<NAME>_DIR="<value>"` for
//! each of eight directories ([`user::Directory`]), its value `$HOME`,
//! `$HOME/<path>` or `/<path>` in double quotes, read as POSIX `sh`
//! sources it -- the format is made to be sourced -- with `$HOME` the one
//! expansion. Every other line but a blank one or a comment is refused by
//! its number and why ([`user::Refusal`]), and the lines around it are
//! kept.
//!
//! The crate reads the process's environment and that one file, and
//! nothing else; [`Directories::of`] reads neither, so that every rule is
//! a function of the values handed to it.
//!
//! ```
//! use std::ffi::OsString;
//! use std::path::Path;
//!
//! use atomos_directories::{Base, Directories, Variable};
//!
//! let directories = Directories::of(|variable| match variable {
//!     Variable::Home => Some(OsString::from("/home/ada")),
//!     Variable::StateHome => Some(OsString::from("relative/state")),
//!     _ => None,
//! });
//! // A relative variable is ignored: the default beneath the home stands.
//! assert_eq!(
//!     directories.base(Base::State)?,
//!     Path::new("/home/ada/.local/state")
//! );
//! assert_eq!(directories.base(Base::Config)?, Path::new("/home/ada/.config"));
//! // The person's documents, where user-dirs.dirs names them.
//! let paths = atomos_directories::user::read(
//!     b"XDG_DOCUMENTS_DIR=\"$HOME/Dokumente\"\n",
//!     directories.home()?,
//! )?;
//! assert_eq!(
//!     paths.get(atomos_directories::user::Directory::Documents),
//!     Some(Path::new("/home/ada/Dokumente"))
//! );
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! [XDG Base Directory Specification 0.8]: https://specifications.freedesktop.org/basedir-spec/0.8/
//! [xdg-user-dirs]: https://www.freedesktop.org/wiki/Software/xdg-user-dirs/

#![forbid(unsafe_code)]

mod base;
pub mod user;

pub use base::{Base, CONFIG_DIRECTORIES, DATA_DIRECTORIES, Directories, Error, Variable};
