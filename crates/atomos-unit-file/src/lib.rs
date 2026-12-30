// SPDX-License-Identifier: Apache-2.0

//! systemd's unit files read and written once (systemd.syntax(7),
//! systemd.unit(5)): units, drop-ins and the managers' configuration, which
//! share one syntax -- sections, assignments, continued lines and comments.
//! The engine reads an image's units with it, the module kit a unit's
//! `[Install]`, the modules check what they write by it and the repository's
//! rules read a unit's sections by it; the modules write every unit through
//! its typed form ([`written::Unit`]). A command line's words, prefixes and
//! commands are read by it too ([`command`]), and a word's specifiers
//! resolved as a step of their own ([`specifier`]): a value is kept as
//! written, and resolved only by what reads it (the coretech-r65 K15
//! ruling: one format, one crate).
//!
//! ```
//! use atomos_unit_file::UnitFile;
//! use atomos_unit_file::written::{Part, Unit};
//!
//! // A line continued -- a comment inside it dropped -- read as systemd
//! // reads it: the backslash a blank, the next line's indentation kept.
//! let text = "[Unit]\nDescription=a \\\n# dropped\n  b\n[Service]\nExecStart=/bin/a\n";
//! let read = UnitFile::read(text).expect("systemd loads it");
//! assert_eq!(read.last("Unit", "Description"), Some("a    b"));
//! assert_eq!(read.last("Service", "ExecStart"), Some("/bin/a"));
//!
//! // Written from its typed form, and read back to the same assignments.
//! let mut service = Part::new("Service");
//! service.directive("ExecStart", "/bin/a");
//! let mut unit = Unit::new();
//! unit.push(service);
//! let written = unit.text().expect("sayable");
//! assert_eq!(written, "[Service]\nExecStart=/bin/a\n");
//! assert_eq!(
//!     UnitFile::read(&written).expect("read back").last("Service", "ExecStart"),
//!     Some("/bin/a")
//! );
//! ```
//!
//! ## Why it is a crate of its own
//!
//! The format was read four times -- by the engine, the module kit, the
//! modules and the repository's rules, each with its own idea of a comment
//! inside a continued line -- and written twice. The repository's rules may
//! link only leaves (decision 0200), and the module kit is none, so the one
//! reader and writer is a leaf on nothing of the product: the place type of
//! its refusals and `thiserror`. A Desktop Entry's key file is another
//! dialect -- no continuation, a key's locale, its own escapes -- and has
//! its own reader (decision 0342).

#![forbid(unsafe_code)]

pub mod command;
mod read;
pub mod specifier;
pub mod written;

pub use read::{
    Assignment, BLANKS, LONGEST_LINE, PassedOver, Passing, Refusal, Refused, SPECIFIERS, Section,
    Statement, UnitFile, lines, statements, unknown_specifier,
};
