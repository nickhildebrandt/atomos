// SPDX-License-Identifier: Apache-2.0

//! Debian's own formats, read once ([decision 0273]).
//!
//! Every format here is text Debian writes in one syntax -- a control
//! file's paragraphs (Debian Policy 5.1) -- or the layout of a binary
//! package (`deb(5)`):
//!
//! - [`paragraph`]: the paragraphs and their fields, simple, folded and
//!   multiline, read and written;
//! - [`packages`]: a package as the archive's `Packages` index names it;
//! - [`release`]: the fields of a `Release` file, the text an `InRelease`
//!   signs, its checksums of the indexes above all;
//! - [`relation`]: relationships between packages (Policy 7.1), with
//!   their alternatives, architecture qualifiers and version constraints;
//! - [`provides`]: the virtual packages a package provides (Policy 7.5);
//! - [`source`]: the source package a binary package was built from
//!   (Policy 5.6.1);
//! - [`version`]: a version's syntax (Policy 5.6.12) and Debian's order of
//!   versions, held to `dpkg --compare-versions`;
//! - [`name`]: a package's name (Policy 5.6.1);
//! - [`status`]: dpkg's database of what is installed, every state it
//!   keeps a package in defined once;
//! - [`deb`]: a binary package's members, over the `ar` archive the caller
//!   reads.
//!
//! The crate is pure: it reads text and bytes it is handed, and no file,
//! process or clock. Where the text comes from, and whether it is to be
//! trusted -- a signed release's text is handed over only once its
//! signature holds, by the engine's own verifier (decision 0024) -- is the
//! caller's. Each reader takes what Debian Policy allows and refuses the
//! rest, at the line it is on -- stricter than dpkg in a package's name and
//! a version's characters, which dpkg reads with a warning or none -- and
//! each has a fuzz target of its own.
//!
//! [decision 0273]: ../../../docs/decisions/0273-debian-s-formats-read-once.md

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod deb;
mod digest;
pub mod name;
pub mod packages;
pub mod paragraph;
pub mod provides;
pub mod relation;
pub mod release;
pub mod source;
pub mod status;
pub mod version;
