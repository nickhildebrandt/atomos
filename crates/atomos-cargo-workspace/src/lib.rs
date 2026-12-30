// SPDX-License-Identifier: Apache-2.0

//! The workspace as Cargo declares and locks it: a manifest ([`manifest`])
//! and the lock ([`lock`]), each read for what it means and refusing what
//! it cannot place with one error ([`Error`], by this path alone: §5d rule
//! 11), the workspace's members found from its manifest as Cargo finds
//! them ([`members`]), and the origin a member's manifest declares, what
//! its code came from ([`origin`], §5d rule 47). Every one of them is read
//! on the one reading of TOML, the `toml` crate's document, which Cargo
//! reads its files with ([`document`]).
//!
//! A manifest is read for the package it names and the crates it links, a
//! form TOML has but Cargo's files do not refused by its line:
//!
//! ```
//! use atomos_cargo_workspace::manifest;
//!
//! let read = manifest::read(
//!     "[package]\nname = \"atomos-a\"\n\n[dependencies]\natomos-b = { workspace = true }\n",
//! )
//! .expect("a manifest Cargo reads");
//! assert_eq!(read.name.as_deref(), Some("atomos-a"));
//! assert_eq!(read.linked, ["atomos-b"]);
//!
//! let refused = manifest::read("[patch.crates-io]\nx = { path = \"x\" }\n");
//! assert_eq!(refused.err().and_then(|refused| refused.line()), Some(1));
//! ```
//!
//! A leaf of the development tools, apart from `atomos-cargo` so that no
//! shipped program links a reading of TOML for code it does not run: the
//! cache epochs' crate, `atomos-epoch`, a build dependency alone, reads the
//! workspace with it beneath its closures on `atomos-graph`; the CI's
//! driver reads a fold's locks, the release set and the programs' manifests
//! with it, and the repository's rules a lock (decisions 0059 and 0200);
//! the repository's rule of origins, the register of adopted code and the
//! upstream watch read every member's origin with it.
//! It links `atomos-cargo` for the one error of a directory that cannot be
//! read ([`atomos_cargo::Unread`]). One reader of each file, for all of
//! them (§5d rule 28).

#![forbid(unsafe_code)]

pub mod document;
pub mod lock;
pub mod manifest;
pub mod members;
pub mod origin;

/// Why a manifest or the lock is refused: the one error of reading them
/// ([`manifest`], [`lock`]), each refusal by the line it is on, where it
/// has one -- and the cause of a manifest's origin unread for its TOML
/// ([`origin::Error::Toml`]), which the repository's rule of origins, the
/// register of adopted code and the upstream watch are handed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A text TOML does not read: its line, and TOML's own error as its
    /// cause.
    #[error("line {line}, {text:?}, is no TOML")]
    Unparsed {
        /// Which, counting from one.
        line: usize,
        /// What it says.
        text: String,
        /// What TOML says of it, boxed: it carries the text it was read
        /// from, and every error that holds this one would grow by it.
        #[source]
        source: Box<toml::de::Error>,
    },
    /// A line the reading refuses for its form.
    #[error(
        "line {line}, {text:?}, is {form}, which the reading of what a crate links does not know"
    )]
    Line {
        /// Which, counting from one.
        line: usize,
        /// What it says.
        text: String,
        /// What it is.
        form: &'static str,
    },
    /// A lock of a form this does not read.
    #[error("it is a lock of version {0}, and this reads versions 3 and 4, as Cargo writes them")]
    Version(String),
    /// A lock that does not say its form's version.
    #[error("it says no version of its form, as Cargo writes it at its top")]
    Unversioned,
    /// A package of the lock whose name or version is not one.
    #[error(
        "{name:?} {version:?} is no crate's name and version: a name is ASCII letters, digits, \
         '-' and '_', a version ASCII letters, digits, '.', '-' and '+', so that each names one \
         folder and one address"
    )]
    Unnamed {
        /// Its name.
        name: String,
        /// Its version.
        version: String,
    },
}

impl Error {
    /// The refusal of the line at `offset` of `text` for its form, `form`.
    pub(crate) fn at(text: &str, offset: usize, form: &'static str) -> Self {
        let line = document::line_of(text, offset);
        Self::Line {
            line,
            text: document::line_text(text, line).to_owned(),
            form,
        }
    }

    /// The line it is refused by, counting from one; none for a lock's
    /// version or a package's name, which are no one line.
    #[must_use]
    pub fn line(&self) -> Option<usize> {
        match self {
            Self::Unparsed { line, .. } | Self::Line { line, .. } => Some(*line),
            Self::Version(_) | Self::Unversioned | Self::Unnamed { .. } => None,
        }
    }
}
