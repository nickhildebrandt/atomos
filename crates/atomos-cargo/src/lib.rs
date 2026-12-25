// SPDX-License-Identifier: Apache-2.0

//! Cargo's files as the workspace reads them:
//! a manifest ([`manifest`]) and the lock ([`lock`]), each read for what
//! it means and refusing what it cannot place with one error ([`Error`]);
//! the workspace's members found from its manifest as Cargo finds them
//! ([`members`]); the features cargo resolves
//! in each build root, as the CI's driver writes them down and the cache
//! epochs read them ([`resolved`]), and what `cargo tree` answers they are
//! read from ([`tree`]); Cargo's configuration, `.cargo/config.toml`, the
//! keys the repository's configuration may hold each read strictly, in the
//! one spelling the repository writes them, and every other line refused
//! ([`configuration`]); the checksum file of a crate laid as a directory
//! source ([`vendored`]); and what of a caller's environment a build of the
//! workspace never inherits ([`environment`]), the release's and a test's
//! alike. Every TOML of them is read by the one reading of TOML, the `toml`
//! crate's document, which Cargo reads its files with ([`document`]):
//! rustup's toolchain file, read by `atomos-toolchain-file`, too.
//!
//! A leaf, depending on nothing of this project but two other leaves: the
//! one reader of tab-separated values, `atomos-tsv`, which the resolved
//! features are read and written by, and the one FNV-1a, `atomos-crc`'s,
//! which their inputs are hashed by (the architecture review's R9-4;
//! roadmap M0.296): the cache epochs' crate, `atomos-epoch`, reads the workspace with
//! it beneath its closures on `atomos-graph`, and the CI's driver -- a fold
//! of two locks, the resolved features' generator, the deps stage's hold
//! on every configuration of Cargo's -- links it and no crate of the
//! product, as decisions 0059 and 0200 have the driver build while the
//! product does not; the repository's rules (`atomos-conformance`) read
//! the configuration with it too, and hand it the processor baseline
//! rather than have it link the baseline's crate. One reading of TOML and
//! one writer of the resolved features for all of them (§5d rule 28), and
//! one reader of each file for every crate but the repository's rules:
//! those of `atomos-conformance` and the deps stage of `atomos-ci` read a
//! manifest's and the lock's tables on the same reading of TOML to judge
//! them, which roadmap M0.423 puts on a lenient model here.
//! The harness, `atomos-testkit`, links it for the list of what a build
//! never inherits alone, which the driver may not reach through the
//! harness (§5d rule 3).

#![forbid(unsafe_code)]

pub mod configuration;
pub mod document;
pub mod environment;
pub mod lock;
pub mod manifest;
pub mod members;
pub mod resolved;
pub mod tree;
pub mod vendored;

use std::path::PathBuf;

/// Why a Cargo file is refused: the one error of reading a manifest, the
/// lock and the resolved features ([`manifest`], [`lock`], [`resolved`]),
/// each refusal by the line it is on, where it has one.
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
    /// The line the refusal is on, counting from one: 0 for a refusal of
    /// the whole file, a lock of a form this does not read or one that says
    /// none, and a package whose name or version is none.
    #[must_use]
    pub fn line(&self) -> usize {
        match self {
            Self::Unparsed { line, .. } | Self::Line { line, .. } => *line,
            Self::Version(_) | Self::Unversioned | Self::Unnamed { .. } => 0,
        }
    }

    /// The refusal of the line at `offset` of `text` for its form, `form`.
    pub(crate) fn at(text: &str, offset: usize, form: &'static str) -> Self {
        let line = document::line_of(text, offset);
        Self::Line {
            line,
            text: document::line_text(text, line).to_owned(),
            form,
        }
    }
}

/// A file or a directory that cannot be read: the one error of reading
/// one, for the inputs of the resolved features here and for every file
/// a cache epoch reads.
#[derive(Debug, thiserror::Error)]
#[error("{} cannot be read", path.display())]
pub struct Unread {
    /// The file or directory.
    pub path: PathBuf,
    /// Why not.
    #[source]
    pub source: std::io::Error,
}
