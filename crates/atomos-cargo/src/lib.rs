// SPDX-License-Identifier: Apache-2.0

//! Cargo's files that a shipped program reads, or that the workspace reads
//! without a reading of TOML: the lock ([`lock`]), read strictly, every
//! line one cargo writes and no reading of TOML -- the workspace's one
//! reader of a `Cargo.lock`, its own and a project's that a shipped program
//! builds alike; the features cargo resolves in each build
//! root, as the CI's driver writes them down and the cache epochs read
//! them, each line it cannot place refused with one error ([`resolved`],
//! [`Error`], by this path alone: §5d rule 11), and what `cargo tree`
//! answers they are read from ([`tree`]); Cargo's configuration, `.cargo/config.toml`, the
//! keys the repository's configuration may hold each read strictly and
//! every other line refused ([`configuration`]); the checksum file of a
//! crate laid as a directory source ([`vendored`]); what `cargo package`
//! writes into a crate beside its sources -- its file of the commit it was
//! packaged from read strictly, the names of the others ([`packaged`]); what
//! of a caller's environment a build of the workspace never inherits
//! ([`environment`]), the release's and a test's alike; and the one grammar
//! of an SPDX licence expression, a manifest's `license`, with the one type
//! read by it ([`licence`]). A manifest and the
//! workspace's members are read on the `toml` crate's document by
//! `atomos-cargo-workspace`, which no shipped program links: this crate,
//! which the image programs' build, the recipes and the recipe runner link,
//! links no reading of TOML.
//!
//! A leaf, depending on nothing of this project but two other leaves: the
//! one reader of tab-separated values, `atomos-tsv`, which the resolved
//! features are read and written by, and the one FNV-1a, `atomos-checksum`'s,
//! which their inputs are hashed by (the architecture review's R9-4;
//! roadmap M0.296): the cache epochs' crate, `atomos-epoch`, reads the
//! resolved features with it, and the CI's driver -- the resolved features'
//! generator, the deps stage's hold on every configuration of Cargo's --
//! links it and no crate of the product, as decisions 0059 and 0200 have
//! the driver build while the product does not; the repository's rules
//! (`atomos-conformance`) read the configuration with it too, and hand it
//! the processor baseline rather than have it link the baseline's crate.
//! One reader of each file, one writer of the resolved features, for all of
//! them (§5d rule 28).
//! The harness, `atomos-testkit`, links it for the list of what a build
//! never inherits alone, which the driver may not reach through the
//! harness (§5d rule 3).

#![forbid(unsafe_code)]

pub mod configuration;
pub mod environment;
pub mod licence;
pub mod lock;
pub mod packaged;
pub mod resolved;
pub mod tree;
pub mod vendored;

use std::path::PathBuf;

/// A line of the resolved features' file this reading cannot be sure of.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line}, {text:?}, is {form}, which the reading of what a crate links does not know")]
pub struct Error {
    /// Which, counting from one.
    pub line: usize,
    /// What it says.
    pub text: String,
    /// What it is.
    pub form: &'static str,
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
