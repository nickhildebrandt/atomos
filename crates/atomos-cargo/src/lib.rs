// SPDX-License-Identifier: Apache-2.0

//! Cargo's files as the workspace reads them:
//! a manifest ([`manifest`]), on a small reading of TOML that refuses what
//! it cannot place with one error ([`Error`], by this path alone: §5d rule
//! 11); the lock ([`lock`]), read strictly, every line one cargo writes --
//! the workspace's one reader of a `Cargo.lock`, its own and a shipped
//! program's alike; the workspace's members found from its
//! manifest as Cargo finds them ([`members`]); the features cargo resolves
//! in each build root, as the CI's driver writes them down and the cache
//! epochs read them ([`resolved`]), and what `cargo tree` answers they are
//! read from ([`tree`]); Cargo's configuration, `.cargo/config.toml`, the
//! keys the repository's configuration may hold each read strictly and
//! every other line refused ([`configuration`]); the checksum file of a
//! crate laid as a directory source ([`vendored`]); and what of a caller's
//! environment a build of the workspace never inherits ([`environment`]),
//! the release's and a test's alike.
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
//! rather than have it link the baseline's crate. One reader of each file,
//! one writer of the resolved features, for all of them (§5d rule 28).
//! The harness, `atomos-testkit`, links it for the list of what a build
//! never inherits alone, which the driver may not reach through the
//! harness (§5d rule 3).

#![forbid(unsafe_code)]

pub mod configuration;
pub mod environment;
pub mod lock;
pub mod manifest;
pub mod members;
pub mod resolved;
mod toml;
pub mod tree;
pub mod vendored;

use std::path::PathBuf;

pub use toml::Error;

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
