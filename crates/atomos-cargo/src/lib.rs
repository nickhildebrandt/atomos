// SPDX-License-Identifier: Apache-2.0

//! Cargo's files as the workspace reads them, and the hash read with them:
//! a manifest ([`manifest`]), the lock ([`lock`]), both on a small reading
//! of TOML that refuses what it cannot place with one error ([`Error`], by
//! this path alone: §5d rule 11); the workspace's members found from its
//! manifest as Cargo finds them ([`members`]); the features cargo resolves
//! in each build root, as the CI's driver writes them down and the cache
//! epochs read them ([`resolved`]), and what `cargo tree` answers they are
//! read from ([`tree`]); Cargo's configuration, `.cargo/config.toml`, the
//! keys the repository's configuration may hold each read strictly and
//! every other line refused ([`configuration`]); and FNV-1a ([`fnv`]).
//!
//! A leaf, depending on nothing of this project (the architecture review's
//! R9-4): the cache epochs' crate, `atomos-epoch`, reads the workspace with
//! it beneath its closures on `atomos-graph`, and the CI's driver -- a fold
//! of two locks, the resolved features' generator, the deps stage's hold
//! on every configuration of Cargo's -- links it and no crate of the
//! product, as decisions 0059 and 0200 have the driver build while the
//! product does not; the repository's rules (`atomos-conformance`) read
//! the configuration with it too, and hand it the processor baseline
//! rather than have it link the baseline's crate. One reader of each file,
//! one writer of the resolved features and one hash, for all of them (§5d
//! rule 28).

#![forbid(unsafe_code)]

pub mod configuration;
pub mod fnv;
pub mod lock;
pub mod manifest;
pub mod members;
pub mod resolved;
mod toml;
pub mod tree;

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
