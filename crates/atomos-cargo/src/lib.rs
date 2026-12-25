// SPDX-License-Identifier: Apache-2.0

//! Cargo's files as the workspace reads them, and the hash read with them:
//! a manifest ([`manifest`]), the lock ([`lock`]), both on a small reading
//! of TOML that refuses what it cannot place; the features cargo resolves
//! in each build root, as the CI's driver writes them down and the cache
//! epochs read them ([`resolved`]), and what `cargo tree` answers they are
//! read from ([`tree`]); and FNV-1a ([`fnv`]). And what of a caller's
//! environment a build of the workspace never inherits ([`environment`]),
//! the release's and a test's alike.
//!
//! A leaf, depending on nothing of this project (the architecture review's
//! R9-4): the cache epochs' crate, `atomos-epoch`, reads the workspace with
//! it beneath its closures on `atomos-graph`, and the CI's driver -- a fold
//! of two locks, the resolved features' generator -- links it and no crate
//! of the product, as decisions 0059 and 0200 have the driver build while
//! the product does not. One reader of each file, one writer of the
//! resolved features and one hash, for both (§5d rule 28). The harness,
//! `atomos-testkit`, links it for the list of what a build never inherits
//! alone, which the driver may not reach through the harness (§5d rule 3).

#![forbid(unsafe_code)]

pub mod environment;
pub mod fnv;
pub mod lock;
pub mod manifest;
pub mod resolved;
mod toml;
pub mod tree;

use std::path::PathBuf;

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
