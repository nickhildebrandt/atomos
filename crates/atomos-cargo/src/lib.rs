// SPDX-License-Identifier: Apache-2.0

//! Cargo's files as the workspace reads them, and the hash read with them:
//! a manifest ([`manifest`]), the lock ([`lock`]) and Cargo's configuration,
//! `.cargo/config.toml` ([`configuration`]), each on the one small reading
//! of TOML ([`toml`]) that refuses what it cannot place; the features cargo
//! resolves in each build root, as the CI's driver writes them down and the
//! cache epochs read them ([`resolved`]); and FNV-1a ([`fnv`]).
//!
//! A leaf, depending on nothing of this project (the architecture review's
//! R9-4): the cache epochs' crate, `atomos-epoch`, reads the workspace with
//! it beneath its closures on `atomos-graph`, and the CI's driver -- a fold
//! of two locks, the resolved features' generator, the holder of every
//! configuration of Cargo's the index holds -- links it and no crate of the
//! product, as decisions 0059 and 0200 have the driver build while the
//! product does not; the image programs' build reads the workspace's
//! configuration with it, told the processor baseline by its caller
//! (decision 0301), never linked to it. One reader of each file, one
//! writer of the resolved features and one hash, for all of them (§5d
//! rule 28).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod configuration;
pub mod fnv;
pub mod lock;
pub mod manifest;
pub mod resolved;
pub mod toml;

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
