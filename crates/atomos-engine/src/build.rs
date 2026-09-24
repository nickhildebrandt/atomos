// SPDX-License-Identifier: Apache-2.0

//! One configuration, one image.
//!
//! The four pieces in order, and nothing else: the base image is fetched and
//! folded into a tree, the plan is derived, the steps run, and the tree is
//! packed. Each of those is somewhere else and testable on its own; what lives
//! here is only the order they go in.
//!
//! **Nothing touches the disk** between the registry and the image
//! ([decision 0010](../../../docs/decisions/0010-the-tree-is-data.md)). The
//! caller hands in something to write the image to, and that is the only
//! output.

use std::io::{Seek, Write};

use atomos_config::Config;
use atomos_image::squashfs::{self, Zstd};
use atomos_modulekit::{Registry, Sandbox, Sources};

use crate::store::Cache;
use crate::{bootstrap, plan, run};

/// What a build did.
///
/// Counts rather than contents: it is what a person is told and what a
/// manifest records, and neither wants the image in it.
#[derive(Debug, PartialEq, Eq)]
pub struct Built {
    /// The digest the base image's manifest was served under — what a lockfile
    /// pins to, because a tag can be moved under a build and a digest cannot
    /// (§13).
    pub base: String,
    /// What the base image brought, before any step ran.
    pub from_base: usize,
    /// What the build did and did not have to do.
    pub report: run::Report,
    /// How many paths the finished image holds.
    pub entries: usize,
    /// How large the image is.
    pub bytes: u64,
}

/// What can go wrong building.
///
/// One variant per piece, so that a failure says which of the four it was
/// before it says anything else (§6).
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The base image could not be had.
    #[error("{0}")]
    Base(#[from] bootstrap::Error),

    /// The configuration could not be turned into a plan.
    #[error("{0}")]
    Plan(#[from] plan::Error),

    /// A step failed.
    #[error("{0}")]
    Run(#[from] Box<run::Error>),

    /// The tree could not be packed.
    #[error("packing the image: {0}")]
    Pack(#[from] squashfs::Error),
}

/// Build an image from a configuration, and write it out.
///
/// # Errors
///
/// [`Error`], naming which of the four pieces failed and what it said.
pub fn build<W: Write + Seek>(
    config: &Config,
    registry: &Registry,
    sources: &Sources,
    sandbox: &dyn Sandbox,
    cache: &Cache,
    out: &mut W,
) -> Result<Built, Error> {
    // The plan first, because it needs nothing from the network and a
    // configuration no plan can be derived from should not cost a pull. What
    // the steps read is gathered before it, because a plan cannot be keyed
    // without knowing what went into it.
    let aux = plan::gather(config, registry, sources)?;
    let plan = plan::derive(config, registry, &aux)?;

    let base = bootstrap::fetch(bootstrap::BASE_IMAGE, cache)?;
    let digest = base.digest.clone();
    let mut rootfs = base.into_rootfs();
    let from_base = rootfs.len();

    let report =
        run::run(&plan, registry, &mut rootfs, sources, sandbox, cache).map_err(Box::new)?;

    let tree = bootstrap::tree(&rootfs)?;
    squashfs::write(&tree, out, &Zstd::default())?;
    // From the writer rather than by counting: the image is padded out to a
    // block, and the number a person is told should be the file they get.
    let bytes = out.stream_position().map_err(squashfs::Error::from)?;

    Ok(Built {
        base: digest,
        from_base,
        report,
        entries: rootfs.len(),
        bytes,
    })
}
