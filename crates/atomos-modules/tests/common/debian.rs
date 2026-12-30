// SPDX-License-Identifier: Apache-2.0

//! Debian's archive as a build asks it, for the tests that talk to a mirror:
//! its release files verified, its indexes read, and the root a build lays
//! from them (Q-375) -- there is no base image to start from.

use atomos_engine::index::Catalogue;
use atomos_engine::mirror::{self, Mirrors};
use atomos_engine::upstream::Unfetched;
use atomos_modulekit::build::Build;
use atomos_modulekit::module::Error;
use atomos_modulekit::packages::Variant;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sandbox::Sandbox;
use atomos_modulekit::sources::Sources;
use atomos_modulekit::written::Written;

/// What a build gives its package steps in place of a network (§15.5),
/// found out as a build does.
pub(crate) struct Debian {
    /// Every package the verified indexes name.
    pub(crate) catalogue: Catalogue,
    /// The moment its release files carry, every program's
    /// `SOURCE_DATE_EPOCH` as a build gives it (Q-277).
    pub(crate) epoch: Option<u64>,
    client: atomos_oci::fetch::Fetcher,
}

impl Debian {
    /// The archive the package module names, asked now.
    pub(crate) fn asked() -> Self {
        let client = atomos_oci::fetch::Fetcher::alone(super::checked());
        let fetch = |url: &str| {
            client
                .bytes(url, 64 << 20)
                .map_err(atomos_engine::upstream::Unfetched::from)
        };
        let registry = atomos_modules::registry().expect("it registers");
        let cache = atomos_engine::store::Cache::none();
        let heard = atomos_engine::upstream::ask(
            (&registry, &cache),
            true,
            (&Mirrors::network(), &[]),
            &fetch,
            std::time::SystemTime::now(),
        );
        let (catalogue, _) = atomos_engine::index::read(&heard.indexes, &cache, &|path: &str| {
            fetch(&mirror::address(path))
        })
        .expect("the indexes");
        Self {
            catalogue,
            epoch: heard.asked.epoch(),
            client,
        }
    }

    /// A package's file, at `path` below the archives' root, of `size`
    /// bytes: from Debian's network.
    pub(crate) fn fetch(&self, path: &str, size: u64) -> Result<Vec<u8>, Unfetched> {
        self.client
            .bytes(&mirror::address(path), size)
            .map_err(Unfetched::from)
    }
}

/// A file from the network, of at most `most` bytes, as a build fetches one.
pub(crate) fn downloaded(url: &str, most: u64) -> Result<Vec<u8>, Unfetched> {
    atomos_oci::fetch::Fetcher::alone(super::checked())
        .bytes(url, most)
        .map_err(Unfetched::from)
}

/// Debian's root, as the package module lays it in `sandbox`: its essential
/// and required packages, laid by the extractor and installed by dpkg.
pub(crate) fn root(sandbox: &dyn Sandbox) -> Result<Rootfs, Error> {
    let mut image = Rootfs::new();
    atomos_modules::apt::lay(
        &mut Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox,
            written: &Written::default(),
        },
        Variant::Required,
    )?;
    Ok(image)
}
