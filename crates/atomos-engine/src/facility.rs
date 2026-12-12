// SPDX-License-Identifier: Apache-2.0

//! The build facility's engine half ([decision 0056]): what a module that
//! builds from source is given, worked out from what the build already has --
//! the base image it started from, the indexes it verified, the step store,
//! and the operator's Secure Boot db key.
//!
//! [`crate::run`] hands a step these through
//! [`atomos_modulekit::facility::Facility`]; what each does is here, apart
//! from the run loop, so that each is tested on its own.
//!
//! - **An environment's packages** are named before it is made, from the
//!   verified indexes: the base image's own, each at the newest version an
//!   index names -- the environment is brought up to the archive first, as
//!   every image is (Q-284) -- and what the recipe's packages need, at
//!   theirs. That list, and not the archive's whole state, is what a result
//!   is keyed by: an update to a package the environment does not hold
//!   rebuilds nothing. And it is held to: an environment that came out
//!   holding a package the list did not name is refused, since its result
//!   would be kept under a key that leaves out what made it.
//! - **A pinned source** is fetched once and kept in the blob store by its
//!   SHA-256 -- the downloads every build and project share -- after its
//!   hash and its project's signature were checked: the clear-signed list
//!   of checksums, against the one key atomos carries by fingerprint, with
//!   atomos's own OpenPGP reader ([`crate::openpgp`]).
//! - **A result** is kept in the step store under the key its module worked
//!   out, as a layer of every path it holds ([`crate::layer`]).
//! - **A signature** is the db key's ([`crate::secure_boot::Signer`]), made
//!   here, outside every sandbox.
//!
//! [decision 0056]: ../../../docs/decisions/0056-the-build-sandbox-a-central-facility.md

use std::collections::{BTreeMap, BTreeSet};
use std::time::SystemTime;

use atomos_modulekit::facility::{Package, Pinned};
use atomos_modulekit::rootfs::{Entry, Rootfs};
use atomos_modulekit::sandbox::Refusal;
use atomos_oci::digest::Digest;

use crate::index::Catalogue;
use crate::openpgp::{Keyring, verify};
use crate::run::Download;
use crate::secure_boot::Signer;
use crate::store::Cache;

/// The architecture every package of an environment is for, besides `all`.
const ARCHITECTURE: &str = crate::rescue::ARCHITECTURE;

/// The largest list of checksums read: a few lines.
const LARGEST_CHECKSUMS: u64 = 64 << 10;

/// What a build gives a recipe besides the indexes it verified.
pub struct Recipes<'a> {
    /// The base image the build started from, before any step; none for a
    /// build that keeps none, because no step of it builds from source.
    pub base: Option<&'a BTreeMap<String, Entry>>,
    /// The store results and sources are kept in.
    pub cache: &'a Cache,
    /// The operator's Secure Boot db key, where there is one.
    pub signer: Option<&'a Signer>,
    /// Fetching a file of at most this many bytes: a source over HTTPS.
    pub download: &'a Download<'a>,
}

impl std::fmt::Debug for Recipes<'_> {
    /// Without the key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Recipes")
            .field("base", &self.base.map(BTreeMap::len))
            .field("signed", &self.signer.is_some())
            .finish_non_exhaustive()
    }
}

impl<'a> Recipes<'a> {
    /// [`atomos_modulekit::facility::Facility::base`].
    ///
    /// # Errors
    ///
    /// A [`Refusal`] where the build kept no base image.
    pub fn base(&self) -> Result<Rootfs, Refusal> {
        let base = self.base.ok_or_else(|| {
            Refusal(
                "this build kept no base image to make an environment from: only a build whose \
                 plan has a step that builds from source keeps one"
                    .to_owned(),
            )
        })?;
        let seeded = Rootfs::seeded(base.clone());
        seeded.map_err(|error| Refusal(format!("the base image as an environment: {error}")))
    }

    /// What a build gives its recipes: `base`, `cache`, `signer` and
    /// `download`, as the fields name them.
    #[must_use]
    pub fn new(
        base: Option<&'a BTreeMap<String, Entry>>,
        cache: &'a Cache,
        signer: Option<&'a Signer>,
        download: &'a Download<'a>,
    ) -> Self {
        Self {
            base,
            cache,
            signer,
            download,
        }
    }

    /// [`atomos_modulekit::facility::Facility::source`], as of now.
    ///
    /// # Errors
    ///
    /// As [`source`].
    pub fn source(&self, pinned: &Pinned<'_>) -> Result<Vec<u8>, Refusal> {
        source(self.cache, self.download, pinned, SystemTime::now())
    }

    /// [`atomos_modulekit::facility::Facility::sign_module`]: signed with
    /// the db key, or `None` for a build without one.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] for a key that cannot sign.
    pub fn sign_module(&self, module: &[u8]) -> Result<Option<Vec<u8>>, Refusal> {
        let signed = self.signer.map(|signer| signer.sign_module(module));
        let signed = signed.transpose();
        signed.map_err(|error| Refusal(error.to_string()))
    }

    /// What signs this build's modules, as a result's name in the store
    /// takes it: the db certificate's SHA-256, or none.
    #[must_use]
    pub fn signed_by(&self) -> Option<[u8; 32]> {
        self.signer.map(Signer::certificate_digest)
    }
}

/// Every package of an environment made of `base` with `names` installed,
/// as `catalogue` names each: the base image's own at the newest version an
/// index names, or at its own where none is newer; and what `names` need,
/// and what that needs, at the newest. Of a choice, the first the indexes
/// name, as [`Catalogue::weight`] takes it. In the order of their names.
///
/// # Errors
///
/// A [`Refusal`] naming a package in `names` no index names: a package the
/// recipe asks for that the archive does not have.
pub fn packages(
    catalogue: &Catalogue,
    base: &Rootfs,
    names: &[String],
) -> Result<Vec<Package>, Refusal> {
    let mut held: BTreeMap<String, Package> = BTreeMap::new();
    let mut next: Vec<String> = Vec::new();
    for ((name, architecture), version) in crate::manifest::versions(base) {
        let newest = catalogue
            .newest(&name, &architecture)
            .filter(|(newest, _)| {
                crate::version::compare(newest, &version) == std::cmp::Ordering::Greater
            });
        let package = match newest {
            // Brought up to the archive: what the newer version needs comes
            // with it.
            Some((newest, entry)) => {
                next.extend(choices(catalogue, &entry.depends));
                Package {
                    name: name.clone(),
                    version: newest.to_owned(),
                    architecture: architecture.clone(),
                    sha256: entry.sha256.clone(),
                }
            }
            None => Package {
                sha256: catalogue
                    .entry(&name, &version, &architecture)
                    .map_or_else(String::new, |entry| entry.sha256.clone()),
                name: name.clone(),
                version,
                architecture,
            },
        };
        held.insert(name, package);
    }
    for name in names {
        if newest(catalogue, name).is_none() {
            return Err(Refusal(format!(
                "the recipe asks for {name}, which no index this build verified names"
            )));
        }
    }
    next.extend(names.iter().cloned());
    while let Some(name) = next.pop() {
        // Each name once; and every name here is one an index names: the
        // recipe's were asked above, and `choices` takes no other.
        let found = (!held.contains_key(&name)).then(|| newest(catalogue, &name));
        let Some(Some((version, architecture, entry))) = found else {
            continue;
        };
        next.extend(choices(catalogue, &entry.depends));
        held.insert(
            name.clone(),
            Package {
                name,
                version: version.to_owned(),
                architecture: architecture.to_owned(),
                sha256: entry.sha256.clone(),
            },
        );
    }
    Ok(held.into_values().collect())
}

/// The newest version of `name` for this architecture or for all, with which
/// of the two it is.
fn newest<'c>(
    catalogue: &'c Catalogue,
    name: &str,
) -> Option<(&'c str, &'static str, &'c crate::index::Entry)> {
    catalogue
        .newest(name, ARCHITECTURE)
        .map(|(version, entry)| (version, ARCHITECTURE, entry))
        .or_else(|| {
            catalogue
                .newest(name, "all")
                .map(|(version, entry)| (version, "all", entry))
        })
}

/// Of each choice in `depends`, the first an index names: a virtual package
/// alone names nothing, and is left to what provides it.
fn choices(catalogue: &Catalogue, depends: &str) -> Vec<String> {
    depends
        .split(',')
        .filter_map(|choice| {
            choice
                .split('|')
                .map(str::trim)
                .find(|name| catalogue.names(name))
        })
        .map(str::to_owned)
        .collect()
}

/// Whether `environment` holds only packages `named` names, at the version
/// it names: what [`packages`] said it would.
///
/// # Errors
///
/// A [`Refusal`] naming the first that is not.
pub fn holds_only(environment: &Rootfs, named: &[Package]) -> Result<(), Refusal> {
    let named: BTreeSet<(&str, &str, &str)> = named
        .iter()
        .map(|package| {
            (
                package.name.as_str(),
                package.architecture.as_str(),
                package.version.as_str(),
            )
        })
        .collect();
    let held = crate::manifest::versions(environment);
    match held.iter().find(|((name, architecture), version)| {
        !named.contains(&(name.as_str(), architecture.as_str(), version.as_str()))
    }) {
        Some(((name, architecture), version)) => Err(Refusal(format!(
            "the environment holds {name} {version} ({architecture}), which the list of its \
             packages its result is kept under does not name: a result built with it would be \
             served to a build without it"
        ))),
        None => Ok(()),
    }
}

/// `pinned`, held to its SHA-256 and to its project's signature, as of `now`:
/// from the blob store, where an earlier build kept it once it held, or
/// fetched -- its list of checksums first, so that a signature that does not
/// hold costs no download of the release.
///
/// # Errors
///
/// A [`Refusal`]: what could not be fetched, a key that is not the pinned
/// one, a signature that does not hold, a list that does not name the hash,
/// or a file that is not the one pinned.
pub fn source(
    cache: &Cache,
    download: &Download<'_>,
    pinned: &Pinned<'_>,
    now: SystemTime,
) -> Result<Vec<u8>, Refusal> {
    let digest = Digest::read(&format!("sha256:{}", pinned.sha256))
        .map_err(|error| Refusal(format!("the pinned SHA-256 of {}: {error}", pinned.url)))?;
    if let Some(kept) = cache.blob(&digest) {
        tracing::debug!("{}: from the store", pinned.url);
        return Ok(kept);
    }
    let name = pinned
        .url
        .rsplit('/')
        .next()
        .filter(|name| !name.is_empty())
        .ok_or_else(|| Refusal(format!("{} names no file", pinned.url)))?;
    let checksums = download(pinned.checksums, LARGEST_CHECKSUMS)
        .map_err(|error| Refusal(atomos_journal::said(&error)))?;
    signed_for(pinned, name, &checksums, now)?;
    let fetched = download(pinned.url, pinned.size);
    let bytes = fetched.map_err(|error| Refusal(atomos_journal::said(&error)))?;
    kept(cache, pinned, &digest, bytes)
}

/// `bytes`, kept in the blob store under `digest` once they are the file
/// `pinned` names: its size and its SHA-256.
fn kept(
    cache: &Cache,
    pinned: &Pinned<'_>,
    digest: &Digest,
    bytes: Vec<u8>,
) -> Result<Vec<u8>, Refusal> {
    let found = hex::encode(openssl::sha::sha256(&bytes));
    if u64::try_from(bytes.len()).ok() != Some(pinned.size) || found != pinned.sha256 {
        return Err(Refusal(format!(
            "{} is {} bytes with the SHA-256 {found}, and atomos pins {} bytes with {}",
            pinned.url,
            bytes.len(),
            pinned.size,
            pinned.sha256
        )));
    }
    if let Err(error) = cache.keep_blob(digest, &bytes) {
        let url = pinned.url;
        tracing::info!("{url}: not kept, so fetched again next time: {error}");
    }
    Ok(bytes)
}

/// Whether `checksums`, a clear-signed list, is signed by the key `pinned`
/// carries and names `pinned`'s hash for `name`.
///
/// # Errors
///
/// A [`Refusal`] saying which of the three it is not.
pub fn signed_for(
    pinned: &Pinned<'_>,
    name: &str,
    checksums: &[u8],
    now: SystemTime,
) -> Result<(), Refusal> {
    let mut keyring = Keyring::default();
    keyring
        .read(pinned.key)
        .map_err(|error| Refusal(format!("the release key atomos carries: {error}")))?;
    if !keyring.anchor(pinned.fingerprint) {
        return Err(Refusal(format!(
            "the release key atomos carries is not the key of {}, which it pins",
            pinned.fingerprint
        )));
    }
    let verified = verify(&keyring, checksums, now).map_err(|error| {
        Refusal(format!(
            "{}, the signed list of checksums: {error}",
            pinned.checksums
        ))
    })?;
    let named = verified.text.lines().any(|line| {
        let mut fields = line.split_whitespace();
        fields.next() == Some(pinned.sha256)
            && fields.next().map(|file| file.trim_start_matches('*')) == Some(name)
            && fields.next().is_none()
    });
    if !named {
        return Err(Refusal(format!(
            "{}, signed by {}, does not name {} for {name}",
            pinned.checksums, pinned.fingerprint, pinned.sha256
        )));
    }
    Ok(())
}

/// What an earlier build kept under `key`, if the store holds a whole one.
#[must_use]
pub fn built(cache: &Cache, key: &[u8; 32]) -> Option<Rootfs> {
    let bytes = cache.recipe_result(key)?;
    let mut result = Rootfs::new();
    match crate::layer::apply(&mut result, &bytes) {
        Ok(_) => {
            result.take_changes();
            Some(result)
        }
        Err(error) => {
            let key = hex::encode(key);
            tracing::info!("a result kept under {key}: unread, built again: {error}");
            None
        }
    }
}

/// Keep `result` under `key`, every path it holds; never fatal.
pub fn keep(cache: &Cache, key: &[u8; 32], result: &Rootfs) {
    let every: BTreeSet<String> = result.entries().keys().cloned().collect();
    let bytes = crate::layer::encode(result, &every, &BTreeSet::new());
    if let Err(error) = cache.keep_recipe_result(key, &bytes) {
        let key = hex::encode(key);
        tracing::info!("a result built under {key}: not kept, built again next time: {error}");
    }
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::facility::Pinned;
    use atomos_oci::digest::Digest;

    use super::kept;
    use crate::store::Cache;

    #[test]
    fn a_fetched_file_is_kept_only_when_it_is_the_one_pinned() {
        let directory = tempfile::TempDir::new().expect("a directory");
        let cache = Cache::at(directory.path()).expect("a store");
        let sha256 = hex::encode(openssl::sha::sha256(b"release"));
        let digest = Digest::read(&format!("sha256:{sha256}")).expect("a digest");
        let pinned = Pinned {
            url: "https://example.org/release.tar.gz",
            sha256: &sha256,
            size: 7,
            checksums: "https://example.org/release.sha256.asc",
            key: b"",
            fingerprint: "",
        };
        let refused =
            kept(&cache, &pinned, &digest, b"another".to_vec()).expect_err("another file");
        assert!(
            refused.0.contains("and atomos pins 7 bytes with"),
            "{}",
            refused.0
        );
        assert_eq!(cache.blob(&digest), None, "nothing kept of it");
        assert_eq!(
            kept(&cache, &pinned, &digest, b"release".to_vec()).expect("the file"),
            b"release"
        );
        assert_eq!(
            cache.blob(&digest).as_deref(),
            Some(&b"release"[..]),
            "kept"
        );
        let unkept = Cache::none();
        assert_eq!(
            kept(&unkept, &pinned, &digest, b"release".to_vec()).expect("not kept, not refused"),
            b"release"
        );
    }

    #[test]
    fn a_store_that_cannot_keep_costs_a_fetch_or_a_build_and_fails_nothing() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::TempDir::new().expect("a directory");
        let cache = Cache::at(directory.path()).expect("a store");
        for place in ["blobs", "recipes"] {
            let at = directory.path().join(place);
            std::fs::create_dir_all(&at).expect("its place");
            std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o500))
                .expect("read-only");
        }
        let sha256 = hex::encode(openssl::sha::sha256(b"release"));
        let digest = Digest::read(&format!("sha256:{sha256}")).expect("a digest");
        let pinned = Pinned {
            url: "https://example.org/release.tar.gz",
            sha256: &sha256,
            size: 7,
            checksums: "https://example.org/release.sha256.asc",
            key: b"",
            fingerprint: "",
        };
        assert_eq!(
            kept(&cache, &pinned, &digest, b"release".to_vec()).expect("not kept, not refused"),
            b"release"
        );
        assert_eq!(cache.blob(&digest), None, "nothing kept");
        let mut result = atomos_modulekit::rootfs::Rootfs::new();
        result.write("/out", b"built", 0o644).expect("written");
        super::keep(&cache, &[3; 32], &result);
        assert!(super::built(&cache, &[3; 32]).is_none(), "nothing kept");
        for place in ["blobs", "recipes"] {
            std::fs::set_permissions(
                directory.path().join(place),
                std::fs::Permissions::from_mode(0o700),
            )
            .expect("its own again, to be removed");
        }
    }
}
