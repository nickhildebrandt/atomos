// SPDX-License-Identifier: Apache-2.0

//! Container images: what a reference names, fetched, and folded (Q-142).
//!
//! The base image every build starts from and the images a machine runs its
//! containers from are fetched the same way, here. What a reference names is
//! asked of its registry on every build (§13, Q-260), with a `HEAD` a
//! registry does not count as a pull; what that names is addressed by digest
//! and kept like a layer, so a build that already holds it fetches nothing;
//! every blob is held to its digest.
//!
//! A container's image is then folded into one tree, as the base image is
//! (Q-177), and handed to the module that writes Podman's store
//! ([`atomos_modulekit::images`]) -- only when that module's step runs: a
//! step whose result is kept fetches no layer. What each reference names
//! goes into where that result is kept, so a tag that moved is an image the
//! step writes again.

use std::collections::BTreeMap;
use std::sync::Mutex;

use atomos_modulekit::images::{Images, Pulled};
use atomos_modulekit::rootfs::{Content, Entry, Owner};
use atomos_oci::layer::{self, Kind, Present};
use atomos_oci::{Client, Digest, Document, Manifest, Reference, Version, manifest};
use openssl::sha::Sha256;

use crate::store::{Cache, Unstored};

/// Why an image could not be had. Each cause says what was being done.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The reference cannot be read.
    #[error(transparent)]
    Reference(#[from] atomos_oci::reference::ParseError),
    /// The registry could not be talked to.
    #[error(transparent)]
    Registry(#[from] atomos_oci::client::Error),
    /// What came back does not describe an image.
    #[error(transparent)]
    Manifest(#[from] atomos_oci::manifest::Error),
    /// A digest it names is not one.
    #[error(transparent)]
    Digest(#[from] atomos_oci::digest::Error),
    /// A layer cannot be read.
    #[error(transparent)]
    Layer(#[from] layer::Error),
    /// The registry served something atomos does not follow.
    #[error("{0}")]
    Unfollowed(&'static str),
}

/// What a reference names now, and the client that asked.
#[derive(Debug)]
pub struct Resolved {
    /// The reference, as it was read.
    pub reference: Reference,
    /// Each document on the way to the image, by digest, as it was served:
    /// an index, where the reference names one, and the image's manifest,
    /// last. The first is what the reference names.
    pub documents: Vec<(String, Vec<u8>)>,
    /// The image's manifest.
    pub manifest: Manifest,
    /// The client that asked, holding whatever token the registry gave it.
    client: Client,
}

/// Ask what a reference names, and fetch -- or find kept -- every document
/// on the way to the image's manifest.
///
/// # Errors
///
/// [`Error`], naming which part failed.
pub fn resolve(
    written: &str,
    cache: &Cache,
    unkept: &mut Vec<Unstored>,
) -> Result<Resolved, Error> {
    let reference = Reference::parse(written)?;
    let remembered = cache.token_source(&reference.registry, &reference.repository);
    let mut client = Client::new(&reference);
    if let Some(address) = remembered.clone() {
        client = client.tokens_from(address);
    }
    // What a tag means is asked every time (§13), with a HEAD a registry does
    // not count as a pull; what it names is addressed by digest, so it is
    // kept like a layer and a warm build fetches no manifest at all. A
    // registry that does not say the digest is asked the old way.
    //
    // A reference by digest names what it names for good: a document kept
    // under it is the one the registry would serve, and nothing is asked
    // (Q-260).
    let named = match &reference.version {
        Version::Tag(tag) => client.named(tag)?,
        Version::Digest(_) => None,
    };
    let (document, digest, bytes) = match (&reference.version, named) {
        (_, Some(entry)) => {
            let wanted = Digest::parse(&entry.digest)?;
            let bytes = kept(cache, &wanted, unkept, || client.manifest(&entry))?;
            (
                manifest::read(&entry.media_type, &bytes)?,
                entry.digest,
                bytes,
            )
        }
        (Version::Digest(digest), None) => {
            let wanted = Digest::parse(digest)?;
            if let Some(bytes) = cache.blob(&wanted) {
                (manifest::read_kept(&bytes)?, digest.clone(), bytes)
            } else {
                let served = client.document(&reference.version)?;
                if let Err(why) = cache.keep_blob(&wanted, &served.2) {
                    unkept.push(Unstored {
                        summary: format!("a part of an image, {wanted}"),
                        why,
                    });
                }
                served
            }
        }
        (Version::Tag(_), None) => client.document(&reference.version)?,
    };
    // Kept only when it is news: a write to the cache is a walk of it, and
    // the registry says the same thing on almost every build.
    if let Some(source) = client.token_source()
        && remembered.as_deref() != Some(source)
        && let Err(why) =
            cache.remember_token_source(&reference.registry, &reference.repository, source)
    {
        unkept.push(Unstored {
            summary: "where the registry hands out tokens".to_owned(),
            why,
        });
    }
    let mut documents = vec![(digest, bytes)];
    let manifest = match document {
        Document::Manifest(manifest) => manifest,
        Document::Index(index) => {
            // What the tag means has just been asked; the manifest it names
            // for this machine is addressed by digest like a layer, so it is
            // kept like one and held to the index that named it.
            let entry = index.for_this_machine()?;
            let wanted = Digest::parse(&entry.digest)?;
            let bytes = kept(cache, &wanted, unkept, || client.manifest(entry))?;
            let read = manifest::read(&entry.media_type, &bytes)?;
            documents.push((entry.digest.clone(), bytes));
            match read {
                Document::Manifest(manifest) => manifest,
                // An index whose entry names another index. The format allows
                // writing it; nothing produces it, and following it forever is
                // not a thing to do on a build path.
                Document::Index(_) => {
                    return Err(Error::Unfollowed(
                        "an index that names another index, which atomos does not follow",
                    ));
                }
            }
        }
    };
    Ok(Resolved {
        reference,
        documents,
        manifest,
        client,
    })
}

impl Resolved {
    /// What the reference names: the digest of the document served for it.
    #[must_use]
    pub fn digest(&self) -> &str {
        self.documents
            .first()
            .map_or("", |(digest, _)| digest.as_str())
    }

    /// The digest of the image's own manifest.
    #[must_use]
    pub fn manifest_digest(&self) -> &str {
        self.documents
            .last()
            .map_or("", |(digest, _)| digest.as_str())
    }

    /// Every layer, fetched or found kept and read, oldest first, out of what
    /// one image may unpack to.
    ///
    /// # Errors
    ///
    /// [`Error`], naming the layer.
    pub fn layers(
        &mut self,
        cache: &Cache,
        unkept: &mut Vec<Unstored>,
    ) -> Result<Vec<Vec<layer::Entry>>, Error> {
        // One allowance for the whole image, asked before each layer is
        // fetched: the size a manifest gives is what bounds the download, and
        // a layer held is held until they are all folded.
        let mut allowance = layer::Allowance::whole();
        let mut layers = Vec::with_capacity(self.manifest.layers.len());
        for descriptor in &self.manifest.layers {
            let wanted = Digest::parse(&descriptor.digest)?;
            allowance.admit(descriptor.size)?;
            let client = &mut self.client;
            let bytes = kept(cache, &wanted, unkept, || {
                client.blob(&wanted, descriptor.size)
            })?;
            layers.push(layer::read(&bytes, &mut allowance)?);
        }
        Ok(layers)
    }

    /// The image's configuration, fetched or found kept.
    fn config(&mut self, cache: &Cache, unkept: &mut Vec<Unstored>) -> Result<Vec<u8>, Error> {
        let descriptor = &self.manifest.config;
        let wanted = Digest::parse(&descriptor.digest)?;
        let client = &mut self.client;
        kept(cache, &wanted, unkept, || {
            client.blob(&wanted, descriptor.size)
        })
    }

    /// The image fetched and folded, as the module that writes it is handed
    /// it.
    fn pulled(&mut self, cache: &Cache, unkept: &mut Vec<Unstored>) -> Result<Pulled, Error> {
        let config = self.config(cache, unkept)?;
        let layers = self.layers(cache, unkept)?;
        let config_digest = self.manifest.config.digest.clone();
        // What the tree is folded from is what the configuration names: each
        // layer by the digest of what it holds.
        let mut hasher = Sha256::new();
        hasher.update(config_digest.as_bytes());
        let folded = hasher
            .finish()
            .iter()
            .fold(String::with_capacity(64), |mut out, byte| {
                use std::fmt::Write as _;
                let _ = write!(out, "{byte:02x}");
                out
            });
        Ok(Pulled {
            name: self.reference.named(),
            documents: self.documents.clone(),
            created: created(&config),
            user: user(&config),
            config: (config_digest, config),
            folded,
            files: folded_tree(layers),
        })
    }
}

/// What the store holds under a digest, or what `fetch` brings, which is then
/// kept.
///
/// Both halves hand back only bytes already checked against the digest: the
/// store verifies on the way out, and the client on the way in.
pub(crate) fn kept(
    cache: &Cache,
    wanted: &Digest,
    unkept: &mut Vec<Unstored>,
    fetch: impl FnOnce() -> Result<Vec<u8>, atomos_oci::client::Error>,
) -> Result<Vec<u8>, Error> {
    if let Some(bytes) = cache.blob(wanted) {
        return Ok(bytes);
    }
    let fetched = fetch()?;
    // A cache that cannot be written does not stop a build that has the
    // bytes in hand; it is said, because the next build downloads them again.
    if let Err(why) = cache.keep_blob(wanted, &fetched) {
        unkept.push(Unstored {
            summary: format!("a part of an image, {wanted}"),
            why,
        });
    }
    Ok(fetched)
}

/// One folded path as an entry of a tree: the attributes a sandbox step
/// would hand back -- none on a link, and only those an image carries -- so
/// whether a package step ran does not decide them.
#[must_use]
pub fn entry_of(present: Present) -> Entry {
    let xattrs = match present.kind {
        Kind::Symlink(_) => BTreeMap::new(),
        _ => crate::sandbox::tree::kept(&present.xattrs),
    };
    Entry {
        content: match present.kind {
            Kind::Directory => Content::Directory,
            Kind::File(bytes) => Content::File(bytes),
            Kind::Symlink(target) => Content::Symlink(target),
            Kind::HardLink(target) => Content::HardLink(target),
        },
        mode: present.mode,
        owner: Owner::user(present.uid, present.gid),
        xattrs,
    }
}

/// An image's layers folded into one tree, as entries in path order.
#[must_use]
pub fn folded_tree(layers: Vec<Vec<layer::Entry>>) -> Vec<(String, Entry)> {
    layer::flatten(layers)
        .into_iter()
        .map(|(path, present)| (path, entry_of(present)))
        .collect()
}

/// The images a build's steps write: each asked what it names before any
/// step runs, and fetched and folded when a step that writes it runs.
#[derive(Debug)]
pub struct Fetching<'a> {
    /// Each reference as a step wrote it, and what it names now.
    resolved: Mutex<BTreeMap<String, Resolved>>,
    /// Where blobs are kept.
    cache: &'a Cache,
    /// What could not be kept, for the build report.
    unkept: Mutex<Vec<Unstored>>,
}

impl<'a> Fetching<'a> {
    /// Ask what each reference names.
    ///
    /// # Errors
    ///
    /// The reference that could not be resolved, and why.
    pub fn asked(
        references: impl IntoIterator<Item = String>,
        cache: &'a Cache,
    ) -> Result<Self, (String, Error)> {
        let mut resolved = BTreeMap::new();
        let mut unkept = Vec::new();
        for reference in references {
            if resolved.contains_key(&reference) {
                continue;
            }
            let found = resolve(&reference, cache, &mut unkept)
                .map_err(|error| (reference.clone(), error))?;
            tracing::info!(
                "the container image {reference} is {}",
                found.manifest_digest()
            );
            resolved.insert(reference, found);
        }
        Ok(Self {
            resolved: Mutex::new(resolved),
            cache,
            unkept: Mutex::new(unkept),
        })
    }

    /// What a step that writes these images is kept under besides its key:
    /// the digest of every document each reference names, in the order the
    /// references are given. None where one of them was not asked about.
    #[must_use]
    pub fn state(&self, references: &[String]) -> Option<[u8; 32]> {
        let resolved = self.resolved.lock().ok()?;
        let mut hasher = Sha256::new();
        for reference in references {
            let found = resolved.get(reference)?;
            hasher.update(&(reference.len() as u64).to_le_bytes());
            hasher.update(reference.as_bytes());
            for (digest, _) in &found.documents {
                hasher.update(&(digest.len() as u64).to_le_bytes());
                hasher.update(digest.as_bytes());
            }
        }
        Some(hasher.finish())
    }

    /// Each reference, what it names and the digest of the image's own
    /// manifest, for the build's record.
    #[must_use]
    pub fn named(&self) -> Vec<(String, String, String)> {
        self.resolved.lock().map_or_else(
            |_| Vec::new(),
            |resolved| {
                resolved
                    .iter()
                    .map(|(reference, found)| {
                        (
                            reference.clone(),
                            found.digest().to_owned(),
                            found.manifest_digest().to_owned(),
                        )
                    })
                    .collect()
            },
        )
    }

    /// What could not be kept while asking and fetching.
    #[must_use]
    pub fn unkept(&self) -> Vec<Unstored> {
        self.unkept
            .lock()
            .map(|mut unkept| std::mem::take(&mut *unkept))
            .unwrap_or_default()
    }
}

impl Images for Fetching<'_> {
    fn pulled(&self, reference: &str) -> Result<Pulled, String> {
        let said = |error: &Error| {
            format!(
                "the container image {reference}: {}",
                atomos_modulekit::said(error)
            )
        };
        let mut resolved = self
            .resolved
            .lock()
            .map_err(|_| format!("the container image {reference}: a fetch before it failed"))?;
        let found = resolved.get_mut(reference).ok_or_else(|| {
            format!("the container image {reference}: this build did not ask what it names")
        })?;
        let mut unkept = Vec::new();
        let pulled = found
            .pulled(self.cache, &mut unkept)
            .map_err(|error| said(&error));
        if let Ok(mut all) = self.unkept.lock() {
            all.extend(unkept);
        }
        pulled
    }
}

/// When an image's configuration says it was made, where that is written as
/// a time is -- digits and the marks RFC 3339 uses, no longer than one is --
/// and nothing for anything else, which goes into the store's records as it
/// is.
fn created(config: &[u8]) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct Configuration {
        created: Option<String>,
    }
    let read: Configuration = serde_json::from_slice(config).ok()?;
    read.created.filter(|time| {
        (20..=35).contains(&time.len())
            && time
                .bytes()
                .all(|byte| byte.is_ascii_digit() || b"-:.+TZ".contains(&byte))
    })
}

/// Whom an image's configuration says it runs as, as written; empty where it
/// says none, or is not a configuration that can say.
fn user(config: &[u8]) -> String {
    #[derive(serde::Deserialize)]
    struct Configuration {
        config: Option<Runs>,
    }
    #[derive(serde::Deserialize)]
    struct Runs {
        #[serde(rename = "User")]
        user: Option<String>,
    }
    serde_json::from_slice::<Configuration>(config)
        .ok()
        .and_then(|read| read.config?.user)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::{created, user};

    #[test]
    fn a_time_is_taken_and_anything_else_is_not() {
        for (config, expected) in [
            (
                r#"{"created":"2026-04-16T23:53:26.803599608Z"}"#,
                Some("2026-04-16T23:53:26.803599608Z"),
            ),
            (
                r#"{"created":"2026-04-16T23:53:26+02:00"}"#,
                Some("2026-04-16T23:53:26+02:00"),
            ),
            (r#"{"created":"yesterday"}"#, None),
            (r#"{"created":"2026-04-16T23:53:26Z\n"}"#, None),
            ("{}", None),
            ("not json", None),
        ] {
            assert_eq!(created(config.as_bytes()).as_deref(), expected, "{config}");
        }
    }

    #[test]
    fn whom_an_image_runs_as_is_taken_as_written() {
        for (config, expected) in [
            (r#"{"config":{"User":"nginx:nginx"}}"#, "nginx:nginx"),
            (r#"{"config":{"User":"1000"}}"#, "1000"),
            (r#"{"config":{"User":""}}"#, ""),
            (r#"{"config":{}}"#, ""),
            ("{}", ""),
            ("not json", ""),
        ] {
            assert_eq!(user(config.as_bytes()), expected, "{config}");
        }
    }
}
