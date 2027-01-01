// SPDX-License-Identifier: Apache-2.0

//! An OCI image a registry serves: what its reference names, fetched (Q-142).
//!
//! No root starts from one any more -- an image's and a build environment's
//! are laid from Debian's packages (Q-375, Q-400). What stays is what a
//! foreign image needs, taken by digest only, to be called by the pinning
//! of the lock list (roadmap M5.35, 47-imagedigests) and by its tests
//! alone until then; a container image atomos makes of its
//! own programs is written by [`atomos_oci::image`] and fetched from
//! nowhere (roadmap M15.27). What the reference names is asked of its
//! registry on every build (§13, Q-260), with a `HEAD` a registry does not
//! count as a pull; what that names is addressed by digest and kept like a
//! layer, so a build that already holds it fetches nothing; every blob is
//! held to its digest.

use std::collections::BTreeMap;

use atomos_cryptography::tls::revocation::Checked;
use atomos_modulekit::rootfs::{Content, Entry, Owner};
use atomos_oci::client::Client;
use atomos_oci::digest::Digest;
use atomos_oci::layer::{self, Kind, Present};
use atomos_oci::manifest::{self, Document, Manifest};
use atomos_oci::reference::{Reference, Version};

use crate::store::{Cache, Downloaded, Retention, Undownloaded, Unstored};

atomos_error::error! {
    /// Why an image could not be had. Each cause says what was being done.
    #[derive(Debug)]
    pub enum Error {
        /// The reference cannot be read.
        #[error(transparent)]
        Reference(#[from] atomos_oci::reference::Error),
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
    pub client: Client,
}

/// Ask what a reference names, and fetch -- or find kept -- every document
/// on the way to the image's manifest, the registry's chain judged as
/// `checked` says: the program's revocation source, made once in its
/// `main`.
///
/// # Errors
///
/// [`Error`], naming which part failed.
pub fn resolve(
    written: &str,
    cache: &Cache,
    unkept: &mut Vec<Unstored>,
    checked: Checked,
) -> Result<Resolved, Error> {
    let reference = Reference::read(written)?;
    let remembered = cache.token_source(&reference.registry, &reference.repository);
    let mut client = Client::new(&reference, checked);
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
            let wanted = Digest::read(&entry.digest)?;
            let bytes = kept(cache, &wanted, unkept, || client.manifest(&entry))?;
            (
                manifest::read(&entry.media_type, &bytes)?,
                entry.digest,
                bytes,
            )
        }
        (Version::Digest(digest), None) => {
            let wanted = Digest::read(digest)?;
            // Read as the registry served it, with the type it said, where
            // it was fetched; by what it carries where it was kept.
            let mut served = None;
            let bytes = kept(cache, &wanted, unkept, || {
                let (document, _, bytes) = client.document(&reference.version)?;
                served = Some(document);
                Ok(bytes)
            })?;
            let document = match served {
                Some(document) => document,
                None => manifest::read_kept(&bytes)?,
            };
            (document, digest.clone(), bytes)
        }
        (Version::Tag(_), None) => client.document(&reference.version)?,
    };
    // Kept only when it is news: a write to the cache is a walk of it, and
    // the registry says the same thing on almost every build.
    if let Some(source) = client.token_source()
        && remembered.as_deref() != Some(source)
        && let Err(error) =
            cache.remember_token_source(&reference.registry, &reference.repository, source)
    {
        unkept.push(Unstored {
            summary: "where the registry hands out tokens".to_owned(),
            why: error.to_string(),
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
            let wanted = Digest::read(&entry.digest)?;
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
            let wanted = Digest::read(&descriptor.digest)?;
            allowance.admit(descriptor.size)?;
            let client = &mut self.client;
            let bytes = kept(cache, &wanted, unkept, || {
                client.blob(&wanted, descriptor.size)
            })?;
            layers.push(layer::read(&bytes, &mut allowance)?);
        }
        Ok(layers)
    }
}

/// What the store holds under a digest, or what `fetch` brings, which is then
/// kept: the one way of every download ([`Cache::download`]), which holds
/// both halves to the digest -- what is kept on every read, and what the
/// client brings, which the client has checked on its way in too.
pub(crate) fn kept(
    cache: &Cache,
    wanted: &Digest,
    unkept: &mut Vec<Unstored>,
    fetch: impl FnOnce() -> Result<Vec<u8>, atomos_oci::client::Error>,
) -> Result<Vec<u8>, Error> {
    match cache.download(Retention::Collected, wanted, None, fetch) {
        Ok(Downloaded { bytes, unkept: why }) => {
            // A cache that cannot be written does not stop a build that has
            // the bytes in hand; it is said, because the next build
            // downloads them again.
            if let Some(error) = why {
                unkept.push(Unstored {
                    summary: format!("a part of an image, {wanted}"),
                    why: error.to_string(),
                });
            }
            Ok(bytes)
        }
        Err(Undownloaded::Unfetched(error)) => Err(error.into()),
        Err(Undownloaded::Mismatched { .. }) => {
            Err(Error::Digest(atomos_oci::digest::Error::Mismatch {
                expected: wanted.to_string(),
            }))
        }
    }
}

/// One folded path as an entry of a tree: the mode and the attributes a
/// sandbox step would hand back -- a file's without a set-ID bit (decision
/// 0325), none on a link, and only those an image carries, each it does not
/// said as a step's is -- so whether a package step ran does not decide
/// them.
#[must_use]
pub fn entry_of(present: Present) -> Entry {
    let (mode, xattrs) = if let Kind::Symlink(_) = present.kind {
        (
            crate::unprivileged::laid(present.mode, false),
            BTreeMap::new(),
        )
    } else {
        let directory = matches!(present.kind, Kind::Directory);
        let (mode, xattrs, said) =
            crate::sandbox::tree::held(present.mode, directory, &present.xattrs, &present.path);
        for said in said {
            crate::sandbox::notice(&said);
        }
        (mode, xattrs)
    };
    Entry {
        content: match present.kind {
            Kind::Directory => Content::Directory,
            Kind::File(bytes) => Content::File(bytes),
            Kind::Symlink(target) => Content::Symlink(target),
            Kind::HardLink(target) => Content::HardLink(target),
        },
        mode,
        owner: Owner::user(present.uid, present.gid),
        xattrs,
    }
}

#[cfg(test)]
mod tests {
    use atomos_oci::digest::Digest;

    use super::{Error, kept};
    use crate::store::Cache;

    #[test]
    fn what_a_fetch_brings_that_is_not_the_part_named_is_refused_and_not_kept() {
        // Requirement: Q-307, never a download that is not the file named.
        // Technique: fault injection, a fetch that brings other bytes than
        // its digest names. Oracle: the digest.
        let directory = tempfile::TempDir::new().expect("a directory");
        let cache = Cache::at(directory.path()).expect("a store");
        let wanted = Digest::read(&format!(
            "sha256:{}",
            atomos_hexadecimal::encode(atomos_cryptography::digest::content(b"a layer"))
        ))
        .expect("a digest");
        let mut unkept = Vec::new();
        let refused = kept(&cache, &wanted, &mut unkept, || Ok(b"another".to_vec()))
            .expect_err("not the part named");
        assert!(
            matches!(&refused, Error::Digest(atomos_oci::digest::Error::Mismatch { expected })
                if *expected == wanted.to_string()),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(cache.blob(&wanted, None), None, "nothing kept");
        assert!(unkept.is_empty(), "{unkept:?}");
    }
}
