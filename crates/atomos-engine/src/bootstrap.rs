// SPDX-License-Identifier: Apache-2.0

//! Layer zero: the Debian root filesystem every build starts from.
//!
//! This is the one place the two halves meet. [`atomos_oci`] knows how to get
//! an image and reads it as data, deliberately deciding nothing about
//! ownership; [`atomos_image`] knows how to pack a tree and takes ownership as
//! an argument. Neither knows about the other, and this turns one into the
//! input of the next.
//!
//! The consequence is worth stating because it is the reason for the shape:
//! **a build can pack a Debian root filesystem without any privilege at all.**
//! Nothing here gives a file to `root` — it says that the file is root's, and
//! the packer writes that into the image.

use std::collections::BTreeMap;

use atomos_image::squashfs::{self, Attribute, Node};
use atomos_modulekit::Rootfs;
use atomos_modulekit::rootfs::{Content, Entry, Owner};
use atomos_oci::layer::{self, Kind, Present};
use atomos_oci::{Client, Digest, Document, Reference, Version, manifest};

use crate::store::Unstored;

/// The image every build starts from.
///
/// **Debian stable, and only stable** (§12c). Neither the distribution nor the
/// release is a field: when Debian changes hard, atomos changes hard with it,
/// and the break at a new release is accepted rather than carried as a second
/// set of rules for yesterday's Debian. Which codename `stable` meant for one
/// build is read back out of the image it produced, and printed.
///
/// The slim variant: what a minimal image leaves out is what §12c says we add
/// back deliberately rather than inherit.
pub const BASE_IMAGE: &str = "debian:stable-slim";

/// What can go wrong getting layer zero.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The reference cannot be read.
    #[error("the base image")]
    Reference(#[from] atomos_oci::reference::ParseError),

    /// The registry could not be talked to.
    #[error("fetching the base image")]
    Registry(#[from] atomos_oci::client::Error),

    /// What came back does not describe an image.
    #[error("the base image")]
    Manifest(#[from] atomos_oci::manifest::Error),

    /// A digest in the manifest is not one.
    #[error("the base image")]
    Digest(#[from] atomos_oci::digest::Error),

    /// A layer cannot be read.
    #[error("the base image")]
    Layer(#[from] layer::Error),

    /// The image names something a tree cannot hold.
    #[error("the base image: {0}")]
    Unpackable(String),

    /// The folded layers are not a tree the image can hold: a name below a
    /// link, a hard link to nothing.
    #[error("the base image")]
    Tree(#[from] atomos_modulekit::rootfs::PathError),
}

/// A root filesystem, and what it came from.
#[derive(Debug)]
pub struct Base {
    /// The digest the manifest was served under, which is what a build's
    /// record names: a tag can be moved under a build and a digest cannot
    /// (§13).
    pub digest: String,
    /// The image as a tree a module can write into, carrying the layers'
    /// ownership as data — which is the whole reason a build that is not
    /// privileged can still produce a root filesystem that is root's.
    pub rootfs: Rootfs,
    /// What was fetched or folded and could not be kept, and why: not a
    /// failure — the build has it in hand — but the next build fetches or
    /// folds it again, and that has a reason somebody should see (§6a).
    pub unkept: Vec<Unstored>,
}

/// Fetch the base image and fold its layers together.
///
/// What the tag means is asked every time. The folded tree for the manifest it
/// names is kept in the step store once it has been made (Q-076), so a build
/// whose base image has not moved neither unpacks nor folds a layer.
///
/// # Errors
///
/// [`Error`], naming which part of the pull failed.
pub fn fetch(reference: &str, cache: &crate::store::Cache) -> Result<Base, Error> {
    let reference = Reference::parse(reference)?;
    let remembered = cache.token_source(&reference.registry, &reference.repository);
    let mut client = Client::new(&reference);
    if let Some(address) = remembered.clone() {
        client = client.tokens_from(address);
    }

    let mut unkept = Vec::new();
    // What the tag means is asked every time (§13), with a HEAD a registry
    // does not count as a pull; what it names is addressed by digest, so it is
    // kept like a layer and a warm build fetches no manifest at all. A
    // registry that does not say the digest is asked the old way.
    let named = match &reference.version {
        Version::Tag(tag) => client.named(tag)?,
        Version::Digest(_) => None,
    };
    let (document, digest) = match named {
        Some(entry) => {
            let wanted = Digest::parse(&entry.digest)?;
            let bytes = kept(cache, &wanted, &mut unkept, || client.manifest(&entry))?;
            (manifest::read(&entry.media_type, &bytes)?, entry.digest)
        }
        None => client.document(&reference.version)?,
    };
    // Kept only when it is news: a write to the cache is a walk of it, and the
    // registry says the same thing on almost every build.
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
    let (manifest, digest) = match document {
        Document::Manifest(manifest) => (manifest, digest),
        Document::Index(index) => {
            // What the tag means now has just been asked; the manifest it
            // names is addressed by digest like a layer, so it is kept like
            // one and checked against the index that named it.
            let entry = index.for_this_machine()?;
            let wanted = Digest::parse(&entry.digest)?;
            let bytes = kept(cache, &wanted, &mut unkept, || client.manifest(entry))?;
            match manifest::read(&entry.media_type, &bytes)? {
                Document::Manifest(manifest) => (manifest, entry.digest.clone()),
                // An index whose entry names another index. The format allows
                // writing it; nothing produces it, and following it forever is
                // not a thing to do on a build path.
                Document::Index(_) => {
                    return Err(Error::Unpackable(
                        "an index that names another index, which atomos does not follow"
                            .to_owned(),
                    ));
                }
            }
        }
    };

    if let Some(rootfs) = cache.base_tree(&digest) {
        tracing::info!(
            "the base image is {digest}, its tree kept: {} paths",
            rootfs.len()
        );
        return Ok(Base {
            digest,
            rootfs,
            unkept,
        });
    }

    // A blob is addressed by the digest of its contents, so one that is
    // already here is the one the registry would serve: there is nothing for a
    // tag to move under and nothing to go stale. What the tag means is asked
    // of the registry every time, because a tag *can* move and that is the
    // question a build has to ask afresh (§13).
    //
    // One allowance for the whole image, asked before each layer is fetched:
    // the size a manifest gives is what bounds the download, and a layer held
    // is held until they are all folded.
    let mut allowance = layer::Allowance::whole();
    let mut layers = Vec::with_capacity(manifest.layers.len());
    for descriptor in &manifest.layers {
        let wanted = Digest::parse(&descriptor.digest)?;
        allowance.admit(descriptor.size)?;
        let bytes = kept(cache, &wanted, &mut unkept, || {
            client.blob(&wanted, descriptor.size)
        })?;
        layers.push(layer::read(&bytes, &mut allowance)?);
    }

    let rootfs = tree_of(layer::flatten(layers))?;
    tracing::info!(
        "the base image is {digest}, folded from {} layer(s): {} paths",
        manifest.layers.len(),
        rootfs.len()
    );
    // A cache that cannot be written does not stop a build that has the tree
    // in hand; it is said, because the next build folds it again.
    if let Err(why) = cache.keep_base_tree(&digest, &rootfs) {
        unkept.push(Unstored {
            summary: "the base image, folded into a tree".to_owned(),
            why,
        });
    }
    Ok(Base {
        digest,
        rootfs,
        unkept,
    })
}

/// What the store holds under a digest, or what `fetch` brings, which is then
/// kept.
///
/// Both halves hand back only bytes already checked against the digest: the
/// store verifies on the way out, and the client on the way in.
fn kept(
    cache: &crate::store::Cache,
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
            summary: format!("a part of the base image, {wanted}"),
            why,
        });
    }
    Ok(fetched)
}

/// What the base image brings that is not a description of a system.
///
/// `debian:trixie-slim` ships an `/etc/resolv.conf` naming Cloudflare's
/// resolvers — a convenience for somebody running a container, and for an
/// image this project builds it is a third party's resolver on every
/// machine, asked for every name, with nothing in the configuration saying
/// so. Q-035 is explicit that where a machine asks is the operator's
/// decision and never a default.
///
/// So the file is **emptied** rather than removed: emptied is what glibc reads
/// as "ask the local machine", and the programs in the build sandbox reach no
/// network to ask anyway (§15.5). What finally belongs in it is the network
/// phase's (Q-053).
const NOT_A_DESCRIPTION: &[&str] = &["etc/resolv.conf"];

/// The folded layers as a tree a module can write into.
///
/// Consumes: a Debian root filesystem is several hundred megabytes, and
/// copying it to change its shape would double that for nothing
/// ([Q-029](../../../docs/QUESTIONS.md)).
///
/// One thing the base image brings is not a description of a system and is
/// emptied on the way through: the `resolv.conf` naming Cloudflare, which
/// would otherwise be every machine's resolver (Q-035). The reasoning is
/// beside the list.
fn tree_of(files: BTreeMap<String, Present>) -> Result<Rootfs, Error> {
    let entries = files
        .into_iter()
        .map(|(path, present)| {
            // The attributes a sandbox step would hand back: none on a link,
            // and only those an image carries -- so whether a package step
            // ran does not decide them.
            let xattrs = match present.kind {
                Kind::Symlink(_) => BTreeMap::new(),
                _ => crate::sandbox::tree::kept(&present.xattrs),
            };
            let entry = Entry {
                content: match present.kind {
                    Kind::Directory => Content::Directory,
                    Kind::File(_) if NOT_A_DESCRIPTION.contains(&path.as_str()) => {
                        Content::File(Vec::new())
                    }
                    Kind::File(bytes) => Content::File(bytes),
                    Kind::Symlink(target) => Content::Symlink(target),
                    Kind::HardLink(target) => Content::HardLink(target),
                },
                mode: present.mode,
                owner: Owner::user(present.uid, present.gid),
                xattrs,
            };
            (path, entry)
        })
        .collect();
    Ok(Rootfs::seeded(entries)?)
}

/// The image as a tree the packer can write.
///
/// Borrows the contents rather than copying them, for the same reason the
/// folded layers are moved into [`Base::rootfs`] rather than copied: a root
/// filesystem is several hundred megabytes.
///
/// # Errors
///
/// [`Error::Unpackable`] for something the tree cannot hold, naming the path.
pub fn tree(rootfs: &Rootfs) -> Result<squashfs::Tree<'_>, Error> {
    let mut tree = squashfs::Tree::new();
    for (path, entry) in rootfs.entries() {
        // The twelve permission bits and nothing past them, which every way a
        // mode enters a tree already holds it to: one past them is a damaged
        // layer, not a mode to guess at.
        let mode = u16::try_from(entry.mode)
            .ok()
            .filter(|mode| mode & !0o7777 == 0)
            .ok_or_else(|| {
                Error::Unpackable(format!(
                    "/{path} has mode {:o}, which is more than the permission bits a filesystem \
                     records",
                    entry.mode
                ))
            })?;
        let node = Node {
            mode,
            uid: entry.owner.uid,
            gid: entry.owner.gid,
            // Not a time anything recorded: an image that carried the times of
            // whatever built it would differ from itself on every build (§13).
            mtime: 0,
            xattrs: entry
                .xattrs
                .iter()
                .map(|(name, value)| Attribute {
                    name: name.as_bytes().to_vec(),
                    value: value.clone(),
                })
                .collect(),
            content: match &entry.content {
                Content::Directory => squashfs::Content::Directory,
                Content::File(bytes) => squashfs::Content::File(bytes),
                Content::Symlink(target) => squashfs::Content::Symlink(target.as_bytes().to_vec()),
                Content::HardLink(target) => squashfs::Content::HardLink(target.clone()),
            },
        };
        tree.add(path, node)
            .map_err(|error| Error::Unpackable(atomos_modulekit::said(&error)))?;
    }
    Ok(tree)
}
