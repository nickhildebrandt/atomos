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
use atomos_oci::{Client, Digest, Document, Reference};

/// The image a build starts from when nothing says otherwise.
///
/// **Which distribution** is not configurable (§11b) — it is Debian, and a field
/// for it would be a field for combinations nobody has tested. **Which release**
/// is, from a closed list, because hardware support and a machine's lifetime are
/// the operator's to weigh: see [`base_image`] and `atomos_config::RELEASES`.
pub const BASE_IMAGE: &str = "debian:trixie-slim";

/// The base image for a release.
///
/// The slim variant in every case: what a minimal image leaves out is what §12c
/// says we add back deliberately rather than inherit.
#[must_use]
pub fn base_image(release: &str) -> String {
    format!("debian:{release}-slim")
}

/// What can go wrong getting layer zero.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The reference cannot be read.
    #[error("the base image {0}")]
    Reference(#[from] atomos_oci::reference::ParseError),

    /// The registry could not be talked to.
    #[error("fetching the base image: {0}")]
    Registry(#[from] atomos_oci::client::Error),

    /// What came back does not describe an image.
    #[error("the base image: {0}")]
    Manifest(#[from] atomos_oci::manifest::Error),

    /// A digest in the manifest is not one.
    #[error("the base image: {0}")]
    Digest(#[from] atomos_oci::digest::Error),

    /// A layer cannot be read.
    #[error("the base image: {0}")]
    Layer(#[from] layer::Error),

    /// The image names something a tree cannot hold.
    #[error("the base image: {0}")]
    Unpackable(String),
}

/// A root filesystem, and what it came from.
#[derive(Debug)]
pub struct Base {
    /// The digest the manifest was served under, which is what a lockfile
    /// pins to: a tag can be moved under a build and a digest cannot (§13).
    pub digest: String,
    /// Every path in the image, with what the layers said about it.
    pub files: BTreeMap<String, Present>,
}

/// Fetch the base image and fold its layers together.
///
/// # Errors
///
/// [`Error`], naming which part of the pull failed.
pub fn fetch(reference: &str, cache: &crate::store::Cache) -> Result<Base, Error> {
    let reference = Reference::parse(reference)?;
    let mut client = Client::new(&reference);

    let (document, digest) = client.document(&reference.version)?;
    let (manifest, digest) = match document {
        Document::Manifest(manifest) => (manifest, digest),
        Document::Index(index) => {
            let entry = index.for_this_machine()?;
            let pinned = reference.pinned(&entry.digest);
            let (document, digest) = client.document(&pinned.version)?;
            match document {
                Document::Manifest(manifest) => (manifest, digest),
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

    // A blob is addressed by the digest of its contents, so one that is
    // already here is the one the registry would serve: there is nothing for a
    // tag to move under and nothing to go stale. What the manifest says is
    // asked of the registry every time, because a tag *can* move and that is
    // the question a build has to ask afresh.
    let mut layers = Vec::with_capacity(manifest.layers.len());
    for descriptor in &manifest.layers {
        let wanted = Digest::parse(&descriptor.digest)?;
        let bytes = if let Some(bytes) = cache.blob(&wanted) {
            bytes
        } else {
            let fetched = client.blob(&wanted, descriptor.size)?;
            // A cache that cannot be written does not stop a build that has
            // the bytes in hand.
            let _ = cache.keep_blob(&wanted, &fetched);
            fetched
        };
        layers.push(layer::read(&bytes)?);
    }

    Ok(Base {
        digest,
        files: layer::flatten(&layers),
    })
}

impl Base {
    /// What the base image brings that is not a description of a system.
    ///
    /// `debian:trixie-slim` ships an `/etc/resolv.conf` naming Cloudflare's
    /// resolvers — a convenience for somebody running a container, and for an
    /// image this project builds it is a third party's resolver on every
    /// machine, asked for every name, with nothing in the configuration saying
    /// so. Q-035 is explicit that where a machine asks is the operator's
    /// decision and never a default.
    ///
    /// So the file is **emptied** rather than removed: emptied is what the build
    /// sandbox binds the builder's own resolver over, and what glibc reads as
    /// "ask the local machine". What finally belongs in it is the network
    /// phase's (Q-053).
    const NOT_A_DESCRIPTION: &'static [&'static str] = &["etc/resolv.conf"];

    /// The image as a tree a module can write into.
    ///
    /// Consumes: a Debian root filesystem is several hundred megabytes, and
    /// copying it to change its shape would double that for nothing
    /// ([Q-029](../../../docs/QUESTIONS.md)). What comes back carries the
    /// layers' ownership as data — which is the whole reason a build that is
    /// not privileged can still produce a root filesystem that is root's.
    ///
    /// One thing the base image brings is not a description of a system and is
    /// emptied on the way through: the `resolv.conf` naming Cloudflare, which
    /// would otherwise be every machine's resolver (Q-035). The reasoning is
    /// beside the list, in the source.
    #[must_use]
    pub fn into_rootfs(self) -> Rootfs {
        let entries = self
            .files
            .into_iter()
            .map(|(path, present)| {
                let entry = Entry {
                    content: match present.kind {
                        Kind::Directory => Content::Directory,
                        Kind::File(_) if Self::NOT_A_DESCRIPTION.contains(&path.as_str()) => {
                            Content::File(Vec::new())
                        }
                        Kind::File(bytes) => Content::File(bytes),
                        Kind::Symlink(target) => Content::Symlink(target),
                        Kind::HardLink(target) => Content::HardLink(target),
                    },
                    mode: present.mode,
                    owner: Owner::user(present.uid, present.gid),
                    xattrs: present.xattrs,
                };
                (path, entry)
            })
            .collect();
        Rootfs::seeded(entries)
    }
}

/// The image as a tree the packer can write.
///
/// Borrows the contents rather than copying them, for the same reason
/// [`Base::into_rootfs`] moves them.
///
/// # Errors
///
/// [`Error::Unpackable`] for something the tree cannot hold, naming the path.
pub fn tree(rootfs: &Rootfs) -> Result<squashfs::Tree<'_>, Error> {
    let mut tree = squashfs::Tree::new();
    for (path, entry) in rootfs.entries() {
        let node = Node {
            mode: u16::try_from(entry.mode).unwrap_or(0o644),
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
            .map_err(|error| Error::Unpackable(error.to_string()))?;
    }
    Ok(tree)
}
