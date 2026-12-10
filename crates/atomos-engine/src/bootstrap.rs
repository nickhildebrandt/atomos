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
use atomos_modulekit::rootfs::Content;
use atomos_oci::layer::{self, Present};

use crate::images;
use crate::store::Unstored;

/// The image every build starts from.
///
/// **The one Debian this atomos builds on** (§12c, round 15's 3.5, decision
/// 0044): trixie, [`atomos_config::debian::RELEASE`], by its name and not as
/// `stable`, which would be another Debian the day Debian releases one.
/// Neither the distribution nor the release is a field; a new Debian is a
/// port, and a new atomos. The codename is read back out of the image a
/// build produced, and an image of another refused.
///
/// The slim variant: what a minimal image leaves out is what §12c says we add
/// back deliberately rather than inherit.
pub const BASE_IMAGE: &str = "debian:trixie-slim";

/// What can go wrong getting layer zero.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// It could not be asked for, fetched or read.
    #[error("the base image")]
    Image(#[from] images::Error),

    /// The image names something a tree cannot hold.
    #[error("the base image: {0}")]
    Unpackable(String),

    /// The folded layers are not a tree the image can hold: a name below a
    /// link, a hard link to nothing.
    #[error("the base image")]
    Tree(#[from] atomos_modulekit::rootfs::Error),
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
    let mut unkept = Vec::new();
    let mut resolved = images::resolve(reference, cache, &mut unkept)?;
    let digest = resolved.manifest_digest().to_owned();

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
    let layers = resolved.layers(cache, &mut unkept)?;
    let rootfs = tree_of(layer::flatten(layers))?;
    tracing::info!(
        "the base image is {digest}, folded from {} layer(s): {} paths",
        resolved.manifest.layers.len(),
        rootfs.len()
    );
    // A cache that cannot be written does not stop a build that has the tree
    // in hand; it is said, because the next build folds it again.
    if let Err(error) = cache.keep_base_tree(&digest, &rootfs) {
        unkept.push(Unstored {
            summary: "the base image, folded into a tree".to_owned(),
            why: error.to_string(),
        });
    }
    Ok(Base {
        digest,
        rootfs,
        unkept,
    })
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
            let mut entry = images::entry_of(present);
            if NOT_A_DESCRIPTION.contains(&path.as_str())
                && matches!(entry.content, Content::File(_))
            {
                entry.content = Content::File(Vec::new());
            }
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_image::squashfs::{self, Attribute, Node};
    use atomos_modulekit::Rootfs;
    use atomos_modulekit::rootfs::{Content, Entry, Owner};
    use atomos_oci::layer::{Kind, Present};

    use super::{Error, tree, tree_of};

    fn present(path: &str, kind: Kind, mode: u32) -> (String, Present) {
        (
            path.to_owned(),
            Present {
                path: path.to_owned(),
                kind,
                mode,
                uid: 0,
                gid: 0,
                xattrs: BTreeMap::new(),
            },
        )
    }

    #[test]
    fn the_base_image_s_resolver_is_emptied_and_nothing_else_it_brings() {
        let folded = |resolver: Kind| {
            tree_of(BTreeMap::from([
                present("etc", Kind::Directory, 0o755),
                present("etc/hostname", Kind::File(b"debian\n".to_vec()), 0o644),
                present("etc/resolv.conf", resolver, 0o644),
            ]))
            .expect("a tree")
        };
        let rootfs = folded(Kind::File(b"nameserver 1.1.1.1\n".to_vec()));
        let content = |rootfs: &Rootfs, path: &str| rootfs.entries()[path].content.clone();
        assert_eq!(
            content(&rootfs, "etc/resolv.conf"),
            Content::File(Vec::new())
        );
        assert_eq!(
            content(&rootfs, "etc/hostname"),
            Content::File(b"debian\n".to_vec())
        );
        // A link of that name says where to ask no more than an empty file:
        // it stays what it is.
        let stub = "../run/systemd/resolve/stub-resolv.conf".to_owned();
        let linked = folded(Kind::Symlink(stub.clone()));
        assert_eq!(content(&linked, "etc/resolv.conf"), Content::Symlink(stub));
        // A name below a file is no tree.
        assert!(matches!(
            tree_of(BTreeMap::from([
                present("etc", Kind::File(Vec::new()), 0o644),
                present("etc/hostname", Kind::File(Vec::new()), 0o644),
            ])),
            Err(Error::Tree(_))
        ));
    }

    #[test]
    fn the_packer_s_tree_is_the_image_s_with_no_time_in_it() {
        let mut rootfs = Rootfs::new();
        let mut carried = Entry::file(b"#!/bin/sh\n".to_vec(), 0o4755).owned_by(Owner::user(0, 50));
        carried
            .xattrs
            .insert("security.capability".to_owned(), vec![1, 2]);
        rootfs.put("/usr", Entry::directory(0o755)).expect("put");
        rootfs
            .put("/usr/bin", Entry::directory(0o755))
            .expect("put");
        rootfs.put("/usr/bin/ping", carried).expect("put");
        rootfs.link("/usr/bin/sh", "dash").expect("linked");
        rootfs
            .put(
                "/usr/bin/ping6",
                Entry {
                    content: Content::HardLink("usr/bin/ping".to_owned()),
                    ..Entry::file(Vec::new(), 0o4755)
                },
            )
            .expect("put");
        let node = |mode: u16, (uid, gid): (u32, u32), content| Node {
            mode,
            uid,
            gid,
            mtime: 0,
            xattrs: Vec::new(),
            content,
        };
        let mut wanted = squashfs::Tree::new();
        for (path, made) in [
            ("usr", node(0o755, (0, 0), squashfs::Content::Directory)),
            ("usr/bin", node(0o755, (0, 0), squashfs::Content::Directory)),
            (
                "usr/bin/ping",
                Node {
                    xattrs: vec![Attribute {
                        name: b"security.capability".to_vec(),
                        value: vec![1, 2],
                    }],
                    ..node(0o4755, (0, 50), squashfs::Content::File(b"#!/bin/sh\n"))
                },
            ),
            (
                "usr/bin/ping6",
                node(
                    0o4755,
                    (0, 0),
                    squashfs::Content::HardLink("usr/bin/ping".to_owned()),
                ),
            ),
            (
                "usr/bin/sh",
                node(0o777, (0, 0), squashfs::Content::Symlink(b"dash".to_vec())),
            ),
        ] {
            wanted.add(path, made).expect("added");
        }
        assert_eq!(
            format!("{:?}", tree(&rootfs).expect("a tree")),
            format!("{wanted:?}")
        );
    }

    #[test]
    fn what_a_filesystem_cannot_record_is_refused_naming_its_path() {
        let refused = |rootfs: &Rootfs| match tree(rootfs) {
            Err(Error::Unpackable(why)) => why,
            other => panic!("{other:?}"),
        };
        let mut moded = Rootfs::new();
        moded.put("/etc", Entry::directory(0o40755)).expect("put");
        assert_eq!(
            refused(&moded),
            "/etc has mode 40755, which is more than the permission bits a filesystem records"
        );
        let mut long = Rootfs::new();
        long.link("/far", &"x".repeat(4096)).expect("linked");
        assert!(refused(&long).contains("Linux holds one to 4095"));
    }

    #[test]
    fn the_base_image_is_the_one_debian_by_its_name() {
        assert_eq!(
            super::BASE_IMAGE,
            format!("debian:{}-slim", atomos_config::debian::RELEASE)
        );
    }
}
