// SPDX-License-Identifier: Apache-2.0

//! The container images a build fetched, as a module writes them (Q-142).
//!
//! A container's image is fetched while the machine is built and baked into
//! it: nothing is fetched at the first boot. The fetching is the build's --
//! the registry asked what a reference names, every blob held to its digest,
//! the layers folded into one tree as the base image's are (Q-177) -- and a
//! module is handed the result as data: the documents that describe the
//! image, and its files with the owners its layers gave them.

use crate::rootfs::Entry;

/// One image, fetched and folded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pulled {
    /// The reference made whole, as Podman names the image:
    /// `docker.io/library/redis:7-alpine`.
    pub name: String,
    /// The documents the registry served on the way to the image, each by
    /// its digest and as it was served: an index, where the reference named
    /// one, and the image's own manifest, last.
    pub documents: Vec<(String, Vec<u8>)>,
    /// The image's configuration, by its digest -- which is what Podman
    /// calls the image.
    pub config: (String, Vec<u8>),
    /// When its configuration says it was made, where that is a time.
    pub created: Option<String>,
    /// A name for the folded tree, 64 hexadecimal digits: the SHA-256 of
    /// what it was folded from. The configuration names each layer by the
    /// digest of what it holds, so one configuration is one tree.
    pub folded: String,
    /// Its layers folded into one tree, by path below the image's root, as
    /// the layers own them.
    pub files: Vec<(String, Entry)>,
}
