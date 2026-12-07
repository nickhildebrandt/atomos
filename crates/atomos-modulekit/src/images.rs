// SPDX-License-Identifier: Apache-2.0

//! The container images a build fetched, as a module writes them (Q-142).
//!
//! A container's image is fetched while the machine is built and baked into
//! it: nothing is fetched at the first boot. The fetching is the build's --
//! the registry asked what a reference names, every blob held to its digest,
//! the layers folded into one tree as the base image's are (Q-177) -- and a
//! module is handed the result as data: the documents that describe the
//! image, and its files with the owners its layers gave them.
//!
//! A step says which images it writes ([`crate::Step::pulls`]). What each
//! reference names is asked before any step runs, and goes into where the
//! step's result is kept: a tag that moved is an image the step writes
//! again, and a step whose result is kept fetches no layer at all.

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
    /// Whom its configuration says it runs as, `User` as written -- a name
    /// or an id, with a group after a colon or without -- and empty where it
    /// says none, which is root.
    pub user: String,
    /// A name for the folded tree, 64 hexadecimal digits: the SHA-256 of
    /// what it was folded from. The configuration names each layer by the
    /// digest of what it holds, so one configuration is one tree.
    pub folded: String,
    /// Its layers folded into one tree, by path below the image's root, as
    /// the layers own them.
    pub files: Vec<(String, Entry)>,
}

/// Where a module gets an image a step names ([`crate::Step::pulls`]).
pub trait Images {
    /// The image a reference names, as this build found it: fetched and
    /// folded now, for the step that writes it.
    ///
    /// # Errors
    ///
    /// Why there is none, in words, for the step's failure.
    fn pulled(&self, reference: &str) -> Result<Pulled, String>;
}

/// What a build that fetches no image answers.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoImages;

impl Images for NoImages {
    fn pulled(&self, reference: &str) -> Result<Pulled, String> {
        Err(format!(
            "{reference}: this build fetches no container image -- no step said it writes one"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::{Images, NoImages};

    #[test]
    fn a_build_that_fetches_no_image_says_which_it_was_asked_for() {
        let said = NoImages
            .pulled("docker.io/library/redis:7")
            .expect_err("none");
        assert!(
            said.starts_with("docker.io/library/redis:7: this build fetches no container image"),
            "{said}"
        );
    }
}
