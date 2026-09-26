// SPDX-License-Identifier: Apache-2.0

//! What a finished image must not contain.
//!
//! Asked of the tree, once, after every step has run and before anything is
//! packed — which is the only place the question can be answered at all. A
//! module sees the part of the image it wrote; the assertion daemon sees a
//! *running* machine, where the same file may be something the machine made for
//! itself. In between there is exactly one moment at which "this is what will
//! ship" is a true statement, and this is it.
//!
//! ## Private key material
//!
//! One rule today. A private key inside the image is the same private key on
//! every machine built from that configuration, which is the fault the `ssh`
//! module takes the packaged host keys out again to avoid, which
//! `keys: generate` hands to the operator instead of writing down
//! ([decision 0013](../../../docs/decisions/0013-generated-key-material.md)),
//! and which the vault exists so that nobody has to commit.
//!
//! Each of those is a rule somebody has to keep. This is the one place that
//! notices when one of them was not kept — including by a package that ships an
//! example key, or by a `files:` copy that was never meant to be in a build.
//!
//! **It refuses rather than warns.** §12: an image that carries a secret is not
//! an image to ship with a note attached.

use atomos_modulekit::Rootfs;
use atomos_modulekit::rootfs::Content;

/// What the beginning of a private key looks like, whoever wrote it.
///
/// PEM, OpenSSH's own format and PKCS#8 all say it in the first line, and all
/// three end the line this way. Spelled here as well as in the assertion
/// daemon, because the two run on opposite sides of a build and share no crate
/// (§5) — and because a check that depended on the daemon being installed would
/// not be a check on a shipped image.
const PRIVATE_KEY: &str = "PRIVATE KEY-----";

/// How much of a file has to be read to see that beginning.
///
/// Every format that matters says so in its first line. Reading whole files
/// would be reading the whole image, twice, for nothing.
const ENOUGH: usize = 256;

/// The image carries something it must not.
#[derive(Debug, thiserror::Error)]
#[error(
    "{path:?} in the finished image looks like private key material, and an image that carries \
     one carries it to every machine built from this configuration. If a package shipped it, \
     remove it in a step; if it is a secret this machine needs, it belongs in the vault; if it \
     is somebody's own key, `keys: generate` hands the private half to the operator instead"
)]
pub struct Carries {
    /// The path, as the image keys it.
    pub path: String,
}

/// Look through the finished tree for what must not be in it.
///
/// # Errors
///
/// [`Carries`], naming the first such file. The first rather than all of them:
/// the second is nearly always the same mistake, and a build that stops says
/// what to do about one thing.
pub fn nothing_secret(image: &Rootfs) -> Result<(), Carries> {
    for (path, entry) in image.entries() {
        let Content::File(contents) = &entry.content else {
            continue;
        };
        let beginning = &contents[..contents.len().min(ENOUGH)];
        if String::from_utf8_lossy(beginning).contains(PRIVATE_KEY) {
            return Err(Carries {
                path: format!("/{path}"),
            });
        }
    }
    Ok(())
}
