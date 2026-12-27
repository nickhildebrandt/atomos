// SPDX-License-Identifier: Apache-2.0

//! What a release says of itself, written and checked in the repository
//! (roadmap M0.345, M2.6; decision 0200's product-linking tasks): `cargo
//! xtask release describe` and `release verify`, which the CI's driver
//! hands to this program, as it hands it the manual, because both link the
//! product -- the engine's CycloneDX writer and its reader of Debian
//! packages -- and the driver links none of it (decision 0200).
//!
//! - **`describe`** ([`describe`]) writes, beside the release's Debian
//!   package, its bill of materials, `atomos-<version>.cdx.json`, and its
//!   guide, `INSTALL.txt` ([`guide`]): read from the package as it is, its
//!   programs named by atomos's one table of programs (`atomos-programs`),
//!   each with the SHA-256 of the bytes the package holds and the crates
//!   the list beside it names, through the one writer an image's bill is
//!   written by (`atomos_engine::sbom`). The release's build runs it
//!   (`ci/release-package.sh`), so both are artefacts of the one build,
//!   listed in its `SHA256SUMS` and signed with it.
//! - **`verify`** ([`verify`]) checks a published release's directory, in
//!   the one layout the signer's answer leaves (decision 0115 as amended
//!   on 2026-12-24, D-20261224-0010), in a checkout of its commit: every
//!   sum, the one statement attesting the list and the commit, `CHECKS.txt`
//!   and the signatures of the list and of `CHECKS.txt` by the signer's own
//!   verifier against the release key's public half the checkout holds
//!   (`atomos_release_signer::verify::signed`), and the bill and the guide
//!   against the package they describe.

pub(crate) mod describe;
pub(crate) mod guide;
pub(crate) mod verify;

use std::path::{Path, PathBuf};

use atomos_syscall_process::replacement::{Existing, Name, moved};

/// The package's name in Debian's archive, its architecture and the Debian
/// release it is built for: the one system atomos supports until 1.0
/// (decision 0069).
pub(crate) const PACKAGE: &str = "atomos";

/// The architecture of [`PACKAGE`].
pub(crate) const ARCHITECTURE: &str = "amd64";

/// The Debian release of [`PACKAGE`]: Debian 13.
pub(crate) const DISTRIBUTION: &str = "trixie";

/// Where the package installs the command line and every program it lays
/// into an image beside it (decision 0069, Q-042), from the package's root:
/// `atomos-cli`'s `[package.metadata.deb]` assets.
pub(crate) const LIBRARY: &str = "usr/lib/atomos";

/// The command line's file there.
pub(crate) const COMMAND_LINE: &str = "atomos";

/// The atomos Desktop's tree there, rooted as an image is (M12.1).
pub(crate) const DESKTOP: &str = "desktop";

/// The bill of materials' file of a release of `version`.
#[must_use]
pub(crate) fn bill(version: &str) -> String {
    format!("atomos-{version}.cdx.json")
}

/// The guide's file.
pub(crate) const GUIDE: &str = "INSTALL.txt";

/// Debian's version of a release of `version`: its first hyphen a tilde,
/// so that a pre-release sorts before its release, and the package's own
/// revision 1, as `ci/release-package.sh` makes it.
#[must_use]
pub(crate) fn debian_version(version: &str) -> String {
    format!("{}-1", version.replacen('-', "~", 1))
}

/// The Debian package's file of a release of `version`.
#[must_use]
pub(crate) fn package_file(version: &str) -> String {
    format!("{PACKAGE}_{}_{ARCHITECTURE}.deb", debian_version(version))
}

/// Why a release could not be described or verified.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    /// A file that could not be read or written.
    #[error("{} could not be {doing}", path.display())]
    File {
        /// The file.
        path: PathBuf,
        /// `read` or `written`.
        doing: &'static str,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The package is no Debian package the engine reads.
    #[error("{} is no Debian package", path.display())]
    Package {
        /// The package's file.
        path: PathBuf,
        /// Why.
        #[source]
        source: atomos_engine::deb::Error,
    },
    /// The package's data is no tar the engine reads to its end.
    #[error("{}'s data could not be read to its end", path.display())]
    Contents {
        /// The package's file.
        path: PathBuf,
        /// Why.
        #[source]
        source: atomos_archive_read::tar::Error,
    },
    /// What the release is, said otherwise than a release says it.
    #[error("{}: {why}", path.display())]
    Malformed {
        /// The file or directory.
        path: PathBuf,
        /// What is wrong with it.
        why: String,
    },
    /// A list of the crates a program is built from that is none.
    #[error("{}: /{list}", path.display())]
    Crates {
        /// The package's file.
        path: PathBuf,
        /// The list's place in it.
        list: String,
        /// Why.
        #[source]
        source: atomos_engine::sbom::crates::Error,
    },
    /// `SOURCE_DATE_EPOCH`, which is no time a release is described at.
    #[error("{0}")]
    Epoch(String),
    /// The release key's public half in the checkout, which is none.
    #[error("{} is no public half of the release key", path.display())]
    Key {
        /// Its file.
        path: PathBuf,
        /// Why.
        #[source]
        source: atomos_cryptography::signature::Unreadable,
    },
    /// The release's statement does not attest its list and its commit.
    #[error(transparent)]
    Unattested(#[from] atomos_release_record::provenance::Unattested),
    /// Its files and their signatures, as the signer's verifier finds
    /// them.
    #[error(transparent)]
    Rejected(#[from] atomos_release_signer::verify::Rejected),
}

/// `path` read whole.
fn read(path: &Path) -> Result<Vec<u8>, Error> {
    std::fs::read(path).map_err(|source| Error::File {
        path: path.to_owned(),
        doing: "read",
        source,
    })
}

/// `bytes` written to `path`, replacing what was there.
fn write(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    std::fs::write(path, bytes).map_err(|source| Error::File {
        path: path.to_owned(),
        doing: "written",
        source,
    })
}

/// Each of `files`, its path and its bytes, written whole or none of them:
/// each first to `<path>.part` beside it, then each moved into place; where
/// a step fails, every file it wrote or moved is removed again -- so that
/// a reader finds the files of one release together, or none of them.
fn write_all(files: &[(&Path, &[u8])]) -> Result<(), Error> {
    let parts: Vec<PathBuf> = files
        .iter()
        .map(|(path, _)| {
            let mut part = path.as_os_str().to_owned();
            part.push(".part");
            PathBuf::from(part)
        })
        .collect();
    let undo = |placed: &[&Path]| {
        for path in parts
            .iter()
            .map(PathBuf::as_path)
            .chain(placed.iter().copied())
        {
            // Gone already, or never written: nothing of it is left.
            let _ = std::fs::remove_file(path);
        }
    };
    for ((_, bytes), part) in files.iter().zip(&parts) {
        write(part, bytes).inspect_err(|_| undo(&[]))?;
    }
    let mut placed: Vec<&Path> = Vec::new();
    for ((path, _), part) in files.iter().zip(&parts) {
        moved(Name::path(part), Name::path(path), Existing::Replaced).map_err(|source| {
            undo(&placed);
            Error::File {
                path: path.to_path_buf(),
                doing: "written",
                source,
            }
        })?;
        placed.push(path);
    }
    Ok(())
}

/// The SHA-256 of `bytes`, as `sha256sum` says it.
fn sha256(bytes: &[u8]) -> String {
    hex::encode(atomos_cryptography::digest::sha256(bytes))
}

#[cfg(test)]
pub(crate) mod tests;
