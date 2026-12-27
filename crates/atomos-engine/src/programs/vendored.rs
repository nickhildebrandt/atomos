// SPDX-License-Identifier: Apache-2.0

//! The crates the workspace's `Cargo.lock` pins, as cargo reads them where it
//! reaches no network: a directory of their sources, each beside the
//! checksum the lock file names for it (cargo's "directory source").
//!
//! - **Which crates**: every package `Cargo.lock` takes from crates.io, as
//!   [`atomos_ecosystem::cargo`] pins them from the workspace's one reader
//!   of a lock -- every one, whatever platform it is for, since cargo
//!   resolves the whole graph before it builds a part of it. A package of
//!   the workspace has no source and is no crate fetched. A package from
//!   anywhere else -- a git repository, another registry -- is refused by
//!   name: nothing pins its bytes.
//! - **Each crate** is fetched from where crates.io serves its `.crate`,
//!   held to the SHA-256 the lock file names, and kept in the blob store by
//!   it -- the downloads every build shares. Nothing signs crates.io's
//!   files; the lock file is the pin, committed with the source and
//!   reviewed with it, as an index's hash is for a Debian package.
//! - **Laid** as [`atomos_ecosystem::cargo::unpacked`] unpacks it -- the one
//!   unpacking of a crate, the recipes' too -- below its folder with the
//!   checksum file cargo holds it to, and **read-only for the compile**: a
//!   directory source holds no unpacked file to anything (measurement
//!   0399), so the compile sees the crates through a read-only mount, never
//!   in the overlay's writable layer, and a build script that writes into a
//!   crate is refused by the kernel ([`super::build`]).

use std::collections::BTreeMap;

use atomos_ecosystem::cargo::{Content as Unpacked, Member};
use atomos_ecosystem::{Pinned, Refusals};
use atomos_modulekit::rootfs::{Content, Entry};

use super::Error;
use crate::run::Download;
use crate::store::Cache;

/// Where crates.io serves every crate's `.crate`, by name and version.
pub const CRATES: &str = atomos_oci::bases::CRATES;

/// The largest `.crate` fetched: the largest the workspace pins is three
/// mebibytes.
const LARGEST_CRATE: u64 = 64 << 20;

/// Why the workspace's lock pins no crates to fetch.
#[derive(Debug, thiserror::Error)]
pub enum Unpinned {
    /// It does not read as a lock cargo writes.
    #[error(transparent)]
    Unread(atomos_ecosystem::cargo::Error),
    /// It names a package nothing pins: each said, with why.
    #[error(transparent)]
    Refused(Refusals),
}

/// The crates `text`, the workspace's `Cargo.lock`, takes from crates.io,
/// each fetched from below `from`, in the lock's order.
///
/// # Errors
///
/// [`Unpinned`]: a lock cargo would not write, or a package from a source
/// that pins no file by its hash.
pub fn pinned(text: &str, from: &str) -> Result<Vec<Pinned>, Unpinned> {
    atomos_ecosystem::cargo::Lock::read(text.as_bytes())
        .map_err(Unpinned::Unread)?
        .pins(from)
        .map(|pins| pins.downloads)
        .map_err(Unpinned::Refused)
}

/// Why a crate could not be laid.
#[derive(Debug, thiserror::Error)]
pub enum Unlaid {
    /// It could not be had as the lock file names it.
    #[error(transparent)]
    Unheld(super::Unheld),
    /// It did not unpack.
    #[error(transparent)]
    Unpacked(atomos_ecosystem::cargo::Unpacked),
}

/// Every crate of `crates`, its files by path below the directory of them:
/// each from the blob store where an earlier build kept it, else fetched
/// with `download`, held to its checksum, and unpacked under its folder
/// with the file that names the checksum to cargo.
///
/// # Errors
///
/// [`Error::Crate`], naming the crate that could not be had, did not hold
/// or did not unpack.
pub fn laid(
    crates: &[Pinned],
    (cache, download): (&Cache, &Download<'_>),
) -> Result<BTreeMap<String, Entry>, Error> {
    let mut files = BTreeMap::new();
    for pinned in crates {
        let refused = |why: Unlaid| Error::Crate {
            name: pinned.name.clone(),
            version: pinned.version.clone(),
            why,
        };
        let sha256 = pinned.integrity.hexadecimal();
        let bytes = super::held(cache, download, &pinned.url, &sha256, LARGEST_CRATE)
            .map_err(|why| refused(Unlaid::Unheld(why)))?;
        let members =
            atomos_ecosystem::cargo::unpacked(&pinned.name, &pinned.version, &sha256, &bytes)
                .map_err(|why| refused(Unlaid::Unpacked(why)))?;
        files.extend(entries(members));
    }
    Ok(files)
}

/// `members` of an unpacked crate as entries of a tree, by their paths.
pub(crate) fn entries(members: Vec<Member>) -> impl Iterator<Item = (String, Entry)> {
    members.into_iter().map(|member| {
        let entry = match member.content {
            Unpacked::Directory => Entry::directory(member.mode),
            Unpacked::File(bytes) => Entry::file(bytes, member.mode),
            Unpacked::Symlink(target) => Entry {
                content: Content::Symlink(target),
                ..Entry::file("", 0o777)
            },
        };
        (member.path, entry)
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_modulekit::rootfs::Content;

    use super::{CRATES, Unlaid, Unpinned, entries, laid, pinned};
    use crate::programs::Error;
    use crate::programs::tests::{fixture, serving};
    use crate::store::Cache;

    /// The lock of the one crate `tiny 1.0.0`, pinned by `checksum`.
    fn tiny_lock(checksum: &str) -> String {
        format!(
            "version = 4\n\n[[package]]\nname = \"tiny\"\nversion = \"1.0.0\"\n\
             source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
             checksum = \"{checksum}\"\n"
        )
    }

    #[test]
    fn every_crate_is_laid_below_its_folder_beside_its_checksum() {
        let checksum = hex::encode(atomos_cryptography::digest::content(&fixture(
            "crates/tiny/tiny-1.0.0.crate",
        )));
        let crates = pinned(&tiny_lock(&checksum), "https://crates.test/crates").expect("pinned");
        let download = serving(BTreeMap::from([(
            "https://crates.test/crates/tiny/tiny-1.0.0.crate".to_owned(),
            fixture("crates/tiny/tiny-1.0.0.crate"),
        )]));
        let files = laid(&crates, (&Cache::none(), &download)).expect("laid");
        assert_eq!(
            files.keys().map(String::as_str).collect::<Vec<_>>(),
            [
                "tiny-1.0.0",
                "tiny-1.0.0/.cargo-checksum.json",
                "tiny-1.0.0/Cargo.toml",
                "tiny-1.0.0/src",
                "tiny-1.0.0/src/lib.rs",
            ]
        );
        assert_eq!(
            files["tiny-1.0.0/.cargo-checksum.json"].content,
            Content::File(atomos_cargo::vendored::checksum_file(&checksum))
        );
        // A link of a crate is laid as a link.
        let linked: Vec<_> = entries(vec![atomos_ecosystem::cargo::Member {
            path: "a-1.0.0/l".to_owned(),
            mode: 0o777,
            content: atomos_ecosystem::cargo::Content::Symlink("src".to_owned()),
        }])
        .collect();
        assert_eq!(linked[0].1.content, Content::Symlink("src".to_owned()));
    }

    #[test]
    fn a_crate_that_is_not_the_one_pinned_or_does_not_unpack_is_refused_by_name() {
        let crates =
            pinned(&tiny_lock(&"0".repeat(64)), "https://crates.test/crates").expect("pinned");
        let download = serving(BTreeMap::from([(
            "https://crates.test/crates/tiny/tiny-1.0.0.crate".to_owned(),
            fixture("crates/tiny/tiny-1.0.0.crate"),
        )]));
        let Err(Error::Crate { name, version, why }) = laid(&crates, (&Cache::none(), &download))
        else {
            panic!("refused");
        };
        assert_eq!((name.as_str(), version.as_str()), ("tiny", "1.0.0"));
        assert!(
            why.to_string().contains("has the SHA-256"),
            "{}",
            atomos_error::said(&why)
        );
        assert!(
            matches!(
                why,
                Unlaid::Unheld(crate::programs::Unheld::Mismatched { .. })
            ),
            "{}",
            atomos_error::said(&why)
        );
        let broken = hex::encode(atomos_cryptography::digest::content(b"not gzip"));
        let crates = pinned(&tiny_lock(&broken), "https://crates.test/crates").expect("pinned");
        let download = serving(BTreeMap::from([(
            "https://crates.test/crates/tiny/tiny-1.0.0.crate".to_owned(),
            b"not gzip".to_vec(),
        )]));
        let Err(Error::Crate { why, .. }) = laid(&crates, (&Cache::none(), &download)) else {
            panic!("refused");
        };
        assert!(
            matches!(
                why,
                Unlaid::Unpacked(atomos_ecosystem::cargo::Unpacked::Unreadable(_))
            ),
            "{}",
            atomos_error::said(&why)
        );
    }

    #[test]
    fn the_workspace_s_lock_pins_its_crates_and_a_git_dependency_is_refused_by_name() {
        let workspace = pinned(include_str!("../../../../Cargo.lock"), CRATES).expect("ours pins");
        assert!(workspace.len() > 100, "{}", workspace.len());
        assert!(workspace.iter().all(|crated| {
            crated
                .url
                .starts_with(&format!("{CRATES}/{}/", crated.name))
        }));
        let refused = pinned("version = 1\n", CRATES).expect_err("form 1");
        assert!(matches!(refused, Unpinned::Unread(_)), "{refused:?}");
        let git = "version = 4\n\n[[package]]\nname = \"codex\"\nversion = \"0.1.0\"\n\
                   source = \"git+https://github.com/typst/codex#a1b2\"\n";
        let refused = pinned(git, CRATES).expect_err("git");
        assert!(matches!(refused, Unpinned::Refused(_)), "{refused:?}");
        assert!(
            refused
                .to_string()
                .contains("codex 0.1.0: it names version control"),
            "{}",
            atomos_error::said(&refused)
        );
    }
}
