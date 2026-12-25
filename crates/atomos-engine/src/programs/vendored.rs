// SPDX-License-Identifier: Apache-2.0

//! The crates the workspace's `Cargo.lock` pins, as cargo reads them where it
//! reaches no network: a directory of their sources, each beside the
//! checksum the lock file names for it (cargo's "directory source").
//!
//! - **Which crates**: every package `Cargo.lock` takes from crates.io,
//!   by name, version and SHA-256 -- every one, whatever platform it is for,
//!   since cargo resolves the whole graph before it builds a part of it. A
//!   package of the workspace has no source and is no crate fetched. A
//!   package from anywhere else -- a git repository, another registry -- is
//!   refused: nothing pins its bytes.
//! - **Each crate** is fetched from where crates.io serves its `.crate`,
//!   held to the SHA-256 the lock file names, and kept in the blob store by
//!   it -- the downloads every build shares. Nothing signs crates.io's
//!   files; the lock file is the pin, committed with the source and
//!   reviewed with it, as an index's hash is for a Debian package.
//! - **Laid** as `cargo vendor` lays them: the `.crate` unpacked under a
//!   folder of its own, `<name>-<version>`, with a `.cargo-checksum.json`
//!   that names the checksum, which cargo holds to the lock file's. The
//!   files' own checksums are left out: the whole `.crate` was held to its
//!   hash before a byte of it was unpacked.

use std::collections::BTreeMap;

use atomos_archive_decoder::{Bounds, Decoder, Gzip, PRESET_MEMORY};
use atomos_modulekit::rootfs::Entry;

use super::Error;
use crate::run::Download;
use crate::store::Cache;

/// crates.io, as a lock file names it as the source of a package.
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

/// Where crates.io serves every crate's `.crate`, by name and version.
pub const CRATES: &str = "https://static.crates.io/crates";

/// The largest `.crate` fetched: the largest the workspace pins is three
/// mebibytes.
const LARGEST_CRATE: u64 = 64 << 20;

/// The most one crate may hold unpacked.
const LARGEST_UNPACKED: u64 = 512 << 20;

/// One crate a lock file pins.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Locked {
    /// Its name.
    pub name: String,
    /// Its version.
    pub version: String,
    /// The SHA-256 of its `.crate`, in lower-case hexadecimal.
    pub checksum: String,
}

impl Locked {
    /// Its folder among the crates, as `cargo vendor` names it.
    #[must_use]
    pub fn folder(&self) -> String {
        format!("{}-{}", self.name, self.version)
    }
}

/// Why the crates of a lock file cannot be fetched.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// It does not read as a lock file: refused by the workspace's one
    /// reader of one, whose refusal says the line and why.
    #[error(transparent)]
    Unread(atomos_cargo::Error),
    /// A package from a source nothing pins.
    #[error(
        "{name} {version} comes from {origin}: atomos builds only from crates.io, whose files the \
         lock file pins by checksum"
    )]
    Unpinned {
        /// Its name.
        name: String,
        /// Its version.
        version: String,
        /// Where the lock file says it comes from.
        origin: String,
    },
    /// A crate from crates.io without a checksum that reads.
    #[error("{name} {version} has no SHA-256 that reads as one")]
    Unsummed {
        /// Its name.
        name: String,
        /// Its version.
        version: String,
    },
}

/// The crates `text`, a `Cargo.lock`, takes from crates.io: each once, in the
/// lock file's order.
///
/// Read by the workspace's one reader of a lock file
/// ([`atomos_cargo::lock::read`]), on the reading of TOML cargo itself
/// reads it with: what it answers is every package cargo would see, so no
/// spelling can hide one from the crates fetched, and each name and version
/// it answers makes one folder and one address. What is this build's own
/// is the rule over its answer: a package of the workspace has no source
/// and is no crate fetched, and every other comes from crates.io with the
/// SHA-256 of its `.crate`.
///
/// # Errors
///
/// [`Malformed`]: a text the reader refuses, a package from another source,
/// or one from crates.io without a checksum.
pub fn read(text: &str) -> Result<Vec<Locked>, Malformed> {
    let lock = atomos_cargo::lock::read(text).map_err(Malformed::Unread)?;
    let mut crates = Vec::new();
    for package in lock.packages {
        let Some(source) = package.source else {
            continue;
        };
        if source != CRATES_IO {
            return Err(Malformed::Unpinned {
                name: package.name,
                version: package.version,
                origin: source,
            });
        }
        match package.checksum {
            Some(checksum) if super::sha256_like(&checksum) => crates.push(Locked {
                name: package.name,
                version: package.version,
                checksum,
            }),
            _ => {
                return Err(Malformed::Unsummed {
                    name: package.name,
                    version: package.version,
                });
            }
        }
    }
    Ok(crates)
}

/// Why a crate could not be laid.
#[derive(Debug, thiserror::Error)]
pub enum Unlaid {
    /// It could not be had as the lock file names it.
    #[error(transparent)]
    Unheld(super::Unheld),
    /// It did not unpack.
    #[error(transparent)]
    Unpacked(super::Unpacked),
}

/// Every crate of `crates`, its files by path below the directory of them:
/// each from the blob store where an earlier build kept it, else fetched
/// with `download` from `from`, held to its checksum, and unpacked under its
/// folder with the file that names the checksum to cargo.
///
/// # Errors
///
/// [`Error::Crate`], naming the crate that could not be had, did not hold
/// or did not unpack.
pub fn laid(
    crates: &[Locked],
    from: &str,
    (cache, download): (&Cache, &Download<'_>),
) -> Result<BTreeMap<String, Entry>, Error> {
    let mut files = BTreeMap::new();
    for locked in crates {
        let refused = |why: Unlaid| Error::Crate {
            name: locked.name.clone(),
            version: locked.version.clone(),
            why,
        };
        let url = format!(
            "{from}/{}/{}-{}.crate",
            locked.name, locked.name, locked.version
        );
        let bytes = super::held(cache, download, &url, &locked.checksum, LARGEST_CRATE)
            .map_err(|why| refused(Unlaid::Unheld(why)))?;
        let folder = locked.folder();
        let mut left = LARGEST_UNPACKED;
        // Its members to their bound, and a mebibyte for the tar's own
        // records; a crate that decodes past them is refused, never cut.
        let bounds = Bounds {
            expanded_bytes: LARGEST_UNPACKED + (1 << 20),
            memory_bytes: PRESET_MEMORY,
        };
        let gzip = Decoder::new(Gzip, bytes.as_slice(), bounds);
        let members = super::tarball(gzip, &folder, &mut left)
            .map_err(|why| refused(Unlaid::Unpacked(why)))?;
        files.insert(folder.clone(), Entry::directory(0o755));
        for (path, entry) in members {
            files.insert(format!("{folder}/{path}"), entry);
        }
        files.insert(
            format!("{folder}/.cargo-checksum.json"),
            Entry::file(
                format!("{{\"files\":{{}},\"package\":\"{}\"}}", locked.checksum),
                0o644,
            ),
        );
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_modulekit::rootfs::Content;

    use super::{CRATES_IO, Locked, Malformed, laid, read};
    use crate::programs::Error;
    use crate::programs::tests::{fixture, serving};
    use crate::store::Cache;

    #[test]
    fn every_crate_is_laid_below_its_folder_beside_its_checksum() {
        let locked = [Locked {
            name: "tiny".to_owned(),
            version: "1.0.0".to_owned(),
            checksum: hex::encode(atomos_cryptography::digest::sha256(&fixture(
                "crates/tiny/tiny-1.0.0.crate",
            ))),
        }];
        let download = serving(BTreeMap::from([(
            "https://crates.test/crates/tiny/tiny-1.0.0.crate".to_owned(),
            fixture("crates/tiny/tiny-1.0.0.crate"),
        )]));
        let files = laid(
            &locked,
            "https://crates.test/crates",
            (&Cache::none(), &download),
        )
        .expect("laid");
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
            Content::File(
                format!("{{\"files\":{{}},\"package\":\"{}\"}}", locked[0].checksum).into_bytes()
            )
        );
    }

    #[test]
    fn a_crate_that_is_not_the_one_pinned_or_does_not_unpack_is_refused_by_name() {
        let other = Locked {
            name: "tiny".to_owned(),
            version: "1.0.0".to_owned(),
            checksum: "0".repeat(64),
        };
        let download = serving(BTreeMap::from([(
            "https://crates.test/crates/tiny/tiny-1.0.0.crate".to_owned(),
            fixture("crates/tiny/tiny-1.0.0.crate"),
        )]));
        let Err(Error::Crate { name, version, why }) = laid(
            std::slice::from_ref(&other),
            "https://crates.test/crates",
            (&Cache::none(), &download),
        ) else {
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
                super::Unlaid::Unheld(crate::programs::Unheld::Mismatched { .. })
            ),
            "{}",
            atomos_error::said(&why)
        );
        let broken = Locked {
            checksum: hex::encode(atomos_cryptography::digest::sha256(b"not gzip")),
            ..other
        };
        let download = serving(BTreeMap::from([(
            "https://crates.test/crates/tiny/tiny-1.0.0.crate".to_owned(),
            b"not gzip".to_vec(),
        )]));
        let Err(Error::Crate { why, .. }) = laid(
            &[broken],
            "https://crates.test/crates",
            (&Cache::none(), &download),
        ) else {
            panic!("refused");
        };
        assert!(
            why.to_string().starts_with("it does not read"),
            "{}",
            atomos_error::said(&why)
        );
        assert!(
            matches!(
                why,
                super::Unlaid::Unpacked(crate::programs::Unpacked::Unreadable(_))
            ),
            "{}",
            atomos_error::said(&why)
        );
    }

    /// A package of a lock file, as cargo writes one.
    fn package(name: &str, version: &str, more: &str) -> String {
        format!("[[package]]\nname = \"{name}\"\nversion = \"{version}\"\n{more}\n")
    }

    /// A lock file of form 4 holding `packages`.
    fn locked(packages: &str) -> String {
        format!("version = 4\n\n{packages}")
    }

    /// Technique: partition. Oracle: specification (cargo's lock file: a
    /// package of the workspace has no source; one of crates.io names it and
    /// its checksum).
    /// Every crate from crates.io is answered with its checksum, in the lock
    /// file's order, and no package of the workspace; the workspace's own
    /// lock file reads.
    #[test]
    fn a_lock_file_names_every_crate_from_crates_io_and_none_of_the_workspace() {
        let checksum = "0".repeat(64);
        let text = format!(
            "# This file is automatically @generated by Cargo.\n# It is not intended for manual \
             editing.\nversion = 4\n\n{}{}{}",
            package(
                "aead",
                "0.6.0",
                &format!(
                    "source = \"{CRATES_IO}\"\nchecksum = \"{checksum}\"\ndependencies = [\n \
                     \"crypto-common\",\n \"libc 0.2.180\",\n \"getrandom 0.3.4 \
                     ({CRATES_IO})\",\n]"
                )
            ),
            package("atomos-init", "0.1.0", "dependencies = [\n \"libc\",\n]"),
            package(
                "libc",
                "0.2.180",
                &format!("source = \"{CRATES_IO}\"\nchecksum = \"{checksum}\"")
            ),
        );
        let read = read(&text).expect("it reads");
        assert_eq!(
            read,
            [
                Locked {
                    name: "aead".to_owned(),
                    version: "0.6.0".to_owned(),
                    checksum: checksum.clone(),
                },
                Locked {
                    name: "libc".to_owned(),
                    version: "0.2.180".to_owned(),
                    checksum,
                },
            ]
        );
        assert_eq!(read[1].folder(), "libc-0.2.180");
        let workspace = super::read(include_str!("../../../../Cargo.lock")).expect("ours reads");
        assert!(workspace.len() > 100, "{}", workspace.len());
        assert_eq!(super::read("version = 3\n"), Ok(Vec::new()), "form 3");
    }

    /// Technique: partition. Oracle: specification (the one reader of a
    /// lock file refuses what it cannot read, and says why).
    /// A lock file the workspace's reader refuses -- of another form, of no
    /// form, not TOML -- is refused as unread, in the reader's own words.
    #[test]
    fn a_lock_file_the_reader_refuses_is_refused_in_its_words() {
        for text in [
            "version = 1\n",
            "",
            "[[package]]\nname = \"a\"\n",
            "version = \n",
        ] {
            let refused = read(text).expect_err(text);
            let Malformed::Unread(beneath) = &refused else {
                panic!("{text:?}: {refused:?}");
            };
            assert_eq!(atomos_cargo::lock::read(text), Err(beneath.clone()));
            assert_eq!(atomos_error::said(&refused), atomos_error::said(beneath));
        }
    }

    /// Technique: partition. Oracle: specification (atomos builds only from
    /// crates.io, whose files the lock pins by checksum).
    /// A package from another source, and one from crates.io without a
    /// checksum of sixty-four hexadecimal digits, are refused by name.
    #[test]
    fn a_package_from_elsewhere_or_unsummed_is_refused() {
        let git = "git+https://example.org/a#0123";
        assert_eq!(
            read(&locked(&package("a", "1", &format!("source = \"{git}\"")))),
            Err(Malformed::Unpinned {
                name: "a".to_owned(),
                version: "1".to_owned(),
                origin: git.to_owned(),
            })
        );
        for checksum in ["", "checksum = \"abc\""] {
            assert_eq!(
                read(&locked(&package(
                    "a",
                    "1",
                    &format!("source = \"{CRATES_IO}\"\n{checksum}")
                ))),
                Err(Malformed::Unsummed {
                    name: "a".to_owned(),
                    version: "1".to_owned(),
                }),
                "{checksum}"
            );
        }
    }
}
