// SPDX-License-Identifier: Apache-2.0

//! What is left of the image programs' builder of [decision 0045], which
//! went on 2026-12-26 (the line's `refactor(engine)`; the Cargo recipe of
//! roadmap M2.2 is its successor): Rust's toolchain as the Rust project
//! signs its releases ([`toolchain`]) -- the reader of a release's manifest
//! and its components, held to the release key atomos pins (Q-283) --
//! which `atomos-manual-build`'s `rust verify` task believes a release of
//! Rust's by for the CI's toolchain snapshot (roadmap M0.279), and the
//! fetching and unpacking it is made of.
//!
//! [decision 0045]: ../../../../docs/decisions/0045-a-static-cli-and-image-programs-built-on-trixie.md

pub mod toolchain;

use atomos_cargo::configuration::basic_string;
use atomos_modulekit::rootfs::{Content, Entry};
use atomos_oci::digest::Digest;

use crate::run::Download;
use crate::store::{Cache, Retention, Undownloaded};

atomos_error::error! {
    /// Why Rust's toolchain could not be had.
    #[derive(Debug)]
    pub enum Error {
        /// Rust's toolchain could not be had, or did not hold.
        #[error("Rust's toolchain {version}: {why}")]
        Toolchain {
            /// The release asked for.
            version: String,
            /// Why.
            why: toolchain::Refused,
        },
    }
}

atomos_error::error! {
    /// Why a file a build fetches could not be had as it is named.
    #[derive(Debug)]
    pub enum Unheld {
        /// The hash it is named by is no SHA-256.
        #[error("the SHA-256 of {url}: {why}")]
        Unnamed {
            /// Where it is.
            url: String,
            /// What reading the hash said.
            why: atomos_oci::digest::Error,
        },
        /// It could not be fetched.
        #[error(transparent)]
        Unfetched(crate::upstream::Unfetched),
        /// What was fetched is another file than the one named.
        #[error("{url} has the SHA-256 {found}, and {named} is named")]
        Mismatched {
            /// Where it was fetched from.
            url: String,
            /// The SHA-256 of what was fetched.
            found: String,
            /// The SHA-256 it is named by.
            named: String,
        },
    }
}

atomos_error::error! {
    /// Why a tarball did not unpack.
    #[derive(Debug)]
    pub enum Unpacked {
        /// The tarball does not read as one.
        #[error("it does not read: {0}")]
        Unreadable(Box<atomos_archive_read::tar::Error>),
        /// A member's name is not UTF-8.
        #[error("a name in it is not UTF-8")]
        NameNotText,
        /// A member is not below the folder every member must be in, or would
        /// leave it.
        #[error("{name} is no path below {outer}")]
        Outside {
            /// The member.
            name: String,
            /// The folder.
            outer: String,
            /// Why its name is none below the folder.
            #[source]
            refusal: atomos_archive::name::Refusal,
        },
        /// A member's bytes do not read.
        #[error("{name} does not read: {why}")]
        Member {
            /// The member.
            name: String,
            /// What reading it said.
            why: Box<atomos_archive_read::tar::Error>,
        },
        /// A member is past what the tarball may hold unpacked.
        #[error("{name} is past what it may hold unpacked")]
        Oversized {
            /// The member.
            name: String,
        },
        /// A link points at a name that is not UTF-8.
        #[error("the link {name} points at no UTF-8 name")]
        LinkNotText {
            /// The link.
            name: String,
        },
        /// A member is no file, folder or link.
        #[error("{name} is no file, folder or link")]
        Kind {
            /// The member.
            name: String,
        },
    }
}

/// The file at `url`, held to `sha256`: from the blob store, where an
/// earlier build kept it, or fetched with `download` -- at most `most`
/// bytes -- and kept there once it holds. Not kept is no failure: it is
/// fetched again next time.
///
/// # Errors
///
/// [`Unheld`]: a hash that is no SHA-256, a file that could not be fetched,
/// or one that is not the file named.
pub(crate) fn held(
    cache: &Cache,
    download: &Download<'_>,
    url: &str,
    sha256: &str,
    most: u64,
) -> Result<Vec<u8>, Unheld> {
    let digest = Digest::read(&format!("sha256:{sha256}")).map_err(|why| Unheld::Unnamed {
        url: url.to_owned(),
        why,
    })?;
    match cache.download(Retention::Collected, &digest, None, || download(url, most)) {
        Ok(downloaded) => Ok(downloaded.said(url)),
        Err(Undownloaded::Unfetched(why)) => Err(Unheld::Unfetched(why)),
        Err(Undownloaded::Mismatched { sha256: found, .. }) => Err(Unheld::Mismatched {
            url: url.to_owned(),
            found,
            named: sha256.to_owned(),
        }),
    }
}

/// Whether `word` is a SHA-256 as a manifest or a lock file writes one: 64
/// lower-case hexadecimal digits.
pub(crate) fn sha256_like(word: &str) -> bool {
    word.len() == 64
        && word
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// The members of a tarball, `archive`, whose every name is below the folder
/// `outer`: files, folders and links, by path below it, each file at most
/// what `left` leaves, which it takes from.
///
/// # Errors
///
/// [`Unpacked`]: a member that does not read, one outside `outer` or that
/// would leave it, a kind that is none of the three, or more than `left`.
pub(crate) fn tarball(
    archive: impl std::io::Read,
    outer: &str,
    left: &mut u64,
) -> Result<Vec<(String, Entry)>, Unpacked> {
    use atomos_archive::name::{Bounds, Form, Name};
    use atomos_archive::tar::Kind;
    let outside = |name: &str, refusal| Unpacked::Outside {
        name: name.to_owned(),
        outer: outer.to_owned(),
        refusal,
    };
    // The folder every member lies in, named before any member is read, as
    // a release's one top directory is by the one checked name.
    let mut top = Some(
        Name::read(outer.as_bytes(), Form::Canonical, Bounds::default())
            .map_err(|refusal| outside(outer, refusal))?,
    );
    let mut tar = atomos_archive_read::tar::Reader::new(archive);
    let mut members = Vec::new();
    while let Some(member) = tar
        .next_member()
        .map_err(|why| Unpacked::Unreadable(Box::new(why)))?
    {
        let name = String::from_utf8(member.name.clone()).map_err(|_| Unpacked::NameNotText)?;
        let path = Name::read_below_top(&member.name, &mut top)
            .map_err(|refusal| outside(&name, refusal))?;
        // The folder itself.
        if path.is_root() {
            continue;
        }
        // Text, as the name it lies in is.
        let path = path.to_string();
        let mode = member.mode & 0o777;
        let entry = match member.kind {
            Kind::Directory => Entry::directory(mode),
            Kind::Regular => {
                let contents = tar.contents(*left).map_err(|why| Unpacked::Member {
                    name: name.clone(),
                    why: Box::new(why),
                })?;
                *left = left
                    .checked_sub(member.size)
                    .filter(|_| contents.len() as u64 == member.size)
                    .ok_or_else(|| Unpacked::Oversized { name: name.clone() })?;
                Entry::file(contents, mode)
            }
            Kind::Symlink => {
                let target = String::from_utf8(member.link.clone())
                    .map_err(|_| Unpacked::LinkNotText { name: name.clone() })?;
                Entry {
                    content: Content::Symlink(target),
                    ..Entry::file("", 0o777)
                }
            }
            _ => return Err(Unpacked::Kind { name }),
        };
        members.push((path, entry));
    }
    Ok(members)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_archive_encoder::{Encoder, Encoding};
    use atomos_archive_methods::Xz;
    use atomos_modulekit::rootfs::{Content, Entry};

    use super::{Unheld, Unpacked, held, tarball};
    use crate::store::Cache;

    /// A fixture of the programs' tests, by its path below
    /// `tests/fixtures/programs/`.
    pub(super) fn fixture(path: &str) -> Vec<u8> {
        std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/programs")
                .join(path),
        )
        .expect("a fixture")
    }

    /// `bytes`, compressed as xz.
    pub(super) fn xz(bytes: &[u8]) -> Vec<u8> {
        use std::io::Write as _;
        let mut xz = Encoder::new(Encoding::Xz(Xz::preset(6)), Vec::new()).expect("an encoder");
        xz.write_all(bytes).expect("compressed");
        xz.finish().expect("finished")
    }

    /// A download that serves `files` by their addresses, and refuses every
    /// other address.
    pub(super) fn serving(
        files: BTreeMap<String, Vec<u8>>,
    ) -> impl Fn(&str, u64) -> Result<Vec<u8>, crate::upstream::Unfetched> + Sync {
        move |url: &str, _| {
            files
                .get(url)
                .cloned()
                .ok_or_else(|| crate::upstream::Unfetched::Unrecorded {
                    path: url.to_owned(),
                })
        }
    }

    /// A tar of `members`, each a name, a kind's flag, its contents and
    /// where it links.
    pub(super) fn tar(members: &[(&str, u8, &[u8], &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, kind, contents, link) in members {
            let mut header = [0_u8; 512];
            header[..name.len()].copy_from_slice(name.as_bytes());
            header[100..107].copy_from_slice(b"0000755");
            header[124..135].copy_from_slice(format!("{:011o}", contents.len()).as_bytes());
            header[156] = *kind;
            header[157..157 + link.len()].copy_from_slice(link.as_bytes());
            header[257..263].copy_from_slice(b"ustar\0");
            header[148..156].copy_from_slice(b"        ");
            let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
            header[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
            out.extend_from_slice(&header);
            out.extend_from_slice(contents);
            out.resize(out.len().div_ceil(512) * 512, 0);
        }
        out.resize(out.len() + 1024, 0);
        out
    }

    #[test]
    fn a_tarball_is_what_is_below_its_folder_and_nothing_outside_it() {
        let archive = tar(&[
            ("a-1/", b'5', b"", ""),
            ("a-1/src/", b'5', b"", ""),
            ("a-1/src/lib.rs", b'0', b"pub fn a() {}", ""),
            ("a-1/link", b'2', b"", "src/lib.rs"),
        ]);
        let mut left = 1 << 20;
        let members = tarball(archive.as_slice(), "a-1", &mut left).expect("it reads");
        assert_eq!(
            members
                .iter()
                .map(|(path, _)| path.as_str())
                .collect::<Vec<_>>(),
            ["src", "src/lib.rs", "link"]
        );
        assert_eq!(members[1].1, Entry::file("pub fn a() {}", 0o755));
        assert_eq!(
            members[2].1.content,
            Content::Symlink("src/lib.rs".to_owned())
        );
        assert_eq!(left, (1 << 20) - 13);
        for (outside, why, refusal) in [
            (
                "b-1/x",
                "b-1/x is no path below a-1",
                atomos_archive::name::Refusal::Outside,
            ),
            (
                "a-1/../x",
                "a-1/../x is no path below a-1",
                atomos_archive::name::Refusal::Parent,
            ),
            (
                "a-10/x",
                "a-10/x is no path below a-1",
                atomos_archive::name::Refusal::Outside,
            ),
            (
                "a-1//x",
                "a-1//x is no path below a-1",
                atomos_archive::name::Refusal::NonCanonical,
            ),
            (
                "/a-1/x",
                "/a-1/x is no path below a-1",
                atomos_archive::name::Refusal::Absolute,
            ),
        ] {
            let archive = tar(&[(outside, b'0', b"", "")]);
            let refused = tarball(archive.as_slice(), "a-1", &mut 1024).expect_err("outside");
            assert_eq!(refused.to_string(), why);
            assert!(
                matches!(&refused, Unpacked::Outside { name, outer, refusal: found }
                    if name == outside && outer == "a-1" && *found == refusal),
                "{}",
                atomos_error::said(&refused)
            );
        }
        // A folder that is no name refuses every member.
        let refused = tarball(archive.as_slice(), "../a-1", &mut 1024).expect_err("no folder");
        assert!(
            matches!(&refused, Unpacked::Outside { name, refusal: atomos_archive::name::Refusal::Parent, .. }
                if name == "../a-1"),
            "{}",
            atomos_error::said(&refused)
        );
        let device = tar(&[("a-1/dev", b'3', b"", "")]);
        let refused = tarball(device.as_slice(), "a-1", &mut 1024).expect_err("a device");
        assert_eq!(refused.to_string(), "a-1/dev is no file, folder or link");
        assert!(
            matches!(&refused, Unpacked::Kind { name } if name == "a-1/dev"),
            "{}",
            atomos_error::said(&refused)
        );
        let large = tar(&[("a-1/large", b'0', b"0123456789", "")]);
        let refused = tarball(large.as_slice(), "a-1", &mut 4).expect_err("too large");
        assert_eq!(
            refused.to_string(),
            "a-1/large is past what it may hold unpacked"
        );
        assert!(
            matches!(&refused, Unpacked::Oversized { name } if name == "a-1/large"),
            "{}",
            atomos_error::said(&refused)
        );
        let unread = tarball(
            &b"not a tar, and not empty either: five hundred and twelve"[..],
            "a-1",
            &mut 4,
        )
        .expect_err("no tar");
        assert!(
            unread.to_string().starts_with("it does not read"),
            "{}",
            atomos_error::said(&unread)
        );
        assert!(
            matches!(unread, Unpacked::Unreadable(_)),
            "{}",
            atomos_error::said(&unread)
        );
    }

    /// The header of a one-member tarball, `archive`, with the byte at `at`
    /// made `0xff` and its checksum written anew: a name that is not UTF-8.
    fn unnamed(mut archive: Vec<u8>, at: usize) -> Vec<u8> {
        archive[at] = 0xff;
        let sum: u32 = archive[..512]
            .iter()
            .enumerate()
            .map(|(at, byte)| {
                if (148..156).contains(&at) {
                    32
                } else {
                    u32::from(*byte)
                }
            })
            .sum();
        archive[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        archive
    }

    #[test]
    fn a_tarball_whose_names_or_bytes_do_not_read_is_refused() {
        let named = unnamed(tar(&[("a-1/x", b'0', b"", "")]), 4);
        let refused = tarball(named.as_slice(), "a-1", &mut 4).expect_err("not UTF-8");
        assert_eq!(refused.to_string(), "a name in it is not UTF-8");
        assert!(
            matches!(refused, Unpacked::NameNotText),
            "{}",
            atomos_error::said(&refused)
        );
        let linked = unnamed(tar(&[("a-1/l", b'2', b"", "x")]), 157);
        let refused = tarball(linked.as_slice(), "a-1", &mut 4).expect_err("not UTF-8");
        assert_eq!(
            refused.to_string(),
            "the link a-1/l points at no UTF-8 name"
        );
        assert!(
            matches!(&refused, Unpacked::LinkNotText { name } if name == "a-1/l"),
            "{}",
            atomos_error::said(&refused)
        );
        let mut cut = tar(&[("a-1/x", b'0', b"0123456789", "")]);
        cut.truncate(516);
        let cut = tarball(cut.as_slice(), "a-1", &mut 1024).expect_err("cut short");
        assert!(
            cut.to_string().starts_with("a-1/x does not read"),
            "{}",
            atomos_error::said(&cut)
        );
        assert!(
            matches!(&cut, Unpacked::Member { name, .. } if name == "a-1/x"),
            "{}",
            atomos_error::said(&cut)
        );
    }

    #[test]
    fn a_file_held_to_its_hash_is_fetched_once_and_another_is_refused() {
        let directory = tempfile::TempDir::new().expect("a directory");
        let cache = Cache::at(directory.path()).expect("a store");
        let sha256 = atomos_hexadecimal::encode(atomos_cryptography::digest::content(b"crate"));
        let fetched = std::sync::atomic::AtomicUsize::new(0);
        let download = |url: &str, most: u64| -> Result<Vec<u8>, crate::upstream::Unfetched> {
            fetched.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(most, 64);
            match url {
                "https://c/crate" => Ok(b"crate".to_vec()),
                "https://c/other" => Ok(b"other".to_vec()),
                _ => Err(crate::upstream::Unfetched::Unrecorded {
                    path: url.to_owned(),
                }),
            }
        };
        assert_eq!(
            held(&cache, &download, "https://c/crate", &sha256, 64).expect("held"),
            b"crate"
        );
        assert_eq!(
            held(&cache, &download, "https://c/crate", &sha256, 64).expect("held"),
            b"crate"
        );
        assert_eq!(
            fetched.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the second from the store"
        );
        let other = atomos_hexadecimal::encode(atomos_cryptography::digest::content(b"different"));
        let refused = held(&cache, &download, "https://c/other", &other, 64).expect_err("refused");
        assert!(
            matches!(
                &refused,
                Unheld::Mismatched { url, found, named }
                    if url == "https://c/other" && *found == atomos_hexadecimal::encode(atomos_cryptography::digest::content(b"other")) && *named == other
            ),
            "{}",
            atomos_error::said(&refused)
        );
        let unfetched = held(&cache, &download, "https://c/none", &other, 64).expect_err("none");
        assert!(
            matches!(unfetched, Unheld::Unfetched(_)),
            "{}",
            atomos_error::said(&unfetched)
        );
        assert!(
            unfetched.to_string().contains("https://c/none"),
            "{}",
            atomos_error::said(&unfetched)
        );
        let unnamed = held(&cache, &download, "https://c/crate", "abc", 64).expect_err("no hash");
        assert!(
            unnamed
                .to_string()
                .starts_with("the SHA-256 of https://c/crate"),
            "{}",
            atomos_error::said(&unnamed)
        );
        assert!(
            matches!(unnamed, Unheld::Unnamed { .. }),
            "{}",
            atomos_error::said(&unnamed)
        );
        assert!(held(&Cache::none(), &download, "https://c/crate", &sha256, 64).is_ok());
        let unkeeping = tempfile::TempDir::new().expect("a directory");
        let cache = Cache::at(unkeeping.path()).expect("a store");
        let blobs = unkeeping.path().join("blobs");
        std::fs::create_dir_all(&blobs).expect("its place");
        {
            // The blob store's own folder read-only, the folder a download
            // arrives in as it was, which it must write to be fetched at
            // all; a fresh store holds no folder of a key's.
            let read_only = atomos_testkit::read_only::ReadOnly::of([blobs]).expect("read-only");
            let log = atomos_testkit::heard::listen();
            assert!(
                held(&cache, &download, "https://c/crate", &sha256, 64).is_ok(),
                "not kept is no failure"
            );
            // Said, with why, every cause under it (§5d rule 39).
            let heard = log.said();
            assert!(
                heard.iter().any(
                    |line| line.is(&atomos_journal::message::build::FETCHED_NOT_KEPT)
                        && line.priority == atomos_journal::Priority::Info
                        && line
                            .text
                            .starts_with("https://c/crate: not kept, so fetched again next time: ")
                        && line.text.contains("Permission denied")
                ),
                "{heard:?}"
            );
            // Its own again, to be removed.
            drop(read_only);
        }
    }
}
