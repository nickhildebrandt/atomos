// SPDX-License-Identifier: Apache-2.0

//! Where a build machine reaches Debian's archives ([decision 0155]).
//!
//! **A file of Debian's archives is named by its path, never by an
//! address.** Everywhere atomos names one -- a release file, an index, a
//! package, in the archive's state, the lock list, the record and the step
//! keys -- it is its path below the root of Debian's archives, the archive's
//! name first: `debian/dists/trixie/InRelease`,
//! `debian-security/pool/updates/main/o/openssl/libssl3t64_3.5.1-1+deb13u1_amd64.deb`.
//! That root is what deb.debian.org serves and what snapshot.debian.org
//! keeps the history of, archive by archive, under the same names.
//!
//! **Which host serves an archive is the build machine's fact** (R-106 Q2):
//! the network a builder stands in decides which mirror is near, and every
//! byte taken from any of them is held to the signed index's hash, so a
//! mirror changes no output. A project says nothing of it; [`Mirrors`] is
//! made where a build starts, from the builder's own setting or from the
//! mirror it chose by racing the candidates ([`choice`]), and only the
//! fetch asks it.
//!
//! **Debian's own content delivery network stands behind every raced
//! mirror.** A file is asked of the mirror a race chose first and of
//! deb.debian.org after it: a mirror a few hours behind the archive lacks a
//! package a lock list written elsewhere pins, and the network has it.
//! **A mirror the builder names stands alone** ([`Mirrors::only`]): a
//! builder names its own mirror where it may reach nothing else -- behind a
//! firewall, without the internet -- and a request past it would leak and
//! wait out its time. What no mirror holds is the archive as it was: a
//! state a lock list or a record names that the archive has moved on from
//! is taken from snapshot.debian.org, whichever mirror the builder names.
//! What any of them serves is held to its hash by whoever asked; an index a
//! raced mirror serves other bytes of is asked of the network next
//! ([`Mirrors::checked`]).
//!
//! [decision 0155]: ../../../../docs/decisions/0155-the-archive-mirror-is-the-builder-s.md

pub mod choice;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, PoisonError};
use std::time::SystemTime;

use atomos_modulekit::registry::Registry;

use crate::store::Cache;
use crate::upstream::{Check, Fetch, Heard, Unfetched};

/// Debian's content delivery network, the root of Debian's archives each
/// file's path is below: what a builder that names no mirror and has
/// raced none fetches from, and what stands behind every mirror.
pub const NETWORK: &str = "http://deb.debian.org";

/// Debian's archives atomos installs from, by their names below the root:
/// the release's and its security updates', which is an archive of its own.
pub const ARCHIVES: [&str; 2] = ["debian", "debian-security"];

/// Where the build machine reaches each of Debian's archives: a mirror of
/// its own for an archive, or the content delivery network.
///
/// Its field is private: an archive's base is held to be an address with
/// no trailing slash, under which the archive's own paths follow.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Mirrors {
    /// Each archive's mirror, where it is not the network.
    bases: BTreeMap<String, Base>,
}

/// One archive's mirror.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Base {
    /// The address its `dists` and `pool` are under,
    /// `http://ftp.de.debian.org/debian`.
    address: String,
    /// Whether Debian's network stands behind it: a raced mirror's, never a
    /// named one's.
    backed: bool,
}

impl Mirrors {
    /// Every archive from the content delivery network.
    #[must_use]
    pub fn network() -> Self {
        Self::default()
    }

    /// The same, with the archive `archive` taken from `base` -- the address
    /// its `dists` and `pool` are under; a trailing slash is the same base --
    /// and from Debian's network where `base` lacks a file: a mirror a race
    /// chose.
    #[must_use]
    pub fn with(self, archive: &str, base: &str) -> Self {
        self.set(archive, base, true)
    }

    /// The same, with the archive `archive` taken from `base` alone: a
    /// mirror the builder names, past which nothing is asked.
    #[must_use]
    pub fn only(self, archive: &str, base: &str) -> Self {
        self.set(archive, base, false)
    }

    fn set(mut self, archive: &str, base: &str, backed: bool) -> Self {
        let address = base.trim_end_matches('/');
        if address == network_base(archive) {
            self.bases.remove(archive);
        } else {
            self.bases.insert(
                archive.to_owned(),
                Base {
                    address: address.to_owned(),
                    backed,
                },
            );
        }
        self
    }

    /// The same, with the archive `archive` taken from the network again.
    #[must_use]
    pub fn without(mut self, archive: &str) -> Self {
        self.bases.remove(archive);
        self
    }

    /// The address the archive `archive` is under for this build machine.
    #[must_use]
    pub fn base(&self, archive: &str) -> String {
        self.bases
            .get(archive)
            .map_or_else(|| network_base(archive), |base| base.address.clone())
    }

    /// Each archive whose base is a mirror rather than the network, by
    /// name, with its base.
    pub fn chosen(&self) -> impl Iterator<Item = (&str, &str)> {
        self.bases
            .iter()
            .map(|(archive, base)| (archive.as_str(), base.address.as_str()))
    }

    /// Where the file at `path` is asked, in order: its archive's mirror,
    /// then the content delivery network where it stands behind the mirror.
    #[must_use]
    pub fn places(&self, path: &str) -> Vec<String> {
        let network = address(path);
        let Some((archive, rest)) = path.split_once('/') else {
            return vec![network];
        };
        match self.bases.get(archive) {
            Some(base) => {
                let mirror = format!("{}/{rest}", base.address);
                if base.backed {
                    vec![mirror, network]
                } else {
                    vec![mirror]
                }
            }
            None => vec![network],
        }
    }

    /// The file at `path`, fetched by `fetch` from the first of its
    /// [`places`](Self::places) that gives it.
    ///
    /// # Errors
    ///
    /// Where none gives it, why the last place did not: Debian's own
    /// network's word, after the mirror's said in the log -- or a named
    /// mirror's, where it stands alone.
    pub fn fetched(&self, path: &str, fetch: Fetch<'_>) -> Result<Vec<u8>, Unfetched> {
        self.checked(path, fetch, &|_| true)
    }

    /// The file at `path`, fetched by `fetch` from the first of its
    /// [`places`](Self::places) whose answer `check` holds: a raced mirror
    /// that serves other bytes than the verified index names is passed over
    /// for Debian's network, as one that serves none is. The last place's
    /// answer as it came where no earlier one held: whoever asked holds it
    /// to what it must be, and says why not.
    ///
    /// # Errors
    ///
    /// As [`fetched`](Self::fetched).
    pub fn checked(
        &self,
        path: &str,
        fetch: Fetch<'_>,
        check: Check<'_>,
    ) -> Result<Vec<u8>, Unfetched> {
        self.answered(path, fetch, check).map(|(bytes, _)| bytes)
    }

    /// The same, and whether the first of the file's places gave it -- the
    /// build machine's mirror, where it has one -- rather than Debian's
    /// network behind it.
    fn answered(
        &self,
        path: &str,
        fetch: Fetch<'_>,
        check: Check<'_>,
    ) -> Result<(Vec<u8>, bool), Unfetched> {
        let mut places = self.places(path);
        let last = places.pop().unwrap_or_else(|| address(path));
        let alone = places.is_empty();
        for place in places {
            match fetch(&place) {
                Ok(bytes) if check(&bytes) => return Ok((bytes, true)),
                Ok(_) => tracing::debug!("{place}: other bytes; asked of Debian's network"),
                Err(error) => tracing::debug!(
                    "{place}: {}; asked of Debian's network",
                    atomos_journal::said(&error)
                ),
            }
        }
        fetch(&last).map(|bytes| (bytes, alone))
    }

    /// What the archive as it is now says ([`crate::upstream::ask`]) of the
    /// modules of `registry`, each release file asked by `fetch` where these
    /// mirrors take it from: its [`Heard::refused`] narrowed to the answers
    /// the first place of each file gave, so that a refusal of what Debian's
    /// network served behind a raced mirror -- a lagging node of its own, a
    /// wrong clock -- is never held against the mirror.
    #[must_use]
    pub fn ask(
        &self,
        (registry, cache): (&Registry, &Cache),
        installs: bool,
        fetch: Fetch<'_>,
        now: SystemTime,
    ) -> Heard {
        let behind = Mutex::new(BTreeSet::new());
        let files = |path: &str| {
            let (bytes, first) = self.answered(path, fetch, &|_| true)?;
            if !first {
                behind
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(path.to_owned());
            }
            Ok(bytes)
        };
        let mut heard = crate::upstream::ask(registry, cache, installs, &files, now);
        let behind = behind.into_inner().unwrap_or_else(PoisonError::into_inner);
        heard.refused.retain(|path| !behind.contains(path));
        heard
    }
}

/// The content delivery network's address of the file at `path`: what a
/// record and a bill of materials name as where a package is published,
/// the same whichever mirror the build machine fetched it from.
#[must_use]
pub fn address(path: &str) -> String {
    format!("{NETWORK}/{path}")
}

/// Whether `path` is a path below the root of Debian's archives: one of
/// [`ARCHIVES`] and a path in it, every segment of it a name -- no
/// address, no root of its own, nothing empty, no `.` or `..` that would
/// leave the archive it names, and nothing an address would read as a
/// query, a fragment, an escape or a separator: graphic ASCII but `?`, `#`,
/// `%` and `\`, which no file of Debian's archives is named with.
#[must_use]
pub fn is_path(path: &str) -> bool {
    path.split_once('/')
        .is_some_and(|(archive, _)| ARCHIVES.contains(&archive))
        && path
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !b"?#%\\".contains(&byte))
        && path
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

/// The archive the file at `path` is of: its first segment.
#[must_use]
pub fn archive_of(path: &str) -> &str {
    path.split_once('/').map_or(path, |(archive, _)| archive)
}

/// The network's base of the archive `archive`.
fn network_base(archive: &str) -> String {
    format!("{NETWORK}/{archive}")
}

#[cfg(test)]
mod tests {
    use super::{Mirrors, NETWORK, address, archive_of, is_path};
    use crate::upstream::Unfetched;

    #[test]
    fn a_file_is_asked_of_its_archive_s_mirror_and_then_of_debian_s_network() {
        let mirrors = Mirrors::network().with("debian", "http://ftp.de.debian.org/debian/");
        assert_eq!(
            mirrors.places("debian/dists/trixie/InRelease"),
            [
                "http://ftp.de.debian.org/debian/dists/trixie/InRelease",
                "http://deb.debian.org/debian/dists/trixie/InRelease",
            ]
        );
        // The security archive has no mirror here: the network alone.
        assert_eq!(
            mirrors.places("debian-security/dists/trixie-security/InRelease"),
            ["http://deb.debian.org/debian-security/dists/trixie-security/InRelease"]
        );
        assert_eq!(mirrors.base("debian"), "http://ftp.de.debian.org/debian");
        assert_eq!(
            mirrors.base("debian-security"),
            format!("{NETWORK}/debian-security")
        );
        assert_eq!(
            mirrors.chosen().collect::<Vec<_>>(),
            [("debian", "http://ftp.de.debian.org/debian")]
        );
        // A path that names no archive goes to the network as it is.
        assert_eq!(
            mirrors.places("InRelease"),
            ["http://deb.debian.org/InRelease"]
        );
    }

    #[test]
    fn the_network_named_as_a_mirror_is_no_mirror_of_its_own() {
        let mirrors = Mirrors::network().with("debian", "http://deb.debian.org/debian/");
        assert_eq!(mirrors, Mirrors::network());
        assert_eq!(
            mirrors.places("debian/pool/main/v/vim.deb"),
            [address("debian/pool/main/v/vim.deb")]
        );
        // And naming it after a mirror takes the mirror back.
        let back = Mirrors::network()
            .with("debian", "http://ftp.de.debian.org/debian")
            .with("debian", &format!("{NETWORK}/debian"));
        assert_eq!(back, Mirrors::network());
    }

    #[test]
    fn a_mirror_the_builder_names_is_the_only_place_its_archive_is_asked() {
        let mirrors = Mirrors::network().only("debian", "http://mirror.internal/debian/");
        assert_eq!(
            mirrors.places("debian/pool/main/v/vim.deb"),
            ["http://mirror.internal/debian/pool/main/v/vim.deb"]
        );
        assert_eq!(mirrors.base("debian"), "http://mirror.internal/debian");
        let nowhere = |url: &str| -> Result<Vec<u8>, Unfetched> {
            Err(Unfetched::Unrecorded {
                path: url.to_owned(),
            })
        };
        let refused = mirrors
            .fetched("debian/pool/main/v/vim.deb", &nowhere)
            .expect_err("the mirror alone, and it refuses");
        assert!(
            refused.to_string().contains("http://mirror.internal/"),
            "{}",
            atomos_journal::said(&refused)
        );
        // Named after a race's winner, it replaces it, and stands alone.
        let named = Mirrors::network()
            .with("debian", "http://ftp.de.debian.org/debian")
            .only("debian", "http://mirror.internal/debian");
        assert_eq!(named, mirrors);
        assert_ne!(
            Mirrors::network().with("debian", "http://mirror.internal/debian"),
            mirrors,
            "a raced mirror has the network behind it"
        );
        // Debian's network named is the network.
        assert_eq!(
            Mirrors::network().only("debian", &format!("{NETWORK}/debian")),
            Mirrors::network()
        );
    }

    #[test]
    fn a_path_is_an_archive_and_names_below_it_and_never_an_address() {
        assert!(is_path("debian/dists/trixie/InRelease"));
        assert!(is_path("debian-security/pool/updates/main/a.deb"));
        for not in [
            "http://deb.debian.org/debian/pool/a.deb",
            "ubuntu/pool/a.deb",
            "debian/pool/a.deb?x",
            "debian/pool/a.deb#x",
            "debian/pool/..%2f/a.deb",
            "debian/pool\\a.deb",
            "debian/pool/a b.deb",
            "/debian/pool/a.deb",
            "debian//pool/a.deb",
            "debian/pool/",
            "debian/../etc/a.deb",
            "debian/./a.deb",
            "debian",
            "",
        ] {
            assert!(!is_path(not), "{not}");
        }
    }

    #[test]
    fn a_path_s_archive_is_its_first_segment() {
        assert_eq!(archive_of("debian-security/pool/a.deb"), "debian-security");
        assert_eq!(archive_of("debian"), "debian");
    }

    #[test]
    fn a_mirror_that_fails_hands_the_file_to_the_network_and_the_network_s_word_is_said() {
        let mirrors = Mirrors::network().with("debian", "http://mirror.example/debian");
        let asked = std::sync::Mutex::new(Vec::new());
        let fetch = |url: &str| -> Result<Vec<u8>, Unfetched> {
            asked.lock().expect("held by nobody").push(url.to_owned());
            if url.starts_with(NETWORK) {
                Ok(b"from the network".to_vec())
            } else {
                Err(Unfetched::Unrecorded {
                    path: url.to_owned(),
                })
            }
        };
        assert_eq!(
            mirrors
                .fetched("debian/pool/a.deb", &fetch)
                .expect("served"),
            b"from the network"
        );
        assert_eq!(
            asked.lock().expect("held by nobody").as_slice(),
            [
                "http://mirror.example/debian/pool/a.deb",
                "http://deb.debian.org/debian/pool/a.deb"
            ]
        );
        // Where the network refuses too, its refusal is the one said.
        let nowhere = |url: &str| -> Result<Vec<u8>, Unfetched> {
            Err(Unfetched::Unrecorded {
                path: url.to_owned(),
            })
        };
        let refused = mirrors
            .fetched("debian/pool/a.deb", &nowhere)
            .expect_err("nowhere");
        assert!(
            refused
                .to_string()
                .contains("http://deb.debian.org/debian/pool/a.deb"),
            "{}",
            atomos_journal::said(&refused)
        );
        // A mirror that serves is the only place asked.
        let served = |_: &str| -> Result<Vec<u8>, Unfetched> { Ok(b"mirror".to_vec()) };
        assert_eq!(
            mirrors
                .fetched("debian/pool/a.deb", &served)
                .expect("served"),
            b"mirror"
        );
    }

    #[test]
    fn a_raced_mirror_s_other_bytes_are_passed_over_for_the_network_s_and_a_named_one_s_kept() {
        let path = "debian/dists/trixie/main/binary-amd64/by-hash/SHA256/ab";
        let fetch = |url: &str| -> Result<Vec<u8>, Unfetched> {
            Ok(if url.starts_with(NETWORK) {
                b"named".to_vec()
            } else {
                b"other".to_vec()
            })
        };
        let named = |bytes: &[u8]| bytes == b"named";
        let raced = Mirrors::network().with("debian", "http://mirror.example/debian");
        assert_eq!(
            raced.checked(path, &fetch, &named).expect("served"),
            b"named"
        );
        // Nothing stands behind a named mirror: its bytes come back as they
        // came, for whoever asked to refuse.
        let alone = Mirrors::network().only("debian", "http://mirror.example/debian");
        assert_eq!(
            alone.checked(path, &fetch, &named).expect("served"),
            b"other"
        );
        // And without a check, the mirror's answer is taken as it came.
        assert_eq!(raced.fetched(path, &fetch).expect("served"), b"other");
    }
}
