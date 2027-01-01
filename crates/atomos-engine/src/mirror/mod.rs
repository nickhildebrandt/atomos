// SPDX-License-Identifier: Apache-2.0

//! Where a build machine reaches Debian's archives (Q-571 as Q-635 Q2
//! refines it, [decision 0357]).
//!
//! **A file of Debian's archives is named by its path, never by an
//! address.** Wherever atomos names one -- a release file, an index, a
//! package, in the archive's state, the lock list, the record and the step
//! keys -- it is its path below the root of Debian's archives, the archive's
//! name first: `debian/dists/trixie/InRelease`,
//! `debian-security/pool/updates/main/o/openssl/libssl3t64_3.5.4-1~deb13u2_amd64.deb`.
//! That root is what deb.debian.org and every official mirror serve, and
//! what snapshot.debian.org keeps the history of, archive by archive, under
//! the same names ([`is_path`]).
//!
//! **Which host serves an archive is the build machine's fact.** The
//! network a builder stands in decides which mirror is near, and every byte
//! taken from any of them is held to what Debian signed -- a release file to
//! Debian's keyring, its own suite and the dates this machine and the lock
//! list hold it to; an index and a package to the hash the verified release
//! file names -- so a mirror changes no output. A project says nothing of
//! it: [`Mirrors`] is made where a build starts, from the build machine's
//! own word or by a race ([`race`]), and only the fetch asks it.
//!
//! **Debian's own content delivery network stands behind a raced mirror.**
//! A file is asked of the mirror first and of deb.debian.org after it: a
//! mirror a few hours behind the archive lacks a package a lock list written
//! elsewhere pins, or serves a release file older than one this machine
//! verified; the network has it. **A mirror the build machine names stands
//! alone** ([`Mirrors::named`]): a builder names its own where it may reach
//! nothing else, behind a firewall, and a request past it would leak and
//! wait out its time. **The security archive is never raced** (the owner,
//! 2026-12-21 07:50): its updates come from Debian's network, unless the
//! build machine names a mirror of it itself.
//!
//! [decision 0357]: ../../../../docs/decisions/0357-the-archive-mirror-is-the-build-machine-s.md

pub mod race;

use std::collections::BTreeMap;

use atomos_config::warnings::{self, Warning};
use atomos_journal::entry::FieldName;

use crate::upstream::{Fetch, Unfetched};

/// Debian's content delivery network: the root of Debian's archives each
/// file's path is below, what a build machine that names no mirror and won
/// no race fetches from, and what stands behind every raced mirror.
pub const NETWORK: &str = "http://deb.debian.org";

/// Debian's archives atomos installs from, by their names below the root:
/// the release's, and its security updates', which is an archive of its
/// own.
pub const ARCHIVES: [&str; 2] = ["debian", "debian-security"];

/// The archive a race chooses a mirror of: the release's, which every
/// official mirror carries. The security archive is taken from Debian's
/// network, where the build machine names no mirror of it.
pub const RACED: &str = "debian";

/// The debug line of a mirror's answer passed over for Debian's network:
/// where it was asked ([`ADDRESS`]) and why it was not taken ([`WHY`]).
const MIRROR_FILE_NOT_TAKEN: &str = "a mirror's file not taken, asked of Debian's network";

/// The address a line tells of: a file's, or a mirror's root.
const ADDRESS: FieldName = FieldName::new("ATOMOS_ADDRESS");

/// Why what a line tells of went as it did.
const WHY: FieldName = FieldName::new("ATOMOS_WHY");

/// Where a build machine reaches each of Debian's archives: a mirror of an
/// archive, or Debian's network.
///
/// Its field is private: a base is held to be an address with no trailing
/// slash, under which the archive's own paths follow.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Mirrors {
    /// Each archive's mirror, where it is not the network.
    bases: BTreeMap<String, Base>,
}

/// One archive's mirror.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Base {
    /// The address its `dists` and `pool` are under:
    /// `http://ftp.de.debian.org/debian`.
    address: String,
    /// Whether Debian's network stands behind it: a raced mirror's, never a
    /// named one's.
    backed: bool,
}

/// A place a file was asked of and passed over: its address, and why --
/// what the build says of a mirror that withheld or froze.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassedOver {
    /// The address asked.
    pub place: String,
    /// Why its answer was not taken.
    pub why: String,
}

impl std::fmt::Display for PassedOver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.place, self.why)
    }
}

impl Mirrors {
    /// Every archive from Debian's network.
    #[must_use]
    pub fn network() -> Self {
        Self::default()
    }

    /// The same, the archive `archive` taken from `base` -- the address its
    /// `dists` and `pool` are under; a trailing slash is the same base --
    /// and from Debian's network where `base` gives no answer this build
    /// takes: the winner of a race.
    #[must_use]
    pub fn raced(self, archive: &str, base: &str) -> Self {
        self.set(archive, base, true)
    }

    /// The same, the archive `archive` taken from `base` alone: a mirror
    /// the build machine names, past which nothing is asked.
    #[must_use]
    pub fn named(self, archive: &str, base: &str) -> Self {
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

    /// The address the archive `archive` is under for this build machine.
    #[must_use]
    pub fn base(&self, archive: &str) -> String {
        self.bases
            .get(archive)
            .map_or_else(|| network_base(archive), |base| base.address.clone())
    }

    /// Each archive taken from a mirror rather than Debian's network, by
    /// name, with its base and whether the network stands behind it.
    pub fn mirrored(&self) -> impl Iterator<Item = (&str, &str, bool)> {
        self.bases
            .iter()
            .map(|(archive, base)| (archive.as_str(), base.address.as_str(), base.backed))
    }

    /// Where the file at `path` is asked, in order: its archive's mirror,
    /// then Debian's network where it stands behind the mirror.
    #[must_use]
    pub fn places(&self, path: &str) -> Vec<String> {
        let network = address(path);
        let Some((archive, rest)) = path.split_once('/') else {
            return vec![network];
        };
        match self.bases.get(archive) {
            Some(base) if base.backed => vec![format!("{}/{rest}", base.address), network],
            Some(base) => vec![format!("{}/{rest}", base.address)],
            None => vec![network],
        }
    }

    /// The file at `path`, fetched by `fetch` from the first of its
    /// [`places`](Self::places) that gives an answer `taken` takes -- and
    /// every place passed over before it, with why. A file named by its
    /// hash (`.../by-hash/SHA256/<digest>`) is taken only as those bytes:
    /// a mirror that serves others is passed over as one that serves none
    /// is.
    ///
    /// # Errors
    ///
    /// Where no place gives one, what the last place said: Debian's own
    /// network's word, after the mirror's -- or a named mirror's, where it
    /// stands alone. An answer of the last place that `taken` refuses is
    /// handed on as it came, for whoever asked to say why.
    pub fn fetched(
        &self,
        path: &str,
        fetch: Fetch<'_>,
        taken: &dyn Fn(&[u8]) -> Result<(), String>,
    ) -> Result<(Vec<u8>, Vec<PassedOver>), Unfetched> {
        let mut places = self.places(path);
        let last = places.pop().unwrap_or_else(|| address(path));
        let mut passed = Vec::new();
        for place in places {
            let why = match fetch(&place) {
                Ok(bytes) => match taken(&bytes).and_then(|()| {
                    named_by_hash(path, &bytes).map_err(|other| atomos_error::said(&other))
                }) {
                    Ok(()) => return Ok((bytes, passed)),
                    Err(why) => why,
                },
                Err(error) => atomos_error::said(&error),
            };
            atomos_journal::event!(
                Debug,
                fields = &[(ADDRESS, place.as_str()), (WHY, why.as_str())],
                MIRROR_FILE_NOT_TAKEN
            );
            passed.push(PassedOver { place, why });
        }
        let bytes = fetch(&last)?;
        Ok((bytes, passed))
    }
}

/// What a build says of the places it passed over for Debian's network
/// ([`crate::upstream::Heard::passed_over`]): each with why, in one
/// warning -- none where it passed over none.
#[must_use]
pub fn passed_over_warning(passed: &[PassedOver]) -> Option<Warning> {
    if passed.is_empty() {
        return None;
    }
    let each: Vec<String> = passed.iter().map(ToString::to_string).collect();
    Some(Warning::new(
        &warnings::MIRROR_PASSED_OVER,
        format!(
            "Debian's network was asked in its place, and the next build races again: {}",
            each.join("; ")
        ),
    ))
}

/// What a build says of a mirror of Debian's archive the build machine
/// names (`chosen`), where the newest of the archive's release files it
/// verified (`upstream`'s) is older than [`race::EXPIRY`] at `now`: a
/// mirror that stopped following holds back every update that is not a
/// security update, and nothing else would say so -- a named mirror stands
/// alone. Nothing for a mirror that was raced, which Debian's network
/// holds to its own date.
#[must_use]
pub fn behind_warning(
    chosen: &race::Chosen,
    upstream: &crate::upstream::Asked,
    now: std::time::SystemTime,
) -> Option<Warning> {
    let crate::upstream::Asked::Answered { releases, .. } = upstream else {
        return None;
    };
    let newest = releases
        .iter()
        .filter(|release| chosen.how == race::How::Named && archive_of(&release.path) == RACED)
        .map(|release| release.date)
        .max()?;
    let dated = std::time::UNIX_EPOCH + std::time::Duration::from_secs(newest);
    let age = now.duration_since(dated).ok()?;
    (age > race::EXPIRY).then(|| {
        Warning::new(
            &warnings::MIRROR_BEHIND,
            format!(
                "{} names release files of {} at the newest, more than a week before this \
                 build: a mirror that stopped following holds back every update that is not a \
                 security update",
                chosen.mirrors.base(RACED),
                crate::moment::readable(dated)
            ),
        )
    })
}

atomos_error::error! {
    /// Why the bytes a place served are not the file its path names.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A file named by its hash, served as other bytes.
        #[error("its SHA-256 is {found}, not the {named} it is named by")]
        OtherBytes {
            /// The SHA-256 of the bytes served, in hex.
            found: String,
            /// The SHA-256 its path names.
            named: String,
        },
    }
}

/// Whether `bytes` are the file at `path` where its path names its hash --
/// an index Debian publishes by hash (`by-hash/SHA256/<digest>`) -- and
/// why not.
fn named_by_hash(path: &str, bytes: &[u8]) -> Result<(), Error> {
    path.rsplit_once("/by-hash/SHA256/")
        .map_or(Ok(()), |(_, named)| named_by(bytes, named))
}

/// Whether `bytes` are the file whose SHA-256 is `named`, in hex -- as an
/// index names a package's -- and why not.
///
/// # Errors
///
/// [`Error::OtherBytes`], naming both digests.
pub fn named_by(bytes: &[u8], named: &str) -> Result<(), Error> {
    let found = crate::manifest::digest(bytes);
    if found == named {
        Ok(())
    } else {
        Err(Error::OtherBytes {
            found,
            named: named.to_owned(),
        })
    }
}

/// Debian's network's address of the file at `path`: what a record and a
/// bill of materials name as where a package is published, the same
/// whichever mirror the build machine fetched it from.
#[must_use]
pub fn address(path: &str) -> String {
    format!("{NETWORK}/{path}")
}

/// Whether `path` is a path below the root of Debian's archives: one of
/// [`ARCHIVES`] and a path in it, every segment of it a name -- no address,
/// no root of its own, nothing empty, no `.` or `..` that would leave the
/// archive it names -- and nothing an address would read as a query, a
/// fragment, an escape or a separator: graphic ASCII but `?`, `#`, `%` and
/// `\`, which no file of Debian's archives is named with.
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

/// The suite of the release file at `path`: `trixie-security` of
/// `debian-security/dists/trixie-security/InRelease`; none for a path that
/// is no suite's release file.
#[must_use]
pub fn suite_of(path: &str) -> Option<&str> {
    path.strip_suffix("/InRelease")?
        .split_once("/dists/")
        .map(|(_, suite)| suite)
        .filter(|suite| !suite.is_empty() && !suite.contains('/'))
}

/// The network's base of the archive `archive`.
fn network_base(archive: &str) -> String {
    format!("{NETWORK}/{archive}")
}

#[cfg(test)]
mod tests {
    use super::{
        Mirrors, NETWORK, PassedOver, address, archive_of, behind_warning, is_path, suite_of,
    };
    use crate::mirror::race::{Chosen, How};
    use crate::upstream::{Asked, ReleaseFile, Unfetched};

    // Requirement D-20261221-0750 (a stuck mirror holds back at most a
    // week): a mirror the build machine names whose newest release file of
    // Debian's archive is older than a week is warned of at every build,
    // named with its date. Technique: boundary values of the newest date's
    // age; oracle: the owner's week. Breaker: a raced mirror, and the
    // security archive's dates, never.
    #[test]
    fn a_named_mirror_a_week_behind_is_warned_of_by_name_and_date() {
        const DAY: u64 = 86_400;
        // 2027-01-15, 08:00 UTC.
        const NOW: u64 = 1_800_000_000;
        let now = std::time::UNIX_EPOCH + std::time::Duration::from_secs(NOW);
        let named = Chosen {
            mirrors: Mirrors::network().named("debian", "http://office.test/debian"),
            how: How::Named,
            on: None,
            answer: None,
        };
        let answered = |updates: u64, security: u64| Asked::Answered {
            source: "Debian".to_owned(),
            state: [0; 32],
            releases: [
                ("debian/dists/trixie/InRelease", NOW - 60 * DAY),
                ("debian/dists/trixie-updates/InRelease", updates),
                ("debian-security/dists/trixie-security/InRelease", security),
            ]
            .map(|(path, date)| ReleaseFile {
                path: path.to_owned(),
                date,
                indexes: Vec::new(),
                snapshot: None,
            })
            .to_vec(),
        };
        let frozen = answered(NOW - 8 * DAY, NOW);
        let warning = behind_warning(&named, &frozen, now).expect("a week behind");
        assert_eq!(warning.id(), "mirror-behind");
        let said = &warning.text;
        assert!(said.contains("http://office.test/debian"), "{said}");
        assert!(said.contains("2027-01-07 08:00 UTC"), "{said}");
        assert_eq!(
            behind_warning(&named, &answered(NOW - 6 * DAY, 0), now),
            None,
            "within the week: the newest of the archive counts"
        );
        let raced = Chosen {
            how: How::Raced {
                candidates: 2,
                took: std::time::Duration::ZERO,
                compared: true,
            },
            ..named.clone()
        };
        assert_eq!(behind_warning(&raced, &frozen, now), None);
        assert_eq!(behind_warning(&named, &Asked::Nothing, now), None);
    }

    /// A fetch of fixed answers by address: `None` is a 404.
    fn answers<'a>(
        given: &'a [(&'a str, Option<&'a [u8]>)],
    ) -> impl Fn(&str) -> Result<Vec<u8>, Unfetched> + Sync + 'a {
        move |url: &str| match given.iter().find(|(at, _)| *at == url) {
            Some((_, Some(bytes))) => Ok(bytes.to_vec()),
            _ => Err(Unfetched::Archive(atomos_oci::fetch::Error::Refused {
                url: url.to_owned(),
                status: 404,
            })),
        }
    }

    // Requirement Q-635 Q2: a raced mirror is asked first and Debian's
    // network after it; the security archive has no mirror and stands on
    // the network alone. Technique: partition (raced, named, none);
    // oracle: the order decision 0357 states.
    #[test]
    fn a_file_is_asked_of_its_archive_s_mirror_and_then_of_debian_s_network() {
        let mirrors = Mirrors::network().raced("debian", "http://ftp.de.debian.org/debian/");
        assert_eq!(
            mirrors.places("debian/dists/trixie/InRelease"),
            [
                "http://ftp.de.debian.org/debian/dists/trixie/InRelease",
                "http://deb.debian.org/debian/dists/trixie/InRelease",
            ]
        );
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
            mirrors.mirrored().collect::<Vec<_>>(),
            [("debian", "http://ftp.de.debian.org/debian", true)]
        );
        // A path that names no archive goes to the network as it is.
        assert_eq!(
            mirrors.places("InRelease"),
            ["http://deb.debian.org/InRelease"]
        );
    }

    // Requirement: a named mirror stands alone (a firewalled builder).
    // Technique: partition; oracle: decision 0357.
    #[test]
    fn a_named_mirror_stands_alone_and_the_network_named_is_no_mirror() {
        let named = Mirrors::network().named("debian-security", "http://mirror.test/security");
        assert_eq!(
            named.places("debian-security/pool/a.deb"),
            ["http://mirror.test/security/pool/a.deb"]
        );
        assert_eq!(
            named.mirrored().collect::<Vec<_>>(),
            [("debian-security", "http://mirror.test/security", false)]
        );
        let network = Mirrors::network().raced("debian", "http://deb.debian.org/debian/");
        assert_eq!(network, Mirrors::network());
        assert_eq!(
            network.places("debian/pool/main/v/vim.deb"),
            [address("debian/pool/main/v/vim.deb")]
        );
    }

    // Requirement: a mirror that serves nothing, or other bytes than a
    // by-hash name says, is passed over for the network, and named.
    // Technique: decision table over (mirror answers, bytes right);
    // oracle: the hash in the path.
    #[test]
    fn a_mirror_that_serves_nothing_or_other_bytes_is_passed_over_and_named() {
        let digest = crate::manifest::digest(b"index");
        let path = format!("debian/dists/trixie/main/binary-amd64/by-hash/SHA256/{digest}");
        let mirrors = Mirrors::network().raced("debian", "http://mirror.test/debian");
        // The mirror's base is `.../debian`: the path's own archive name
        // follows its host.
        let mirror = format!("http://mirror.test/{path}");
        let network = address(&path);
        let take_all = |_: &[u8]| Ok(());

        let given = [
            (mirror.as_str(), Some(&b"index"[..])),
            (network.as_str(), Some(&b"index"[..])),
        ];
        let (bytes, passed) = mirrors
            .fetched(&path, &answers(&given), &take_all)
            .expect("the mirror's");
        assert_eq!((bytes.as_slice(), passed.len()), (&b"index"[..], 0));

        let given = [
            (mirror.as_str(), Some(&b"forged"[..])),
            (network.as_str(), Some(&b"index"[..])),
        ];
        let (bytes, passed) = mirrors
            .fetched(&path, &answers(&given), &take_all)
            .expect("the network's");
        assert_eq!(bytes, b"index");
        assert_eq!(passed.len(), 1);
        assert_eq!(passed[0].place, mirror);
        assert!(
            passed[0]
                .to_string()
                .contains(&format!("not the {digest} it is named by")),
            "{}",
            passed[0]
        );

        let given = [(network.as_str(), Some(&b"index"[..]))];
        let (bytes, passed) = mirrors
            .fetched(&path, &answers(&given), &take_all)
            .expect("the network's");
        assert_eq!(bytes, b"index");
        assert!(passed[0].why.contains("404"), "{:?}", passed[0]);

        // What the caller refuses passes the mirror over as well; the last
        // place's answer is handed on for the caller to say why.
        let refuse = |_: &[u8]| Err("older than this machine verified".to_owned());
        let given = [
            (mirror.as_str(), Some(&b"index"[..])),
            (network.as_str(), Some(&b"index"[..])),
        ];
        let (_, passed) = mirrors
            .fetched(&path, &answers(&given), &refuse)
            .expect("handed on");
        assert_eq!(
            passed,
            [PassedOver {
                place: mirror.clone(),
                why: "older than this machine verified".to_owned()
            }]
        );
        // Nowhere: the network's own word.
        let error = mirrors
            .fetched(&path, &answers(&[]), &take_all)
            .expect_err("nowhere");
        let said = atomos_error::said(&error);
        assert!(said.contains(&network), "{said}");
    }

    // Requirement: the lock list keeps paths below the archive root, never
    // an address. Technique: boundary values per rule of `is_path`;
    // oracle: decision 0357's grammar.
    #[test]
    fn a_path_is_one_of_debian_s_archives_and_names_inside_it() {
        for path in [
            "debian/dists/trixie/InRelease",
            "debian-security/pool/updates/main/o/openssl/libssl3t64_3.5.4-1~deb13u2_amd64.deb",
            "debian/pool/main/g/gcc+/a_1:2+b1_amd64.deb",
        ] {
            assert!(is_path(path), "{path}");
        }
        for path in [
            "http://deb.debian.org/debian/dists/trixie/InRelease",
            "/debian/dists/trixie/InRelease",
            "ubuntu/dists/noble/InRelease",
            "debian",
            "debian/",
            "debian//pool/a.deb",
            "debian/./pool/a.deb",
            "debian/../etc/passwd",
            "debian/pool/a.deb?x",
            "debian/pool/a.deb#x",
            "debian/pool/a%2e.deb",
            "debian/pool\\a.deb",
            "debian/pool/a b.deb",
            "debian/pool/\u{e9}.deb",
        ] {
            assert!(!is_path(path), "{path}");
        }
        assert_eq!(archive_of("debian-security/dists/x"), "debian-security");
        assert_eq!(archive_of("debian"), "debian");
        assert_eq!(
            suite_of("debian-security/dists/trixie-security/InRelease"),
            Some("trixie-security")
        );
        assert_eq!(suite_of("debian/dists/trixie/Release"), None);
        assert_eq!(suite_of("debian/dists//InRelease"), None);
        assert_eq!(suite_of("debian/dists/a/b/InRelease"), None);
        assert_eq!(suite_of("debian/pool/InRelease"), None);
    }
}
