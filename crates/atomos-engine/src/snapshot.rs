// SPDX-License-Identifier: Apache-2.0

//! Debian's archive as it was: snapshot.debian.org (Q-328).
//!
//! snapshot.debian.org imports each of Debian's archives several times a day
//! and keeps every import, under the moment it began:
//! `https://snapshot.debian.org/archive/debian/20261121T093758Z/` is the
//! archive `debian` as that import found it, its release files, its indexes
//! by their hash and its pool. A build from an earlier build's record takes
//! what it installs from there rather than from the archive as it is now.
//!
//! **Which import.** An address with a moment that is no import's names the
//! latest import before it, which holds the release file signed *before* the
//! one the record names: trixie's of 2026-11-21 09:15:44 is not in the import
//! an address of that moment names, which is 02:32's, and is in 09:37:58's.
//! So each release file is looked for in the first import at or after its own
//! date, which the list of imports snapshot.debian.org gives
//! (`/mr/timestamp`) tells -- and what is found there is held to the state the
//! record names, by whoever asked: a file changed again between its date and
//! that import is a state the record does not name, and refused as one.
//!
//! **Which archives.** Debian's own, as `deb.debian.org` serves them -- the
//! ones whose history snapshot.debian.org keeps. A release file elsewhere,
//! a mirror of another's, has no fixed state to be taken from, and is
//! refused by name.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::upstream::{Fetch, ReleaseFile, Unfetched};

/// Why the archive cannot be had as a record names it.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A release file of no archive snapshot.debian.org keeps.
    #[error(
        "{url} is not a release file of Debian's archives at deb.debian.org, whose history \
         snapshot.debian.org keeps: it cannot be had as it was"
    )]
    Unarchived {
        /// Its address.
        url: String,
    },
    /// The list of an archive's imports could not be fetched.
    #[error(transparent)]
    Unfetched(#[from] Unfetched),
    /// The list of an archive's imports does not read.
    #[error("{url} answered with no list of imports: {why}")]
    Unlisted {
        /// Where it was asked for.
        url: String,
        /// What reading it said.
        why: serde_json::Error,
    },
    /// No import has been made since the release file was signed.
    #[error(
        "snapshot.debian.org has made no import of {name} since {}, when the record's release \
         file of it was signed",
        crate::moment::readable(*signed)
    )]
    NoImport {
        /// The archive.
        name: String,
        /// When its release file was signed.
        signed: SystemTime,
    },
    /// A file of no archive the record names.
    #[error("{url} is in none of the archives the record names, so it cannot be had as recorded")]
    Unrecorded {
        /// Its address.
        url: String,
    },
    /// No import of the record's archives answered with the file.
    #[error(
        "{url} is in no import of snapshot.debian.org the record's archive state is in: {}",
        said(refused)
    )]
    Unserved {
        /// Its address.
        url: String,
        /// What each import answered.
        refused: Vec<Unfetched>,
    },
}

/// Each of `refused`, between semicolons.
fn said(refused: &[Unfetched]) -> String {
    refused
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

/// Where snapshot.debian.org is.
pub const SNAPSHOT: &str = "https://snapshot.debian.org";

/// Where Debian's archives are, whose history snapshot.debian.org keeps: an
/// archive is the one path segment after it, `debian` or `debian-security`.
const DEBIAN: &[&str] = &["http://deb.debian.org/", "https://deb.debian.org/"];

/// The most the list of an archive's imports may be: a year of
/// debian-security's, a few thousand names, is well under a megabyte.
pub const LARGEST_LIST: u64 = 8 << 20;

/// One release file's import.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Taken {
    /// The release file's directory in the archive: `<archive>/dists/<suite>`.
    dists: String,
    /// The archive's root: `http://deb.debian.org/debian`.
    root: String,
    /// The import's root, which stands for the archive's:
    /// `https://snapshot.debian.org/archive/debian/20261121T093758Z`.
    import: String,
    /// When that import began.
    at: SystemTime,
}

/// The imports of snapshot.debian.org that the release files of a record are
/// in, each the first at or after the file's own date.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Snapshot {
    taken: Vec<Taken>,
}

/// What snapshot.debian.org answers for the list of an archive's imports.
#[derive(Debug, serde::Deserialize)]
struct Listed {
    result: BTreeMap<String, Vec<String>>,
}

impl Snapshot {
    /// The import each of these release files is in, found by asking
    /// snapshot.debian.org with `fetch`.
    ///
    /// # Errors
    ///
    /// Why one cannot be taken from a fixed state: it is not in one of
    /// Debian's archives, the list of imports could not be had or read, or
    /// no import has been made since it was signed.
    pub fn locate(releases: &[ReleaseFile], fetch: Fetch<'_>) -> Result<Self, Error> {
        let mut taken = Vec::with_capacity(releases.len());
        for release in releases {
            let url = &release.url;
            let (dists, root, name) = url
                .strip_suffix("/InRelease")
                .and_then(|dists| Some((dists, dists.rsplit_once("/dists/")?.0)))
                .and_then(|(dists, root)| Some((dists, root, archive_of(root)?)))
                .ok_or_else(|| Error::Unarchived { url: url.clone() })?;
            let (stamp, at) = first_import(name, release.date, fetch)?;
            taken.push(Taken {
                dists: dists.to_owned(),
                root: root.to_owned(),
                import: format!("{SNAPSHOT}/archive/{name}/{stamp}"),
                at,
            });
        }
        Ok(Self { taken })
    }

    /// When each release file's import began, by the file's address: what
    /// it is verified as of -- it was being served then, and its signature
    /// and its validity are held to that moment rather than to now.
    #[must_use]
    pub fn moments(&self) -> BTreeMap<String, SystemTime> {
        self.taken
            .iter()
            .map(|taken| (format!("{}/InRelease", taken.dists), taken.at))
            .collect()
    }

    /// Where snapshot.debian.org keeps the file the archive kept at `url`:
    /// a release file's, or one of its indexes', in that file's import; a
    /// package's in each import of its archive, in the order of the release
    /// files -- the one whose index names it has it. None for a file of no
    /// archive the record names.
    #[must_use]
    pub fn addresses(&self, url: &str) -> Vec<String> {
        let under = |root: &str| {
            url.strip_prefix(root)
                .is_some_and(|rest| rest.starts_with('/'))
        };
        if let Some(taken) = self.taken.iter().find(|taken| under(&taken.dists)) {
            return vec![format!("{}{}", taken.import, &url[taken.root.len()..])];
        }
        let mut addresses: Vec<String> = Vec::new();
        for taken in self.taken.iter().filter(|taken| under(&taken.root)) {
            let address = format!("{}{}", taken.import, &url[taken.root.len()..]);
            if !addresses.contains(&address) {
                addresses.push(address);
            }
        }
        addresses
    }

    /// The file the archive kept at `url`, as snapshot.debian.org keeps it:
    /// from the first of its addresses that answers with it. Held to what
    /// it has to be by whoever asked, as a file from the archive is.
    ///
    /// # Errors
    ///
    /// Why it cannot be had: it is of no archive the record names, or no
    /// import answered with it.
    pub fn fetch(&self, url: &str, fetch: Fetch<'_>) -> Result<Vec<u8>, Error> {
        let addresses = self.addresses(url);
        if addresses.is_empty() {
            return Err(Error::Unrecorded {
                url: url.to_owned(),
            });
        }
        let mut refused = Vec::with_capacity(addresses.len());
        for address in &addresses {
            match fetch(address) {
                Ok(bytes) => return Ok(bytes),
                Err(error) => refused.push(error),
            }
        }
        Err(Error::Unserved {
            url: url.to_owned(),
            refused,
        })
    }

    /// Where the release file at `url` was taken from, for the record.
    #[must_use]
    pub fn release(&self, url: &str) -> Option<String> {
        self.addresses(url).into_iter().next()
    }
}

/// The archive snapshot.debian.org keeps whose root is `root`: `debian` for
/// `http://deb.debian.org/debian`.
fn archive_of(root: &str) -> Option<&str> {
    DEBIAN
        .iter()
        .find_map(|host| root.strip_prefix(host))
        .filter(|name| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// The first import of the archive `name` at or after `date`, in seconds
/// since the epoch: its name, and when it began.
fn first_import(name: &str, date: u64, fetch: Fetch<'_>) -> Result<(String, SystemTime), Error> {
    let signed = UNIX_EPOCH + Duration::from_secs(date);
    let url = format!(
        "{SNAPSHOT}/mr/timestamp/?archive={name}&after={}",
        crate::moment::stamped(signed)
    );
    let listed: Listed =
        serde_json::from_slice(&fetch(&url)?).map_err(|why| Error::Unlisted { url, why })?;
    listed
        .result
        .get(name)
        .into_iter()
        .flatten()
        .filter_map(|stamp| Some((stamp.clone(), crate::moment::of_stamp(stamp)?)))
        .filter(|(_, at)| *at >= signed)
        .min_by_key(|(_, at)| *at)
        .ok_or_else(|| Error::NoImport {
            name: name.to_owned(),
            signed,
        })
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::{SNAPSHOT, Snapshot};
    use crate::upstream::{ReleaseFile, Unfetched};

    /// What a server says that has no file at `url`.
    fn answered(url: &str, status: u16) -> Unfetched {
        atomos_oci::archive::Error::Refused {
            url: url.to_owned(),
            status,
        }
        .into()
    }

    /// A release file of the record, signed at `date`.
    fn release(url: &str, date: u64) -> ReleaseFile {
        ReleaseFile {
            url: url.to_owned(),
            date,
            indexes: Vec::new(),
            snapshot: None,
        }
    }

    /// trixie's, 2026-11-21 09:15:44 UTC.
    const TRIXIE: u64 = 1_795_252_544;

    /// snapshot.debian.org's list of an archive's imports.
    fn listed(archive: &str, imports: &[&str]) -> Vec<u8> {
        serde_json::json!({"result": {archive: imports}})
            .to_string()
            .into_bytes()
    }

    /// What snapshot.debian.org lists of the imports of `debian` and of
    /// `debian-security`, whatever is asked.
    fn listing(url: &str) -> Vec<u8> {
        assert!(
            url.starts_with(&format!("{SNAPSHOT}/mr/timestamp/?archive=")),
            "{url}"
        );
        if url.contains("archive=debian-security") {
            return listed("debian-security", &["20261121T120000Z"]);
        }
        let mut answer = serde_json::json!({"result": {"debian": [
            "20261121T023257Z", "not a moment", "20261121T144936Z", "20261121T093758Z"
        ]}});
        answer["_comment"] = "foo".into();
        answer.to_string().into_bytes()
    }

    fn located() -> Snapshot {
        Snapshot::locate(
            &[
                release(
                    "http://deb.debian.org/debian/dists/trixie/InRelease",
                    TRIXIE,
                ),
                release(
                    "http://deb.debian.org/debian/dists/trixie-updates/InRelease",
                    TRIXIE + 3600 * 5,
                ),
                release(
                    "http://deb.debian.org/debian-security/dists/trixie-security/InRelease",
                    TRIXIE,
                ),
            ],
            &|url| Ok(listing(url)),
        )
        .expect("located")
    }

    #[test]
    fn each_release_file_is_taken_from_the_first_import_after_it_was_signed() {
        // Not 02:32's, which an address of its own moment would name and
        // which holds the file signed before it; not 14:49's, a later one.
        let snapshot = located();
        assert_eq!(
            snapshot.release("http://deb.debian.org/debian/dists/trixie/InRelease"),
            Some(format!(
                "{SNAPSHOT}/archive/debian/20261121T093758Z/dists/trixie/InRelease"
            ))
        );
        // Signed at 14:15: the 14:49 import.
        assert_eq!(
            snapshot.addresses(
                "http://deb.debian.org/debian/dists/trixie-updates/main/binary-amd64/by-hash/\
                 SHA256/ab"
            ),
            [format!(
                "{SNAPSHOT}/archive/debian/20261121T144936Z/dists/trixie-updates/main/\
                 binary-amd64/by-hash/SHA256/ab"
            )]
        );
        let moments = snapshot.moments();
        assert_eq!(
            moments["http://deb.debian.org/debian/dists/trixie/InRelease"],
            UNIX_EPOCH + Duration::from_secs(TRIXIE + 22 * 60 + 14)
        );
        assert_eq!(moments.len(), 3);
    }

    #[test]
    fn a_package_is_looked_for_in_each_import_of_its_archive_once() {
        let snapshot = located();
        assert_eq!(
            snapshot.addresses("http://deb.debian.org/debian/pool/main/v/vim/vim.deb"),
            [
                format!("{SNAPSHOT}/archive/debian/20261121T093758Z/pool/main/v/vim/vim.deb"),
                format!("{SNAPSHOT}/archive/debian/20261121T144936Z/pool/main/v/vim/vim.deb"),
            ]
        );
        assert_eq!(
            snapshot.addresses("http://deb.debian.org/debian-security/pool/updates/a.deb"),
            [format!(
                "{SNAPSHOT}/archive/debian-security/20261121T120000Z/pool/updates/a.deb"
            )]
        );
        // The first import that has it; each that does not, said.
        let fetched = snapshot.fetch(
            "http://deb.debian.org/debian/pool/main/v/vim/vim.deb",
            &|address| {
                if address.contains("093758Z") {
                    Err(answered(address, 404))
                } else {
                    Ok(address.as_bytes().to_vec())
                }
            },
        );
        assert!(fetched.is_ok_and(|bytes| bytes.ends_with(b"144936Z/pool/main/v/vim/vim.deb")),);
        let nowhere = snapshot
            .fetch(
                "http://deb.debian.org/debian/pool/main/v/vim/vim.deb",
                &|address| Err(answered(address, 404)),
            )
            .expect_err("in no import")
            .to_string();
        assert!(
            nowhere.contains("is in no import of snapshot.debian.org"),
            "{nowhere}"
        );
        assert!(
            nowhere.contains("093758Z/pool/main/v/vim/vim.deb answered 404; "),
            "{nowhere}"
        );
    }

    #[test]
    fn two_release_files_of_one_import_look_for_a_package_there_once() {
        // trixie and trixie-updates, both signed before the 09:37 import.
        let snapshot = Snapshot::locate(
            &[
                release(
                    "http://deb.debian.org/debian/dists/trixie/InRelease",
                    TRIXIE,
                ),
                release(
                    "http://deb.debian.org/debian/dists/trixie-updates/InRelease",
                    TRIXIE + 60,
                ),
            ],
            &|url| Ok(listing(url)),
        )
        .expect("located");
        assert_eq!(
            snapshot.addresses("http://deb.debian.org/debian/pool/main/v/vim/vim.deb"),
            [format!(
                "{SNAPSHOT}/archive/debian/20261121T093758Z/pool/main/v/vim/vim.deb"
            )]
        );
    }

    #[test]
    fn a_file_of_no_archive_the_record_names_is_refused_unasked() {
        let snapshot = located();
        for url in [
            "http://mirror.example/debian/pool/main/v/vim/vim.deb",
            "http://deb.debian.org/debian-ports/pool/a.deb",
            "http://deb.debian.org/debianx",
        ] {
            assert_eq!(snapshot.addresses(url), Vec::<String>::new(), "{url}");
            let refused = snapshot
                .fetch(url, &|address| panic!("{address} asked"))
                .expect_err("refused")
                .to_string();
            assert!(
                refused.contains("is in none of the archives the record names"),
                "{refused}"
            );
        }
    }

    #[test]
    fn a_release_file_snapshot_debian_org_does_not_keep_is_refused_by_name() {
        for url in [
            "http://mirror.example/debian/dists/trixie/InRelease",
            "http://deb.debian.org/debian/dists/trixie/Release",
            "http://deb.debian.org/trixie/InRelease",
            "http://deb.debian.org//dists/trixie/InRelease",
            "http://deb.debian.org/a/b/dists/trixie/InRelease",
        ] {
            let refused =
                Snapshot::locate(&[release(url, TRIXIE)], &|asked| panic!("{asked} asked"))
                    .expect_err("refused")
                    .to_string();
            assert!(refused.starts_with(url), "{refused}");
            assert!(refused.contains("cannot be had as it was"), "{refused}");
        }
    }

    #[test]
    fn no_import_since_the_file_was_signed_or_no_list_is_refused() {
        let trixie = [release(
            "http://deb.debian.org/debian/dists/trixie/InRelease",
            TRIXIE,
        )];
        let before = Snapshot::locate(&trixie, &|url| {
            assert_eq!(
                url,
                format!("{SNAPSHOT}/mr/timestamp/?archive=debian&after=20261121T091544Z")
            );
            Ok(listed("debian", &["20261121T023257Z"]))
        })
        .expect_err("none since")
        .to_string();
        assert_eq!(
            before,
            "snapshot.debian.org has made no import of debian since 2026-11-21 09:15 UTC, when \
             the record's release file of it was signed"
        );
        let other = Snapshot::locate(&trixie, &|_| {
            Ok(listed("debian-security", &["20261122T000000Z"]))
        })
        .expect_err("none of this archive")
        .to_string();
        assert!(other.contains("no import of debian since"), "{other}");
        let unread = Snapshot::locate(&trixie, &|_| Ok(b"<html>busy</html>".to_vec()))
            .expect_err("no list")
            .to_string();
        assert!(
            unread.contains("answered with no list of imports"),
            "{unread}"
        );
        let unasked = Snapshot::locate(&trixie, &|url| {
            Err(atomos_oci::archive::Error::Unfetched {
                url: url.to_owned(),
                why: "offline".to_owned(),
            }
            .into())
        })
        .expect_err("not asked")
        .to_string();
        assert!(unasked.ends_with(": offline"), "{unasked}");
    }
}
