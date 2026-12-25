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
//! **While an import is made.** Debian publishes, and snapshot.debian.org
//! imports what it published some minutes later -- the `debian` archive
//! every six hours, in eleven minutes on average, by its own account: a
//! build whose record or lock list names a state published moments ago may
//! find no import of it yet, or an import listed and not yet served --
//! measured on 2026-12-17, an import of `debian-security` begun at 16:36:27
//! UTC still answered 404 for its release file at 16:52, while the file
//! itself had been stored at 16:36:46 (measurement 0101): an import's files
//! are served when the import is done, all at once. snapshot.debian.org
//! says of no import that it is being made; what it does say shows it. So a
//! build waits ([`Patience`]) only where that shows an import is due or
//! under way, and is refused at once with the answer it had otherwise --
//! a file snapshot.debian.org lacks is never waited for:
//!
//! - **No import yet** of the release file's archive since it was signed,
//!   where it was signed less than [`IMPORT_PERIOD`] ago: the next import
//!   is due. One signed longer ago, and still not imported, finds
//!   snapshot.debian.org behind, which waiting does not mend.
//! - **A file of a release file's directory** -- the release file, an index
//!   -- that the import answers 404 or 410 for, where the import is the
//!   newest snapshot.debian.org lists of its archive, began less than
//!   [`IMPORT_PERIOD`] ago, and serves not even the release file of that
//!   directory: an import listed after it means it is done, one that serves
//!   its release file serves all it has, and one begun a whole period ago
//!   and serving nothing is broken, which waiting does not mend.
//!
//! A package is not waited for: its import served its release file before
//! anything of the pool was asked, and so has it, or never will.
//!
//! **Which archives.** Debian's own, as `deb.debian.org` serves them -- the
//! ones whose history snapshot.debian.org keeps. A release file elsewhere,
//! a mirror of another's, has no fixed state to be taken from, and is
//! refused by name.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
        why: atomos_json::Error,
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
    /// snapshot.debian.org had not imported, or not yet served, the state
    /// the record names when the build had waited as long as it waits.
    #[error(
        "snapshot.debian.org did not catch up with Debian's archive in {waited:.0?} of waiting"
    )]
    Unimported {
        /// How long the build waited, all told.
        waited: Duration,
        /// What it still answered at the end.
        #[source]
        cause: Box<Error>,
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
pub const SNAPSHOT: &str = atomos_oci::bases::DEBIAN_SNAPSHOT;

/// Where Debian's archives are, whose history snapshot.debian.org keeps: an
/// archive is the one path segment after it, `debian` or `debian-security`.
const DEBIAN: &[&str] = &[
    atomos_oci::bases::DEBIAN_ARCHIVE_PLAIN,
    atomos_oci::bases::DEBIAN_ARCHIVE,
];

/// The most the list of an archive's imports may be: a year of
/// debian-security's, a few thousand names, is well under a megabyte.
pub const LARGEST_LIST: u64 = 8 << 20;

/// How often snapshot.debian.org imports an archive, at the longest:
/// `debian` every six hours, by its own account, `debian-security` more
/// often. A release file signed longer ago than this with no import since
/// finds snapshot.debian.org behind, not about to import it.
pub const IMPORT_PERIOD: Duration = Duration::from_hours(6);

/// How long a build waits for snapshot.debian.org to import, and to serve,
/// a state Debian published a moment ago: a pause of [`Patience::FIRST`]
/// before the second question, twice the last before each later one, and
/// [`Patience::MOST`] in all, over every wait of the build -- copies share
/// the bound. Each wait is said, with its reason, in the running step's
/// line, and as a line of its own with `--verbose`.
#[derive(Debug, Clone)]
pub struct Patience {
    first: Duration,
    most: Duration,
    /// When the build's first wait began, once one did.
    began: Arc<Mutex<Option<Instant>>>,
    /// The time of day a release file's age is told by.
    now: fn() -> SystemTime,
}

impl Patience {
    /// The first pause: about the time snapshot.debian.org's import of
    /// `debian-security` took to store its release file (19 s).
    pub const FIRST: Duration = Duration::from_secs(15);

    /// The most a build waits, all told: about twice the sixteen minutes
    /// an import was measured unserved after it began (measurement 0101).
    pub const MOST: Duration = Duration::from_mins(30);

    /// A patience that pauses `first` before the second question, and
    /// waits `most` in all.
    #[must_use]
    pub fn new(first: Duration, most: Duration) -> Self {
        Self {
            first,
            most,
            began: Arc::default(),
            now: SystemTime::now,
        }
    }

    /// This patience, telling the time of day by `now`: what an import's
    /// and a release file's ages are reckoned from.
    #[must_use]
    pub fn telling_time_by(self, now: fn() -> SystemTime) -> Self {
        Self { now, ..self }
    }

    /// The pause after the `attempt`-th question (from nought) about
    /// `what`: said and slept, and true -- or false where the build has
    /// waited as long as it waits.
    fn waited(&self, attempt: u32, what: &str) -> bool {
        let now = Instant::now();
        let began = *self
            .began
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert(now);
        let spent = now.saturating_duration_since(began);
        let left = self.most.saturating_sub(spent);
        if left.is_zero() {
            return false;
        }
        let pause = self
            .first
            .saturating_mul(2_u32.saturating_pow(attempt))
            .min(left);
        // What the running step is doing, said in its running line and laid
        // out with `--verbose`: a wait is progress, no finding about the
        // build -- no catalogue warning (decision 0042). Where it ends in
        // vain, the error says how long was waited and why.
        tracing::info!(
            "{what}: asked again in {pause:.0?}, {spent:.0?} of at most {:.0?} waited",
            self.most
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "a retry's backoff: snapshot.debian.org says of no import that it is being \
                      made, nor when it is done, so it is asked again later"
        )]
        std::thread::sleep(pause);
        true
    }

    /// Why the build gives up on snapshot.debian.org: `cause`, after
    /// waiting as long as it waits.
    fn spent_on(&self, cause: Error) -> Error {
        let waited = self
            .began
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .map_or(Duration::ZERO, |began| began.elapsed());
        Error::Unimported {
            waited,
            cause: Box::new(cause),
        }
    }
}

impl Default for Patience {
    fn default() -> Self {
        Self::new(Self::FIRST, Self::MOST)
    }
}

/// Two patiences are the same where they wait alike.
impl PartialEq for Patience {
    fn eq(&self, other: &Self) -> bool {
        (self.first, self.most) == (other.first, other.most)
    }
}

impl Eq for Patience {}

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
    /// The archive, as snapshot.debian.org names it: `debian`.
    archive: String,
}

/// The imports of snapshot.debian.org that the release files of a record are
/// in, each the first at or after the file's own date.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Snapshot {
    taken: Vec<Taken>,
    /// How long a file of an import not yet served is waited for.
    patience: Patience,
}

/// What snapshot.debian.org answers for the list of an archive's imports.
#[derive(Debug, serde::Deserialize)]
struct Listed {
    result: BTreeMap<String, Vec<String>>,
}

impl Snapshot {
    /// The import each of these release files is in, found by asking
    /// snapshot.debian.org with `fetch` -- where it has made none since
    /// one was signed, asked again as `patience` waits; which then waits
    /// for the files of their release files' directories as well
    /// ([`Snapshot::fetch`]).
    ///
    /// # Errors
    ///
    /// Why one cannot be taken from a fixed state: it is not in one of
    /// Debian's archives, the list of imports could not be had or read, or
    /// no import has been made since it was signed, even after the wait.
    pub fn locate(
        releases: &[ReleaseFile],
        fetch: Fetch<'_>,
        patience: &Patience,
    ) -> Result<Self, Error> {
        let mut taken = Vec::with_capacity(releases.len());
        for release in releases {
            let url = &release.url;
            let (dists, root, name) = url
                .strip_suffix("/InRelease")
                .and_then(|dists| Some((dists, dists.rsplit_once("/dists/")?.0)))
                .and_then(|(dists, root)| Some((dists, root, archive_of(root)?)))
                .ok_or_else(|| Error::Unarchived { url: url.clone() })?;
            let (stamp, at) = first_import(name, release.date, fetch, patience)?;
            taken.push(Taken {
                dists: dists.to_owned(),
                root: root.to_owned(),
                import: format!("{SNAPSHOT}/archive/{name}/{stamp}"),
                at,
                archive: name.to_owned(),
            });
        }
        Ok(Self {
            taken,
            patience: patience.clone(),
        })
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
        if let Some(taken) = self.dists_of(url) {
            return vec![format!("{}{}", taken.import, &url[taken.root.len()..])];
        }
        let mut addresses: Vec<String> = Vec::new();
        for taken in self.taken.iter().filter(|taken| under(url, &taken.root)) {
            let address = format!("{}{}", taken.import, &url[taken.root.len()..]);
            if !addresses.contains(&address) {
                addresses.push(address);
            }
        }
        addresses
    }

    /// The import whose release file's directory `url` is in -- the
    /// release file's own, or one of its indexes' -- where it is.
    fn dists_of(&self, url: &str) -> Option<&Taken> {
        self.taken.iter().find(|taken| under(url, &taken.dists))
    }

    /// The file the archive kept at `url`, as snapshot.debian.org keeps it:
    /// from the first of its addresses that answers with it. Held to what
    /// it has to be by whoever asked, as a file from the archive is. A file
    /// of a release file's directory that its import answers 404 or 410
    /// for, where snapshot.debian.org shows that import still being made
    /// (the newest it lists, serving not even its release file), is asked again as the patience the imports
    /// were located with waits.
    ///
    /// # Errors
    ///
    /// Why it cannot be had: it is of no archive the record names, or no
    /// import answered with it -- at once where its import is done, after
    /// the wait where it was not.
    pub fn fetch(&self, url: &str, fetch: Fetch<'_>) -> Result<Vec<u8>, Error> {
        let addresses = self.addresses(url);
        if addresses.is_empty() {
            return Err(Error::Unrecorded {
                url: url.to_owned(),
            });
        }
        let awaited = self.dists_of(url);
        let mut attempt = 0;
        loop {
            let mut refused = Vec::with_capacity(addresses.len());
            for address in &addresses {
                match fetch(address) {
                    Ok(bytes) => return Ok(bytes),
                    Err(error) => refused.push(error),
                }
            }
            let absent = refused
                .iter()
                .all(|refusal| matches!(refusal, Unfetched::Archive(answer) if answer.absent()));
            let unserved = Error::Unserved {
                url: url.to_owned(),
                refused,
            };
            let Some(taken) = awaited.filter(|_| absent) else {
                return Err(unserved);
            };
            if !Self::pending(taken, url, fetch, (self.patience.now)()) {
                return Err(unserved);
            }
            let what = format!(
                "{} does not serve {url} yet: snapshot.debian.org lists it as the newest import \
                 of {} and serves none of its release file's directory",
                taken.import, taken.archive
            );
            if !self.patience.waited(attempt, &what) {
                return Err(self.patience.spent_on(unserved));
            }
            attempt += 1;
        }
    }

    /// Whether snapshot.debian.org shows `taken`'s import still being made,
    /// as a 404 or 410 for `url`, a file of its release file's directory,
    /// asks at `now`: the import began less than [`IMPORT_PERIOD`] ago,
    /// serves not even that release file -- an import's files are served
    /// all at once -- and no import of its archive is listed after it.
    /// Whatever cannot be asked shows nothing, and is no cause to wait.
    fn pending(taken: &Taken, url: &str, fetch: Fetch<'_>, now: SystemTime) -> bool {
        if now.duration_since(taken.at).unwrap_or_default() >= IMPORT_PERIOD {
            return false;
        }
        let release = format!("{}/InRelease", taken.dists);
        if url != release {
            let address = format!("{}{}", taken.import, &release[taken.root.len()..]);
            match fetch(&address) {
                Err(Unfetched::Archive(answer)) if answer.absent() => {}
                _ => return false,
            }
        }
        let url = format!(
            "{SNAPSHOT}/mr/timestamp/?archive={}&after={}",
            taken.archive,
            crate::moment::stamped(taken.at)
        );
        let Some(listed) = fetch(&url)
            .ok()
            .and_then(|bytes| atomos_json::from_slice::<Listed>(&bytes).ok())
        else {
            return false;
        };
        !listed
            .result
            .get(&taken.archive)
            .into_iter()
            .flatten()
            .filter_map(|stamp| crate::moment::of_stamp(stamp))
            .any(|at| at > taken.at)
    }

    /// Where the release file at `url` was taken from, for the record.
    #[must_use]
    pub fn release(&self, url: &str) -> Option<String> {
        self.addresses(url).into_iter().next()
    }
}

/// Whether `url` is under the directory `root`.
fn under(url: &str, root: &str) -> bool {
    url.strip_prefix(root)
        .is_some_and(|rest| rest.starts_with('/'))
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
/// since the epoch: its name, and when it began. Where there is none yet
/// and the file was signed less than [`IMPORT_PERIOD`] ago, the list is
/// asked for again as `patience` waits; where it was signed longer ago,
/// snapshot.debian.org is behind, and the build is refused at once.
fn first_import(
    name: &str,
    date: u64,
    fetch: Fetch<'_>,
    patience: &Patience,
) -> Result<(String, SystemTime), Error> {
    let signed = UNIX_EPOCH + Duration::from_secs(date);
    let url = format!(
        "{SNAPSHOT}/mr/timestamp/?archive={name}&after={}",
        crate::moment::stamped(signed)
    );
    let mut attempt = 0;
    loop {
        let listed: Listed =
            atomos_json::from_slice(&fetch(&url)?).map_err(|why| Error::Unlisted {
                url: url.clone(),
                why,
            })?;
        let first = listed
            .result
            .get(name)
            .into_iter()
            .flatten()
            .filter_map(|stamp| Some((stamp.clone(), crate::moment::of_stamp(stamp)?)))
            .filter(|(_, at)| *at >= signed)
            .min_by_key(|(_, at)| *at);
        if let Some(first) = first {
            return Ok(first);
        }
        let none = Error::NoImport {
            name: name.to_owned(),
            signed,
        };
        let age = (patience.now)().duration_since(signed).unwrap_or_default();
        if age >= IMPORT_PERIOD {
            return Err(none);
        }
        let what = format!(
            "snapshot.debian.org has not imported {name} as signed at {} yet",
            crate::moment::readable(signed)
        );
        if !patience.waited(attempt, &what) {
            return Err(patience.spent_on(none));
        }
        attempt += 1;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::{Duration, Instant, UNIX_EPOCH};

    use atomos_testkit::timeout::Timeout;

    use super::{Error, IMPORT_PERIOD, Patience, SNAPSHOT, Snapshot};
    use crate::upstream::{ReleaseFile, Unfetched};

    /// A patience a test waits out: a millisecond first, `most` in all, an
    /// hour after trixie's release file was signed.
    fn patience(most: Duration) -> Patience {
        Patience {
            now: || UNIX_EPOCH + Duration::from_secs(TRIXIE) + Duration::from_hours(1),
            ..Patience::new(Duration::from_millis(1), most)
        }
    }

    /// A patience that is never asked to wait.
    fn unwaited() -> Patience {
        Patience::new(Duration::from_secs(3600), Duration::ZERO)
    }

    /// What a server says that has no file at `url`.
    fn answered(url: &str, status: u16) -> Unfetched {
        atomos_oci::fetch::Error::Refused {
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
        atomos_json::json!({"result": {archive: imports}})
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
        let mut answer = atomos_json::json!({"result": {"debian": [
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
            &unwaited(),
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
            &unwaited(),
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
            let refused = Snapshot::locate(
                &[release(url, TRIXIE)],
                &|asked| panic!("{asked} asked"),
                &unwaited(),
            )
            .expect_err("refused")
            .to_string();
            assert!(refused.starts_with(url), "{refused}");
            assert!(refused.contains("cannot be had as it was"), "{refused}");
        }
    }

    /// Boundary of a patience of 40 ms, which is the subject: the import is
    /// asked for again after each pause, doubling from 1 ms, and the build
    /// gives up once the patience is spent. Oracle: [`Patience`]'s contract,
    /// measurement 0101. Nothing load can decide (§5d rule 45): the questions
    /// are counted, at least two -- the first pause is always taken -- and at
    /// most the seven the pauses' sum allows, since a pause never ends
    /// sooner than asked and load only makes them fewer; the refusal's time
    /// is a lower bound, that it came no sooner than the patience, which
    /// load only lengthens. A build signed too long ago is refused without
    /// a pause, held by the one question asked.
    #[test]
    fn no_import_since_the_file_was_signed_is_waited_for_then_refused() {
        let trixie = [release(
            "http://deb.debian.org/debian/dists/trixie/InRelease",
            TRIXIE,
        )];
        let asked = AtomicU32::new(0);
        let begun = Instant::now();
        let before = Snapshot::locate(
            &trixie,
            &|url| {
                assert_eq!(
                    url,
                    format!("{SNAPSHOT}/mr/timestamp/?archive=debian&after=20261121T091544Z")
                );
                // Ordering: Relaxed -- a count whose own value is all that is read; no other
                // data is published through it.
                asked.fetch_add(1, Ordering::Relaxed);
                Ok(listed("debian", &["20261121T023257Z"]))
            },
            &patience(Duration::from_millis(40)),
        )
        .expect_err("none since");
        // Asked again after each pause, 1, 2, 4, 8, 16 ms and the 9 left of
        // the 40: seven times at most -- a busy machine sleeps longer than
        // asked, and asks fewer -- and given up on no sooner.
        // Ordering: Relaxed -- the count is read once the calls that made it have returned; no
        // other data is published through it.
        assert!(
            (2..=7).contains(&asked.load(Ordering::Relaxed)),
            "{asked:?}"
        );
        assert!(begun.elapsed() >= Duration::from_millis(40));
        assert!(
            matches!(&before, Error::Unimported { waited, .. } if *waited >= Duration::from_millis(40)),
            "{before:?}"
        );
        let said = atomos_error::said(&before);
        assert!(
            said.starts_with("snapshot.debian.org did not catch up with Debian's archive in "),
            "{said}"
        );
        assert!(
            said.ends_with(
                " of waiting: snapshot.debian.org has made no import of debian since 2026-11-21 \
                 09:15 UTC, when the record's release file of it was signed"
            ),
            "{said}"
        );
        // Signed longer ago than snapshot.debian.org takes to import: it is
        // behind, and waiting does not mend that -- refused at once.
        let asked = AtomicU32::new(0);
        let behind = Patience {
            now: || UNIX_EPOCH + Duration::from_secs(TRIXIE) + IMPORT_PERIOD,
            ..patience(Timeout::Start.duration())
        };
        let begun = Instant::now();
        let late = Snapshot::locate(
            &trixie,
            &|_| {
                // Ordering: Relaxed -- a count whose own value is all that is read; no other
                // data is published through it.
                asked.fetch_add(1, Ordering::Relaxed);
                Ok(listed("debian", &["20261121T023257Z"]))
            },
            &behind,
        )
        .expect_err("none since");
        // Ordering: Relaxed -- the count is read once the calls that made it have returned; no
        // other data is published through it.
        assert_eq!(asked.load(Ordering::Relaxed), 1, "asked once");
        assert!(matches!(late, Error::NoImport { .. }), "{late:?}");
        assert!(begun.elapsed() < Timeout::Start.duration(), "never waited");
        // An import of another archive is none of this one's.
        let other = Snapshot::locate(
            &trixie,
            &|_| Ok(listed("debian-security", &["20261122T000000Z"])),
            &unwaited(),
        )
        .expect_err("none of this archive");
        let other = atomos_error::said(&other);
        assert!(other.contains("no import of debian since"), "{other}");
    }

    #[test]
    fn an_import_made_while_the_build_waits_is_taken() {
        let log = atomos_testkit::heard::listen();
        // Listed from the third question on.
        let trixie = [release(
            "http://deb.debian.org/debian/dists/trixie/InRelease",
            TRIXIE,
        )];
        let asked = AtomicU32::new(0);
        let located = Snapshot::locate(
            &trixie,
            &|_| {
                // Ordering: Relaxed -- a count whose own value is all that is read; no other
                // data is published through it.
                if asked.fetch_add(1, Ordering::Relaxed) < 2 {
                    Ok(listed("debian", &[]))
                } else {
                    Ok(listed("debian", &["20261121T093758Z"]))
                }
            },
            &patience(Timeout::Start.duration()),
        )
        .expect("imported meanwhile");
        // Ordering: Relaxed -- the count is read once the calls that made it have returned; no
        // other data is published through it.
        assert_eq!(asked.load(Ordering::Relaxed), 3);
        assert_eq!(
            located.release("http://deb.debian.org/debian/dists/trixie/InRelease"),
            Some(format!(
                "{SNAPSHOT}/archive/debian/20261121T093758Z/dists/trixie/InRelease"
            ))
        );
        // Each wait said, with its reason, in the running step's line.
        let waits: Vec<String> = log
            .heard()
            .into_iter()
            .filter(|(level, line)| {
                *level == tracing::Level::INFO
                    && line.starts_with(
                        "snapshot.debian.org has not imported debian as signed at 2026-11-21 \
                         09:15 UTC",
                    )
            })
            .map(|(_, line)| line)
            .collect();
        assert_eq!(waits.len(), 2, "{waits:?}");
        assert!(
            waits[0].starts_with(
                "snapshot.debian.org has not imported debian as signed at 2026-11-21 09:15 UTC \
                 yet: asked again in 1ms, 0ns of at most 60s waited"
            ),
            "{waits:?}"
        );
        assert!(waits[1].contains(": asked again in 2ms, "), "{waits:?}");
    }

    #[test]
    fn a_list_that_cannot_be_had_or_read_is_refused_at_once() {
        let trixie = [release(
            "http://deb.debian.org/debian/dists/trixie/InRelease",
            TRIXIE,
        )];
        let unread = Snapshot::locate(&trixie, &|_| Ok(b"<html>busy</html>".to_vec()), &unwaited())
            .expect_err("no list")
            .to_string();
        assert!(
            unread.contains("answered with no list of imports"),
            "{unread}"
        );
        let unasked = Snapshot::locate(
            &trixie,
            &|url| {
                Err(atomos_oci::fetch::Error::Unfetched {
                    url: url.to_owned(),
                    why: "offline".to_owned(),
                }
                .into())
            },
            &unwaited(),
        )
        .expect_err("not asked")
        .to_string();
        assert!(unasked.ends_with(": offline"), "{unasked}");
    }

    /// snapshot.debian.org as it serves an import it lists and has not
    /// finished: 404 for the release file `unserved` times, then the file.
    fn serving_after(
        unserved: u32,
        asked: &AtomicU32,
    ) -> impl Fn(&str) -> Result<Vec<u8>, Unfetched> + Sync + '_ {
        move |address: &str| {
            if address.contains("/mr/timestamp/") {
                return Ok(listing(address));
            }
            // Ordering: Relaxed -- a count whose own value is all that is read; no other data
            // is published through it.
            if asked.fetch_add(1, Ordering::Relaxed) < unserved {
                Err(answered(address, 404))
            } else {
                Ok(address.as_bytes().to_vec())
            }
        }
    }

    #[test]
    fn a_release_file_of_an_import_not_yet_served_is_waited_for() {
        let log = atomos_testkit::heard::listen();
        let releases = [release(
            "http://deb.debian.org/debian-security/dists/trixie-security/InRelease",
            TRIXIE,
        )];
        let url = "http://deb.debian.org/debian-security/dists/trixie-security/InRelease";
        let import = format!("{SNAPSHOT}/archive/debian-security/20261121T120000Z");
        let address = format!("{import}/dists/trixie-security/InRelease");
        // Served from the fourth question on: three waits, the file. The
        // newest import of debian-security, serving nothing of its release
        // file's directory: still being made.
        let asked = AtomicU32::new(0);
        let fetch = serving_after(3, &asked);
        let snapshot = Snapshot::locate(&releases, &fetch, &patience(Timeout::Start.duration()))
            .expect("located");
        assert_eq!(
            snapshot.fetch(url, &fetch).ok(),
            Some(address.clone().into_bytes())
        );
        // Ordering: Relaxed -- the count is read once the calls that made it have returned; no
        // other data is published through it.
        assert_eq!(asked.load(Ordering::Relaxed), 4);
        let waits: Vec<String> = log
            .heard()
            .into_iter()
            .filter(|(level, line)| {
                *level == tracing::Level::INFO
                    && line.starts_with(&format!("{import} does not serve {url} yet"))
            })
            .map(|(_, line)| line)
            .collect();
        assert_eq!(waits.len(), 3, "{waits:?}");
        assert!(
            waits[0].starts_with(&format!(
                "{import} does not serve {url} yet: snapshot.debian.org lists it as the newest \
                 import of debian-security and serves none of its release file's directory: \
                 asked again in 1ms, "
            )),
            "{waits:?}"
        );
        // An index of its directory is waited for while the release file
        // is not served either, and refused at once once it is: an import
        // that serves its release file serves all it has.
        let index = "http://deb.debian.org/debian-security/dists/trixie-security/main/binary-amd64/by-hash/SHA256/ab";
        let asked = AtomicU32::new(0);
        let release_asked = AtomicU32::new(0);
        let fetch = |address: &str| -> Result<Vec<u8>, Unfetched> {
            if address.contains("/mr/timestamp/") {
                return Ok(listing(address));
            }
            // Ordering: Relaxed -- two counts whose own values are all that is read; no other
            // data is published through them.
            asked.fetch_add(1, Ordering::Relaxed);
            if address == format!("{import}/dists/trixie-security/InRelease")
                && release_asked.fetch_add(1, Ordering::Relaxed) > 0
            {
                return Ok(b"served".to_vec());
            }
            Err(answered(address, 404))
        };
        let lacking = snapshot
            .fetch(index, &fetch)
            .expect_err("not in the import");
        assert!(matches!(lacking, Error::Unserved { .. }), "{lacking:?}");
        // Ordering: Relaxed -- the count is read once the calls that made it have returned; no
        // other data is published through it.
        assert_eq!(
            asked.load(Ordering::Relaxed),
            4,
            "the index and the release file, twice"
        );
        // A package of its pool is not waited for -- the import that
        // served its release file has it, or never will.
        let asked = AtomicU32::new(0);
        let fetch = serving_after(1, &asked);
        let package = snapshot
            .fetch(
                "http://deb.debian.org/debian-security/pool/updates/a.deb",
                &fetch,
            )
            .expect_err("not waited for");
        assert!(matches!(package, Error::Unserved { .. }), "{package:?}");
        // Ordering: Relaxed -- the count is read once the calls that made it have returned; no
        // other data is published through it.
        assert_eq!(asked.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_404_from_an_import_snapshot_debian_org_has_done_with_is_refused_at_once() {
        // trixie's import, 09:37's, with 14:49's listed after it: done, and
        // what it answers 404 for it lacks -- refused at once, with the
        // true cause, however long the build may wait.
        let releases = [release(
            "http://deb.debian.org/debian/dists/trixie/InRelease",
            TRIXIE,
        )];
        let url = "http://deb.debian.org/debian/dists/trixie/InRelease";
        let asked = AtomicU32::new(0);
        let fetch = serving_after(u32::MAX, &asked);
        let snapshot = Snapshot::locate(&releases, &fetch, &patience(Timeout::Start.duration()))
            .expect("located");
        let begun = Instant::now();
        let lacking = snapshot.fetch(url, &fetch).expect_err("not in the import");
        assert!(begun.elapsed() < Timeout::Start.duration(), "never waited");
        // Ordering: Relaxed -- the count is read once the calls that made it have returned; no
        // other data is published through it.
        assert_eq!(asked.load(Ordering::Relaxed), 1, "asked once");
        let said = atomos_error::said(&lacking);
        assert_eq!(
            said,
            format!(
                "{url} is in no import of snapshot.debian.org the record's archive state is in: \
                 {SNAPSHOT}/archive/debian/20261121T093758Z/dists/trixie/InRelease answered 404"
            )
        );
        // A list of imports that cannot be had or read shows nothing
        // pending either.
        for list in [None, Some(b"<html>busy</html>".to_vec())] {
            let fetch = |address: &str| -> Result<Vec<u8>, Unfetched> {
                match (&list, address.contains("/mr/timestamp/")) {
                    (Some(list), true) => Ok(list.clone()),
                    _ => Err(answered(address, 404)),
                }
            };
            let snapshot = Snapshot {
                patience: patience(Timeout::Start.duration()),
                ..snapshot.clone()
            };
            assert!(matches!(
                snapshot.fetch(url, &fetch),
                Err(Error::Unserved { .. })
            ));
        }
        // The newest listed, serving nothing, but begun a whole import
        // period ago (09:37:58, 22 min 14 s after the signature): broken,
        // not under way -- refused at once.
        let fetch = |address: &str| -> Result<Vec<u8>, Unfetched> {
            if address.contains("/mr/timestamp/") {
                return Ok(listed("debian", &[]));
            }
            Err(answered(address, 404))
        };
        let snapshot = Snapshot {
            patience: Patience {
                now: || UNIX_EPOCH + Duration::from_secs(TRIXIE + 22 * 60 + 14) + IMPORT_PERIOD,
                ..patience(Timeout::Start.duration())
            },
            ..snapshot.clone()
        };
        let begun = Instant::now();
        assert!(matches!(
            snapshot.fetch(url, &fetch),
            Err(Error::Unserved { .. })
        ));
        assert!(begun.elapsed() < Timeout::Start.duration(), "never waited");
    }

    /// Boundary of a patience of 20 ms, which is the subject: a file never
    /// served is asked for, with its release file, after each pause, until
    /// the patience is spent, and the refusal carries each answer. Oracle:
    /// [`Patience`]'s contract, measurement 0101. Nothing load can decide
    /// (§5d rule 45): the rounds are counted, at least two -- the first
    /// pause is always taken -- and at most the six the pauses' sum allows,
    /// since a pause never ends sooner than asked and load only makes them
    /// fewer; the refusal's time is a lower bound, which load only
    /// lengthens.
    #[test]
    fn a_file_of_an_import_never_served_is_refused_after_the_wait_with_each_answer() {
        let releases = [release(
            "http://deb.debian.org/debian-security/dists/trixie-security/InRelease",
            TRIXIE,
        )];
        let index = "http://deb.debian.org/debian-security/dists/trixie-security/main/binary-amd64/by-hash/SHA256/cd";
        let asked = AtomicU32::new(0);
        let fetch = serving_after(u32::MAX, &asked);
        // The patience is the build's: what locating waited counts.
        let snapshot = Snapshot::locate(&releases, &fetch, &patience(Duration::from_millis(20)))
            .expect("located");
        let begun = Instant::now();
        let never = snapshot.fetch(index, &fetch).expect_err("never served");
        assert!(begun.elapsed() >= Duration::from_millis(20));
        // 1, 2, 4, 8 and the 5 left of the 20 ms: six rounds at most, each
        // the index and its release file -- a busy machine sleeps longer
        // than asked, and asks fewer.
        // Ordering: Relaxed -- the count is read once the calls that made it have returned; no
        // other data is published through it.
        assert!(
            (4..=12).contains(&asked.load(Ordering::Relaxed)),
            "{asked:?}"
        );
        let said = atomos_error::said(&never);
        assert!(
            said.starts_with("snapshot.debian.org did not catch up with Debian's archive in "),
            "{said}"
        );
        assert!(
            said.ends_with(&format!(
                " of waiting: {index} is in no import of snapshot.debian.org the record's \
                 archive state is in: {SNAPSHOT}/archive/debian-security/20261121T120000Z/dists/\
                 trixie-security/main/binary-amd64/by-hash/SHA256/cd answered 404"
            )),
            "{said}"
        );
        // Spent: a later file of the build is not waited for again.
        let asked = AtomicU32::new(0);
        let fetch = serving_after(u32::MAX, &asked);
        let spent = snapshot.fetch(index, &fetch).expect_err("no wait left");
        assert!(matches!(spent, Error::Unimported { .. }), "{spent:?}");
        // Ordering: Relaxed -- the count is read once the calls that made it have returned; no
        // other data is published through it.
        assert_eq!(
            asked.load(Ordering::Relaxed),
            2,
            "the index and its release file"
        );
        // What is no absence -- a server error, no answer -- is no import
        // not yet served, and refused at once.
        let failing = |address: &str| -> Result<Vec<u8>, Unfetched> { Err(answered(address, 500)) };
        let snapshot = Snapshot::locate(
            &releases,
            &|url| Ok(listing(url)),
            &patience(Timeout::Start.duration()),
        )
        .expect("located");
        assert!(matches!(
            snapshot.fetch(index, &failing),
            Err(Error::Unserved { .. })
        ));
        // Nor is a release file that cannot be asked about.
        let unasked = |address: &str| -> Result<Vec<u8>, Unfetched> {
            if address.ends_with("/InRelease") {
                Err(answered(address, 500))
            } else {
                Err(answered(address, 404))
            }
        };
        assert!(matches!(
            snapshot.fetch(index, &unasked),
            Err(Error::Unserved { .. })
        ));
    }

    #[test]
    fn patiences_are_the_same_where_they_wait_alike() {
        assert_eq!(
            Patience::default(),
            Patience::new(Patience::FIRST, Patience::MOST)
        );
        assert_ne!(Patience::default(), unwaited());
        assert_eq!(Snapshot::default(), Snapshot::default());
    }
}
