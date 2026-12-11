// SPDX-License-Identifier: Apache-2.0

//! Asking what the outside a build installs from looks like now (Q-079).
//!
//! The modules say what they install from and what it looks like
//! ([`atomos_modulekit::upstream`]); this decides what a build does with the
//! answers. Three outcomes, and only one of them is quiet:
//!
//! - **Answered.** The results of every step from the first one that installs
//!   packages are kept under the answer as well as their key. When Debian
//!   publishes a security update, the answer changes, those steps run again,
//!   and apt — which then decides everything else (§13) — installs it.
//! - **Not answered, but answered before.** The build uses the last checked
//!   answer and **says so, loudly** (Q-082): the packages in this image are as of
//!   that answer, and a person has to know that.
//! - **Never answered.** Those steps neither come from the cache nor go into
//!   it, and none of them can run: apt reaches no network (§15.5), and there
//!   is no verified index to fetch its packages from.
//!
//! Asked only when a step installs packages: a build that installs nothing
//! makes no request at all.
//!
//! A build from an earlier build's record asks none of this of the archive as
//! it is now ([`recall`], Q-328): it takes the release files the record names
//! from snapshot.debian.org as they were, and holds them to the recorded state.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;
use std::time::SystemTime;

use atomos_config::warnings::{self, Warning};
use atomos_modulekit::registry::Registry;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::upstream::{Archive, Release};
use openssl::sha::Sha256;
use serde::{Deserialize, Serialize};

use crate::index::Index;
use crate::openpgp::{Keyring, verify};
use crate::snapshot::Snapshot;
use crate::store::{Cache, Remembered, Unstored};

/// How a build fetches a file the archive publishes: the network for a real
/// one, a fixture for a test. Answers the bytes, or why there are none.
pub type Fetch<'a> = &'a dyn Fn(&str) -> Result<Vec<u8>, Unfetched>;

/// Why a file the archive publishes could not be had.
#[derive(Debug, thiserror::Error)]
pub enum Unfetched {
    /// The archive, or snapshot.debian.org, did not serve it.
    #[error(transparent)]
    Archive(#[from] atomos_oci::archive::Error),
    /// A file apt keeps in its lists could not be read.
    #[error("{url}: {why}")]
    Unkept {
        /// The address it was fetched from.
        url: String,
        /// What reading it said.
        why: std::io::Error,
    },
    /// It cannot be had as the record names it.
    #[error(transparent)]
    Snapshot(#[from] Box<crate::snapshot::Error>),
    /// The programs want a package the record does not name.
    #[error(
        "not as recorded: the programs want {url}, which the record does not name among its \
         packages"
    )]
    Unrecorded {
        /// The package's address.
        url: String,
    },
}

/// Why the archive could not be asked, its files not kept where apt reads
/// them, or the state a record names not had.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// What the module says of why its archive cannot be asked.
    #[error("{why}")]
    Undescribed {
        /// The module's words.
        why: String,
    },
    /// A release file could not be fetched.
    #[error(transparent)]
    Unfetched(#[from] Unfetched),
    /// The keys the base image trusts do not read.
    #[error("the keys the base image trusts could not be read: {why}")]
    Keyring {
        /// What reading them said.
        why: crate::openpgp::Error,
    },
    /// A release file larger than one is.
    #[error("{url} is {size} bytes, past what a release file is")]
    TooLarge {
        /// Its address.
        url: String,
        /// Its size.
        size: usize,
    },
    /// A release file that does not verify.
    #[error("{url}: {why}")]
    Unverified {
        /// Its address.
        url: String,
        /// What verifying it said.
        why: crate::openpgp::Error,
    },
    /// A release file without a date that reads.
    #[error("{url} has no date that reads as one")]
    Undated {
        /// Its address.
        url: String,
    },
    /// A release file dated after the moment it is verified as of.
    #[error("{url} is dated {}, which has not come yet", crate::moment::readable(*date))]
    NotYet {
        /// Its address.
        url: String,
        /// Its date.
        date: SystemTime,
    },
    /// A release file whose `Valid-Until` does not read.
    #[error("{url} says it is good until a date that does not read")]
    UnreadableUntil {
        /// Its address.
        url: String,
    },
    /// A release file served past its `Valid-Until`.
    #[error(
        "{url} was good until {} and is served still: a mirror that stopped following the \
         archive",
        crate::moment::readable(*until)
    )]
    Expired {
        /// Its address.
        url: String,
        /// When it stopped being good.
        until: SystemTime,
    },
    /// A file in apt's lists could not be written or taken away.
    #[error("{}: {why}", path.display())]
    Lists {
        /// The file, or the lists' directory.
        path: std::path::PathBuf,
        /// What the filesystem said.
        why: std::io::Error,
    },
    /// An index could not be had.
    #[error(transparent)]
    Index(#[from] crate::index::Error),
    /// The build asks for a release file the record does not name.
    #[error(
        "this build asks for {url}, which the record does not name: the modules or the base \
         image are not those it was built with"
    )]
    Unrecorded {
        /// The release file's address.
        url: String,
    },
    /// The record names a release file the build does not ask for.
    #[error(
        "the record names {url}, which this build does not ask for: the modules or the base \
         image are not those it was built with"
    )]
    Unasked {
        /// The release file's address.
        url: String,
    },
    /// The imports of snapshot.debian.org the record's files are in could not
    /// be found.
    #[error(transparent)]
    Snapshot(#[from] crate::snapshot::Error),
    /// Release files of the record's state could not be had or read.
    #[error("{}", said(refused))]
    Refused {
        /// Why each could not.
        refused: Vec<Error>,
    },
    /// A release file says otherwise than the record's.
    #[error(
        "{url}, as snapshot.debian.org keeps it at {at}, says `{said}` where the record says \
         `{named}`: that is not the state it names"
    )]
    Differs {
        /// Its address.
        url: String,
        /// Where snapshot.debian.org keeps it.
        at: String,
        /// The line it says.
        said: String,
        /// The line the record says.
        named: String,
    },
    /// The release files say another state than the record names.
    #[error(
        "the release files snapshot.debian.org keeps say the state {found}, and the record \
         names {recorded}"
    )]
    OtherState {
        /// The state they say, in hexadecimal.
        found: String,
        /// The state the record names, in hexadecimal.
        recorded: String,
    },
}

/// Each of `refused`, between semicolons, as a build says why it got no
/// answer.
fn said(refused: &[Error]) -> String {
    refused
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

/// What a build found out about the outside it installs from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// Nothing was asked: no step installs packages, or no module installs from
    /// an outside it can describe.
    Nothing,
    /// Asked, and answered with something that was checked.
    Answered {
        /// What was asked, in words.
        source: String,
        /// The state it is in.
        state: [u8; 32],
        /// Each release file, as it was verified: the inputs the state is
        /// the digest of, and whose dates the build's `SOURCE_DATE_EPOCH` is
        /// (Q-277), as [`Asked::epoch`] says.
        releases: Vec<ReleaseFile>,
    },
    /// Not answered; the last checked answer stands in for it.
    Remembered {
        /// What was asked, in words.
        source: String,
        /// The state it was in when it was last answered.
        state: [u8; 32],
        /// Each release file, as it was verified then.
        releases: Vec<ReleaseFile>,
        /// When that was.
        since: SystemTime,
        /// Why this build got no answer.
        why: String,
    },
    /// Not asked: the state an earlier build's record names, its release
    /// files taken from snapshot.debian.org as they were and held to it
    /// (Q-328).
    Recorded {
        /// What was asked, in words.
        source: String,
        /// The state the record names, which they say.
        state: [u8; 32],
        /// Each release file, with where it was taken from.
        releases: Vec<ReleaseFile>,
    },
    /// Not answered, and never answered before on this machine.
    Unknown {
        /// What was asked, in words.
        source: String,
        /// Why there is no answer.
        why: String,
    },
}

impl Asked {
    /// What the cache keeps results under: `None` when nothing is known.
    ///
    /// Only meaningful when something was asked; [`Asked::Nothing`] leaves the
    /// cache as it is.
    #[must_use]
    pub fn state(&self) -> Option<[u8; 32]> {
        match self {
            Self::Answered { state, .. }
            | Self::Remembered { state, .. }
            | Self::Recorded { state, .. } => Some(*state),
            Self::Nothing | Self::Unknown { .. } => None,
        }
    }

    /// The moment a build stamps for now (Q-277), which its state holds, so
    /// that one state is one moment -- `SOURCE_DATE_EPOCH` for every program
    /// a step runs, as Debian's own reproducible builds give it. `None` when
    /// nothing is known.
    ///
    /// The date of the release's own suite's release file -- the one Debian
    /// release atomos builds on, [`atomos_config::debian::RELEASE`], trixie's
    /// own `InRelease` -- which Debian signs again only when what it names
    /// changes. Not the newest of all: the security and updates suites are
    /// signed again to stay valid whether anything changed or not --
    /// trixie-security's was, at 01:22 UTC on 2026-12-09, naming every index
    /// as it had at 20:24 the evening before -- and their dates, in the
    /// state, would make a build that installs anything start again from its
    /// first package step after every such signature (the owner, 2026-12-09).
    #[must_use]
    pub fn epoch(&self) -> Option<u64> {
        match self {
            Self::Answered { releases, .. }
            | Self::Remembered { releases, .. }
            | Self::Recorded { releases, .. } => moment_of(releases),
            Self::Nothing | Self::Unknown { .. } => None,
        }
    }

    /// What a person has to be told about it, if anything.
    ///
    /// Nothing for an answer, for a build that asked nothing and for a build
    /// from a record, which asked for that archive by name; a warning for
    /// both of the others, because a build that quietly used yesterday's
    /// archive is the pin §13 rules out (§6a).
    #[must_use]
    pub fn warning(&self) -> Option<Warning> {
        match self {
            Self::Nothing | Self::Answered { .. } | Self::Recorded { .. } => None,
            Self::Remembered {
                source, since, why, ..
            } => Some(Warning::new(
                &warnings::ARCHIVE_NOT_ASKED,
                format!(
                    "{source} could not be asked ({why}). Steps that install packages were taken \
                     from the cache as of its last answer, {}: security updates published since \
                     then are not in this image",
                    crate::moment::readable(*since)
                ),
            )),
            Self::Unknown { source, why } => Some(Warning::new(
                &warnings::ARCHIVE_NEVER_ANSWERED,
                format!(
                    "{source} could not be asked ({why}), and has never been answered on this \
                     machine: no step that installs packages can be taken from the cache, nor run \
                     -- apt reaches no network, and there is no verified index to fetch its \
                     packages from"
                ),
            )),
        }
    }
}

/// What a build heard about the outside it installs from.
#[derive(Debug)]
pub struct Heard {
    /// What it found out.
    pub asked: Asked,
    /// An answer the cache could not keep for a later build, if any.
    pub unkept: Option<Unstored>,
    /// The package indexes the verified release files name, which say each
    /// package's checksum (Q-084): this answer's, or the remembered one's;
    /// none when there is neither.
    pub indexes: Vec<Index>,
    /// The state this build established by asking, with what was asked: what
    /// the package indexes apt keeps are held to (Q-117). None unless the
    /// archive answered this build.
    pub established: Option<Established>,
}

/// The state of the archive a build established by asking it, and what it
/// asked.
///
/// A package step refreshes apt's indexes so that it installs from the archive
/// as it is. Once one step of a build has, a later one need not do it again:
/// the indexes apt keeps say what state they are of in the same signed release
/// files this build asked about, and when those hash to the state the build
/// established, they are that state -- found out once rather than at every
/// step (Q-117). A file that does not verify, or says another state, is not.
#[derive(Debug, Clone)]
pub struct Established {
    upstreams: Vec<atomos_modulekit::upstream::Upstream>,
    state: [u8; 32],
    /// When each was verified: what the kept files are verified as of,
    /// being the same files when they say the same state.
    at: Moments,
    /// The release files as fetched, each verified: what apt is given to read
    /// in place of fetching them itself.
    files: Vec<(String, Vec<u8>)>,
}

impl Established {
    /// Whether the release files apt keeps in `lists`, named as apt names
    /// them, say the archive is in this state.
    #[must_use]
    pub fn held_by(&self, lists: &std::path::Path) -> bool {
        let fetch = |url: &str| {
            std::fs::read(lists.join(kept_as(url))).map_err(|why| Unfetched::Unkept {
                url: url.to_owned(),
                why,
            })
        };
        digest(&self.upstreams, &fetch, &self.at).is_ok_and(|(state, _)| state == self.state)
    }

    /// Puts into `lists` what apt reads in place of asking the archive itself
    /// (§15.5): each release file this build verified, and each index it names
    /// in the xz form it names, under the names apt gives them. An index there
    /// already with the bytes named is not fetched again; another form of it
    /// is taken away, so that the one apt reads is this one.
    ///
    /// apt trusts what it finds there as it would trust what it had fetched
    /// and verified itself: every byte of it was verified here first.
    ///
    /// # Errors
    ///
    /// Why a file could not be fetched, was not the one named, or could not
    /// be written.
    pub fn keep(&self, lists: &Path, indexes: &[Index], fetch: Fetch<'_>) -> Result<(), Error> {
        std::fs::create_dir_all(lists).map_err(|why| Error::Lists {
            path: lists.to_owned(),
            why,
        })?;
        for (url, bytes) in &self.files {
            // Not written again when it is there as it is: apt keeps what it
            // read of the indexes until a file of them changes, and a file
            // written anew is one that changed.
            let name = kept_as(url);
            if std::fs::read(lists.join(&name)).is_ok_and(|kept| kept == *bytes) {
                continue;
            }
            put(lists, &name, bytes)?;
        }
        for index in indexes {
            let name = kept_as(&format!("{}/{}.xz", index.dists, index.path));
            let held =
                std::fs::read(lists.join(&name)).is_ok_and(|kept| index.is_compressed(&kept));
            if !held {
                put(lists, &name, &crate::index::compressed(index, fetch)?)?;
            }
            let stem = kept_as(&format!("{}/{}", index.dists, index.path));
            for other in OTHER_FORMS {
                let path = lists.join(format!("{stem}{other}"));
                match std::fs::remove_file(&path) {
                    Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                        return Err(Error::Lists { path, why: error });
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }
}

/// The forms of an index apt may have kept besides the xz one: unpacked, and
/// each compression it knows.
const OTHER_FORMS: &[&str] = &["", ".lz4", ".gz", ".bz2", ".lzma", ".zst"];

/// Writes `bytes` as `name` in `lists`, whole or not at all: to a file beside
/// it, then over it.
fn put(lists: &Path, name: &str, bytes: &[u8]) -> Result<(), Error> {
    let path = lists.join(name);
    let fresh = lists.join(format!(".{name}.atomos"));
    std::fs::write(&fresh, bytes)
        .and_then(|()| std::fs::rename(&fresh, &path))
        .map_err(|why| Error::Lists { path, why })
}

/// The name apt keeps a fetched file under in its lists: the address without
/// its scheme, every character apt quotes quoted as `%xx`, and the slashes
/// turned into underscores -- apt's own `URItoFileName`.
fn kept_as(url: &str) -> String {
    let address = url.split_once("://").map_or(url, |(_, rest)| rest);
    let mut name = String::with_capacity(address.len());
    for character in address.chars() {
        match character {
            '/' => name.push('_'),
            character
                if "\\|{}[]<>\"^~_=!@#$%&*".contains(character)
                    || !character.is_ascii_graphic() =>
            {
                let mut bytes = [0u8; 4];
                for byte in character.encode_utf8(&mut bytes).bytes() {
                    let _ = write!(name, "%{byte:02x}");
                }
            }
            character => name.push(character),
        }
    }
    name
}

/// One release file as a build verified it: what of it the archive's state
/// is the digest of, and so an input of the build (Q-328).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseFile {
    /// Its address in the archive:
    /// `http://deb.debian.org/debian/dists/trixie/InRelease`.
    pub url: String,
    /// Its own date, in seconds since the epoch: when it was signed.
    pub date: u64,
    /// Each index the module reads of it, as it names it.
    pub indexes: Vec<Named>,
    /// Where it was taken from, where that was not its address: the import
    /// of snapshot.debian.org a build from a record took it from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<String>,
}

/// One index, as a release file names it: its SHA-256 and size unpacked, or
/// neither where the file does not name it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Named {
    /// Its path below the release file: `main/binary-amd64/Packages`.
    pub path: String,
    /// Its SHA-256, in hex.
    pub sha256: Option<String>,
    /// Its size, in bytes.
    pub size: Option<u64>,
}

impl ReleaseFile {
    /// The lines of the state it says: each index's hash and size, or that
    /// it names none -- and its date, where it is the release's own suite's:
    /// the moment the build stamps (Q-277) is part of the state, so that a
    /// step kept from one state never stands for a step stamped with
    /// another.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        let url = &self.url;
        self.indexes
            .iter()
            .map(|index| match (&index.sha256, index.size) {
                (Some(hash), Some(size)) => format!("{url} {} {hash} {size}", index.path),
                _ => format!("{url} {} absent", index.path),
            })
            .chain(own(url).then(|| format!("{url} Date {}", self.date)))
            .collect()
    }
}

/// Whether the release file at `url` is the release's own suite's --
/// `dists/trixie` -- whose date is the moment (Q-277).
fn own(url: &str) -> bool {
    url.strip_suffix("/InRelease")
        .and_then(|dists| dists.rsplit_once("/dists/"))
        .is_some_and(|(_, suite)| suite == atomos_config::debian::RELEASE)
}

/// The state these release files say, in their order: the digest of their
/// lines, each with its length.
#[must_use]
pub fn state_of(releases: &[ReleaseFile]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for line in releases.iter().flat_map(ReleaseFile::lines) {
        hasher.update(&(line.len() as u64).to_le_bytes());
        hasher.update(line.as_bytes());
    }
    hasher.finish()
}

/// The moment of these release files: the date of the release's own suite's,
/// where one of them is it (Q-277).
#[must_use]
fn moment_of(releases: &[ReleaseFile]) -> Option<u64> {
    releases
        .iter()
        .filter(|release| own(&release.url))
        .map(|release| release.date)
        .max()
}

/// What each release file is verified as of: the moment it was taken at,
/// where it was taken from a fixed state of the archive, and now for every
/// other.
#[derive(Debug, Clone)]
struct Moments {
    now: SystemTime,
    taken: BTreeMap<String, SystemTime>,
}

impl Moments {
    /// Every release file as of now.
    fn now(now: SystemTime) -> Self {
        Self {
            now,
            taken: BTreeMap::new(),
        }
    }

    /// What the release file at `url` is verified as of.
    fn of(&self, url: &str) -> SystemTime {
        self.taken.get(url).copied().unwrap_or(self.now)
    }
}

/// What release files said: each as verified, the indexes they name, and the
/// files themselves as fetched -- each one verified before anything was read
/// of it.
#[derive(Debug, Default)]
struct Said {
    releases: Vec<ReleaseFile>,
    indexes: Vec<Index>,
    files: Vec<(String, Vec<u8>)>,
}

impl Said {
    fn add(&mut self, other: Self) {
        self.releases.extend(other.releases);
        self.indexes.extend(other.indexes);
        self.files.extend(other.files);
    }
}

/// The state every upstream is in, from the release files `fetch` gives: the
/// digest of what each says, in the order the modules run -- and what they
/// said -- or why one of them could not be read.
fn digest(
    upstreams: &[atomos_modulekit::upstream::Upstream],
    fetch: Fetch<'_>,
    at: &Moments,
) -> Result<([u8; 32], Said), Vec<Error>> {
    let mut refused = Vec::new();
    let mut said = Said::default();
    for upstream in upstreams {
        let heard = upstream
            .asking
            .as_ref()
            .map_err(|why| Error::Undescribed { why: why.clone() })
            .and_then(|archive| said_by(archive, fetch, at));
        match heard {
            Ok(one) => said.add(one),
            Err(error) => refused.push(error),
        }
    }
    if refused.is_empty() {
        Ok((state_of(&said.releases), said))
    } else {
        Err(refused)
    }
}

/// Ask every module what it installs from, and work out what that means for
/// this build.
///
/// `installs` is whether any step of the plan installs packages: when none
/// does, nothing is asked at all. Each archive's signed release files are
/// fetched with `fetch` and checked against the keys the base image trusts, as
/// of `now`; a state is made only from files that verified (§13). Answers as
/// well what could not be kept for a later build -- an answer the cache
/// refused to remember -- which costs that later build its fallback and is
/// said rather than swallowed (§6a).
#[must_use]
pub fn ask(
    registry: &Registry,
    base: &Rootfs,
    cache: &Cache,
    installs: bool,
    fetch: Fetch<'_>,
    now: SystemTime,
) -> Heard {
    let nothing = || Heard {
        asked: Asked::Nothing,
        unkept: None,
        indexes: Vec::new(),
        established: None,
    };
    if !installs {
        return nothing();
    }
    let upstreams = upstreams_of(registry, base);
    if upstreams.is_empty() {
        return nothing();
    }

    let source = source_of(&upstreams);
    let refused = match digest(&upstreams, fetch, &Moments::now(now)) {
        Ok((
            state,
            Said {
                releases,
                indexes,
                files,
            },
        )) => {
            // Kept for a later build that cannot ask; a cache that cannot keep it
            // costs that later build its fallback, not this one anything.
            let unkept = cache
                .remember(
                    &source,
                    &Remembered {
                        state,
                        releases: releases.clone(),
                        since: SystemTime::now(),
                        indexes: indexes.clone(),
                    },
                )
                .err()
                .map(|error| Unstored {
                    summary: format!("the answer of {source}, for a build that cannot ask"),
                    why: error.to_string(),
                });
            return Heard {
                asked: Asked::Answered {
                    source,
                    state,
                    releases,
                },
                unkept,
                indexes,
                established: Some(Established {
                    upstreams,
                    state,
                    at: Moments::now(now),
                    files,
                }),
            };
        }
        Err(refused) => refused,
    };

    let why = said(&refused);
    match cache.remembered(&source) {
        // With the indexes that answer named: what was read of them is in the
        // store, and says the same now as it did then.
        Some(Remembered {
            state,
            releases,
            since,
            indexes,
        }) => Heard {
            asked: Asked::Remembered {
                source,
                state,
                releases,
                since,
                why,
            },
            unkept: None,
            indexes,
            established: None,
        },
        None => Heard {
            asked: Asked::Unknown { source, why },
            unkept: None,
            indexes: Vec::new(),
            established: None,
        },
    }
}

/// The archive as an earlier build's record names it (Q-328): the release
/// files every module asks for, each taken from the import of
/// snapshot.debian.org it is in ([`Snapshot`]), verified with the keys the
/// base image trusts as of that import, and held to the state the record
/// names. Nothing is asked of the archive as it is now, and nothing is kept
/// for a later build that cannot ask: this is no answer of the archive's.
///
/// Answers what was heard, as [`ask`] does, and the imports, which the
/// indexes and the packages are taken from as well.
///
/// # Errors
///
/// Why the archive cannot be had as recorded, naming what differs: a release
/// file the record names that no module asks for, or one asked for that it
/// does not name; one that cannot be taken from a fixed state, or does not
/// verify; or one that says another state than the record's.
pub fn recall(
    registry: &Registry,
    base: &Rootfs,
    (state, recorded): (&[u8; 32], &[ReleaseFile]),
    fetch: Fetch<'_>,
) -> Result<(Heard, Snapshot), Error> {
    let upstreams = upstreams_of(registry, base);
    let asked: Vec<&str> = upstreams
        .iter()
        .filter_map(|upstream| upstream.asking.as_ref().ok())
        .flat_map(|archive| archive.releases.iter().map(|release| release.url.as_str()))
        .collect();
    if let Some(url) = asked
        .iter()
        .find(|url| !recorded.iter().any(|release| release.url == **url))
    {
        return Err(Error::Unrecorded {
            url: (*url).to_owned(),
        });
    }
    if let Some(release) = recorded
        .iter()
        .find(|release| !asked.contains(&release.url.as_str()))
    {
        return Err(Error::Unasked {
            url: release.url.clone(),
        });
    }
    let snapshot = Snapshot::locate(recorded, fetch)?;
    let taken = |url: &str| {
        snapshot
            .fetch(url, fetch)
            .map_err(|error| Unfetched::from(Box::new(error)))
    };
    let at = Moments {
        // A file of no import is verified as of the epoch's first second,
        // which nothing Debian signed is valid at.
        now: SystemTime::UNIX_EPOCH,
        taken: snapshot.moments(),
    };
    let (found, mut said) =
        digest(&upstreams, &taken, &at).map_err(|refused| Error::Refused { refused })?;
    if found != *state {
        return Err(
            differs(&said.releases, recorded, &snapshot).unwrap_or_else(|| Error::OtherState {
                found: crate::manifest::hex(&found),
                recorded: crate::manifest::hex(state),
            }),
        );
    }
    for release in &mut said.releases {
        release.snapshot = snapshot.release(&release.url);
    }
    Ok((
        Heard {
            asked: Asked::Recorded {
                source: source_of(&upstreams),
                state: found,
                releases: said.releases,
            },
            unkept: None,
            indexes: said.indexes,
            established: Some(Established {
                upstreams,
                state: found,
                at,
                files: said.files,
            }),
        },
        snapshot,
    ))
}

/// The first line a release file found says otherwise than the record's of
/// the same address, said with where it was found.
fn differs(found: &[ReleaseFile], recorded: &[ReleaseFile], snapshot: &Snapshot) -> Option<Error> {
    found.iter().find_map(|release| {
        let wanted = recorded.iter().find(|wanted| wanted.url == release.url)?;
        let (said, named) = release
            .lines()
            .into_iter()
            .zip(wanted.lines())
            .find(|(said, named)| said != named)?;
        Some(Error::Differs {
            url: release.url.clone(),
            at: snapshot.release(&release.url).unwrap_or_default(),
            said,
            named,
        })
    })
}

/// Every module's outside, in the order the modules run in, so that the same
/// registry gives the same digest. A registry that cannot be ordered has
/// already refused to plan.
fn upstreams_of(registry: &Registry, base: &Rootfs) -> Vec<atomos_modulekit::upstream::Upstream> {
    registry
        .ordered()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|module| module.upstream(base))
        .collect()
}

/// What is asked, in words: each outside's, between semicolons.
fn source_of(upstreams: &[atomos_modulekit::upstream::Upstream]) -> String {
    upstreams
        .iter()
        .map(|upstream| upstream.source.as_str())
        .collect::<Vec<_>>()
        .join("; ")
}

/// The largest release file fetched: Debian's are a few hundred kilobytes.
pub const LARGEST_RELEASE: u64 = 16 << 20;

/// What the archive's release files say: each one's address and, for each
/// index that counts, its hash and size as the verified file names them --
/// or that it names none. And those indexes, to read later, and the files,
/// to keep where apt reads them.
fn said_by(archive: &Archive, fetch: Fetch<'_>, at: &Moments) -> Result<Said, Error> {
    let mut keyring = Keyring::default();
    keyring
        .read(&archive.keyring)
        .map_err(|why| Error::Keyring { why })?;
    // One after another, over one kept connection: measured, three at once
    // stalled one of them for five seconds in the name lookup, where in turn
    // they take a tenth of a second together.
    let mut said = Said::default();
    for release in &archive.releases {
        said.add(one(release, &keyring, fetch, at.of(&release.url))?);
    }
    Ok(said)
}

/// One release file: fetched, verified, held to its own dates, and read.
fn one(
    release: &Release,
    keyring: &Keyring,
    fetch: Fetch<'_>,
    now: SystemTime,
) -> Result<Said, Error> {
    let url = &release.url;
    let bytes = fetch(url)?;
    if bytes.len() as u64 > LARGEST_RELEASE {
        return Err(Error::TooLarge {
            url: url.clone(),
            size: bytes.len(),
        });
    }
    let verified = verify(keyring, &bytes, now).map_err(|why| Error::Unverified {
        url: url.clone(),
        why,
    })?;
    let field = |name: &str| {
        verified
            .text
            .lines()
            .take_while(|line| !line.is_empty())
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
            .map(str::trim)
    };

    // A file the archive said would be good until a moment that has passed is
    // one a mirror kept serving after it should have stopped -- how an update
    // is kept from a machine without a signature being touched (§13).
    let skew = std::time::Duration::from_secs(u64::from(crate::openpgp::SKEW));
    let date = field("Date")
        .and_then(crate::moment::of_release)
        .ok_or_else(|| Error::Undated { url: url.clone() })?;
    let seconds = date
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    if date > now + skew {
        return Err(Error::NotYet {
            url: url.clone(),
            date,
        });
    }
    if let Some(until) = field("Valid-Until") {
        let until = crate::moment::of_release(until)
            .ok_or_else(|| Error::UnreadableUntil { url: url.clone() })?;
        if until <= now {
            return Err(Error::Expired {
                url: url.clone(),
                until,
            });
        }
    }

    // The SHA256 section: an indented line each, hash, size, path.
    let hashes: Vec<(&str, u64, &str)> = verified
        .text
        .lines()
        .skip_while(|line| *line != "SHA256:")
        .skip(1)
        .take_while(|line| line.starts_with(' '))
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let (hash, size) = (fields.next()?, fields.next()?.parse::<u64>().ok()?);
            Some((hash, size, fields.next()?))
        })
        .collect();
    let named = |path: &str| hashes.iter().find(|(_, _, named)| *named == path);
    let verified = ReleaseFile {
        url: url.clone(),
        date: seconds,
        indexes: release
            .indexes
            .iter()
            .map(|index| Named {
                path: index.clone(),
                sha256: named(index).map(|(hash, _, _)| (*hash).to_owned()),
                size: named(index).map(|(_, size, _)| *size),
            })
            .collect(),
        snapshot: None,
    };
    // Each index in its xz form as well, which is the one fetched: the only
    // form every suite offers.
    let dists = url.strip_suffix("/InRelease").unwrap_or(url);
    let archive = dists
        .rsplit_once("/dists/")
        .map_or(dists, |(archive, _)| archive);
    let indexes = release
        .indexes
        .iter()
        .filter_map(|index| {
            let (sha256, size, _) = named(index)?;
            let (xz_sha256, xz_size, _) = named(&format!("{index}.xz"))?;
            Some(Index {
                archive: archive.to_owned(),
                dists: dists.to_owned(),
                path: index.clone(),
                sha256: (*sha256).to_owned(),
                size: *size,
                xz_sha256: (*xz_sha256).to_owned(),
                xz_size: *xz_size,
            })
        })
        .collect();
    Ok(Said {
        releases: vec![verified],
        indexes,
        files: vec![(url.clone(), bytes)],
    })
}

#[cfg(test)]
mod tests {
    use super::kept_as;

    #[test]
    fn a_release_file_is_kept_under_the_name_apt_gives_it() {
        // apt's URItoFileName: no scheme, `_` and the other characters it
        // quotes as `%xx`, slashes as underscores.
        assert_eq!(
            kept_as("http://deb.debian.org/debian/dists/trixie/InRelease"),
            "deb.debian.org_debian_dists_trixie_InRelease"
        );
        assert_eq!(
            kept_as("http://deb.debian.org/debian-security/dists/trixie-security/InRelease"),
            "deb.debian.org_debian-security_dists_trixie-security_InRelease"
        );
        assert_eq!(
            kept_as("http://mirror.example/a_b/~c/InRelease"),
            "mirror.example_a%5fb_%7ec_InRelease"
        );
    }
}
