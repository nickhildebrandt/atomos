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
//!   and the extractor chooses it and dpkg installs it.
//! - **Not answered, but answered before.** The build uses the last checked
//!   answer and **says so, loudly** (Q-082): the packages in this image are as of
//!   that answer, and a person has to know that.
//! - **Never answered.** Those steps neither come from the cache nor go into
//!   it, and none of them can run: dpkg reaches no network (§15.5), and there
//!   is no verified index to choose its packages from.
//!
//! Asked only when a step installs packages: a build that installs nothing
//! makes no request at all.
//!
//! A build from an earlier build's record asks none of this of the archive as
//! it is now ([`recall`], Q-328): it takes the release files the record names
//! from snapshot.debian.org as they were, and holds them to the recorded state.

use std::collections::BTreeMap;
use std::time::SystemTime;

use atomos_config::warnings::{self, Warning};
use atomos_cryptography::digest::Sha256;
use atomos_modulekit::registry::Registry;
use atomos_modulekit::upstream::{Archive, Release};
use serde::{Deserialize, Serialize};

use crate::index::Index;
use crate::openpgp::{Keyring, verify};
use crate::snapshot::{Patience, Snapshot};
use crate::store::{Cache, Remembered, Unstored};

/// How a build fetches a file by its address: the invocation's fetch
/// scheduler for a real one ([`atomos_oci::fetch::Fetcher::bytes`]), a
/// fixture for a test. Answers the bytes, or why there are none -- from
/// several threads at once, since files that do not depend on each other
/// are asked at once (§13).
pub type Fetch<'a> = &'a (dyn Fn(&str) -> Result<Vec<u8>, Unfetched> + Sync);

/// How a build takes a file of Debian's archives by its path below their
/// root (decision 0155): from the build machine's mirror and Debian's
/// network ([`crate::mirror::Mirrors::fetched`]), or from the imports of
/// snapshot.debian.org a state is in. The same answer as [`Fetch`]'s.
pub type Files<'a> = &'a (dyn Fn(&str) -> Result<Vec<u8>, Unfetched> + Sync);

/// What the bytes of a file of Debian's archives must be for a place's
/// answer to be taken: an index's, the size and SHA-256 its verified release
/// file names.
pub type Check<'a> = &'a dyn Fn(&[u8]) -> bool;

/// How a build takes a file of Debian's archives whose bytes are known
/// before it is fetched -- an index -- by its path below their root: from
/// the first place whose answer the [`Check`] holds, the next asked where
/// one's does not ([`crate::recorded::Origin::checked`]). The same answer
/// as [`Files`]'s.
pub type Checked<'a> = &'a (dyn Fn(&str, Check<'_>) -> Result<Vec<u8>, Unfetched> + Sync);

/// Why a file the archive publishes could not be had.
#[derive(Debug, thiserror::Error)]
pub enum Unfetched {
    /// The archive, or snapshot.debian.org, did not serve it.
    #[error(transparent)]
    Archive(#[from] atomos_oci::fetch::Error),
    /// It cannot be had as the record names it.
    #[error(transparent)]
    Snapshot(#[from] Box<crate::snapshot::Error>),
    /// The programs want a package the record does not name.
    #[error(
        "not as recorded: the programs want {path}, which the record does not name among its \
         packages"
    )]
    Unrecorded {
        /// The package's path below the root of Debian's archives.
        path: String,
    },
}

/// Why the archive could not be asked, or the state a record names not had.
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
    /// The keys a module carries to check its archive with do not read.
    #[error("the keys the archive is checked against could not be read: {why}")]
    Keyring {
        /// What reading them said.
        why: crate::openpgp::Error,
    },
    /// A release file larger than one is.
    #[error("{path} is {size} bytes, past what a release file is")]
    TooLarge {
        /// Its path below the root of Debian's archives.
        path: String,
        /// Its size.
        size: usize,
    },
    /// A release file that does not verify.
    #[error("{path}: {why}")]
    Unverified {
        /// Its path below the root of Debian's archives.
        path: String,
        /// What verifying it said.
        why: crate::openpgp::Error,
    },
    /// A release file without a date that reads.
    #[error("{path} has no date that reads as one")]
    Undated {
        /// Its path below the root of Debian's archives.
        path: String,
    },
    /// A release file dated after the moment it is verified as of.
    #[error("{path} is dated {}, which has not come yet", crate::moment::readable(*date))]
    NotYet {
        /// Its path below the root of Debian's archives.
        path: String,
        /// Its date.
        date: SystemTime,
    },
    /// A release file whose `Valid-Until` does not read.
    #[error("{path} says it is good until a date that does not read")]
    UnreadableUntil {
        /// Its path below the root of Debian's archives.
        path: String,
    },
    /// A release file older than the one this build machine verified of it
    /// before: a mirror behind the archive, or one rolling it back (decision
    /// 0155) -- never taken over the newer one.
    #[error(
        "{path} is dated {}, older than the one this build machine verified before, dated {}: a \
         mirror behind the archive, or one rolling it back",
        crate::moment::readable(*date),
        crate::moment::readable(*verified)
    )]
    Older {
        /// Its path below the root of Debian's archives.
        path: String,
        /// Its date.
        date: SystemTime,
        /// The date of the one verified before.
        verified: SystemTime,
    },
    /// A release file of another suite than its path names: one of
    /// Debian's other suites, signed by the same keys, served in its place
    /// -- what a mirror or anyone on its path can do without touching a
    /// signature, and what apt refuses as well (decision 0155).
    #[error(
        "{path} is the release file of {said}, not of {suite}: another suite's, served in its \
         place"
    )]
    OtherSuite {
        /// Its path below the root of Debian's archives.
        path: String,
        /// The suite its path names.
        suite: String,
        /// The suite it says it is of: its `Codename`, else its `Suite`.
        said: String,
    },
    /// A release file served past its `Valid-Until`.
    #[error(
        "{path} was good until {} and is served still: a mirror that stopped following the \
         archive",
        crate::moment::readable(*until)
    )]
    Expired {
        /// Its path below the root of Debian's archives.
        path: String,
        /// When it stopped being good.
        until: SystemTime,
    },
    /// An index could not be had.
    #[error(transparent)]
    Index(#[from] crate::index::Error),
    /// The build asks for a release file the record does not name.
    #[error(
        "this build asks for {path}, which the record does not name: the modules are not those \
         it was built with"
    )]
    Unrecorded {
        /// The release file's path below the root of Debian's archives.
        path: String,
    },
    /// The record names a release file the build does not ask for.
    #[error(
        "the record names {path}, which this build does not ask for: the modules are not those \
         it was built with"
    )]
    Unasked {
        /// The release file's path below the root of Debian's archives.
        path: String,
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
        "{path}, as snapshot.debian.org keeps it at {at}, says `{said}` where the record says \
         `{named}`: that is not the state it names"
    )]
    Differs {
        /// Its path below the root of Debian's archives.
        path: String,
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
/// answer: each whole, its causes with it -- a list has no one cause to
/// hand on as its source.
fn said(refused: &[Error]) -> String {
    refused
        .iter()
        .map(|refusal| atomos_journal::said(refusal))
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
    /// The release files, by path, whose answer came and was refused -- of
    /// another suite, not signed, expired, older than this build machine
    /// verified before: the answering mirror's doing, where a file that
    /// could not be fetched may be the line's. None where the archive
    /// answered.
    pub refused: Vec<String>,
}

/// Why the archive gave no answer this build can take: each release file's
/// refusal, and the paths of those whose answer came and was refused
/// ([`Heard::refused`]).
#[derive(Debug, Default)]
struct Unanswered {
    errors: Vec<Error>,
    refused: Vec<String>,
}

impl Unanswered {
    /// `error`, the refusal of the release file at `path`.
    fn add(&mut self, path: &str, error: Error) {
        if !matches!(error, Error::Unfetched(_)) {
            self.refused.push(path.to_owned());
        }
        self.errors.push(error);
    }
}

/// One release file as a build verified it: what of it the archive's state
/// is the digest of, and so an input of the build (Q-328).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseFile {
    /// Its path below the root of Debian's archives, never an address
    /// (decision 0155): `debian/dists/trixie/InRelease`.
    pub path: String,
    /// Its own date, in seconds since the epoch: when it was signed.
    pub date: u64,
    /// Each index the module reads of it, as it names it.
    pub indexes: Vec<Named>,
    /// Where it was taken from, where that was not its archive: the import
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
        let path = &self.path;
        self.indexes
            .iter()
            .map(|index| match (&index.sha256, index.size) {
                (Some(hash), Some(size)) => format!("{path} {} {hash} {size}", index.path),
                _ => format!("{path} {} absent", index.path),
            })
            .chain(own(path).then(|| format!("{path} Date {}", self.date)))
            .collect()
    }
}

/// Whether the release file at `path` is the release's own suite's --
/// `dists/trixie` -- whose date is the moment (Q-277).
fn own(path: &str) -> bool {
    path.strip_suffix("/InRelease")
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
        .filter(|release| own(&release.path))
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
    /// The date of each release file, by its path, that it is to be no
    /// older than ([`Floor`]).
    floor: Floor,
}

/// The date of each release file, by its path, that a release file asked
/// of the archive as it is now is to be no older than: the one this build
/// machine verified before -- a newer file never given up for an older one
/// a mirror serves, which TUF names a rollback.
pub(crate) type Floor = BTreeMap<String, u64>;

impl Moments {
    /// Every release file as of now, no older than `floor` says.
    fn now(now: SystemTime, floor: Floor) -> Self {
        Self {
            now,
            taken: BTreeMap::new(),
            floor,
        }
    }

    /// What the release file at `path` is verified as of.
    fn of(&self, path: &str) -> SystemTime {
        self.taken.get(path).copied().unwrap_or(self.now)
    }
}

/// What release files said: each as verified, and the indexes they name --
/// each file verified before anything was read of it.
#[derive(Debug, Default)]
pub(crate) struct Said {
    /// Each release file, as verified.
    pub(crate) releases: Vec<ReleaseFile>,
    /// The indexes they name.
    pub(crate) indexes: Vec<Index>,
}

impl Said {
    fn add(&mut self, other: Self) {
        self.releases.extend(other.releases);
        self.indexes.extend(other.indexes);
    }
}

/// The state every upstream is in, from the release files `files` gives: the
/// digest of what each says, in the order the modules run -- and what they
/// said -- or why one of them could not be read.
fn digest(
    upstreams: &[atomos_modulekit::upstream::Upstream],
    files: Files<'_>,
    at: &Moments,
) -> Result<([u8; 32], Said), Unanswered> {
    let mut unanswered = Unanswered::default();
    let mut said = Said::default();
    for upstream in upstreams {
        match &upstream.asking {
            Ok(archive) => said_by(archive, files, at, &mut unanswered)
                .into_iter()
                .for_each(|one| said.add(one)),
            Err(why) => unanswered
                .errors
                .push(Error::Undescribed { why: why.clone() }),
        }
    }
    if unanswered.errors.is_empty() {
        Ok((state_of(&said.releases), said))
    } else {
        Err(unanswered)
    }
}

/// Ask every module what it installs from, and work out what that means for
/// this build.
///
/// `installs` is whether any step of the plan installs packages: when none
/// does, nothing is asked at all. Each archive's signed release files are
/// taken by their paths from `files` and checked against the keys its
/// module carries, as of `now`; a state is made only from files that
/// verified (§13). Answers as
/// well what could not be kept for a later build -- an answer the cache
/// refused to remember -- which costs that later build its fallback and is
/// said rather than swallowed (§6a).
#[must_use]
pub fn ask(
    registry: &Registry,
    cache: &Cache,
    installs: bool,
    files: Files<'_>,
    now: SystemTime,
) -> Heard {
    let nothing = || Heard {
        asked: Asked::Nothing,
        unkept: None,
        indexes: Vec::new(),
        refused: Vec::new(),
    };
    if !installs {
        return nothing();
    }
    let upstreams = upstreams_of(registry);
    if upstreams.is_empty() {
        return nothing();
    }

    let source = source_of(&upstreams);
    let at = Moments::now(now, floor(registry, cache));
    let unanswered = match digest(&upstreams, files, &at) {
        Ok((state, Said { releases, indexes })) => {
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
                refused: Vec::new(),
            };
        }
        Err(unanswered) => unanswered,
    };

    let why = said(&unanswered.errors);
    let refused = unanswered.refused;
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
            refused,
        },
        None => Heard {
            asked: Asked::Unknown { source, why },
            unkept: None,
            indexes: Vec::new(),
            refused,
        },
    }
}

/// The archive as an earlier build's record names it (Q-328): the release
/// files every module asks for, each taken from the import of
/// snapshot.debian.org it is in ([`Snapshot`]), verified with the keys the
/// module carries as of that import, and held to the state the record
/// names. Nothing is asked of the archive as it is now, and nothing is kept
/// for a later build that cannot ask: this is no answer of the archive's.
///
/// Answers what was heard, as [`ask`] does, and the imports, which the
/// indexes and the packages are taken from as well. An import not yet made
/// or not yet served is waited for as `patience` waits.
///
/// # Errors
///
/// Why the archive cannot be had as recorded, naming what differs: a release
/// file the record names that no module asks for, or one asked for that it
/// does not name; one that cannot be taken from a fixed state, or does not
/// verify; or one that says another state than the record's.
pub fn recall(
    registry: &Registry,
    (state, recorded): (&[u8; 32], &[ReleaseFile]),
    fetch: Fetch<'_>,
    patience: &Patience,
) -> Result<(Heard, Snapshot), Error> {
    let upstreams = upstreams_of(registry);
    let asked: Vec<&str> = upstreams
        .iter()
        .filter_map(|upstream| upstream.asking.as_ref().ok())
        .flat_map(|archive| archive.releases.iter().map(|release| release.path.as_str()))
        .collect();
    if let Some(path) = asked
        .iter()
        .find(|path| !recorded.iter().any(|release| release.path == **path))
    {
        return Err(Error::Unrecorded {
            path: (*path).to_owned(),
        });
    }
    if let Some(release) = recorded
        .iter()
        .find(|release| !asked.contains(&release.path.as_str()))
    {
        return Err(Error::Unasked {
            path: release.path.clone(),
        });
    }
    let snapshot = Snapshot::locate(recorded, fetch, patience)?;
    let taken = |path: &str| {
        snapshot
            .fetch(path, fetch)
            .map_err(|error| Unfetched::from(Box::new(error)))
    };
    let at = Moments {
        // A file of no import is verified as of the epoch's first second,
        // which nothing Debian signed is valid at.
        now: SystemTime::UNIX_EPOCH,
        taken: snapshot.moments(),
        // An earlier state is what a record names.
        floor: Floor::new(),
    };
    let (found, mut said) =
        digest(&upstreams, &taken, &at).map_err(|unanswered| Error::Refused {
            refused: unanswered.errors,
        })?;
    if found != *state {
        return Err(
            differs(&said.releases, recorded, &snapshot).unwrap_or_else(|| Error::OtherState {
                found: hex::encode(found),
                recorded: hex::encode(state),
            }),
        );
    }
    for release in &mut said.releases {
        release.snapshot = snapshot.release(&release.path);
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
            refused: Vec::new(),
        },
        snapshot,
    ))
}

/// The first line a release file found says otherwise than the record's of
/// the same path, said with where it was found.
fn differs(found: &[ReleaseFile], recorded: &[ReleaseFile], snapshot: &Snapshot) -> Option<Error> {
    found.iter().find_map(|release| {
        let wanted = recorded.iter().find(|wanted| wanted.path == release.path)?;
        let (said, named) = release
            .lines()
            .into_iter()
            .zip(wanted.lines())
            .find(|(said, named)| said != named)?;
        Some(Error::Differs {
            path: release.path.clone(),
            at: snapshot.release(&release.path).unwrap_or_default(),
            said,
            named,
        })
    })
}

/// Every module's outside, in the order the modules run in, so that the same
/// registry gives the same digest.
fn upstreams_of(registry: &Registry) -> Vec<atomos_modulekit::upstream::Upstream> {
    registry
        .ordered()
        .filter_map(atomos_modulekit::module::Module::upstream)
        .collect()
}

/// The date of each release file the answer `cache` remembers for the
/// modules of `registry` names, as it was verified then: what an answer of
/// the archive as it is now is to be no older than ([`held_to`]); none where
/// it remembers none.
pub(crate) fn floor(registry: &Registry, cache: &Cache) -> Floor {
    cache
        .verified(&source_of(&upstreams_of(registry)))
        .map_or_else(Floor::new, |remembered| {
            remembered
                .releases
                .into_iter()
                .map(|release| (release.path, release.date))
                .collect()
        })
}

/// `said`, one release file verified, where it is no older than `floor`
/// names the one of its path.
///
/// # Errors
///
/// [`Error::Older`], for one older.
pub(crate) fn held_to(said: Said, floor: &Floor) -> Result<Said, Error> {
    for release in &said.releases {
        if let Some(&verified) = floor.get(&release.path)
            && release.date < verified
        {
            let moment = |seconds| SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(seconds);
            return Err(Error::Older {
                path: release.path.clone(),
                date: moment(release.date),
                verified: moment(verified),
            });
        }
    }
    Ok(said)
}

/// What is asked, in words: each outside's, between semicolons.
fn source_of(upstreams: &[atomos_modulekit::upstream::Upstream]) -> String {
    upstreams
        .iter()
        .map(|upstream| upstream.source.as_str())
        .collect::<Vec<_>>()
        .join("; ")
}

/// Whether the release file at `path`, which says it is of the suite
/// `codename` by its code name and `suite` by its suite's name, is of the
/// suite its path names. Debian's keys sign every suite: sid's file
/// verifies at trixie's path as well as trixie's does. Held, as apt holds
/// it, by either name.
///
/// # Errors
///
/// [`Error::OtherSuite`], for one of another suite.
fn of_its_suite(path: &str, codename: Option<&str>, suite: Option<&str>) -> Result<(), Error> {
    let named = suite_of(path);
    if codename == Some(named) || suite == Some(named) {
        return Ok(());
    }
    Err(Error::OtherSuite {
        path: path.to_owned(),
        suite: named.to_owned(),
        said: codename.or(suite).unwrap_or("no suite").to_owned(),
    })
}

/// The suite the release file at `path` is of, as its path names it:
/// `trixie-updates` of `debian/dists/trixie-updates/InRelease`; none -- the
/// empty name, which no file says -- for a path that names none.
fn suite_of(path: &str) -> &str {
    path.strip_suffix("/InRelease")
        .and_then(|dists| dists.rsplit_once("/dists/"))
        .map_or("", |(_, suite)| suite)
}

/// The largest release file fetched: Debian's are a few hundred kilobytes.
pub const LARGEST_RELEASE: u64 = 16 << 20;

/// What the archive's release files say: each one's path and, for each
/// index that counts, its hash and size as the verified file names them --
/// or that it names none. And those indexes, to read later. None where any
/// gave no answer, each such refusal added to `unanswered`.
fn said_by(
    archive: &Archive,
    files: Files<'_>,
    at: &Moments,
    unanswered: &mut Unanswered,
) -> Option<Said> {
    let mut keyring = Keyring::default();
    if let Err(why) = keyring.read(&archive.keyring) {
        unanswered.errors.push(Error::Keyring { why });
        return None;
    }
    // At once, each on a thread of its own: they do not depend on each
    // other, and in turn they cost a round trip each (the performance
    // research of 2026-12-17, §9 rank 4). The three at once that once
    // stalled for five seconds in the name lookup asked the resolver three
    // times; the fetcher's resolver asks it once for each host.
    let said: Vec<Result<Said, Error>> = std::thread::scope(|scope| {
        let asked: Vec<_> = archive
            .releases
            .iter()
            .map(|release| {
                let keyring = &keyring;
                scope.spawn(move || {
                    one(release, keyring, files, at.of(&release.path))
                        .and_then(|said| held_to(said, &at.floor))
                })
            })
            .collect();
        asked
            .into_iter()
            .map(|asked| {
                asked
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
            .collect()
    });
    let mut all = Said::default();
    let before = unanswered.errors.len();
    for (release, one) in archive.releases.iter().zip(said) {
        match one {
            Ok(one) => all.add(one),
            Err(error) => unanswered.add(&release.path, error),
        }
    }
    (unanswered.errors.len() == before).then_some(all)
}

/// One release file: fetched, then [`verified`].
fn one(
    release: &Release,
    keyring: &Keyring,
    files: Files<'_>,
    now: SystemTime,
) -> Result<Said, Error> {
    verified(release, keyring, &files(&release.path)?, now)
}

/// One release file's `bytes`, as wherever they came from served them:
/// verified against `keyring` as of `now`, held to their own dates, and
/// read -- the file as a build takes it, and its indexes.
///
/// # Errors
///
/// A file larger than a release file is, one that does not verify, one
/// without a date that reads, one dated after `now`, one past its
/// `Valid-Until`, and one of another suite than its path names.
pub(crate) fn verified(
    release: &Release,
    keyring: &Keyring,
    bytes: &[u8],
    now: SystemTime,
) -> Result<Said, Error> {
    let path = &release.path;
    if bytes.len() as u64 > LARGEST_RELEASE {
        return Err(Error::TooLarge {
            path: path.clone(),
            size: bytes.len(),
        });
    }
    let verified = verify(keyring, bytes, now).map_err(|why| Error::Unverified {
        path: path.clone(),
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
        .ok_or_else(|| Error::Undated { path: path.clone() })?;
    let seconds = date
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    if date > now + skew {
        return Err(Error::NotYet {
            path: path.clone(),
            date,
        });
    }
    if let Some(until) = field("Valid-Until") {
        let until = crate::moment::of_release(until)
            .ok_or_else(|| Error::UnreadableUntil { path: path.clone() })?;
        if until <= now {
            return Err(Error::Expired {
                path: path.clone(),
                until,
            });
        }
    }

    of_its_suite(path, field("Codename"), field("Suite"))?;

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
    let named = |index: &str| hashes.iter().find(|(_, _, named)| *named == index);
    let verified = ReleaseFile {
        path: path.clone(),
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
    let dists = path.strip_suffix("/InRelease").unwrap_or(path);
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
    })
}
