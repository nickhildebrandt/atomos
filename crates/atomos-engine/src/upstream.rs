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
//!
//! Every release file is named by its path below the root of Debian's
//! archives, and asked of the places the build machine's mirrors give it
//! ([`crate::mirror`]): an answer is taken only signed by the keys the
//! module carries, of the suite its path names, inside its own dates, and
//! no older than the newest this machine verified of it or the lock list
//! or record names -- a mirror that froze or withholds is passed over for Debian's
//! network, and named ([`Heard::passed_over`]).

use std::collections::BTreeMap;
use std::time::SystemTime;

use atomos_config::warnings::{self, Warning};
use atomos_cryptography::digest::Framed;
use atomos_modulekit::registry::Registry;
use atomos_modulekit::upstream::{Archive, Release};
use serde::{Deserialize, Serialize};

use crate::index::Index;
use crate::mirror::{Mirrors, PassedOver};
use crate::openpgp::{Keyring, verify};
use crate::snapshot::{Patience, Snapshot};
use crate::store::{Cache, Remembered, Unstored};

/// How a build fetches a file the archive publishes: the invocation's fetch
/// scheduler for a real one ([`atomos_oci::fetch::Fetcher::bytes`]), a
/// fixture for a test. Answers the bytes, or why there are none -- from
/// several threads at once, since files that do not depend on each other
/// are asked at once (§13).
pub type Fetch<'a> = &'a (dyn Fn(&str) -> Result<Vec<u8>, Unfetched> + Sync);

atomos_error::error! {
    /// Why a file the archive publishes could not be had.
    #[derive(Debug)]
    pub enum Unfetched {
        /// The archive, or snapshot.debian.org, did not serve it.
        #[error(transparent)]
        Archive(#[from] atomos_oci::fetch::Error),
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
            "not as recorded: the programs want {path}, which the record does not name among its \
             packages"
        )]
        Unrecorded {
            /// The package's path below the archives' root.
            path: String,
        },
    }
}

atomos_error::error! {
    /// Why the archive could not be asked, or the state a record names not had.
    #[derive(Debug)]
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
            /// Its path below the archives' root.
            path: String,
            /// Its size.
            size: usize,
        },
        /// A release file that does not verify.
        #[error("{path}: {why}")]
        Unverified {
            /// Its path below the archives' root.
            path: String,
            /// What verifying it said.
            why: crate::openpgp::Error,
        },
        /// A release file that does not read as one, its signature good.
        #[error("{path} does not read as a release file")]
        Unread {
            /// Its path below the archives' root.
            path: String,
            /// Why it does not.
            #[source]
            why: atomos_debian::release::Error,
        },
        /// A release file of another suite than its path names: Debian's keys
        /// sign every suite, and one served in another's place would pass
        /// every other check (apt refuses it the same way).
        #[error(
            "{path} says it is of the suite `{said}`, not `{suite}`: another suite's release file \
             served in its place"
        )]
        OtherSuite {
            /// Its path below the archives' root.
            path: String,
            /// The suite its path names.
            suite: String,
            /// What its `Suite` and `Codename` say, between slashes.
            said: String,
        },
        /// A release file without a date that reads.
        #[error("{path} has no date that reads as one")]
        Undated {
            /// Its path below the archives' root.
            path: String,
        },
        /// A release file dated after the moment it is verified as of.
        #[error("{path} is dated {}, which has not come yet", crate::moment::readable(*date))]
        NotYet {
            /// Its path below the archives' root.
            path: String,
            /// Its date.
            date: SystemTime,
        },
        /// A release file whose `Valid-Until` does not read.
        #[error("{path} says it is good until a date that does not read")]
        UnreadableUntil {
            /// Its path below the archives' root.
            path: String,
        },
        /// A release file served past its `Valid-Until`.
        #[error(
            "{path} was good until {} and is served still: a mirror that stopped following the \
             archive",
            crate::moment::readable(*until)
        )]
        Expired {
            /// Its path below the archives' root.
            path: String,
            /// When it stopped being good.
            until: SystemTime,
        },
        /// A release file older than one of its path this build machine
        /// verified before, or the lock list or record names: a mirror that
        /// froze or withholds what Debian published since, or a rollback.
        #[error(
            "{path} is dated {}, older than the {} {held}: a mirror that froze or withholds what \
             Debian published since",
            crate::moment::readable(seconds(*date)),
            crate::moment::readable(seconds(*floor))
        )]
        Older {
            /// Its path below the archives' root.
            path: String,
            /// Its date, in seconds since the epoch.
            date: u64,
            /// The date it is held to, the same way.
            floor: u64,
            /// What holds it there, in words.
            held: &'static str,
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
            /// The release file's path below the archives' root.
            path: String,
        },
        /// The record names a release file the build does not ask for.
        #[error(
            "the record names {path}, which this build does not ask for: the modules are not those \
             it was built with"
        )]
        Unasked {
            /// The release file's path below the archives' root.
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
            /// Its path below the archives' root.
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
}

/// The moment `seconds` after the epoch names.
fn seconds(seconds: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(seconds)
}

/// Each of `refused`, between semicolons, as a build says why it got no
/// answer: each whole, its causes with it -- a list has no one cause to
/// hand on as its source.
fn said(refused: &[Error]) -> String {
    refused
        .iter()
        .map(|refusal| atomos_error::said(refusal))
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
    /// The cache `cache` as the steps of a build that heard this take it:
    /// from the first that installs packages, under the archive's state it
    /// heard (Q-079) -- for a build of a lock list, the lock list's, however
    /// the archive moved on since, so that Debian's publishing leaves every
    /// step of it in the cache (the prober's, M15.89). As it is for a build
    /// that asked nothing.
    #[must_use]
    pub fn keying(&self, cache: &Cache) -> Cache {
        match self {
            Self::Nothing => cache.clone(),
            _ => cache.beyond(self.state()),
        }
    }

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

    /// The moment of the inputs this state locks, in seconds since the
    /// epoch: the newest date among its release files -- the release's own
    /// suite's, its updates' and its security suite's -- as the lock list
    /// keeps them. What a build's version is (Q-325, amended 2026-12-23): a
    /// function of the lock, the same for every build of the same lock, and
    /// later for a lock that moved to a later state. None where nothing is
    /// known.
    #[must_use]
    pub fn newest(&self) -> Option<u64> {
        match self {
            Self::Answered { releases, .. }
            | Self::Remembered { releases, .. }
            | Self::Recorded { releases, .. } => releases.iter().map(|release| release.date).max(),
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
    /// Each place whose answer for a release file was not taken, with why:
    /// a mirror that served nothing, another suite's file, or one older
    /// than this machine or the lock list hold it to -- passed over for
    /// Debian's network, and said.
    pub passed_over: Vec<PassedOver>,
}

/// One release file as a build verified it: what of it the archive's state
/// is the digest of, and so an input of the build (Q-328).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseFile {
    /// Its path below the root of Debian's archives:
    /// `debian/dists/trixie/InRelease` -- whichever mirror served it.
    pub path: String,
    /// Its own date, in seconds since the epoch: when it was signed.
    pub date: u64,
    /// Each index the module reads of it, as it names it.
    pub indexes: Vec<Named>,
    /// Where it was taken from, where that was not the build machine's
    /// mirror of its archive: the import of snapshot.debian.org a build
    /// from a record took it from.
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
    /// another. Each names the file by its path: the state is the same
    /// whichever mirror served it.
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
    crate::mirror::suite_of(path) == Some(atomos_config::debian::RELEASE)
}

/// The state these release files say, in their order: the framed digest of
/// their lines, each a field.
#[must_use]
pub fn state_of(releases: &[ReleaseFile]) -> [u8; 32] {
    let mut state = Framed::new("atomos archive state");
    for line in releases.iter().flat_map(ReleaseFile::lines) {
        state.field(line.as_bytes());
    }
    state.finish()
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
}

impl Moments {
    /// Every release file as of now.
    fn now(now: SystemTime) -> Self {
        Self {
            now,
            taken: BTreeMap::new(),
        }
    }

    /// What the release file at `path` is verified as of.
    fn of(&self, path: &str) -> SystemTime {
        self.taken.get(path).copied().unwrap_or(self.now)
    }
}

/// The date below which a release file of a path is refused, and what
/// holds it there: the newest this build machine verified of it, and the
/// lock list's, whichever is newer. None for a fixed state, which is held
/// to the state it names instead.
#[derive(Debug, Clone, Default)]
struct Floor {
    dates: BTreeMap<String, (u64, &'static str)>,
}

impl Floor {
    /// Each of `releases`' dates, held by `held`, where it is above what
    /// is there.
    fn raised(mut self, releases: &[ReleaseFile], held: &'static str) -> Self {
        for release in releases {
            let date = self.dates.entry(release.path.clone()).or_insert((0, held));
            if release.date > date.0 {
                *date = (release.date, held);
            }
        }
        self
    }

    /// The date the release file at `path` is held to, and by what.
    fn of(&self, path: &str) -> (u64, &'static str) {
        self.dates.get(path).copied().unwrap_or((0, ""))
    }
}

/// How a release file is had: from the places of its path, each answer
/// taken only as `taken` takes it -- the places passed over said beside it.
type Get<'a> = &'a (
        dyn Fn(
    &str,
    &dyn Fn(&[u8]) -> Result<(), String>,
) -> Result<(Vec<u8>, Vec<PassedOver>), Unfetched>
            + Sync
    );

/// What release files said: each as verified, and the indexes they name --
/// each file verified before anything was read of it -- and the places
/// passed over on the way.
#[derive(Debug, Default)]
struct Said {
    releases: Vec<ReleaseFile>,
    indexes: Vec<Index>,
    passed_over: Vec<PassedOver>,
}

impl Said {
    fn add(&mut self, other: Self) {
        self.releases.extend(other.releases);
        self.indexes.extend(other.indexes);
        self.passed_over.extend(other.passed_over);
    }
}

/// Why one release file was not heard, and the places passed over on the
/// way: boxed, as it comes back through each release file's thread.
type Unheard = Box<(Error, Vec<PassedOver>)>;

/// The state the release files say and what they said -- or why they could
/// not be read, and the places passed over on the way.
type Digested = Result<([u8; 32], Said), (Vec<Error>, Vec<PassedOver>)>;

/// The state every upstream is in, from the release files `get` gives: the
/// digest of what each says, in the order the modules run -- and what they
/// said -- or why one of them could not be read.
fn digest(
    upstreams: &[atomos_modulekit::upstream::Upstream],
    get: Get<'_>,
    (at, floor): (&Moments, &Floor),
) -> Digested {
    let mut refused = Vec::new();
    let mut said = Said::default();
    for upstream in upstreams {
        let heard = upstream
            .asking
            .as_ref()
            .map_err(|why| Box::new((Error::Undescribed { why: why.clone() }, Vec::new())))
            .and_then(|archive| said_by(archive, get, (at, floor)));
        match heard {
            Ok(one) => said.add(one),
            Err(unheard) => {
                let (error, passed) = *unheard;
                refused.push(error);
                said.passed_over.extend(passed);
            }
        }
    }
    if refused.is_empty() {
        Ok((state_of(&said.releases), said))
    } else {
        Err((refused, said.passed_over))
    }
}

/// Ask every module what it installs from, and work out what that means for
/// this build.
///
/// `installs` is whether any step of the plan installs packages: when none
/// does, nothing is asked at all. Each archive's signed release files are
/// asked of the places `mirrors` give them, by `fetch`, and checked against
/// the keys its module carries, as of `now` -- each no older than the
/// newest of its path this machine verified, nor than `held_to`'s, the lock
/// list's (a place whose answer is older is passed over for the next); a
/// state is made only from files that verified (§13). Answers as well what
/// could not be kept for a later build -- an answer the cache refused to
/// remember -- which costs that later build its fallback and is said rather
/// than swallowed (§6a).
#[must_use]
pub fn ask(
    (registry, cache): (&Registry, &Cache),
    installs: bool,
    (mirrors, held_to): (&Mirrors, &[ReleaseFile]),
    fetch: Fetch<'_>,
    now: SystemTime,
) -> Heard {
    ask_held(
        (registry, cache),
        installs,
        (mirrors, held_to, "the lock list names"),
        fetch,
        now,
    )
}

/// As [`ask`], each release file held to be no older than `held_to`'s,
/// which `by` names: the lock list, or a record whose state a build is to
/// have again ([`crate::lock::in_state`]).
#[must_use]
pub fn ask_held(
    (registry, cache): (&Registry, &Cache),
    installs: bool,
    (mirrors, held_to, by): (&Mirrors, &[ReleaseFile], &'static str),
    fetch: Fetch<'_>,
    now: SystemTime,
) -> Heard {
    let nothing = || Heard {
        asked: Asked::Nothing,
        unkept: None,
        indexes: Vec::new(),
        passed_over: Vec::new(),
    };
    if !installs {
        return nothing();
    }
    let upstreams = upstreams_of(registry);
    if upstreams.is_empty() {
        return nothing();
    }

    let source = source_of(&upstreams);
    let remembered = cache.remembered(&source);
    let floor = Floor::default()
        .raised(
            remembered
                .as_ref()
                .map_or(&[][..], |remembered| &remembered.releases),
            "this build machine verified before",
        )
        .raised(held_to, by);
    let get = |path: &str, taken: &dyn Fn(&[u8]) -> Result<(), String>| {
        mirrors.fetched(path, fetch, taken)
    };
    let (refused, passed_over) = match digest(&upstreams, &get, (&Moments::now(now), &floor)) {
        Ok((
            state,
            Said {
                releases,
                indexes,
                passed_over,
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
                passed_over,
            };
        }
        Err(refused) => refused,
    };

    let why = said(&refused);
    match remembered {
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
            passed_over,
        },
        None => Heard {
            asked: Asked::Unknown { source, why },
            unkept: None,
            indexes: Vec::new(),
            passed_over,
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
    let taken = |path: &str, _: &dyn Fn(&[u8]) -> Result<(), String>| {
        snapshot
            .fetch(path, fetch)
            .map(|bytes| (bytes, Vec::new()))
            .map_err(|error| Unfetched::from(Box::new(error)))
    };
    let at = Moments {
        // A file of no import is verified as of the epoch's first second,
        // which nothing Debian signed is valid at.
        now: SystemTime::UNIX_EPOCH,
        taken: snapshot.moments(),
    };
    let (found, mut said) = digest(&upstreams, &taken, (&at, &Floor::default()))
        .map_err(|(refused, _)| Error::Refused { refused })?;
    if found != *state {
        return Err(
            differs(&said.releases, recorded, &snapshot).unwrap_or_else(|| Error::OtherState {
                found: atomos_hexadecimal::encode(found),
                recorded: atomos_hexadecimal::encode(state),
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
            passed_over: Vec::new(),
        },
        snapshot,
    ))
}

/// The release file a race of mirrors is run on ([`crate::mirror::race`])
/// -- of the archive raced, the one Debian signs most often that a module
/// asks for: the updates suite's, `trixie-updates`, which Debian signs again
/// at least every week and whenever an update comes, else the release's
/// own, `trixie`'s, which it signs again only at a point release, so that a
/// mirror that stopped following Debian shows it by the date it answers
/// with -- and what takes a candidate's answer of it, as [`ask`] would take
/// it as of `now`: signed by the keys the module carries, of its suite,
/// inside its dates, and no older than the newest of it this machine
/// verified. Each taken answer's date, which the race holds to Debian's
/// network's. None where no module asks for either.
#[must_use]
pub fn raced(
    registry: &Registry,
    cache: &Cache,
    now: SystemTime,
) -> Option<(String, crate::mirror::race::Accept)> {
    let raced = crate::mirror::RACED;
    let release_of = atomos_config::debian::RELEASE;
    let upstreams = upstreams_of(registry);
    let asked = |path: &str| {
        upstreams
            .iter()
            .filter_map(|upstream| upstream.asking.as_ref().ok())
            .find_map(|archive| {
                let release = archive
                    .releases
                    .iter()
                    .find(|release| release.path == path)?
                    .clone();
                let mut keyring = Keyring::default();
                keyring.read(&archive.keyring).ok()?;
                Some((release, keyring))
            })
    };
    let (release, keyring) = [
        format!("{raced}/dists/{release_of}-updates/InRelease"),
        format!("{raced}/dists/{release_of}/InRelease"),
    ]
    .iter()
    .find_map(|path| asked(path))?;
    let path = release.path.clone();
    let remembered = cache.remembered(&source_of(&upstreams));
    let floor = Floor::default().raised(
        remembered
            .as_ref()
            .map_or(&[][..], |remembered| &remembered.releases),
        "this build machine verified before",
    );
    let held = Held {
        now,
        floor: floor.of(&path),
    };
    let rest = path.strip_prefix(&format!("{raced}/"))?.to_owned();
    let accept: crate::mirror::race::Accept = std::sync::Arc::new(move |bytes: &[u8]| {
        let said = verified(&release, &keyring, bytes, &held)
            .map_err(|error| atomos_error::said(&error))?;
        Ok(said.releases.first().map_or(0, |release| release.date))
    });
    Some((rest, accept))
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

/// What a lock list's archive state was resolved for, of the modules: every
/// module's outside, in the order the modules run in -- its words, each
/// release file it asks for with the indexes whose hashes make the state,
/// and the keys it verifies them with, or why it cannot say what to ask.
/// [`recall`] holds a lock list to exactly these: under modules of another
/// digest a lock list's release files may be ones no module asks for, or
/// lack one asked, and a build that keeps its own lock list (the prober's)
/// resolves it anew under another digest rather than meet that refusal.
#[must_use]
pub fn asked_of(registry: &Registry) -> [u8; 32] {
    let mut asked = Framed::new("atomos archive asked");
    for upstream in upstreams_of(registry) {
        asked.field(upstream.source.as_bytes());
        match &upstream.asking {
            Ok(archive) => {
                asked
                    .field(b"asking")
                    .field(&archive.keyring)
                    .field(&counted(archive.releases.len()));
                for release in &archive.releases {
                    asked
                        .field(release.path.as_bytes())
                        .field(&counted(release.indexes.len()));
                    for index in &release.indexes {
                        asked.field(index.as_bytes());
                    }
                }
            }
            Err(why) => {
                asked.field(b"unable").field(why.as_bytes());
            }
        }
    }
    asked.finish()
}

/// A count as a field of [`asked_of`]'s digest: what follows it is that
/// many fields, so that no two outsides frame alike.
fn counted(count: usize) -> [u8; 8] {
    (count as u64).to_le_bytes()
}

/// Every module's outside, in the order the modules run in, so that the same
/// registry gives the same digest.
fn upstreams_of(registry: &Registry) -> Vec<atomos_modulekit::upstream::Upstream> {
    registry
        .ordered()
        .filter_map(atomos_modulekit::module::Module::upstream)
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

/// What the archive's release files say: each one's path and, for each
/// index that counts, its hash and size as the verified file names them --
/// or that it names none. And those indexes, to read later.
fn said_by(
    archive: &Archive,
    get: Get<'_>,
    (at, floor): (&Moments, &Floor),
) -> Result<Said, Unheard> {
    let mut keyring = Keyring::default();
    keyring
        .read(&archive.keyring)
        .map_err(|why| Box::new((Error::Keyring { why }, Vec::new())))?;
    // At once, each on a thread of its own: they do not depend on each
    // other, and in turn they cost a round trip each (the performance
    // research of 2026-12-17, §9 rank 4). The three at once that once
    // stalled for five seconds in the name lookup asked the resolver three
    // times; the fetcher's resolver asks it once for each host.
    let said: Vec<Result<Said, Unheard>> = std::thread::scope(|scope| {
        let asked: Vec<_> = archive
            .releases
            .iter()
            .map(|release| {
                let keyring = &keyring;
                let held = Held {
                    now: at.of(&release.path),
                    floor: floor.of(&release.path),
                };
                scope.spawn(atomos_journal::event::inherited(move || {
                    one(release, keyring, get, &held)
                }))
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
    let mut passed = Vec::new();
    let mut first = None;
    for one in said {
        match one {
            Ok(one) => all.add(one),
            Err(unheard) => {
                let (error, over) = *unheard;
                passed.extend(over);
                first.get_or_insert(error);
            }
        }
    }
    match first {
        None => Ok(all),
        Some(error) => {
            passed.extend(all.passed_over);
            Err(Box::new((error, passed)))
        }
    }
}

/// What a release file is held to: the moment it is verified as of, and
/// the date below which it is refused, with what holds it there.
#[derive(Debug, Clone, Copy)]
struct Held {
    now: SystemTime,
    floor: (u64, &'static str),
}

/// One release file: had from the first of its places whose answer holds
/// ([`verified`]), and read -- with the places passed over on the way.
fn one(release: &Release, keyring: &Keyring, get: Get<'_>, held: &Held) -> Result<Said, Unheard> {
    let taken = |bytes: &[u8]| {
        verified(release, keyring, bytes, held)
            .map(|_| ())
            .map_err(|error| atomos_error::said(&error))
    };
    let (bytes, passed_over) = get(&release.path, &taken)
        .map_err(|error| Box::new((Error::Unfetched(error), Vec::new())))?;
    match verified(release, keyring, &bytes, held) {
        Ok(mut said) => {
            said.passed_over = passed_over;
            Ok(said)
        }
        Err(error) => Err(Box::new((error, passed_over))),
    }
}

/// The release file `bytes` as `release` asks for it: no larger than one
/// is, verified against `keyring` as of `held`'s moment, of the suite its
/// path names, inside its own dates, no older than `held`'s floor -- and
/// what it says, read.
fn verified(
    release: &Release,
    keyring: &Keyring,
    bytes: &[u8],
    held: &Held,
) -> Result<Said, Error> {
    let path = &release.path;
    if bytes.len() as u64 > LARGEST_RELEASE {
        return Err(Error::TooLarge {
            path: path.clone(),
            size: bytes.len(),
        });
    }
    let now = held.now;
    let verified = verify(keyring, bytes, now).map_err(|why| Error::Unverified {
        path: path.clone(),
        why,
    })?;
    let read = atomos_debian::release::read(&verified.text).map_err(|why| Error::Unread {
        path: path.clone(),
        why,
    })?;
    of_its_suite(path, &read)?;

    // A file the archive said would be good until a moment that has passed is
    // one a mirror kept serving after it should have stopped -- how an update
    // is kept from a machine without a signature being touched (§13).
    let skew = std::time::Duration::from_secs(u64::from(crate::openpgp::SKEW));
    let date = read
        .date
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
    if let Some(until) = read.valid_until {
        let until = crate::moment::of_release(until)
            .ok_or_else(|| Error::UnreadableUntil { path: path.clone() })?;
        if until <= now {
            return Err(Error::Expired {
                path: path.clone(),
                until,
            });
        }
    }
    let (floor, by) = held.floor;
    if seconds < floor {
        return Err(Error::Older {
            path: path.clone(),
            date: seconds,
            floor,
            held: by,
        });
    }

    let named = |index: &str| read.listed(index);
    let verified = ReleaseFile {
        path: path.clone(),
        date: seconds,
        indexes: release
            .indexes
            .iter()
            .map(|index| Named {
                path: index.clone(),
                sha256: named(index).map(|listed| listed.sha256.to_owned()),
                size: named(index).map(|listed| listed.size),
            })
            .collect(),
        snapshot: None,
    };
    // Each index in its xz form as well, which is the one fetched: the only
    // form every suite offers.
    let dists = path.strip_suffix("/InRelease").unwrap_or(path);
    let indexes = release
        .indexes
        .iter()
        .filter_map(|index| {
            let listed = named(index)?;
            let xz = named(&format!("{index}.xz"))?;
            Some(Index {
                archive: crate::mirror::archive_of(path).to_owned(),
                dists: dists.to_owned(),
                path: index.clone(),
                sha256: listed.sha256.to_owned(),
                size: listed.size,
                xz_sha256: xz.sha256.to_owned(),
                xz_size: xz.size,
            })
        })
        .collect();
    Ok(Said {
        releases: vec![verified],
        indexes,
        passed_over: Vec::new(),
    })
}

/// Whether the release file `read`, at `path`, is of the suite its path
/// names: its `Codename` or its `Suite` is it, as apt holds a release file
/// to the suite a source names. A path that names no suite is held to
/// none, and refused: nothing checked would stand in for the check.
fn of_its_suite(path: &str, read: &atomos_debian::release::Release<'_>) -> Result<(), Error> {
    let suite = crate::mirror::suite_of(path).unwrap_or_default();
    let field = |name: &str| {
        read.paragraph
            .get(name)
            .and_then(|value| value.simple())
            .unwrap_or_default()
    };
    let (codename, said_suite) = (field("Codename"), field("Suite"));
    if !suite.is_empty() && (codename == suite || said_suite == suite) {
        return Ok(());
    }
    Err(Error::OtherSuite {
        path: path.to_owned(),
        suite: suite.to_owned(),
        said: format!("{said_suite}/{codename}"),
    })
}
