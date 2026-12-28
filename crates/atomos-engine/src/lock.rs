// SPDX-License-Identifier: Apache-2.0

//! The project's lock list: every input its images are built from, each with
//! the moment it was first locked as it is -- each image's configuration, the
//! public halves of its signing keys and the vault it carries, the atomos that
//! builds, the state of Debian's archive, the files the modules download -- and
//! every package its images install, pinned: stage 2 of
//! [the packages](../../../docs/build/packages.md#2-which-packages-resolved-once-into-a-lock-list).
//!
//! It is a file beside the project's, `atomos.project.lock`, kept in the
//! project's repository, so that a build is reproducible from the repository
//! alone: each image's configuration by the digest of what it is built from,
//! its keys by the digest of their public halves, its vault by the digest
//! of its encrypted file -- never of a secret -- atomos by the commit it was
//! built from, each release file of the archive by what its state is made of,
//! each file a module downloads from a publisher that signs nothing by its
//! name, address, SHA-256 and size ([`atomos_modulekit::download`]), and
//! each package by its name, version, architecture, SHA-256, size and path
//! -- each with the images that take it, the root's packages among them,
//! since every image is laid from Debian's packages (Q-375). A release file
//! and a package are named by their paths below the root of Debian's
//! archives, never by a host: which mirror serves them is the build
//! machine's fact, and the same lock list is the same on every builder
//! ([`crate::mirror`], decision 0357).
//!
//! - **An image's version is the newest moment of its inputs**
//!   ([`Lock::inputs`], [`version`]; Q-325 and roadmap M9.78): a function
//!   of the lock list alone. An input keeps its moment while it is as it
//!   was -- a release file Debian signed again naming the same indexes
//!   among them -- and one that changed takes the later of its own moment
//!   and the minute after the newest the lock list held before
//!   ([`Lock::advanced`]): its own is a release file's date, atomos's its
//!   commit's time, and an image's own input's or a download's -- which has
//!   none -- the newest of those ([`Lock::dated`]). No moment is read from a
//!   clock (D-20261223-0641-3): the same inputs on the same lock list are
//!   the same lock list, the same version and the same bytes. So a version
//!   moves with every input that changed -- a secret of the vault rotated
//!   among them -- and only then, and never back.
//! - **A build takes it by default.** The archive is the state it names --
//!   from the archive as it is now where that is the same state, and from
//!   snapshot.debian.org at that state where it has moved on
//!   ([`heard`]). The steps' result is kept under that state, so the same lock list is the
//!   same inputs, and a build of it the same keys.
//! - **What a build installs or downloads beyond it**, and an atomos or an
//!   image's own input other than it holds, is added to it and said
//!   ([`Mode::Kept`]); a build held to it (`--locked`, [`Mode::Held`])
//!   refuses another atomos, configuration, keys or vault before anything
//!   is fetched
//!   ([`taken_as_locked`]), the package step that asks for what it does not
//!   pin ([`admitted`]), the step whose download it does not pin
//!   ([`crate::download`]), and the image that holds anything else
//!   ([`held`]).
//! - **It is raised** to the archive and the publishers as they are now by
//!   `atomos lock update`, which builds every image of the project against
//!   them and writes it again: its diff is the review ([`Lock::changes`]).
//!
//! The file is plain text, a line a fact, in one order -- the images' own
//! inputs by kind and image, atomos, the release files as the build asks them, the
//! downloads by name, the packages by name, version and architecture --
//! so that a change of what is pinned is a change of its lines and nothing
//! else. [`read`] takes only that order, and what it reads it writes back
//! byte for byte ([`Lock::text`]). Like every file atomos writes and reads
//! back, it carries no version (§13a).

use std::collections::{BTreeMap, BTreeSet};
use std::time::SystemTime;

use atomos_config::warnings::{self, Warning};
use atomos_modulekit::download::{self, Pin};
use atomos_modulekit::packages::Built;
use atomos_modulekit::registry::Registry;
use atomos_modulekit::rootfs::Rootfs;
use serde::{Deserialize, Serialize};

use crate::index::Catalogue;
use crate::mirror::{Mirrors, suite_of};
use crate::recorded::{Origin, Recorded};
use crate::snapshot::Patience;
use crate::store::Cache;
use crate::upstream::{self, Asked, Fetch, Heard, Named, ReleaseFile};

/// What the file says first, for whoever opens it: what it is, and who
/// writes it. It changes only with the form of the lines below it: a header
/// changed is every lock list on disk refused -- `atomos lock update`'s own
/// reading among them, which could then not write it again -- and the
/// oracles' environment, named by its list's digest, laid out again.
const HEADER: &str = "\
# atomos.project.lock: every input the images of this project are built from,
# each locked at a moment -- their configuration, keys and vault, atomos, the
# archive's state, their downloads -- and every package they install. Written
# by atomos: a build adds what it takes, `atomos lock update` raises it to the
# archive as it is now. Kept in the project's repository; not edited by hand.
";

/// Why a lock list does not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A line that is not one a lock list has.
    #[error("line {line}: {why}")]
    Malformed {
        /// Which, counting from one.
        line: usize,
        /// What is wrong with it.
        why: Malformed,
    },
    /// The state it names is not the one its release files make.
    #[error(
        "the archive's state the lock list names, {named}, is not the one its release files make, \
         {made}: it was changed by hand"
    )]
    State {
        /// The state its `archive` line names.
        named: String,
        /// The state its release files make.
        made: String,
    },
    /// A line that is not where atomos writes it, or not as.
    #[error(
        "line {line} is not as atomos writes it: a lock list is written in one order, sorted, \
         so that a change of what it pins is a change of its lines and nothing else"
    )]
    Unordered {
        /// Which, counting from one.
        line: usize,
    },
}

/// What is wrong with a line of a lock list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// A line no lock list has.
    #[error(
        "a line that is none of `configuration`, `keys`, `vault`, `atomos`, `archive`, \
         `release`, `index`, `download`, `package` and `account`, each with its fields"
    )]
    Unknown,
    /// A field that is empty, or holds white space or a control character.
    #[error("a field that is empty, or holds white space or a control character")]
    Field,
    /// A SHA-256 that is not one.
    #[error("a SHA-256 that is not sixty-four lower-case hexadecimal digits")]
    Digest,
    /// A number that is not one.
    #[error("a number that is not one")]
    Number,
    /// A moment after the last a version can name ([`LATEST`]).
    #[error("a moment after the year 9999, which no version can name")]
    Moment,
    /// A download's name that is no word of lower-case letters, digits and
    /// hyphens.
    #[error("a download's name that is not lower-case letters, digits and hyphens")]
    Name,
    /// A download's address that is not HTTPS.
    #[error("a download's address that is not https://")]
    Address,
    /// A release file's or a package's path that is no path below the root
    /// of Debian's archives: an address, or a name that leaves the archive.
    #[error(
        "a release file's or a package's place that is no path below the root of Debian's \
         archives (`debian/...`, `debian-security/...`): the lock list names no host"
    )]
    Path,
    /// An index before any release file.
    #[error("an index before the release file that names it")]
    Orphan,
    /// The archive's state, or the atomos that builds, said twice.
    #[error("an `archive` or an `atomos` line said a second time")]
    Twice,
    /// The archive's state with no release file to make it, or release files
    /// with no state.
    #[error("the archive's state and its release files are not both there")]
    Unstated,
}

/// One package the lock list pins.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pinned {
    /// Its name.
    pub name: String,
    /// Its version.
    pub version: String,
    /// The architecture it was built for.
    pub architecture: String,
    /// The SHA-256 of its `.deb`, as the archive's signed index names it.
    pub sha256: String,
    /// The size of its `.deb`, in bytes.
    pub size: u64,
    /// Where its `.deb` is below the root of Debian's archives: the
    /// archive's name and its path in the archive's pool.
    pub path: String,
    /// The images of the project that install it, by their machines' names.
    pub images: BTreeSet<String>,
}

impl Pinned {
    /// What it is pinned by: its name, version and architecture.
    fn key(&self) -> (&str, &str, &str) {
        (&self.name, &self.version, &self.architecture)
    }

    /// The same package and file, whichever images install it.
    fn same_file(&self, other: &Self) -> bool {
        (self.key(), &self.sha256, self.size, &self.path)
            == (other.key(), &other.sha256, other.size, &other.path)
    }

    /// It, as a refusal names it.
    fn said(&self) -> String {
        format!(
            "{} {} ({}), its .deb {}",
            self.name, self.version, self.architecture, self.sha256
        )
    }
}

/// A file the lock list pins under a download's name, for the images whose
/// steps download it ([`atomos_modulekit::download`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Download {
    /// Its name, as the module that wants it names it.
    pub name: String,
    /// The file: its HTTPS address, SHA-256 and size.
    pub pin: Pin,
    /// Its moment, in seconds since the epoch: when the lock list first
    /// pinned it at this file ([`Lock::advanced`]).
    pub moment: u64,
    /// The images of the project that download it, by their machines' names.
    pub images: BTreeSet<String>,
}

impl Download {
    /// It, as a refusal names it.
    fn said(&self) -> String {
        format!(
            "the download {}, {} with the SHA-256 {}",
            self.name, self.pin.url, self.pin.sha256
        )
    }
}

/// What an input of an image's own is, each a line of its own in the lock
/// list, in this order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// Its configuration: its machine as it is assembled, in its one
    /// written form (`atomos_config::schema::Config::canonical_form`) --
    /// what it reads of its own file, the project's and its peers', and no
    /// line it does not read -- everything beside it its steps read, the
    /// restore orders beside its keys, and what it declares of whom its
    /// machine trusts (M9.76) -- no key material.
    Configuration,
    /// The public halves of the keys it is signed with: the Secure Boot db
    /// certificate and the PCR policy key's public half -- never a secret.
    Keys,
    /// The vault it carries, as the encrypted file it is.
    Vault,
}

impl Kind {
    /// Every kind, in the order the lock list writes them.
    pub const ALL: [Self; 3] = [Self::Configuration, Self::Keys, Self::Vault];

    /// Its word, as its line and an image's record name it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Configuration => "configuration",
            Self::Keys => "keys",
            Self::Vault => "vault",
        }
    }

    /// How a sentence says what it is: `is` and `its` of one thing, `are`
    /// and `their` of the keys.
    fn verb_and_pronoun(self) -> (&'static str, &'static str) {
        match self {
            Self::Keys => ("are", "their"),
            Self::Configuration | Self::Vault => ("is", "its"),
        }
    }

    /// The kind whose word is `word`, if any.
    #[must_use]
    pub fn of(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.word() == word)
    }
}

/// An input of an image's own, as the lock list holds it: by its digest,
/// and the moment the lock list first held it so.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Owned {
    /// What it is.
    pub kind: Kind,
    /// The image, by its machine's name.
    pub image: String,
    /// Its SHA-256, in hexadecimal: of the configuration as the build read
    /// it, of the keys' public halves, or of the vault's encrypted file.
    pub sha256: String,
    /// Its moment, in seconds since the epoch.
    pub moment: u64,
}

/// The atomos that builds a project's images, as the lock list holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revision {
    /// The commit it was built from, as it says it to `--version`, or
    /// [`UNKNOWN`] where it knows none (decision 0068).
    pub commit: String,
    /// Its moment, in seconds since the epoch.
    pub moment: u64,
}

/// What an atomos that knows no commit it was built from is locked as: a
/// plain `cargo build`'s, a test's.
pub const UNKNOWN: &str = "unknown";

/// The inputs of an image a build takes as they are now, beside the
/// archive and the downloads, whose moments the lock list holds: what a
/// build of an image is handed, and none for the sysroot atomos's own
/// programs are built against, which names neither ([`Locking::current`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Current {
    /// Each input of the image's own as the build takes it, by its kind,
    /// with its SHA-256 in hexadecimal ([`Owned::sha256`]): its
    /// configuration and keys, and its vault where it carries one.
    pub own: Vec<(Kind, String)>,
    /// The atomos that builds it: the commit it says, or [`UNKNOWN`].
    pub atomos: String,
    /// The time that commit was made, in seconds since the epoch: atomos's
    /// own moment where it knows its commit (D-20261224-1426, decision 0068
    /// as amended), and none where it does not -- it then has the moment of
    /// an input with none of its own ([`Lock::dated`]).
    pub committed: Option<u64>,
}

impl Current {
    /// The inputs of a build of an image whose own inputs digest as `own`
    /// says, each by its kind, by the atomos that built from `commit`
    /// committed at `committed` (`YYYY-MM-DDTHH:MM:SSZ`, as
    /// `atomos_version` says them) -- or knows neither.
    #[must_use]
    pub fn of(own: &[(Kind, [u8; 32])], (commit, committed): (Option<&str>, Option<&str>)) -> Self {
        let mut own: Vec<(Kind, String)> = own
            .iter()
            .map(|(kind, digest)| (*kind, atomos_hexadecimal::encode(digest)))
            .collect();
        own.sort();
        own.dedup_by_key(|(kind, _)| *kind);
        Self {
            own,
            atomos: commit.unwrap_or(UNKNOWN).to_owned(),
            committed: commit
                .and(committed)
                .and_then(crate::moment::of_recorded)
                .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|since| since.as_secs()),
        }
    }

    /// The SHA-256 of its input of the kind `kind`, if it has one.
    #[must_use]
    pub fn digest(&self, kind: Kind) -> Option<&str> {
        self.own
            .iter()
            .find_map(|(own, digest)| (*own == kind).then_some(digest.as_str()))
    }
}

/// One input of an image the lock list holds, with its moment: what the
/// image's version is the newest of ([`version`]), and what its record
/// names it by, so that two images of one version can be told apart by
/// the input that differs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Input {
    /// What it is: `configuration`, `atomos`, a release file's path, or
    /// `download <name>`.
    pub name: String,
    /// What of it the moment follows: the SHA-256 of the configuration, of
    /// the lines of the archive's state a release file says
    /// ([`ReleaseFile::lines`]) or of a downloaded file, in hexadecimal; or
    /// the commit atomos says it was built from.
    pub identity: String,
    /// Its moment, in seconds since the epoch, as the lock list gave it when
    /// it first held it as it is ([`Lock::advanced`]).
    pub moment: u64,
}

/// The version an image of these inputs is: their newest moment, to the
/// minute, `20261209t0130z` (Q-325, amended 2026-12-27) -- the same for
/// every build of the same lock list, and later for a lock list one of
/// them changed in. None where there are none.
#[must_use]
pub fn version(inputs: &[Input]) -> Option<String> {
    inputs
        .iter()
        .map(|input| input.moment)
        .max()
        .filter(|seconds| *seconds <= LATEST)
        .and_then(|seconds| {
            std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(seconds))
        })
        .map(crate::moment::versioned)
}

/// The last moment a version can name, 9999-12-31 23:59:59 UTC: a version
/// has four digits for its year. A lock list's line of a later moment is
/// refused ([`Malformed::Moment`]).
pub const LATEST: u64 = 253_402_300_799;

/// A moment as a lock list's line writes it: seconds since the epoch, at
/// most [`LATEST`].
fn moment_of(word: &str) -> Result<u64, Malformed> {
    let moment: u64 = word.parse().map_err(|_| Malformed::Number)?;
    if moment > LATEST {
        return Err(Malformed::Moment);
    }
    Ok(moment)
}

/// The first second of the minute after `moment`: the least moment an
/// input that changed is given, so that the version it is the newest of
/// moves on, at a version's resolution.
fn after(moment: u64) -> u64 {
    (moment / 60)
        .saturating_add(1)
        .saturating_mul(60)
        .min(LATEST)
}

/// The SHA-256 of what a release file says of the archive's state, in
/// hexadecimal: what its moment follows.
fn identity_of(release: &ReleaseFile) -> String {
    let mut digest = atomos_cryptography::digest::Framed::new("atomos locked release file");
    for line in release.lines() {
        digest.field(line.as_bytes());
    }
    atomos_hexadecimal::encode(digest.finish())
}

/// A project's lock list.
///
/// Its downloads and packages are kept in the order the file writes them --
/// the downloads by name, the packages by name, version and architecture,
/// each once -- which is why it is a type of its own rather than a record.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Lock {
    /// Each image's own inputs, by kind and then image.
    owned: Vec<Owned>,
    atomos: Option<Revision>,
    releases: Vec<ReleaseFile>,
    /// Each release file's moment, in the order of `releases`.
    moments: Vec<u64>,
    downloads: Vec<Download>,
    packages: Vec<Pinned>,
    /// The id each declared account of an image was given, by image and
    /// name: kept, so that a later version that would give it another is
    /// refused rather than moving it (REQ-PERM-185).
    accounts: BTreeMap<String, BTreeMap<String, u32>>,
}

impl Lock {
    /// A lock list of these: the archive's release files in the order the
    /// build asks them, each at the moment of its own date, and every
    /// package -- one pinned twice is one, installed by the images of both.
    #[must_use]
    pub fn of(releases: Vec<ReleaseFile>, packages: Vec<Pinned>) -> Self {
        let mut lock = Self {
            packages: Vec::with_capacity(packages.len()),
            ..Self::default()
        };
        lock.archived(releases);
        for package in packages {
            lock.insert(package);
        }
        lock
    }

    /// The archive's state as `releases` make it, each release file at the
    /// moment of its own date -- at most the last a version names
    /// ([`LATEST`]).
    fn archived(&mut self, releases: Vec<ReleaseFile>) {
        self.moments = releases
            .iter()
            .map(|release| release.date.min(LATEST))
            .collect();
        self.releases = releases;
    }

    /// The same, with the image `image`'s input of the kind `kind` of the
    /// SHA-256 `sha256`, in hexadecimal, at `moment` -- in place of the one
    /// it held.
    #[must_use]
    pub fn with(mut self, kind: Kind, image: &str, sha256: &str, moment: u64) -> Self {
        let owned = Owned {
            kind,
            image: image.to_owned(),
            sha256: sha256.to_owned(),
            moment,
        };
        match self.place_of(kind, image) {
            Ok(at) => self.owned[at] = owned,
            Err(at) => self.owned.insert(at, owned),
        }
        self
    }

    /// The same, without the image `image`'s input of the kind `kind`: a
    /// vault it carries no more.
    #[must_use]
    pub fn without(mut self, kind: Kind, image: &str) -> Self {
        if let Ok(at) = self.place_of(kind, image) {
            self.owned.remove(at);
        }
        self
    }

    /// Where the image `image`'s input of the kind `kind` is in `owned`, or
    /// would go.
    fn place_of(&self, kind: Kind, image: &str) -> Result<usize, usize> {
        self.owned
            .binary_search_by(|held| (held.kind, held.image.as_str()).cmp(&(kind, image)))
    }

    /// The same, built by the atomos of `commit` at `moment`.
    #[must_use]
    pub fn built_by(mut self, commit: &str, moment: u64) -> Self {
        self.atomos = Some(Revision {
            commit: commit.to_owned(),
            moment,
        });
        self
    }

    /// Each image's own inputs it holds, by kind and then image.
    #[must_use]
    pub fn owned(&self) -> &[Owned] {
        &self.owned
    }

    /// The input of the kind `kind` it holds of the image `image`, if any.
    #[must_use]
    pub fn own(&self, kind: Kind, image: &str) -> Option<&Owned> {
        self.place_of(kind, image).ok().map(|at| &self.owned[at])
    }

    /// The atomos it holds, if any.
    #[must_use]
    pub fn atomos(&self) -> Option<&Revision> {
        self.atomos.as_ref()
    }

    /// Each release file with its moment, in the order the build asks them.
    pub fn release_moments(&self) -> impl Iterator<Item = (&ReleaseFile, u64)> {
        self.releases.iter().zip(self.moments.iter().copied())
    }

    /// Every input of the image `image`, with its moment: its configuration,
    /// keys and vault, atomos, each release file of the archive's state, and
    /// each download its steps take -- what its version is the newest of
    /// ([`version`]).
    #[must_use]
    pub fn inputs(&self, image: &str) -> Vec<Input> {
        let own = Kind::ALL.into_iter().filter_map(|kind| {
            self.own(kind, image).map(|owned| Input {
                name: kind.word().to_owned(),
                identity: owned.sha256.clone(),
                moment: owned.moment,
            })
        });
        let atomos = self.atomos.as_ref().map(|atomos| Input {
            name: "atomos".to_owned(),
            identity: atomos.commit.clone(),
            moment: atomos.moment,
        });
        let releases = self.release_moments().map(|(release, moment)| Input {
            name: release.path.clone(),
            identity: identity_of(release),
            moment,
        });
        let downloads = self
            .downloads
            .iter()
            .filter(|download| download.images.contains(image))
            .map(|download| Input {
                name: format!("download {}", download.name),
                identity: download.pin.sha256.clone(),
                moment: download.moment,
            });
        own.chain(atomos).chain(releases).chain(downloads).collect()
    }

    /// The moment of an input that says none of its own -- an image's
    /// configuration, keys and vault, a download, an atomos that knows no
    /// commit: the newest moment of the inputs it holds that do, the release
    /// files of the archive's state and an atomos that knows its commit, in
    /// seconds since the epoch. The epoch, 0, where it holds neither -- a
    /// lock list of no archive's state, written by an atomos that knows no
    /// commit, which only a test's build is. Never a clock
    /// (D-20261223-0641-3): the same inputs are the same lock list wherever
    /// and whenever they are locked.
    #[must_use]
    pub fn dated(&self) -> u64 {
        self.moments
            .iter()
            .copied()
            .chain(
                self.atomos
                    .iter()
                    .filter(|atomos| atomos.commit != UNKNOWN)
                    .map(|atomos| atomos.moment),
            )
            .max()
            .unwrap_or(0)
    }

    /// The newest moment of any input it holds, of whichever image.
    #[must_use]
    pub fn newest(&self) -> Option<u64> {
        self.owned
            .iter()
            .map(|owned| owned.moment)
            .chain(self.atomos.iter().map(|atomos| atomos.moment))
            .chain(self.moments.iter().copied())
            .chain(self.downloads.iter().map(|download| download.moment))
            .max()
    }

    /// The same, each input's moment taken as the lock list `earlier` --
    /// the one this was made from -- holds it: the one rule of a moment.
    ///
    /// An input `earlier` holds as it is keeps its moment there -- a release
    /// file whose state is the same is the release file `earlier` names,
    /// date and all, since Debian signs the updates and security suites
    /// again to stay valid, naming every index as before. One that changed,
    /// or that `earlier` does not hold, takes the later of its own moment
    /// and the first second of the minute after the newest moment `earlier`
    /// holds. Its own moment is a release file's date or atomos's commit's
    /// time; an input that says none -- an image's configuration, keys and
    /// vault, a download, an atomos that knows no commit -- has the newest
    /// of those as they stand once advanced ([`Lock::dated`]), whatever
    /// moment it was handed in with: so the moments a raise gives, built
    /// machine by machine on the archive as it is today, are the moments a
    /// build on `earlier` gives, and no day's signature of an unchanged
    /// suite enters them. So the version of an image moves with every input
    /// of it that changed, even one whose own moment is older than
    /// another's -- a security update signed before the newest input
    /// `earlier` holds -- and with nothing else, and never back. Taken again
    /// from the same `earlier`, it is as it was: a function of `earlier`
    /// and of what the inputs are, and of no clock.
    #[must_use]
    pub fn advanced(mut self, earlier: &Self) -> Self {
        let least = earlier.newest().map(after);
        let moved = |own: u64| least.map_or(own, |least| own.max(least));
        for (release, moment) in self.releases.iter_mut().zip(&mut self.moments) {
            match earlier
                .release_moments()
                .find(|(kept, _)| kept.path == release.path && kept.lines() == release.lines())
            {
                Some((kept, kept_moment)) => {
                    release.clone_from(kept);
                    *moment = kept_moment;
                }
                None => *moment = moved(*moment),
            }
        }
        let kept_atomos = |atomos: &Revision| {
            earlier
                .atomos
                .as_ref()
                .filter(|kept| kept.commit == atomos.commit)
                .map(|kept| kept.moment)
        };
        if let Some(atomos) = self
            .atomos
            .as_mut()
            .filter(|atomos| atomos.commit != UNKNOWN)
        {
            atomos.moment = kept_atomos(atomos).unwrap_or_else(|| moved(atomos.moment));
        }
        let unowned = moved(self.dated());
        if let Some(atomos) = self
            .atomos
            .as_mut()
            .filter(|atomos| atomos.commit == UNKNOWN)
        {
            atomos.moment = kept_atomos(atomos).unwrap_or(unowned);
        }
        for owned in &mut self.owned {
            owned.moment = match earlier.own(owned.kind, &owned.image) {
                Some(kept) if kept.sha256 == owned.sha256 => kept.moment,
                _ => unowned,
            };
        }
        for download in &mut self.downloads {
            download.moment = match earlier.download(&download.name) {
                Some(kept) if kept.pin == download.pin => kept.moment,
                _ => unowned,
            };
        }
        self
    }

    /// The same, with these downloads too -- one pinned twice is one, the
    /// later's file downloaded by the images of both.
    #[must_use]
    pub fn downloading(mut self, downloads: Vec<Download>) -> Self {
        for download in downloads {
            self.insert_download(download);
        }
        self
    }

    /// Put `download` where its name says, or pin the one there at its file
    /// -- at its moment, where that is another file -- and add its images
    /// to it.
    fn insert_download(&mut self, download: Download) {
        match self
            .downloads
            .binary_search_by(|pinned| pinned.name.cmp(&download.name))
        {
            Ok(at) => {
                let pinned = &mut self.downloads[at];
                pinned.images.extend(download.images);
                if pinned.pin != download.pin {
                    pinned.pin = download.pin;
                    pinned.moment = download.moment;
                }
            }
            Err(at) => self.downloads.insert(at, download),
        }
    }

    /// Put `package` where its order says, or add its images to the one
    /// pinned there.
    fn insert(&mut self, package: Pinned) {
        match self
            .packages
            .binary_search_by(|pinned| pinned.key().cmp(&package.key()))
        {
            Ok(at) => self.packages[at].images.extend(package.images),
            Err(at) => self.packages.insert(at, package),
        }
    }

    /// Each release file the archive's state is made of, in the order the
    /// build asks them.
    #[must_use]
    pub fn releases(&self) -> &[ReleaseFile] {
        &self.releases
    }

    /// Every package it pins, by name, version and architecture.
    #[must_use]
    pub fn packages(&self) -> &[Pinned] {
        &self.packages
    }

    /// Every download it pins, by name.
    #[must_use]
    pub fn downloads(&self) -> &[Download] {
        &self.downloads
    }

    /// The download it pins under `name`, if any -- for whichever images.
    #[must_use]
    pub fn download(&self, name: &str) -> Option<&Download> {
        self.downloads
            .binary_search_by(|pinned| pinned.name.as_str().cmp(name))
            .ok()
            .map(|at| &self.downloads[at])
    }

    /// The image `image` as downloading `pins`, by name, and nothing else:
    /// taken off every download it pinned before -- one no image downloads
    /// any more goes -- and put on each of these. One name is one file for
    /// the whole project: where another image downloads it at another file,
    /// the newer word stands, for both -- a file pinned anew at `moment`, in
    /// seconds since the epoch, which [`Lock::advanced`] then holds to the
    /// one rule of a moment.
    pub fn pin_downloads<'a>(
        &mut self,
        image: &str,
        pins: impl IntoIterator<Item = (&'a String, &'a Pin)>,
        moment: u64,
    ) {
        for download in &mut self.downloads {
            download.images.remove(image);
        }
        self.downloads
            .retain(|download| !download.images.is_empty());
        for (name, pin) in pins {
            self.insert_download(Download {
                name: name.clone(),
                pin: pin.clone(),
                moment,
                images: BTreeSet::from([image.to_owned()]),
            });
        }
    }

    /// The archive's state it names: the digest its release files make, as
    /// a build's is ([`upstream::state_of`]). None where it names none.
    #[must_use]
    pub fn state(&self) -> Option<[u8; 32]> {
        (!self.releases.is_empty()).then(|| upstream::state_of(&self.releases))
    }

    /// Every package it pins for the image `image`.
    pub fn pinned_for<'a>(&'a self, image: &'a str) -> impl Iterator<Item = &'a Pinned> {
        self.packages
            .iter()
            .filter(move |package| package.images.contains(image))
    }

    /// The id each declared account of `image` was given, by name, as the
    /// lock list keeps them: none for an image no build kept any of.
    #[must_use]
    pub fn ids_of(&self, image: &str) -> BTreeMap<String, u32> {
        self.accounts.get(image).cloned().unwrap_or_default()
    }

    /// The image `image` as giving its declared accounts `ids` and no
    /// others: an account no longer declared goes, and is given what its
    /// entry gives if it comes back.
    pub fn keep_ids(&mut self, image: &str, ids: BTreeMap<String, u32>) {
        if ids.is_empty() {
            self.accounts.remove(image);
        } else {
            self.accounts.insert(image.to_owned(), ids);
        }
    }

    /// The image `image` as installing `packages` and nothing else: taken off
    /// every package it pinned before -- one no image installs any more goes
    /// -- and put on each of these.
    pub fn pin(&mut self, image: &str, packages: Vec<Pinned>) {
        for package in &mut self.packages {
            package.images.remove(image);
        }
        self.packages.retain(|package| !package.images.is_empty());
        for mut package in packages {
            package.images = BTreeSet::from([image.to_owned()]);
            match self
                .packages
                .binary_search_by(|pinned| pinned.key().cmp(&package.key()))
            {
                // One package and version is one file in one state of the
                // archive: the newer word for it stands.
                Ok(at) => {
                    package
                        .images
                        .extend(std::mem::take(&mut self.packages[at].images));
                    self.packages[at] = package;
                }
                Err(at) => self.packages.insert(at, package),
            }
        }
    }

    /// This lock list with what `built` -- the lock list a build of the
    /// image `image` left -- says of that image, its packages, downloads and
    /// accounts' ids, and its own inputs, and nothing of any other image's:
    /// each image's as its own build left it, where the machines of a
    /// project are built at once and each began from the lock list as it was
    /// then (roadmap M15.50). Each keeps the moment `built` gives it, which
    /// the build took by [`Lock::advanced`]; the atomos that built it is
    /// `built`'s, one for every machine built at once. The archive's state is
    /// this one's, release files and moments, or `built`'s where this names
    /// none. None where both name one and they differ: the image was built
    /// from a state of the archive this lock list does not name.
    #[must_use]
    pub fn with_image_of(mut self, image: &str, built: &Self) -> Option<Self> {
        match (self.state(), built.state()) {
            (Some(here), Some(there)) if here != there => return None,
            (None, _) => {
                self.releases.clone_from(&built.releases);
                self.moments.clone_from(&built.moments);
            }
            (Some(_), _) => {}
        }
        self.pin(image, built.pinned_for(image).cloned().collect());
        self.pin_downloads(image, std::iter::empty(), 0);
        for download in built
            .downloads
            .iter()
            .filter(|download| download.images.contains(image))
        {
            self.insert_download(Download {
                images: BTreeSet::from([image.to_owned()]),
                ..download.clone()
            });
        }
        self.keep_ids(image, built.ids_of(image));
        for kind in Kind::ALL {
            self = match built.own(kind, image) {
                Some(owned) => self.with(kind, image, &owned.sha256, owned.moment),
                None => self.without(kind, image),
            };
        }
        if built.atomos.is_some() {
            self.atomos.clone_from(&built.atomos);
        }
        Some(self)
    }

    /// The lock list as it is written: its header, then a line a fact.
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = String::from(HEADER);
        let mut line = |words: &[&str]| {
            text.push_str(&words.join(" "));
            text.push('\n');
        };
        for owned in &self.owned {
            line(&[
                owned.kind.word(),
                &owned.image,
                &owned.sha256,
                &owned.moment.to_string(),
            ]);
        }
        if let Some(atomos) = &self.atomos {
            line(&["atomos", &atomos.commit, &atomos.moment.to_string()]);
        }
        if let Some(state) = self.state() {
            line(&["archive", &atomos_hexadecimal::encode(state)]);
        }
        for (release, moment) in self.release_moments() {
            line(&[
                "release",
                &release.path,
                &release.date.to_string(),
                &moment.to_string(),
            ]);
            for index in &release.indexes {
                match (&index.sha256, index.size) {
                    (Some(sha256), Some(size)) => {
                        line(&["index", &index.path, sha256, &size.to_string()]);
                    }
                    _ => line(&["index", &index.path, "absent"]),
                }
            }
        }
        for download in &self.downloads {
            let size = download.pin.size.to_string();
            let moment = download.moment.to_string();
            let mut words = vec![
                "download",
                &download.name,
                &download.pin.url,
                &download.pin.sha256,
                &size,
                &moment,
            ];
            words.extend(download.images.iter().map(String::as_str));
            line(&words);
        }
        for package in &self.packages {
            let size = package.size.to_string();
            let mut words = vec![
                "package",
                &package.name,
                &package.version,
                &package.architecture,
                &package.sha256,
                &size,
                &package.path,
            ];
            words.extend(package.images.iter().map(String::as_str));
            line(&words);
        }
        for (image, ids) in &self.accounts {
            for (name, id) in ids {
                line(&["account", image, name, &id.to_string()]);
            }
        }
        text
    }

    /// What changed from this lock list to `later`: what a person reviews
    /// before it is taken.
    #[must_use]
    pub fn changes(&self, later: &Self) -> Changes {
        let security = security_roots(&later.releases);
        let digest = |lock: &Self, (kind, image): (Kind, &str)| {
            lock.own(kind, image).map(|owned| owned.sha256.clone())
        };
        let own: BTreeSet<(Kind, &str)> = self
            .owned
            .iter()
            .chain(&later.owned)
            .map(|owned| (owned.kind, owned.image.as_str()))
            .collect();
        let mut changes = Changes {
            moved: moved(&self.releases, &later.releases),
            own: own
                .into_iter()
                .filter(|held| digest(self, *held) != digest(later, *held))
                .map(|(kind, image)| (kind, image.to_owned()))
                .collect(),
            atomos: (self.atomos.as_ref().map(|atomos| &atomos.commit)
                != later.atomos.as_ref().map(|atomos| &atomos.commit))
            .then(|| match &later.atomos {
                Some(atomos) => Rebuilt::By(atomos.commit.clone()),
                None => Rebuilt::Unheld,
            }),
            downloads: download_changes(&self.downloads, &later.downloads),
            ..Changes::default()
        };
        let (mut gone, mut new) = (Vec::new(), Vec::new());
        for before in &self.packages {
            match later
                .packages
                .iter()
                .find(|after| after.key() == before.key())
            {
                Some(after) if after.same_file(before) => {
                    if after.images != before.images {
                        changes.moved_between_images.push(after.clone());
                    }
                }
                Some(_) | None => gone.push(before.clone()),
            }
        }
        for after in &later.packages {
            if !self
                .packages
                .iter()
                .any(|before| before.key() == after.key() && before.same_file(after))
            {
                new.push(after.clone());
            }
        }
        // A package of one name and architecture gone and come at another
        // version is one upgraded.
        for after in new {
            let from_security = security.iter().any(|root| under(&after.path, root));
            let Some(at) = gone.iter().position(|before| {
                (&before.name, &before.architecture) == (&after.name, &after.architecture)
            }) else {
                changes.security |= from_security;
                changes.added.push(after);
                continue;
            };
            let before = gone.remove(at);
            changes.upgraded.push(Upgrade {
                name: after.name,
                architecture: after.architecture,
                from: before.version,
                to: after.version,
                from_security,
            });
        }
        changes.security |= changes.upgraded.iter().any(|upgrade| upgrade.from_security);
        changes.removed = gone;
        changes
    }
}

/// A package one name and architecture of which the lock list pins at
/// another version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upgrade {
    /// Its name.
    pub name: String,
    /// The architecture it was built for.
    pub architecture: String,
    /// The version pinned before.
    pub from: String,
    /// The version pinned now.
    pub to: String,
    /// Whether the version pinned now is the security archive's.
    pub from_security: bool,
}

/// A download the lock list pins at another file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repinned {
    /// Its name.
    pub name: String,
    /// The file pinned before.
    pub from: Pin,
    /// The file pinned now.
    pub to: Pin,
}

/// What changed of the downloads between two lock lists.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DownloadChanges {
    /// Each download pinned at another file: what a raise of a publisher
    /// that posts monthly says every month.
    pub repinned: Vec<Repinned>,
    /// Each download pinned now that was not.
    pub added: Vec<Download>,
    /// Each download pinned before that is not.
    pub removed: Vec<Download>,
    /// Each download pinned before and now at one file, for other images.
    pub moved_between_images: Vec<Download>,
}

impl DownloadChanges {
    /// Whether nothing of the downloads changed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.repinned.is_empty()
            && self.added.is_empty()
            && self.removed.is_empty()
            && self.moved_between_images.is_empty()
    }
}

/// What changed of the downloads from `earlier` to `later`, each by its
/// name.
fn download_changes(earlier: &[Download], later: &[Download]) -> DownloadChanges {
    let mut changes = DownloadChanges::default();
    for before in earlier {
        match later.iter().find(|after| after.name == before.name) {
            None => changes.removed.push(before.clone()),
            Some(after) if after.pin != before.pin => changes.repinned.push(Repinned {
                name: after.name.clone(),
                from: before.pin.clone(),
                to: after.pin.clone(),
            }),
            Some(after) if after.images != before.images => {
                changes.moved_between_images.push(after.clone());
            }
            Some(_) => {}
        }
    }
    changes.added = later
        .iter()
        .filter(|after| !earlier.iter().any(|before| before.name == after.name))
        .cloned()
        .collect();
    changes
}

/// What changed between two lock lists.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Changes {
    /// Each image's own input, by its kind and its machine's name, that is
    /// another -- or that one of the two holds none of.
    pub own: Vec<(Kind, String)>,
    /// What became of the atomos that builds, where it is another than
    /// before.
    pub atomos: Option<Rebuilt>,
    /// Each release file, by its path, whose state is another -- or that
    /// one of the two does not name.
    pub moved: Vec<String>,
    /// Each package pinned at another version.
    pub upgraded: Vec<Upgrade>,
    /// Each package pinned now that was not, at any version.
    pub added: Vec<Pinned>,
    /// Each package pinned before that is not, at any version.
    pub removed: Vec<Pinned>,
    /// Each package pinned before and now, for other images.
    pub moved_between_images: Vec<Pinned>,
    /// Whether a package upgraded or added is the security archive's.
    pub security: bool,
    /// What changed of the downloads.
    pub downloads: DownloadChanges,
}

impl Changes {
    /// Whether nothing changed: a lock list nobody has to review again, and
    /// nothing to build.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.own.is_empty()
            && self.atomos.is_none()
            && self.moved.is_empty()
            && self.upgraded.is_empty()
            && self.added.is_empty()
            && self.removed.is_empty()
            && self.moved_between_images.is_empty()
            && self.downloads.is_empty()
    }
}

/// What became of the atomos a lock list holds, where it changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rebuilt {
    /// Another atomos builds now: the commit it says, or [`UNKNOWN`].
    By(String),
    /// The later lock list holds none.
    Unheld,
}

/// The path of each release file of `earlier` and `later` whose state is
/// another in the other, or that the other does not name: in the order of
/// `later`, then those `earlier` alone names.
fn moved(earlier: &[ReleaseFile], later: &[ReleaseFile]) -> Vec<String> {
    let differs = |one: &ReleaseFile, others: &[ReleaseFile]| {
        !others
            .iter()
            .any(|other| other.path == one.path && other.lines() == one.lines())
    };
    later
        .iter()
        .filter(|release| differs(release, earlier))
        .chain(
            earlier
                .iter()
                .filter(|release| !later.iter().any(|other| other.path == release.path)),
        )
        .map(|release| release.path.clone())
        .collect()
}

/// The archives whose release files are a security suite's:
/// `debian-security`.
fn security_roots(releases: &[ReleaseFile]) -> Vec<&str> {
    releases
        .iter()
        .filter(|release| suite_of(&release.path).is_some_and(|suite| suite.ends_with("-security")))
        .map(|release| crate::mirror::archive_of(&release.path))
        .collect()
}

/// Whether `path` is a file of the archive `archive`.
fn under(path: &str, archive: &str) -> bool {
    path.strip_prefix(archive)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// A lock list, read: only as atomos writes one.
///
/// # Errors
///
/// [`Error`], naming the line: one that is none a lock list has, one out of
/// its order, or a state its release files do not make.
pub fn read(text: &str) -> Result<Lock, Error> {
    let mut lock = Lock::default();
    let mut named: Option<String> = None;
    for (at, line) in text.lines().enumerate() {
        if !line.starts_with('#') {
            took((&mut lock, &mut named), line, at + 1)?;
        }
    }
    match (named, lock.state()) {
        (Some(named), Some(made)) if named != atomos_hexadecimal::encode(made) => {
            return Err(Error::State {
                named,
                made: atomos_hexadecimal::encode(made),
            });
        }
        (Some(_), Some(_)) | (None, None) => {}
        (Some(_), None) | (None, Some(_)) => {
            return Err(Error::Malformed {
                line: text.lines().count(),
                why: Malformed::Unstated,
            });
        }
    }
    as_written(lock, text)
}

/// The input of an image's own a `configuration`, `keys` or `vault` line,
/// `number`, locks -- its kind, image, SHA-256 and moment -- where it
/// follows what `lock` holds already as [`Lock::text`] writes it: by kind
/// and then image, each once.
fn owned(
    lock: &Lock,
    (kind, [image, hash, moment]): (Kind, [&str; 3]),
    number: usize,
) -> Result<Owned, Error> {
    let malformed = |why| Error::Malformed { line: number, why };
    let owned = Owned {
        kind,
        image: image.to_owned(),
        sha256: sha256(hash).ok_or(malformed(Malformed::Digest))?.to_owned(),
        moment: moment_of(moment).map_err(malformed)?,
    };
    if lock
        .owned
        .last()
        .is_some_and(|last| (last.kind, last.image.as_str()) >= (owned.kind, owned.image.as_str()))
    {
        return Err(Error::Unordered { line: number });
    }
    Ok(owned)
}

/// The download a `download` line, `number`, pins -- its name, address,
/// SHA-256, size and moment, and the `images` that download it -- where it follows
/// what `lock` holds already as [`Lock::text`] writes it.
fn pinned(
    lock: &Lock,
    [name, url, hash, size, moment]: [&str; 5],
    images: &[&str],
    number: usize,
) -> Result<Download, Error> {
    let malformed = |why| Error::Malformed { line: number, why };
    if !download::is_name(name) {
        return Err(malformed(Malformed::Name));
    }
    if !download::is_address(url) {
        return Err(malformed(Malformed::Address));
    }
    let pinned = Download {
        name: name.to_owned(),
        pin: Pin {
            url: url.to_owned(),
            sha256: sha256(hash).ok_or(malformed(Malformed::Digest))?.to_owned(),
            size: size.parse().map_err(|_| malformed(Malformed::Number))?,
        },
        moment: moment_of(moment).map_err(malformed)?,
        images: images.iter().map(|image| (*image).to_owned()).collect(),
    };
    // Its images sorted, each once; before every package, after every
    // download of a lesser name.
    let sorted = images.windows(2).all(|pair| pair[0] < pair[1]);
    let after = lock.packages.is_empty()
        && lock
            .downloads
            .last()
            .is_none_or(|last| last.name < pinned.name);
    if !sorted || !after {
        return Err(Error::Unordered { line: number });
    }
    Ok(pinned)
}

/// The package a `package` line, `number`, pins -- its name, version,
/// architecture, SHA-256, size and path, and the `images` that install it
/// -- where it follows what `lock` holds already as [`Lock::text`] writes
/// it.
fn package(
    lock: &Lock,
    [name, version, architecture, hash, size, path]: [&str; 6],
    images: &[&str],
    number: usize,
) -> Result<Pinned, Error> {
    let malformed = |why| Error::Malformed { line: number, why };
    let package = Pinned {
        name: name.to_owned(),
        version: version.to_owned(),
        architecture: architecture.to_owned(),
        sha256: sha256(hash).ok_or(malformed(Malformed::Digest))?.to_owned(),
        size: size.parse().map_err(|_| malformed(Malformed::Number))?,
        path: placed(path).ok_or(malformed(Malformed::Path))?,
        images: images.iter().map(|image| (*image).to_owned()).collect(),
    };
    // Sorted, each once: what [`Lock::text`] writes.
    let sorted = images.windows(2).all(|pair| pair[0] < pair[1]);
    let after = lock
        .packages
        .last()
        .is_none_or(|last| last.key() < package.key());
    if !sorted || !after {
        return Err(Error::Unordered { line: number });
    }
    Ok(package)
}

/// One line of a lock list, `number`, taken into `lock` -- or, for the
/// archive's state, into `named`.
fn took(
    (lock, named): (&mut Lock, &mut Option<String>),
    line: &str,
    number: usize,
) -> Result<(), Error> {
    let malformed = |why| Error::Malformed { line: number, why };
    let words: Vec<&str> = line.split(' ').collect();
    if !words.iter().all(|word| plain(word)) {
        return Err(malformed(Malformed::Field));
    }
    let number_in = |word: &str| word.parse().map_err(|_| malformed(Malformed::Number));
    match words.as_slice() {
        [word, image, hash, moment] if Kind::of(word).is_some() => {
            let kind = Kind::of(word).ok_or(malformed(Malformed::Unknown))?;
            let owned = owned(lock, (kind, [image, hash, moment]), number)?;
            lock.owned.push(owned);
        }
        ["atomos", commit, moment] => {
            if lock.atomos.is_some() {
                return Err(malformed(Malformed::Twice));
            }
            lock.atomos = Some(Revision {
                commit: (*commit).to_owned(),
                moment: moment_of(moment).map_err(malformed)?,
            });
        }
        ["archive", state] => {
            if named.is_some() {
                return Err(malformed(Malformed::Twice));
            }
            *named = Some(
                sha256(state)
                    .ok_or(malformed(Malformed::Digest))?
                    .to_owned(),
            );
        }
        ["release", path, date, moment] => {
            lock.releases.push(ReleaseFile {
                path: placed(path).ok_or(malformed(Malformed::Path))?,
                date: number_in(date)?,
                indexes: Vec::new(),
                snapshot: None,
            });
            lock.moments.push(moment_of(moment).map_err(malformed)?);
        }
        ["index", path, rest @ ..] => {
            let (sha256, size) = match rest {
                ["absent"] => (None, None),
                [hash, size] => (
                    Some(sha256(hash).ok_or(malformed(Malformed::Digest))?.to_owned()),
                    Some(size.parse().map_err(|_| malformed(Malformed::Number))?),
                ),
                _ => return Err(malformed(Malformed::Unknown)),
            };
            lock.releases
                .last_mut()
                .ok_or(malformed(Malformed::Orphan))?
                .indexes
                .push(Named {
                    path: (*path).to_owned(),
                    sha256,
                    size,
                });
        }
        ["download", name, url, hash, size, moment, images @ ..] if !images.is_empty() => {
            lock.downloads.push(pinned(
                lock,
                [name, url, hash, size, moment],
                images,
                number,
            )?);
        }
        [
            "package",
            name,
            version,
            architecture,
            hash,
            size,
            path,
            images @ ..,
        ] if !images.is_empty() => {
            let package = package(
                lock,
                [name, version, architecture, hash, size, path],
                images,
                number,
            )?;
            lock.packages.push(package);
        }
        ["account", image, name, id] => {
            let id = id.parse().map_err(|_| malformed(Malformed::Number))?;
            // Each once, in their order: what [`Lock::text`] writes, which
            // [`as_written`] holds the whole file to.
            lock.accounts
                .entry((*image).to_owned())
                .or_default()
                .insert((*name).to_owned(), id);
        }
        _ => return Err(malformed(Malformed::Unknown)),
    }
    Ok(())
}

/// `lock`, read from `text`, where `text` is what atomos writes of it.
fn as_written(lock: Lock, text: &str) -> Result<Lock, Error> {
    // Everything else -- the header, where each line is, how a number is
    // written -- is as it is written, or the file is not one atomos wrote.
    let written = lock.text();
    if written == text {
        return Ok(lock);
    }
    let (ours, theirs) = (written.lines().count(), text.lines().count());
    let line = written
        .lines()
        .zip(text.lines())
        .position(|(written, read)| written != read)
        // Every line the same as far as both go: the first one only one of
        // them has -- or, where they have as many, the last, whose end is
        // not as it is written.
        .unwrap_or(if ours == theirs {
            ours - 1
        } else {
            ours.min(theirs)
        });
    Err(Error::Unordered { line: line + 1 })
}

/// `word`, where it is a path below the root of Debian's archives
/// ([`crate::mirror::is_path`]).
fn placed(word: &str) -> Option<String> {
    crate::mirror::is_path(word).then(|| word.to_owned())
}

/// Whether `word` is one field: not empty, with no white space and no
/// control character in it.
fn plain(word: &str) -> bool {
    !word.is_empty()
        && !word
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
}

/// `word`, where it is a SHA-256: sixty-four lower-case hexadecimal digits.
fn sha256(word: &str) -> Option<&str> {
    (word.len() == 64
        && word
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
    .then_some(word)
}

/// How a build takes the lock list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// It adds to the lock list what it installs beyond it, and takes from
    /// it what the image no longer installs, and says so: a build by
    /// default, and every build `atomos lock update` makes.
    Kept,
    /// It installs nothing the lock list does not pin for the image, and
    /// refuses an image that holds anything else: `--locked`, for CI and
    /// for what is published.
    Held,
}

/// A build's lock list: the project's, the image it is building, and how it
/// takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Locking {
    /// The project's lock list, as the build starts.
    pub lock: Lock,
    /// Where it is kept, as a person finds it: what a refusal by it names.
    /// None for a lock list no file holds.
    pub at: Option<std::path::PathBuf>,
    /// The image being built, by its machine's name.
    pub image: String,
    /// How the build takes it.
    pub mode: Mode,
    /// The image's own inputs and the atomos that builds it, as they are
    /// now: what the lock list holds of the image beside the archive and
    /// the downloads. None for the sysroot atomos's own programs are built
    /// against (`atomos-manual-build`'s `sysroot`), which is no image of a
    /// configuration and has no version.
    pub current: Option<Current>,
}

/// Whether a build held to the lock list (`--locked`) takes the atomos and
/// the image's own inputs -- its configuration, keys and vault -- the lock
/// list holds: asked before anything is fetched. A build that keeps it
/// locks what it takes ([`held`]).
///
/// # Errors
///
/// [`Unlocked`], naming the one that is another, or one the lock list
/// holds and the build does not take or the other way round, and how to
/// lock it.
pub fn taken_as_locked(locking: Option<&Locking>) -> Result<(), Unlocked> {
    let Some(Locking {
        lock,
        image,
        mode: Mode::Held,
        current: Some(current),
        ..
    }) = locking
    else {
        return Ok(());
    };
    let remedy = "`atomos lock update` locks it, and so does a build without --locked";
    // atomos first: another atomos may ask other things of the same
    // configuration, and is what changed.
    match &lock.atomos {
        Some(atomos) if atomos.commit == current.atomos => {}
        held => {
            return Err(Unlocked(format!(
                "this atomos, {}, is not the one the lock list holds, {}: {remedy}",
                current.atomos,
                held.as_ref()
                    .map_or("none", |atomos| atomos.commit.as_str())
            )));
        }
    }
    for kind in Kind::ALL {
        let word = kind.word();
        match (current.digest(kind), lock.own(kind, image)) {
            (Some(taken), Some(held)) if taken == held.sha256 => {}
            (None, None) => {}
            (Some(_), None) => {
                return Err(Unlocked(format!(
                    "the lock list holds no {word} of {image}: {remedy}"
                )));
            }
            (None, Some(_)) => {
                return Err(Unlocked(format!(
                    "the lock list holds the {word} of {image}, and this build takes none: \
                     {remedy}"
                )));
            }
            (Some(taken), Some(held)) => {
                let (verb, pronoun) = kind.verb_and_pronoun();
                return Err(Unlocked(format!(
                    "the {word} of {image} {verb} not what the lock list holds -- {pronoun} \
                     SHA-256 is {taken}, and the lock list's {}: {remedy}",
                    held.sha256
                )));
            }
        }
    }
    Ok(())
}

/// The inputs of an image a build takes, and the version they make
/// ([`taken`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Taken {
    /// Each input of the image, with its moment, as the lock list or the
    /// record the build takes holds it.
    pub inputs: Vec<Input>,
    /// The version they make: their newest moment, or a record's version
    /// for a build from one; none where the build takes neither.
    pub version: Option<String>,
}

/// Every input of the image a build takes as `locking` says, with its
/// moment, and the version they make ([`version`]): of the lock list the
/// build leaves, `left`, for one that keeps it; of the lock list itself for
/// one held to it; of the record `recorded` names, its version the
/// record's, for a build from one (Q-328). None of either where the build
/// takes none of them.
#[must_use]
pub fn taken(locking: Option<&Locking>, left: Option<&Lock>, recorded: Option<&Recorded>) -> Taken {
    if let Some(recorded) = recorded {
        return Taken {
            inputs: recorded.inputs.clone(),
            version: Some(recorded.version.clone()),
        };
    }
    let Some(locking) = locking.filter(|locking| locking.current.is_some()) else {
        return Taken::default();
    };
    let inputs = left.unwrap_or(&locking.lock).inputs(&locking.image);
    let version = version(&inputs);
    Taken { inputs, version }
}

/// Why a build cannot take its inputs as the lock list names them.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not as locked: {0}")]
pub struct Unlocked(pub String);

/// What a build held to the lock list lets its programs install: every
/// package it pins for the image, by the SHA-256 of its `.deb`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admitted {
    /// The image, by its machine's name.
    pub image: String,
    /// The SHA-256 of every package the lock list pins for it.
    pub sha256: BTreeSet<String>,
}

/// What the programs of a build held to the lock list may install; none for
/// any other build, whose programs install what the indexes it verified
/// name.
#[must_use]
pub fn admitted(locking: Option<&Locking>) -> Option<Admitted> {
    locking
        .filter(|locking| locking.mode == Mode::Held)
        .map(|locking| Admitted {
            image: locking.image.clone(),
            sha256: locking
                .lock
                .pinned_for(&locking.image)
                .map(|package| package.sha256.clone())
                .collect(),
        })
}

/// What a build hears of the archive it installs from, and where it takes
/// the indexes and packages from: as an earlier build's record names it
/// ([`crate::recorded::heard`]); as the lock list names it; or, where
/// neither names one, as the archive is now -- asked of the build
/// machine's `mirrors`.
///
/// The lock list's state is taken as a record's is ([`in_state`]): from the
/// archive as it is now where that is still the same state -- its release
/// files each held to be no older than the lock list's, so that a mirror
/// behind it is passed over for Debian's network and named -- and otherwise
/// from snapshot.debian.org at it, each index and package from the mirrors
/// first while they still have the file ([`Origin::Pinned`]); and that the
/// archive has moved on is said, loudly where its security suite has
/// ([`behind`], Q-372). A lock list that names no state yet takes the
/// archive as it is now, and the build adds that state to it.
/// snapshot.debian.org's import of a state published a moment ago is
/// waited for as `patience` waits.
///
/// # Errors
///
/// A build from a record, as [`crate::recorded::heard`]; a build held to a
/// lock list whose configuration or atomos is another than the one it took
/// ([`taken_as_locked`], before anything is asked), that names no state, or
/// whose state cannot be had, as [`Unlocked`].
pub fn heard(
    (recorded, locking): (Option<&Recorded>, Option<&Locking>),
    (registry, cache): (&Registry, &Cache),
    (installs, mirrors): (bool, &Mirrors),
    fetch: Fetch<'_>,
    now: SystemTime,
    patience: &Patience,
) -> Result<(Heard, Origin, Option<Warning>), crate::build::Error> {
    taken_as_locked(locking)?;
    let locking = match (recorded, locking) {
        (None, Some(locking)) if installs => locking,
        _ => {
            let (heard, origin) = crate::recorded::heard(
                recorded,
                (registry, cache),
                (installs, mirrors),
                fetch,
                now,
                patience,
            )?;
            return Ok((heard, origin, None));
        }
    };
    let Some(state) = locking.lock.state() else {
        return match locking.mode {
            Mode::Kept => Ok((
                upstream::ask((registry, cache), true, (mirrors, &[]), fetch, now),
                Origin::Archive(mirrors.clone()),
                None,
            )),
            Mode::Held => Err(Unlocked(
                "this image installs packages, and the lock list names no state of the archive \
                 to install them from"
                    .to_owned(),
            )
            .into()),
        };
    };
    let (heard, origin, moved) = in_state(
        (&state, &locking.lock.releases, "the lock list names"),
        (registry, cache),
        mirrors,
        fetch,
        now,
        patience,
    )
    .map_err(|error| {
        Unlocked(format!(
            "the archive's state the lock list names: {}",
            atomos_error::said(&error)
        ))
    })?;
    let said = moved.and_then(|asked| behind(&locking.lock, &asked));
    Ok((heard, origin, said))
}

/// Whether a build that takes `taken` -- a record, or else a lock list, as
/// [`heard`] takes them -- may wait for snapshot.debian.org's import of the
/// archive's state ([`in_state`]): where it installs packages, and the one it
/// takes names a state. A build that names none asks the archive as it is
/// now, and never waits.
#[must_use]
pub fn waits((recorded, locking): (Option<&Recorded>, Option<&Locking>), installs: bool) -> bool {
    installs
        && match (recorded, locking) {
            (Some(recorded), _) => recorded
                .archive
                .as_ref()
                .is_some_and(|archive| archive.state.is_some()),
            (None, Some(locking)) => locking.lock.state().is_some(),
            (None, None) => false,
        }
}

/// The archive in the state a lock list or a record names -- `state`, the
/// digest of `releases` ([`upstream::state_of`]) -- and where the build
/// takes its indexes and packages from: the one decision of both ways
/// ([`heard`], [`crate::recorded::heard`]).
///
/// The archive is asked as any build asks it, of the build machine's `mirrors`
/// ([`upstream::ask_held`]), each release file held to be no older than
/// `releases` names it, as `by` says: a mirror behind that state is passed
/// over for Debian's network and named, as one that serves what its
/// signature refuses is. Where the archive is still in that state -- or did not
/// answer, and the cache remembers it in that state -- it is taken as it is
/// ([`Origin::Archive`]), its release files said as `releases` names them.
/// Where it has moved on, the state is taken from snapshot.debian.org
/// ([`upstream::recall`]), each index and package from the mirrors first while
/// they still have the file and else from the import ([`Origin::Pinned`]);
/// snapshot.debian.org's import of a state published a moment ago is waited for
/// as `patience` waits. What the archive answered is answered then as well, for
/// a caller that says it moved on ([`behind`]); and the places passed over are
/// heard either way.
///
/// Where the files come from changes nothing in what is trusted. Either way
/// every release file is verified with the keys its module carries -- as of
/// now from the archive, as of its import from snapshot.debian.org -- and
/// they make the named state: the archive's are taken only where the state
/// they make is that one, and snapshot.debian.org's are refused where it is
/// not. That state is the digest of every index's SHA-256 and size, which
/// each index is held to once unpacked ([`crate::index::read`]), as every
/// package is to the SHA-256 its index names; and of the release's own
/// suite's date, the build's moment. A suite signed again since, naming
/// every index as before, is the same state, its new date no input of the
/// build, and its release file is said as `releases` names it.
///
/// # Errors
///
/// Where the archive has moved on, why the named state cannot be had from
/// snapshot.debian.org ([`upstream::recall`]) -- after the wait, where its
/// import was waited for.
pub fn in_state(
    (state, releases, by): (&[u8; 32], &[ReleaseFile], &'static str),
    (registry, cache): (&Registry, &Cache),
    mirrors: &Mirrors,
    fetch: Fetch<'_>,
    now: SystemTime,
    patience: &Patience,
) -> Result<(Heard, Origin, Option<Asked>), upstream::Error> {
    let asked = upstream::ask_held((registry, cache), true, (mirrors, releases, by), fetch, now);
    if asked.asked.state() == Some(*state) {
        return Ok((
            as_named(asked, releases),
            Origin::Archive(mirrors.clone()),
            None,
        ));
    }
    let (mut heard, snapshot) = upstream::recall(registry, (state, releases), fetch, patience)?;
    heard.passed_over = asked.passed_over;
    Ok((
        heard,
        Origin::Pinned(mirrors.clone(), snapshot),
        Some(asked.asked),
    ))
}

/// `heard`, of the archive in the state `named` makes, with its release
/// files as `named` names them, taken from the archive. Debian signs the
/// updates and security suites again to keep them valid, naming every index
/// as before: no change of state, whose moment [`Lock::advanced`] keeps,
/// and no input of the build -- but a build that recorded the date it fetched would
/// record another archive than one built a minute before, as stage 3 found
/// twice. One state, one record.
fn as_named(mut heard: Heard, named: &[ReleaseFile]) -> Heard {
    if let Asked::Answered { releases, .. } | Asked::Remembered { releases, .. } = &mut heard.asked
    {
        *releases = named
            .iter()
            .map(|release| ReleaseFile {
                snapshot: None,
                ..release.clone()
            })
            .collect();
    }
    heard
}

/// What a build of a lock list the archive has moved on from has to say
/// (Q-372): which suites moved -- the security suite above all, whose
/// updates the image then lacks -- and how to raise it. Nothing where the
/// archive did not answer: whether it moved is not known.
#[must_use]
pub fn behind(lock: &Lock, asked: &Asked) -> Option<Warning> {
    let Asked::Answered {
        source, releases, ..
    } = asked
    else {
        return None;
    };
    let moved = moved(&lock.releases, releases);
    let suites: Vec<&str> = moved.iter().filter_map(|path| suite_of(path)).collect();
    let security = suites.iter().any(|suite| suite.ends_with("-security"));
    let what = if security {
        "security updates published since are not in this image"
    } else {
        "what was published there since is not in this image"
    };
    Some(Warning::new(
        &warnings::LOCK_BEHIND_ARCHIVE,
        format!(
            "the lock list is behind {source}: {} moved since it was resolved, and the image is \
             built as it was then -- {what}. `atomos lock update` raises it to the archive as it \
             is now",
            atomos_yaml::near::listed(&suites)
        ),
    ))
}

/// Whether the image a build made holds what the lock list pins for it, and
/// the lock list as the build leaves it: for a build held to it, nothing
/// else, or refused; for a build that keeps it, the image as installing what
/// it holds -- each package the indexes it verified name -- and as downloading `downloads`, the files its steps were
/// pinned to ([`crate::download`]), with the archive's state it was built
/// on where the lock list named none, and the image's configuration and
/// the atomos that built it as they are now ([`Locking::current`]) -- each
/// input's moment as [`Lock::advanced`] takes it from the lock list as the
/// build took it, the own moment of one that has none being the newest of
/// those that have one ([`Lock::dated`]): no moment is read from a clock.
/// Asked once the steps have run, before anything is packed.
///
/// A package the indexes do not name -- one atomos built, such as
/// `atomos-openzfs` -- is pinned by what it was built from, and not here.
///
/// # Errors
///
/// For a build held to the lock list, [`Unlocked`] naming the first package
/// or download that differs.
pub fn held(
    locking: Option<&Locking>,
    (tree, built): (&Rootfs, &[Built]),
    catalogue: &Catalogue,
    (asked, downloads): (&Asked, &BTreeMap<String, Pin>),
) -> Result<Option<Lock>, Unlocked> {
    let Some(locking) = locking else {
        return Ok(None);
    };
    let holds: Vec<Pinned> = crate::manifest::installed(tree, catalogue, built)
        .map_err(|error| Unlocked(atomos_error::said(&error)))?
        .into_iter()
        .filter_map(|package| {
            let size = catalogue
                .entry(&package.name, &package.version, &package.architecture)
                .map_or(0, |entry| entry.size);
            Some(Pinned {
                sha256: package.sha256?,
                path: package.path?,
                size,
                name: package.name,
                version: package.version,
                architecture: package.architecture,
                images: BTreeSet::new(),
            })
        })
        .collect();
    let image = &locking.image;
    if locking.mode == Mode::Held {
        let pinned: Vec<&Pinned> = locking.lock.pinned_for(image).collect();
        if let Some(more) = holds
            .iter()
            .find(|held| !pinned.iter().any(|pinned| pinned.same_file(held)))
        {
            return Err(Unlocked(format!(
                "the image holds {}, which the lock list does not pin for {image}",
                more.said()
            )));
        }
        if let Some(less) = pinned
            .iter()
            .find(|pinned| !holds.iter().any(|held| held.same_file(pinned)))
        {
            return Err(Unlocked(format!(
                "the lock list pins {} for {image}, which the image does not hold",
                less.said()
            )));
        }
        // What a step downloads it pins, or the step was refused before it
        // was keyed ([`crate::download`]); what it pins no step downloads.
        if let Some(unused) = locking.lock.downloads.iter().find(|pinned| {
            pinned.images.contains(image) && downloads.get(&pinned.name) != Some(&pinned.pin)
        }) {
            return Err(Unlocked(format!(
                "the lock list pins {} for {image}, which no step of the image downloads",
                unused.said()
            )));
        }
        return Ok(None);
    }
    let mut lock = locking.lock.clone();
    lock.pin(image, holds);
    if lock.releases.is_empty()
        && let Some(archive) = crate::manifest::Archive::of(asked)
    {
        lock.archived(archive.releases);
    }
    // An input with no moment of its own is as new as the newest that has
    // one -- never the build's clock (D-20261223-0641-3) -- which
    // `Lock::advanced` gives it once the inputs that have one are advanced:
    // so the same inputs on the same lock list are the same lock list,
    // wherever and whenever they are built.
    if let Some(current) = &locking.current {
        let dated = lock.dated();
        lock = lock.built_by(&current.atomos, current.committed.unwrap_or(dated));
    }
    let dated = lock.dated();
    lock.pin_downloads(image, downloads, dated);
    if let Some(current) = &locking.current {
        for kind in Kind::ALL {
            lock = match current.digest(kind) {
                Some(digest) => lock.with(kind, image, digest, dated),
                None => lock.without(kind, image),
            };
        }
    }
    Ok(Some(lock.advanced(&locking.lock)))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{Error, Lock, Malformed, Pinned, as_named, plain, read, sha256, under};
    use crate::upstream::{Asked, Heard, Named, ReleaseFile};

    #[test]
    fn an_answer_is_recorded_with_the_named_release_files_and_nothing_else_is_touched() {
        let release = |date| ReleaseFile {
            path: "debian-security/dists/trixie-security/InRelease".to_owned(),
            date,
            indexes: Vec::new(),
            snapshot: None,
        };
        let lock = Lock::of(vec![release(1)], Vec::new());
        let heard = |asked| Heard {
            asked,
            unkept: None,
            indexes: Vec::new(),
            passed_over: Vec::new(),
        };
        // The archive asked now, or remembered where it did not answer: as
        // the lock list names it, signed a day earlier.
        let remembered = as_named(
            heard(Asked::Remembered {
                source: "Debian's archive".to_owned(),
                state: [7; 32],
                releases: vec![release(86_401)],
                since: std::time::SystemTime::UNIX_EPOCH,
                why: "offline".to_owned(),
            }),
            &lock.releases,
        );
        let Asked::Remembered { releases, .. } = remembered.asked else {
            panic!("{:?}", remembered.asked);
        };
        assert_eq!(releases, [release(1)]);
        // A record's, as a build from a record took it from an import of
        // snapshot.debian.org: taken from the archive, from no import.
        let imported = ReleaseFile {
            snapshot: Some(
                "https://snapshot.debian.org/archive/debian-security/20261007T090000Z".to_owned(),
            ),
            ..release(1)
        };
        let answered = as_named(
            heard(Asked::Answered {
                source: "Debian's archive".to_owned(),
                state: [7; 32],
                releases: vec![release(86_401)],
            }),
            &[imported],
        );
        let Asked::Answered { releases, .. } = answered.asked else {
            panic!("{:?}", answered.asked);
        };
        assert_eq!(releases, [release(1)]);
        // What names no release files is left as it was.
        assert_eq!(
            as_named(heard(Asked::Nothing), &lock.releases).asked,
            Asked::Nothing
        );
    }

    #[test]
    fn a_field_is_one_word_of_printable_characters() {
        assert!(plain("libc6"));
        assert!(plain("2.41-12+deb13u1"));
        for not in ["", "a b", "a\tb", "a\u{7f}", "\u{a0}"] {
            assert!(!plain(not), "{not:?}");
        }
        assert_eq!(sha256(&"a".repeat(64)), Some("a".repeat(64).as_str()));
        for not in ["A".repeat(64), "a".repeat(63), "g".repeat(64)] {
            assert_eq!(sha256(&not), None, "{not}");
        }
    }

    #[test]
    fn an_archive_s_files_are_found_by_its_name() {
        assert!(under(
            "debian-security/pool/updates/a.deb",
            "debian-security"
        ));
        assert!(!under("debian-securityx/a.deb", "debian-security"));
        assert!(!under("debian/pool/a.deb", "debian-security"));
    }

    // Requirement Q-635 Q2: the lock list keeps paths below the archive's
    // root, never a host. Technique: equivalence classes (a path; an
    // address; a path leaving the archive) for both kinds of line; oracle:
    // decision 0357.
    #[test]
    fn a_lock_list_names_paths_and_refuses_an_address_where_a_path_belongs() {
        let lock = Lock::of(
            vec![release()],
            vec![Pinned {
                name: "vim".to_owned(),
                version: "2:9.1".to_owned(),
                architecture: "amd64".to_owned(),
                sha256: "1".repeat(64),
                size: 7,
                path: "debian/pool/main/v/vim/vim.deb".to_owned(),
                images: BTreeSet::from(["gw".to_owned()]),
            }],
        );
        let written = lock.text();
        assert!(
            written.contains("\nrelease debian/dists/trixie/InRelease 1795252544 1795252544\n"),
            "{written}"
        );
        assert!(
            written.contains(" 7 debian/pool/main/v/vim/vim.deb gw\n"),
            "{written}"
        );
        assert_eq!(read(&written), Ok(lock));
        for (from, to) in [
            (
                "release debian/dists/trixie/InRelease",
                "release http://deb.debian.org/debian/dists/trixie/InRelease",
            ),
            (
                "release debian/dists/trixie/InRelease",
                "release ../dists/trixie/InRelease",
            ),
            (
                " debian/pool/main/v/vim/vim.deb ",
                " http://mirror.test/debian/pool/main/v/vim/vim.deb ",
            ),
            (
                " debian/pool/main/v/vim/vim.deb ",
                " debian/pool/../../etc/passwd ",
            ),
        ] {
            let changed = written.replacen(from, to, 1);
            let line = changed
                .lines()
                .position(|line| line.contains(to.trim()))
                .expect("changed")
                + 1;
            assert_eq!(
                read(&changed),
                Err(Error::Malformed {
                    line,
                    why: Malformed::Path
                }),
                "{to}"
            );
        }
    }

    fn release() -> ReleaseFile {
        ReleaseFile {
            path: "debian/dists/trixie/InRelease".to_owned(),
            date: 1_795_252_544,
            indexes: vec![Named {
                path: "main/binary-amd64/Packages".to_owned(),
                sha256: Some("ab".repeat(32)),
                size: Some(56),
            }],
            snapshot: None,
        }
    }

    #[test]
    fn an_index_named_by_half_is_written_as_absent_as_the_state_counts_it() {
        let mut half = release();
        half.indexes[0].size = None;
        let lock = Lock::of(vec![half], Vec::new());
        assert!(
            lock.text()
                .contains("\nindex main/binary-amd64/Packages absent\n"),
            "{}",
            lock.text()
        );
        // And reads back as one named by neither, which is the same state.
        let read = read(&lock.text()).expect("it reads");
        assert_eq!(read.state(), lock.state());
    }

    #[test]
    fn a_package_pinned_twice_is_one_installed_by_the_images_of_both() {
        let package = |image: &str| Pinned {
            name: "vim".to_owned(),
            version: "2:9.1".to_owned(),
            architecture: "amd64".to_owned(),
            sha256: "1".repeat(64),
            size: 7,
            path: "debian/pool/main/v/vim/vim.deb".to_owned(),
            images: BTreeSet::from([image.to_owned()]),
        };
        let lock = Lock::of(Vec::new(), vec![package("gw"), package("nas")]);
        assert_eq!(lock.packages().len(), 1);
        assert_eq!(
            lock.packages()[0].images,
            BTreeSet::from(["gw".to_owned(), "nas".to_owned()])
        );
        assert_eq!(read(&lock.text()), Ok(lock));
    }

    #[test]
    fn a_line_after_the_last_or_one_short_is_not_as_atomos_writes_it() {
        let lock = Lock::of(
            Vec::new(),
            vec![Pinned {
                name: "vim".to_owned(),
                version: "2:9.1".to_owned(),
                architecture: "amd64".to_owned(),
                sha256: "1".repeat(64),
                size: 7,
                path: "debian/pool/main/v/vim/vim.deb".to_owned(),
                images: BTreeSet::from(["gw".to_owned()]),
            }],
        );
        let written = lock.text();
        // A comment of somebody's own after the last line.
        assert_eq!(
            read(&format!("{written}# mine\n")),
            Err(Error::Unordered {
                line: written.lines().count() + 1
            })
        );
        // The last line without its end.
        assert_eq!(
            read(written.trim_end()),
            Err(Error::Unordered {
                line: written.lines().count()
            })
        );
        // Nothing at all: not even the header.
        assert_eq!(read(""), Err(Error::Unordered { line: 1 }));
    }
}
