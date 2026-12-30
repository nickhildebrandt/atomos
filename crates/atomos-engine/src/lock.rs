// SPDX-License-Identifier: Apache-2.0

//! The project's lock list: every package its images install, pinned, and
//! the state of Debian's archive they were resolved against -- stage 2 of
//! [the packages](../../../docs/build/packages.md#2-which-packages-resolved-once-into-a-lock-list).
//!
//! It is a file beside the project's, `atomos.project.lock`, kept in the
//! project's repository, so that a build is reproducible from the repository
//! alone: each release file of the archive by what its state is made of,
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
//! - **A build takes it by default.** The archive is the state it names --
//!   from the archive as it is now where that is the same state, and from
//!   snapshot.debian.org at that state where it has moved on
//!   ([`heard`]). The steps' result is kept under that state, so the same lock list is the
//!   same inputs, and a build of it the same keys.
//! - **What a build installs or downloads beyond it** is added to it and
//!   said ([`Mode::Kept`]); a build held to it (`--locked`, [`Mode::Held`])
//!   refuses the package step that asks for it ([`admitted`]), the step whose
//!   download it does not pin ([`crate::download`]), and the image that holds
//!   anything else ([`held`]).
//! - **It is raised** to the archive and the publishers as they are now by
//!   `atomos lock update`, which builds every image of the project against
//!   them and writes it again: its diff is the review ([`Lock::changes`]).
//!
//! The file is plain text, a line a fact, in one order -- the release files
//! as the build asks them, the downloads by name, the packages by name,
//! version and architecture --
//! so that a change of what is pinned is a change of its lines and nothing
//! else. [`read`] takes only that order, and what it reads it writes back
//! byte for byte ([`Lock::text`]). Like every file atomos writes and reads
//! back, it carries no version (§13a).

use std::collections::{BTreeMap, BTreeSet};
use std::time::SystemTime;

use atomos_composition::identifiers::Kept;
use atomos_composition::realise::Identifiers;
use atomos_config::warnings::{self, Warning};
use atomos_modulekit::download::{self, Pin};
use atomos_modulekit::packages::Built;
use atomos_modulekit::registry::Registry;
use atomos_modulekit::rootfs::Rootfs;
use atomos_objects::Name;

use crate::index::Catalogue;
use crate::mirror::{Mirrors, suite_of};
use crate::recorded::{Origin, Recorded};
use crate::snapshot::Patience;
use crate::store::Cache;
use crate::upstream::{self, Asked, Fetch, Heard, Named, ReleaseFile};

/// What the file says first, for whoever opens it: what it is, and who
/// writes it. It names the packages alone, and stays as it is: a header
/// changed is every lock list on disk refused -- `atomos lock update`'s own
/// reading among them, which could then not write it again -- and the
/// oracles' environment, named by its list's digest, laid out again.
const HEADER: &str = "\
# atomos.project.lock: every package the images of this project install, by
# version and SHA-256, and the state of Debian's archive they were resolved
# against. Written by atomos -- a build adds what it installs, `atomos lock
# update` raises it to the archive as it is now -- and kept in the project's
# repository. Not edited by hand.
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
        "a line that is none of `archive`, `release`, `index`, `download`, `package`, \
         `account` and `group`"
    )]
    Unknown,
    /// An account's or a group's name that is no name an account takes.
    #[error("an account's or a group's name that is no name of an account")]
    Account,
    /// One identifier kept for two accounts or two groups of an image.
    #[error("an identifier kept for two accounts or two groups of one image")]
    Doubled,
    /// A field that is empty, or holds white space or a control character.
    #[error("a field that is empty, or holds white space or a control character")]
    Field,
    /// A SHA-256 that is not one.
    #[error("a SHA-256 that is not sixty-four lower-case hexadecimal digits")]
    Digest,
    /// A number that is not one.
    #[error("a number that is not one")]
    Number,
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
    /// The archive's state said twice.
    #[error("an `archive` line said a second time")]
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

/// A project's lock list.
///
/// Its downloads and packages are kept in the order the file writes them --
/// the downloads by name, the packages by name, version and architecture,
/// each once -- which is why it is a type of its own rather than a record.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Lock {
    releases: Vec<ReleaseFile>,
    downloads: Vec<Download>,
    packages: Vec<Pinned>,
    /// The identifiers each declared account and group of an image was
    /// given, by image: kept, so that the accounts' owner gives them to
    /// their names again and to no other (REQ-PERM-185, REQ-RESOURCE-60).
    accounts: BTreeMap<String, Kept>,
}

impl Lock {
    /// A lock list of these: the archive's release files in the order the
    /// build asks them, and every package -- one pinned twice is one,
    /// installed by the images of both.
    #[must_use]
    pub fn of(releases: Vec<ReleaseFile>, packages: Vec<Pinned>) -> Self {
        let mut lock = Self {
            releases,
            downloads: Vec::new(),
            packages: Vec::with_capacity(packages.len()),
            accounts: BTreeMap::new(),
        };
        for package in packages {
            lock.insert(package);
        }
        lock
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
    /// and add its images to it.
    fn insert_download(&mut self, download: Download) {
        match self
            .downloads
            .binary_search_by(|pinned| pinned.name.cmp(&download.name))
        {
            Ok(at) => {
                let pinned = &mut self.downloads[at];
                pinned.images.extend(download.images);
                pinned.pin = download.pin;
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
    /// the newer word stands, for both.
    pub fn pin_downloads<'a>(
        &mut self,
        image: &str,
        pins: impl IntoIterator<Item = (&'a String, &'a Pin)>,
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

    /// The identifiers each declared account and group of `image` was
    /// given, as the lock list keeps them: none for an image no build kept
    /// any of.
    #[must_use]
    pub fn ids_of(&self, image: &str) -> Kept {
        self.accounts.get(image).cloned().unwrap_or_default()
    }

    /// The image `image` as giving its declared accounts and groups the
    /// identifiers `kept` and no others: one no longer declared goes, and
    /// is given anew if it comes back.
    pub fn keep_ids(&mut self, image: &str, kept: Kept) {
        if kept.is_empty() {
            self.accounts.remove(image);
        } else {
            self.accounts.insert(image.to_owned(), kept);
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
    /// accounts' ids, and nothing of any other image's: each image's as its
    /// own build left it, where the machines of a project are built at once
    /// and each began from the lock list as it was then (roadmap M15.50).
    /// The archive's state is this one's, or `built`'s where this names
    /// none. None where both name one and they differ: the image was built
    /// from a state of the archive this lock list does not name.
    #[must_use]
    pub fn with_image_of(mut self, image: &str, built: &Self) -> Option<Self> {
        match (self.state(), built.state()) {
            (Some(here), Some(there)) if here != there => return None,
            (None, _) => self.releases.clone_from(&built.releases),
            (Some(_), _) => {}
        }
        self.pin(image, built.pinned_for(image).cloned().collect());
        let downloads = (built.downloads.iter())
            .filter(|download| download.images.contains(image))
            .map(|download| (&download.name, &download.pin));
        self.pin_downloads(image, downloads);
        self.keep_ids(image, built.ids_of(image));
        Some(self)
    }

    /// The same, with each release file `earlier` names as this one does --
    /// its state the same -- as `earlier` names it: a release file signed
    /// again to stay valid, naming every index as before, is no change, and
    /// its new date would be one in the file every day.
    #[must_use]
    pub fn settled(mut self, earlier: &Self) -> Self {
        for release in &mut self.releases {
            if let Some(kept) = earlier
                .releases
                .iter()
                .find(|kept| kept.path == release.path && kept.lines() == release.lines())
            {
                release.clone_from(kept);
            }
        }
        self
    }

    /// The lock list as it is written: its header, then a line a fact.
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = String::from(HEADER);
        let mut line = |words: &[&str]| {
            text.push_str(&words.join(" "));
            text.push('\n');
        };
        if let Some(state) = self.state() {
            line(&["archive", &atomos_hexadecimal::encode(state)]);
        }
        for release in &self.releases {
            line(&["release", &release.path, &release.date.to_string()]);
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
            let mut words = vec![
                "download",
                &download.name,
                &download.pin.url,
                &download.pin.sha256,
                &size,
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
        for (image, kept) in &self.accounts {
            for (name, identifiers) in kept.accounts() {
                let (uid, gid) = (identifiers.uid.to_string(), identifiers.gid.to_string());
                line(&["account", image, name.text(), &uid, &gid]);
            }
            for (name, gid) in kept.groups() {
                line(&["group", image, name.text(), &gid.to_string()]);
            }
        }
        text
    }

    /// What changed from this lock list to `later`: what a person reviews
    /// before it is taken.
    #[must_use]
    pub fn changes(&self, later: &Self) -> Changes {
        let security = security_roots(&later.releases);
        let mut changes = Changes {
            moved: moved(&self.releases, &later.releases),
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
    /// Each release file, by its address, whose state is another -- or that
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
        self.moved.is_empty()
            && self.upgraded.is_empty()
            && self.added.is_empty()
            && self.removed.is_empty()
            && self.moved_between_images.is_empty()
            && self.downloads.is_empty()
    }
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

/// The download a `download` line, `number`, pins -- its name, address,
/// SHA-256 and size, and the `images` that download it -- where it follows
/// what `lock` holds already as [`Lock::text`] writes it.
fn pinned(
    lock: &Lock,
    [name, url, hash, size]: [&str; 4],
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
    match words.as_slice() {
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
        ["release", path, date] => lock.releases.push(ReleaseFile {
            path: placed(path).ok_or(malformed(Malformed::Path))?,
            date: date.parse().map_err(|_| malformed(Malformed::Number))?,
            indexes: Vec::new(),
            snapshot: None,
        }),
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
        ["download", name, url, hash, size, images @ ..] if !images.is_empty() => {
            lock.downloads
                .push(pinned(lock, [name, url, hash, size], images, number)?);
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
            let package = Pinned {
                name: (*name).to_owned(),
                version: (*version).to_owned(),
                architecture: (*architecture).to_owned(),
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
            lock.packages.push(package);
        }
        ["account", image, name, uid, gid] => {
            let identifiers = Identifiers {
                uid: uid.parse().map_err(|_| malformed(Malformed::Number))?,
                gid: gid.parse().map_err(|_| malformed(Malformed::Number))?,
            };
            let name = Name::read(name).map_err(|_| malformed(Malformed::Account))?;
            // Each once, in their order: what [`Lock::text`] writes, which
            // [`as_written`] holds the whole file to.
            let kept = lock.accounts.remove(*image).unwrap_or_default();
            let kept = kept
                .account(name, identifiers)
                .map_err(|_| malformed(Malformed::Doubled))?;
            lock.accounts.insert((*image).to_owned(), kept);
        }
        ["group", image, name, gid] => {
            let gid = gid.parse().map_err(|_| malformed(Malformed::Number))?;
            let name = Name::read(name).map_err(|_| malformed(Malformed::Account))?;
            let kept = lock.accounts.remove(*image).unwrap_or_default();
            let kept = kept
                .group(name, gid)
                .map_err(|_| malformed(Malformed::Doubled))?;
            lock.accounts.insert((*image).to_owned(), kept);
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
/// lock list that names no state, or a lock list's state that cannot be
/// had, as [`Unlocked`].
pub fn heard(
    (recorded, locking): (Option<&Recorded>, Option<&Locking>),
    (registry, cache): (&Registry, &Cache),
    (installs, mirrors): (bool, &Mirrors),
    fetch: Fetch<'_>,
    now: SystemTime,
    patience: &Patience,
) -> Result<(Heard, Origin, Option<Warning>), crate::build::Error> {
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
/// as before: no change of state, as [`Lock::settled`] keeps it, and no
/// input of the build -- but a build that recorded the date it fetched would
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
/// on where the lock list named none. Asked once the steps have run, before
/// anything is packed.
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
    lock.pin_downloads(image, downloads);
    if lock.releases.is_empty()
        && let Some(archive) = crate::manifest::Archive::of(asked)
    {
        lock.releases = archive.releases;
    }
    Ok(Some(lock))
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
            written.contains("\nrelease debian/dists/trixie/InRelease 1795252544\n"),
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
