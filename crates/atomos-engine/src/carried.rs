// SPDX-License-Identifier: Apache-2.0

//! One build in every image ([decision 0318]): what images carry, held to
//! one build of each thing they share.
//!
//! A program or a library is compiled once, and every image that carries it
//! carries those bytes: an image differs from another by what it carries and
//! by its configuration, never by a second build of the same thing. Each
//! image's record ([`crate::manifest`]) names what it carries -- every
//! package of its system and of its initramfs, by name, version and
//! architecture, with the SHA-256 of its `.deb` and what it was built from;
//! and every file atomos laid itself, by the thing it belongs to, its place
//! and its SHA-256 -- and [`Concordance::of`] reads the records of several
//! images together: one thing at one version is one content from one origin
//! wherever it is, or the concordance is refused, naming each build and the
//! images that carry it.
//!
//! A [`Concordance`] is made by nothing else, so one that exists is the
//! proof for every thing it lists: [`Entry::images`] says which images carry
//! it. A package no checksum names proves nothing, and is listed apart
//! ([`Concordance::unverified`]). A program or an object atomos lays is one
//! thing wherever it lays it -- were `atomos-init`, laid at `/init` in the
//! initramfs, laid into the system as well, both would be one build -- since
//! it is one file, built once. An image may carry a part of a tree atomos
//! lays -- a kiosk's settings schemas without the rest of the Desktop's
//! data -- since each file of a tree is a thing of its own.
//!
//! **What a project signs.** What a build signs with the project's own keys
//! -- the OpenZFS modules it builds, under the Secure Boot db key every
//! machine of the project shares (Q-405) -- carries the project's signature:
//! the same build, signed by another project, is other bytes (0318 point 4).
//! So a package atomos built is a thing of the key it was signed under
//! ([`ProjectKey`], part of its [`Identity`]): held to one build among the
//! images of that key, and in another project's images to one origin
//! alone -- what its bytes are there is that project's, and its record names
//! no digest of its build before the signature, so a second build of it
//! from the same source passes unseen until one does (roadmap M15.131,
//! where the ruling's digest is met). Every other thing -- a
//! package of an archive, a program, an object or a file atomos laid --
//! carries nothing of a project, and is one build in the images of every
//! project (the coordinator, 2026-12-23: compared without their signatures
//! and keys, by the digest alone); and a package atomos built is never the
//! package of an archive of the same name and version, under any key.
//!
//! **The images of a run.** Every image a run's acceptance tests build that
//! is joined to it joins one concordance, however many processes the run's
//! tests are: each
//! build enters what its image carries ([`Carried::summary`]) as a file of
//! its own into the run's directory, and only then reads every file there
//! ([`Concordance::entered`]). Of any two builds, whichever reads later finds
//! the other's file, written before the earlier one read, so that two builds
//! of one thing are found by the later at the latest, and fail it, naming
//! the image that carries the other ([`Concordance::joined`]).
//!
//! [decision 0318]: ../../../docs/decisions/0318-one-build-for-every-image.md

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::manifest::{Kind, Package, Unread, digest};

/// The Secure Boot db key the machines of one project are signed under
/// (Q-405), by the SHA-256 of its certificate in DER: what a build signs
/// with it is that project's bytes (decision 0318 point 4).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProjectKey(String);

impl ProjectKey {
    /// The key whose certificate, in DER, is `certificate`.
    #[must_use]
    pub fn of_certificate(certificate: &[u8]) -> Self {
        Self(digest(certificate))
    }
}

impl fmt::Display for ProjectKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "the db key of the certificate {}", self.0)
    }
}

/// What one thing is, wherever it is carried: the name and the version a
/// build gives it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum Identity {
    /// A package, by its name, its version and its architecture.
    Package {
        /// Its name.
        name: String,
        /// Its version, as Debian writes it.
        version: String,
        /// The architecture it is built for, or `all`.
        architecture: String,
        /// For a package atomos built, the key of the project whose build
        /// signed it: the same build under another project's key is another
        /// thing. None for a package of an archive, the same bytes in every
        /// project's images.
        signed: Option<ProjectKey>,
    },
    /// What atomos laid itself -- a program of its workspace, an object a
    /// step compiled from its source, or a file of a tree of its data -- by
    /// the thing it is or belongs to, at the version and commit of the atomos
    /// that laid it (decision 0068): what the workspace was at that commit.
    Laid {
        /// The thing it is or belongs to, as the record names it.
        thing: String,
        /// What that thing is.
        kind: Kind,
        /// For a file of a tree, its place, from the root of the part of the
        /// image it is in. None for a program or an object: one file, the
        /// one build of it wherever it is laid.
        path: Option<String>,
        /// The version of the atomos that laid it.
        atomos: String,
        /// The commit that atomos was built from; none where it did not
        /// know it.
        commit: Option<String>,
    },
}

impl fmt::Display for Identity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Package {
                name,
                version,
                architecture,
                signed,
            } => write!(
                formatter,
                "the package {name} {version} ({architecture}){}",
                signed
                    .as_ref()
                    .map_or_default(|key| format!(" signed under {key}"))
            ),
            Self::Laid {
                thing,
                kind,
                path,
                atomos,
                commit,
            } => write!(
                formatter,
                "{}the {} {thing} of atomos {atomos} ({})",
                path.as_deref().map_or_default(|path| format!("{path} of ")),
                kind.word(),
                commit.as_deref().unwrap_or("commit unknown")
            ),
        }
    }
}

impl Identity {
    /// The thing, under no project's key: what a package atomos built is
    /// in every project's images, its origin one wherever its bytes are
    /// each project's.
    #[must_use]
    pub fn unsigned(&self) -> Self {
        match self {
            Self::Package {
                name,
                version,
                architecture,
                ..
            } => Self::Package {
                name: name.clone(),
                version: version.clone(),
                architecture: architecture.clone(),
                signed: None,
            },
            Self::Laid { .. } => self.clone(),
        }
    }
}

/// What a thing was built from.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum Origin {
    /// A source package, by its name and version, as dpkg keeps it: what
    /// Debian built the package from, wherever its `.deb` was fetched.
    Source {
        /// Its name.
        name: String,
        /// Its version.
        version: String,
    },
    /// The source atomos built the package from, by its address, which its
    /// module pins by its digest (Q-084).
    Built(String),
}

impl fmt::Display for Origin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Source { name, version } => {
                write!(formatter, "the source package {name} {version}")
            }
            Self::Built(address) => write!(formatter, "atomos's build of {address}"),
        }
    }
}

/// One build of a thing: what its bytes are, and what it was built from.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Build {
    /// The SHA-256 of its bytes: a package's `.deb`, a file atomos laid.
    pub sha256: String,
    /// What it was built from, as the record names it. None for a file
    /// atomos laid, which is built from its workspace at the commit its
    /// [`Identity`] names, and for a package whose record names neither.
    pub origin: Option<Origin>,
}

impl fmt::Display for Build {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.origin {
            Some(origin) => write!(formatter, "{} from {origin}", self.sha256),
            None => formatter.write_str(&self.sha256),
        }
    }
}

/// What one image carries, as its record names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Carried {
    /// The image: by its configuration's name, as [`Carried::read`] names
    /// it, which whoever joins it to other images may name further -- a run
    /// of the acceptance tests by the version and the test that built it.
    pub image: String,
    /// Every thing it carries with its build: its system's packages, its
    /// initramfs's, and every file atomos laid, wherever in the image it is.
    pub things: Vec<(Identity, Build)>,
    /// Every package it carries that no checksum names (Q-084): carried, but
    /// no proof of any build.
    pub unverified: Vec<Identity>,
}

/// The fields of a record [`Carried::read`] reads, and no other.
#[derive(Deserialize)]
struct Record {
    configuration: String,
    atomos: String,
    commit: Option<String>,
    packages: Vec<Package>,
    initramfs: Vec<Package>,
    laid: Vec<Laid>,
}

/// One thing a record says atomos laid.
#[derive(Deserialize)]
struct Laid {
    name: String,
    kind: Kind,
    files: Vec<File>,
}

/// One file of a thing atomos laid.
#[derive(Deserialize)]
struct File {
    path: String,
    sha256: String,
}

impl Carried {
    /// What the image whose record is `text` carries, signed under `key`,
    /// its project's: the key of every package of it atomos built.
    ///
    /// # Errors
    ///
    /// [`Unread`] for text that is no record of a build.
    pub fn read(text: &str, key: &ProjectKey) -> Result<Self, Unread> {
        let record: Record = serde_json::from_str(text).map_err(|error| Unread {
            why: atomos_error::said(&error),
        })?;
        let mut things = Vec::new();
        let mut unverified = Vec::new();
        for package in record.packages.into_iter().chain(record.initramfs) {
            let origin = match (package.built_from, package.source) {
                (Some(address), _) => Some(Origin::Built(address)),
                (None, Some(source)) => Some(Origin::Source {
                    name: source.name,
                    version: source.version,
                }),
                (None, None) => None,
            };
            let identity = Identity::Package {
                name: package.name,
                version: package.version,
                architecture: package.architecture,
                signed: matches!(origin, Some(Origin::Built(_))).then(|| key.clone()),
            };
            match package.sha256 {
                Some(sha256) => things.push((identity, Build { sha256, origin })),
                None => unverified.push(identity),
            }
        }
        for laid in record.laid {
            for file in laid.files {
                things.push((
                    Identity::Laid {
                        thing: laid.name.clone(),
                        kind: laid.kind,
                        path: (laid.kind == Kind::Tree).then_some(file.path),
                        atomos: record.atomos.clone(),
                        commit: record.commit.clone(),
                    },
                    Build {
                        sha256: file.sha256,
                        origin: None,
                    },
                ));
            }
        }
        Ok(Self {
            image: record.configuration,
            things,
            unverified,
        })
    }

    /// What the image carries, as one line of JSON: what a build enters into
    /// its run's directory ([`Concordance::entered`]), and
    /// [`Carried::read_summary`] reads back as it was.
    #[must_use]
    pub fn summary(&self) -> String {
        // A struct of strings, enums of strings and vectors of them, which
        // JSON writes whatever they hold.
        serde_json::to_string(self).unwrap_or_default()
    }

    /// What an image carries, from its [`Carried::summary`].
    ///
    /// # Errors
    ///
    /// [`Unsummarised`] for text that is no summary.
    pub fn read_summary(text: &str) -> Result<Self, Unsummarised> {
        serde_json::from_str(text).map_err(|error| Unsummarised {
            why: atomos_error::said(&error),
        })
    }
}

/// Why text is no [`Carried::summary`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("it is not what an image carries, as a build enters it: {why}")]
pub struct Unsummarised {
    /// What the reader said.
    pub why: String,
}

/// One thing of a [`Concordance`]: its one build, and the images that carry
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its build.
    pub build: Build,
    /// Every image that carries it, by its name.
    pub images: BTreeSet<String>,
}

/// Every thing images carry, each one build: made only by
/// [`Concordance::of`] and those that judge through it, which refuse images
/// that carry two builds of one thing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Concordance {
    /// Each thing by what it is.
    entries: BTreeMap<Identity, Entry>,
    /// Each package no checksum names, with the images that carry it.
    unverified: BTreeMap<Identity, BTreeSet<String>>,
}

/// The directory of a run's directory each image the run builds is entered
/// into ([`Concordance::entered`]).
pub const RUN_DIRECTORY: &str = "concordance";

/// The ending of a file of the concordance's directory: one image each.
const ENTERED: &str = ".json";

/// How many files this process has begun to write into a run's directory:
/// each its own name while it is written.
static TURN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

impl Concordance {
    /// What `images` carry, each thing one build wherever it is: the same
    /// bytes from the same origin in every image that carries it, and in
    /// every part of one image -- its system and its initramfs.
    ///
    /// # Errors
    ///
    /// [`Diverged`], naming every thing carried as more than one build, each
    /// build with the images that carry it.
    pub fn of(images: &[Carried]) -> Result<Self, Diverged> {
        let mut builds: BTreeMap<&Identity, BTreeMap<&Build, BTreeSet<&str>>> = BTreeMap::new();
        let mut unverified: BTreeMap<Identity, BTreeSet<String>> = BTreeMap::new();
        for carried in images {
            for (identity, build) in &carried.things {
                builds
                    .entry(identity)
                    .or_default()
                    .entry(build)
                    .or_default()
                    .insert(&carried.image);
            }
            for identity in &carried.unverified {
                unverified
                    .entry(identity.clone())
                    .or_default()
                    .insert(carried.image.clone());
            }
        }
        let mut entries = BTreeMap::new();
        let mut divergences = Vec::new();
        // Each thing under one project's key, or under none, one build; and
        // a package atomos built under several keys -- or beside a package
        // of the same name and version under none -- one origin, its bytes
        // being each project's (0318 point 4).
        let mut unsigned: BTreeMap<Identity, (usize, BTreeMap<&Build, BTreeSet<&str>>)> =
            BTreeMap::new();
        for (identity, each) in &builds {
            let (keys, merged) = unsigned.entry(identity.unsigned()).or_default();
            *keys += 1;
            for (build, images) in each {
                merged.entry(build).or_default().extend(images);
            }
        }
        // A thing whose builds under every key are of more than one origin
        // is said once, with every build: what it is under each key is said
        // with it.
        let mut apart = BTreeSet::new();
        for (identity, (keys, merged)) in unsigned {
            let origins: BTreeSet<&Option<Origin>> =
                merged.keys().map(|build| &build.origin).collect();
            if keys > 1 && origins.len() > 1 {
                apart.insert(identity.clone());
                divergences.push(Divergence {
                    identity,
                    builds: listed(merged),
                });
            }
        }
        for (identity, each) in builds {
            if apart.contains(&identity.unsigned()) {
                continue;
            }
            let mut each = listed(each);
            match each.pop() {
                Some((build, images)) if each.is_empty() => {
                    entries.insert(identity.clone(), Entry { build, images });
                }
                last => divergences.push(Divergence {
                    identity: identity.clone(),
                    builds: each.into_iter().chain(last).collect(),
                }),
            }
        }
        divergences.sort_by(|one, other| one.identity.cmp(&other.identity));
        if divergences.is_empty() {
            Ok(Self {
                entries,
                unverified,
            })
        } else {
            Err(Diverged { divergences })
        }
    }

    /// What `image` carries, joined to every image of `run` -- the images
    /// built beside it, with or without it among them: each thing it carries
    /// one build in it and in every image of the run that carries it too.
    /// What only other images carry is theirs to answer for, and judged
    /// when each of them joins: two builds of a thing `image` does not carry
    /// never refuse it.
    ///
    /// # Errors
    ///
    /// [`Diverged`], naming every thing `image` carries that the run carries
    /// as more than one build, each build with the images that carry it.
    pub fn joined(image: &Carried, run: &[Carried]) -> Result<Self, Diverged> {
        let sharing = Sharing::of(image);
        let images: Vec<Carried> = std::iter::once(image.clone())
            .chain(run.iter().map(|other| sharing.kept(other.clone())))
            .collect();
        Self::of(&images)
    }

    /// `image`, a build of a run, entered into `directory` -- the run's,
    /// shared by every build of it, in whatever process -- and joined to
    /// every image entered there ([`Concordance::joined`]). Its summary is
    /// written as a file of its own, named by its digest and put in place
    /// whole, before any file there is read: of any two builds, the one that
    /// reads later reads both.
    ///
    /// # Errors
    ///
    /// [`Unjoined::Unwritten`] where its file cannot be written;
    /// [`Unjoined::Unread`] where the directory or a file of it does not
    /// read as images entered; [`Unjoined::Diverged`] as
    /// [`Concordance::joined`].
    pub fn entered(directory: &Path, image: &Carried) -> Result<Self, Unjoined> {
        let summary = image.summary();
        let named = directory.join(format!("{}{ENTERED}", digest(summary.as_bytes())));
        // Written under a name of this writer's own -- its process's, and
        // its turn in it -- which no reader takes, and then put in its place:
        // a reader finds it whole or not at all.
        let partial = directory.join(format!(
            ".{}.{}.{}",
            digest(summary.as_bytes()),
            std::process::id(),
            TURN.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let unwritten = |path: &Path| {
            let path = path.to_owned();
            move |error: std::io::Error| Unjoined::Unwritten {
                path,
                why: atomos_error::said(&error),
            }
        };
        std::fs::create_dir_all(directory).map_err(unwritten(directory))?;
        std::fs::write(&partial, summary).map_err(unwritten(&partial))?;
        std::fs::rename(&partial, &named).map_err(unwritten(&named))?;
        // Each image read kept to what it shares with this one as it is
        // read: a run's images are many, and most of what each carries is
        // not this image's.
        let run = every_entered(directory, &Sharing::of(image))?;
        let images: Vec<Carried> = std::iter::once(image.clone()).chain(run).collect();
        Ok(Self::of(&images)?)
    }

    /// The build of `identity`, and which images carry it; none where no
    /// image carries it with a checksum.
    #[must_use]
    pub fn get(&self, identity: &Identity) -> Option<&Entry> {
        self.entries.get(identity)
    }

    /// Every thing, in the order of what it is.
    pub fn iter(&self) -> impl Iterator<Item = (&Identity, &Entry)> {
        self.entries.iter()
    }

    /// Every package no checksum names, with the images that carry it, in
    /// the order of what it is: carried, and of no proven build.
    pub fn unverified(&self) -> impl Iterator<Item = (&Identity, &BTreeSet<String>)> {
        self.unverified.iter()
    }
}

/// Each build of `each`, in the order of the builds, with the images that
/// carry it.
fn listed(each: BTreeMap<&Build, BTreeSet<&str>>) -> Vec<(Build, BTreeSet<String>)> {
    each.into_iter()
        .map(|(build, images)| {
            (
                build.clone(),
                images.into_iter().map(str::to_owned).collect(),
            )
        })
        .collect()
}

/// What an image shares with another, as [`Concordance::joined`] judges it:
/// the things it carries -- under any project's key, so that another
/// project's build of a package it carries is held to its origin -- and the
/// packages it carries that no checksum names.
struct Sharing {
    /// What it carries with a checksum, under no key.
    verified: BTreeSet<Identity>,
    /// What it carries that no checksum names.
    unverified: BTreeSet<Identity>,
}

impl Sharing {
    /// What `image` carries, to share.
    fn of(image: &Carried) -> Self {
        Self {
            verified: image
                .things
                .iter()
                .map(|(identity, _)| identity.unsigned())
                .collect(),
            unverified: image.unverified.iter().cloned().collect(),
        }
    }

    /// `other`, with what it carries that the image does not taken away.
    fn kept(&self, other: Carried) -> Carried {
        Carried {
            image: other.image,
            things: other
                .things
                .into_iter()
                .filter(|(identity, _)| self.verified.contains(&identity.unsigned()))
                .collect(),
            unverified: other
                .unverified
                .into_iter()
                .filter(|identity| self.unverified.contains(identity))
                .collect(),
        }
    }
}

/// Every image entered into `directory`, each file of it a summary, kept to
/// what it shares with an image ([`Sharing::kept`]): a file still being
/// written, its name begun with a dot, is no image yet.
fn every_entered(directory: &Path, sharing: &Sharing) -> Result<Vec<Carried>, Unjoined> {
    let unread = |path: &Path| {
        let path = path.to_owned();
        move |why: String| Unjoined::Unread { path, why }
    };
    let mut images = Vec::new();
    // The directory listed whole, or said as unread, however its listing
    // failed.
    let listed: Vec<PathBuf> = std::fs::read_dir(directory)
        .and_then(|listing| {
            listing
                .map(|entry| entry.map(|entry| entry.path()))
                .collect()
        })
        .map_err(|error| unread(directory)(atomos_error::said(&error)))?;
    for path in listed {
        let name = path
            .file_name()
            .map_or_default(|name| name.to_string_lossy().into_owned());
        if name.starts_with('.') {
            continue;
        }
        if !name.ends_with(ENTERED) {
            return Err(unread(&path)(
                "it is no image entered, whose files end in .json".to_owned(),
            ));
        }
        let text = std::fs::read_to_string(&path)
            .map_err(|error| unread(&path)(atomos_error::said(&error)))?;
        images.push(
            sharing.kept(
                Carried::read_summary(&text)
                    .map_err(|refused| unread(&path)(atomos_error::said(&refused)))?,
            ),
        );
    }
    Ok(images)
}

/// Why an image could not be joined to the images of its run.
#[derive(Debug, thiserror::Error)]
pub enum Unjoined {
    /// Its file could not be written into the run's directory.
    #[error("what the image carries could not be entered as {}: {why}", .path.display())]
    Unwritten {
        /// The file, or the directory, that could not be written.
        path: PathBuf,
        /// What writing it said.
        why: String,
    },
    /// The run's directory, or a file of it, does not read as images
    /// entered.
    #[error("the run's images entered could not be read at {}: {why}", .path.display())]
    Unread {
        /// The file, or the directory, that does not read.
        path: PathBuf,
        /// Why.
        why: String,
    },
    /// The image carries a thing the run carries as more than one build.
    #[error(transparent)]
    Diverged(#[from] Diverged),
}

/// One thing carried as more than one build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Divergence {
    /// What it is.
    pub identity: Identity,
    /// Each of its builds, with the images that carry it, in the order of
    /// the builds.
    pub builds: Vec<(Build, BTreeSet<String>)>,
}

impl fmt::Display for Divergence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let builds: Vec<String> = self
            .builds
            .iter()
            .map(|(build, images)| {
                let images: Vec<&str> = images.iter().map(String::as_str).collect();
                format!("  {build}, in {}", images.join(", "))
            })
            .collect();
        write!(
            formatter,
            "{} is {} builds:\n{}",
            self.identity,
            self.builds.len(),
            builds.join("\n")
        )
    }
}

/// Why images are no [`Concordance`]: they carry more than one build of a
/// thing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the images carry {} thing(s) as more than one build, where each is built once (decision \
     0318):\n{}\nthe images of a project are built by one atomos, from its one lock list, with its \
     keys",
    .divergences.len(),
    each_said(.divergences)
)]
pub struct Diverged {
    /// Each thing carried as more than one build, in the order of what it
    /// is.
    pub divergences: Vec<Divergence>,
}

/// `divergences`, a line or more each.
fn each_said(divergences: &[Divergence]) -> String {
    divergences
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::LazyLock;

    use proptest::prelude::*;

    use super::{
        Build, Carried, Concordance, Diverged, Identity, Origin, ProjectKey, RUN_DIRECTORY,
        Unjoined,
    };
    use crate::manifest::tests::a_record;
    use crate::manifest::{Kind, LaidFile, Manifest, Package, Source};

    /// The commit the records [`carried`] writes were built from.
    const COMMIT: &str = "cbd3c90bff";

    /// The key of the project the images [`carried`] reads are signed under.
    fn key() -> ProjectKey {
        ProjectKey::of_certificate(b"the project's db certificate")
    }

    /// The package `name` at `version`, from Debian's source package of the
    /// same name and version, whose `.deb` has the SHA-256 `sha256`.
    fn package(name: &str, version: &str, sha256: &str) -> Package {
        Package {
            name: name.to_owned(),
            version: version.to_owned(),
            architecture: "amd64".to_owned(),
            sha256: Some(sha256.to_owned()),
            url: Some(format!(
                "https://deb.debian.org/debian/pool/main/{name}_{version}_amd64.deb"
            )),
            built_from: None,
            source: Some(Source {
                name: name.to_owned(),
                version: version.to_owned(),
            }),
            built_using: Vec::new(),
            static_built_using: Vec::new(),
        }
    }

    /// The thing `name` of `kind`, laid in `part`, of `files`: each a place
    /// and the SHA-256 of its bytes.
    fn laid(
        name: &str,
        kind: Kind,
        part: Option<&'static str>,
        files: &[(&str, &str)],
    ) -> crate::manifest::Laid {
        crate::manifest::Laid {
            name: name.to_owned(),
            kind,
            part,
            files: files
                .iter()
                .map(|(path, sha256)| LaidFile {
                    path: (*path).to_owned(),
                    sha256: (*sha256).to_owned(),
                })
                .collect(),
            crates: None,
        }
    }

    /// The program `name`, laid at `/usr/lib/atomos/<name>` in the system,
    /// its bytes of the SHA-256 `sha256`.
    fn program(name: &str, sha256: &str) -> crate::manifest::Laid {
        laid(
            name,
            Kind::Program,
            None,
            &[(&format!("/usr/lib/atomos/{name}"), sha256)],
        )
    }

    /// The record of an image of the configuration `image`, as a build
    /// writes it ([`Manifest::json`]), carrying `packages` and `laid`, read
    /// back.
    fn carried(image: &str, packages: Vec<Package>, laid: Vec<crate::manifest::Laid>) -> Carried {
        carried_under(&key(), image, packages, laid)
    }

    /// [`carried`], of an image signed under `key`.
    fn carried_under(
        key: &ProjectKey,
        image: &str,
        packages: Vec<Package>,
        laid: Vec<crate::manifest::Laid>,
    ) -> Carried {
        /// The record every image's is begun from, begun once.
        static BEGUN: LazyLock<Manifest> = LazyLock::new(a_record);
        let mut record = BEGUN.clone();
        record.configuration = image.to_owned();
        record.commit = Some(COMMIT.to_owned());
        record.packages = packages;
        record.laid = laid;
        Carried::read(&record.json(), key).expect("a record a build writes reads")
    }

    /// The identity of `path` of the tree `tree` in the records [`carried`]
    /// writes.
    fn the_file(tree: &str, path: &str) -> Identity {
        Identity::Laid {
            thing: tree.to_owned(),
            kind: Kind::Tree,
            path: Some(path.to_owned()),
            atomos: env!("CARGO_PKG_VERSION").to_owned(),
            commit: Some(COMMIT.to_owned()),
        }
    }

    /// The identity of the program `name` in the records [`carried`] writes,
    /// wherever it is laid.
    fn the_program(name: &str) -> Identity {
        Identity::Laid {
            thing: name.to_owned(),
            kind: Kind::Program,
            path: None,
            atomos: env!("CARGO_PKG_VERSION").to_owned(),
            commit: Some(COMMIT.to_owned()),
        }
    }

    /// The identity of the package `name` at `version`.
    fn the_package(name: &str, version: &str) -> Identity {
        Identity::Package {
            name: name.to_owned(),
            version: version.to_owned(),
            architecture: "amd64".to_owned(),
            signed: None,
        }
    }

    /// The identity of the package `name` at `version` atomos built, signed
    /// under `key`.
    fn the_built_package(name: &str, version: &str, key: &ProjectKey) -> Identity {
        Identity::Package {
            name: name.to_owned(),
            version: version.to_owned(),
            architecture: "amd64".to_owned(),
            signed: Some(key.clone()),
        }
    }

    /// The package `name` at `version` as atomos builds it, from the source
    /// it pins, whose `.deb` has the SHA-256 `sha256`.
    fn built(name: &str, version: &str, sha256: &str) -> Package {
        let mut built = package(name, version, sha256);
        built.url = None;
        built.built_from = Some(format!("https://example.org/{name}-{version}.tar.gz"));
        built
    }

    /// The images by their names.
    fn images(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    /// Verifies: REQ-BUILD-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_record_is_read_for_every_package_of_both_parts_and_every_file_laid() {
        let mut record: Manifest = a_record();
        record.commit = None;
        record.packages = vec![package("libc6", "2.41-12", "aa")];
        record.initramfs = vec![package("busybox", "1:1.37.0-6", "bb")];
        let mut built = package("atomos-openzfs", "2.4.0", "cc");
        built.url = None;
        built.built_from =
            Some("https://github.com/openzfs/zfs/releases/zfs-2.4.0.tar.gz".to_owned());
        let mut unnamed = package("local", "1", "dd");
        unnamed.sha256 = None;
        unnamed.url = None;
        unnamed.source = None;
        let mut sourceless = package("rescue", "1", "ee");
        sourceless.source = None;
        record.packages.extend([built, unnamed, sourceless]);
        record.laid = vec![laid(
            "atomos-manual",
            Kind::Tree,
            None,
            &[
                ("/usr/share/doc/atomos/manual/z.html", "02"),
                ("/usr/share/doc/atomos/manual/a.html", "01"),
            ],
        )];
        let carried = Carried::read(&record.json(), &key()).expect("read");
        assert_eq!(carried.image, "gw");
        let manual = |path: &str| Identity::Laid {
            thing: "atomos-manual".to_owned(),
            kind: Kind::Tree,
            path: Some(path.to_owned()),
            atomos: env!("CARGO_PKG_VERSION").to_owned(),
            commit: None,
        };
        let source = |name: &str, version: &str| {
            Some(Origin::Source {
                name: name.to_owned(),
                version: version.to_owned(),
            })
        };
        assert_eq!(
            carried.things,
            vec![
                (
                    the_package("libc6", "2.41-12"),
                    Build {
                        sha256: "aa".to_owned(),
                        origin: source("libc6", "2.41-12"),
                    }
                ),
                (
                    the_built_package("atomos-openzfs", "2.4.0", &key()),
                    Build {
                        sha256: "cc".to_owned(),
                        origin: Some(Origin::Built(
                            "https://github.com/openzfs/zfs/releases/zfs-2.4.0.tar.gz".to_owned()
                        )),
                    }
                ),
                (
                    the_package("rescue", "1"),
                    Build {
                        sha256: "ee".to_owned(),
                        origin: None,
                    }
                ),
                (
                    the_package("busybox", "1:1.37.0-6"),
                    Build {
                        sha256: "bb".to_owned(),
                        origin: source("busybox", "1:1.37.0-6"),
                    }
                ),
                (
                    manual("/usr/share/doc/atomos/manual/z.html"),
                    Build {
                        sha256: "02".to_owned(),
                        origin: None,
                    }
                ),
                (
                    manual("/usr/share/doc/atomos/manual/a.html"),
                    Build {
                        sha256: "01".to_owned(),
                        origin: None,
                    }
                ),
            ]
        );
        assert_eq!(carried.unverified, vec![the_package("local", "1")]);
    }

    /// Verifies: REQ-BUILD-2. Technique: partition. Oracle: specification.
    #[test]
    fn text_that_is_no_record_is_said_to_be_none() {
        let unread = Carried::read("<html>", &key()).expect_err("no record");
        assert!(
            atomos_error::said(&unread).starts_with("it is not the record of a build: "),
            "{}",
            atomos_error::said(&unread)
        );
    }

    // The decision table of a thing two images may carry: whether both
    // carry it, at one version or two, whether its bytes and its origin are
    // one, and whether a checksum names it -- and what the concordance makes
    // of it. A test each, in this order.
    //
    // | Both carry it | Versions | Bytes | Origin | Checksum | Concordance |
    // | --- | --- | --- | --- | --- | --- |
    // | yes | one | one | one | yes | one entry, both images |
    // | yes | one | two | one | yes | refused, each build with its image |
    // | yes | one | one | two | yes | refused, each origin with its image |
    // | yes | one | two | two | yes | refused, each build with its image |
    // | yes | two | two | one each | yes | two entries, an image each |
    // | no | one | -- | -- | yes | one entry, the one image |
    // | yes | one | -- | -- | no | unverified, both images, no entry |
    //
    // And a tree carried whole by one image and in part by another; a
    // program at `/init` in the initramfs and at its place in the system of
    // one image; and an object laid at two places by two images.

    /// Verifies: REQ-BUILD-1. Technique: decision-table. Oracle: specification.
    #[test]
    fn one_thing_of_one_build_in_two_images_is_one_entry_carried_by_both() {
        let gw = carried(
            "gw",
            vec![package("libc6", "2.41-12", "aa")],
            vec![program("atomos-pools", "01")],
        );
        let files = carried(
            "files",
            vec![package("libc6", "2.41-12", "aa")],
            vec![program("atomos-pools", "01")],
        );
        let concordance = Concordance::of(&[gw, files]).expect("one build of each");
        let pools = concordance
            .get(&the_program("atomos-pools"))
            .expect("listed");
        assert_eq!(pools.images, images(&["files", "gw"]));
        assert_eq!(pools.build.sha256, "01");
        let libc = concordance
            .get(&the_package("libc6", "2.41-12"))
            .expect("listed");
        assert_eq!(libc.images, images(&["files", "gw"]));
        assert_eq!(concordance.iter().count(), 2);
        assert_eq!(concordance.unverified().count(), 0);
    }

    /// Verifies: REQ-BUILD-1, REQ-BUILD-2. Technique: decision-table. Oracle: specification.
    #[test]
    fn one_thing_of_two_contents_is_refused_naming_each_and_its_image() {
        let refused = Concordance::of(&[
            carried("gw", Vec::new(), vec![program("atomos-pools", "01")]),
            carried("files", Vec::new(), vec![program("atomos-pools", "02")]),
        ])
        .expect_err("two builds");
        assert_eq!(refused.divergences.len(), 1);
        let divergence = &refused.divergences[0];
        assert_eq!(divergence.identity, the_program("atomos-pools"));
        assert_eq!(
            divergence
                .builds
                .iter()
                .map(|(build, images)| (build.to_string(), images.clone()))
                .collect::<Vec<_>>(),
            vec![
                ("01".to_owned(), images(&["gw"])),
                ("02".to_owned(), images(&["files"])),
            ]
        );
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "the images carry 1 thing(s) as more than one build, where each is built once \
                 (decision 0318):\nthe program atomos-pools of atomos {} ({COMMIT}) is 2 \
                 builds:\n  01, in gw\n  02, in files\nthe images of a \
                 project are built by one atomos, from its one lock list, with its keys",
                env!("CARGO_PKG_VERSION")
            )
        );
    }

    /// Verifies: REQ-BUILD-1, REQ-BUILD-2. Technique: decision-table. Oracle: specification.
    #[test]
    fn one_package_of_one_content_from_two_origins_is_refused_naming_each() {
        let mut built = package("libc6", "2.41-12", "aa");
        built.source = None;
        built.built_from = Some("https://sourceware.org/glibc-2.41.tar.xz".to_owned());
        let refused = Concordance::of(&[
            carried("gw", vec![package("libc6", "2.41-12", "aa")], Vec::new()),
            carried("files", vec![built], Vec::new()),
        ])
        .expect_err("two origins");
        assert_eq!(
            refused.divergences[0].to_string(),
            "the package libc6 2.41-12 (amd64) is 2 builds:\n  aa from the source package libc6 \
             2.41-12, in gw\n  aa from atomos's build of \
             https://sourceware.org/glibc-2.41.tar.xz, in files"
        );
    }

    /// Verifies: REQ-BUILD-1, REQ-BUILD-2. Technique: decision-table. Oracle: specification.
    #[test]
    fn one_package_of_two_contents_from_two_origins_is_refused_naming_each_build() {
        let mut other = package("libc6", "2.41-12", "bb");
        other.source = Some(Source {
            name: "glibc".to_owned(),
            version: "2.41-12".to_owned(),
        });
        let refused = Concordance::of(&[
            carried("gw", vec![package("libc6", "2.41-12", "aa")], Vec::new()),
            carried("files", vec![other], Vec::new()),
        ])
        .expect_err("two builds");
        assert_eq!(
            refused.divergences[0]
                .builds
                .iter()
                .map(|(build, images)| (build.sha256.clone(), images.clone()))
                .collect::<Vec<_>>(),
            vec![
                ("aa".to_owned(), images(&["gw"])),
                ("bb".to_owned(), images(&["files"])),
            ]
        );
    }

    /// Verifies: REQ-BUILD-1. Technique: decision-table. Oracle: specification.
    #[test]
    fn two_versions_of_one_package_are_two_things_each_of_its_image() {
        let concordance = Concordance::of(&[
            carried("gw", vec![package("libc6", "2.41-12", "aa")], Vec::new()),
            carried("files", vec![package("libc6", "2.41-13", "bb")], Vec::new()),
        ])
        .expect("another version is another thing");
        assert_eq!(
            concordance
                .iter()
                .map(|(identity, entry)| (identity.clone(), entry.images.clone()))
                .collect::<Vec<_>>(),
            vec![
                (the_package("libc6", "2.41-12"), images(&["gw"])),
                (the_package("libc6", "2.41-13"), images(&["files"])),
            ]
        );
    }

    /// Verifies: REQ-BUILD-1. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_thing_only_one_image_carries_is_its_alone() {
        let concordance = Concordance::of(&[
            carried("gw", Vec::new(), vec![program("atomos-ingress", "01")]),
            carried("files", Vec::new(), Vec::new()),
        ])
        .expect("one build");
        assert_eq!(
            concordance
                .get(&the_program("atomos-ingress"))
                .map(|entry| &entry.images),
            Some(&images(&["gw"]))
        );
        assert_eq!(concordance.get(&the_program("atomos-pools")), None);
    }

    /// Verifies: REQ-BUILD-1. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_package_no_checksum_names_is_listed_unverified_and_proves_no_build() {
        let unnamed = || {
            let mut unnamed = package("local", "1", "-");
            unnamed.sha256 = None;
            unnamed
        };
        let concordance = Concordance::of(&[
            carried("gw", vec![unnamed()], Vec::new()),
            carried("files", vec![unnamed()], Vec::new()),
        ])
        .expect("nothing to refuse");
        assert_eq!(concordance.get(&the_package("local", "1")), None);
        assert_eq!(
            concordance.unverified().collect::<Vec<_>>(),
            vec![(&the_package("local", "1"), &images(&["files", "gw"]))]
        );
    }

    /// Verifies: REQ-BUILD-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_tree_carried_whole_by_one_image_and_in_part_by_another_is_one_build_of_each_file() {
        let whole = laid(
            "atomos-desktop",
            Kind::Tree,
            None,
            &[
                (
                    "/usr/share/glib-2.0/schemas/org.atomos.desktop.gschema.xml",
                    "01",
                ),
                ("/usr/share/applications/atomos-files.desktop", "02"),
            ],
        );
        let part = laid(
            "atomos-desktop",
            Kind::Tree,
            None,
            &[(
                "/usr/share/glib-2.0/schemas/org.atomos.desktop.gschema.xml",
                "01",
            )],
        );
        let concordance = Concordance::of(&[
            carried("desk", Vec::new(), vec![whole]),
            carried("kiosk", Vec::new(), vec![part]),
        ])
        .expect("a part of the one build");
        let schemas = the_file(
            "atomos-desktop",
            "/usr/share/glib-2.0/schemas/org.atomos.desktop.gschema.xml",
        );
        let files_entry = the_file(
            "atomos-desktop",
            "/usr/share/applications/atomos-files.desktop",
        );
        assert_eq!(
            concordance
                .iter()
                .map(|(identity, entry)| (identity.clone(), entry.images.clone()))
                .collect::<Vec<_>>(),
            vec![
                (files_entry, images(&["desk"])),
                (schemas, images(&["desk", "kiosk"])),
            ]
        );
    }

    /// `atomos-init` as a build lays it into the initramfs, at `/init`, and
    /// as it would lie in the system, were it laid there too, at
    /// `/usr/lib/atomos/atomos-init`: each of the bytes of the SHA-256 its
    /// pair names.
    fn init_in_both_parts(initramfs: &str, system: &str) -> Vec<crate::manifest::Laid> {
        vec![
            laid(
                "atomos-init",
                Kind::Program,
                Some("initramfs"),
                &[("/init", initramfs)],
            ),
            program("atomos-init", system),
        ]
    }

    /// Verifies: REQ-BUILD-1, REQ-BUILD-2. Technique: partition. Oracle: specification.
    #[test]
    fn one_program_in_the_system_and_the_initramfs_of_one_image_is_one_build_there_too() {
        let refused = Concordance::of(&[carried("gw", Vec::new(), init_in_both_parts("01", "02"))])
            .expect_err("two builds in one image, at two places");
        assert_eq!(refused.divergences.len(), 1);
        assert_eq!(
            refused.divergences[0].to_string(),
            format!(
                "the program atomos-init of atomos {} ({COMMIT}) is 2 builds:\n  01, in gw\n  02, \
                 in gw",
                env!("CARGO_PKG_VERSION")
            )
        );
        let held = Concordance::of(&[carried("gw", Vec::new(), init_in_both_parts("01", "01"))])
            .expect("one build in both parts");
        assert_eq!(
            held.iter()
                .map(|(identity, entry)| (identity.clone(), entry.build.sha256.clone()))
                .collect::<Vec<_>>(),
            vec![(the_program("atomos-init"), "01".to_owned())]
        );
    }

    /// Verifies: REQ-BUILD-1. Technique: partition. Oracle: specification.
    #[test]
    fn one_object_laid_at_two_places_of_two_images_is_one_thing() {
        let object =
            |path: &str, sha256: &str| laid("atomos-xdp", Kind::Object, None, &[(path, sha256)]);
        let refused = Concordance::of(&[
            carried(
                "gw",
                Vec::new(),
                vec![object("/usr/lib/atomos/xdp.o", "01")],
            ),
            carried("edge", Vec::new(), vec![object("/usr/lib/bpf/xdp.o", "02")]),
        ])
        .expect_err("two builds of one object");
        assert_eq!(
            refused.divergences[0].identity,
            Identity::Laid {
                thing: "atomos-xdp".to_owned(),
                kind: Kind::Object,
                path: None,
                atomos: env!("CARGO_PKG_VERSION").to_owned(),
                commit: Some(COMMIT.to_owned()),
            }
        );
    }

    /// Verifies: REQ-BUILD-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_file_of_an_atomos_of_no_known_commit_is_said_so() {
        let unknown = Identity::Laid {
            thing: "atomos-desktop".to_owned(),
            kind: Kind::Tree,
            path: Some("/usr/share/applications/atomos-files.desktop".to_owned()),
            atomos: "0.1.0".to_owned(),
            commit: None,
        };
        assert_eq!(
            unknown.to_string(),
            "/usr/share/applications/atomos-files.desktop of the tree atomos-desktop of atomos 0.1.0 \
             (commit unknown)"
        );
    }

    // What a project signs (0318 point 4): a package atomos built is a thing
    // of its project's key; a package of an archive and what atomos laid are
    // one build in the images of every project. A test each: one key, two
    // keys for what atomos built, two keys for an archive's package.

    /// Verifies: REQ-BUILD-695. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_package_atomos_built_under_one_key_is_one_build_in_the_images_of_that_key() {
        let refused = Concordance::of(&[
            carried(
                "hub",
                vec![built("atomos-openzfs", "2.4.0", "aa")],
                Vec::new(),
            ),
            carried(
                "files",
                vec![built("atomos-openzfs", "2.4.0", "bb")],
                Vec::new(),
            ),
        ])
        .expect_err("two builds under one key");
        assert_eq!(
            refused.divergences[0].to_string(),
            format!(
                "the package atomos-openzfs 2.4.0 (amd64) signed under the db key of the \
                 certificate {} is 2 builds:\n  aa from atomos's build of \
                 https://example.org/atomos-openzfs-2.4.0.tar.gz, in hub\n  bb from atomos's \
                 build of https://example.org/atomos-openzfs-2.4.0.tar.gz, in files",
                crate::manifest::digest(b"the project's db certificate")
            )
        );
    }

    /// Verifies: REQ-BUILD-695. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_package_atomos_built_under_two_keys_is_a_thing_of_each_project() {
        let other = ProjectKey::of_certificate(b"another project's db certificate");
        let concordance = Concordance::of(&[
            carried(
                "hub",
                vec![built("atomos-openzfs", "2.4.0", "aa")],
                Vec::new(),
            ),
            carried_under(
                &other,
                "edge",
                vec![built("atomos-openzfs", "2.4.0", "bb")],
                Vec::new(),
            ),
        ])
        .expect("another project's signature is another thing");
        assert_eq!(
            concordance
                .iter()
                .map(|(identity, entry)| (identity.clone(), entry.images.clone()))
                .collect::<Vec<_>>(),
            vec![
                (
                    the_built_package("atomos-openzfs", "2.4.0", &other),
                    images(&["edge"])
                ),
                (
                    the_built_package("atomos-openzfs", "2.4.0", &key()),
                    images(&["hub"])
                ),
            ]
        );
    }

    /// Verifies: REQ-BUILD-695. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_package_of_an_archive_and_a_program_laid_are_one_build_across_projects() {
        let other = ProjectKey::of_certificate(b"another project's db certificate");
        let refused = Concordance::of(&[
            carried(
                "hub",
                vec![package("libc6", "2.41-12", "aa")],
                vec![program("atomos-pools", "01")],
            ),
            carried_under(
                &other,
                "edge",
                vec![package("libc6", "2.41-12", "bb")],
                vec![program("atomos-pools", "02")],
            ),
        ])
        .expect_err("compared without the projects' keys");
        assert_eq!(
            refused
                .divergences
                .iter()
                .map(|divergence| divergence.identity.clone())
                .collect::<Vec<_>>(),
            vec![the_package("libc6", "2.41-12"), the_program("atomos-pools")]
        );
    }

    /// Verifies: REQ-BUILD-695. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_package_atomos_built_under_two_keys_from_two_origins_is_refused_naming_each() {
        let other = ProjectKey::of_certificate(b"another project's db certificate");
        let mut elsewhere = built("atomos-openzfs", "2.4.0", "bb");
        elsewhere.built_from = Some("https://example.org/a-fork.tar.gz".to_owned());
        let hub = carried(
            "hub",
            vec![built("atomos-openzfs", "2.4.0", "aa")],
            Vec::new(),
        );
        let edge = carried_under(&other, "edge", vec![elsewhere], Vec::new());
        let refused = Concordance::of(&[hub.clone(), edge.clone()]).expect_err("two origins");
        assert_eq!(
            refused
                .divergences
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            vec![
                "the package atomos-openzfs 2.4.0 (amd64) is 2 builds:\n  aa from atomos's build \
                 of https://example.org/atomos-openzfs-2.4.0.tar.gz, in hub\n  bb from atomos's \
                 build of https://example.org/a-fork.tar.gz, in edge"
            ]
        );
        // And so where either joins a run the other is of.
        let joined = Concordance::joined(&hub, std::slice::from_ref(&edge))
            .expect_err("another project's build from another origin");
        assert_eq!(joined, refused);
    }

    /// Verifies: REQ-BUILD-695. Technique: partition. Oracle: specification.
    #[test]
    fn a_thing_of_two_origins_and_two_builds_is_said_once_with_every_build() {
        // Debian's libc6 as two builds, and atomos's build of it besides:
        // one thing, said once, each of its three builds with its image.
        let mut ours = built("libc6", "2.41-12", "cc");
        ours.built_from = Some("https://sourceware.org/glibc-2.41.tar.xz".to_owned());
        let refused = Concordance::of(&[
            carried("gw", vec![package("libc6", "2.41-12", "aa")], Vec::new()),
            carried("files", vec![package("libc6", "2.41-12", "bb")], Vec::new()),
            carried("edge", vec![ours], Vec::new()),
        ])
        .expect_err("three builds");
        assert_eq!(
            refused
                .divergences
                .iter()
                .map(|divergence| (
                    divergence.identity.clone(),
                    divergence
                        .builds
                        .iter()
                        .map(|(build, images)| (build.sha256.clone(), images.clone()))
                        .collect::<Vec<_>>()
                ))
                .collect::<Vec<_>>(),
            vec![(
                the_package("libc6", "2.41-12"),
                vec![
                    ("aa".to_owned(), images(&["gw"])),
                    ("bb".to_owned(), images(&["files"])),
                    ("cc".to_owned(), images(&["edge"])),
                ]
            )]
        );
    }

    // The images of a run, joined (`Concordance::joined`): what the image
    // joined carries, held to every image of the run that carries it, the
    // image itself among the run's or not; what it does not carry, never
    // judged against it.

    /// Verifies: REQ-BUILD-695. Technique: partition. Oracle: specification.
    #[test]
    fn an_image_joined_to_its_run_is_refused_for_another_build_naming_the_image_that_carries_it() {
        let run = [
            carried("hub", Vec::new(), vec![program("atomos-pools", "01")]),
            carried("files", Vec::new(), vec![program("atomos-pools", "02")]),
        ];
        let gw = carried("gw", Vec::new(), vec![program("atomos-pools", "01")]);
        let refused = Concordance::joined(&gw, &run).expect_err("another build in the run");
        assert_eq!(
            refused
                .divergences
                .iter()
                .map(|divergence| (divergence.identity.clone(), divergence.builds.clone()))
                .collect::<Vec<_>>(),
            vec![(
                the_program("atomos-pools"),
                vec![
                    (
                        Build {
                            sha256: "01".to_owned(),
                            origin: None,
                        },
                        images(&["gw", "hub"])
                    ),
                    (
                        Build {
                            sha256: "02".to_owned(),
                            origin: None,
                        },
                        images(&["files"])
                    ),
                ]
            )]
        );
    }

    /// Verifies: REQ-BUILD-695. Technique: partition. Oracle: specification.
    #[test]
    fn an_image_joined_is_judged_by_what_it_carries_alone_and_once_where_the_run_holds_it() {
        let unnamed = |name: &str| {
            let mut unnamed = package(name, "1", "-");
            unnamed.sha256 = None;
            unnamed
        };
        let gw = carried(
            "gw",
            vec![package("libc6", "2.41-12", "aa"), unnamed("local")],
            Vec::new(),
        );
        // Two builds of a program gw does not carry, and a package carried
        // unverified that gw does not carry: theirs, not gw's.
        let run = [
            gw.clone(),
            carried(
                "hub",
                vec![package("libc6", "2.41-12", "aa"), unnamed("local")],
                vec![program("atomos-pools", "01")],
            ),
            carried(
                "files",
                vec![unnamed("other")],
                vec![program("atomos-pools", "02")],
            ),
        ];
        let joined = Concordance::joined(&gw, &run).expect("gw carries one build of each");
        assert_eq!(
            joined
                .iter()
                .map(|(identity, entry)| (identity.clone(), entry.images.clone()))
                .collect::<Vec<_>>(),
            vec![(the_package("libc6", "2.41-12"), images(&["gw", "hub"]))]
        );
        assert_eq!(
            joined.unverified().collect::<Vec<_>>(),
            vec![(&the_package("local", "1"), &images(&["gw", "hub"]))]
        );
    }

    // The run's directory (`Concordance::entered`): each image entered as a
    // file before any is read, files being written passed over, anything
    // else in the directory refused, and a directory that cannot be written
    // said so.

    /// Verifies: REQ-BUILD-695. Technique: scenario. Oracle: specification.
    #[test]
    fn each_image_entered_is_joined_to_every_image_entered_before_it() {
        let run = tempfile::tempdir().expect("a run's directory");
        let directory = run.path().join(RUN_DIRECTORY);
        let first = Concordance::entered(
            &directory,
            &carried("hub", Vec::new(), vec![program("atomos-pools", "01")]),
        )
        .expect("the first image of the run");
        assert_eq!(
            first
                .get(&the_program("atomos-pools"))
                .map(|entry| entry.images.clone()),
            Some(images(&["hub"]))
        );
        let second = Concordance::entered(
            &directory,
            &carried("files", Vec::new(), vec![program("atomos-pools", "01")]),
        )
        .expect("one build of it");
        assert_eq!(
            second
                .get(&the_program("atomos-pools"))
                .map(|entry| entry.images.clone()),
            Some(images(&["files", "hub"]))
        );
        let third = Concordance::entered(
            &directory,
            &carried("gw", Vec::new(), vec![program("atomos-pools", "02")]),
        )
        .expect_err("another build of it");
        let Unjoined::Diverged(diverged) = &third else {
            panic!("refused for another reason: {}", atomos_error::said(&third));
        };
        assert_eq!(
            diverged.divergences[0]
                .builds
                .iter()
                .map(|(build, images)| (build.sha256.clone(), images.clone()))
                .collect::<Vec<_>>(),
            vec![
                ("01".to_owned(), images(&["files", "hub"])),
                ("02".to_owned(), images(&["gw"])),
            ]
        );
        // The same image entered again is the one file it was.
        Concordance::entered(
            &directory,
            &carried("hub", Vec::new(), vec![program("atomos-pools", "01")]),
        )
        .expect_err("the run holds gw's build still");
        assert_eq!(
            std::fs::read_dir(&directory)
                .expect("the run's images")
                .count(),
            3,
            "an image's file, named by what it says, is written once"
        );
    }

    /// Verifies: REQ-BUILD-695. Technique: scenario. Oracle: invariant.
    #[test]
    fn of_two_builds_entered_at_once_the_later_reads_the_other_and_is_refused() {
        // Two processes' builds of one run, here two threads, each with
        // another build of one program: of any two, the one that reads later
        // read the other's file, written before the earlier one read. Never
        // both joined; tried often, in a directory of its own each time.
        for _ in 0..64 {
            let run = tempfile::tempdir().expect("a run's directory");
            let directory = run.path().join(RUN_DIRECTORY);
            let outcomes: Vec<Result<Concordance, Unjoined>> = std::thread::scope(|scope| {
                let entering = ["01", "02"].map(|sha256| {
                    let directory = &directory;
                    scope.spawn(move || {
                        Concordance::entered(
                            directory,
                            &carried(sha256, Vec::new(), vec![program("atomos-pools", sha256)]),
                        )
                    })
                });
                entering
                    .into_iter()
                    .map(|thread| thread.join().expect("the build's thread ends"))
                    .collect()
            });
            assert!(
                !outcomes.iter().all(Result::is_ok),
                "both builds were joined, each without the other's"
            );
            for outcome in &outcomes {
                if let Err(refused) = outcome {
                    assert!(
                        matches!(refused, Unjoined::Diverged(_)),
                        "refused for another reason than the other's build: {}",
                        atomos_error::said(refused)
                    );
                }
            }
        }
    }

    /// Verifies: REQ-BUILD-695. Technique: partition. Oracle: specification.
    #[test]
    fn a_file_still_being_written_is_passed_over_and_any_other_file_refused() {
        let run = tempfile::tempdir().expect("a run's directory");
        let directory = run.path().join(RUN_DIRECTORY);
        std::fs::create_dir_all(&directory).expect("the directory");
        std::fs::write(directory.join(".partial.1"), "{").expect("a file being written");
        let gw = carried("gw", Vec::new(), vec![program("atomos-pools", "01")]);
        Concordance::entered(&directory, &gw).expect("the file being written is no image yet");

        std::fs::write(directory.join("stray.txt"), "").expect("a stray file");
        let refused = Concordance::entered(&directory, &gw).expect_err("a stray file");
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "the run's images entered could not be read at {}: it is no image entered, whose \
                 files end in .json",
                directory.join("stray.txt").display()
            )
        );
        std::fs::remove_file(directory.join("stray.txt")).expect("taken away");

        std::fs::write(directory.join("broken.json"), "{").expect("a file that is no summary");
        let refused = Concordance::entered(&directory, &gw).expect_err("no summary");
        let said = atomos_error::said(&refused);
        assert!(
            said.starts_with(&format!(
                "the run's images entered could not be read at {}: it is not what an image \
                 carries, as a build enters it: ",
                directory.join("broken.json").display()
            )),
            "{said}"
        );
        std::fs::remove_file(directory.join("broken.json")).expect("taken away");

        std::fs::create_dir(directory.join("unreadable.json")).expect("a directory by that name");
        let refused = Concordance::entered(&directory, &gw).expect_err("a directory");
        assert!(
            matches!(&refused, Unjoined::Unread { path, .. } if *path == directory.join("unreadable.json")),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Verifies: REQ-BUILD-695. Technique: partition. Oracle: specification.
    #[test]
    fn a_run_s_directory_that_cannot_be_listed_is_said_so() {
        let run = tempfile::tempdir().expect("a run's directory");
        let directory = run.path().join(RUN_DIRECTORY);
        let gw = carried("gw", Vec::new(), vec![program("atomos-pools", "01")]);
        let refused = super::every_entered(&directory, &super::Sharing::of(&gw))
            .expect_err("no directory to list");
        let said = atomos_error::said(&refused);
        assert!(
            said.starts_with(&format!(
                "the run's images entered could not be read at {}: ",
                directory.display()
            )),
            "{said}"
        );
    }

    /// Verifies: REQ-BUILD-695. Technique: partition. Oracle: specification.
    #[test]
    fn a_run_s_directory_that_cannot_be_written_is_said_so() {
        let run = tempfile::tempdir().expect("a run's directory");
        let directory = run.path().join(RUN_DIRECTORY);
        // A file where the directory would be.
        std::fs::write(&directory, "").expect("a file in its place");
        let refused = Concordance::entered(
            &directory,
            &carried("gw", Vec::new(), vec![program("atomos-pools", "01")]),
        )
        .expect_err("no directory");
        let said = atomos_error::said(&refused);
        assert!(
            said.starts_with(&format!(
                "what the image carries could not be entered as {}: ",
                directory.display()
            )),
            "{said}"
        );
    }

    /// Verifies: REQ-BUILD-695. Technique: partition. Oracle: specification.
    #[test]
    fn text_that_is_no_summary_is_said_to_be_none() {
        let refused = Carried::read_summary("{\"image\": \"gw\"}").expect_err("no summary");
        assert!(
            atomos_error::said(&refused)
                .starts_with("it is not what an image carries, as a build enters it: "),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// The seed of the fuzz target `read_build_record` that is a summary, as
    /// [`Carried::summary`] writes it: an image of a package of an archive,
    /// one atomos built, one no checksum names, a program and a tree's file.
    fn summary_seed() -> String {
        let mut unnamed = package("local", "1", "-");
        unnamed.sha256 = None;
        carried(
            "gw",
            vec![
                package("libc6", "2.41-12", &"aa".repeat(32)),
                built("atomos-openzfs", "2.4.0", &"bb".repeat(32)),
                unnamed,
            ],
            vec![
                program("atomos-pools", &"01".repeat(32)),
                laid(
                    "atomos-manual",
                    Kind::Tree,
                    None,
                    &[("/usr/share/doc/atomos/manual/index.html", &"02".repeat(32))],
                ),
            ],
        )
        .summary()
    }

    /// Verifies: REQ-BUILD-695. Technique: syntax. Oracle: specification.
    ///
    /// The seed `summary.json` of the fuzz target `read_build_record`, held
    /// byte for byte to what [`Carried::summary`] writes now --
    /// `ATOMOS_BLESS=1 cargo test -p atomos-engine --lib carried` writes it
    /// again -- and read back as the image it says.
    #[test]
    fn the_fuzz_target_s_summary_seed_is_written_by_the_summary_s_writer() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fuzz/corpus/read_build_record/summary.json");
        let seed = summary_seed();
        if std::env::var_os("ATOMOS_BLESS").is_some_and(|value| value == "1") {
            std::fs::write(&path, &seed).expect("the seed written");
        }
        let kept = std::fs::read_to_string(&path).unwrap_or_else(|error| {
            panic!(
                "{} could not be read; ATOMOS_BLESS=1 writes it: {}",
                path.display(),
                atomos_error::said(&error)
            )
        });
        assert!(
            kept == seed,
            "{} is other than a build enters an image; ATOMOS_BLESS=1 writes it again",
            path.display()
        );
        let read = Carried::read_summary(&kept).expect("the seed reads");
        assert_eq!(read.image, "gw");
        assert_eq!(read.things.len(), 4);
        assert_eq!(read.unverified, vec![the_package("local", "1")]);
    }

    /// A release: each of a few things by its one content, and which of
    /// a few images carries each.
    fn a_release() -> impl Strategy<Value = (BTreeMap<String, String>, Vec<BTreeSet<String>>)> {
        (
            proptest::collection::btree_map("[a-d]", "[0-9a-f]{2}", 1..5),
            proptest::collection::vec(proptest::collection::btree_set("[a-d]", 0..5), 1..4),
        )
    }

    /// A release of which the first thing is carried by the first two
    /// images, and perhaps by others.
    fn a_release_sharing_a_thing()
    -> impl Strategy<Value = (BTreeMap<String, String>, Vec<BTreeSet<String>>)> {
        (
            proptest::collection::btree_map("[a-d]", "[0-9a-f]{2}", 1..5),
            proptest::collection::vec(proptest::collection::btree_set("[a-d]", 0..5), 2..4),
        )
            .prop_map(|(release, mut carriers)| {
                let first = release.keys().next().cloned().unwrap_or_default();
                for names in carriers.iter_mut().take(2) {
                    names.insert(first.clone());
                }
                (release, carriers)
            })
    }

    /// The images of `release`: the `index`-th, `m<index>`, carries the
    /// programs its set names that the release has, each of the release's
    /// one content.
    fn released(release: &BTreeMap<String, String>, carriers: &[BTreeSet<String>]) -> Vec<Carried> {
        carriers
            .iter()
            .enumerate()
            .map(|(index, names)| {
                let laid = names
                    .iter()
                    .filter_map(|name| release.get(name).map(|sha256| program(name, sha256)))
                    .collect();
                carried(&format!("m{index}"), Vec::new(), laid)
            })
            .collect()
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-BUILD-1. Technique: property. Oracle: invariant.
        #[test]
        fn images_of_one_release_are_one_concordance_of_what_each_carries(
            (release, carriers) in a_release()
        ) {
            let images = released(&release, &carriers);
            let concordance = Concordance::of(&images).expect("one release, one build of each");
            let mut expected: BTreeMap<Identity, BTreeSet<String>> = BTreeMap::new();
            for (index, names) in carriers.iter().enumerate() {
                for name in names.iter().filter(|name| release.contains_key(*name)) {
                    expected.entry(the_program(name)).or_default().insert(format!("m{index}"));
                }
            }
            let listed: BTreeMap<Identity, BTreeSet<String>> = concordance
                .iter()
                .map(|(identity, entry)| (identity.clone(), entry.images.clone()))
                .collect();
            prop_assert_eq!(listed, expected);
        }

        /// Verifies: REQ-BUILD-695. Technique: property. Oracle: invariant.
        #[test]
        fn a_summary_reads_back_as_the_image_it_says((release, carriers) in a_release()) {
            for image in released(&release, &carriers) {
                prop_assert_eq!(Carried::read_summary(&image.summary()), Ok(image));
            }
        }

        /// Verifies: REQ-BUILD-2. Technique: property. Oracle: invariant.
        #[test]
        fn one_image_with_another_build_of_a_shared_thing_is_refused_naming_it_alone(
            (release, carriers) in a_release_sharing_a_thing(),
            changed in 0..4_usize,
        ) {
            let mut images = released(&release, &carriers);
            // The thing the first two images carry, and one of the images
            // that carry it to carry another build of it.
            let shared = release.keys().next().map_or_default(String::as_str);
            let carrying: Vec<usize> = (0..images.len())
                .filter(|index| carriers[*index].contains(shared))
                .collect();
            let other = carrying[changed % carrying.len()];
            for (identity, build) in &mut images[other].things {
                if *identity == the_program(shared) {
                    build.sha256 = "another".to_owned();
                }
            }
            let refused: Diverged = Concordance::of(&images).expect_err("two builds");
            prop_assert_eq!(refused.divergences.len(), 1);
            prop_assert_eq!(&refused.divergences[0].identity, &the_program(shared));
            let theirs: Vec<BTreeSet<String>> =
                refused.divergences[0].builds.iter().map(|(_, images)| images.clone()).collect();
            let changed_image: BTreeSet<String> = std::iter::once(format!("m{other}")).collect();
            prop_assert!(theirs.contains(&changed_image));
        }
    }
}
