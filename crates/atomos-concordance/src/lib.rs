// SPDX-License-Identifier: Apache-2.0

//! One build in every image ([decision 0318]): what images carry, held to
//! one build of each thing they share.
//!
//! A program or a library is compiled once, and every image that carries it
//! carries those bytes: an image differs from another by what it carries and
//! by its configuration, never by a second build of the same thing. Each
//! image's record names what it carries -- every package of its system, by
//! name, version and architecture, with the SHA-256 of its `.deb` and what
//! it was built from; and every file atomos laid itself, by the thing it
//! belongs to, its place and its SHA-256 -- which the build engine reads
//! into a [`Carried`] (`atomos_engine::carried::read`, the record being its
//! format), and [`Concordance::of`] reads several images together: one
//! thing at one version is one content from one origin wherever it is, or
//! the concordance is refused, naming each build and the images that carry
//! it.
//!
//! ```
//! use atomos_concordance::{Build, Carried, Concordance, Identity, Origin};
//!
//! // An image that carries Debian's adduser 3.152, the build whose `.deb`
//! // has the SHA-256 `sha256`.
//! let image = |name: &str, sha256: &str| Carried {
//!     image: name.to_owned(),
//!     things: vec![(
//!         Identity::Package {
//!             name: "adduser".to_owned(),
//!             version: "3.152".to_owned(),
//!             architecture: "all".to_owned(),
//!             signed: None,
//!         },
//!         Build {
//!             sha256: sha256.to_owned(),
//!             origin: Some(Origin::Source {
//!                 name: "adduser".to_owned(),
//!                 version: "3.152".to_owned(),
//!             }),
//!         },
//!     )],
//!     unverified: Vec::new(),
//! };
//! let (one, other) = ("e5".repeat(32), "00".repeat(32));
//! // Two images of one build of it are one concordance of one thing ...
//! let concordance = Concordance::of(&[image("gateway", &one), image("kiosk", &one)])
//!     .expect("one build of adduser");
//! assert_eq!(concordance.iter().count(), 1);
//! // ... and a second build of it in any image is refused, naming both.
//! let diverged = Concordance::of(&[image("gateway", &one), image("kiosk", &other)])
//!     .expect_err("two builds of adduser");
//! assert_eq!(diverged.divergences[0].builds.len(), 2);
//! ```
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
//! tests are: each build enters what its image carries
//! ([`Carried::summary`]) as a file of its own into the run's directory,
//! and only then reads every file there
//! ([`Concordance::joined_to_entered`]). Of any two builds, whichever reads
//! later finds the other's file, written before the earlier one read, so
//! that two builds of one thing are found by the later at the latest, and
//! fail it, naming the image that carries the other
//! ([`Concordance::joined`]).
//!
//! **The parts of a stage.** A stage run as parts on several machines is
//! several runs, each with a directory of its own. That directory is each
//! part's record of its images ([`every_image_entered`]), and the verdict
//! over the parts (`atomos_ci::partition`) reads every part's and holds all
//! of them to one concordance, as one run of the whole stage is held: what
//! a machine of its own gives a part -- the db keys its tests sign under --
//! is told apart by the rule of the project's key above, and by nothing
//! else.
//!
//! **A leaf beneath the engine and the CI's driver** ([decision 0200]'s
//! table): the driver links nothing of the product, and judges the parts'
//! images by this crate alone. So it takes no digest itself -- the SHA-256
//! of a certificate or of a summary is the builder's, whose cryptography
//! the driver does without.
//!
//! [decision 0318]: ../../../docs/decisions/0318-one-build-for-every-image.md
//! [decision 0200]: ../../../docs/decisions/0200-the-ci-in-rust.md

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use atomos_gettext::Message;
use serde::{Deserialize, Serialize};

/// The Secure Boot db key the machines of one project are signed under
/// (Q-405), by the SHA-256 of its certificate in DER: what a build signs
/// with it is that project's bytes (decision 0318 point 4).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProjectKey(String);

impl ProjectKey {
    /// The key whose certificate, in DER, has the SHA-256 `sha256`, as
    /// `sha256sum` says it: the digest is the builder's to take, whose
    /// cryptography this crate does without.
    #[must_use]
    pub fn of_certificate_digest(sha256: String) -> Self {
        Self(sha256)
    }
}

/// What a thing atomos laid is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// A program of the workspace's, built from its crate and the crates
    /// that crate links.
    Program,
    /// A program a step of the build compiled from atomos's own source:
    /// the XDP ingress program's object (decision 0086).
    Object,
    /// Data: every file of a directory of atomos's.
    Tree,
    /// The devices' firmware and the microcode the kernel's step laid from
    /// one of their projects' releases (roadmap M24.15): every file of it
    /// the image holds, as the release's licence table names them -- the
    /// image's own, never the release's every one.
    Firmware,
}

impl Kind {
    /// The word a build's record writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Program => "program",
            Self::Object => "object",
            Self::Tree => "tree",
            Self::Firmware => "firmware",
        }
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
    /// step compiled from its source, a file of a tree of its data, or a
    /// file of the firmware of a release its base line pins -- by
    /// the thing it is or belongs to, at the version and commit of the atomos
    /// that laid it (decision 0068): what the workspace was at that commit.
    Laid {
        /// The thing it is or belongs to, as the record names it.
        thing: String,
        /// What that thing is.
        kind: Kind,
        /// For a file of a tree or of the firmware, its place, from the root
        /// of the part of the image it is in. None for a program or an object: one file, the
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

    /// The whole thing it is part of: of a file of a tree, the tree -- its
    /// file's place left out -- and of anything else, itself. A divergence is
    /// found file by file; a finding about a build names the thing.
    #[must_use]
    pub fn whole(&self) -> Self {
        match self {
            Self::Laid {
                thing,
                kind,
                atomos,
                commit,
                ..
            } => Self::Laid {
                thing: thing.clone(),
                kind: *kind,
                path: None,
                atomos: atomos.clone(),
                commit: commit.clone(),
            },
            Self::Package { .. } => self.clone(),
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
    /// The image: by its configuration's name, as its record names it,
    /// which whoever joins it to other images may name further -- a run of
    /// the acceptance tests by the version and the test that built it, the
    /// verdict over a stage's parts by the part and the machine.
    pub image: String,
    /// Every thing it carries with its build: its system's packages and
    /// every file atomos laid, wherever in the image it is.
    pub things: Vec<(Identity, Build)>,
    /// Every package it carries that no checksum names (Q-084): carried, but
    /// no proof of any build.
    pub unverified: Vec<Identity>,
}

impl Carried {
    /// What the image carries, as one line of JSON: what a build enters into
    /// its run's directory ([`Concordance::joined_to_entered`]), and
    /// [`Carried::read_summary`] reads back as it was.
    #[must_use]
    pub fn summary(&self) -> String {
        // A struct of strings, enums of strings and vectors of them, which
        // JSON writes whatever they hold.
        atomos_json::to_string(self).unwrap_or_default()
    }

    /// What an image carries, from its [`Carried::summary`].
    ///
    /// # Errors
    ///
    /// [`Unsummarised`] for text that is no summary.
    pub fn read_summary(text: &str) -> Result<Self, Unsummarised> {
        atomos_json::from_str(text).map_err(|error| Unsummarised {
            why: atomos_error::said(&error),
        })
    }
}

atomos_error::error! {
    /// Why text is no [`Carried::summary`].
    #[error("it is not what an image carries, as a build enters it: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unsummarised {
        /// What the reader said.
        pub why: String,
    }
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
/// into ([`Concordance::joined_to_entered`]).
pub const RUN_DIRECTORY: &str = "concordance";

/// The ending of a file of the concordance's directory: one image each.
pub const ENTERED: &str = ".json";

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

    /// `image`, a build of a run, joined to every image entered into
    /// `directory` -- the run's, shared by every build of it, in whatever
    /// process ([`Concordance::joined`]). Whoever builds it enters it first,
    /// as a file of its own put in place whole and named by the SHA-256 of
    /// its [`Carried::summary`], and only then joins it: of any two builds,
    /// the one that reads later reads both.
    ///
    /// # Errors
    ///
    /// [`Unjoined::Unread`] where the directory or a file of it does not
    /// read as images entered; [`Unjoined::Diverged`] as
    /// [`Concordance::joined`].
    pub fn joined_to_entered(directory: &Path, image: &Carried) -> Result<Self, Unjoined> {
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
/// what it shares with an image ([`Sharing::kept`]).
fn every_entered(directory: &Path, sharing: &Sharing) -> Result<Vec<Carried>, Unjoined> {
    each_entered(directory, |_, image| sharing.kept(image))?.ok_or_else(|| Unjoined::Unread {
        path: directory.to_owned(),
        why: "it is not there, where the image was entered".to_owned(),
    })
}

/// One image entered into a run's directory, as it is read back: the name of
/// its file there -- the SHA-256 of its summary, as the build that entered
/// it named it ([`Concordance::joined_to_entered`]) -- and what it carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entered {
    /// The name of its file, without its ending.
    pub name: String,
    /// What it carries.
    pub image: Carried,
}

/// Every image entered into the run's `directory`, in the order of their
/// names: the run's record of what the images its tests built carry,
/// which the verdict over the parts of a stage joins with the other parts'
/// (decision 0318). No image where the run entered none, and made no
/// directory.
///
/// # Errors
///
/// [`Unjoined::Unread`] where the directory, or a file of it, does not read
/// as images entered.
pub fn every_image_entered(directory: &Path) -> Result<Vec<Entered>, Unjoined> {
    let mut entered = each_entered(directory, |name, image| Entered {
        name: name.to_owned(),
        image,
    })?
    .unwrap_or_default();
    entered.sort_by(|one, other| one.name.cmp(&other.name));
    Ok(entered)
}

/// Every image entered into `directory`, each file of it a summary, made
/// into what `each` makes of its file's name, without its ending, and of
/// what it carries: a file still
/// being written, its name begun with a dot, is no image yet. None where
/// there is no directory.
fn each_entered<T>(
    directory: &Path,
    mut each: impl FnMut(&str, Carried) -> T,
) -> Result<Option<Vec<T>>, Unjoined> {
    let unread = |path: &Path| {
        let path = path.to_owned();
        move |why: String| Unjoined::Unread { path, why }
    };
    let mut images = Vec::new();
    // The directory listed whole, or said as unread, however its listing
    // failed.
    let listing = match std::fs::read_dir(directory) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        listing => listing,
    };
    let listed: Vec<PathBuf> = listing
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
        let Some(stem) = name.strip_suffix(ENTERED) else {
            return Err(unread(&path)(
                "it is no image entered, whose files end in .json".to_owned(),
            ));
        };
        let text = std::fs::read_to_string(&path)
            .map_err(|error| unread(&path)(atomos_error::said(&error)))?;
        let image = Carried::read_summary(&text)
            .map_err(|refused| unread(&path)(atomos_error::said(&refused)))?;
        images.push(each(stem, image));
    }
    Ok(Some(images))
}

atomos_error::error! {
    /// Why an image could not be joined to the images of its run, or the run's
    /// images read.
    #[derive(Debug)]
    pub enum Unjoined {
        /// Its file could not be written into the run's directory.
        #[error("what the image carries could not be entered as {}: {why}", path.display())]
        Unwritten {
            /// The file, or the directory, that could not be written.
            path: PathBuf,
            /// What writing it said.
            why: String,
        },
        /// The run's directory, or a file of it, does not read as images
        /// entered.
        #[error("the run's images entered could not be read at {}: {why}", path.display())]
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

/// A count of the things the images carry as more than one build.
const DIVERGED: Message = Message::counted(
    "the images carry %s thing as more than one build",
    "the images carry %s things as more than one build",
);

atomos_error::error! {
    /// Why images are no [`Concordance`]: they carry more than one build of a
    /// thing.
    #[error(
        "{}, where each is built once (decision 0318):\n{}\nthe images of a project are built by \
         one atomos, from its one lock list, with its keys",
        DIVERGED.english_counted(divergences.len() as u64),
        each_said(divergences)
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Diverged {
        /// Each thing carried as more than one build, in the order of what it
        /// is.
        pub divergences: Vec<Divergence>,
    }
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

    use proptest::prelude::*;

    use super::{
        Build, Carried, Concordance, Diverged, Identity, Kind, Origin, ProjectKey, RUN_DIRECTORY,
        Unjoined,
    };

    /// The commit the images [`carried`] makes were built from.
    const COMMIT: &str = "cbd3c90bff";

    /// The SHA-256 of the db certificate of the project the images
    /// [`carried`] makes are signed under.
    const KEY: &str = "5f1d3e8a26c1b0d2f4e6a8c0b2d4f6e8a0c2e4f6081a3c5e7f9b1d3f5a7c9e1b";

    /// The SHA-256 of another project's db certificate.
    const OTHER: &str = "0a2c4e6f8b1d3f5a7c9e1b3d5f7a9c1e3b5d7f9a1c3e5f7b9d1f3a5c7e9b1d3f";

    /// The key of the project the images [`carried`] makes are signed under.
    fn key() -> ProjectKey {
        ProjectKey::of_certificate_digest(KEY.to_owned())
    }

    /// A source package, by its name and version.
    struct Source {
        name: String,
        version: String,
    }

    /// A package as an image's record names it, as far as the concordance
    /// sees it once the build engine has read the record
    /// (`atomos_engine::carried::read`): the SHA-256 of its `.deb`, if any,
    /// and what it was built from.
    struct Package {
        name: String,
        version: String,
        sha256: Option<String>,
        built_from: Option<String>,
        source: Option<Source>,
    }

    /// A thing atomos laid as an image's record names it: each file a
    /// place and the SHA-256 of its bytes.
    struct Laid {
        name: String,
        kind: Kind,
        files: Vec<(String, String)>,
    }

    /// The package `name` at `version`, from Debian's source package of the
    /// same name and version, whose `.deb` has the SHA-256 `sha256`.
    fn package(name: &str, version: &str, sha256: &str) -> Package {
        Package {
            name: name.to_owned(),
            version: version.to_owned(),
            sha256: Some(sha256.to_owned()),
            built_from: None,
            source: Some(Source {
                name: name.to_owned(),
                version: version.to_owned(),
            }),
        }
    }

    /// The thing `name` of `kind`, of `files`: each a place and the SHA-256
    /// of its bytes.
    fn laid(name: &str, kind: Kind, files: &[(&str, &str)]) -> Laid {
        Laid {
            name: name.to_owned(),
            kind,
            files: files
                .iter()
                .map(|(path, sha256)| ((*path).to_owned(), (*sha256).to_owned()))
                .collect(),
        }
    }

    /// The program `name`, laid at `/usr/lib/atomos/<name>`, its bytes of
    /// the SHA-256 `sha256`.
    fn program(name: &str, sha256: &str) -> Laid {
        laid(
            name,
            Kind::Program,
            &[(&format!("/usr/lib/atomos/{name}"), sha256)],
        )
    }

    /// What the image `image` carries, by the commit [`COMMIT`] of this
    /// atomos, `packages` and `laid` as its record would name them.
    fn carried(image: &str, packages: Vec<Package>, laid: Vec<Laid>) -> Carried {
        carried_under(&key(), image, packages, laid)
    }

    /// [`carried`], of an image signed under `key`: a package atomos built
    /// -- built from an address -- a thing of the key.
    fn carried_under(
        key: &ProjectKey,
        image: &str,
        packages: Vec<Package>,
        laid: Vec<Laid>,
    ) -> Carried {
        let mut things = Vec::new();
        let mut unverified = Vec::new();
        for package in packages {
            let origin = Some(if let Some(address) = package.built_from {
                Origin::Built(address)
            } else {
                let source = package
                    .source
                    .expect("a package not built names its source");
                Origin::Source {
                    name: source.name,
                    version: source.version,
                }
            });
            let identity = Identity::Package {
                name: package.name,
                version: package.version,
                architecture: "amd64".to_owned(),
                signed: matches!(origin, Some(Origin::Built(_))).then(|| key.clone()),
            };
            match package.sha256 {
                Some(sha256) => things.push((identity, Build { sha256, origin })),
                None => unverified.push(identity),
            }
        }
        for laid in laid {
            for (path, sha256) in laid.files {
                things.push((
                    Identity::Laid {
                        thing: laid.name.clone(),
                        kind: laid.kind,
                        path: (laid.kind == Kind::Tree).then_some(path),
                        atomos: env!("CARGO_PKG_VERSION").to_owned(),
                        commit: Some(COMMIT.to_owned()),
                    },
                    Build {
                        sha256,
                        origin: None,
                    },
                ));
            }
        }
        Carried {
            image: image.to_owned(),
            things,
            unverified,
        }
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
        built.built_from = Some(format!("https://example.org/{name}-{version}.tar.gz"));
        built
    }

    /// The images by their names.
    fn images(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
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
    // And a tree carried whole by one image and in part by another, and an
    // object laid at two places by two images.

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
                "the images carry 1 thing as more than one build, where each is built once \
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

    /// Verifies: REQ-BUILD-1. Technique: partition. Oracle: specification.
    #[test]
    fn one_object_laid_at_two_places_of_two_images_is_one_thing() {
        let object = |path: &str, sha256: &str| laid("atomos-xdp", Kind::Object, &[(path, sha256)]);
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
                 certificate {KEY} is 2 builds:\n  aa from atomos's build of \
                 https://example.org/atomos-openzfs-2.4.0.tar.gz, in hub\n  bb from atomos's \
                 build of https://example.org/atomos-openzfs-2.4.0.tar.gz, in files"
            )
        );
    }

    /// Verifies: REQ-BUILD-695. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_package_atomos_built_under_two_keys_is_a_thing_of_each_project() {
        let other = ProjectKey::of_certificate_digest(OTHER.to_owned());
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
        let other = ProjectKey::of_certificate_digest(OTHER.to_owned());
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
        let other = ProjectKey::of_certificate_digest(OTHER.to_owned());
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

    /// Verifies: REQ-BUILD-757. Technique: partition. Oracle: specification.
    #[test]
    fn every_image_a_run_entered_is_read_back_by_the_name_of_its_file() {
        let run = tempfile::tempdir().expect("a run's directory");
        let directory = run.path().join(RUN_DIRECTORY);
        // A run that entered no image made no directory: its record holds
        // none.
        assert_eq!(
            super::every_image_entered(&directory).expect("no image"),
            Vec::new()
        );
        let hub = carried("hub", Vec::new(), vec![program("atomos-pools", "01")]);
        let files = carried("files", Vec::new(), vec![program("atomos-pools", "01")]);
        std::fs::create_dir_all(&directory).expect("the run's directory");
        // Each by a name of its own, as the build that entered it named it.
        for (name, image) in [("b2", &files), ("a1", &hub)] {
            std::fs::write(directory.join(format!("{name}.json")), image.summary())
                .expect("entered");
        }
        std::fs::write(directory.join(".partial.1"), "{").expect("a file being written");
        let entered = super::every_image_entered(&directory).expect("the run's images");
        assert_eq!(
            entered,
            vec![
                super::Entered {
                    name: "a1".to_owned(),
                    image: hub.clone(),
                },
                super::Entered {
                    name: "b2".to_owned(),
                    image: files,
                },
            ]
        );
        // And a run's own build joins them, the image joined among them.
        let joined = Concordance::joined_to_entered(&directory, &hub).expect("one build");
        assert_eq!(
            joined
                .get(&the_program("atomos-pools"))
                .map(|entry| entry.images.clone()),
            Some(images(&["files", "hub"]))
        );
        // A place that is no directory, and a file that is no image entered.
        let elsewhere = run.path().join("a file");
        std::fs::write(&elsewhere, "").expect("a file in its place");
        let refused = super::every_image_entered(&elsewhere).expect_err("no directory");
        assert!(
            atomos_error::said(&refused).starts_with(&format!(
                "the run's images entered could not be read at {}: ",
                elsewhere.display()
            )),
            "{}",
            atomos_error::said(&refused)
        );
        std::fs::write(directory.join("broken.json"), "{").expect("a file that is no summary");
        let refused = super::every_image_entered(&directory).expect_err("no summary");
        assert!(
            matches!(&refused, Unjoined::Unread { path, .. } if *path == directory.join("broken.json")),
            "{}",
            atomos_error::said(&refused)
        );
        assert!(
            atomos_error::said(&refused).starts_with(&format!(
                "the run's images entered could not be read at {}: it is not what an image \
                 carries, as a build enters it: ",
                directory.join("broken.json").display()
            )),
            "{}",
            atomos_error::said(&refused)
        );
        std::fs::remove_file(directory.join("broken.json")).expect("taken away");
        std::fs::write(directory.join("stray.txt"), "").expect("a stray file");
        let refused = super::every_image_entered(&directory).expect_err("a stray file");
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "the run's images entered could not be read at {}: it is no image entered, whose \
                 files end in .json",
                directory.join("stray.txt").display()
            )
        );
        std::fs::remove_file(directory.join("stray.txt")).expect("taken away");
        std::fs::create_dir(directory.join("unreadable.json")).expect("a directory by that name");
        let refused = super::every_image_entered(&directory).expect_err("a directory");
        assert!(
            matches!(&refused, Unjoined::Unread { path, .. } if *path == directory.join("unreadable.json")),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Verifies: REQ-BUILD-757. Technique: partition. Oracle: specification.
    #[test]
    fn a_file_of_a_tree_is_part_of_its_tree_and_anything_else_is_whole() {
        let file = the_file("atomos-manual", "/usr/share/doc/atomos/manual/index.html");
        let tree = file.whole();
        assert_eq!(
            tree,
            Identity::Laid {
                thing: "atomos-manual".to_owned(),
                kind: Kind::Tree,
                path: None,
                atomos: env!("CARGO_PKG_VERSION").to_owned(),
                commit: Some(COMMIT.to_owned()),
            }
        );
        assert_eq!(
            tree.to_string(),
            format!(
                "the tree atomos-manual of atomos {} ({COMMIT})",
                env!("CARGO_PKG_VERSION")
            )
        );
        for whole in [
            the_program("atomos-pools"),
            the_package("libc6", "2.41-12"),
            the_built_package("atomos-openzfs", "2.4.0", &key()),
        ] {
            assert_eq!(whole.whole(), whole);
        }
    }

    /// Verifies: REQ-BUILD-695. Technique: decision-table. Oracle: specification.
    #[test]
    fn every_kind_of_laid_thing_is_said_by_its_word() {
        assert_eq!(
            [Kind::Program, Kind::Object, Kind::Tree].map(Kind::word),
            ["program", "object", "tree"]
        );
        let object = Identity::Laid {
            thing: "atomos-efi-stub".to_owned(),
            kind: Kind::Object,
            path: None,
            atomos: env!("CARGO_PKG_VERSION").to_owned(),
            commit: Some(COMMIT.to_owned()),
        };
        assert_eq!(object.whole(), object);
        assert_eq!(
            object.to_string(),
            format!(
                "the object atomos-efi-stub of atomos {} ({COMMIT})",
                env!("CARGO_PKG_VERSION")
            )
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
