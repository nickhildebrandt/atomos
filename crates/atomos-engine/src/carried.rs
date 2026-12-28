// SPDX-License-Identifier: Apache-2.0

//! One build in every image ([decision 0318]): what the images of a project
//! carry, held to one build of each thing they share.
//!
//! A program or a library is compiled once, and every image that carries it
//! carries those bytes: an image differs from another by what it carries and
//! by its configuration, never by a second build of the same thing. Each
//! image's record ([`crate::manifest`]) names what it carries -- every
//! package of its system and of its initramfs, by name, version and
//! architecture, with the SHA-256 of its `.deb` and what it was built from;
//! and every file atomos laid itself, by the thing it belongs to, its place
//! and its SHA-256 -- and [`Catalogue::of`] reads the records of several
//! images together: one thing at one version is one content from one origin
//! wherever it is, or the catalogue is refused, naming each build and the
//! images that carry it.
//!
//! A [`Catalogue`] is made by nothing else, so one that exists is the proof
//! for every thing it lists: [`Entry::images`] says which images carry it. A
//! package no checksum names proves nothing, and is listed apart
//! ([`Catalogue::unverified`]). A program or an object atomos lays is one
//! thing wherever it lays it -- were `atomos-init`, laid at `/init` in the
//! initramfs, laid into the system as well, both would be one build -- since
//! it is one file, built once. An image may carry a part of a tree atomos
//! lays -- a kiosk's settings schemas without the rest of the Desktop's
//! data -- since each file of a tree is a thing of its own.
//!
//! **The images of one project.** What a build signs with the project's own
//! keys -- the OpenZFS modules it builds, under the Secure Boot db key every
//! machine of the project shares (Q-405) -- carries the project's signature:
//! the same build, signed by another project, is other bytes. So a catalogue
//! is of one project's images, which share their keys and their lock list.
//!
//! [decision 0318]: ../../../docs/decisions/0318-one-build-for-every-image.md

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use atomos_gettext::Message;
use serde::Deserialize;

use crate::manifest::{Kind, Package, Unread};

/// What one thing is, wherever it is carried: the name and the version a
/// build gives it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Identity {
    /// A package, by its name, its version and its architecture.
    Package {
        /// Its name.
        name: String,
        /// Its version, as Debian writes it.
        version: String,
        /// The architecture it is built for, or `all`.
        architecture: String,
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
            } => write!(formatter, "the package {name} {version} ({architecture})"),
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

/// What a thing was built from.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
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
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Carried {
    /// The image, by its configuration's name.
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
    /// What the image whose record is `text` carries.
    ///
    /// # Errors
    ///
    /// [`Unread`] for text that is no record of a build.
    pub fn read(text: &str) -> Result<Self, Unread> {
        let record: Record = serde_json::from_str(text).map_err(|error| Unread {
            why: atomos_error::said(&error),
        })?;
        let mut things = Vec::new();
        let mut unverified = Vec::new();
        for package in record.packages.into_iter().chain(record.initramfs) {
            let identity = Identity::Package {
                name: package.name,
                version: package.version,
                architecture: package.architecture,
            };
            let origin = match (package.built_from, package.source) {
                (Some(address), _) => Some(Origin::Built(address)),
                (None, Some(source)) => Some(Origin::Source {
                    name: source.name,
                    version: source.version,
                }),
                (None, None) => None,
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
}

/// One thing of a [`Catalogue`]: its one build, and the images that carry
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its build.
    pub build: Build,
    /// Every image that carries it, by its configuration's name.
    pub images: BTreeSet<String>,
}

/// Every thing the images of one project carry, each one build: made only by
/// [`Catalogue::of`], which refuses images that carry two builds of one
/// thing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catalogue {
    /// Each thing by what it is.
    entries: BTreeMap<Identity, Entry>,
    /// Each package no checksum names, with the images that carry it.
    unverified: BTreeMap<Identity, BTreeSet<String>>,
}

impl Catalogue {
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
        for (identity, each) in builds {
            let mut each: Vec<(Build, BTreeSet<String>)> = each
                .into_iter()
                .map(|(build, images)| {
                    (
                        build.clone(),
                        images.into_iter().map(str::to_owned).collect(),
                    )
                })
                .collect();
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
        if divergences.is_empty() {
            Ok(Self {
                entries,
                unverified,
            })
        } else {
            Err(Diverged { divergences })
        }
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

/// Why images are no [`Catalogue`]: they carry more than one build of a
/// thing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{}, where each is built once (decision 0318):\n{}\nthe images of a project are built by \
     one atomos, from its one lock list, with its keys",
    DIVERGED.english_counted(.divergences.len() as u64),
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

    use super::{Build, Carried, Catalogue, Diverged, Identity, Origin};
    use crate::manifest::tests::a_record;
    use crate::manifest::{Kind, LaidFile, Manifest, Package, Source};

    /// The commit the records [`carried`] writes were built from.
    const COMMIT: &str = "cbd3c90bff";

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
        /// The record every image's is begun from, begun once.
        static BEGUN: LazyLock<Manifest> = LazyLock::new(a_record);
        let mut record = BEGUN.clone();
        record.configuration = image.to_owned();
        record.commit = Some(COMMIT.to_owned());
        record.packages = packages;
        record.laid = laid;
        Carried::read(&record.json()).expect("a record a build writes reads")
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
        }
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
        let carried = Carried::read(&record.json()).expect("read");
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
                    the_package("atomos-openzfs", "2.4.0"),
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
        let unread = Carried::read("<html>").expect_err("no record");
        assert!(
            atomos_error::said(&unread).starts_with("it is not the record of a build: "),
            "{}",
            atomos_error::said(&unread)
        );
    }

    // The decision table of a thing two images may carry: whether both
    // carry it, at one version or two, whether its bytes and its origin are
    // one, and whether a checksum names it -- and what the catalogue makes
    // of it. A test each, in this order.
    //
    // | Both carry it | Versions | Bytes | Origin | Checksum | Catalogue |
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
        let catalogue = Catalogue::of(&[gw, files]).expect("one build of each");
        let pools = catalogue.get(&the_program("atomos-pools")).expect("listed");
        assert_eq!(pools.images, images(&["files", "gw"]));
        assert_eq!(pools.build.sha256, "01");
        let libc = catalogue
            .get(&the_package("libc6", "2.41-12"))
            .expect("listed");
        assert_eq!(libc.images, images(&["files", "gw"]));
        assert_eq!(catalogue.iter().count(), 2);
        assert_eq!(catalogue.unverified().count(), 0);
    }

    /// Verifies: REQ-BUILD-1, REQ-BUILD-2. Technique: decision-table. Oracle: specification.
    #[test]
    fn one_thing_of_two_contents_is_refused_naming_each_and_its_image() {
        let refused = Catalogue::of(&[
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
        let refused = Catalogue::of(&[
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
        let refused = Catalogue::of(&[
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
        let catalogue = Catalogue::of(&[
            carried("gw", vec![package("libc6", "2.41-12", "aa")], Vec::new()),
            carried("files", vec![package("libc6", "2.41-13", "bb")], Vec::new()),
        ])
        .expect("another version is another thing");
        assert_eq!(
            catalogue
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
        let catalogue = Catalogue::of(&[
            carried("gw", Vec::new(), vec![program("atomos-ingress", "01")]),
            carried("files", Vec::new(), Vec::new()),
        ])
        .expect("one build");
        assert_eq!(
            catalogue
                .get(&the_program("atomos-ingress"))
                .map(|entry| &entry.images),
            Some(&images(&["gw"]))
        );
        assert_eq!(catalogue.get(&the_program("atomos-pools")), None);
    }

    /// Verifies: REQ-BUILD-1. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_package_no_checksum_names_is_listed_unverified_and_proves_no_build() {
        let unnamed = || {
            let mut unnamed = package("local", "1", "-");
            unnamed.sha256 = None;
            unnamed
        };
        let catalogue = Catalogue::of(&[
            carried("gw", vec![unnamed()], Vec::new()),
            carried("files", vec![unnamed()], Vec::new()),
        ])
        .expect("nothing to refuse");
        assert_eq!(catalogue.get(&the_package("local", "1")), None);
        assert_eq!(
            catalogue.unverified().collect::<Vec<_>>(),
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
        let catalogue = Catalogue::of(&[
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
            catalogue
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
        let refused = Catalogue::of(&[carried("gw", Vec::new(), init_in_both_parts("01", "02"))])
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
        let held = Catalogue::of(&[carried("gw", Vec::new(), init_in_both_parts("01", "01"))])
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
        let refused = Catalogue::of(&[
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
        fn images_of_one_release_are_one_catalogue_of_what_each_carries(
            (release, carriers) in a_release()
        ) {
            let images = released(&release, &carriers);
            let catalogue = Catalogue::of(&images).expect("one release, one build of each");
            let mut expected: BTreeMap<Identity, BTreeSet<String>> = BTreeMap::new();
            for (index, names) in carriers.iter().enumerate() {
                for name in names.iter().filter(|name| release.contains_key(*name)) {
                    expected.entry(the_program(name)).or_default().insert(format!("m{index}"));
                }
            }
            let listed: BTreeMap<Identity, BTreeSet<String>> = catalogue
                .iter()
                .map(|(identity, entry)| (identity.clone(), entry.images.clone()))
                .collect();
            prop_assert_eq!(listed, expected);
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
            let refused: Diverged = Catalogue::of(&images).expect_err("two builds");
            prop_assert_eq!(refused.divergences.len(), 1);
            prop_assert_eq!(&refused.divergences[0].identity, &the_program(shared));
            let theirs: Vec<BTreeSet<String>> =
                refused.divergences[0].builds.iter().map(|(_, images)| images.clone()).collect();
            let changed_image: BTreeSet<String> = std::iter::once(format!("m{other}")).collect();
            prop_assert!(theirs.contains(&changed_image));
        }
    }
}
